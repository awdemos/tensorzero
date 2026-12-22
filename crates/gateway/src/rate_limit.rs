//! Per-API-key request rate limiting for customer-facing routes.
//!
//! Adversarial review F3 (ABUSE-001): without rate limiting, a single tenant
//! key can exhaust the shared upstream inference budget for every tenant.
//! This module implements an in-memory token bucket per API key `public_id`,
//! applied to authenticated customer requests (it runs after tenant API-key
//! auth, so only requests that already passed auth create or consume buckets).
//!
//! Limitation: the limiter is per-process. That is correct for single-machine
//! deployments (e.g. one Fly machine); on multi-machine deployments each
//! machine enforces the limit independently, so the effective fleet limit is
//! `requests_per_minute * machines`. Fleet-wide limits would need a shared
//! store (the config-driven `rate_limiting` rules are the upstream path).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Json,
    extract::{MatchedPath, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tensorzero_auth::middleware::{RequestApiKeyExtension, is_openai_compatible_route};

/// Environment variable configuring the per-key request limit, in requests
/// per minute. Unset means [`DEFAULT_RATE_LIMIT_RPM`].
pub const RATE_LIMIT_RPM_ENV: &str = "TENSORZERO_GATEWAY_RATE_LIMIT_RPM";

/// Default per-key limit when [`RATE_LIMIT_RPM_ENV`] is unset.
pub const DEFAULT_RATE_LIMIT_RPM: u64 = 60;

/// Upper bound on per-key bucket entries before idle-bucket eviction kicks in
/// (R6): revoked or churned keys must not pin memory forever.
const BUCKET_MAP_MAX: usize = 4096;

/// Parses the per-key rate limit from the environment variable value.
///
/// `None` (unset) or empty yields [`DEFAULT_RATE_LIMIT_RPM`]. Unparseable or
/// zero values are errors: a misconfigured limit must fail loudly at startup
/// rather than silently disabling the control.
pub fn parse_rate_limit_rpm(value: Option<&str>) -> Result<u64, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_RATE_LIMIT_RPM);
    };
    let rpm: u64 = value
        .parse()
        .map_err(|_| format!("`{RATE_LIMIT_RPM_ENV}` must be a positive integer, got `{value}`"))?;
    if rpm == 0 {
        return Err(format!(
            "`{RATE_LIMIT_RPM_ENV}` must be >= 1 (got 0; unset it for the default of {DEFAULT_RATE_LIMIT_RPM})"
        ));
    }
    Ok(rpm)
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    /// Tokens currently available; capped at `requests_per_minute`.
    tokens: f64,
    last_refill: Instant,
}

/// In-memory token bucket keyed by API key `public_id`.
///
/// Buckets are only created for authenticated requests, so the map is bounded
/// by the number of valid API keys rather than by attacker-chosen strings.
#[derive(Debug)]
pub struct PerKeyRateLimiter {
    requests_per_minute: u64,
    buckets: Mutex<HashMap<String, TokenBucket>>,
}

/// `Ok(())` if the request may proceed; `Err(retry_after_seconds)` with the
/// number of seconds the client should wait before retrying.
pub type RateLimitOutcome = Result<(), u64>;

impl PerKeyRateLimiter {
    pub fn new(requests_per_minute: u64) -> Self {
        Self {
            requests_per_minute,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn requests_per_minute(&self) -> u64 {
        self.requests_per_minute
    }

    /// Consumes one token for `key_public_id`, refilling the bucket
    /// continuously at `requests_per_minute` per 60 seconds.
    pub fn check(&self, key_public_id: &str) -> RateLimitOutcome {
        // A poisoned lock only means another request panicked while holding
        // it; the bucket map itself is still in a consistent state.
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let max_tokens = self.requests_per_minute as f64;
        let refill_rate_per_second = max_tokens / 60.0;
        // Revoked or churned keys must not pin buckets forever: when the map
        // grows past the cap, drop buckets idle for 10 minutes. A returning
        // key simply starts a fresh (full) bucket — same effect as a restart.
        if buckets.len() > BUCKET_MAP_MAX {
            let idle = std::time::Duration::from_secs(600);
            buckets.retain(|_, b| now.saturating_duration_since(b.last_refill) < idle);
        }
        let bucket = buckets
            .entry(key_public_id.to_owned())
            .or_insert(TokenBucket {
                tokens: max_tokens,
                last_refill: now,
            });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_rate_per_second).min(max_tokens);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            // Seconds until one full token is available, rounded up (>= 1).
            let seconds = ((1.0 - bucket.tokens) / refill_rate_per_second)
                .ceil()
                .max(1.0) as u64;
            Err(seconds)
        }
    }
}

#[derive(Clone)]
pub struct RateLimitMiddlewareState(Arc<RateLimitMiddlewareStateInner>);

impl RateLimitMiddlewareState {
    pub fn new(inner: RateLimitMiddlewareStateInner) -> Self {
        Self(Arc::new(inner))
    }
}

pub struct RateLimitMiddlewareStateInner {
    pub limiter: PerKeyRateLimiter,
    /// Optional base path prefix (same semantics as the auth middleware),
    /// used to pick the OpenAI vs TensorZero error format.
    pub base_path: Option<String>,
}

/// Rate-limits authenticated customer requests per API key.
///
/// Requests without a [`RequestApiKeyExtension`] (unauthenticated routes such
/// as `/health`/`/status`, and operator routes gated by the admin middleware)
/// are passed through — this limiter only bounds per-tenant-key usage.
#[axum::debug_middleware]
pub async fn rate_limit_middleware(
    State(state): State<RateLimitMiddlewareState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let state = &*state.0;
    let Some(api_key_ext) = request.extensions().get::<RequestApiKeyExtension>() else {
        return next.run(request).await;
    };
    match state.limiter.check(api_key_ext.api_key.get_public_id()) {
        Ok(()) => next.run(request).await,
        Err(retry_after_seconds) => {
            let message = format!(
                "TensorZero rate limit: API key {} exceeded {} requests per minute",
                api_key_ext.api_key.get_public_id(),
                state.limiter.requests_per_minute()
            );
            let matched_path = request.extensions().get::<MatchedPath>();
            rate_limit_error_response(
                &message,
                retry_after_seconds,
                is_openai_compatible_route(matched_path, state.base_path.as_deref()),
            )
        }
    }
}

fn rate_limit_error_response(
    message: &str,
    retry_after_seconds: u64,
    openai_format: bool,
) -> Response {
    let body = if openai_format {
        json!({ "error": { "message": message } })
    } else {
        json!({ "error": message })
    };
    let retry_after = HeaderValue::from_str(&retry_after_seconds.to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("1"));
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after)],
        Json(body),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[gtest]
    fn idle_buckets_evicted_past_cap() {
        // R6: buckets for keys idle >10min must not pin the map forever.
        let limiter = PerKeyRateLimiter::new(60);
        for i in 0..=BUCKET_MAP_MAX {
            assert!(limiter.check(&format!("k{i}")).is_ok());
        }
        {
            let mut buckets = limiter.buckets.lock().unwrap();
            let past = Instant::now() - std::time::Duration::from_secs(700);
            for b in buckets.values_mut() {
                b.last_refill = past;
            }
        }
        assert!(limiter.check("fresh-key").is_ok());
        let buckets = limiter.buckets.lock().unwrap();
        // The 4097 stale buckets were evicted; "fresh-key" plus whatever
        // survived stays under the cap.
        assert_that!(buckets.len(), lt(BUCKET_MAP_MAX));
        assert!(buckets.contains_key("fresh-key"));
        assert!(!buckets.contains_key("k0"));
    }

    use axum::{Router, body::Body, http::Method, middleware, routing::post};
    use futures::executor::block_on;
    use secrecy::SecretString;
    use std::sync::Arc as StdArc;
    use tensorzero_auth::{key::TensorZeroApiKey, postgres::KeyInfo};
    use tower::ServiceExt;

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    fn rate_limit_router(limiter: PerKeyRateLimiter) -> Router {
        Router::new()
            .route("/inference", post(ok_handler))
            .route("/openai/v1/chat/completions", post(ok_handler))
            .layer(middleware::from_fn_with_state(
                RateLimitMiddlewareState::new(RateLimitMiddlewareStateInner {
                    limiter,
                    base_path: None,
                }),
                rate_limit_middleware,
            ))
    }

    fn api_key_extension(public_id: &str) -> RequestApiKeyExtension {
        RequestApiKeyExtension {
            api_key: StdArc::new(TensorZeroApiKey {
                public_id: public_id.to_string(),
                hashed_long_key: SecretString::from("hashed".to_string()),
            }),
            key_info: KeyInfo {
                public_id: public_id.to_string(),
                organization: "org".to_string(),
                workspace: "ws".to_string(),
                description: None,
                created_at: sqlx::types::chrono::Utc::now(),
                disabled_at: None,
                expires_at: None,
            },
        }
    }

    fn post_request(uri: &str, public_id: Option<&str>) -> axum::extract::Request<Body> {
        let builder = axum::extract::Request::builder()
            .method(Method::POST)
            .uri(uri);
        let mut request = builder.body(Body::empty()).unwrap();
        if let Some(public_id) = public_id {
            request
                .extensions_mut()
                .insert(api_key_extension(public_id));
        }
        request
    }

    #[gtest]
    fn rate_limiter_allows_limit_then_rejects_with_retry_after() {
        let limiter = PerKeyRateLimiter::new(2);
        assert_that!(limiter.check("key-1").is_ok(), eq(true));
        assert_that!(limiter.check("key-1").is_ok(), eq(true));
        let outcome = limiter.check("key-1");
        assert_that!(outcome.is_err(), eq(true));
        let retry_after = outcome.unwrap_err();
        assert_that!(retry_after, ge(1u64));
    }

    #[gtest]
    fn rate_limiter_buckets_are_per_key() {
        let limiter = PerKeyRateLimiter::new(1);
        assert_that!(limiter.check("key-1").is_ok(), eq(true));
        // key-1 is exhausted...
        assert_that!(limiter.check("key-1").is_err(), eq(true));
        // ...but key-2 still has its full bucket.
        assert_that!(limiter.check("key-2").is_ok(), eq(true));
    }

    #[gtest]
    fn middleware_returns_429_with_retry_after_on_excess() {
        let app = rate_limit_router(PerKeyRateLimiter::new(1));
        let first = block_on(
            app.clone()
                .oneshot(post_request("/inference", Some("key-1"))),
        )
        .unwrap();
        assert_that!(first.status(), eq(StatusCode::OK));
        let second = block_on(app.oneshot(post_request("/inference", Some("key-1")))).unwrap();
        assert_that!(second.status(), eq(StatusCode::TOO_MANY_REQUESTS));
        let retry_after = second
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header should be set");
        let retry_after: u64 = retry_after
            .to_str()
            .expect("Retry-After should be ASCII")
            .parse()
            .expect("Retry-After should be a number of seconds");
        assert_that!(retry_after, ge(1u64));
    }

    #[gtest]
    fn middleware_does_not_limit_requests_without_api_key() {
        // Unauthenticated routes and admin-gated operator routes carry no
        // RequestApiKeyExtension; the per-key limiter must not touch them.
        let app = rate_limit_router(PerKeyRateLimiter::new(1));
        for _ in 0..3 {
            let response = block_on(app.clone().oneshot(post_request("/inference", None))).unwrap();
            assert_that!(response.status(), eq(StatusCode::OK));
        }
    }

    #[gtest]
    fn middleware_429_uses_openai_error_format_on_openai_routes() {
        let app = rate_limit_router(PerKeyRateLimiter::new(1));
        let first = block_on(
            app.clone()
                .oneshot(post_request("/openai/v1/chat/completions", Some("key-1"))),
        )
        .unwrap();
        assert_that!(first.status(), eq(StatusCode::OK));
        let second =
            block_on(app.oneshot(post_request("/openai/v1/chat/completions", Some("key-1"))))
                .unwrap();
        assert_that!(second.status(), eq(StatusCode::TOO_MANY_REQUESTS));
        let bytes = block_on(axum::body::to_bytes(second.into_body(), 1024 * 1024)).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let message = body
            .get("error")
            .and_then(|error| error.get("message"))
            .and_then(|message| message.as_str())
            .unwrap_or_default()
            .to_string();
        assert_that!(
            message,
            contains_substring("TensorZero rate limit".to_string())
        );
    }

    #[gtest]
    fn parse_rate_limit_rpm_env_values() {
        assert_that!(parse_rate_limit_rpm(None).unwrap(), eq(60u64));
        assert_that!(parse_rate_limit_rpm(Some("")).unwrap(), eq(60u64));
        assert_that!(parse_rate_limit_rpm(Some("120")).unwrap(), eq(120u64));
        assert_that!(parse_rate_limit_rpm(Some(" 30 ")).unwrap(), eq(30u64));
        assert_that!(parse_rate_limit_rpm(Some("0")).is_err(), eq(true));
        assert_that!(parse_rate_limit_rpm(Some("abc")).is_err(), eq(true));
        assert_that!(parse_rate_limit_rpm(Some("-5")).is_err(), eq(true));
    }

    #[gtest]
    fn rate_limiter_refills_over_time() {
        // 600/min = 10 tokens/second: drain the bucket, wait ~150ms, and a
        // couple of tokens should be back.
        let limiter = PerKeyRateLimiter::new(600);
        for _ in 0..600 {
            assert_that!(limiter.check("key-1").is_ok(), eq(true));
        }
        assert_that!(limiter.check("key-1").is_err(), eq(true));
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_that!(limiter.check("key-1").is_ok(), eq(true));
    }
}

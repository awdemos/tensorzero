//! Decision-model proxy route (Regicide fork).
//!
//! `/v1/decision` forwards a System One decision request body to the
//! self-hosted decision server (SGLang or the transformers `decision`
//! pipeline) configured via `DECISION_UPSTREAM`. Tenant auth and per-key rate
//! limiting come from the gateway middleware like every other customer route;
//! the upstream server holds no tenant state and is never exposed directly.
//!
//! The decision API is not OpenAI chat: `state` + named `questions` of type
//! choice/noul/score in, per-question answers out. That is why it is a proxy
//! route and not a `tensorzero::model_name` routing target.

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
use tensorzero_core::utils::gateway::SwappableAppStateData;

/// Default upstream: the SGLang decision container's published port.
pub const DEFAULT_DECISION_UPSTREAM: &str = "http://127.0.0.1:30000";

/// Request-body cap for `/v1/decision` (wave-4 finding 3). The global 100 MiB
/// limit would let a caller pin gateway memory buffering a body that the
/// decision server never needs; 4 MiB covers real decision payloads.
pub const DECISION_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// TCP connect timeout for the upstream decision server.
const DECISION_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Total request timeout (connect + send + full upstream read) for a single
/// decision call, bounding how long one slow upstream can hold a gateway task.
const DECISION_TOTAL_TIMEOUT: Duration = Duration::from_secs(90);

/// Shared reqwest client for the decision proxy: connection pooling plus the
/// timeouts above. reqwest is built without the `stream` feature, so response
/// bodies are still buffered via `Bytes`; the total timeout bounds that.
#[expect(
    clippy::expect_used,
    reason = "reqwest::Client::build only fails on invalid TLS setup, which a default builder cannot produce"
)]
fn decision_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(DECISION_CONNECT_TIMEOUT)
            .timeout(DECISION_TOTAL_TIMEOUT)
            .build()
            .expect("reqwest client builds with default TLS settings")
    })
}

/// Upstream base URL from the environment, trailing slashes trimmed.
pub fn decision_upstream() -> String {
    std::env::var("DECISION_UPSTREAM")
        .unwrap_or_else(|_| DEFAULT_DECISION_UPSTREAM.to_string())
        .trim_end_matches('/')
        .to_string()
}

pub fn decision_upstream_api_key() -> Option<String> {
    decision_upstream_api_key_from(std::env::var("DECISION_UPSTREAM_API_KEY").ok())
}

fn decision_upstream_api_key_from(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn apply_decision_upstream_auth(
    req: reqwest::RequestBuilder,
    api_key: Option<&str>,
) -> reqwest::RequestBuilder {
    match api_key {
        Some(key) => req.bearer_auth(key),
        None => req,
    }
}

/// Default per-key request budget for `/v1/decision` (requests per minute).
/// Bounds any single tenant key's spend against the operator-held decision
/// upstream account. Override via `DECISION_MAX_RPM` (`0` disables).
pub const DEFAULT_DECISION_MAX_RPM: usize = 60;

const DECISION_RPM_WINDOW: Duration = Duration::from_secs(60);
const MAX_LIMITER_KEYS: usize = 10_000;

fn decision_max_rpm() -> usize {
    std::env::var("DECISION_MAX_RPM")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_DECISION_MAX_RPM)
}

fn decision_rate_allow(
    windows: &mut HashMap<String, Vec<Instant>>,
    key: &str,
    limit: usize,
    now: Instant,
) -> bool {
    if windows.len() >= MAX_LIMITER_KEYS && !windows.contains_key(key) {
        windows.retain(|_, ts| {
            ts.retain(|t| now.saturating_duration_since(*t) < DECISION_RPM_WINDOW);
            !ts.is_empty()
        });
    }
    let entry = windows.entry(key.to_string()).or_default();
    entry.retain(|t| now.saturating_duration_since(*t) < DECISION_RPM_WINDOW);
    if entry.len() >= limit {
        return false;
    }
    entry.push(now);
    true
}

fn decision_limiter() -> &'static Mutex<HashMap<String, Vec<Instant>>> {
    static LIMITER: OnceLock<Mutex<HashMap<String, Vec<Instant>>>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Full upstream URL for a decision request. Pure; host-tested.
pub fn decision_url(base: &str) -> String {
    format!("{}/v1/systemone", base.trim_end_matches('/'))
}

/// Proxy one decision request. Auth and rate limiting already happened in
/// middleware; this handler moves bytes and nothing else.
#[expect(
    clippy::disallowed_types,
    reason = "handler state is the gateway's swappable app state"
)]
pub async fn decision_handler(
    State(_state): State<SwappableAppStateData>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let limit = decision_max_rpm();
    if limit > 0 {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.trim().is_empty());
        let Some(auth_key) = auth else {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"error": "authorization header required"})),
            )
                .into_response();
        };
        let now = Instant::now();
        let allowed = match decision_limiter().lock() {
            Ok(mut guard) => decision_rate_allow(&mut guard, auth_key, limit, now),
            Err(poisoned) => decision_rate_allow(&mut poisoned.into_inner(), auth_key, limit, now),
        };
        if !allowed {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "60")],
                axum::Json(serde_json::json!({"error": "decision rate limit exceeded"})),
            )
                .into_response();
        }
    }
    let url = decision_url(&decision_upstream());
    let req = apply_decision_upstream_auth(
        decision_http_client().post(&url).body(body.to_vec()),
        decision_upstream_api_key().as_deref(),
    );
    let mut req = req;
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        req = req.header(header::CONTENT_TYPE, ct.clone());
    }
    match req.send().await {
        Ok(upstream) => {
            let status =
                StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let bytes = match upstream.bytes().await {
                Ok(b) => b,
                Err(_) => {
                    return (StatusCode::BAD_GATEWAY, "decision upstream read failed")
                        .into_response();
                }
            };
            let mut resp = Response::new(axum::body::Body::from(bytes));
            *resp.status_mut() = status;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            resp
        }
        Err(e) => {
            tracing::warn!(error = %e, "decision upstream unreachable");
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({"error": "decision upstream unavailable"})),
            )
                .into_response()
        }
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
pub fn build_decision_routes() -> Router<SwappableAppStateData> {
    // Route-level body limit (wave-4 finding 3): overrides the gateway-wide
    // 100 MiB `DefaultBodyLimit` for this route only, so oversized bodies are
    // rejected with 413 before the handler (and the upstream) ever run.
    Router::new().route(
        "/v1/decision",
        post(decision_handler).layer(DefaultBodyLimit::max(DECISION_MAX_BODY_BYTES)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_key_decision_window_enforces_limit_and_prunes_expiry() {
        let base = Instant::now();
        let mut map = HashMap::new();
        assert!(decision_rate_allow(&mut map, "k1", 2, base));
        assert!(decision_rate_allow(&mut map, "k1", 2, base + Duration::from_secs(10)));
        assert!(!decision_rate_allow(&mut map, "k1", 2, base + Duration::from_secs(20)));
        assert!(decision_rate_allow(&mut map, "k2", 2, base + Duration::from_secs(20)));
        assert!(decision_rate_allow(&mut map, "k1", 2, base + Duration::from_secs(61)));
    }
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use futures::executor::block_on;
    use googletest::prelude::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    /// Mirrors the production wiring: the 100 MiB global limit from
    /// `build_axum_router` on the outer router, plus the route-level
    /// `DECISION_MAX_BODY_BYTES` limit. The real handler needs
    /// `SwappableAppStateData`, which gateway unit tests cannot construct, so
    /// a stub stands in; the counter proves the handler is never reached when
    /// the body limit rejects the request.
    fn body_limit_app(handler_calls: Arc<AtomicUsize>) -> Router {
        let handler = move |_body: Bytes| {
            let handler_calls = Arc::clone(&handler_calls);
            async move {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        };
        Router::new()
            .route(
                "/v1/decision",
                post(handler).layer(DefaultBodyLimit::max(DECISION_MAX_BODY_BYTES)),
            )
            .layer(DefaultBodyLimit::max(100 * 1024 * 1024))
    }

    fn post_decision(body: Vec<u8>) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/decision")
            .body(Body::from(body))
            .unwrap()
    }

    #[gtest]
    fn oversized_decision_body_is_rejected_with_413() {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = body_limit_app(Arc::clone(&calls));
        let oversized = vec![0u8; 5 * 1024 * 1024];
        let response = block_on(app.oneshot(post_decision(oversized))).unwrap();
        assert_that!(response.status(), eq(StatusCode::PAYLOAD_TOO_LARGE));
        assert_that!(calls.load(Ordering::SeqCst), eq(0), "handler must not run");
    }

    #[gtest]
    fn within_limit_decision_body_reaches_handler() {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = body_limit_app(Arc::clone(&calls));
        let ok_body = vec![0u8; 1024 * 1024];
        let response = block_on(app.oneshot(post_decision(ok_body))).unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
        assert_that!(calls.load(Ordering::SeqCst), eq(1), "handler must run");
    }

    #[test]
    fn decision_client_is_shared_and_timeouts_are_bounded() {
        // Same client across calls (pooled connections). reqwest exposes no
        // getters, so the timeout values are asserted at the constant level;
        // the builder in `decision_http_client` applies both.
        let a = decision_http_client();
        let b = decision_http_client();
        assert!(std::ptr::eq(a, b), "shared client instance");
        assert_eq!(DECISION_CONNECT_TIMEOUT.as_secs(), 5);
        assert_eq!(DECISION_TOTAL_TIMEOUT.as_secs(), 90);
    }

    #[test]
    fn url_is_systemone_under_base() {
        assert_eq!(
            decision_url("http://decision-host:30000"),
            "http://decision-host:30000/v1/systemone"
        );
        assert_eq!(
            decision_url("http://decision-host:30000/"),
            "http://decision-host:30000/v1/systemone"
        );
    }

    #[test]
    fn default_upstream_is_loopback_sglang_port() {
        assert_eq!(DEFAULT_DECISION_UPSTREAM, "http://127.0.0.1:30000");
    }

    #[test]
    fn upstream_api_key_normalization_trims_and_rejects_blank() {
        assert_eq!(decision_upstream_api_key_from(None), None);
        assert_eq!(decision_upstream_api_key_from(Some(String::new())), None);
        assert_eq!(decision_upstream_api_key_from(Some("  \n ".into())), None);
        assert_eq!(
            decision_upstream_api_key_from(Some(" nvapi-abc ".into())),
            Some("nvapi-abc".to_string())
        );
    }

    #[test]
    fn upstream_auth_sets_bearer_only_when_key_present() {
        let client = reqwest::Client::new();
        let with_key = apply_decision_upstream_auth(
            client.post("http://decision-host:30000/v1/systemone"),
            Some("nvapi-test-secret"),
        )
        .build()
        .expect("request builds");
        assert_eq!(
            with_key
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer nvapi-test-secret")
        );

        let without_key = apply_decision_upstream_auth(
            client.post("http://decision-host:30000/v1/systemone"),
            None,
        )
        .build()
        .expect("request builds");
        assert!(
            without_key
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
    }
}

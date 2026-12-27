//! Decision-model proxy route (Regicide fork).
//!
//! `/v1/decision` forwards a System One decision request body to the
//! self-hosted decision server configured via `DECISION_UPSTREAM`, with an
//! optional fallback upstream via `DECISION_FALLBACK_UPSTREAM` for failover
//! on primary transport errors or 5xx responses. Tenant auth and per-key rate
//! limiting come from gateway middleware plus the route's own RPM guard.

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

/// Request-body cap for `/v1/decision`.
pub const DECISION_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// TCP connect timeout for the upstream decision server.
const DECISION_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Total request timeout for a single upstream decision attempt.
const DECISION_TOTAL_TIMEOUT: Duration = Duration::from_secs(90);

/// Default per-key request budget for `/v1/decision` (requests per minute).
/// Override via `DECISION_MAX_RPM` (`0` disables).
pub const DEFAULT_DECISION_MAX_RPM: usize = 60;

const DECISION_RPM_WINDOW: Duration = Duration::from_secs(60);
const MAX_LIMITER_KEYS: usize = 10_000;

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

pub fn decision_upstream() -> String {
    std::env::var("DECISION_UPSTREAM")
        .unwrap_or_else(|_| DEFAULT_DECISION_UPSTREAM.to_string())
        .trim_end_matches('/')
        .to_string()
}

pub fn decision_fallback_upstream() -> Option<String> {
    std::env::var("DECISION_FALLBACK_UPSTREAM")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

pub fn decision_upstream_api_key() -> Option<String> {
    decision_upstream_api_key_from(std::env::var("DECISION_UPSTREAM_API_KEY").ok())
}

fn decision_fallback_api_key() -> Option<String> {
    decision_upstream_api_key_from(std::env::var("DECISION_FALLBACK_API_KEY").ok())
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

pub fn decision_url(base: &str) -> String {
    format!("{}/v1/systemone", base.trim_end_matches('/'))
}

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

pub fn decision_candidate_bases(primary: &str, fallback: Option<String>) -> Vec<String> {
    let mut out = vec![primary.trim_end_matches('/').to_string()];
    let fb_clean = fallback
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty() && s.as_str() != primary.trim_end_matches('/'));
    if let Some(fb) = fb_clean {
        out.push(fb);
    }
    out
}

pub fn should_failover_decision(status: Option<u16>) -> bool {
    match status {
        None => true,
        Some(code) => code >= 500,
    }
}

async fn proxy_decision_via(
    client: &reqwest::Client,
    bases: &[String],
    keys: &[Option<String>],
    content_type: Option<reqwest::header::HeaderValue>,
    body: Bytes,
) -> Response {
    let attempt_timeout = if bases.len() > 1 {
        Duration::from_secs(45)
    } else {
        DECISION_TOTAL_TIMEOUT
    };
    let last_idx = bases.len().saturating_sub(1);
    for (idx, base) in bases.iter().enumerate() {
        let key = keys.get(idx).and_then(|k| k.as_deref());
        let url = decision_url(base);
        let mut req = apply_decision_upstream_auth(client.post(&url).body(body.to_vec()), key)
            .timeout(attempt_timeout);
        if let Some(ct) = &content_type {
            req = req.header(header::CONTENT_TYPE, ct.clone());
        }
        match req.send().await {
            Ok(upstream) => {
                let status_code = upstream.status().as_u16();
                if should_failover_decision(Some(status_code)) && idx < last_idx {
                    tracing::warn!(
                        status = status_code,
                        "decision upstream failed; trying fallback"
                    );
                    continue;
                }
                let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
                match upstream.bytes().await {
                    Ok(bytes) => {
                        let mut resp = Response::new(axum::body::Body::from(bytes));
                        *resp.status_mut() = status;
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("application/json"),
                        );
                        return resp;
                    }
                    Err(e) => {
                        if idx < last_idx {
                            tracing::warn!(error = %e, "decision response body read failed; trying fallback");
                            continue;
                        }
                        return (StatusCode::BAD_GATEWAY, "decision upstream read failed")
                            .into_response();
                    }
                }
            }
            Err(e) => {
                if idx < last_idx {
                    tracing::warn!(error = %e, "decision upstream unreachable; trying fallback");
                    continue;
                }
                tracing::warn!(error = %e, "decision upstream unreachable");
                return (
                    StatusCode::BAD_GATEWAY,
                    axum::Json(serde_json::json!({"error": "decision upstream unavailable"})),
                )
                    .into_response();
            }
        }
    }
    (
        StatusCode::BAD_GATEWAY,
        axum::Json(serde_json::json!({"error": "decision upstream unavailable"})),
    )
        .into_response()
}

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
    let bases = decision_candidate_bases(&decision_upstream(), decision_fallback_upstream());
    let primary_key = decision_upstream_api_key();
    let fallback_key = decision_fallback_api_key().or_else(|| primary_key.clone());
    let keys = vec![primary_key, fallback_key];
    let ct = headers.get(header::CONTENT_TYPE).cloned();
    proxy_decision_via(decision_http_client(), &bases, &keys, ct, body).await
}

#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
pub fn build_decision_routes() -> Router<SwappableAppStateData> {
    Router::new().route(
        "/v1/decision",
        post(decision_handler).layer(DefaultBodyLimit::max(DECISION_MAX_BODY_BYTES)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use futures::executor::block_on;
    use googletest::prelude::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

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

    #[test]
    fn per_key_decision_window_enforces_limit_and_prunes_expiry() {
        let base = Instant::now();
        let mut map = HashMap::new();
        assert!(decision_rate_allow(&mut map, "k1", 2, base));
        assert!(decision_rate_allow(
            &mut map,
            "k1",
            2,
            base + Duration::from_secs(10)
        ));
        assert!(!decision_rate_allow(
            &mut map,
            "k1",
            2,
            base + Duration::from_secs(20)
        ));
        assert!(decision_rate_allow(
            &mut map,
            "k2",
            2,
            base + Duration::from_secs(20)
        ));
        assert!(decision_rate_allow(
            &mut map,
            "k1",
            2,
            base + Duration::from_secs(61)
        ));
    }

    async fn spawn_decision_mock(
        status: StatusCode,
        body: &'static str,
        auth_capture: Arc<std::sync::Mutex<Option<String>>>,
    ) -> String {
        let app = Router::new().route(
            "/v1/systemone",
            post(move |headers: HeaderMap| {
                let auth_capture = Arc::clone(&auth_capture);
                async move {
                    let a = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    *auth_capture.lock().unwrap() = a;
                    (status, body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn failover_triggers_on_5xx_and_unreachable_but_not_on_4xx() {
        let cap_fallback = Arc::new(std::sync::Mutex::new(None));
        let fallback_url = spawn_decision_mock(
            StatusCode::OK,
            r#"{"from":"fallback"}"#,
            cap_fallback.clone(),
        )
        .await;

        let primary_502 = spawn_decision_mock(
            StatusCode::BAD_GATEWAY,
            "bad gw",
            Arc::new(std::sync::Mutex::new(None)),
        )
        .await;
        let bases = decision_candidate_bases(&primary_502, Some(fallback_url.clone()));
        assert_eq!(bases.len(), 2);
        let resp = proxy_decision_via(
            &reqwest::Client::new(),
            &bases,
            &[None, Some("fb-secret".to_string())],
            None,
            Bytes::from(r#"{"state":"x","questions":{"a":{"type":"noul"}}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            cap_fallback.lock().unwrap().as_deref(),
            Some("Bearer fb-secret")
        );

        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let closed_base = format!("http://{closed_addr}");
        let bases2 = decision_candidate_bases(&closed_base, Some(fallback_url.clone()));
        let resp2 = proxy_decision_via(
            &reqwest::Client::new(),
            &bases2,
            &[None, None],
            None,
            Bytes::from("{}"),
        )
        .await;
        assert_eq!(resp2.status(), StatusCode::OK);

        cap_fallback.lock().unwrap().take();
        let primary_400 = spawn_decision_mock(
            StatusCode::BAD_REQUEST,
            "bad req",
            Arc::new(std::sync::Mutex::new(None)),
        )
        .await;
        let bases3 = decision_candidate_bases(&primary_400, Some(fallback_url.clone()));
        let resp3 = proxy_decision_via(
            &reqwest::Client::new(),
            &bases3,
            &[None, None],
            None,
            Bytes::from("{}"),
        )
        .await;
        assert_eq!(resp3.status(), StatusCode::BAD_REQUEST);
        assert!(
            cap_fallback.lock().unwrap().is_none(),
            "fallback must not be called on 4xx"
        );
    }

    #[test]
    fn decision_failover_predicate_and_dedup() {
        assert!(should_failover_decision(None));
        assert!(should_failover_decision(Some(500)));
        assert!(!should_failover_decision(Some(429)));
        assert!(!should_failover_decision(Some(400)));
        assert_eq!(
            decision_candidate_bases("http://a/", Some("http://a".to_string())),
            vec!["http://a".to_string()]
        );
    }
}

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
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
use tensorzero_core::utils::gateway::SwappableAppStateData;

/// Default upstream: the SGLang decision container's published port.
pub const DEFAULT_DECISION_UPSTREAM: &str = "http://127.0.0.1:30000";

/// Upstream base URL from the environment, trailing slashes trimmed.
pub fn decision_upstream() -> String {
    std::env::var("DECISION_UPSTREAM")
        .unwrap_or_else(|_| DEFAULT_DECISION_UPSTREAM.to_string())
        .trim_end_matches('/')
        .to_string()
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
    let url = decision_url(&decision_upstream());
    let client = reqwest::Client::new();
    let mut req = client.post(&url).body(body.to_vec());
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
    Router::new().route("/v1/decision", post(decision_handler))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

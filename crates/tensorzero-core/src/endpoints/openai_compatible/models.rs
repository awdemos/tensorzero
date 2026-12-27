//! OpenAI-compatible model listing (fork).
//!
//! `GET /openai/v1/models` returns the configured model keys so OpenAI
//! clients (and our console's key check) can enumerate what the gateway
//! serves without burning a completion. Unauthenticated callers are still
//! rejected by the gateway's auth middleware like every customer route.

use axum::{Json, extract::State};

use std::sync::Arc;

#[expect(
    clippy::disallowed_types,
    reason = "gateway swappable app state type in handler signature"
)]
use crate::utils::gateway::SwappableAppStateData;

/// Handler for `GET /openai/v1/models`. Purely derived from config; no I/O.
#[expect(
    clippy::disallowed_types,
    reason = "handler state is the gateway's swappable app state"
)]
pub async fn openai_models_handler(
    State(state): State<SwappableAppStateData>,
) -> Json<serde_json::Value> {
    let mut ids: Vec<String> = state
        .config()
        .load()
        .models
        .table
        .keys()
        .map(|k: &Arc<str>| k.to_string())
        .collect();
    ids.sort();
    Json(serde_json::json!({
        "object": "list",
        "data": ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "id": id,
                    "object": "model",
                    "owned_by": "tensorzero",
                })
            })
            .collect::<Vec<_>>(),
    }))
}

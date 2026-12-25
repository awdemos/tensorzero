//! Operator-only HTTP API for tenant API keys.
//!
//! Exposed under `/internal/api_keys` and consumed by the Regicide control
//! plane (`factory-api`) to mint and revoke paired internal `sk-t0-` keys.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{Extensions, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::types::chrono::{DateTime, Utc};
use tensorzero_auth::key::{TensorZeroApiKey, TensorZeroAuthError};
use tensorzero_auth::middleware::AdminAuthorized;
use tensorzero_auth::postgres::{
    create_key, disable_key_idempotent, list_key_info, parse_expires_at,
};
#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
use tensorzero_core::utils::gateway::SwappableAppStateData;

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyHttpRequest {
    pub organization: String,
    pub workspace: String,
    pub description: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Serialize)]
pub struct CreateApiKeyHttpResponse {
    pub public_id: String,
    pub key: String,
    pub organization: String,
    pub workspace: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListApiKeysHttpQuery {
    pub organization: Option<String>,
    pub workspace: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Serialize)]
pub struct DisableApiKeyHttpResponse {
    pub public_id: String,
    pub disabled: bool,
    pub disabled_at: Option<String>,
}

fn validate_create_key(req: &CreateApiKeyHttpRequest) -> Result<(), String> {
    let org = req.organization.trim();
    let ws = req.workspace.trim();
    if org.is_empty() || org.len() > 128 {
        return Err("organization must be 1 to 128 non-whitespace characters".to_owned());
    }
    if ws.is_empty() || ws.len() > 128 {
        return Err("workspace must be 1 to 128 non-whitespace characters".to_owned());
    }
    if req
        .description
        .as_deref()
        .is_some_and(|description| description.len() > 512)
    {
        return Err("description must be at most 512 characters".to_owned());
    }
    Ok(())
}

#[expect(
    clippy::ref_option,
    reason = "callers pass the owned `Option<String>` request-body field directly"
)]
fn parse_future_expiration(expires_at: &Option<String>) -> Result<Option<DateTime<Utc>>, String> {
    let Some(raw) = expires_at.as_deref() else {
        return Ok(None);
    };
    let parsed = parse_expires_at(raw).map_err(|error| format!("invalid expires_at: {error}"))?;
    if parsed <= Utc::now() {
        return Err("expires_at must be in the future".to_owned());
    }
    Ok(Some(parsed))
}

#[expect(
    clippy::result_large_err,
    reason = "the error is the rejection `Response` this helper builds; boxing it would only add an allocation on the rejected path"
)]
fn require_admin(extensions: &Extensions) -> Result<(), Response> {
    if extensions.get::<AdminAuthorized>().is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "operator authorization required" })),
        )
            .into_response());
    }
    Ok(())
}

fn map_key_error_status(error: &TensorZeroAuthError) -> StatusCode {
    match error {
        TensorZeroAuthError::WorkspaceFilterRequiresOrganization => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn public_id_segment(key: &str) -> Option<&str> {
    key.split('-').nth(2).filter(|segment| segment.len() == 12)
}

fn disable_key_response(public_id: &str, disabled_at: Option<DateTime<Utc>>) -> Response {
    match disabled_at {
        Some(timestamp) => (
            StatusCode::OK,
            Json(DisableApiKeyHttpResponse {
                public_id: public_id.to_owned(),
                disabled: true,
                disabled_at: Some(timestamp.to_rfc3339()),
            }),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "API key not found" })),
        )
            .into_response(),
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "router builders are parameterized on SwappableAppStateData by axum's type system"
)]
pub fn build_admin_key_routes() -> Router<SwappableAppStateData> {
    Router::new()
        .route(
            "/internal/api_keys",
            get(list_keys_handler).post(create_key_handler),
        )
        .route(
            "/internal/api_keys/{public_id}/disable",
            post(disable_key_handler),
        )
}

#[expect(
    clippy::disallowed_types,
    reason = "handler state is the gateway's swappable app state"
)]
async fn create_key_handler(
    State(state): State<SwappableAppStateData>,
    extensions: Extensions,
    Json(body): Json<CreateApiKeyHttpRequest>,
) -> Response {
    if let Err(response) = require_admin(&extensions) {
        return response;
    }
    if let Err(message) = validate_create_key(&body) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response();
    }
    let expires_at = match parse_future_expiration(&body.expires_at) {
        Ok(value) => value,
        Err(message) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response();
        }
    };
    let expires_at_rfc3339 = expires_at.map(|dt| dt.to_rfc3339());
    let organization = body.organization.trim().to_owned();
    let workspace = body.workspace.trim().to_owned();
    let postgres_info = state.postgres_connection_info();
    let Some(pool) = postgres_info.get_pool() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Postgres connection is not configured on the gateway" })),
        )
            .into_response();
    };
    match create_key(
        &organization,
        &workspace,
        body.description.as_deref(),
        expires_at,
        pool,
    )
    .await
    {
        Ok(secret_key) => {
            let key_plaintext = secret_key.expose_secret().to_owned();
            let public_id = match TensorZeroApiKey::parse(&key_plaintext) {
                Ok(parsed) => parsed.public_id,
                Err(error) => {
                    tracing::error!(error = %error, "created API key failed to parse");
                    if let Some(orphan_public_id) = public_id_segment(&key_plaintext) {
                        let _ = disable_key_idempotent(orphan_public_id, pool).await;
                    }
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "created key failed validation" })),
                    )
                        .into_response();
                }
            };
            (
                StatusCode::CREATED,
                Json(CreateApiKeyHttpResponse {
                    public_id,
                    key: key_plaintext,
                    organization,
                    workspace,
                    expires_at: expires_at_rfc3339,
                }),
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "create_key failed via operator HTTP API");
            (
                map_key_error_status(&error),
                Json(json!({ "error": "failed to create API key" })),
            )
                .into_response()
        }
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "handler state is the gateway's swappable app state"
)]
async fn list_keys_handler(
    State(state): State<SwappableAppStateData>,
    extensions: Extensions,
    Query(query): Query<ListApiKeysHttpQuery>,
) -> Response {
    if let Err(response) = require_admin(&extensions) {
        return response;
    }
    if query.workspace.is_some() && query.organization.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "workspace filter requires organization filter" })),
        )
            .into_response();
    }
    let limit = Some(query.limit.unwrap_or(100).min(100));
    let postgres_info = state.postgres_connection_info();
    let Some(pool) = postgres_info.get_pool() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Postgres connection is not configured on the gateway" })),
        )
            .into_response();
    };
    match list_key_info(
        query.organization,
        query.workspace,
        limit,
        query.offset,
        pool,
    )
    .await
    {
        Ok(keys) => (StatusCode::OK, Json(keys)).into_response(),
        Err(error) => {
            let status = map_key_error_status(&error);
            tracing::warn!(error = %error, "list_key_info failed via operator HTTP API");
            (status, Json(json!({ "error": "failed to list API keys" }))).into_response()
        }
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "handler state is the gateway's swappable app state"
)]
async fn disable_key_handler(
    State(state): State<SwappableAppStateData>,
    Path(public_id): Path<String>,
    extensions: Extensions,
) -> Response {
    if let Err(response) = require_admin(&extensions) {
        return response;
    }
    let postgres_info = state.postgres_connection_info();
    let Some(pool) = postgres_info.get_pool() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Postgres connection is not configured on the gateway" })),
        )
            .into_response();
    };
    match disable_key_idempotent(&public_id, pool).await {
        Ok(disabled_at) => disable_key_response(&public_id, disabled_at),
        Err(error) => {
            tracing::warn!(error = %error, "disable_key_idempotent failed via operator HTTP API");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "failed to disable API key" })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Method, Request, header},
        middleware,
        routing::post,
    };
    use futures::executor::block_on;
    use googletest::prelude::*;
    use http_body_util::BodyExt as _;
    use secrecy::SecretString;
    use tensorzero_auth::middleware::{
        AdminAuthMiddlewareState, AdminAuthMiddlewareStateInner, admin_auth_middleware,
    };
    use tower::ServiceExt;

    fn sample_create_request(org: &str, ws: &str) -> CreateApiKeyHttpRequest {
        CreateApiKeyHttpRequest {
            organization: org.to_owned(),
            workspace: ws.to_owned(),
            description: None,
            expires_at: None,
        }
    }

    #[gtest]
    fn validate_create_key_requires_non_empty_bounded_fields() {
        expect_that!(
            validate_create_key(&sample_create_request("acme", "prod")).is_ok(),
            eq(true)
        );
        expect_that!(
            validate_create_key(&sample_create_request("   ", "prod")).is_err(),
            eq(true)
        );
        expect_that!(
            validate_create_key(&sample_create_request("acme", "")).is_err(),
            eq(true)
        );
        let long_org = "x".repeat(129);
        expect_that!(
            validate_create_key(&sample_create_request(&long_org, "prod")).is_err(),
            eq(true)
        );
    }

    #[gtest]
    fn parse_future_expiration_handles_none_invalid_and_past_dates() {
        expect_that!(parse_future_expiration(&None).is_ok(), eq(true));
        let bad = Some("not-a-date".to_owned());
        expect_that!(parse_future_expiration(&bad).is_err(), eq(true));
        let past = Some("2020-01-01T00:00:00Z".to_owned());
        expect_that!(parse_future_expiration(&past).is_err(), eq(true));
        let future = Some("2999-01-01T00:00:00Z".to_owned());
        expect_that!(parse_future_expiration(&future).is_ok(), eq(true));
        let offset = Some("2999-01-01T02:00:00+02:00".to_owned());
        let parsed = parse_future_expiration(&offset)
            .expect("offset parses")
            .expect("some timestamp");
        expect_that!(
            parsed.to_rfc3339().starts_with("2999-01-01T00:00:00"),
            eq(true)
        );
    }

    #[gtest]
    fn public_id_segment_extracts_twelve_char_id_or_none() {
        expect_that!(
            public_id_segment("sk-t0-abcdefgh1234-012345678901234567890123456789012345678901"),
            eq(Some("abcdefgh1234"))
        );
        expect_that!(public_id_segment("short").is_none(), eq(true));
        expect_that!(public_id_segment("sk-t0-tooshort-x").is_none(), eq(true));
    }

    #[gtest]
    fn require_admin_rejects_missing_admin_authorized_extension() {
        let missing = Extensions::new();
        let rejected = require_admin(&missing);
        expect_that!(rejected.is_err(), eq(true));

        let mut present = Extensions::new();
        present.insert(AdminAuthorized);
        expect_that!(require_admin(&present).is_ok(), eq(true));
    }

    #[gtest]
    fn map_key_error_status_maps_workspace_filter_error_to_400() {
        expect_that!(
            map_key_error_status(&TensorZeroAuthError::WorkspaceFilterRequiresOrganization),
            eq(StatusCode::BAD_REQUEST)
        );
    }

    #[gtest]
    fn disable_key_response_maps_some_to_200_and_none_to_404() {
        block_on(async {
            let ts = parse_expires_at("2026-12-25T12:00:00Z").expect("valid RFC3339 timestamp");
            let found = disable_key_response("abc123def456", Some(ts));
            expect_that!(found.status(), eq(StatusCode::OK));
            let body_bytes = found
                .into_body()
                .collect()
                .await
                .expect("response body collects")
                .to_bytes();
            let text = String::from_utf8(body_bytes.to_vec()).expect("UTF-8 body");
            let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid JSON body");
            expect_that!(parsed["disabled"] == serde_json::json!(true), eq(true));
            expect_that!(parsed["disabled_at"].is_string(), eq(true));

            let missing = disable_key_response("abc123def456", None);
            expect_that!(missing.status(), eq(StatusCode::NOT_FOUND));
        });
    }

    #[gtest]
    fn internal_api_key_routes_are_gated_by_operator_token_middleware() {
        block_on(async {
            async fn ok_stub() -> StatusCode {
                StatusCode::OK
            }
            let inner_router = Router::new()
                .route("/internal/api_keys", post(ok_stub))
                .route("/internal/api_keys/{public_id}/disable", post(ok_stub));
            // axum 0.8 rejects nesting at the root, so the middleware is layered
            // directly on the router that registers the routes (as in the
            // tensorzero-auth middleware tests, `MatchedPath` is available there).
            let admin_router = inner_router.layer(middleware::from_fn_with_state(
                AdminAuthMiddlewareState::new(AdminAuthMiddlewareStateInner {
                    admin_token: Some(SecretString::from("operator-secret")),
                    base_path: None,
                    protected_prefixes: &["/internal"],
                }),
                admin_auth_middleware,
            ));

            let paths = [
                "/internal/api_keys",
                "/internal/api_keys/abc123def456/disable",
            ];
            for path in paths {
                let no_auth = Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds");
                let resp = admin_router
                    .clone()
                    .oneshot(no_auth)
                    .await
                    .expect("router responds");
                expect_that!(resp.status(), eq(StatusCode::FORBIDDEN));

                let tenant_key = Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(
                        header::AUTHORIZATION,
                        "Bearer sk-t0-abcdefghijkl-01234567890123456789012345678901234567",
                    )
                    .body(Body::empty())
                    .expect("request builds");
                let resp = admin_router
                    .clone()
                    .oneshot(tenant_key)
                    .await
                    .expect("router responds");
                expect_that!(resp.status(), eq(StatusCode::FORBIDDEN));

                let operator = Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(header::AUTHORIZATION, "Bearer operator-secret")
                    .body(Body::empty())
                    .expect("request builds");
                let resp = admin_router
                    .clone()
                    .oneshot(operator)
                    .await
                    .expect("router responds");
                expect_that!(resp.status(), eq(StatusCode::OK));
            }
        });
    }
}

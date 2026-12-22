//! Operator gate for destructive dataset operations.
//!
//! Adversarial review M2 (ABUSE): the dataset mutation routes
//! (`DELETE /v1/datasets/{name}`, `PATCH .../datapoints`,
//! `PATCH .../datapoints/metadata`) carry no ownership information — dataset
//! rows have no organization column — so any authenticated tenant could
//! delete or mutate any dataset by name. Until datasets carry an ownership
//! column, destructive dataset operations are restricted to the operator
//! token (`TENSORZERO_ADMIN_TOKEN`, see `tensorzero_auth::middleware`):
//!
//! - Requests marked [`AdminAuthorized`] (valid operator token) pass through.
//! - Requests carrying a tenant API key are rejected with 403 on
//!   `DELETE`/`PATCH` dataset routes.
//! - Requests with neither extension (gateway running without auth,
//!   single-tenant mode) pass through unchanged.
//!
//! Non-destructive dataset routes (`POST` create/list/get datapoints) remain
//! available to tenant keys; note that dataset *contents* are not yet
//! tenant-scoped on those routes either.
//!
//! This middleware is applied as a layer on the dataset router only
//! (see `routes::external::build_datasets_routes`), so it never sees
//! non-dataset routes.

use axum::{
    Json,
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tensorzero_auth::middleware::{AdminAuthorized, RequestApiKeyExtension};

const DATASET_MUTATION_FORBIDDEN_MESSAGE: &str =
    "Dataset deletion and modification require the operator token";

/// Gates destructive (`DELETE`/`PATCH`) dataset routes to the operator token.
/// See the module docs for the policy.
#[axum::debug_middleware]
pub async fn dataset_auth_middleware(request: axum::extract::Request, next: Next) -> Response {
    // Operator token: allowed to mutate any dataset.
    if request.extensions().get::<AdminAuthorized>().is_some() {
        return next.run(request).await;
    }
    // Tenant API key: destructive dataset mutations are operator-only.
    let is_destructive = matches!(*request.method(), Method::DELETE | Method::PATCH);
    if is_destructive
        && request
            .extensions()
            .get::<RequestApiKeyExtension>()
            .is_some()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": DATASET_MUTATION_FORBIDDEN_MESSAGE })),
        )
            .into_response();
    }
    // No tenant key: the gateway runs without auth (single-tenant mode), or
    // the route is not tenant-relevant; nothing to gate.
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, extract::Request, middleware};
    use futures::executor::block_on;
    use googletest::prelude::*;
    use secrecy::SecretString;
    use std::sync::Arc as StdArc;
    use tensorzero_auth::{key::TensorZeroApiKey, postgres::KeyInfo};
    use tower::ServiceExt;

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    fn dataset_router() -> Router {
        Router::new()
            .route(
                "/v1/datasets/{dataset_name}",
                axum::routing::delete(ok_handler),
            )
            .route(
                "/v1/datasets/{dataset_name}/datapoints",
                axum::routing::post(ok_handler).patch(ok_handler),
            )
            .layer(middleware::from_fn(dataset_auth_middleware))
    }

    fn tenant_key_request(method: Method, uri: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(RequestApiKeyExtension {
            api_key: StdArc::new(TensorZeroApiKey {
                public_id: "key-public-id".to_string(),
                hashed_long_key: SecretString::from("hashed".to_string()),
            }),
            key_info: KeyInfo {
                public_id: "key-public-id".to_string(),
                organization: "org".to_string(),
                workspace: "ws".to_string(),
                description: None,
                created_at: sqlx::types::chrono::Utc::now(),
                disabled_at: None,
                expires_at: None,
            },
        });
        request
    }

    fn operator_request(method: Method, uri: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(AdminAuthorized);
        request
    }

    fn plain_request(method: Method, uri: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    async fn response_body(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[gtest]
    fn tenant_key_cannot_delete_datasets() {
        let app = dataset_router();
        let response = block_on(app.oneshot(tenant_key_request(
            Method::DELETE,
            "/v1/datasets/some_dataset",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        let body = block_on(response_body(response));
        assert_that!(
            body,
            contains_substring(DATASET_MUTATION_FORBIDDEN_MESSAGE.to_string())
        );
    }

    #[gtest]
    fn tenant_key_cannot_patch_datapoints() {
        let app = dataset_router();
        let response = block_on(app.oneshot(tenant_key_request(
            Method::PATCH,
            "/v1/datasets/some_dataset/datapoints",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
    }

    #[gtest]
    fn tenant_key_may_still_create_and_read_datapoints() {
        // Non-destructive dataset routes stay open to tenant keys (M2 scope:
        // delete/patch only).
        let app = dataset_router();
        let response = block_on(app.oneshot(tenant_key_request(
            Method::POST,
            "/v1/datasets/some_dataset/datapoints",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn operator_token_may_mutate_datasets() {
        let app = dataset_router();
        let response = block_on(app.clone().oneshot(operator_request(
            Method::DELETE,
            "/v1/datasets/some_dataset",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
        let response = block_on(app.oneshot(operator_request(
            Method::PATCH,
            "/v1/datasets/some_dataset/datapoints",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn unauthenticated_mode_is_not_gated() {
        // No extensions at all: the gateway runs without auth
        // (single-tenant mode); dataset mutations keep working.
        let app = dataset_router();
        let response =
            block_on(app.oneshot(plain_request(Method::DELETE, "/v1/datasets/some_dataset")))
                .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }
}

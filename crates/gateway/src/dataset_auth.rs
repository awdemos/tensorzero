//! Operator gate for the dataset surface.
//!
//! Adversarial review M2 + wave-5 open item: dataset rows carry no
//! ownership column — no organization field exists — so ANY tenant-keyed
//! dataset route leaks cross-tenant: reads expose other tenants' datapoints,
//! and `POST` create on an existing name overwrites it. Until datasets carry
//! an ownership column, the entire dataset surface is operator-only
//! (`TENSORZERO_ADMIN_TOKEN`, see `tensorzero_auth::middleware`):
//!
//! - Requests marked [`AdminAuthorized`] (valid operator token) pass through.
//! - Requests carrying a tenant API key are rejected with 403 on every
//!   dataset route.
//! - Requests with neither extension (gateway running without auth,
//!   single-tenant mode) pass through unchanged.
//!
//! The product surface for customers is chat completions and embeddings;
//! datasets/evals are operator tooling. If a per-tenant dataset feature ever
//! ships, add an ownership column first and revisit this gate.
//!
//! The same gate protects the other operator-only surfaces: the
//! optimization/gepa workflow routes, the workflow-evaluation run routes,
//! and `/metrics` (see `routes::external`). They are gated via
//! [`operator_gate_middleware`] with the corresponding [`OperatorGate`]
//! constant, so each surface reports its own rejection message while the
//! policy stays identical.

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tensorzero_auth::middleware::{AdminAuthorized, RequestApiKeyExtension};

const DATASET_FORBIDDEN_MESSAGE: &str =
    "The dataset surface is operator-only; tenant keys are rejected";

/// Identifies an operator-only surface for [`operator_gate_middleware`].
///
/// The policy is the same for every surface (see the module docs); the
/// gate only selects the rejection message.
#[derive(Debug, Clone, Copy)]
pub struct OperatorGate {
    /// Message returned (with HTTP 403) when a tenant key hits this surface.
    pub forbidden_message: &'static str,
}

impl OperatorGate {
    pub const DATASETS: Self = Self {
        forbidden_message: DATASET_FORBIDDEN_MESSAGE,
    };
    pub const OPTIMIZATION: Self = Self {
        forbidden_message: "The optimization surface is operator-only; tenant keys are rejected",
    };
    pub const EVALUATIONS: Self = Self {
        forbidden_message: "The evaluation surface is operator-only; tenant keys are rejected",
    };
    pub const METRICS: Self = Self {
        forbidden_message: "The metrics surface is operator-only; tenant keys are rejected",
    };
    pub const STATUS: Self = Self {
        forbidden_message: "The status surface is operator-only; tenant keys are rejected",
    };
}

/// Gates the entire dataset surface to the operator token.
/// See the module docs for the policy.
#[axum::debug_middleware]
pub async fn dataset_auth_middleware(request: axum::extract::Request, next: Next) -> Response {
    enforce_operator_only(&OperatorGate::DATASETS, request, next).await
}

/// Generic operator gate for any operator-only surface. Applied as a layer
/// with `middleware::from_fn_with_state(OperatorGate::OPTIMIZATION, ...)`.
#[axum::debug_middleware]
pub async fn operator_gate_middleware(
    State(gate): State<OperatorGate>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_operator_only(&gate, request, next).await
}

async fn enforce_operator_only(
    gate: &OperatorGate,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    // Operator token: allowed to use the operator-only surface.
    if request.extensions().get::<AdminAuthorized>().is_some() {
        return next.run(request).await;
    }
    // Tenant API key: operator-only surfaces reject tenant keys (no
    // ownership column exists on these rows, so any tenant access is
    // cross-tenant).
    if request
        .extensions()
        .get::<RequestApiKeyExtension>()
        .is_some()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": gate.forbidden_message })),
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
    use axum::{Router, body::Body, extract::Request, http::Method, middleware};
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
            contains_substring(DATASET_FORBIDDEN_MESSAGE.to_string())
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
    fn tenant_key_cannot_create_or_read_datapoints() {
        // Wave-5 decision: the dataset surface is operator-only (no
        // ownership column => any tenant access is cross-tenant).
        let app = dataset_router();
        let response = block_on(app.oneshot(tenant_key_request(
            Method::POST,
            "/v1/datasets/some_dataset/datapoints",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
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

    // ---- Generic operator gate (optimization / evaluation / metrics) ----

    /// Mirrors the real wiring in `routes::external`: each operator-only
    /// surface is layered with `operator_gate_middleware` and its
    /// `OperatorGate` constant. (The real builders return
    /// `Router<SwappableAppStateData>`, which cannot be oneshot'd without
    /// gateway state, so the stub handlers stand in for them.)
    fn gated_surface_router() -> Router {
        Router::new()
            .route(
                "/experimental_optimization_workflow",
                axum::routing::post(ok_handler),
            )
            .route(
                "/experimental_optimization/{job_handle}",
                axum::routing::get(ok_handler),
            )
            .route("/v1/optimization/gepa", axum::routing::post(ok_handler))
            .route(
                "/v1/optimization/gepa/{task_id}",
                axum::routing::get(ok_handler),
            )
            .route("/workflow_evaluation_run", axum::routing::post(ok_handler))
            .route(
                "/workflow_evaluation_run/{run_id}/episode",
                axum::routing::post(ok_handler),
            )
            .layer(middleware::from_fn_with_state(
                OperatorGate::OPTIMIZATION,
                operator_gate_middleware,
            ))
            .merge(
                Router::new()
                    .route("/metrics", axum::routing::get(ok_handler))
                    .layer(middleware::from_fn_with_state(
                        OperatorGate::METRICS,
                        operator_gate_middleware,
                    )),
            )
            // Inference routes: deliberately NOT gated.
            .route(
                "/openai/v1/chat/completions",
                axum::routing::post(ok_handler),
            )
    }

    #[gtest]
    fn tenant_key_is_rejected_on_operator_surfaces() {
        let app = gated_surface_router();
        let gated_requests = [
            (Method::POST, "/experimental_optimization_workflow"),
            (Method::GET, "/experimental_optimization/some_job"),
            (Method::POST, "/v1/optimization/gepa"),
            (Method::GET, "/v1/optimization/gepa/some_task"),
            (Method::POST, "/workflow_evaluation_run"),
            (Method::POST, "/workflow_evaluation_run/some_run/episode"),
            (Method::GET, "/metrics"),
        ];
        for (method, uri) in gated_requests {
            let response = block_on(app.clone().oneshot(tenant_key_request(method, uri))).unwrap();
            assert_that!(
                response.status(),
                eq(StatusCode::FORBIDDEN),
                "tenant key on {uri}"
            );
            let body = block_on(response_body(response));
            assert_that!(
                body,
                contains_substring("operator-only".to_string()),
                "rejection message on {uri}"
            );
        }
    }

    #[gtest]
    fn operator_token_passes_operator_surfaces() {
        let app = gated_surface_router();
        let response = block_on(
            app.clone()
                .oneshot(operator_request(Method::GET, "/metrics")),
        )
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
        let response = block_on(app.oneshot(operator_request(
            Method::POST,
            "/experimental_optimization_workflow",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn unauthenticated_mode_passes_operator_surfaces() {
        // Single-tenant mode (no auth middleware ran): passes through, same
        // as datasets.
        let app = gated_surface_router();
        let response = block_on(app.oneshot(plain_request(Method::GET, "/metrics"))).unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn inference_routes_are_not_operator_gated() {
        // The gate is a per-surface layer: inference routes carry no gate,
        // so a tenant-keyed request reaches the handler untouched.
        let app = gated_surface_router();
        let response = block_on(app.oneshot(tenant_key_request(
            Method::POST,
            "/openai/v1/chat/completions",
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn metrics_surface_message_names_metrics() {
        let app = gated_surface_router();
        let response = block_on(app.oneshot(tenant_key_request(Method::GET, "/metrics"))).unwrap();
        let body = block_on(response_body(response));
        assert_that!(
            body,
            contains_substring(OperatorGate::METRICS.forbidden_message.to_string())
        );
    }
}

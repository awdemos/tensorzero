//! Router construction and middleware for the TensorZero Gateway.
//!
//! This module builds the final Axum router with all layers (auth, tracing, metrics)
//! and defines authentication and version header middlewares.

use crate::rate_limit::{
    PerKeyRateLimiter, RATE_LIMIT_RPM_ENV, RateLimitMiddlewareState, RateLimitMiddlewareStateInner,
    parse_rate_limit_rpm, rate_limit_middleware,
};
use crate::routes::build_api_routes;
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use http_body_util::{BodyStream, StreamBody};
use metrics_exporter_prometheus::PrometheusHandle;
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;
use tensorzero_auth::middleware::{
    AdminAuthMiddlewareState, AdminAuthMiddlewareStateInner, TensorzeroAuthMiddlewareStateInner,
};
use tensorzero_core::observability::TracerWrapper;
use tensorzero_core::observability::request_logging::InFlightRequestsData;
#[expect(
    clippy::disallowed_types,
    reason = "gateway router construction holds SwappableAppStateData as root axum state"
)]
use tensorzero_core::{endpoints, utils::gateway::SwappableAppStateData};
use tensorzero_core::{
    endpoints::TensorzeroAuthMiddlewareState,
    error::{Error, ErrorDetails},
};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tower_http::decompression::RequestDecompressionLayer;
use tracing::Instrument;

/// Builds the final Axum router for the gateway,
/// which can be passed to `axum::serve` to start the server.
#[expect(
    clippy::disallowed_types,
    reason = "router construction receives SwappableAppStateData from GatewayHandle"
)]
pub async fn build_axum_router(
    base_path: &str,
    otel_tracer: Option<Arc<TracerWrapper>>,
    app_state: SwappableAppStateData,
    metrics_handle: PrometheusHandle,
    shutdown_token: CancellationToken,
) -> Result<(Router, InFlightRequestsData), Error> {
    let api_routes = build_api_routes(otel_tracer, metrics_handle);
    // The path was just `/` (or multiple slashes)
    let mut router = if base_path.is_empty() {
        Router::new().merge(api_routes)
    } else {
        Router::new().nest(base_path, api_routes)
    };

    // Serve the MCP endpoint on the same port, respecting `base_path`.
    let mcp_router = tensorzero_mcp::build_mcp_router(Arc::new(app_state.clone()), shutdown_token)
        .await
        .map_err(|e| Error::new(ErrorDetails::InternalError { message: e }))?;
    let mcp_path = if base_path.is_empty() {
        "/mcp".to_string()
    } else {
        format!("{base_path}/mcp")
    };
    router = router
        .nest_service(&mcp_path, mcp_router)
        .fallback(endpoints::fallback::handle_404);

    let config = app_state.config().load();
    if config.gateway.auth.enabled {
        // Per-API-key rate limiting on customer routes (adversarial review
        // F3). This layer is applied *before* the tenant auth layer below, so
        // it runs *inside* it: only requests that already passed API-key auth
        // carry the extension this middleware keys on.
        let rate_limit_rpm =
            parse_rate_limit_rpm(std::env::var(RATE_LIMIT_RPM_ENV).ok().as_deref())
                .map_err(|message| Error::new(ErrorDetails::Config { message }))?;
        router = router.layer(middleware::from_fn_with_state(
            RateLimitMiddlewareState::new(RateLimitMiddlewareStateInner {
                limiter: PerKeyRateLimiter::new(rate_limit_rpm),
                base_path: (!base_path.is_empty()).then(|| base_path.to_string()),
            }),
            rate_limit_middleware,
        ));

        let state = TensorzeroAuthMiddlewareState::new(TensorzeroAuthMiddlewareStateInner {
            unauthenticated_routes: UNAUTHENTICATED_ROUTES,
            auth_cache: app_state.auth_cache.clone(),
            pool: app_state.postgres_connection_info().get_pool().cloned(),
            error_json: config.gateway.unstable_error_json,
            base_path: (!base_path.is_empty()).then(|| base_path.to_string()),
            // The standalone gateway always reads the API key from the `Authorization`
            // header. Other consumers of `tensorzero-auth` may set this to a different
            // header name.
            auth_header: None,
        });
        router = router.layer(middleware::from_fn_with_state(
            state,
            tensorzero_auth::middleware::tensorzero_auth_middleware,
        ));
    }

    // Operator gate for `/internal` and `/mcp` routes (adversarial review
    // F2). This layer is applied *after* the tenant auth layer, so it runs
    // *before* it: the operator token is never validated as a tenant API
    // key, and tenant API keys get a 403 on `/internal` before any admin
    // handler (or the tenant-key database lookup) runs. Fails closed when
    // `TENSORZERO_ADMIN_TOKEN` is unset: `/internal` is then disabled
    // entirely, with no open fallback.
    //
    // The gate is installed unconditionally, *outside* the
    // `config.gateway.auth.enabled` branch: disabling tenant auth must never
    // expose the operator-only routes (config hazard, wave-4 finding 1).
    // With `auth.enabled = false` the tenant auth layer is absent, so
    // operator routes still require the operator token (403 without it) and
    // never fall through to tenant auth.
    let admin_token = read_admin_token();
    if admin_token.is_none() {
        tracing::warn!("`{ADMIN_TOKEN_ENV}` is not set: all /internal routes are disabled (403).");
    }
    let router = with_operator_gate(router, base_path, admin_token);

    let in_flight_requests_data =
        tensorzero_core::observability::request_logging::InFlightRequestsData::new();
    // Everything added from this point onwards does *NOT* have authentication applied - that is,
    // it wraps the authentication middleware
    // increase the default body limit from 2MB to 100MB
    let final_router = router
        .layer(axum::middleware::from_fn(add_version_header))
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024))
        // Accept encoded requests and transparently decompress them.
        // Supported encodings: gzip, br, zstd.
        .layer(RequestDecompressionLayer::new())
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            possibly_prevent_request_cancellation,
        ))
        // This should always be the very last layer in the stack, so that we start counting as soon as we begin processing a request
        .layer(axum::middleware::from_fn_with_state(
            in_flight_requests_data.clone(),
            tensorzero_core::observability::request_logging::request_logging_middleware,
        ))
        .with_state(app_state.clone());
    Ok((final_router, in_flight_requests_data))
}

/// Routes that should not require authentication
/// We apply authentication to all routes *except* these ones, to make it difficult
/// to accidentally skip running authentication on a route, especially if we later refactor
/// how we build up our router.
// `/status` is omitted: tenant auth runs on it, and the route-level operator
/// gate rejects tenant keys so only the operator token reaches `/status`.
const UNAUTHENTICATED_ROUTES: &[&str] = &["/health", "/internal/autopilot/status"];

/// Environment variable holding the operator token required by the routes in
/// [`ADMIN_PROTECTED_PREFIXES`]. Tenant API keys are never accepted there.
const ADMIN_TOKEN_ENV: &str = "TENSORZERO_ADMIN_TOKEN";

/// Route prefixes (relative to the base path) that only the operator token can
/// reach. Note this includes `/internal/autopilot/status` (listed in
/// [`UNAUTHENTICATED_ROUTES`]): the admin gate fails closed ahead of tenant
/// auth, so an unset token closes all of `/internal`, no exceptions.
/// `/mcp` is operator-only too (wave-5 decision): the MCP surface is
/// operator tooling, undocumented for customers, and carries no tenant
/// scoping of its own.
const ADMIN_PROTECTED_PREFIXES: &[&str] = &["/internal", "/mcp"];

/// Reads the operator token from the environment. Unset or blank yields
/// `None`, which makes the admin gate reject every protected route
/// (fail-closed; there is no open fallback).
fn read_admin_token() -> Option<SecretString> {
    std::env::var(ADMIN_TOKEN_ENV)
        .ok()
        .map(SecretString::from)
        .filter(|token| !token.expose_secret().trim().is_empty())
}

/// Installs the operator gate (`admin_auth_middleware`) on the router.
///
/// Extracted from [`build_axum_router`] so it can be unit-tested directly:
/// the gate is applied unconditionally, independent of
/// `config.gateway.auth.enabled`.
fn with_operator_gate<S>(
    router: Router<S>,
    base_path: &str,
    admin_token: Option<SecretString>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn_with_state(
        AdminAuthMiddlewareState::new(AdminAuthMiddlewareStateInner {
            admin_token,
            base_path: (!base_path.is_empty()).then(|| base_path.to_string()),
            protected_prefixes: ADMIN_PROTECTED_PREFIXES,
        }),
        tensorzero_auth::middleware::admin_auth_middleware,
    ))
}

/// This middleware spawns all non-'safe' (e.g. non GET/HEAD/OPTIONS) requests on a new tokio task,
/// and awaits the task completion. This prevents the handler future from getting dropped if
/// the client closes the connection early.
///
/// This ensures that POST requests (e.g. POST /inference) continue to run even if the client closes the connection early.
/// so that we perform all of our desired side effects (writing to the database, handling rate limiting, etc.)
///
/// Note that it's inherently impossible to guarantee that we *start* processing a request,
/// since the client might close the connection before sending the complete HTTP request
/// (e.g. it doesn't write all of the headers or body).
/// We guarantee that if we *start* processing a request, we will run our handler/stream logic to completion,
/// including all our side effects (writing to the database, handling rate limiting, etc.).
#[expect(
    clippy::disallowed_types,
    reason = "middleware needs SwappableAppStateData directly to access shutdown_token before FromRef resolves"
)]
async fn possibly_prevent_request_cancellation(
    State(state): State<SwappableAppStateData>,
    request: Request,
    next: Next,
) -> Response {
    if request.method().is_safe() {
        return next.run(request).await;
    }

    let deferred_tasks = state.deferred_tasks.clone();

    // Capture the current tracing span so that the spawned task inherits the span context.
    // This is critical for the `OverheadTimingLayer`, which relies on span parent-child
    // relationships to detect external spans and subtract their time from the overhead metric.
    let span = tracing::Span::current();
    let task = async move {
        let resp = next.run(request).await;
        let (parts, body) = resp.into_parts();
        let mut stream = BodyStream::new(body);
        // We spawn a separate tokio task to drive the stream to completion
        // To match the behavior of the original stream, we only buffer a single frame
        // (meaning that the `send` call will suspend until axum processes the previous frame from the `StreamBody`
        // on the other end).
        // This ensures that the stream will always be driven to completion, even if the client closes the connection early.
        let (send, recv) = tokio::sync::mpsc::channel(1);
        let inner_span = tracing::Span::current();
        deferred_tasks.spawn(
            async move {
                while let Some(chunk) = stream.next().await {
                    // We deliberately ignore errors here - even if the receiver is dropped
                    // (due to the client closing the connection early), we still want to
                    // drive the original stream to completion, which will finish executing
                    // all of the tensorzero stream logic (e.g. writing the collected chunks
                    // to the database, handling rate limiting, etc.)
                    let _ = send.send(chunk).await;
                }
            }
            .instrument(inner_span),
        );
        let spawned_stream = axum::body::Body::new(StreamBody::new(ReceiverStream::new(recv)));
        Response::from_parts(parts, spawned_stream)
    }
    .instrument(span);
    // Our 'task' includes the call to 'next.run(request)', which ensures that the request handler
    // will still be executed to completion, even if the client closes the connection early.
    // The 'task' future includes additional handling for streaming responses
    match state.deferred_tasks.spawn(task).await {
        Ok(resp) => resp,
        Err(e) => Error::new(ErrorDetails::InternalError {
            message: format!("Failed to join task in possibly_prevent_request_cancellation: {e:?}"),
        })
        .into_response(),
    }
}

async fn add_version_header(request: Request, next: Next) -> Response {
    #[cfg_attr(not(feature = "e2e_tests"), expect(unused_mut))]
    let mut version = axum::http::HeaderValue::from_static(endpoints::status::TENSORZERO_VERSION);

    #[cfg(feature = "e2e_tests")]
    {
        if request
            .headers()
            .contains_key("x-tensorzero-e2e-version-remove")
        {
            tracing::info!("Removing version header due to e2e header");
            return next.run(request).await;
        }
        if let Some(header_version) = request.headers().get("x-tensorzero-e2e-version-override") {
            tracing::info!("Overriding version header with e2e header: {header_version:?}");
            version = header_version.clone();
        }
    }

    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("x-tensorzero-gateway-version", version);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::post};
    use futures::executor::block_on;
    use googletest::prelude::*;
    use http::StatusCode;
    use tower::ServiceExt;

    /// A syntactically valid tenant API key; it must be rejected on
    /// operator routes exactly like any other non-operator credential.
    const TENANT_KEY: &str = "sk-t0-abcd1234efgh-llllllllllllllllllllllllllllllllllllllllllll";

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    fn gated_app(admin_token: Option<&str>) -> Router {
        with_operator_gate(
            Router::new()
                .route("/internal/api_keys", post(ok_handler))
                .route(
                    "/openai/v1/chat/completions",
                    axum::routing::get(ok_handler),
                ),
            "",
            admin_token.map(|token| SecretString::from(token.to_string())),
        )
    }

    fn request(method: http::Method, uri: &str, bearer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    #[gtest]
    fn operator_gate_is_installed_and_enforced() {
        // `build_axum_router` installs this gate unconditionally, so it
        // behaves identically whether or not `config.gateway.auth.enabled`
        // is true (wave-4 finding 1). The tenant auth layer is a separate
        // layer; with it absent, an unauthenticated POST to an operator
        // route must still be rejected by the gate with 403.
        let app = gated_app(Some("operator-secret"));
        for bearer in [None, Some("not-the-token"), Some(TENANT_KEY)] {
            let response = block_on(app.clone().oneshot(request(
                http::Method::POST,
                "/internal/api_keys",
                bearer,
            )))
            .unwrap();
            assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        }
        // The operator token is accepted on the operator route.
        let response = block_on(app.clone().oneshot(request(
            http::Method::POST,
            "/internal/api_keys",
            Some("operator-secret"),
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
        // Customer routes are not gated: unauthenticated requests fall
        // through (tenant auth, when enabled, owns them).
        let response = block_on(app.oneshot(request(
            http::Method::GET,
            "/openai/v1/chat/completions",
            None,
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn operator_gate_fails_closed_without_admin_token() {
        // No operator token configured: every operator route is closed
        // (403), including requests presenting a tenant API key.
        let app = gated_app(None);
        for bearer in [None, Some(TENANT_KEY)] {
            let response = block_on(app.clone().oneshot(request(
                http::Method::POST,
                "/internal/api_keys",
                bearer,
            )))
            .unwrap();
            assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        }
    }
}

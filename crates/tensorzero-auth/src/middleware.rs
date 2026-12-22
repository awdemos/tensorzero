use std::sync::Arc;

use axum::{
    Json,
    extract::{MatchedPath, Request, State},
    http::{self, HeaderName, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use moka::sync::Cache;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tracing::{Instrument, field::Empty};

use crate::{
    key::{TensorZeroApiKey, TensorZeroAuthError},
    postgres::{AuthResult, KeyInfo},
};

/// Builds an error response body in either TensorZero or OpenAI format.
///
/// When `openai_format` is true, returns `{"error": {"message": "..."}}`.
/// When `openai_format` is false, returns `{"error": "..."}`.
///
/// If `error_json` is provided, includes structured error details.
fn build_error_response_body(
    message: &str,
    openai_format: bool,
    error_json: Option<Value>,
) -> Value {
    let mut body = if openai_format {
        json!({"error": {"message": message}})
    } else {
        json!({"error": message})
    };
    if let Some(error_json) = error_json {
        if openai_format {
            body["error"]["error_json"] = error_json.clone(); // DEPRECATED (#5821 / 2026.4+)
            body["error"]["tensorzero_error_json"] = error_json;
        } else {
            body["error_json"] = error_json;
        }
    }
    body
}

pub fn is_openai_compatible_route(
    matched_path: Option<&MatchedPath>,
    base_path: Option<&str>,
) -> bool {
    matched_path.is_some_and(|p| match base_path {
        Some(base) => p.as_str().starts_with(&format!("{base}/openai/v1")),
        None => p.as_str().starts_with("/openai/v1"),
    })
}

#[derive(Clone)]
pub struct TensorzeroAuthMiddlewareState(Arc<TensorzeroAuthMiddlewareStateInner>);

impl TensorzeroAuthMiddlewareState {
    pub fn new(inner: TensorzeroAuthMiddlewareStateInner) -> Self {
        Self(Arc::new(inner))
    }
}

pub struct TensorzeroAuthMiddlewareStateInner {
    /// Routes that should not require authentication
    /// We apply authentication to all routes *except* these ones, to make it difficult
    /// to accidentally skip running authentication on a route, especially if we later refactor
    /// how we build up our router.
    pub unauthenticated_routes: &'static [&'static str],
    pub auth_cache: Option<Cache<String, AuthResult>>,
    pub pool: Option<sqlx::PgPool>,
    pub error_json: bool,
    /// Optional base path prefix for all routes (e.g., "/custom/prefix")
    pub base_path: Option<String>,
    /// Header to read the API key from. Defaults to `Authorization` when `None`.
    /// The value must be prefixed with `Bearer ` if the header is `Authorization`
    /// or `Proxy-Authorization`.
    pub auth_header: Option<HeaderName>,
}

/// Marker inserted into request extensions by [`admin_auth_middleware`] when a
/// request to an operator-only route presented the valid admin token.
///
/// The tenant API-key auth middleware skips key validation for these requests:
/// tenant API keys must never authenticate to operator routes, and the operator
/// token is not a tenant API key.
#[derive(Debug, Clone, Copy)]
pub struct AdminAuthorized;

#[derive(Clone)]
pub struct AdminAuthMiddlewareState(Arc<AdminAuthMiddlewareStateInner>);

impl AdminAuthMiddlewareState {
    pub fn new(inner: AdminAuthMiddlewareStateInner) -> Self {
        Self(Arc::new(inner))
    }
}

pub struct AdminAuthMiddlewareStateInner {
    /// The operator token (the standalone gateway reads this from
    /// `TENSORZERO_ADMIN_TOKEN`). `None` or empty means no admin token is
    /// configured: every protected route is then rejected (fail-closed).
    pub admin_token: Option<SecretString>,
    /// Optional base path prefix for all routes (e.g., "/custom/prefix"),
    /// same semantics as [`TensorzeroAuthMiddlewareStateInner::base_path`].
    pub base_path: Option<String>,
    /// Route prefixes (relative to the base path) that require the operator
    /// token, e.g. `&["/internal"]`.
    pub protected_prefixes: &'static [&'static str],
}

/// Gate for operator-only routes (the standalone gateway uses it for
/// `/internal/*`).
///
/// Tenant API keys are *never* accepted here: the request must present the
/// operator token via `Authorization: Bearer <token>`. When no admin token is
/// configured, every request to a protected route is rejected with 403 —
/// there is no open fallback (adversarial review F2 / ABUSE-003).
#[axum::debug_middleware]
pub async fn admin_auth_middleware(
    State(state): State<AdminAuthMiddlewareState>,
    mut request: Request,
    next: Next,
) -> Response {
    let state = &*state.0;
    let matched_path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    if !is_protected_route(
        matched_path,
        state.base_path.as_deref(),
        state.protected_prefixes,
    ) {
        return next.run(request).await;
    }
    match authorize_admin_request(request.headers(), state.admin_token.as_ref()) {
        Ok(()) => {
            request.extensions_mut().insert(AdminAuthorized);
            next.run(request).await
        }
        Err(message) => {
            tracing::warn!("Rejected request to operator-only route: {message}");
            (StatusCode::FORBIDDEN, Json(json!({ "error": message }))).into_response()
        }
    }
}

/// Returns true when the matched route falls under one of the protected
/// prefixes (after the optional base path).
fn is_protected_route(
    matched_path: Option<&str>,
    base_path: Option<&str>,
    protected_prefixes: &[&str],
) -> bool {
    let Some(path) = matched_path else {
        return false;
    };
    protected_prefixes.iter().any(|prefix| {
        let full_prefix = match base_path {
            Some(base) => format!("{base}{prefix}"),
            None => (*prefix).to_string(),
        };
        path == full_prefix
            || path
                .strip_prefix(&full_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Validates the operator token from the `Authorization: Bearer` header using
/// a constant-time comparison. Returns a client-safe message on failure; the
/// message never distinguishes "missing" from "wrong" credentials beyond what
/// is needed to operate the service.
fn authorize_admin_request(
    headers: &http::HeaderMap,
    admin_token: Option<&SecretString>,
) -> Result<(), String> {
    let Some(admin_token) = admin_token.filter(|token| !token.expose_secret().is_empty()) else {
        return Err("Operator access is not configured on this gateway".to_string());
    };
    let Some(auth_header) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Err("Operator authorization is required".to_string());
    };
    let Some(provided_token) = auth_header.strip_prefix("Bearer ") else {
        return Err("Operator Authorization header must start with 'Bearer '".to_string());
    };
    if constant_time_eq(
        provided_token.as_bytes(),
        admin_token.expose_secret().as_bytes(),
    ) {
        Ok(())
    } else {
        Err("Invalid operator credentials".to_string())
    }
}

/// Constant-time byte-string equality. The early length return is not a
/// meaningful oracle here (the token length is not sensitive), but the
/// comparison itself avoids leaking token content through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[axum::debug_middleware]
pub async fn tensorzero_auth_middleware(
    State(state): State<TensorzeroAuthMiddlewareState>,
    mut request: Request,
    next: Next,
) -> Response {
    let state = &*state.0;
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    if let Some(route) = route
        && state.unauthenticated_routes.contains(&route)
    {
        return next.run(request).await;
    }
    // Requests that passed the operator admin gate (see `admin_auth_middleware`)
    // are operator-only routes; tenant API key auth does not apply to them.
    if request.extensions().get::<AdminAuthorized>().is_some() {
        return next.run(request).await;
    }
    let headers = request.headers();

    let auth_span = tracing::info_span!(
        "tensorzero_auth",
        otel.name = "tensorzero_auth",
        key.public_id = Empty,
        key.organization = Empty,
        key.workspace = Empty,
    );
    // This block holds all of the actual authentication logic.
    // We use `.instrument` on this future, so that we don't include the '.next.run(request)' inside
    // of our `tensorzero_auth` OpenTelemetry span.
    let do_auth = async {
        let raw_api_key = extract_raw_api_key(headers, state.auth_header.as_ref())?;
        let parsed_key = TensorZeroApiKey::parse(raw_api_key)?;

        // Record the public ID immediately, in case we fail to look up the key in the database/cache
        let span = tracing::Span::current();
        span.record("key.public_id", parsed_key.get_public_id());

        let Some(pool) = &state.pool else {
            return Err(TensorZeroAuthError::Middleware {
                message: "Postgres connection is disabled".to_string(),
                key_info: None,
            });
        };

        // Check cache first if available
        if let Some(cache) = &state.auth_cache {
            let cache_key = parsed_key.cache_key();
            if let Some(cached_result) = cache.get(&cache_key) {
                return match cached_result {
                    AuthResult::Success(key_info) => {
                        // The cache entry may have been stored before the key expired,
                        // so we re-check expiration here.
                        if let Some(expires_at) = key_info.expires_at
                            && expires_at <= Utc::now()
                        {
                            return Err(TensorZeroAuthError::Middleware {
                                message: format!("API key expired at: {expires_at}"),
                                key_info: Some(Box::new(key_info)),
                            });
                        }
                        Ok((parsed_key, key_info))
                    }
                    AuthResult::Disabled(disabled_at, key_info) => {
                        Err(TensorZeroAuthError::Middleware {
                            message: format!("API key was disabled at: {disabled_at}"),
                            key_info: Some(Box::new(key_info)),
                        })
                    }
                    AuthResult::Expired(expired_at, key_info) => {
                        Err(TensorZeroAuthError::Middleware {
                            message: format!("API key expired at: {expired_at}"),
                            key_info: Some(Box::new(key_info)),
                        })
                    }
                    AuthResult::MissingKey => Err(TensorZeroAuthError::Middleware {
                        message: "Provided API key does not exist in the database".to_string(),
                        key_info: None,
                    }),
                };
            }
        }

        // Cache miss or no cache - query database
        let postgres_key = crate::postgres::check_key(&parsed_key, pool).await?;

        // Store result in cache if available
        if let Some(cache) = &state.auth_cache {
            let cache_key = parsed_key.cache_key();
            cache.insert(cache_key, postgres_key.clone());
        }

        match postgres_key {
            AuthResult::Success(key_info) => Ok((parsed_key, key_info)),
            AuthResult::Disabled(disabled_at, key_info) => Err(TensorZeroAuthError::Middleware {
                message: format!("API key was disabled at: {disabled_at}"),
                key_info: Some(Box::new(key_info)),
            }),
            AuthResult::Expired(expired_at, key_info) => Err(TensorZeroAuthError::Middleware {
                message: format!("API key expired at: {expired_at}"),
                key_info: Some(Box::new(key_info)),
            }),
            AuthResult::MissingKey => Err(TensorZeroAuthError::Middleware {
                message: "Provided API key does not exist in the database".to_string(),
                key_info: None,
            }),
        }
    }
    .instrument(auth_span.clone());

    match do_auth.await {
        Ok((parsed_key, key_info)) => {
            auth_span.record("key.organization", &key_info.organization);
            auth_span.record("key.workspace", &key_info.workspace);
            request.extensions_mut().insert(RequestApiKeyExtension {
                api_key: Arc::new(parsed_key),
                key_info: key_info.clone(),
            });
            next.run(request).await
        }
        Err(e) => {
            if let TensorZeroAuthError::Middleware {
                key_info: Some(key_info),
                ..
            } = &e
            {
                auth_span.record("key.organization", &key_info.organization);
                auth_span.record("key.workspace", &key_info.workspace);
            }
            let message = format!("TensorZero authentication error: {e}");
            let matched_path = request.extensions().get::<MatchedPath>();
            let is_openai_format =
                is_openai_compatible_route(matched_path, state.base_path.as_deref());
            let error_json = state.error_json.then(|| json!(e.to_string()));
            let body = build_error_response_body(&message, is_openai_format, error_json);
            let mut response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
            // Attach the error to the response, so that we can set a nice message in our
            // `apply_otel_http_trace_layer` middleware
            response.extensions_mut().insert(e);
            response
        }
    }
}

/// Reads the API key from the configured request header.
/// When `auth_header` is `None` or `Authorization`, the value must start with `Bearer `
/// and the prefix is stripped. For any other header, the raw value is returned as-is.
fn extract_raw_api_key<'a>(
    headers: &'a http::HeaderMap,
    auth_header: Option<&HeaderName>,
) -> Result<&'a str, TensorZeroAuthError> {
    let header_name = auth_header.unwrap_or(&http::header::AUTHORIZATION);
    let Some(auth_header) = headers.get(header_name) else {
        return Err(TensorZeroAuthError::Middleware {
            message: format!("{header_name} header is required"),
            key_info: None,
        });
    };
    let auth_header_value = auth_header
        .to_str()
        .map_err(|e| TensorZeroAuthError::Middleware {
            message: format!("Invalid {header_name} header: {e}"),
            key_info: None,
        })?;
    if header_name == http::header::AUTHORIZATION
        || header_name == http::header::PROXY_AUTHORIZATION
    {
        auth_header_value
            .strip_prefix("Bearer ")
            .ok_or_else(|| TensorZeroAuthError::Middleware {
                message: format!("{header_name} header must start with 'Bearer '"),
                key_info: None,
            })
    } else {
        Ok(auth_header_value)
    }
}

// Our auth middleware stores this in the request extensions when auth is enabled,
// *and* the API key is valid.
// This is used to get access to the API key (e.g. for rate-limiting), *not* to require that a route is authenticated -
// the `auth` middleware itself rejects requests without API keys
#[derive(Debug, Clone)]
pub struct RequestApiKeyExtension {
    pub api_key: Arc<TensorZeroApiKey>,
    pub key_info: KeyInfo,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Method, middleware, routing::get};
    use futures::executor::block_on;
    use googletest::prelude::*;
    use http::{HeaderMap, HeaderValue};
    use tower::ServiceExt;

    fn headers_with(name: HeaderName, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    }

    #[gtest]
    fn extracts_authorization_header_by_default() {
        let headers = headers_with(http::header::AUTHORIZATION, "Bearer my-key");
        let result = extract_raw_api_key(&headers, None).expect("should succeed");
        assert_that!(result, eq("my-key"));
    }

    #[gtest]
    fn missing_default_header_errors_with_authorization_name() {
        let headers = HeaderMap::new();
        let err = extract_raw_api_key(&headers, None).expect_err("should fail");
        let message = err.to_string();
        assert_that!(message, contains_substring("authorization"));
    }

    #[gtest]
    fn default_header_without_bearer_prefix_errors() {
        let headers = headers_with(http::header::AUTHORIZATION, "my-key");
        let err = extract_raw_api_key(&headers, None).expect_err("should fail");
        assert_that!(err.to_string(), contains_substring("Bearer"));
    }

    #[gtest]
    fn explicit_authorization_header_still_requires_bearer_prefix() {
        let headers = headers_with(http::header::AUTHORIZATION, "my-key");
        let err = extract_raw_api_key(&headers, Some(&http::header::AUTHORIZATION))
            .expect_err("should fail");
        assert_that!(err.to_string(), contains_substring("Bearer"));
    }

    #[gtest]
    fn custom_header_returns_raw_value_without_bearer_prefix() {
        let custom = HeaderName::from_static("x-api-key");
        let headers = headers_with(custom.clone(), "my-key");
        let result = extract_raw_api_key(&headers, Some(&custom)).expect("should succeed");
        assert_that!(result, eq("my-key"));
    }

    #[gtest]
    fn custom_header_does_not_strip_bearer_prefix() {
        let custom = HeaderName::from_static("x-api-key");
        let headers = headers_with(custom.clone(), "Bearer my-key");
        let result = extract_raw_api_key(&headers, Some(&custom)).expect("should succeed");
        assert_that!(result, eq("Bearer my-key"));
    }

    #[gtest]
    fn missing_custom_header_errors_with_custom_name() {
        let custom = HeaderName::from_static("x-api-key");
        let headers = HeaderMap::new();
        let err = extract_raw_api_key(&headers, Some(&custom)).expect_err("should fail");
        assert_that!(err.to_string(), contains_substring("x-api-key"));
    }

    // ---- Admin gate (operator token for /internal routes) ----

    /// A syntactically valid tenant API key; presenting one to a protected
    /// route must be rejected exactly like any other non-operator credential.
    const TENANT_KEY: &str = "sk-t0-abcd1234efgh-llllllllllllllllllllllllllllllllllllllllllll";

    async fn marker_check_handler(request: Request) -> StatusCode {
        if request.extensions().get::<AdminAuthorized>().is_some() {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    fn admin_state(admin_token: Option<&str>, base_path: Option<&str>) -> AdminAuthMiddlewareState {
        AdminAuthMiddlewareState::new(AdminAuthMiddlewareStateInner {
            admin_token: admin_token.map(|token| SecretString::from(token.to_string())),
            base_path: base_path.map(str::to_string),
            protected_prefixes: &["/internal"],
        })
    }

    fn get_request(uri: &str, bearer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some(bearer) = bearer {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn response_body(response: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn gated_app(admin_token: Option<&str>, base_path: Option<&str>) -> Router {
        Router::new()
            .route("/internal/functions/x", get(marker_check_handler))
            .route("/openai/v1/chat/completions", get(ok_handler))
            .layer(middleware::from_fn_with_state(
                admin_state(admin_token, base_path),
                admin_auth_middleware,
            ))
    }

    #[gtest]
    fn tenant_key_is_forbidden_on_internal_routes() {
        let app = gated_app(Some("operator-token"), None);
        let response =
            block_on(app.oneshot(get_request("/internal/functions/x", Some(TENANT_KEY)))).unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        let body = block_on(response_body(response));
        // A valid tenant key gets the same generic rejection as any other
        // non-operator caller: no auth-cache hit, no database lookup, and no
        // hint that tenant keys were considered at all.
        assert_that!(
            body,
            contains_substring("Invalid operator credentials".to_string())
        );
    }

    #[gtest]
    fn admin_token_is_accepted_on_internal_routes() {
        let app = gated_app(Some("operator-token"), None);
        let response =
            block_on(app.oneshot(get_request("/internal/functions/x", Some("operator-token"))))
                .unwrap();
        // 200 also proves the `AdminAuthorized` marker was inserted: the
        // handler returns 500 without it (tenant auth would skip such a
        // request entirely).
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn wrong_admin_token_is_forbidden_on_internal_routes() {
        let app = gated_app(Some("operator-token"), None);
        let response =
            block_on(app.oneshot(get_request("/internal/functions/x", Some("not-the-token"))))
                .unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
    }

    #[gtest]
    fn unset_admin_token_closes_internal_routes() {
        // Fail-closed: with no admin token configured, /internal is closed to
        // everyone, including requests that carry a plausible-looking token.
        let app = gated_app(None, None);
        for bearer in [None, Some("anything"), Some(TENANT_KEY)] {
            let response = block_on(
                app.clone()
                    .oneshot(get_request("/internal/functions/x", bearer)),
            )
            .unwrap();
            assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        }
    }

    #[gtest]
    fn customer_routes_are_not_gated_by_admin_middleware() {
        // Even with no admin token at all, customer routes keep their normal
        // (tenant-auth) behavior: the gate must not touch them.
        let app = gated_app(None, None);
        let response =
            block_on(app.oneshot(get_request("/openai/v1/chat/completions", Some(TENANT_KEY))))
                .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn admin_gate_respects_base_path() {
        let app = Router::new()
            .nest(
                "/prefix",
                Router::new().route("/internal/functions/x", get(marker_check_handler)),
            )
            .layer(middleware::from_fn_with_state(
                admin_state(Some("operator-token"), Some("/prefix")),
                admin_auth_middleware,
            ));
        let response = block_on(app.clone().oneshot(get_request(
            "/prefix/internal/functions/x",
            Some(TENANT_KEY),
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::FORBIDDEN));
        let response = block_on(app.oneshot(get_request(
            "/prefix/internal/functions/x",
            Some("operator-token"),
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn constant_time_eq_compares_bytes() {
        assert_that!(constant_time_eq(b"token", b"token"), eq(true));
        assert_that!(constant_time_eq(b"token", b"token "), eq(false));
        assert_that!(constant_time_eq(b"token", b"Tok en"), eq(false));
        assert_that!(constant_time_eq(b"", b""), eq(true));
        assert_that!(constant_time_eq(b"short", b"longer"), eq(false));
    }
}

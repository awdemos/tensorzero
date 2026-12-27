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
///
/// On *non*-protected (customer) routes the operator token is also recognized:
/// a request presenting the valid operator token is marked [`AdminAuthorized`]
/// and tenant API-key auth is skipped for it, so operators can bypass tenant
/// scoping (adversarial review M1/M2) and run operator tooling against
/// customer routes. A missing or invalid token on a customer route is not an
/// error: the request simply falls through to tenant API-key auth.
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
    if is_protected_route(
        matched_path,
        state.base_path.as_deref(),
        state.protected_prefixes,
    ) {
        return match authorize_admin_request(request.headers(), state.admin_token.as_ref()) {
            Ok(()) => {
                request.extensions_mut().insert(AdminAuthorized);
                next.run(request).await
            }
            Err(message) => {
                tracing::warn!("Rejected request to operator-only route: {message}");
                (StatusCode::FORBIDDEN, Json(json!({ "error": message }))).into_response()
            }
        };
    }
    // Customer route: recognize the operator token if presented (see the
    // doc comment above). Never reject here — tenant auth owns these routes.
    if authorize_admin_request(request.headers(), state.admin_token.as_ref()).is_ok() {
        request.extensions_mut().insert(AdminAuthorized);
    }
    next.run(request).await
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

/// Strips the router base-path prefix from `path`, at a full segment boundary.
///
/// Returns `None` when `path` does not start with `base` (e.g. base `/pre`
/// must not strip `/prefix/health`), so callers can fail closed.
fn strip_base_prefix<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return Some(path);
    }
    let rest = path.strip_prefix(base)?;
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

/// Returns true when `matched_path` is in the unauthenticated-route skip list.
///
/// `MatchedPath` includes the nest `base_path` prefix, while the skip list is
/// written relative to the base path, so the comparison must strip the prefix
/// first (adversarial review M4): without this, any deployment with a
/// non-empty `base_path` silently puts `/health` (and `/status`) behind
/// authentication.
fn is_unauthenticated_route(
    matched_path: Option<&str>,
    base_path: Option<&str>,
    unauthenticated_routes: &[&'static str],
) -> bool {
    let Some(path) = matched_path else {
        return false;
    };
    let route = match base_path {
        Some(base) => strip_base_prefix(path, base).unwrap_or(path),
        None => path,
    };
    unauthenticated_routes.contains(&route)
}

/// Whether a request's results must be restricted to the calling tenant.
///
/// Adversarial review M1/M2: observability and dataset routes are reachable
/// by any authenticated tenant, so handlers must scope their results (or, for
/// destructive operations, refuse) unless the caller is an operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestTenantScope {
    /// No tenant scoping: the gateway runs without auth (single-tenant
    /// mode) or the request presented the operator token.
    Unrestricted,
    /// The request presented a tenant API key; results must be restricted to
    /// data written by this key.
    Scoped { public_id: String },
}

/// Computes the tenant scope for a request from the auth middleware's
/// extensions. `api_key_ext` is `Some` exactly when tenant API-key auth ran
/// and succeeded; `admin_ext` is `Some` when the operator token was accepted
/// (see [`admin_auth_middleware`]).
pub fn request_tenant_scope(
    api_key_ext: Option<&RequestApiKeyExtension>,
    admin_ext: Option<&AdminAuthorized>,
) -> RequestTenantScope {
    match (api_key_ext, admin_ext) {
        (_, Some(_)) | (None, None) => RequestTenantScope::Unrestricted,
        (Some(api_key_ext), None) => RequestTenantScope::Scoped {
            public_id: api_key_ext.api_key.get_public_id().to_string(),
        },
    }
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
    if is_unauthenticated_route(
        route,
        state.base_path.as_deref(),
        state.unauthenticated_routes,
    ) {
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
    use axum::{Router, body::Body, http::Method, middleware, routing::get, routing::post};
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

    fn post_request(uri: &str, bearer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(Method::POST).uri(uri);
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

    // ---- Tenant auth middleware: unauthenticated-route skip (adversarial M4) ----

    /// Mirrors the gateway's `UNAUTHENTICATED_ROUTES` list.
    const GATEWAY_UNAUTHENTICATED_ROUTES: &[&str] = &["/health", "/internal/autopilot/status"];

    fn tenant_auth_state(base_path: Option<&str>) -> TensorzeroAuthMiddlewareState {
        TensorzeroAuthMiddlewareState::new(TensorzeroAuthMiddlewareStateInner {
            unauthenticated_routes: GATEWAY_UNAUTHENTICATED_ROUTES,
            auth_cache: None,
            pool: None,
            error_json: false,
            base_path: base_path.map(str::to_string),
            auth_header: None,
        })
    }

    /// Builds the app the way `gateway::router::build_axum_router` does:
    /// routes (optionally nested under a base path), with the admin middleware
    /// as the outer layer and tenant auth inside it.
    fn auth_app(base_path: Option<&str>) -> Router {
        let routes = Router::new()
            .route("/health", get(ok_handler))
            .route("/v1/inferences/list_inferences", post(ok_handler))
            .layer(middleware::from_fn_with_state(
                tenant_auth_state(base_path),
                tensorzero_auth_middleware,
            ))
            .layer(middleware::from_fn_with_state(
                admin_state(Some("operator-token"), base_path),
                admin_auth_middleware,
            ));
        match base_path {
            Some(base) => Router::new().nest(base, routes),
            None => routes,
        }
    }

    #[gtest]
    fn health_is_unauthenticated_with_base_path() {
        // Adversarial review M4: `MatchedPath` includes the nest base-path
        // prefix, so the skip list must be compared after stripping it.
        // Before the fix `/prefix/health` fell behind tenant auth (401).
        let app = auth_app(Some("/prefix"));
        let response = block_on(app.oneshot(get_request("/prefix/health", None))).unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn health_is_unauthenticated_without_base_path() {
        let app = auth_app(None);
        let response = block_on(app.oneshot(get_request("/health", None))).unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
    }

    #[gtest]
    fn inference_read_routes_require_auth_with_base_path() {
        // Adversarial review M1: the inference-read routes are *not* in the
        // skip list, so they must reject unauthenticated callers even when a
        // base path is configured.
        let app = auth_app(Some("/prefix"));
        let response =
            block_on(app.oneshot(post_request("/prefix/v1/inferences/list_inferences", None)))
                .unwrap();
        assert_that!(response.status(), eq(StatusCode::UNAUTHORIZED));
    }

    #[gtest]
    fn operator_token_skips_tenant_auth_on_customer_routes() {
        // The operator token is recognized on customer routes (marked
        // `AdminAuthorized`), so the handler runs without a tenant key;
        // tenant keys and missing credentials still go through tenant auth.
        let app = auth_app(Some("/prefix"));
        let response = block_on(app.clone().oneshot(post_request(
            "/prefix/v1/inferences/list_inferences",
            Some("operator-token"),
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::OK));
        let response = block_on(app.clone().oneshot(post_request(
            "/prefix/v1/inferences/list_inferences",
            Some(TENANT_KEY),
        )))
        .unwrap();
        assert_that!(response.status(), eq(StatusCode::UNAUTHORIZED));
        let response =
            block_on(app.oneshot(post_request("/prefix/v1/inferences/list_inferences", None)))
                .unwrap();
        assert_that!(response.status(), eq(StatusCode::UNAUTHORIZED));
    }

    #[gtest]
    fn base_path_prefix_strip_is_segment_aware() {
        // A base path must only be stripped at a full segment boundary, so a
        // route under a similarly-named prefix never matches the skip list.
        assert_that!(
            matches!(
                strip_base_prefix("/prefix/health", "/prefix"),
                Some("/health")
            ),
            eq(true)
        );
        assert_that!(
            matches!(
                strip_base_prefix("/prefix/health", "/prefix/"),
                Some("/health")
            ),
            eq(true)
        );
        assert_that!(
            strip_base_prefix("/prefix/health", "/pre").is_none(),
            eq(true)
        );
        assert_that!(strip_base_prefix("/health", "/prefix").is_none(), eq(true));
        assert_that!(
            is_unauthenticated_route(
                Some("/prefixx/health"),
                Some("/pre"),
                GATEWAY_UNAUTHENTICATED_ROUTES
            ),
            eq(false)
        );
        assert_that!(
            is_unauthenticated_route(
                Some("/prefix/health"),
                Some("/prefix"),
                GATEWAY_UNAUTHENTICATED_ROUTES
            ),
            eq(true)
        );
        assert_that!(
            is_unauthenticated_route(Some("/prefix/health"), None, GATEWAY_UNAUTHENTICATED_ROUTES),
            eq(false)
        );
        assert_that!(
            is_unauthenticated_route(None, Some("/prefix"), GATEWAY_UNAUTHENTICATED_ROUTES),
            eq(false)
        );
    }

    // ---- Tenant scope helper (adversarial M1/M2) ----

    fn tenant_key_extension(public_id: &str) -> RequestApiKeyExtension {
        RequestApiKeyExtension {
            api_key: Arc::new(TensorZeroApiKey {
                public_id: public_id.to_string(),
                hashed_long_key: SecretString::from("hashed".to_string()),
            }),
            key_info: KeyInfo {
                public_id: public_id.to_string(),
                organization: "org".to_string(),
                workspace: "ws".to_string(),
                description: None,
                created_at: chrono::Utc::now(),
                disabled_at: None,
                expires_at: None,
            },
        }
    }

    #[gtest]
    fn request_tenant_scope_is_scoped_for_tenant_keys() {
        let api_key_ext = tenant_key_extension("key-public-id");
        let scope = request_tenant_scope(Some(&api_key_ext), None);
        assert_that!(
            matches!(
                scope,
                RequestTenantScope::Scoped { ref public_id } if public_id == "key-public-id"
            ),
            eq(true)
        );
    }

    #[gtest]
    fn request_tenant_scope_is_unrestricted_for_operator_and_no_auth() {
        // Operator token: bypasses tenant scoping.
        let api_key_ext = tenant_key_extension("key-public-id");
        assert_that!(
            matches!(
                request_tenant_scope(Some(&api_key_ext), Some(&AdminAuthorized)),
                RequestTenantScope::Unrestricted
            ),
            eq(true)
        );
        // Auth disabled (no middleware ran): single-tenant mode, unscoped.
        assert_that!(
            matches!(
                request_tenant_scope(None, None),
                RequestTenantScope::Unrestricted
            ),
            eq(true)
        );
    }
}

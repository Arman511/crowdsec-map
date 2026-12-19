use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::AppState;

pub async fn require_auth(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if !requires_auth(&state, request.uri().path()) || authorized(&state, request.headers()) {
        return next.run(request).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"CrowdSec Map\"")],
        "Authentication required",
    )
        .into_response()
}

fn requires_auth(state: &AppState, path: &str) -> bool {
    let basic_enabled =
        !state.config.auth_user.is_empty() && !state.config.auth_password.is_empty();
    if !basic_enabled && state.config.auth_token.is_empty() {
        return false;
    }
    state.config.auth_scope == "all" || path.starts_with("/api/actions/")
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(authorization) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    if !state.config.auth_token.is_empty()
        && authorization
            .strip_prefix("Bearer ")
            .is_some_and(|token| token == state.config.auth_token)
    {
        return true;
    }
    let Some(encoded) = authorization.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = STANDARD.decode(encoded) else {
        return false;
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, password)) = decoded.split_once(':') else {
        return false;
    };
    !state.config.auth_user.is_empty()
        && !state.config.auth_password.is_empty()
        && user == state.config.auth_user
        && password == state.config.auth_password
}

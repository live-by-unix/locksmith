//! locksmith-api: shared admin API types and bearer-token auth for the
//! locksmith-core HTTP API.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

/// Bearer token guarding every admin endpoint.
#[derive(Clone)]
pub struct AdminToken(pub String);

impl<S> FromRequestParts<S> for AdminToken
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // The expected token is provided via request extension inserted by
        // the auth middleware layer.
        let expected = parts
            .extensions
            .get::<AdminToken>()
            .cloned()
            .ok_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
        let auth = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        match auth {
            Some(t) if t == expected.0 => Ok(AdminToken(t.to_string())),
            _ => Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error":"unauthorized"})),
            )
                .into_response()),
        }
    }
}

/// Axum middleware (use with `from_fn_with_state`): requires a valid bearer
/// token on every request except `/health` and `/healthz`.
pub async fn require_auth(
    axum::extract::State(token): axum::extract::State<AdminToken>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    if path == "/health" || path == "/healthz" {
        return next.run(req).await;
    }
    let ok = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t == token.0)
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    next.run(req).await
}

// ---- API payloads ----

#[derive(Debug, Serialize, Deserialize)]
pub struct Health {
    pub status: String,
    pub version: String,
    pub node_id: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct PeerView {
    pub node_id: String,
    pub addr: String,
    pub swarm_id: Option<String>,
    pub alive: bool,
}

#[derive(Debug, Serialize)]
pub struct SwarmView {
    pub swarm_id: String,
    pub name: String,
    pub files: usize,
    pub total_bytes: u64,
    pub piece_size: u64,
}

#[derive(Debug, Serialize)]
pub struct DownloadView {
    pub id: String,
    pub swarm_id: String,
    pub name: String,
    pub state: String,
    pub verified_bytes: u64,
    pub total_bytes: u64,
    pub completed_pieces: u64,
    pub total_pieces: u64,
}

#[derive(Debug, Deserialize)]
pub struct StartDownloadRequest {
    /// .smith path on the server filesystem or http(s) URL.
    pub source: String,
    pub dest: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApiError {
    pub error: String,
}

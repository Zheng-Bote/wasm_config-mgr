use crate::{
    auth::AuthError,
    cli::{CliError, derive_env_name},
    crypto::KeyMaterial,
    provider::{ConfigProvider, ProviderError},
};

/// Maximum accepted request body size for the HTTP provider.
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024;

/// Request payload for `POST /v1/config/get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigGetRequest {
    pub container_path: String,
    pub section: String,
    pub key: String,
    pub env_name: String,
}

/// Success response payload for `POST /v1/config/get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigGetResponse {
    pub env_name: String,
    pub sealed_value: String,
}

/// Generic HTTP Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub fn ok_json(body: String) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    pub fn error_json(status: u16, message: &str) -> Self {
        let body = serde_json::json!({
            "status": "error",
            "code": status,
            "message": message,
        })
        .to_string();
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }
}

/// Parses a JSON request body with strict JSON semantics via `serde_json`.
pub fn parse_get_request_json(json_str: &str) -> Result<ConfigGetRequest, String> {
    let value: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "request body must be a JSON object".to_string())?;

    let optional_string = |field: &str| -> Result<Option<String>, String> {
        match object.get(field) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(v)) => Ok(Some(v.clone())),
            Some(_) => Err(format!("field `{field}` must be a string")),
        }
    };

    let container_path =
        optional_string("container_path")?.unwrap_or_else(|| "Example/db_config.wcfg".to_string());
    let section = optional_string("section")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing required field `section`".to_string())?;
    let key = optional_string("key")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing required field `key`".to_string())?;
    let env_name = match optional_string("env_name")? {
        Some(name) if !name.is_empty() => name,
        Some(_) => return Err("field `env_name` must not be empty".to_string()),
        None => {
            derive_env_name(&section, &key).map_err(|e| format!("invalid derived env_name: {e}"))?
        }
    };

    Ok(ConfigGetRequest {
        container_path,
        section,
        key,
        env_name,
    })
}

fn status_for_provider_error(err: &ProviderError) -> u16 {
    match err {
        ProviderError::Query(CliError::Auth(auth_err)) => match auth_err {
            AuthError::UnknownClient(_)
            | AuthError::InvalidSignature(_)
            | AuthError::MalformedToken
            | AuthError::UnsupportedScheme(_) => 401,
            AuthError::AccessDenied { .. } | AuthError::ReservedPolicySection => 403,
            AuthError::EntryNotFound { .. } => 404,
        },
        ProviderError::Query(
            CliError::InvalidArgs(_) | CliError::InvalidEnvName(_) | CliError::UnsafeEnvValue,
        ) => 400,
        ProviderError::Query(CliError::Io(_) | CliError::Ini(_) | CliError::Crypto(_))
        | ProviderError::ContainerRead { .. }
        | ProviderError::MissingMasterKey(_)
        | ProviderError::InvalidMasterKey(_)
        | ProviderError::InvalidSecretHex(_)
        | ProviderError::Unseal(_) => 500,
    }
}

/// Core handler for Spin / WASI HTTP incoming requests.
///
/// The request body is always parsed as strict JSON; a `Content-Type: application/json`
/// header is expected from clients but not enforced for backwards compatibility.
pub fn handle_http_request(
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body: &str,
) -> HttpResponse {
    handle_http_request_inner(method, uri, headers, body, |req, token| {
        ConfigProvider::get_sealed(
            &req.container_path,
            &req.section,
            &req.key,
            token,
            &req.env_name,
            None,
        )
    })
}

/// Same handler with an explicit master key (avoids process-global environment access in tests/embeddings).
pub fn handle_http_request_with_key_material(
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body: &str,
    key_material: &KeyMaterial,
) -> HttpResponse {
    handle_http_request_inner(method, uri, headers, body, |req, token| {
        ConfigProvider::get_sealed_with_key_material(
            &req.container_path,
            &req.section,
            &req.key,
            token,
            &req.env_name,
            key_material,
        )
    })
}

fn handle_http_request_inner<F>(
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body: &str,
    fetch: F,
) -> HttpResponse
where
    F: Fn(&ConfigGetRequest, &str) -> Result<String, ProviderError>,
{
    if method != "POST" {
        return HttpResponse::error_json(405, "Method Not Allowed (expected POST)");
    }

    let path = uri.split('?').next().unwrap_or(uri);
    if path != "/v1/config/get" {
        return HttpResponse::error_json(404, "Endpoint not found (expected /v1/config/get)");
    }

    if body.len() > MAX_REQUEST_BODY_BYTES {
        return HttpResponse::error_json(413, "Request body too large");
    }

    // Extract Bearer token from headers
    let auth_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Authorization"));
    let Some((_, val)) = auth_header else {
        return HttpResponse::error_json(401, "Missing Authorization header");
    };

    let token = val
        .trim()
        .strip_prefix("Bearer ")
        .map(str::trim)
        .unwrap_or(val.trim());
    if token.is_empty() {
        return HttpResponse::error_json(401, "Empty bearer token");
    }

    let req = match parse_get_request_json(body) {
        Ok(r) => r,
        Err(e) => return HttpResponse::error_json(400, &format!("Invalid JSON request: {e}")),
    };

    match fetch(&req, token) {
        Ok(sealed_value) => {
            let json_body = serde_json::json!({
                "status": "ok",
                "env_name": req.env_name,
                "sealed_value": sealed_value,
            })
            .to_string();
            HttpResponse::ok_json(json_body)
        }
        Err(err) => {
            let status = status_for_provider_error(&err);
            HttpResponse::error_json(status, &err.to_string())
        }
    }
}

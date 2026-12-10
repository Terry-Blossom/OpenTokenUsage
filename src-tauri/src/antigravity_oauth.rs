use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::Manager;
use tauri_plugin_opener::OpenerExt;
use uuid::Uuid;

const DEFAULT_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
const DEFAULT_CLIENT_SECRET: &str = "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";
const AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredOAuthTokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expiry_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityOAuthResult {
    pub has_tokens: bool,
}

fn random_base64url(uuid_count: usize) -> String {
    let mut bytes = Vec::with_capacity(uuid_count * 16);
    for _ in 0..uuid_count {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    URL_SAFE_NO_PAD.encode(&bytes)
}

pub fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn oauth_tokens_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    Ok(data_dir
        .join("plugins_data")
        .join("antigravity")
        .join("oauth-tokens.json"))
}

fn resolve_client_credentials() -> (String, String) {
    let cfg = crate::config::get_antigravity_oauth_config();
    let client_id = if cfg.client_id.trim().is_empty() {
        DEFAULT_CLIENT_ID.to_string()
    } else {
        cfg.client_id.trim().to_string()
    };
    let client_secret = if cfg.client_secret.trim().is_empty() {
        DEFAULT_CLIENT_SECRET.to_string()
    } else {
        cfg.client_secret.trim().to_string()
    };
    (client_id, client_secret)
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

fn url_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    bytes.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if raw[i] == b'+' {
            bytes.push(b' ');
            i += 1;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).to_string()
}

pub fn parse_callback_query(request_line: &str) -> Result<(String, String), String> {
    let path = request_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "Invalid OAuth callback request".to_string())?;
    let query = path
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or_else(|| "Missing OAuth callback query".to_string())?;
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = url_decode(k);
            let val = url_decode(v);
            match key.as_str() {
                "code" => code = Some(val),
                "state" => state = Some(val),
                "error" => error = Some(val),
                _ => {}
            }
        }
    }
    if let Some(err) = error {
        return Err(format!("OAuth error: {err}"));
    }
    match (code, state) {
        (Some(c), Some(s)) if !c.is_empty() && !s.is_empty() => Ok((c, s)),
        _ => Err("Missing code or state in OAuth callback".to_string()),
    }
}

#[tauri::command]
pub fn has_antigravity_oauth_tokens(app: tauri::AppHandle) -> bool {
    let Ok(path) = oauth_tokens_path(&app) else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<StoredOAuthTokens>(&text)
        .map(|t| !t.access_token.trim().is_empty() || t.refresh_token.as_deref().is_some_and(|r| !r.trim().is_empty()))
        .unwrap_or(false)
}

#[tauri::command]
pub fn clear_antigravity_oauth_tokens(app: tauri::AppHandle) -> Result<(), String> {
    let path = oauth_tokens_path(&app)?;
    if path.exists() {
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn start_antigravity_oauth(app: tauri::AppHandle) -> Result<AntigravityOAuthResult, String> {
    let tokens_path = oauth_tokens_path(&app)?;
    let (client_id, client_secret) = resolve_client_credentials();
    let verifier = random_base64url(3);
    let challenge = pkce_challenge(&verifier);
    let expected_state = random_base64url(2);

    let listener = TcpListener::bind("127.0.0.1:51121")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .map_err(|e| format!("Failed to bind OAuth callback listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read callback port: {e}"))?
        .port();
    let redirect_uri = format!("http://localhost:{port}/oauth-callback");

    let auth_url = format!(
        "{AUTH_ENDPOINT}?client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=select_account%20consent",
        url_encode(&client_id),
        url_encode(&redirect_uri),
        url_encode(SCOPES),
        url_encode(&challenge),
        url_encode(&expected_state),
    );

    app.opener()
        .open_url(&auth_url, None::<&str>)
        .map_err(|e| format!("Failed to open browser: {e}"))?;

    let token_result = tokio::task::spawn_blocking(move || -> Result<StoredOAuthTokens, String> {
        listener
            .set_nonblocking(false)
            .map_err(|e| format!("Failed to configure listener: {e}"))?;
        let (mut stream, _) = listener
            .accept()
            .map_err(|e| format!("OAuth callback accept failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut buf = [0u8; 4096];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("Failed to read OAuth callback: {e}"))?;
        let req = String::from_utf8_lossy(&buf[..n]);
        let request_line = req.lines().next().unwrap_or("");
        let parsed = parse_callback_query(request_line);

        let (status_line, body_html) = match &parsed {
            Ok((_, state)) if state == &expected_state => (
                "HTTP/1.1 200 OK",
                "<html><body><h3>Signed in to Antigravity</h3><p>You can close this tab and return to OpenTokenUsage.</p></body></html>",
            ),
            _ => (
                "HTTP/1.1 400 Bad Request",
                "<html><body><h3>Antigravity sign-in failed</h3><p>Please return to OpenTokenUsage and try again.</p></body></html>",
            ),
        };
        let response = format!(
            "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_html}",
            body_html.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();

        let (code, state) = parsed?;
        if state != expected_state {
            return Err("OAuth state mismatch".to_string());
        }

        let form_body = format!(
            "client_id={}&client_secret={}&code={}&code_verifier={}&redirect_uri={}&grant_type=authorization_code",
            url_encode(&client_id),
            url_encode(&client_secret),
            url_encode(&code),
            url_encode(&verifier),
            url_encode(&redirect_uri),
        );
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {e}"))?;
        let resp = client
            .post(TOKEN_ENDPOINT)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .map_err(|e| format!("Token exchange failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Token exchange returned HTTP {}", resp.status()));
        }
        let json: serde_json::Value = resp
            .json()
            .map_err(|e| format!("Invalid token response: {e}"))?;
        let access_token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Token response missing access_token".to_string())?
            .to_string();
        let refresh_token = json
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        Ok(StoredOAuthTokens {
            access_token,
            refresh_token,
            expiry_seconds: Some(now_sec + expires_in),
        })
    })
    .await
    .map_err(|e| format!("OAuth task failed: {e}"))??;

    if let Some(parent) = tokens_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json_text = serde_json::to_string_pretty(&token_result).map_err(|e| e.to_string())?;
    std::fs::write(&tokens_path, json_text).map_err(|e| e.to_string())?;

    Ok(AntigravityOAuthResult { has_tokens: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_url_safe_without_padding() {
        let challenge = pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn parses_callback_code_and_state() {
        let (code, state) = parse_callback_query("GET /oauth-callback?code=abc%2F123&state=xyz HTTP/1.1").unwrap();
        assert_eq!(code, "abc/123");
        assert_eq!(state, "xyz");
    }
}

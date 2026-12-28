//! Cross-platform passphrase-encrypted credential sync (`.otubak` v1).
//!
//! Exports and imports credentials using an AES-256-GCM envelope with a key derived via
//! PBKDF2-HMAC-SHA256. Imported credentials are stored in a DPAPI-encrypted vault inside the
//! app data directory (`synced-credentials.dpapi`) and exposed to plugins transparently as a
//! fallback in `host_api::inject_env` without touching `~/.claude/.credentials.json`,
//! `~/.codex/auth.json`, or Windows environment registry keys.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const FORMAT_NAME: &str = "opentokenusage-credential-sync";
const FORMAT_VERSION: u32 = 1;
const KDF_NAME: &str = "PBKDF2-HMAC-SHA256";
const CIPHER_NAME: &str = "AES-256-GCM";
const DEFAULT_ITERATIONS: u32 = 210_000;
const MIN_ITERATIONS: u32 = 10_000;
const MAX_ITERATIONS: u32 = 1_000_000;
const AAD: &[u8] = b"opentokenusage-credential-sync:v1";
const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
const MIN_PASSPHRASE_CHARS: usize = 8;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

const EXPORT_FILE_NAME: &str = "OpenTokenUsage-credentials.otubak";
const VAULT_FILE_NAME: &str = "synced-credentials.dpapi";
#[cfg(windows)]
const VAULT_ENTROPY: &[u8] = b"OpenTokenUsage synced credentials v1";

const ROTATING_TOKEN_PROVIDERS: [&str; 8] = [
    "claude",
    "codex",
    "kiro",
    "factory",
    "grok",
    "kimi",
    "muse",
    "antigravity",
];

static APP_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static VAULT_CACHE: OnceLock<Mutex<Option<Vec<SyncedCredentialEntry>>>> = OnceLock::new();

pub fn init(app_data_dir: PathBuf) {
    let _ = APP_DATA_DIR.set(app_data_dir);
}

fn vault_cache() -> &'static Mutex<Option<Vec<SyncedCredentialEntry>>> {
    VAULT_CACHE.get_or_init(|| Mutex::new(None))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct CredentialSyncEnvelope {
    format: String,
    version: u32,
    kdf: String,
    iterations: u32,
    cipher: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncedCredentialEntry {
    #[serde(default)]
    pub id: String,
    pub provider_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub custom_host: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub session_cookie: String,
    #[serde(default)]
    pub profile_arn: String,
    #[serde(default = "default_aws_region")]
    pub aws_region: String,
    #[serde(default)]
    pub api_server_url: String,
    #[serde(default)]
    pub custom_balance: Option<serde_json::Value>,
}

fn default_region() -> String {
    "GLOBAL".to_string()
}

fn default_aws_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialSyncPayload {
    pub schema_version: u32,
    pub exported_at_ms: i64,
    pub source_platform: String,
    pub include_rotating_tokens: bool,
    pub credentials: Vec<SyncedCredentialEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSyncResult {
    pub path: String,
    pub exported_count: usize,
    pub skipped_rotating_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSyncResult {
    pub imported_count: usize,
    pub applied_env_count: usize,
    pub stored_only_count: usize,
    pub skipped_rotating_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncedCredentialsStatus {
    pub count: usize,
    pub applied_env_count: usize,
}

fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "Passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        ));
    }
    Ok(())
}

/// Pure-Rust PBKDF2-HMAC-SHA256 deriving a 32-byte key (single block, INT(1) = 1).
fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if password.len() > 64 {
        let mut h = Sha256::new();
        h.update(password);
        key_block[..32].copy_from_slice(h.finalize().as_ref());
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_base = Sha256::new();
    inner_base.update(ipad);
    let mut outer_base = Sha256::new();
    outer_base.update(opad);

    let hmac_block = |data: &[u8], extra: &[u8]| -> [u8; 32] {
        let mut inner = inner_base.clone();
        inner.update(data);
        if !extra.is_empty() {
            inner.update(extra);
        }
        let inner_digest = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(inner_digest);
        let outer_digest = outer.finalize();

        let mut out = [0u8; 32];
        out.copy_from_slice(outer_digest.as_ref());
        out
    };

    let mut u = hmac_block(salt, &1u32.to_be_bytes());
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_block(&u, &[]);
        for i in 0..32 {
            t[i] ^= u[i];
        }
    }
    t
}

pub(crate) fn is_rotating_credential(entry: &SyncedCredentialEntry) -> bool {
    let provider = entry.provider_id.trim().to_ascii_lowercase();
    if !entry.refresh_token.trim().is_empty() {
        return true;
    }
    if provider == "grok" && !entry.api_key.trim().is_empty() {
        return false;
    }
    ROTATING_TOKEN_PROVIDERS.contains(&provider.as_str())
}

fn is_env_mappable(entry: &SyncedCredentialEntry) -> bool {
    let provider = entry.provider_id.trim().to_ascii_lowercase();
    let has_key = !entry.api_key.trim().is_empty();
    let has_cookie = !entry.session_cookie.trim().is_empty();
    match provider.as_str() {
        "openrouter" | "deepseek" | "zai" | "minimax" | "synthetic" | "kimi-api" | "kilo"
        | "codebuff" | "cursor" | "grok" => has_key,
        "commandcode" => has_key || has_cookie,
        _ => false,
    }
}

pub(crate) fn resolve_env_from_entries(
    entries: &[SyncedCredentialEntry],
    name: &str,
) -> Option<String> {
    let non_empty = |s: &str| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };
    let find_api_key = |target_provider: &str, region_filter: Option<bool>| {
        entries.iter().find_map(|entry| {
            let provider = entry.provider_id.trim().to_ascii_lowercase();
            if provider != target_provider {
                return None;
            }
            if let Some(want_cn) = region_filter {
                let is_cn = entry.region.trim().eq_ignore_ascii_case("CN");
                if is_cn != want_cn {
                    return None;
                }
            }
            non_empty(&entry.api_key)
        })
    };

    match name {
        "OPENROUTER_API_KEY" => find_api_key("openrouter", None),
        "DEEPSEEK_API_KEY" => find_api_key("deepseek", None),
        "ZAI_API_KEY" => find_api_key("zai", None),
        "MINIMAX_CN_API_KEY" => find_api_key("minimax", Some(true)),
        "MINIMAX_API_KEY" => find_api_key("minimax", Some(false)),
        "SYNTHETIC_API_KEY" => find_api_key("synthetic", None),
        "MOONSHOT_API_KEY" => find_api_key("kimi-api", None),
        "KILO_API_KEY" => find_api_key("kilo", None),
        "CODEBUFF_API_KEY" => find_api_key("codebuff", None),
        "CURSOR_API_KEY" => find_api_key("cursor", None),
        "GROK_API_KEY" => find_api_key("grok", None),
        "COMMAND_CODE_API_KEY" => find_api_key("commandcode", None),
        "COMMAND_CODE_SESSION_COOKIE" => entries.iter().find_map(|entry| {
            if entry.provider_id.trim().eq_ignore_ascii_case("commandcode") {
                non_empty(&entry.session_cookie)
            } else {
                None
            }
        }),
        _ => None,
    }
}

fn encrypt_payload(
    payload: &CredentialSyncPayload,
    passphrase: &str,
    iterations: u32,
) -> Result<String, String> {
    validate_passphrase(passphrase)?;
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("Invalid PBKDF2 iteration count".to_string());
    }

    let plaintext =
        serde_json::to_vec(payload).map_err(|_| "Failed to serialize credential payload")?;
    let salt: [u8; SALT_LEN] = *Uuid::new_v4().as_bytes();
    let nonce_source = *Uuid::new_v4().as_bytes();
    let nonce_bytes: [u8; NONCE_LEN] = nonce_source[..NONCE_LEN]
        .try_into()
        .map_err(|_| "Failed to generate nonce")?;

    let key = pbkdf2_hmac_sha256_32(passphrase.as_bytes(), &salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "Encryption init failed")?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| "Encryption failed")?;

    let envelope = CredentialSyncEnvelope {
        format: FORMAT_NAME.to_string(),
        version: FORMAT_VERSION,
        kdf: KDF_NAME.to_string(),
        iterations,
        cipher: CIPHER_NAME.to_string(),
        salt: BASE64_STANDARD.encode(salt),
        nonce: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext: BASE64_STANDARD.encode(ciphertext),
    };

    let json = serde_json::to_string(&envelope).map_err(|_| "Failed to encode backup envelope")?;
    if json.len() > MAX_ENVELOPE_BYTES {
        return Err("Credential backup exceeds maximum size (2 MiB)".to_string());
    }
    Ok(json)
}

fn decrypt_payload(envelope_json: &str, passphrase: &str) -> Result<CredentialSyncPayload, String> {
    if envelope_json.len() > MAX_ENVELOPE_BYTES {
        return Err("Credential backup exceeds maximum size (2 MiB)".to_string());
    }
    validate_passphrase(passphrase)?;

    let envelope: CredentialSyncEnvelope = serde_json::from_str(envelope_json)
        .map_err(|_| "Invalid credential backup format".to_string())?;
    if envelope.format != FORMAT_NAME || envelope.version != FORMAT_VERSION {
        return Err("Unsupported credential backup format or version".to_string());
    }
    if envelope.kdf != KDF_NAME {
        return Err("Unsupported key derivation function".to_string());
    }
    if envelope.cipher != CIPHER_NAME {
        return Err("Unsupported cipher".to_string());
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&envelope.iterations) {
        return Err("Unsupported PBKDF2 iteration count".to_string());
    }

    let salt = BASE64_STANDARD
        .decode(envelope.salt.trim())
        .map_err(|_| "Invalid salt encoding".to_string())?;
    if salt.len() != SALT_LEN {
        return Err("Invalid salt length".to_string());
    }
    let nonce_bytes = BASE64_STANDARD
        .decode(envelope.nonce.trim())
        .map_err(|_| "Invalid nonce encoding".to_string())?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err("Invalid nonce length".to_string());
    }
    let ciphertext = BASE64_STANDARD
        .decode(envelope.ciphertext.trim())
        .map_err(|_| "Invalid ciphertext encoding".to_string())?;
    if ciphertext.len() < TAG_LEN {
        return Err("Encrypted payload is truncated".to_string());
    }

    let key = pbkdf2_hmac_sha256_32(passphrase.as_bytes(), &salt, envelope.iterations);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "Decryption init failed")?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: AAD,
            },
        )
        .map_err(|_| "Wrong passphrase or corrupted backup".to_string())?;

    let payload: CredentialSyncPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| "Invalid credential payload".to_string())?;
    if payload.schema_version != FORMAT_VERSION {
        return Err("Unsupported credential payload schema version".to_string());
    }
    Ok(payload)
}

fn vault_path() -> Option<PathBuf> {
    APP_DATA_DIR.get().map(|dir| dir.join(VAULT_FILE_NAME))
}

#[cfg(windows)]
fn read_vault_from_disk(path: &Path) -> Vec<SyncedCredentialEntry> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    if bytes.is_empty() {
        return Vec::new();
    }
    match crate::plugin_engine::cursor_safe_storage::dpapi_call(
        false,
        &bytes,
        VAULT_ENTROPY,
        "failed to decrypt synced credentials",
    ) {
        Ok(plain) => serde_json::from_slice(&plain).unwrap_or_default(),
        Err(_) => {
            log::warn!("[credential_sync] could not decrypt synced credential vault");
            Vec::new()
        }
    }
}

#[cfg(not(windows))]
fn read_vault_from_disk(_path: &Path) -> Vec<SyncedCredentialEntry> {
    Vec::new()
}

#[cfg(windows)]
fn write_vault_to_disk(path: &Path, entries: &[SyncedCredentialEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let plain = serde_json::to_vec(entries).map_err(|_| "Failed to serialize vault")?;
    let protected = crate::plugin_engine::cursor_safe_storage::dpapi_call(
        true,
        &plain,
        VAULT_ENTROPY,
        "Windows DPAPI could not protect synced credentials",
    )?;
    let partial = path.with_extension("dpapi.tmp");
    std::fs::write(&partial, protected)
        .and_then(|()| std::fs::rename(&partial, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&partial);
            e.to_string()
        })
}

#[cfg(not(windows))]
fn write_vault_to_disk(_path: &Path, _entries: &[SyncedCredentialEntry]) -> Result<(), String> {
    Ok(())
}

fn load_vault_cached() -> Vec<SyncedCredentialEntry> {
    let mut guard = vault_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref cached) = *guard {
        return cached.clone();
    }
    let loaded = vault_path()
        .map(|p| read_vault_from_disk(&p))
        .unwrap_or_default();
    *guard = Some(loaded.clone());
    loaded
}

fn save_vault(entries: Vec<SyncedCredentialEntry>) -> Result<(), String> {
    if let Some(path) = vault_path() {
        write_vault_to_disk(&path, &entries)?;
    }
    let mut guard = vault_cache().lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(entries);
    Ok(())
}

/// Fast in-memory lookup used by `host_api::inject_env` as a fallback behind OS/process env vars.
pub(crate) fn synced_env_value(name: &str) -> Option<String> {
    let mut guard = vault_cache().lock().unwrap_or_else(|e| e.into_inner());
    let entries = guard.get_or_insert_with(|| {
        vault_path()
            .map(|p| read_vault_from_disk(&p))
            .unwrap_or_default()
    });
    resolve_env_from_entries(entries, name)
}

fn empty_entry(id: String, provider_id: &str, label: &str, region: &str) -> SyncedCredentialEntry {
    SyncedCredentialEntry {
        id,
        provider_id: provider_id.to_string(),
        label: label.to_string(),
        region: region.to_string(),
        custom_host: String::new(),
        api_key: String::new(),
        access_token: String::new(),
        refresh_token: String::new(),
        expires_at_ms: None,
        account_id: String::new(),
        session_cookie: String::new(),
        profile_arn: String::new(),
        aws_region: default_aws_region(),
        api_server_url: String::new(),
        custom_balance: None,
    }
}

fn merge_entries(
    existing: Vec<SyncedCredentialEntry>,
    incoming: Vec<SyncedCredentialEntry>,
    include_rotating_tokens: bool,
) -> (Vec<SyncedCredentialEntry>, usize, usize, usize, usize) {
    let mut result = existing;
    let mut imported_count = 0usize;
    let mut applied_env_count = 0usize;
    let mut skipped_rotating_count = 0usize;

    for entry in incoming {
        if !include_rotating_tokens && is_rotating_credential(&entry) {
            skipped_rotating_count += 1;
            continue;
        }
        let mappable = is_env_mappable(&entry);
        let id_trimmed = entry.id.trim();
        let match_idx = if !id_trimmed.is_empty() {
            result.iter().position(|item| item.id.trim() == id_trimmed)
        } else {
            None
        }
        .or_else(|| {
            let provider = entry.provider_id.trim().to_ascii_lowercase();
            let label = entry.label.trim().to_ascii_lowercase();
            result.iter().position(|item| {
                item.provider_id.trim().to_ascii_lowercase() == provider
                    && item.label.trim().to_ascii_lowercase() == label
            })
        });

        if let Some(idx) = match_idx {
            result[idx] = entry;
        } else {
            result.push(entry);
        }
        imported_count += 1;
        if mappable {
            applied_env_count += 1;
        }
    }

    let stored_only_count = imported_count.saturating_sub(applied_env_count);
    (
        result,
        imported_count,
        applied_env_count,
        stored_only_count,
        skipped_rotating_count,
    )
}

fn read_claude_cli_entry(home: &Path) -> Option<SyncedCredentialEntry> {
    let path = home.join(".claude").join(".credentials.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let oauth = json.get("claudeAiOauth")?;
    let access_token = oauth
        .get("accessToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let refresh_token = oauth
        .get("refreshToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if access_token.is_empty() && refresh_token.is_empty() {
        return None;
    }
    let mut entry = empty_entry(
        format!("win-claude-{}", Uuid::new_v4()),
        "claude",
        "Main",
        "GLOBAL",
    );
    entry.access_token = access_token;
    entry.refresh_token = refresh_token;
    entry.expires_at_ms = oauth.get("expiresAt").and_then(|v| v.as_i64());
    Some(entry)
}

fn read_codex_cli_entry(home: &Path) -> Option<SyncedCredentialEntry> {
    let path = home.join(".codex").join("auth.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let tokens = json.get("tokens")?;
    let access_token = tokens
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if access_token.is_empty() && refresh_token.is_empty() {
        return None;
    }
    let mut entry = empty_entry(
        format!("win-codex-{}", Uuid::new_v4()),
        "codex",
        "Main",
        "GLOBAL",
    );
    entry.access_token = access_token;
    entry.refresh_token = refresh_token;
    entry.account_id = tokens
        .get("account_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Some(entry)
}

fn gather_export_entries(include_rotating_tokens: bool) -> (Vec<SyncedCredentialEntry>, usize) {
    let mut entries = load_vault_cached();
    let mut skipped_rotating = 0usize;

    let env_api_keys: [(&str, &str, &str, &str); 12] = [
        ("OPENROUTER_API_KEY", "openrouter", "GLOBAL", "Main"),
        ("DEEPSEEK_API_KEY", "deepseek", "GLOBAL", "Main"),
        ("ZAI_API_KEY", "zai", "GLOBAL", "Main"),
        ("MINIMAX_API_KEY", "minimax", "GLOBAL", "Main"),
        ("MINIMAX_CN_API_KEY", "minimax", "CN", "CN"),
        ("SYNTHETIC_API_KEY", "synthetic", "GLOBAL", "Main"),
        ("MOONSHOT_API_KEY", "kimi-api", "GLOBAL", "Main"),
        ("KILO_API_KEY", "kilo", "GLOBAL", "Main"),
        ("CODEBUFF_API_KEY", "codebuff", "GLOBAL", "Main"),
        ("CURSOR_API_KEY", "cursor", "GLOBAL", "Main"),
        ("GROK_API_KEY", "grok", "GLOBAL", "Main"),
        ("COMMAND_CODE_API_KEY", "commandcode", "GLOBAL", "Main"),
    ];

    for (env_name, provider, region, label) in env_api_keys {
        if let Some(value) = crate::plugin_engine::host_api::resolve_env_value(env_name) {
            let already_has = entries.iter().any(|item| {
                item.provider_id.trim().eq_ignore_ascii_case(provider)
                    && item.region.trim().eq_ignore_ascii_case(region)
                    && !item.api_key.trim().is_empty()
            });
            if !already_has {
                if let Some(existing) = entries.iter_mut().find(|item| {
                    item.provider_id.trim().eq_ignore_ascii_case(provider)
                        && item.region.trim().eq_ignore_ascii_case(region)
                        && item.label.trim().eq_ignore_ascii_case(label)
                }) {
                    existing.api_key = value;
                } else {
                    let mut entry = empty_entry(
                        format!("win-{provider}-{}", Uuid::new_v4()),
                        provider,
                        label,
                        region,
                    );
                    entry.api_key = value;
                    entries.push(entry);
                }
            }
        }
    }

    if let Some(cookie) =
        crate::plugin_engine::host_api::resolve_env_value("COMMAND_CODE_SESSION_COOKIE")
    {
        let already_has = entries.iter().any(|item| {
            item.provider_id.trim().eq_ignore_ascii_case("commandcode")
                && !item.session_cookie.trim().is_empty()
        });
        if !already_has {
            if let Some(existing) = entries
                .iter_mut()
                .find(|item| item.provider_id.trim().eq_ignore_ascii_case("commandcode"))
            {
                existing.session_cookie = cookie;
            } else {
                let mut entry = empty_entry(
                    format!("win-commandcode-{}", Uuid::new_v4()),
                    "commandcode",
                    "Main",
                    "GLOBAL",
                );
                entry.session_cookie = cookie;
                entries.push(entry);
            }
        }
    }

    if include_rotating_tokens {
        if let Some(home) = dirs::home_dir() {
            if let Some(claude) = read_claude_cli_entry(&home) {
                let exists = entries
                    .iter()
                    .any(|item| item.provider_id.trim().eq_ignore_ascii_case("claude"));
                if !exists {
                    entries.push(claude);
                }
            }
            if let Some(codex) = read_codex_cli_entry(&home) {
                let exists = entries
                    .iter()
                    .any(|item| item.provider_id.trim().eq_ignore_ascii_case("codex"));
                if !exists {
                    entries.push(codex);
                }
            }
        }
    }

    // Deduplicate by (providerId, region, label) and filter rotating tokens if opted out.
    let mut seen = std::collections::HashSet::new();
    let mut filtered = Vec::new();
    for entry in entries {
        let dedupe_key = (
            entry.provider_id.trim().to_ascii_lowercase(),
            entry.region.trim().to_ascii_uppercase(),
            entry.label.trim().to_ascii_lowercase(),
        );
        if !seen.insert(dedupe_key) {
            continue;
        }
        if !include_rotating_tokens && is_rotating_credential(&entry) {
            skipped_rotating += 1;
            continue;
        }
        filtered.push(entry);
    }

    (filtered, skipped_rotating)
}

fn write_export_file(dir: &Path, content: &str) -> Result<PathBuf, String> {
    if content.len() > MAX_ENVELOPE_BYTES {
        return Err("Credential backup exceeds maximum size (2 MiB)".to_string());
    }
    let path = dir.join(EXPORT_FILE_NAME);
    let partial = path.with_extension("otubak.tmp");
    std::fs::write(&partial, content)
        .and_then(|()| std::fs::rename(&partial, &path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&partial);
            e.to_string()
        })?;
    Ok(path)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[tauri::command]
pub fn export_credential_sync(
    app: tauri::AppHandle,
    passphrase: String,
    include_rotating_tokens: bool,
) -> Result<ExportSyncResult, String> {
    use tauri_plugin_opener::OpenerExt;
    validate_passphrase(&passphrase)?;

    let (credentials, skipped_rotating_count) = gather_export_entries(include_rotating_tokens);
    let exported_count = credentials.len();
    let payload = CredentialSyncPayload {
        schema_version: FORMAT_VERSION,
        exported_at_ms: now_ms(),
        source_platform: "windows".to_string(),
        include_rotating_tokens,
        credentials,
    };

    let envelope_json = encrypt_payload(&payload, &passphrase, DEFAULT_ITERATIONS)?;
    let dir = dirs::download_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| "No Downloads folder".to_string())?;
    let path = write_export_file(&dir, &envelope_json)?;
    if let Err(e) = app.opener().reveal_item_in_dir(&path) {
        log::warn!("credential sync backup saved but not shown in Explorer: {e}");
    }

    Ok(ExportSyncResult {
        path: path.display().to_string(),
        exported_count,
        skipped_rotating_count,
    })
}

#[tauri::command]
pub fn import_credential_sync(
    json: String,
    passphrase: String,
    include_rotating_tokens: bool,
) -> Result<ImportSyncResult, String> {
    let payload = decrypt_payload(&json, &passphrase)?;
    let existing = load_vault_cached();
    let (merged, imported_count, applied_env_count, stored_only_count, skipped_rotating_count) =
        merge_entries(existing, payload.credentials, include_rotating_tokens);
    save_vault(merged)?;

    Ok(ImportSyncResult {
        imported_count,
        applied_env_count,
        stored_only_count,
        skipped_rotating_count,
    })
}

#[tauri::command]
pub fn synced_credentials_status() -> Result<SyncedCredentialsStatus, String> {
    let entries = load_vault_cached();
    let applied_env_count = entries.iter().filter(|e| is_env_mappable(e)).count();
    Ok(SyncedCredentialsStatus {
        count: entries.len(),
        applied_env_count,
    })
}

#[tauri::command]
pub fn clear_synced_credentials() -> Result<(), String> {
    if let Some(path) = vault_path() {
        let _ = std::fs::remove_file(path);
    }
    let mut guard = vault_cache().lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(Vec::new());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL_VECTOR_JSON: &str = r#"{"format":"opentokenusage-credential-sync","version":1,"kdf":"PBKDF2-HMAC-SHA256","iterations":10000,"cipher":"AES-256-GCM","salt":"AAECAwQFBgcICQoLDA0ODw==","nonce":"EBESExQVFhcYGRob","ciphertext":"GWWYHODuNba9gwKVRbTzVd0klKk43Q1FtJS01ARgri6V6GhuVSDEMHoTOSovPZN3qlZhdSDjadJj6Ezgo4B5Z+XYCN15w6W84H8j8xBT5ewxgTKBnCOa9+twFGmSNCCF8XNixzlC2ZDR/Ttlz480YAI1uxDWDXxrmPO7NXcMq3y2GR+5M81Qc720ZFG+sr01h+nS5W4edwh3JBlOd8FaiSRcUPSFyEW8iIkuM9xUA053I/3M8V5msGZtpZsr0pzsm1fKWfELFR0U4FYMr65sM1rVJ/VxMqLaO0c2YRbtSXerZLLXqGM2dBvH52jIvKCTpkbDfGM2W5QFYV0hweqGBYYH6KjLazuclqmNvV+Ah7FdMibgvN/E6uZ1pjhWLAmBnnwlyt7xtRaKHXxO6+ZUyf0kIK9MnQhRXiPpWalyMgQLleomuhwHc1bHKC7rfhJxtNb9bk/OhY2wJVjl1dFTL0UioO4Y+UJ24zB9iOJThYlwkkYEqnfGy0i/GuvJXgt7FQ4IXhqLICi0QPXMM32Ch0s8fpf6I8Va5pxWEtA/glLVKN3xStnMeUuKzdVGJ4s="}"#;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn pbkdf2_matches_canonical_key_hex() {
        let salt: Vec<u8> = (0u8..16).collect();
        let derived = pbkdf2_hmac_sha256_32(b"correct-horse-battery-staple", &salt, 10_000);
        assert_eq!(
            to_hex(&derived),
            "16c628ef1cb72dc78929cbddc035473f3a7b6ac765ebd9c01b1be22776c39749"
        );
    }

    #[test]
    fn decrypts_canonical_cross_platform_test_vector() {
        let payload = decrypt_payload(CANONICAL_VECTOR_JSON, "correct-horse-battery-staple")
            .expect("decrypt canonical vector");
        assert_eq!(payload.schema_version, 1);
        assert_eq!(payload.source_platform, "android");
        assert!(!payload.include_rotating_tokens);
        assert_eq!(payload.credentials.len(), 1);
        let entry = &payload.credentials[0];
        assert_eq!(entry.provider_id, "openrouter");
        assert_eq!(entry.label, "Main");
        assert_eq!(entry.api_key, "sk-or-test-vector-1234");
    }

    #[test]
    fn roundtrip_and_rejections() {
        let mut entry = empty_entry("id-1".into(), "openrouter", "Main", "GLOBAL");
        entry.api_key = "sk-or-roundtrip-key".into();
        let payload = CredentialSyncPayload {
            schema_version: 1,
            exported_at_ms: 1_735_350_000_000,
            source_platform: "windows".into(),
            include_rotating_tokens: false,
            credentials: vec![entry],
        };

        let encrypted = encrypt_payload(&payload, "super-secret-passphrase", 10_000)
            .expect("encrypt roundtrip");
        let decrypted =
            decrypt_payload(&encrypted, "super-secret-passphrase").expect("decrypt roundtrip");
        assert_eq!(decrypted, payload);

        // Wrong passphrase
        assert!(decrypt_payload(&encrypted, "wrong-passphrase-value").is_err());

        // Short passphrase (and verify no trimming!)
        assert!(encrypt_payload(&payload, "short", 10_000).is_err());
        assert!(decrypt_payload(&encrypted, "1234567").is_err());
        assert!(encrypt_payload(&payload, " 123456 ", 10_000).is_ok());

        // Tampered ciphertext
        let mut env: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        let mut ct = BASE64_STANDARD
            .decode(env["ciphertext"].as_str().unwrap())
            .unwrap();
        ct[0] ^= 0x01;
        env["ciphertext"] = serde_json::Value::String(BASE64_STANDARD.encode(ct));
        assert!(decrypt_payload(&env.to_string(), "super-secret-passphrase").is_err());

        // Tampered iterations (out of range low & high)
        let mut env_low: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        env_low["iterations"] = serde_json::json!(9_999);
        assert!(decrypt_payload(&env_low.to_string(), "super-secret-passphrase").is_err());

        let mut env_high: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        env_high["iterations"] = serde_json::json!(1_000_001);
        assert!(decrypt_payload(&env_high.to_string(), "super-secret-passphrase").is_err());

        // Tampered format / version / kdf / cipher (AAD mismatch covered by ciphertext/header checks)
        let mut env_fmt: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        env_fmt["version"] = serde_json::json!(2);
        assert!(decrypt_payload(&env_fmt.to_string(), "super-secret-passphrase").is_err());

        // Oversized input
        let oversized = "x".repeat(MAX_ENVELOPE_BYTES + 1);
        assert!(decrypt_payload(&oversized, "super-secret-passphrase").is_err());
    }

    #[test]
    fn rotating_token_filtering_handles_grok_exception() {
        let mut claude = empty_entry("c1".into(), "claude", "Main", "GLOBAL");
        claude.refresh_token = "rt-1".into();
        assert!(is_rotating_credential(&claude));

        let mut grok_key = empty_entry("g1".into(), "grok", "API", "GLOBAL");
        grok_key.api_key = "crsr_abc".into();
        assert!(!is_rotating_credential(&grok_key));

        let mut grok_rt = empty_entry("g2".into(), "grok", "OAuth", "GLOBAL");
        grok_rt.refresh_token = "rt-g".into();
        assert!(is_rotating_credential(&grok_rt));

        let mut or_entry = empty_entry("o1".into(), "openrouter", "Main", "GLOBAL");
        or_entry.api_key = "sk-or-1".into();
        assert!(!is_rotating_credential(&or_entry));

        let (merged_default, imported, applied, stored_only, skipped) = merge_entries(
            vec![],
            vec![claude.clone(), grok_key.clone(), grok_rt.clone(), or_entry.clone()],
            false,
        );
        assert_eq!(imported, 2);
        assert_eq!(applied, 2);
        assert_eq!(stored_only, 0);
        assert_eq!(skipped, 2);
        assert_eq!(merged_default.len(), 2);

        let (merged_all, imported_all, applied_all, stored_only_all, skipped_all) =
            merge_entries(vec![], vec![claude, grok_key, grok_rt, or_entry], true);
        assert_eq!(imported_all, 4);
        assert_eq!(applied_all, 2);
        assert_eq!(stored_only_all, 2);
        assert_eq!(skipped_all, 0);
        assert_eq!(merged_all.len(), 4);
    }

    #[test]
    fn env_mapping_distinguishes_minimax_regions_and_commandcode() {
        let mut mm_global = empty_entry("m1".into(), "minimax", "Global", "GLOBAL");
        mm_global.api_key = "mm-global-key".into();
        let mut mm_cn = empty_entry("m2".into(), "minimax", "CN", "CN");
        mm_cn.api_key = "mm-cn-key".into();
        let mut kimi = empty_entry("k1".into(), "kimi-api", "Main", "GLOBAL");
        kimi.api_key = "moon-key".into();
        let mut cc = empty_entry("cc1".into(), "commandcode", "Main", "GLOBAL");
        cc.api_key = "cc-api".into();
        cc.session_cookie = "cc-cookie".into();
        let entries = vec![mm_global, mm_cn, kimi, cc];

        assert_eq!(
            resolve_env_from_entries(&entries, "MINIMAX_API_KEY").as_deref(),
            Some("mm-global-key")
        );
        assert_eq!(
            resolve_env_from_entries(&entries, "MINIMAX_CN_API_KEY").as_deref(),
            Some("mm-cn-key")
        );
        assert_eq!(
            resolve_env_from_entries(&entries, "MOONSHOT_API_KEY").as_deref(),
            Some("moon-key")
        );
        assert_eq!(
            resolve_env_from_entries(&entries, "COMMAND_CODE_API_KEY").as_deref(),
            Some("cc-api")
        );
        assert_eq!(
            resolve_env_from_entries(&entries, "COMMAND_CODE_SESSION_COOKIE").as_deref(),
            Some("cc-cookie")
        );
        assert_eq!(
            resolve_env_from_entries(&entries, "UNKNOWN_VAR"),
            None
        );
    }

    #[test]
    fn aad_mismatch_fails_decryption() {
        let salt: [u8; SALT_LEN] = [1u8; SALT_LEN];
        let nonce_bytes: [u8; NONCE_LEN] = [2u8; NONCE_LEN];
        let key = pbkdf2_hmac_sha256_32(b"correct-horse-battery-staple", &salt, 10_000);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: br#"{"schemaVersion":1,"exportedAtMs":0,"sourcePlatform":"android","includeRotatingTokens":false,"credentials":[]}"#,
                    aad: b"wrong-aad",
                },
            )
            .unwrap();
        let env = CredentialSyncEnvelope {
            format: FORMAT_NAME.into(),
            version: FORMAT_VERSION,
            kdf: KDF_NAME.into(),
            iterations: 10_000,
            cipher: CIPHER_NAME.into(),
            salt: BASE64_STANDARD.encode(salt),
            nonce: BASE64_STANDARD.encode(nonce_bytes),
            ciphertext: BASE64_STANDARD.encode(ct),
        };
        let json = serde_json::to_string(&env).unwrap();
        assert!(decrypt_payload(&json, "correct-horse-battery-staple").is_err());
    }
}

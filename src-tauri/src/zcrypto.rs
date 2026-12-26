
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;

pub const PREFIX: &str = "enc:v1:";
/// ZCode 3.18+ 的格式前缀，完整形态是 enc:v2:{source}:{fingerprint}:{payload}
pub const PREFIX_V2: &str = "enc:v2:";
/// source = os 时，密钥存在系统凭据库里所用的服务名
const OS_KEYRING_SERVICE: &str = "ZCode Credential Encryption";

pub const PREFIX: &str = "enc:v1:";

pub fn node_platform_for<'a>(os: &'a str) -> &'a str {
    match os {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    }
}

fn node_os() -> &'static str {
    node_platform_for(std::env::consts::OS)
}

fn pick_username(username: Option<&str>, user: Option<&str>, logname: Option<&str>) -> String {
    username
        .or(user)
        .or(logname)
        .unwrap_or("unknown")
        .to_string()
}

#[cfg(not(windows))]
fn passwd_username() -> Option<String> {
    let out = std::process::Command::new("id")
        .arg("-un")
        .output()
        .ok()?;
    let n = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!n.is_empty()).then_some(n)
}

fn compose_fallback_secret(platform: &str, home: &str, username: &str) -> String {
    format!("zcode-credential-fallback:{}:{}:{}", platform, home, username)
}

pub fn default_secret(home: &Path) -> String {
    if let Ok(s) = std::env::var("ZCODE_CREDENTIAL_SECRET") {
        return s;
    }
    #[cfg(windows)]
    let primary = std::env::var("USERNAME").ok();
    #[cfg(not(windows))]
    let primary = passwd_username().or_else(|| std::env::var("USER").ok());
    let username = pick_username(
        primary.as_deref(),
        std::env::var("USER").ok().as_deref(),
        std::env::var("LOGNAME").ok().as_deref(),
    );
    compose_fallback_secret(node_os(), &home.display().to_string(), &username)
}

fn derive_key(secret: &str) -> [u8; 32] {
    let d = Sha256::digest(secret.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub fn is_encrypted(v: &str) -> bool {
    v.starts_with(PREFIX) || v.starts_with(PREFIX_V2)
}

pub fn decrypt_with_secret(value: &str, secret: &str) -> Result<String, String> {
    if value.starts_with(PREFIX_V2) {
        return decrypt_v2(value, secret);
    }
    decrypt_v1(value, secret)
}

fn decrypt_v1(value: &str, secret: &str) -> Result<String, String> {
    let body = value.strip_prefix(PREFIX).ok_or("不是 enc:v1 格式")?;
    open_payload(body, &derive_key(secret))
}

/// `enc:v2:{source}:{fingerprint}:{payload}`：ZCode 3.18 起的格式，载荷布局与 v1 相同。
/// - source = env：密钥推导与 v1 一致；source = os：密钥在系统凭据库里。
/// - fingerprint：密钥 sha256 十六进制的前 24 位，用来确认拿到的密钥没错。
fn decrypt_v2(value: &str, secret: &str) -> Result<String, String> {
    let parts: Vec<&str> = value.splitn(5, ':').collect();
    if parts.len() != 5 {
        return Err("enc:v2 格式不正确".into());
    }
    let (source, fingerprint, payload) = (parts[2], parts[3], parts[4]);
    let key = match source {
        "env" => derive_key(secret),
        "os" => os_keyring_key()?,
        other => return Err(format!("enc:v2 不支持的密钥来源：{other}")),
    };
    if !key_fingerprint(&key).eq_ignore_ascii_case(fingerprint) {
        return Err("enc:v2 密钥指纹不匹配（拿到的密钥与该值不配对）".into());
    }
    open_payload(payload, &key)
}

/// enc:v1 与 enc:v2 的载荷布局相同：b64url(nonce[12]) . b64url(tag[16]) . b64url(ciphertext)
fn open_payload(payload: &str, key: &[u8; 32]) -> Result<String, String> {
    let parts: Vec<&str> = payload.split('.').collect();
    if parts.len() != 3 {
        return Err("enc 格式不正确".into());
    }
    let nonce_b = URL_SAFE_NO_PAD.decode(parts[0]).map_err(|e| format!("nonce 解码失败：{e}"))?;
    let tag_b = URL_SAFE_NO_PAD.decode(parts[1]).map_err(|e| format!("tag 解码失败：{e}"))?;
    let ct_b = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|e| format!("密文解码失败：{e}"))?;
    if nonce_b.len() != 12 {
        return Err("nonce 长度异常".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败：{e}"))?;
    let mut buf = ct_b;
    buf.extend_from_slice(&tag_b);
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce_b), buf.as_slice())
        .map_err(|_| "解密失败（密钥不匹配或数据损坏）".to_string())?;
    Ok(String::from_utf8_lossy(&pt).to_string())
}

fn key_fingerprint(key: &[u8; 32]) -> String {
    Sha256::digest(key).iter().take(12).map(|b| format!("{b:02x}")).collect()
}

fn parse_key_b64(s: &str) -> Result<[u8; 32], String> {
    let raw = URL_SAFE_NO_PAD.decode(s.trim()).map_err(|e| format!("密钥解码失败：{e}"))?;
    raw.try_into().map_err(|v: Vec<u8>| format!("密钥长度异常：{} 字节", v.len()))
}

/// 系统凭据库里的密钥只取一次；取失败不缓存，免得 ZCode 还没建密钥时把失败记死
fn os_keyring_key() -> Result<[u8; 32], String> {
    static CACHE: OnceLock<[u8; 32]> = OnceLock::new();
    if let Some(k) = CACHE.get() {
        return Ok(*k);
    }
    let k = read_os_keyring_key()?;
    let _ = CACHE.set(k);
    Ok(k)
}

/// 凭据库条目的账号名：credentials.json 绝对路径的 sha256 十六进制（与 ZCode 的算法一致）
fn keyring_account() -> String {
    let path = crate::store::Paths::detect().live_file();
    Sha256::digest(path.to_string_lossy().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn read_os_keyring_key() -> Result<[u8; 32], String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Credentials::{CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC};

    let target: Vec<u16> = std::ffi::OsStr::new(&format!("{}.{}", keyring_account(), OS_KEYRING_SERVICE))
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: target 以 0 结尾；调用成功后 cred 指向一块由 CredFree 负责释放的凭据
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
    if ok == 0 {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(format!("系统凭据库里读不到 ZCode 的加密密钥（CredReadW 错误码 {code}）"));
    }
    // SAFETY: 上面的调用成功保证了 cred 非空且有效；先把内容拷出来，再原样交还
    let blob = unsafe {
        let size = (*cred).CredentialBlobSize as usize;
        let bytes = if size > 0 { std::slice::from_raw_parts((*cred).CredentialBlob, size).to_vec() } else { Vec::new() };
        CredFree(cred.cast::<std::ffi::c_void>());
        bytes
    };
    let units: Vec<u16> = blob.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let text = String::from_utf16(&units).map_err(|e| format!("系统凭据库里的内容不是文本：{e}"))?;
    parse_key_b64(&text)
}

#[cfg(target_os = "macos")]
fn read_os_keyring_key() -> Result<[u8; 32], String> {
    let out = std::process::Command::new("security")
        .args(["find-generic-password", "-a", &keyring_account(), "-s", OS_KEYRING_SERVICE, "-w"])
        .output()
        .map_err(|e| format!("调用 security 失败：{e}"))?;
    if !out.status.success() {
        return Err("系统钥匙串里读不到 ZCode 的加密密钥".into());
    }
    parse_key_b64(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_os_keyring_key() -> Result<[u8; 32], String> {
    let out = std::process::Command::new("secret-tool")
        .args(["lookup", "service", OS_KEYRING_SERVICE, "username", &keyring_account()])
        .output()
        .map_err(|e| format!("调用 secret-tool 失败：{e}"))?;
    if !out.status.success() {
        return Err("系统凭据库（secret-service）里读不到 ZCode 的加密密钥".into());
    }
    parse_key_b64(&String::from_utf8_lossy(&out.stdout))
}

/// 是否还有解不开、仍以 enc: 开头的值（当前 ZCode 的加密方式可能本工具还不支持）
pub fn has_opaque_encrypted(creds: &Value) -> bool {
    creds.as_object().is_some_and(|m| m.values().filter_map(Value::as_str).any(|s| s.starts_with("enc:")))
}

pub fn decrypt_json_opt(value: Option<&str>, secret: &str) -> Option<Value> {
    let v = value?;
    let plain = if is_encrypted(v) { decrypt_with_secret(v, secret).ok()? } else { v.to_string() };
    serde_json::from_str(&plain).ok()
}

pub fn decode_jwt(jwt: &str) -> Option<Value> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    if payload.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn jwt_exp_ms(jwt: &str) -> Option<i64> {
    let p = decode_jwt(jwt)?;
    let exp = p.get("exp")?;
    exp.as_i64().or_else(|| exp.as_f64().map(|f| f as i64))
        .map(|s| s.saturating_mul(1000))
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Identity {
    pub provider: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub user_id: Option<String>,
}

impl Identity {
    pub fn label(&self) -> Option<String> {
        self.display_name
            .clone()
            .or_else(|| self.username.clone())
            .or_else(|| self.email.clone())
    }
}

pub fn identity_with_secret(creds: &Value, secret: &str) -> Identity {
    let mut id = Identity { provider: "bigmodel".into(), ..Default::default() };
    let map = match creds.as_object() {
        Some(m) => m,
        None => return id,
    };
    if let Some(ap) = map.get("oauth:active_provider").and_then(|v| v.as_str()) {
        let plain = if is_encrypted(ap) { decrypt_with_secret(ap, secret).ok() } else { Some(ap.to_string()) };
        if let Some(p) = plain.filter(|p| !p.is_empty()) {
            id.provider = p;
        }
    }
    let ui_key = format!("oauth:{}:user_info", id.provider);
    let ui = map
        .get(ui_key.as_str())
        .and_then(|v| v.as_str())
        .and_then(|v| decrypt_json_opt(Some(v), secret));
    if let Some(ui) = ui {
        id.username = ui.get("username").and_then(|v| v.as_str()).map(String::from);
        id.display_name = ui.get("displayName").and_then(|v| v.as_str()).map(String::from);
        id.email = ui
            .get("email")
            .and_then(|v| v.as_str())
            .or_else(|| ui.get("rawProfile").and_then(|r| r.get("email")).and_then(|v| v.as_str()))
            .map(String::from);
        if let Some(uid) = ui.get("id").filter(|v| !v.is_null()) {
            id.user_id = uid.as_str().map(String::from).or_else(|| serde_json::to_string(uid).ok());
        }
    }
    if id.user_id.is_none() {
        let at_key = format!("oauth:{}:access_token", id.provider);
        if let Some(at) = map.get(at_key.as_str()).and_then(|v| v.as_str()) {
            let plain = if is_encrypted(at) { decrypt_with_secret(at, secret).ok() } else { Some(at.to_string()) };
            if let Some(jwt) = plain.as_deref().and_then(decode_jwt) {
                id.user_id = jwt
                    .get("user_id")
                    .or_else(|| jwt.get("sub"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
            }
        }
    }
    id
}

pub fn account_identity(creds: &Value, home: &Path) -> Identity {
    identity_with_secret(creds, &default_secret(home))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按格式把明文封成密文（算法与 ZCode 一致），用来在不碰真实密钥的前提下测试解密
    fn seal(key: &[u8; 32], plain: &str) -> String {
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let sealed = cipher.encrypt(Nonce::from_slice(&[7u8; 12]), plain.as_bytes()).unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        format!("{}.{}.{}", URL_SAFE_NO_PAD.encode([7u8; 12]), URL_SAFE_NO_PAD.encode(tag), URL_SAFE_NO_PAD.encode(ct))
    }

    fn seal_v2(source: &str, key: &[u8; 32], plain: &str) -> String {
        format!("{}{source}:{}:{}", PREFIX_V2, key_fingerprint(key), seal(key, plain))
    }

    #[test]
    fn plain_values_are_not_touched() {
        assert!(!is_encrypted("zai"));
        assert!(!is_encrypted(""));
        assert!(!has_opaque_encrypted(&serde_json::json!({ "oauth:active_provider": "zai" })));
    }

    #[test]
    fn v1_and_v2_env_use_the_same_secret_derivation() {
        let secret = "zcode-credential-fallback:win32:C:\\Users\\t:t";
        let key = derive_key(secret);
        let v1 = format!("{PREFIX}{}", seal(&key, "zai"));
        let v2 = seal_v2("env", &key, "zai");
        assert!(is_encrypted(&v1) && is_encrypted(&v2));
        assert_eq!(decrypt_with_secret(&v1, secret).unwrap(), "zai");
        assert_eq!(decrypt_with_secret(&v2, secret).unwrap(), "zai");
    }

    #[test]
    fn v2_env_with_another_secret_is_rejected_by_fingerprint() {
        let key = derive_key("secret-a");
        let v2 = seal_v2("env", &key, "zai");
        assert!(decrypt_with_secret(&v2, "secret-b").unwrap_err().contains("指纹不匹配"));
    }

    #[test]
    fn malformed_or_unsupported_v2_values_error_instead_of_panicking() {
        let secret = "s";
        assert!(decrypt_with_secret("enc:v2:os:abc", secret).is_err());
        assert!(decrypt_with_secret("enc:v2:os:00112233445566778899aabb:a.b", secret).is_err());
        assert!(decrypt_with_secret(&seal_v2("kms", &derive_key(secret), "x"), secret).unwrap_err().contains("不支持的密钥来源"));
        assert!(decrypt_with_secret(&format!("{PREFIX}a.b"), secret).is_err());
    }

    #[test]
    fn opaque_values_are_detected() {
        let creds = serde_json::json!({ "a": "plain", "zcodejwttoken": "enc:v2:os:00:still-ciphertext" });
        assert!(has_opaque_encrypted(&creds));
        assert!(!has_opaque_encrypted(&serde_json::json!({ "a": "plain", "b": 42 })));
    }

    #[test]
    fn fingerprint_is_first_24_hex_of_sha256_key() {
        let key = [0u8; 32];
        let want: String = Sha256::digest([0u8; 32]).iter().take(12).map(|b| format!("{b:02x}")).collect();
        assert_eq!(key_fingerprint(&key), want);
        assert_eq!(want.len(), 24);
        assert!(key_fingerprint(&key).chars().all(|c| c.is_ascii_hexdigit()));
    }
}

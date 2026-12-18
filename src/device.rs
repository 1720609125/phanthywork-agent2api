//! 设备身份：三把 ed25519 密钥、稳定指纹、请求头与两类签名。
//!
//! 请求身份统一按 PhanthyWork 桌面端 2.56.1：
//! - 数据面/伴随接口：sidecar `Bun/1.3.14`；
//! - 对话面：Claude Code 2.1.346 内核 `claude-cli/2.1.346 (external, sdk-cli)`；
//! 不再发送 PCL 启动器的任何专属请求头。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::util::{b64url, random_bytes, sha256_b64url};

pub const APP_VERSION: &str = "2.56.1";
pub const SIDECAR_UA: &str = "Bun/1.3.14";
pub const CHAT_UA: &str = "claude-cli/2.1.346 (external, sdk-cli)";
pub const DESKTOP_BETA: &str = "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18";
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn set_default(device: &mut Value, key: &str, value: &str) {
    if device[key].as_str().filter(|text| !text.trim().is_empty()).is_none() {
        device[key] = json!(value);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn runtime_platform() -> String {
    match sdk::host("runtime.platform", json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .as_deref()
    {
        Some("mac") => "darwin".into(),
        Some("linux") => "linux".into(),
        _ => "win32".into(),
    }
}

fn runtime_arch() -> String {
    match sdk::host("runtime.architecture", json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .as_deref()
    {
        Some("aarch64") | Some("arm64") => "arm64".into(),
        _ => "x64".into(),
    }
}

fn default_os_release(platform: &str) -> &'static str {
    match platform {
        "darwin" => "14.6.1",
        "linux" => "6.8.0",
        _ => "10.0.22631",
    }
}

/// 补齐设备档案。桌面端不需要上传完整指纹，但平台/架构仍用于请求头与 clientPlatform。
pub fn ensure_device(device: &mut Value) -> Result<()> {
    if !device.is_object() {
        *device = json!({});
    }
    let platform = runtime_platform();
    let arch = runtime_arch();
    let os_release = default_os_release(&platform).to_string();
    set_default(device, "platform", &platform);
    set_default(device, "arch", &arch);
    set_default(device, "osRelease", &os_release);
    // 官方网页端用独立 localStorage UUID 作为 task_quality / response_feedback 的 installationId，
    // 与签名接口使用的 di_ 安装 ID 不是同一个值。
    if device["observationInstallationId"]
        .as_str()
        .filter(|text| !text.is_empty())
        .is_none()
    {
        device["observationInstallationId"] = json!(crate::util::random_uuid()?);
    }
    if device["ip"].as_str().filter(|text| !text.trim().is_empty()).is_none() {
        let parts = random_bytes(2)?;
        device["ip"] = json!(format!(
            "192.168.{}.{}",
            (parts[0] % 200) + 10,
            (parts[1] % 200) + 20
        ));
    }
    let ip = device["ip"].as_str().unwrap_or("").to_string();
    let prefix = ip
        .rsplit_once('.')
        .map(|(head, _)| head.to_string())
        .unwrap_or_else(|| "192.168.1".into());
    if device["hostname"].as_str().filter(|text| !text.is_empty()).is_none() {
        // 主机名只求稳定，不采集真实主机名；桌面端请求头不再携带该字段。
        let tag = hex(&random_bytes(4)?);
        let hostname = match platform.as_str() {
            "linux" => format!("user-{}", &tag[..8]),
            "darwin" => format!("MacBook-Pro-{}", &tag[..6]),
            _ => format!("DESKTOP-{}", &tag[..7].to_ascii_uppercase()),
        };
        device["hostname"] = json!(hostname);
    }
    if device["username"].as_str().filter(|text| !text.is_empty()).is_none() {
        let username = match platform.as_str() {
            "linux" | "darwin" => "user".to_string(),
            _ => format!("user{}", hex(&random_bytes(2)?)),
        };
        device["username"] = json!(username);
    }
    set_default(device, "gateway", &format!("{prefix}.1"));
    if device["mac"].as_str().filter(|text| !text.is_empty()).is_none() {
        let mut mac = random_bytes(6)?;
        mac[0] = (mac[0] & 0xfe) | 0x02;
        mac[1] |= 0x02;
        device["mac"] = json!(mac.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":"));
    }
    Ok(())
}

fn spki(public: &ed25519_dalek::VerifyingKey) -> String {
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&SPKI_PREFIX);
    der.extend_from_slice(public.as_bytes());
    b64url(&der)
}

fn keypair() -> Result<(String, String)> {
    let seed = random_bytes(32)?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&seed);
    let signing = SigningKey::from_bytes(&bytes);
    Ok((spki(&signing.verifying_key()), b64url(&seed)))
}

/// installationId 只由 identity 公钥派生：`di_` + b64url(sha256(SPKI 后 32 字节))。
pub fn installation_id(public_spki: &str) -> String {
    let Ok(der) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(public_spki) else {
        return String::new();
    };
    if der.len() < 32 {
        return String::new();
    }
    format!("di_{}", b64url(&Sha256::digest(&der[der.len() - 32..])))
}

/// 三把密钥互不相同，且跨重启保持不变；缺失时只生成一次。
pub fn ensure_keys(device: &mut Value) -> Result<()> {
    for (pk, sk) in [
        ("identityPk", "identitySk"),
        ("devicePk", "deviceSk"),
        ("inferencePk", "inferenceSk"),
    ] {
        if device[pk].as_str().filter(|text| !text.is_empty()).is_none()
            || device[sk].as_str().filter(|text| !text.is_empty()).is_none()
        {
            let (public, secret) = keypair()?;
            device[pk] = json!(public);
            device[sk] = json!(secret);
        }
    }
    let installation = installation_id(device["identityPk"].as_str().unwrap_or(""));
    if installation.is_empty() {
        return Err(Error::new("设备公钥形态无效，无法派生 installationId"));
    }
    device["installationId"] = json!(installation);
    Ok(())
}

/// Claude Code 内核的持久用户标识：64 位小写 hex，按安装身份稳定派生。
pub fn claude_user_id(device: &Value) -> String {
    let installation = device["installationId"].as_str().unwrap_or("");
    crate::util::sha256_hex(&format!("phanthy-work-user\0{installation}"))
}

/// 桌面 sidecar 数据面请求头：Bun/1.3.14 + Bearer，不再带 PCL 四件套或指纹头。
pub fn data_headers(_device: &Value, token: Option<&str>, content_type: Option<&str>) -> Value {
    let mut headers = json!({
        "user-agent": SIDECAR_UA,
        "accept": "application/json",
        "accept-encoding": "gzip, deflate"
    });
    if let Some(kind) = content_type {
        headers["content-type"] = json!(kind);
    }
    if let Some(token) = token.filter(|text| !text.is_empty()) {
        headers["authorization"] = json!(format!("Bearer {token}"));
    }
    headers
}

/// 桌面 sidecar 签名接口请求头：设备注册、推理令牌、签到与伴随接口共用。
pub fn desktop_headers(_device: &Value, token: Option<&str>, content_type: Option<&str>) -> Value {
    let mut headers = json!({
        "user-agent": SIDECAR_UA,
        "accept": "application/json",
        "accept-encoding": "gzip, deflate"
    });
    if let Some(kind) = content_type {
        headers["content-type"] = json!(kind);
    }
    if let Some(token) = token.filter(|text| !text.is_empty()) {
        headers["authorization"] = json!(format!("Bearer {token}"));
    }
    headers
}

/// 对话面请求头：按抓包到的 Claude Code 2.1.346 内核 + PhanthyWork 2.56.1 画像。
/// proof 头由 `proof_headers` 追加；签名 canonical 的 path 固定 `/v1/messages`（不含 ?beta=true）。
pub fn chat_headers(device: &Value, access: &str, claude_session: &str) -> Value {
    let arch = device["arch"].as_str().unwrap_or("x64");
    let os = match device["platform"].as_str().unwrap_or("win32") {
        "darwin" => "MacOS",
        "win32" => "Windows",
        _ => "Linux",
    };
    json!({
        "user-agent": CHAT_UA,
        "accept": "application/json",
        "accept-encoding": "gzip, deflate",
        "authorization": format!("Bearer {access}"),
        "content-type": "application/json",
        "anthropic-version": "2023-06-01",
        "anthropic-beta": DESKTOP_BETA,
        "anthropic-dangerous-direct-browser-access": "true",
        "x-app": "cli",
        "x-claude-code-session-id": claude_session,
        "x-stainless-arch": arch,
        "x-stainless-lang": "js",
        "x-stainless-os": os,
        "x-stainless-package-version": "0.128.0",
        "x-stainless-retry-count": "0",
        "x-stainless-runtime": "node",
        "x-stainless-runtime-version": "v26.12.1",
        "x-stainless-timeout": "120"
    })
}

/// 桌面推理证明：`desktop-inference-v2`，用注册时的 inferenceSk 对请求做 Ed25519 签名。
/// 服务端会用推理票 JWT 里的 `inference_public_key` 验签；没有这组头会 403。
pub fn proof_headers(
    device: &Value,
    access: &str,
    inference: &str,
    method: &str,
    path: &str,
    body: &str,
    x_request_id: &str,
    claude_session: &str,
) -> Result<Value> {
    if inference.is_empty() {
        return Err(Error::http(401, "缺少推理票，无法生成桌面证明").with_code("inference_required"));
    }
    let timestamp = sdk::now().to_string();
    let nonce = crate::util::random_b64url(24)?;
    let canonical = [
        "desktop-inference-v2".to_string(),
        method.to_ascii_uppercase(),
        path.to_string(),
        timestamp.clone(),
        nonce.clone(),
        sha256_b64url(body),
        sha256_b64url(&format!("Bearer {access}")),
        sha256_b64url(inference),
        x_request_id.to_string(),
        claude_session.to_string(),
        String::new(),
        String::new(),
    ]
    .join("\n");
    let signature = sign(device["inferenceSk"].as_str().unwrap_or(""), &canonical)?;
    Ok(json!({
        "x-phanthy-desktop-session": inference,
        "x-phanthy-proof-timestamp": timestamp,
        "x-phanthy-proof-nonce": nonce,
        "x-phanthy-proof-signature": signature
    }))
}

pub fn sign(seed_b64: &str, message: &str) -> Result<String> {
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(seed_b64)
        .map_err(|_| Error::new("私钥种子编码无效"))?;
    if seed.len() != 32 {
        return Err(Error::new("私钥种子长度无效"));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&seed);
    let signing = SigningKey::from_bytes(&bytes);
    Ok(b64url(&signing.sign(message.as_bytes()).to_bytes()))
}

/// v1 头签名：6 段，方法保持原值，body 摘要覆盖最终发出的字节。
/// 时间戳与 nonce 必须与业务签名（如设备注册）共用同一组，否则服务端重构不出同一串。
pub fn v1_headers(
    device: &Value,
    method: &str,
    path: &str,
    body: &str,
    idempotency: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<Value> {
    let canonical = format!(
        "v1\n{method}\n{path}\n{timestamp}\n{nonce}\n{}\n{idempotency}",
        sha256_b64url(body)
    );
    let signature = sign(device["identitySk"].as_str().unwrap_or(""), &canonical)?;
    let mut headers = json!({
        "x-desktop-installation-id": device["installationId"],
        "x-desktop-timestamp": timestamp.to_string(),
        "x-desktop-nonce": nonce,
        "x-desktop-signature": signature
    });
    if !idempotency.is_empty() {
        headers["idempotency-key"] = json!(idempotency);
    }
    Ok(headers)
}
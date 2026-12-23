//! 设备身份：三把 ed25519 密钥、稳定指纹、请求头与两类签名。
//!
//! 请求身份按 PhanthyWork 桌面端 + 新版内核 `phanthy-codeo` 0.2.22：
//! - 数据面/伴随接口：sidecar `Bun/1.3.14`；
//! - 对话面：`phanthy-codeo/0.2.22`（AI SDK Anthropic 协议，经 sidecar 透传并加 desktop-inference-v2 证明）。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::profile;
use crate::util::{b64url, iso8601_ms, random_bytes, sha256_b64url};

pub const APP_VERSION: &str = "2.56.2";
pub const SIDECAR_UA: &str = "Bun/1.3.14";
pub const CODEO_VERSION: &str = "0.2.22";
pub const CODEO_UA: &str = "phanthy-codeo/0.2.22";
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

#[allow(dead_code)]
pub fn runtime_platform() -> String {
    match sdk::host("runtime.platform", json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .map(|text| text.to_ascii_lowercase())
        .as_deref()
    {
        Some("mac" | "macos" | "darwin" | "osx") => "darwin".into(),
        Some("linux") => "linux".into(),
        Some("win" | "windows" | "win32") => "win32".into(),
        _ => "win32".into(),
    }
}

#[allow(dead_code)]
pub fn runtime_arch() -> String {
    match sdk::host("runtime.architecture", json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .map(|text| text.to_ascii_lowercase())
        .as_deref()
    {
        Some("aarch64" | "arm64" | "arm64e") => "arm64".into(),
        Some("x86_64" | "x64" | "amd64") => "x64".into(),
        _ => "x64".into(),
    }
}

fn has_identity(device: &Value) -> bool {
    device["clientProfile"].as_str().is_some_and(|text| !text.trim().is_empty())
        || device["platform"].as_str().is_some_and(|text| !text.trim().is_empty())
        || device["arch"].as_str().is_some_and(|text| !text.trim().is_empty())
        || device["installationId"].as_str().is_some_and(|text| !text.trim().is_empty())
}

/// 补齐设备档案。新设备按选择的画像（未选择则默认 macOS Apple Silicon）建档；
/// 已有账号保留原平台字段，只在缺少 `clientProfile` 时按现有 platform/arch 迁移标记。
pub fn ensure_device(device: &mut Value) -> Result<()> {
    ensure_device_with_profile(device, None)
}

pub fn ensure_device_with_profile(device: &mut Value, requested_profile: Option<&str>) -> Result<()> {
    if !device.is_object() {
        *device = json!({});
    }
    let selected = if has_identity(device) {
        let existing = profile::current(device);
        if device["clientProfile"]
            .as_str()
            .filter(|text| !text.trim().is_empty())
            .is_none()
        {
            device["clientProfile"] = json!(existing);
        }
        existing.to_string()
    } else {
        let id = requested_profile
            .and_then(profile::normalize)
            .unwrap_or(profile::DEFAULT_PROFILE);
        let selected = profile::get(id).unwrap_or(&profile::PROFILES[0]);
        device["clientProfile"] = json!(selected.id);
        device["platform"] = json!(selected.platform);
        device["arch"] = json!(selected.arch);
        device["osRelease"] = json!(selected.os_release);
        selected.id.to_string()
    };
    let selected = profile::get(&selected).unwrap_or(&profile::PROFILES[0]);
    let platform = selected.platform;
    set_default(device, "platform", platform);
    set_default(device, "arch", selected.arch);
    set_default(device, "osRelease", selected.os_release);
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
        let hostname = match platform {
            "linux" => format!("user-{}", &tag[..8]),
            "darwin" => format!("MacBook-Pro-{}.local", tag[..6].to_ascii_uppercase()),
            _ => format!("DESKTOP-{}", &tag[..7].to_ascii_uppercase()),
        };
        device["hostname"] = json!(hostname);
    }
    if device["username"].as_str().filter(|text| !text.is_empty()).is_none() {
        let username = match platform {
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

/// 已有账号切换画像：保留三把密钥、installationId 与 observationInstallationId，
/// 重建该画像的平台与伪造网络字段，并清空旧注册/推理票，失败时由调用方保留旧快照。
pub fn switch_device_profile(device: &mut Value, profile_id: &str) -> Result<&'static profile::Profile> {
    let target = profile::parse(profile_id)?;
    if !device.is_object() {
        *device = json!({});
    }
    for key in [
        "clientProfile",
        "platform",
        "arch",
        "osRelease",
        "hostname",
        "username",
        "ip",
        "gateway",
        "mac",
    ] {
        if let Some(object) = device.as_object_mut() {
            object.remove(key);
        }
    }
    device["clientProfile"] = json!(target.id);
    device["registeredAt"] = json!(0);
    device["inferenceToken"] = json!("");
    device["inferenceExp"] = json!(0);
    ensure_device_with_profile(device, Some(target.id))?;
    ensure_keys(device)?;
    Ok(target)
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

fn extract_ipv4s(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let parts: Vec<&str> = text[start..i].split('.').collect();
            if parts.len() == 4
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.parse::<u16>().is_ok_and(|n| n <= 255))
            {
                let normalized = parts
                    .iter()
                    .map(|part| part.parse::<u16>().unwrap_or(0).to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                out.push(normalized);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn push_unique(out: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
}

fn ipv4_net_broadcast(ip: &str) -> (String, String) {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|part| part.parse::<u16>().is_ok_and(|n| n <= 255)) {
        let prefix = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
        return (format!("{prefix}.0"), format!("{prefix}.255"));
    }
    ("192.168.1.0".into(), "192.168.1.255".into())
}

/// 新版内核 codeo 的 `x-phanthy-cli-device`：base64url(JSON)。
/// 字段与 `phanthy-codeo` 的 `DZo()` 一致（version/collectedAt/cliVersion/hostname/username/
/// platform/arch/osRelease/ipCandidates/networkInterfaces/routes/defaultGateway），
/// 但只使用插件设备档案里的稳定虚拟指纹，不采集真实主机信息。
pub fn cli_device_header(device: &Value) -> String {
    let platform = device["platform"].as_str().unwrap_or("darwin");
    let arch = device["arch"].as_str().unwrap_or("arm64");
    let os_release = device["osRelease"]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .unwrap_or_else(|| profile::os_release_for(platform, arch));
    let hostname = device["hostname"].as_str().unwrap_or("MacBook-Pro-000000.local");
    let username = device["username"].as_str().unwrap_or("user");
    let ip = device["ip"].as_str().unwrap_or("192.168.1.20");
    let gateway = device["gateway"].as_str().unwrap_or("192.168.1.1");
    let mac = device["mac"].as_str().unwrap_or("02:00:00:00:00:01");
    let (network, broadcast) = ipv4_net_broadcast(ip);
    let (iface_name, loopback_name) = match platform {
        "darwin" => ("en0", "lo0"),
        "linux" => ("eth0", "lo"),
        _ => ("Ethernet", "Loopback Pseudo-Interface 1"),
    };
    let cidr = format!("{ip}/24");
    let main_iface = json!({
        "name": iface_name,
        "address": ip,
        "family": "IPv4",
        "internal": false,
        "cidr": cidr,
        "netmask": "255.255.255.0",
        "mac": mac
    });
    let loop_iface = json!({
        "name": loopback_name,
        "address": "127.0.0.1",
        "family": "IPv4",
        "internal": true,
        "cidr": "127.0.0.1/8",
        "netmask": "255.0.0.0",
        "mac": "00:00:00:00:00:00"
    });
    // 官方 macOS codeo 内部执行 `route -n get default`，只保留以 default 开头或含 IPv4 的行；
    // 实际输出里只有 gateway 行命中，故 routes 为 `gateway: x.x.x.1`，不能沿用 Windows route print。
    let routes = match platform {
        "darwin" => vec![format!("gateway: {gateway}")],
        "linux" => vec![
            format!("default via {gateway} dev eth0 proto dhcp src {ip} metric 100"),
            format!("{network}/24 dev eth0 proto kernel scope link src {ip} metric 100"),
        ],
        _ => vec![
            format!("0.0.0.0          0.0.0.0      {gateway}    {ip}     25"),
            format!("{network}        255.255.255.0            On-link         {ip}    281"),
            format!("{broadcast}  255.255.255.255            On-link         {ip}    281"),
            "127.0.0.0        255.0.0.0            On-link         127.0.0.1    331".to_string(),
            "224.0.0.0        240.0.0.0            On-link         127.0.0.1    331".to_string(),
            format!("255.255.255.255  255.255.255.255            On-link         {ip}    281"),
        ],
    };
    let mut ip_candidates = Vec::new();
    for iface in [&main_iface, &loop_iface] {
        for key in ["address", "cidr", "netmask", "name", "mac"] {
            if let Some(text) = iface[key].as_str() {
                push_unique(&mut ip_candidates, extract_ipv4s(text));
            }
        }
    }
    for route in &routes {
        push_unique(&mut ip_candidates, extract_ipv4s(route));
    }
    push_unique(&mut ip_candidates, extract_ipv4s(gateway));
    let payload = json!({
        "version": 1,
        "collectedAt": iso8601_ms(sdk::now()),
        "cliVersion": CODEO_VERSION,
        "hostname": hostname,
        "username": username,
        "platform": platform,
        "arch": arch,
        "osRelease": os_release,
        "ipCandidates": ip_candidates,
        "networkInterfaces": [main_iface, loop_iface],
        "routes": routes,
        "defaultGateway": gateway
    });
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    b64url(text.as_bytes())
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

/// 对话面请求头：按新版 `phanthy-codeo 0.2.22` 内核直连抓包画像。
/// 最终上游请求由桌面 sidecar 透明转发：把 `x-phanthy-session` 同步写入
/// `x-claude-code-session-id` 并追加 desktop-inference-v2 证明头。
/// 不再发送旧 Claude Code 的 x-stainless / x-app / anthropic-beta 等头。
pub fn chat_headers(device: &Value, access: &str, codeo_session: &str) -> Value {
    json!({
        "user-agent": CODEO_UA,
        "accept": "*/*",
        "accept-encoding": "gzip, deflate",
        "authorization": format!("Bearer {access}"),
        "content-type": "application/json",
        "anthropic-version": "2023-06-01",
        "x-phanthy-client-source": "cli",
        "x-phanthy-product": "phanthy_code",
        "x-phanthy-cli-device": cli_device_header(device),
        "x-phanthy-client": "cli",
        "x-phanthy-project": "global",
        "x-phanthy-session": codeo_session,
        "x-claude-code-session-id": codeo_session
    })
}

/// 桌面推理证明：`desktop-inference-v2`，用注册时的 inferenceSk 对请求做 Ed25519 签名。
/// 服务端会用推理票 JWT 里的 `inference_public_key` 验签；没有这组头会 403。
/// `session_id` 传入最终 `x-claude-code-session-id` 值（新版内核为 `x-phanthy-session` 的 `ses_...`）。
pub fn proof_headers(
    device: &Value,
    access: &str,
    inference: &str,
    method: &str,
    path: &str,
    body: &str,
    x_request_id: &str,
    session_id: &str,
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
        session_id.to_string(),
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
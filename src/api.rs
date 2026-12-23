//! 云端数据面的最小封装：资料、设备注册、推理令牌、账单与额度。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account::view;
use crate::device::{self, APP_VERSION};
use crate::util::{pick_str, random_b64url, redact};

pub const BASE: &str = "https://code.phanthy.com";
pub const CLIENT_ID: &str = "phanthy-code-cli";
pub const SCOPE: &str = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload";
pub const CALLBACK: &str = "https://code.phanthy.com/oauth/code/success";
pub const REGISTER_PATH: &str = "/api/oauth/desktop-installations/register";
pub const SUMMARY_PATH: &str = "/api/oauth/activities/summary";
const INFERENCE_LEAD_MS: i64 = 30_000;

pub fn base(secret: &Value) -> String {
    secret["baseUrl"]
        .as_str()
        .filter(|text| !text.is_empty())
        .unwrap_or(BASE)
        .trim_end_matches('/')
        .to_string()
}

/// 无签名的只读 GET：桌面 sidecar 身份（资料、模型、额度）。
pub fn get(secret: &Value, token: &str, path: &str, query: &str) -> Result<(u16, Value)> {
    get_with(secret, token, path, query, false)
}

/// 无签名的桌面端 GET：只给注册前的 accountScope 查询用。
pub fn get_desktop(secret: &Value, token: &str, path: &str, query: &str) -> Result<(u16, Value)> {
    get_with(secret, token, path, query, true)
}

fn get_with(secret: &Value, token: &str, path: &str, query: &str, desktop: bool) -> Result<(u16, Value)> {
    let device = secret["device"].clone();
    let headers = if desktop {
        device::desktop_headers(&device, Some(token), None)
    } else {
        device::data_headers(&device, Some(token), None)
    };
    let response = http::open_timeout(
        "GET",
        &format!("{}{path}{query}", base(secret)),
        headers,
        None,
        15_000,
    )?;
    let status = response.status;
    let headers = response.headers.clone();
    let bytes = decode(&headers, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

/// 带 v1 签名的请求：设备注册、签到与推理令牌换票。
pub fn signed(
    secret: &Value,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    idempotency: &str,
) -> Result<(u16, Value)> {
    signed_query(secret, token, method, path, "", body, idempotency)
}

/// 路径与 query 分开传：canonical 只覆盖 path，URL 才拼 query。
pub fn signed_query(
    secret: &Value,
    token: &str,
    method: &str,
    path: &str,
    query: &str,
    body: Option<&Value>,
    idempotency: &str,
) -> Result<(u16, Value)> {
    let timestamp = sdk::now();
    let nonce = random_b64url(24)?;
    send_signed(secret, token, method, path, query, body, idempotency, timestamp, &nonce)
}

/// 与业务签名共用时间戳/nonce 的版本：设备注册的 canonical 与 v1 头必须同源。
fn send_signed(
    secret: &Value,
    token: &str,
    method: &str,
    path: &str,
    query: &str,
    body: Option<&Value>,
    idempotency: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<(u16, Value)> {
    let device = secret["device"].clone();
    let body_text = body.map(|value| value.to_string()).unwrap_or_default();
    let content_type = if body.is_some() { Some("application/json") } else { None };
    let mut headers = device::desktop_headers(&device, Some(token), content_type);
    let signed = device::v1_headers(&device, method, path, &body_text, idempotency, timestamp, nonce)?;
    for (key, value) in signed.as_object().into_iter().flatten() {
        headers[key] = value.clone();
    }
    let response = if body_text.is_empty() {
        http::open_raw_timeout(method, &format!("{}{path}{query}", base(secret)), headers, None, 20_000)?
    } else {
        http::open_raw_timeout(
            method,
            &format!("{}{path}{query}", base(secret)),
            headers,
            Some(body_text.as_bytes()),
            30_000,
        )?
    };
    let status = response.status;
    let response_headers = response.headers.clone();
    let bytes = decode(&response_headers, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

/// 桌面 sidecar 伴随接口 GET：`Bun/1.3.14` + `accept: */*`，只用于拉取反馈等只读动作。
pub fn companion_get(secret: &Value, token: &str, path: &str, query: &str) -> Result<(u16, Value)> {
    let mut headers = device::desktop_headers(&secret["device"], Some(token), Some("application/json"));
    headers["accept"] = json!("*/*");
    let response = http::open_timeout(
        "GET",
        &format!("{}{path}{query}", base(secret)),
        headers,
        None,
        15_000,
    )?;
    let status = response.status;
    let headers = response.headers.clone();
    let bytes = decode(&headers, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

/// 桌面 sidecar 伴随接口 POST：task_quality / usage/requests 上报。
pub fn companion_post(secret: &Value, token: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
    let mut headers = device::desktop_headers(&secret["device"], Some(token), Some("application/json"));
    headers["accept"] = json!("*/*");
    let text = body.to_string();
    let response = http::open_raw_timeout(
        "POST",
        &format!("{}{path}", base(secret)),
        headers,
        Some(text.as_bytes()),
        15_000,
    )?;
    let status = response.status;
    let headers = response.headers.clone();
    let bytes = decode(&headers, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

pub fn decode(headers: &Value, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let encoding = headers["content-encoding"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !encoding.contains("gzip") {
        return Ok(bytes);
    }
    let mut out = Vec::new();
    let mut decoder = flate2::read::GzDecoder::new(bytes.as_slice());
    std::io::Read::read_to_end(&mut decoder, &mut out)
        .map_err(|_| Error::new("上游 gzip 解压失败"))?;
    Ok(out)
}

pub fn profile(secret: &Value, token: &str) -> Result<Value> {
    let (status, body) = get(secret, token, "/api/oauth/profile", "")?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, &body));
    }
    Ok(body)
}

/// 注册前拿 accountScope 必须用桌面端身份，和随后 register 的 installation 对齐。
pub fn profile_desktop(secret: &Value, token: &str) -> Result<Value> {
    let (status, body) = get_desktop(secret, token, "/api/oauth/profile", "")?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, &body));
    }
    Ok(body)
}

pub fn models(secret: &Value, token: &str) -> Result<Value> {
    let (status, body) = get(secret, token, "/api/phanthy_code/models", "")?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, &body));
    }
    Ok(body)
}

/// 确保设备已注册且持有可用推理令牌；返回推理令牌。
///
/// 与上一版实现的差别：整个流程在一把账号锁里，注册与换票共用同一份 CAS 基准，
/// 并发对话不会重复注册或互相覆盖令牌。
pub fn prepare(
    secret: &mut Value,
    original: &Value,
    token: &str,
    force_inference: bool,
) -> Result<String> {
    let _lock = sdk::AccountLock::acquire()?;
    let before = secret["device"].clone();
    let inference = ensure_active(secret, token, force_inference)?;
    if secret["device"] != before {
        let _ = sdk::host(
            "account.update",
            json!({ "expect": original, "secret": secret.clone(), "public": view(secret) }),
        );
    }
    Ok(inference)
}

/// 只执行设备补全、注册与换推理票，不写账号存储；失败时调用方仍保留原快照。
pub fn ensure_active(secret: &mut Value, token: &str, force_inference: bool) -> Result<String> {
    let mut device = secret["device"].clone();
    device::ensure_device(&mut device)?;
    device::ensure_keys(&mut device)?;

    if device["accountScope"]
        .as_str()
        .filter(|text| !text.is_empty())
        .is_none()
    {
        let body = profile_desktop(secret, token)?;
        let scope = pick_str(&body["account"], &["uuid", "id"]);
        if scope.is_empty() {
            return Err(Error::http(502, "账号档案缺少 account.uuid，无法建立设备身份"));
        }
        device["accountScope"] = json!(scope);
    }

    secret["device"] = device;
    if secret["device"]["registeredAt"].as_i64().unwrap_or(0) == 0 {
        register_current_device(secret, token)?;
    }
    if force_inference || !inference_ready(&secret["device"]) {
        mint_inference(secret, token)?;
    }
    Ok(secret["device"]["inferenceToken"]
        .as_str()
        .unwrap_or("")
        .to_string())
}

fn register_current_device(secret: &mut Value, token: &str) -> Result<()> {
    let device = secret["device"].clone();
    let timestamp = sdk::now();
    let nonce = random_b64url(24)?;
    let body = register_body(&device, timestamp, &nonce)?;
    let idempotency = format!(
        "register:{}:{}-{}",
        device["installationId"].as_str().unwrap_or(""),
        device["platform"].as_str().unwrap_or("win32"),
        device["arch"].as_str().unwrap_or("x64")
    );
    let (status, response) = send_signed(
        secret,
        token,
        "POST",
        REGISTER_PATH,
        "",
        Some(&body),
        &idempotency,
        timestamp,
        &nonce,
    )?;
    if !(200..300).contains(&status) {
        if status == 409 {
            return Err(Error::http(409, "该账号已在官方桌面端绑定另一台设备（409），推理面不可用；模型目录、额度与签到仍可正常使用。")
                .with_code("device_binding_conflict"));
        }
        return Err(http_error(status, &response));
    }
    let mut device = secret["device"].clone();
    device["registeredAt"] = json!(sdk::now());
    device["inferenceToken"] = json!("");
    device["inferenceExp"] = json!(0);
    secret["device"] = device;
    Ok(())
}

fn mint_inference(secret: &mut Value, token: &str) -> Result<()> {
    let device = secret["device"].clone();
    let body = json!({ "inference_public_key": device["inferencePk"] });
    let (status, response) = signed(secret, token, "POST", SUMMARY_PATH, Some(&body), "")?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, &response));
    }
    let minted = pick_str(&response, &["desktop_inference_token", "inference_token"]);
    if minted.is_empty() {
        return Err(Error::http(502, "活动汇总没有返回 desktop_inference_token"));
    }
    let mut device = secret["device"].clone();
    device["inferenceToken"] = json!(minted);
    device["inferenceExp"] = json!(jwt_exp_ms(&minted));
    secret["device"] = device;
    Ok(())
}

/// 已有账号切换客户端画像：保留同一套设备密钥 / installationId / observationInstallationId，
/// 更新平台画像后清空旧推理票，用同一设备重新注册并换票；任一步失败都不写入新快照。
pub fn switch_profile(raw_profile: &str) -> Result<Value> {
    let target = crate::profile::parse(raw_profile)?;
    let _ = crate::account::ensure(false)?;
    let _lock = sdk::AccountLock::acquire()?;
    let record = sdk::account()?;
    let original = record["secret"].clone();
    if !original["device"].is_object() {
        return Err(Error::http(400, "账号缺少设备档案，请重新登录后再切换"));
    }
    let current_profile = crate::profile::current(&original["device"]);
    let same_platform = original["device"]["platform"].as_str() == Some(target.platform)
        && original["device"]["arch"].as_str() == Some(target.arch);
    if current_profile == target.id && same_platform && original["device"]["registeredAt"].as_i64().unwrap_or(0) > 0 {
        let missing_marker = original["device"]["clientProfile"]
            .as_str()
            .filter(|text| !text.trim().is_empty())
            .is_none();
        let mut current = original.clone();
        if missing_marker {
            current["device"]["clientProfile"] = json!(target.id);
            let updated = sdk::host(
                "account.update",
                json!({ "expect": original, "secret": current.clone(), "public": view(&current) }),
            )?;
            if updated["updated"] != true {
                return Err(Error::http(409, "账号在切换画像期间已变化，请重试").with_code("account_changed"));
            }
        }
        return Ok(switch_result(target, &current["device"], false));
    }

    let token = original["accessToken"]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::http(401, "账号缺少可用 access_token，请重试").with_code("token_expired"))?
        .to_string();
    let mut candidate = original.clone();
    let mut device = candidate["device"].clone();
    device::switch_device_profile(&mut device, target.id)?;
    candidate["device"] = device;
    ensure_active(&mut candidate, &token, true).map_err(|error| {
        if error.status == Some(409) {
            Error::http(409, format!("切换画像失败，已保留原账号设备快照：{}", error.message))
                .with_code("profile_switch_rejected")
        } else {
            error
        }
    })?;
    let updated = sdk::host(
        "account.update",
        json!({ "expect": original, "secret": candidate.clone(), "public": view(&candidate) }),
    )?;
    if updated["updated"] != true {
        return Err(Error::http(409, "账号在切换画像期间已变化，请重试").with_code("account_changed"));
    }
    Ok(switch_result(target, &candidate["device"], true))
}

fn switch_result(profile: &crate::profile::Profile, device: &Value, changed: bool) -> Value {
    let inference = device["inferenceToken"].as_str().unwrap_or("");
    json!({
        "ok": true,
        "changed": changed,
        "clientProfile": profile.id,
        "platform": device["platform"],
        "arch": device["arch"],
        "osRelease": device["osRelease"],
        "installationId": device["installationId"],
        "observationInstallationId": device["observationInstallationId"],
        "inferenceReady": !inference.is_empty()
    })
}

/// 403 后强制换一枚推理令牌：调用方只有不可变快照，这里自己做一份可变副本。
#[allow(dead_code)]
pub fn remint(secret: &Value, token: &str) -> Result<String> {
    let mut copy = secret.clone();
    prepare(&mut copy, secret, token, true)
}

fn register_body(device: &Value, timestamp: i64, nonce: &str) -> Result<Value> {
    let scope = device["accountScope"].as_str().unwrap_or("");
    let installation = device["installationId"].as_str().unwrap_or("");
    let identity_pk = device["identityPk"].as_str().unwrap_or("");
    let inference_pk = device["inferencePk"].as_str().unwrap_or("");
    if scope.is_empty() || installation.is_empty() || identity_pk.is_empty() {
        return Err(Error::new("设备注册参数不完整"));
    }
    // 第 5 段是推理公钥，不是 identity 公钥的重复。
    let canonical = format!(
        "desktop-device-v1\n{scope}\n{installation}\n{identity_pk}\n{inference_pk}\n{timestamp}\n{nonce}"
    );
    let signature = device::sign(device["deviceSk"].as_str().unwrap_or(""), &canonical)?;
    Ok(json!({
        "public_key": identity_pk,
        "edition": "phanthy_work",
        "platform": match device["platform"].as_str().unwrap_or("win32") {
            "linux" => "linux",
            "darwin" => "macos",
            _ => "windows",
        },
        "version": APP_VERSION,
        "device_public_key": device["devicePk"],
        "device_signature": signature,
        "inference_public_key": inference_pk
    }))
}

/// 任何需要指纹的请求之前调用：补齐设备档案并落盘，避免先发出空指纹。
pub fn device_ready(secret: &mut Value, original: &Value) -> Result<()> {
    let before = secret["device"].clone();
    let mut device = before.clone();
    device::ensure_device(&mut device)?;
    device::ensure_keys(&mut device)?;
    secret["device"] = device.clone();
    if device != before {
        let _ = sdk::host(
            "account.update",
            json!({ "expect": original, "secret": secret.clone(), "public": view(secret) }),
        );
    }
    Ok(())
}

pub fn jwt_exp_ms(token: &str) -> i64 {
    let payload = token.split('.').nth(1).unwrap_or("");
    let Ok(bytes) = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        payload.as_bytes(),
    ) else {
        return 0;
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    value["exp"].as_f64().map(|exp| (exp * 1000.0) as i64).unwrap_or(0)
}

fn inference_ready(device: &Value) -> bool {
    let token = device["inferenceToken"].as_str().unwrap_or("");
    if token.is_empty() {
        return false;
    }
    jwt_exp_ms(token) > sdk::now() + INFERENCE_LEAD_MS
}

pub fn error_text(body: &Value) -> String {
    let message = pick_str(body, &["message", "detail", "error_description", "msg"]);
    if !message.is_empty() {
        return message;
    }
    let nested = pick_str(&body["error"], &["message", "detail"]);
    if !nested.is_empty() {
        return nested;
    }
    let text = body.to_string();
    text.chars().take(200).collect()
}

pub fn error_code(body: &Value) -> String {
    for value in [&body["error"]["code"], &body["code"]] {
        if let Some(text) = value.as_str().filter(|text| !text.trim().is_empty()) {
            return text.trim().to_string();
        }
        if value.is_number() {
            return value.to_string();
        }
    }
    body["error"]["type"].as_str().unwrap_or("").trim().to_string()
}

pub fn http_error(status: u16, body: &Value) -> Error {
    let mut error = Error::http(status, format!("Phanthy 上游错误（HTTP {status}）：{}", error_text(body)));
    let code = error_code(body);
    if !code.is_empty() {
        error = error.with_code(code);
    }
    error
}

pub fn redacted(error: Error, secret: &Value) -> Error {
    redact(
        error,
        &[
            secret["accessToken"].as_str().unwrap_or("").to_string(),
            secret["refreshToken"].as_str().unwrap_or("").to_string(),
        ],
    )
}

pub fn format_points(number: f64) -> String {
    if (number.fract()).abs() < f64::EPSILON {
        return format!("{}", number as i64);
    }
    let text = format!("{number:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}
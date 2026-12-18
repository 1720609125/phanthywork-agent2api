//! 桌面端伴随上报：task_quality 事件流、usage/requests 结算与 feedback 拉取。
//!
//! 所有字段按 PhanthyWork 2.56.1 抓包对齐；对话前强制预检 task_quality，
//! 预检 POST 不成功就直接中止对话，避免产生“有对话、无伴随上报”的风险画像缺口。
//! 关键约束：task_quality 里的 requestId / sessionId / model 必须来自真实的
//! `/v1/messages` 响应与当前会话，不能伪造。

use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::Engine;

use crate::api;
use crate::device;
use crate::util::{form_encode, iso8601_ms};

pub const TASK_QUALITY_PATH: &str = "/api/phanthy_code/task_quality";
pub const USAGE_REQUESTS_PATH: &str = "/api/oauth/usage/requests";
pub const RESPONSE_FEEDBACK_PATH: &str = "/api/phanthy_code/response_feedback";

pub struct TurnReport<'a> {
    pub session_id: &'a str,
    pub turn_id: &'a str,
    pub submitted_at_ms: i64,
    pub request_id: &'a str,
    pub request_model: &'a str,
    pub response_model: &'a str,
    pub observed_at_ms: i64,
    pub completed_at_ms: i64,
}

/// 与桌面 sidecar 一致：ownerKey = sha256(JSON.stringify(["task-quality", access_token JWT sub]))。
/// 服务端按 token.sub 校验 ownerKey；不能用设备/账号哈希自造，否则会 409。
pub fn owner_key(token: &str) -> Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .filter(|part| !part.is_empty())
        .ok_or_else(|| {
            Error::http(401, "access_token 不是 JWT，无法生成 task_quality ownerKey")
                .with_code("observation_identity_unavailable")
        })?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|_| {
            Error::http(401, "access_token payload 解码失败，无法生成 task_quality ownerKey")
                .with_code("observation_identity_unavailable")
        })?;
    let claims: Value = serde_json::from_slice(&decoded).map_err(|_| {
        Error::http(401, "access_token payload 不是 JSON，无法生成 task_quality ownerKey")
            .with_code("observation_identity_unavailable")
    })?;
    let sub = claims["sub"].as_str().filter(|text| !text.is_empty()).ok_or_else(|| {
        Error::http(401, "access_token 缺少 sub，无法生成 task_quality ownerKey")
            .with_code("observation_identity_unavailable")
    })?;
    let material = json!(["task-quality", sub]).to_string();
    Ok(crate::util::sha256_hex(&material))
}

fn observation_installation_id(device: &Value) -> String {
    device["observationInstallationId"]
        .as_str()
        .filter(|text| !text.is_empty())
        .or_else(|| device["installationId"].as_str())
        .unwrap_or("")
        .to_string()
}

fn task_quality_meta_body(device: &Value, token: &str, events: Vec<Value>) -> Result<Value> {
    let platform = device["platform"].as_str().unwrap_or("win32");
    let arch = device["arch"].as_str().unwrap_or("x64");
    Ok(json!({
        "schemaVersion": 1,
        "ruleset": "desktop-session-v1",
        "ownerKey": owner_key(token)?,
        "product": "phanthy_work",
        "clientVersion": device::APP_VERSION,
        "clientPlatform": format!("{platform}-{arch}"),
        "installationId": observation_installation_id(device),
        "events": events,
        "collectionGaps": 0
    }))
}

fn task_quality_body(device: &Value, token: &str, turn: &TurnReport) -> Result<Value> {
    let session_id = turn.session_id;
    let observed_model = if turn.response_model.is_empty() {
        turn.request_model
    } else {
        turn.response_model
    };
    let observed_at = iso8601_ms(turn.observed_at_ms);
    let mut events = vec![json!({
        "id": format!("submitted:{}", turn.turn_id),
        "sessionId": session_id,
        "turnId": turn.turn_id,
        "type": "submitted",
        "at": iso8601_ms(turn.submitted_at_ms),
        "taskId": session_id
    })];
    if !turn.request_id.is_empty() {
        events.push(json!({
            "id": format!("request:{}", turn.request_id),
            "sessionId": session_id,
            "type": "request_observed",
            "requestId": turn.request_id,
            "at": observed_at,
            "taskId": session_id
        }));
    }
    if !observed_model.is_empty() {
        events.push(json!({
            "id": format!("model:{session_id}:{}:{observed_model}", turn.observed_at_ms),
            "sessionId": session_id,
            "type": "request_observed",
            "model": observed_model,
            "at": observed_at,
            "taskId": session_id
        }));
    }
    events.push(json!({
        "id": format!("complete:{session_id}:{}:completed", turn.turn_id),
        "sessionId": session_id,
        "turnId": turn.turn_id,
        "type": "execution_completed",
        "at": iso8601_ms(turn.completed_at_ms),
        "taskId": session_id
    }));

    // 官方前端从 IndexedDB partition 索引读取待发送事件，顺序按 event.id 升序。
    events.sort_by(|left, right| {
        left["id"]
            .as_str()
            .unwrap_or("")
            .cmp(right["id"].as_str().unwrap_or(""))
    });

    task_quality_meta_body(device, token, events)
}

fn send_task_quality(secret: &Value, token: &str, body: &Value) -> Result<Value> {
    let (status, response) = api::companion_post(secret, token, TASK_QUALITY_PATH, body)
        .map_err(|error| {
            Error::http(503, format!("task_quality 预检失败，已中止对话：{}", error.message))
                .with_code("task_quality_preflight_failed")
        })?;
    if !(200..300).contains(&status) {
        let error = if status == 401 {
            api::http_error(status, &response).with_code("task_quality_preflight_failed")
        } else {
            Error::http(503, format!("task_quality 预检失败（HTTP {status}），已中止对话：{}", api::error_text(&response)))
                .with_code("task_quality_preflight_failed")
        };
        return Err(error);
    }
    if response["schemaVersion"].as_i64() != Some(1) || !response["acknowledged"].is_array() {
        return Err(Error::http(502, "task_quality 响应校验失败，已中止对话")
            .with_code("task_quality_ack_invalid"));
    }
    Ok(response)
}

/// 对话前预检：发送与桌面端空批次一致的空 events 心跳，HTTP 2xx 且响应
/// `schemaVersion=1` + `acknowledged` 数组才算成功；失败时调用方必须中止对话。
pub fn preflight(secret: &Value, token: &str) -> Result<()> {
    let body = task_quality_meta_body(&secret["device"], token, Vec::new())?;
    send_task_quality(secret, token, &body).map(|_| ())
}

/// 在流式响应结束后按桌面端行为补发伴随请求；对话后的上报失败静默忽略。
pub fn report_turn(secret: &Value, token: &str, turn: &TurnReport) {
    let device = &secret["device"];

    if !turn.request_id.is_empty() {
        let body = json!({ "requestIds": [turn.request_id] });
        let _ = api::companion_post(secret, token, USAGE_REQUESTS_PATH, &body);
    }

    if let Ok(body) = task_quality_body(device, token, turn) {
        let _ = send_task_quality(secret, token, &body);
    }

    let installation = observation_installation_id(device);
    if !turn.session_id.is_empty() && !installation.is_empty() {
        let query = format!(
            "?sessionId={}&installationId={}",
            form_encode(turn.session_id),
            form_encode(&installation)
        );
        let _ = api::companion_get(secret, token, RESPONSE_FEEDBACK_PATH, &query);
    }
}
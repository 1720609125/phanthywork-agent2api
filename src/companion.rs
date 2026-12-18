//! 桌面端伴随上报：task_quality 事件流、usage/requests 结算与 feedback 拉取。
//!
//! 所有字段按 PhanthyWork 2.56.1 抓包对齐；上报是 best-effort，失败不影响对话本身。
//! 关键约束：task_quality 里的 requestId / sessionId / model 必须来自真实的
//! `/v1/messages` 响应与当前会话，不能伪造。

use agent2api_wasm_sdk::{json, Value};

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

fn task_quality_body(device: &Value, turn: &TurnReport) -> Value {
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

    let platform = device["platform"].as_str().unwrap_or("win32");
    let arch = device["arch"].as_str().unwrap_or("x64");
    json!({
        "schemaVersion": 1,
        "ruleset": "desktop-session-v1",
        "ownerKey": device::owner_key(device),
        "product": "phanthy_work",
        "clientVersion": device::APP_VERSION,
        "clientPlatform": format!("{platform}-{arch}"),
        "installationId": device["installationId"],
        "events": events,
        "collectionGaps": 0
    })
}

/// 在流式响应结束后按桌面端行为补发伴随请求；任何失败都静默忽略。
pub fn report_turn(secret: &Value, token: &str, turn: &TurnReport) {
    let device = &secret["device"];

    if !turn.request_id.is_empty() {
        let body = json!({ "requestIds": [turn.request_id] });
        let _ = api::companion_post(secret, token, USAGE_REQUESTS_PATH, &body);
    }

    let body = task_quality_body(device, turn);
    let _ = api::companion_post(secret, token, TASK_QUALITY_PATH, &body);

    let installation = device["installationId"].as_str().unwrap_or("");
    if !turn.session_id.is_empty() && !installation.is_empty() {
        let query = format!(
            "?sessionId={}&installationId={}",
            form_encode(turn.session_id),
            form_encode(installation)
        );
        let _ = api::companion_get(secret, token, RESPONSE_FEEDBACK_PATH, &query);
    }
}
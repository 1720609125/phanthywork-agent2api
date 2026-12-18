//! 模型目录：GET /api/phanthy_code/models，缓存交给宿主 catalog。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::api;
use crate::util::pick_str;

pub fn list() -> Result<Value> {
    let cached = sdk::catalog::cached().unwrap_or(Value::Null);
    if cached["models"].is_array() && cached["meta"].is_object() {
        return Ok(json!({ "models": cached["models"], "meta": cached["meta"] }));
    }
    Ok(json!({ "models": [], "meta": { "remote": false, "refreshed_at": 0 } }))
}

pub fn refresh() -> Result<Value> {
    let record = sdk::account()?;
    let mut secret = record["secret"].clone();
    api::device_ready(&mut secret, &record["secret"])?;
    let token = crate::account::ensure(false)?;
    let raw = api::models(&secret, &token)?;
    let models = normalize(&raw);
    if models.is_empty() {
        return Ok(sdk::catalog::failed("模型目录为空，请稍后重试"));
    }
    Ok(sdk::catalog::refreshed(models))
}

fn normalize(raw: &Value) -> Vec<Value> {
    let items = if let Some(items) = raw["models"].as_array() {
        items.clone()
    } else if let Some(items) = raw["data"].as_array() {
        items.clone()
    } else if let Some(items) = raw.as_array() {
        items.clone()
    } else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let id = pick_str(&item, &["id", "model", "model_id", "slug"]);
        if id.is_empty() {
            continue;
        }
        let name = {
            let name = pick_str(&item, &["name", "display_name", "label"]);
            if name.is_empty() { id.clone() } else { name }
        };
        let description = pick_str(&item, &["description", "desc"]);
        let mut model = json!({
            "id": id,
            "name": name,
            "description": description,
            "protocol": protocol_for(&id)
        });
        for key in ["limits", "modalities", "context_window", "max_tokens", "pricing", "tags"] {
            if !item[key].is_null() {
                model[key] = item[key].clone();
            }
        }
        out.push(model);
    }
    out
}

/// 未能从目录拿到协议时的保守判定，运行时还会按失败状态回退。
fn protocol_for(id: &str) -> &'static str {
    let lower = id.to_ascii_lowercase();
    if lower.contains("claude")
        || lower.contains("phana")
        || lower.contains("phanthy-pro")
        || lower.contains("phanthy-ultra")
    {
        "anthropic"
    } else if lower.contains("gpt") || lower.contains("phano") || lower.contains("o1") || lower.contains("o3") {
        "responses"
    } else {
        "chat"
    }
}
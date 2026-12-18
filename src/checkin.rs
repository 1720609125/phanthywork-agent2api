//! 每日签到：以「账单里是否新增 daily_login」为准，而不是只看 HTTP 200。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::api;
use crate::util::{pick_num, pick_str, pick_time};

pub fn info() -> Result<Value> {
    let record = sdk::account()?;
    let original = record["secret"].clone();
    let mut secret = original.clone();
    let token = crate::account::ensure(false)?;
    if let Err(error) = api::prepare(&mut secret, &original, &token, false) {
        return Ok(json!({ "available": false, "message": error.message }));
    }
    let installation = secret["device"]["installationId"].as_str().unwrap_or("");
    let idempotency = format!("status:{installation}:{}", crate::util::day_key(480));
    let (status, rewards) = api::signed_query(
        &secret,
        token.as_str(),
        "GET",
        "/api/oauth/rewards",
        "?type=daily_login",
        None,
        &idempotency,
    )?;
    if !(200..300).contains(&status) {
        return Ok(json!({ "available": false, "message": api::error_text(&rewards) }));
    }
    let day = server_day(&rewards);
    Ok(json!({
        "available": true,
        "claimed": granted(&rewards, &day),
        "streak": streak(&rewards),
        "serverDate": day
    }))
}

pub fn claim() -> Result<Value> {
    let record = sdk::account()?;
    let original = record["secret"].clone();
    let token = crate::account::ensure(false)?;
    let mut secret = original.clone();
    if let Err(error) = api::prepare(&mut secret, &original, &token, false) {
        return Ok(result("failed", 0.0, &Value::Null, "", &error.message));
    }

    let installation = secret["device"]["installationId"].as_str().unwrap_or("");
    let status_idem = format!("status:{installation}:{}", crate::util::day_key(480));
    let (status, before) = api::signed_query(
        &secret,
        &token,
        "GET",
        "/api/oauth/rewards",
        "?type=daily_login",
        None,
        &status_idem,
    )?;
    if !(200..300).contains(&status) {
        return Err(api::http_error(status, &before));
    }
    let day = server_day(&before);
    if day.is_empty() {
        return Err(Error::http(502, "活动汇总没有返回 server_date，无法安全签到"));
    }
    if granted(&before, &day) {
        return Ok(result("done", 0.0, &before, &day, "今天已经签到过了"));
    }
    let idempotency = format!("daily:{installation}:{day}");
    let (status, body) = api::signed(
        &secret,
        &token,
        "POST",
        "/api/oauth/activities/daily-login/claim",
        Some(&json!({})),
        &idempotency,
    )?;
    match status {
        200..=299 => {
            let after_idem = format!("status:{installation}:{day}:after");
            let (_, after) = api::signed_query(
                &secret,
                &token,
                "GET",
                "/api/oauth/rewards",
                "?type=daily_login",
                None,
                &after_idem,
            )
            .unwrap_or((200, Value::Null));
            let credit = diff_points(&before, &after, &day);
            let message = if credit > 0.0 {
                format!("签到成功，获得 {} 积分", api::format_points(credit))
            } else {
                "签到成功".to_string()
            };
            Ok(result("claimed", credit, &before, &day, &message))
        }
        409 => Ok(result("done", 0.0, &before, &day, "今天已经签到过了")),
        402 | 429 => Ok(result("failed", 0.0, &before, &day, &format!("签到未完成：{}", api::error_text(&body)))),
        _ => Err(api::http_error(status, &body)),
    }
}

fn result(outcome: &str, credit: f64, rewards: &Value, day: &str, message: &str) -> Value {
    json!({
        "outcome": outcome,
        "credit": if credit > 0.0 { json!(credit) } else { Value::Null },
        "streak": streak(rewards),
        "serverDate": day,
        "message": message
    })
}

fn server_day(rewards: &Value) -> String {
    let value = pick_str(&rewards["daily"], &["server_date", "serverDate", "date"]);
    if !value.is_empty() {
        return value;
    }
    let value = pick_str(rewards, &["server_date", "serverDate", "today"]);
    if !value.is_empty() {
        return value;
    }
    crate::util::day_key(480)
}

fn streak(rewards: &Value) -> i64 {
    pick_num(&rewards["daily"], &["streak", "streak_days", "streakDays"])
        .or_else(|| pick_num(rewards, &["streak"]))
        .unwrap_or(0.0) as i64
}

fn bills(rewards: &Value) -> Vec<Value> {
    for key in ["bills", "rewards", "items", "list"] {
        if let Some(items) = rewards[key].as_array() {
            return items.clone();
        }
    }
    Vec::new()
}

fn bill_event(bill: &Value) -> String {
    let value = pick_str(bill, &["event_name", "eventName", "event", "type", "reason", "source"]);
    value.to_ascii_lowercase()
}

fn bill_day(bill: &Value) -> String {
    let time = pick_time(bill, &["created_at", "createdAt", "time", "granted_at", "date"])
        .unwrap_or_default();
    time.chars().take(10).collect()
}

fn bill_points(bill: &Value) -> f64 {
    pick_num(bill, &["points", "amount", "delta", "credit", "value"]).unwrap_or(0.0)
}

fn granted(rewards: &Value, day: &str) -> bool {
    if pick_str(&rewards["daily"], &["status"]).eq_ignore_ascii_case("granted_today") {
        return true;
    }
    bills(rewards)
        .iter()
        .any(|bill| bill_event(bill).contains("daily_login") && bill_day(bill) == day)
}

fn diff_points(before: &Value, after: &Value, day: &str) -> f64 {
    if !after.is_object() {
        return 0.0;
    }
    let known: std::collections::BTreeSet<String> = bills(before)
        .iter()
        .map(|bill| pick_str(bill, &["id", "bill_id", "billId"]))
        .filter(|id| !id.is_empty())
        .collect();
    bills(after)
        .iter()
        .filter(|bill| bill_day(bill) == day)
        .filter(|bill| bill_event(bill).contains("daily_login"))
        .filter(|bill| !known.contains(&pick_str(bill, &["id", "bill_id", "billId"])))
        .map(bill_points)
        .sum()
}
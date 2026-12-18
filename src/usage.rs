//! 额度：钱包积分、套餐与用量窗口 → Agent2API 能直接显示的归一化读数。
//!
//! 关键点：宿主不认识 `balance` 这种自定义字段，账单要挂在 `available` / `totalLeft` 上，
//! 窗口要带 `key`/`window`/`remainingPercent`，限制器只读 `quotaSources`。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::api;
use crate::util::{pick_ms, pick_num, pick_str};

/// 一次取数结果：成功给 body，失败给一句能展示的原因。
enum Fetched {
    Ok(Value),
    Err(String),
}

fn fetch(secret: &Value, token: &str, path: &str, query: &str, label: &str) -> Fetched {
    match api::get(secret, token, path, query) {
        std::result::Result::Ok((status, body)) if (200..300).contains(&status) => Fetched::Ok(body),
        std::result::Result::Ok((status, body)) => {
            let text = api::error_text(&body);
            let text = if text.is_empty() { format!("HTTP {status}") } else { format!("HTTP {status}：{text}") };
            Fetched::Err(format!("{label}读取失败（{text}）"))
        }
        std::result::Result::Err(error) => Fetched::Err(format!("{label}读取失败（{}）", error.message)),
    }
}

fn take(result: Fetched, errors: &mut Vec<String>) -> Value {
    match result {
        Fetched::Ok(body) => body,
        Fetched::Err(message) => {
            errors.push(message);
            Value::Null
        }
    }
}

/// 把 `YYYY-MM-DDTHH:MM:SSZ` 之类的重置时间统一成毫秒。
fn resets(node: &Value) -> Option<i64> {
    pick_ms(
        node,
        &[
            "resets_at",
            "resetsAt",
            "reset_at",
            "resetAt",
            "next_reset",
            "nextReset",
            "period_end",
            "periodEnd",
            "expires_at",
            "expiresAt",
            "until",
        ],
    )
}

fn percent_of(remaining: Option<f64>, total: Option<f64>) -> Option<f64> {
    match (remaining, total) {
        (Some(remaining), Some(total)) if total > 0.0 => {
            Some((remaining / total * 100.0).clamp(0.0, 100.0))
        }
        _ => None,
    }
}

/// 北京时间（UTC+8）的 `YYYY-MM-DD HH:MM`，用于套餐卡片的“重置/到期”文案。
fn beijing_datetime(ms: i64) -> String {
    let text = crate::util::iso8601(ms + 8 * 3_600_000);
    format!("{} {}", &text[..10], &text[11..16])
}

/// 从钱包 `sourceSummaries` 生成一份积分包；这是“体验版 / 每日登录奖励”卡片的来源。
fn source_pack(purse: &Value, key: &str, label: &str, plan: &str) -> Option<Value> {
    let node = &purse["sourceSummaries"][key];
    if !node.is_object() {
        return None;
    }
    let remain = pick_num(node, &["remainingPoints", "remaining", "remain"]);
    let total = pick_num(node, &["totalPoints", "total"]);
    let used = pick_num(node, &["usedPoints", "used"]);
    if remain.unwrap_or(0.0) <= 0.0 && total.unwrap_or(0.0) <= 0.0 && used.unwrap_or(0.0) <= 0.0 {
        return None;
    }
    let expiry = pick_ms(node, &["expiresAt", "latestExpiresAt", "expireAt"]);
    let name = if key == "subscription" && !plan.is_empty() {
        plan.to_string()
    } else {
        label.to_string()
    };
    let mut pack = json!({
        "name": name,
        "remain": remain,
        "total": total,
        "used": used,
        "unit": "积分",
        "remainingPercent": percent_of(remain, total),
        "expireAt": expiry,
    });
    if key == "subscription" {
        // 体验版按月重置：rolling + resetAt 让宿主显示“重置 …”，而不是“到期 …”。
        pack["rolling"] = json!(true);
        pack["resetAt"] = json!(expiry);
    }
    Some(pack)
}

/// 同一份订阅池会被上游同时挂在 5h / weekly / monthly 上；数值、上限、重置时间都相同就只留一条。
fn same_window(a: &Value, b: &Value) -> bool {
    ["remaining", "limit", "resetsAt", "remainingPercent", "unit"]
        .iter()
        .all(|key| a[*key] == b[*key])
}

/// 5h / daily / weekly / monthly / total → 限制器认识的窗口描述。
fn window_spec(kind: &str) -> Value {
    match kind {
        "5h" => json!({ "reset": "rolling", "seconds": 18_000 }),
        "daily" => json!({ "reset": "daily" }),
        "weekly" => json!({ "reset": "weekly" }),
        "monthly" => json!({ "reset": "monthly" }),
        "total" => json!({ "reset": "total" }),
        _ => Value::Null,
    }
}

fn kind_of(node: &Value, fallback: &str, label: &str) -> String {
    let text = pick_str(node, &["window", "window_kind", "windowKind", "period", "cycle"]);
    let mut text = if text.is_empty() {
        fallback.to_string()
    } else {
        text.to_ascii_lowercase()
    };
    // 上游只给中文名时，用标题补出窗口类型。
    if text == fallback.to_ascii_lowercase() {
        let lower = label.to_ascii_lowercase();
        if lower.contains("5 小时") || lower.contains("5小时") || lower.contains("5h") {
            text = "5h".to_string();
        } else if lower.contains("每日") || lower.contains("当日") || lower.contains("daily") {
            text = "daily".to_string();
        } else if lower.contains("每周") || lower.contains("7 天") || lower.contains("7天") || lower.contains("week") {
            text = "weekly".to_string();
        } else if lower.contains("每月") || lower.contains("month") {
            text = "monthly".to_string();
        }
    }
    for (needle, kind) in [
        ("5h", "5h"),
        ("five", "5h"),
        ("daily", "daily"),
        ("day", "daily"),
        ("weekly", "weekly"),
        ("week", "weekly"),
        ("seven", "weekly"),
        ("monthly", "monthly"),
        ("month", "monthly"),
    ] {
        if text.contains(needle) {
            return kind.to_string();
        }
    }
    if text.is_empty() { "total".to_string() } else { text }
}

fn cycle_label(kind: &str) -> &'static str {
    match kind {
        "5h" => "5 小时窗口",
        "daily" => "当日窗口",
        "weekly" => "每周窗口",
        "monthly" => "每月窗口",
        _ => "额度窗口",
    }
}

fn window(key: &str, kind: &str, label: &str, unit: &str, remaining: Option<f64>, limit: Option<f64>, percent: Option<f64>, resets_at: Option<i64>, aside: bool) -> Value {
    let mut row = json!({
        "key": key,
        "window": kind,
        "label": if label.is_empty() { cycle_label(kind) } else { label },
        "unit": unit,
        "remaining": remaining,
        "limit": limit,
        "remainingPercent": percent,
        "resetsAt": resets_at,
    });
    if aside {
        row["aside"] = json!(true);
    }
    row
}

/// 百分比窗口：上游常给 `utilization`（已用百分比）或 remaining/total。
fn percent_window(node: &Value, label: &str, fallback: &str, index: usize) -> Option<Value> {
    let used = pick_num(node, &["used_credits", "usedCredits", "used", "consumed", "spent", "usage"]);
    let limit = pick_num(node, &["total_credits", "totalCredits", "limit_credits", "limitCredits", "limit", "total", "quota", "allowance", "cap"]);
    let remaining = pick_num(node, &["remaining_credits", "remainingCredits", "remaining", "left"]).or_else(|| match (limit, used) {
        (Some(limit), Some(used)) => Some((limit - used).max(0.0)),
        _ => None,
    });
    let utilization = pick_num(node, &["utilization", "used_percent", "usedPercent", "usage_percent", "percent"]);
    let explicit_remaining = pick_num(node, &["remaining_percentage", "remainingPercent", "remaining_percent"]);
    let percent = if let Some(value) = explicit_remaining {
        // Phanthy 的 remaining_percentage 已经是 0..100 的剩余百分比，优先直接使用。
        Some(value.clamp(0.0, 100.0))
    } else if let Some(value) = percent_of(remaining, limit) {
        // 有 remaining/total 时，以实际积分为准，避免 utilization 四舍五入造成 1% 被当成 100%。
        Some(value)
    } else if let Some(value) = utilization {
        // Phanthy 的 utilization 是已用百分比（0..100），不是 0..1 比率。
        Some((100.0 - value).clamp(0.0, 100.0))
    } else {
        None
    };
    if used.is_none() && limit.is_none() && remaining.is_none() && percent.is_none() {
        return None;
    }
    let kind = kind_of(node, fallback, label);
    let unit = {
        let unit = pick_str(node, &["unit"]);
        if !unit.is_empty() {
            unit
        } else if limit.is_some() {
            "积分".to_string()
        } else {
            "%".to_string()
        }
    };
    let row = window(
        &format!("w{index}-{kind}"),
        &kind,
        label,
        &unit,
        remaining,
        limit,
        percent,
        resets(node),
        false,
    );
    Some(row)
}

pub fn query() -> Result<Value> {
    let record = sdk::account()?;
    let mut secret = record["secret"].clone();
    api::device_ready(&mut secret, &record["secret"])?;
    let token = crate::account::ensure(false)?;

    let mut errors = Vec::new();
    let wallet = take(fetch(&secret, &token, "/api/work/rewards", "?limit=5", "积分钱包"), &mut errors);
    let usage = take(fetch(&secret, &token, "/api/oauth/usage", "", "额度窗口"), &mut errors);
    let summary = take(fetch(&secret, &token, "/api/oauth/usage/summary", "", "套餐信息"), &mut errors);

    // 钱包可能直接给字段，也可能包在 wallet 里。
    let purse = if wallet["wallet"].is_object() { wallet["wallet"].clone() } else { wallet.clone() };
    let available = pick_num(&purse, &["availablePoints", "available_points", "available", "balancePoints", "balance"]);
    let total = pick_num(&purse, &["totalPoints", "total_points", "total"]);
    let reserved = pick_num(&purse, &["reservedPoints", "reserved_points", "reserved"]);
    let expiring = pick_num(&purse, &["expiringWithin30Days", "expiring_within_30_days", "expiring"]);
    let expiry = pick_ms(&purse, &["nextExpiry", "next_expiry", "expiresAt", "expires_at"]);

    let plan = {
        let name = pick_str(&summary["plan"], &["name", "display_name", "displayName"]);
        if name.is_empty() {
            pick_str(&summary, &["plan", "plan_name", "planName"])
        } else {
            name
        }
    };
    let until = pick_ms(&summary["plan"], &["expires_at", "expiresAt", "until"])
        .or_else(|| pick_ms(&summary, &["expires_at", "expiresAt", "until"]));
    // 钱包按来源拆成订阅套餐与活动奖励；这两个数就是截图里的 2981 / 300。
    let plan_left = pick_num(&purse["sourceSummaries"]["subscription"], &["remainingPoints", "remaining", "remain"]);
    let plan_total = pick_num(&purse["sourceSummaries"]["subscription"], &["totalPoints", "total"]);
    let bonus_left = pick_num(&purse["sourceSummaries"]["campaign"], &["remainingPoints", "remaining", "remain"]);

    let mut windows: Vec<Value> = Vec::new();
    let mut sources: Vec<Value> = Vec::new();

    // 1) 积分余额：宿主的主读数来自 available，这条窗口只负责展示与限制器余额来源。
    if let Some(left) = available {
        let ratio = percent_of(Some(left), total);
        windows.push(window("balance", "total", "积分余额", "积分", Some(left), total, ratio, expiry, false));
        sources.push(json!({
            "id": "account",
            "label": "积分余额",
            "provider": "phanthy",
            "unit": "积分",
            "remaining": left,
            "total": total,
            "remainingPercent": percent_of(Some(left), total),
            "used": total.map(|total| (total - left).max(0.0)),
            "expiresAt": expiry.unwrap_or(0),
        }));
    }

    // 2) 用量窗口：/api/oauth/usage 既可能给数组，也可能给若干具名区块。
    let mut index = 0usize;
    if let Some(items) = usage["windows"].as_array() {
        for item in items {
            let label = pick_str(item, &["label", "name", "title"]);
            if let Some(row) = percent_window(item, &label, "monthly", index) {
                windows.push(row);
                index += 1;
            }
        }
    }
    for (node, label, fallback) in [
        (&usage["current_plan"], "当前套餐", "monthly"),
        (&usage["token_plan"], "Token 套餐", "monthly"),
        (&usage["plan_credits"], "套餐积分", "monthly"),
        (&usage["credits"], "积分", "total"),
        (&usage["five_hour"], "5 小时窗口", "5h"),
        (&usage["seven_day"], "每周窗口", "weekly"),
        (&usage["daily"], "当日窗口", "daily"),
        (&usage["monthly"], "每月窗口", "monthly"),
        (&usage["environment_quotas"]["cloud_desktop"], "云桌面额度", "monthly"),
        (&usage["environment_quotas"]["non_cloud"], "本地额度", "monthly"),
    ] {
        if node.is_object() {
            let label = {
                let own = pick_str(node, &["label", "name", "title"]);
                if own.is_empty() {
                    if label == "当前套餐" && !plan.is_empty() {
                        plan.clone()
                    } else {
                        label.to_string()
                    }
                } else {
                    own
                }
            };
            if let Some(row) = percent_window(node, &label, fallback, index) {
                windows.push(row);
                index += 1;
            }
        }
    }

    // 上游会把同一份订阅池同时挂在 five_hour / seven_day / current_plan 上；
    // 只保留读数完全相同的第一条，避免套餐卡片出现三份 2981 / 3000。
    let mut deduped: Vec<Value> = Vec::new();
    for row in windows.drain(..) {
        if !deduped.iter().any(|prev| same_window(prev, &row)) {
            deduped.push(row);
        }
    }
    let windows = deduped;

    // 3) 限制器来源：余额一条 + 每个百分比窗口一条。
    for row in windows.iter() {
        if row["key"].as_str() == Some("balance") {
            continue;
        }
        if let Some(percent) = row["remainingPercent"].as_f64() {
            let kind = row["window"].as_str().unwrap_or("total");
            sources.push(json!({
                "id": format!("window:{}", row["key"].as_str().unwrap_or("w")),
                "label": row["label"].clone(),
                "provider": "phanthy",
                "unit": "%",
                "remainingPercent": percent,
                "resetsAt": row["resetsAt"].as_i64().unwrap_or(0),
                "window": window_spec(kind),
            }));
        }
    }

    let mut credit_packs: Vec<Value> = Vec::new();
    for (key, label) in [
        ("subscription", "体验版套餐"),
        ("campaign", "每日登录奖励"),
        ("referral", "推荐奖励"),
        ("compensation", "补偿积分"),
        ("refund", "退款积分"),
        ("adjustment", "调整积分"),
        ("carryover", "结转积分"),
        ("migration", "迁移积分"),
    ] {
        if let Some(pack) = source_pack(&purse, key, label, &plan) {
            credit_packs.push(pack);
        }
    }
    // 老响应没有 sourceSummaries 时，保留原来的单条到期积分兜底。
    if credit_packs.is_empty() {
        if let (Some(amount), Some(expire)) = (expiring, expiry) {
            if amount > 0.0 {
                credit_packs.push(json!({
                    "name": "30 天内到期积分",
                    "remain": amount,
                    "total": amount,
                    "unit": "积分",
                    "expireAt": expire,
                }));
            }
        }
    }
    let credits = json!(credit_packs);

    let mut subscription = json!({
        "planName": if plan.is_empty() { Value::Null } else { json!(plan.clone()) },
        "status": "active",
        "state": "active",
        "until": until,
        "expireAt": until,
        "reserved": reserved,
    });
    if let Some(value) = plan_left {
        subscription["remainQuota"] = json!(value);
    }
    if let Some(value) = plan_total {
        subscription["totalQuota"] = json!(value);
    }
    if let Some(value) = until {
        subscription["resetDate"] = json!(beijing_datetime(value));
    }

    let mut report = json!({
        "provider": "phanthy",
        "unit": "积分",
        "available": available,
        "totalLeft": available,
        "availableView": available
            .map(|value| format!("{} 积分", api::format_points(value)))
            .unwrap_or_else(|| "未返回可用额度读数".to_string()),
        "unlimited": false,
        "plan": if plan.is_empty() { Value::Null } else { json!(plan.clone()) },
        "until": until,
        "subscription": subscription,
        "windows": windows,
        "credits": credits,
        "quotaSources": sources,
    });
    if let Some(value) = plan_left {
        report["planLeft"] = json!(value);
    }
    if let Some(value) = bonus_left {
        report["bonusLeft"] = json!(value);
    }
    if !errors.is_empty() {
        report["error"] = json!(errors.join("；"));
    }
    Ok(report)
}
//! 额度：钱包积分与套餐 → Agent2API 能直接显示的归一化读数。
//!
//! 关键点：宿主不认识 `balance` 这种自定义字段，账单要挂在 `available` / `totalLeft` 上；
//! 顶层 `windows` 只放一条标量余额窗口让账户行渲染成胶囊，逐份积分包与到期时间放 `credits[]`，
//! 限制器只读 `quotaSources`。Phanthy 没有 5 小时 / 每月限额窗口。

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

/// 钱包 `campaignPools` 把每日登录奖励拆成多份独立积分包，每份带自己的到期时间。
/// 有逐份列表时优先展开，避免把 5 份不同到期日的奖励合并成一条只显示最早到期日。
fn campaign_pool_packs(purse: &Value) -> Vec<Value> {
    let Some(pools) = purse["campaignPools"].as_array() else {
        return Vec::new();
    };
    let mut packs = Vec::new();
    for pool in pools {
        let remain = pick_num(pool, &["remainingPoints", "remaining", "remain"]);
        let total = pick_num(pool, &["totalPoints", "total"]);
        let used = pick_num(pool, &["usedPoints", "used"]);
        if remain.unwrap_or(0.0) <= 0.0 && total.unwrap_or(0.0) <= 0.0 && used.unwrap_or(0.0) <= 0.0 {
            continue;
        }
        let expiry = pick_ms(pool, &["expiresAt", "expireAt", "expires_at"]);
        let mut name = pick_str(pool, &["name", "title"]);
        if name.is_empty() {
            name = "每日登录积分".to_string();
        }
        packs.push(json!({
            "name": name,
            "remain": remain,
            "total": total,
            "used": used,
            "unit": "积分",
            "remainingPercent": percent_of(remain, total),
            "expireAt": expiry,
        }));
    }
    packs
}

/// 汇总 `sourceSummaries` 中各积分来源（套餐、活动奖励、补偿等）的剩余与总量。
/// 体验版账号的钱包 `availablePoints` 可能为 0，但套餐积分仍在 `sourceSummaries.subscription` 里。
fn source_summary_totals(purse: &Value) -> (Option<f64>, Option<f64>) {
    let Some(summaries) = purse["sourceSummaries"].as_object() else {
        return (None, None);
    };
    let mut remaining = 0.0;
    let mut total = 0.0;
    let mut has_remaining = false;
    let mut has_total = false;
    for node in summaries.values() {
        if !node.is_object() {
            continue;
        }
        if let Some(value) = pick_num(node, &["remainingPoints", "remaining", "remain"]) {
            remaining += value.max(0.0);
            has_remaining = true;
        }
        if let Some(value) = pick_num(node, &["totalPoints", "total"]) {
            total += value.max(0.0);
            has_total = true;
        }
    }
    (
        has_remaining.then_some(remaining),
        has_total.then_some(total),
    )
}

/// 各来源真正可用的积分：优先 `availableBySource`（已扣除 `reservedPoints`），
/// 没有该字段时再用 `sourceSummaries` 剩余减去 `reservedPoints` 兜底。
fn source_available_total(purse: &Value) -> Option<f64> {
    if let Some(map) = purse["availableBySource"].as_object() {
        let mut sum = 0.0;
        let mut has_value = false;
        for value in map.values() {
            if let Some(value) = value.as_f64() {
                sum += value.max(0.0);
                has_value = true;
            }
        }
        if has_value && sum > 0.0 {
            return Some(sum);
        }
    }
    let (remaining, _) = source_summary_totals(purse);
    let reserved = pick_num(purse, &["reservedPoints", "reserved_points", "reserved"]).unwrap_or(0.0);
    remaining.map(|value| (value - reserved.max(0.0)).max(0.0))
}

/// 钱包读数正常时以钱包为准（保留 `reservedPoints` 的扣减）；只在钱包为 0 / 缺失
/// （如体验版钱包 availablePoints=0，但 `sourceSummaries.subscription` 仍有套餐积分）时，
/// 回退到各来源汇总，避免宿主默认余额守卫把仍有套餐额度的账号误判为空号。
fn combined_balance(wallet: Option<f64>, fallback: Option<f64>) -> Option<f64> {
    match (wallet, fallback) {
        (Some(wallet), _) if wallet > 0.0 => Some(wallet),
        (_, Some(fallback)) if fallback > 0.0 => Some(fallback),
        (Some(wallet), _) => Some(wallet),
        (None, fallback) => fallback,
    }
}

pub fn query() -> Result<Value> {
    let record = sdk::account()?;
    let mut secret = record["secret"].clone();
    api::device_ready(&mut secret, &record["secret"])?;
    let token = crate::account::ensure(false)?;

    let mut errors = Vec::new();
    let wallet = take(fetch(&secret, &token, "/api/work/rewards", "?limit=5", "积分钱包"), &mut errors);
    let summary = take(fetch(&secret, &token, "/api/oauth/usage/summary", "", "套餐信息"), &mut errors);

    // 钱包可能直接给字段，也可能包在 wallet 里。
    let purse = if wallet["wallet"].is_object() { wallet["wallet"].clone() } else { wallet.clone() };
    let wallet_available = pick_num(&purse, &["availablePoints", "available_points", "available", "balancePoints", "balance"]);
    let wallet_total = pick_num(&purse, &["totalPoints", "total_points", "total"]);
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
    let (_, source_total) = source_summary_totals(&purse);
    let source_available = source_available_total(&purse);
    let available = combined_balance(wallet_available, source_available);
    let total = combined_balance(wallet_total, source_total);

    let mut sources: Vec<Value> = Vec::new();

    // 1) 余额来源：宿主的主读数来自 available，这条作为余额限制器来源。
    if let Some(left) = available {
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
    // 套餐积分单独作为来源，供宿主把余额守卫/限制器指向套餐池（体验版钱包为 0 时仍有 3000 套餐积分）。
    if let Some(left) = plan_left {
        if left > 0.0 || plan_total.unwrap_or(0.0) > 0.0 {
            sources.push(json!({
                "id": "subscription",
                "label": "套餐积分",
                "provider": "phanthy",
                "unit": "积分",
                "remaining": left,
                "total": plan_total,
                "remainingPercent": percent_of(Some(left), plan_total),
                "used": plan_total.map(|total| (total - left).max(0.0)),
                "resetsAt": until.unwrap_or(0),
                "expiresAt": until.unwrap_or(0),
            }));
        }
    }

    // Phanthy 没有 5 小时 / 每月限额窗口，不再请求 /api/oauth/usage，也不生成 window:* 限制器来源。

    // 2) 顶层只保留一条「单一标量余额窗口」：没有 group / window / remainingPercent /
    // resetsAt，宿主会把账户行渲染成紧凑数值胶囊（可用 x 积分），点开原生「积分明细」
    // 弹层（由 credits[] 驱动，含每份积分包进度条与到期时间）。
    let mut windows: Vec<Value> = Vec::new();
    if let Some(left) = available {
        let used = total.map(|total| (total - left).max(0.0));
        let mut main = json!({
            "name": "积分",
            "label": "积分",
            "key": "points",
            "unit": "积分",
            "amount": used,
            "used": used,
            "remaining": left,
            "display": match total {
                Some(total) if total > 0.0 => format!("{} / {} 积分", api::format_points(left), api::format_points(total)),
                _ => format!("{} 积分", api::format_points(left)),
            },
        });
        if let Some(total) = total {
            main["limit"] = json!(total);
            main["total"] = json!(total);
        }
        windows.push(main);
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
        if key == "campaign" {
            let pools = campaign_pool_packs(&purse);
            if !pools.is_empty() {
                credit_packs.extend(pools);
                continue;
            }
        }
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
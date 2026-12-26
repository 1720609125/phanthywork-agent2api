//! 手机号验证码登录：复用官网手机号登录（Next.js Server Action）拿到网页会话，
//! 再以该会话走官方 OAuth 授权码 + PKCE 换票，最终返回标准化的账号对象。
//!
//! 官网发送短信前强制要求腾讯滑块验证码，而 Agent2API 宿主 `login.sms.v1`
//! 目前只内置 Geetest / Alicom4 / Aliyun 三类滑块。这里用动态 `external`
//! 挑战把用户引到官方登录页完成人机验证与获取验证码；用户带着验证码回到插件
//! 点击“获取验证码”完成步骤切换，再提交验证码由插件自动完成官网登录与换票。
//! 插件不会绕过或替代任何安全验证，也不会自行向用户发送短信。

use std::collections::BTreeMap;

use agent2api_wasm_sdk::{self as sdk, http, json, login::sms as contract, Error, Result, Value};

use crate::api::{self, BASE, CALLBACK, CLIENT_ID, SCOPE};
use crate::util::{form_encode, percent_decode, random_b64url, random_hex, sha256_b64url};

const KEY: &str = "phanthy.sms";
const SCHEMA: u32 = 1;
const TTL_MS: i64 = 10 * 60 * 1000;
const METHOD_INDEX: u64 = 2;
const LOGIN_URL: &str = "https://code.phanthy.com/login";
const RESEND_SECONDS: u64 = 60;
const CODE_TTL_SECONDS: u64 = 300;
const CODE_TTL_MS: i64 = 300 * 1000;
const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn load() -> Result<sdk::state::Snapshot> {
    sdk::state::get(sdk::state::Scope::Login, KEY, SCHEMA)
}

fn store(previous: &sdk::state::Snapshot, value: Value) -> Result<()> {
    if !sdk::state::compare_exchange(
        sdk::state::Scope::Login,
        KEY,
        SCHEMA,
        previous.revision,
        value,
        TTL_MS,
    )? {
        return Err(Error::http(409, "短信登录状态已变化，请重新发送验证码").with_code("account_changed"));
    }
    Ok(())
}

pub fn cancel() {
    if let Ok(current) = load() {
        if !current.value.is_null() {
            let _ = sdk::state::compare_exchange(
                sdk::state::Scope::Login,
                KEY,
                SCHEMA,
                current.revision,
                Value::Null,
                1000,
            );
        }
    }
}

fn clear_flow(flow: &str, expected_phase: &str) {
    if let Ok(current) = load() {
        if current.value["flow"].as_str() == Some(flow)
            && current.value["phase"].as_str() == Some(expected_phase)
        {
            let _ = sdk::state::compare_exchange(
                sdk::state::Scope::Login,
                KEY,
                SCHEMA,
                current.revision,
                Value::Null,
                1000,
            );
        }
    }
}

fn request(params: &Value) -> Result<(String, contract::Request)> {
    let flow = params["flow"].as_str().unwrap_or("").trim();
    if flow.is_empty()
        || flow.len() > 256
        || !flow.starts_with("sms_")
        || flow.chars().any(char::is_control)
    {
        return Err(Error::http(400, "主程序未提供可信的 Phanthy 短信登录流程").with_code("login_flow_required"));
    }
    let request: contract::Request = serde_json::from_value(params["payload"].clone())
        .map_err(|_| Error::http(400, "Phanthy 短信登录输入格式异常"))?;
    if request.method_index != METHOD_INDEX {
        return Err(Error::http(400, "Phanthy 短信登录方式不正确"));
    }
    if request.country_code.trim() != "86" {
        return Err(Error::http(400, "Phanthy 手机号登录仅支持 +86 中国大陆手机号"));
    }
    let phone = request.phone.trim();
    if phone.len() != 11
        || !phone.starts_with('1')
        || !phone.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Error::http(400, "请输入 11 位中国大陆手机号"));
    }
    if !request.captcha.is_null() {
        return Err(Error::http(400, "当前登录步骤不接受人机验证结果"));
    }
    Ok((flow.to_string(), request))
}

fn ticket_id(ticket: &Value) -> String {
    ticket["id"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .unwrap_or("")
        .to_string()
}

pub fn send(params: &Value) -> Result<Value> {
    let (flow, request) = request(params)?;
    if !request.code.trim().is_empty() {
        return Err(Error::http(400, "发送验证码时不能同时提交验证码"));
    }
    let phone = request.phone.trim().to_string();
    let ticket = ticket_id(&request.ticket);
    let now = sdk::now();
    let previous = load()?;
    if !previous.compatible {
        return Err(Error::http(409, "短信登录状态版本已变化，请重新发起"));
    }
    let same_flow = previous.value["flow"].as_str() == Some(flow.as_str());
    let created = previous.value["created_at"].as_i64().unwrap_or(0);
    let previous_deadline = previous.value["deadline"].as_i64().unwrap_or(0);
    let live = same_flow && created > 0 && previous_deadline > now;
    let same_phone = live && previous.value["phone"].as_str() == Some(phone.as_str());
    let phase = previous.value["phase"].as_str().unwrap_or("");
    if same_phone && phase == "verifying" {
        return Err(Error::http(409, "短信登录正在验证，请稍候"));
    }
    // 第二步：同一手机号 + 同一挑战票据回来，说明用户已在官方登录页完成滑块并拿到短信验证码。
    // 插件不重复调用官网发码接口，只切换为等待用户输入验证码。
    if same_phone && phase == "await_captcha" && !ticket.is_empty() && previous.value["ticket"].as_str() == Some(ticket.as_str()) {
        let next_ticket = random_hex(16)?;
        let value = json!({
            "phase": "await_code",
            "created_at": created,
            "deadline": previous_deadline,
            "flow": flow,
            "phone": phone,
            "ticket": next_ticket,
            "attempts": 0,
            "expires_at": now.saturating_add(CODE_TTL_MS)
        });
        store(&previous, value)?;
        return Ok(contract::sent(json!({ "id": next_ticket }), RESEND_SECONDS, CODE_TTL_SECONDS));
    }
    // 首步或重发：腾讯滑块只能在官方页面完成，返回外链挑战。
    let next_ticket = random_hex(16)?;
    let created_at = if same_phone { created } else { now };
    let deadline = if same_phone { previous_deadline } else { now.saturating_add(TTL_MS) };
    let value = json!({
        "phase": "await_captcha",
        "created_at": created_at,
        "deadline": deadline,
        "flow": flow,
        "phone": phone,
        "ticket": next_ticket,
        "attempts": 0
    });
    store(&previous, value)?;
    Ok(contract::captcha(
        json!({ "id": next_ticket }),
        contract::Challenge::External { url: LOGIN_URL.to_string() },
    ))
}

pub fn verify(params: &Value) -> Result<Value> {
    let (flow, request) = request(params)?;
    let phone = request.phone.trim().to_string();
    let code = request.code.trim();
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::http(400, "请输入 6 位短信验证码"));
    }
    let ticket = ticket_id(&request.ticket);
    let now = sdk::now();
    let previous = load()?;
    if !previous.compatible {
        return Err(Error::http(409, "短信登录状态版本已变化，请重新发起"));
    }
    let deadline = previous.value["deadline"].as_i64().unwrap_or(0);
    let expires_at = previous.value["expires_at"].as_i64().unwrap_or(0);
    let valid = previous.value["phase"].as_str() == Some("await_code")
        && previous.value["flow"].as_str() == Some(flow.as_str())
        && previous.value["phone"].as_str() == Some(phone.as_str())
        && !ticket.is_empty()
        && previous.value["ticket"].as_str() == Some(ticket.as_str())
        && deadline > now
        && expires_at > now;
    if !valid {
        return Err(Error::http(400, "验证码未发送、已过期或与本次流程不符，请重新获取验证码"));
    }
    let attempts = previous.value["attempts"].as_u64().unwrap_or(0);
    if attempts >= 5 {
        return Err(Error::http(429, "验证码尝试次数过多，请重新获取验证码"));
    }
    let mut running = previous.value.clone();
    running["phase"] = json!("verifying");
    running["attempts"] = json!(attempts + 1);
    store(&previous, running)?;

    match complete(&phone, code) {
        Ok(account) => {
            clear_flow(&flow, "verifying");
            Ok(account)
        }
        Err(error) => {
            // 恢复为等待验证码，保留递增后的尝试次数；保留不了状态时以原错误返回。
            if let Ok(current) = load() {
                if current.value["flow"].as_str() == Some(flow.as_str())
                    && current.value["phase"].as_str() == Some("verifying")
                    && current.value["ticket"].as_str() == Some(ticket.as_str())
                {
                    let mut back = current.value.clone();
                    back["phase"] = json!("await_code");
                    let _ = store(&current, back);
                }
            }
            Err(error)
        }
    }
}

fn complete(phone: &str, code: &str) -> Result<Value> {
    let (form, mut cookies) = fetch_login_page()?;
    submit_phone_login(&form, &mut cookies, phone, code)?;
    let verifier = random_b64url(32)?;
    let challenge = sha256_b64url(&verifier);
    let state = random_hex(16)?;
    let oauth_code = fetch_oauth_code(&mut cookies, &challenge, &state)?;
    crate::login::account_from_code(&oauth_code, &verifier, "", Some(crate::profile::DEFAULT_PROFILE))
}

fn fetch_login_page() -> Result<(LoginForm, BTreeMap<String, String>)> {
    let headers = json!({
        "user-agent": WEB_UA,
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "zh-CN,zh;q=0.9",
        "accept-encoding": "gzip, deflate"
    });
    let response = http::open_raw_timeout("GET", LOGIN_URL, headers, None, 30_000)?;
    let status = response.status;
    let mut cookies = BTreeMap::new();
    absorb_cookies(&mut cookies, &response);
    let headers_value = response.headers.clone();
    let bytes = api::decode(&headers_value, response.bytes(1024 * 1024).unwrap_or_default())?;
    if status != 200 {
        return Err(Error::http(502, format!("打开 Phanthy 官网登录页失败（HTTP {status}）")));
    }
    let html = String::from_utf8_lossy(&bytes);
    let form = parse_login_form(&html)?;
    Ok((form, cookies))
}

fn submit_phone_login(
    form: &LoginForm,
    cookies: &mut BTreeMap<String, String>,
    phone: &str,
    code: &str,
) -> Result<()> {
    let boundary = format!("----WebKitFormBoundary{}", random_hex(12)?);
    let body = multipart_body(form, phone, code, &boundary);
    let mut headers = json!({
        "user-agent": WEB_UA,
        "accept": "text/x-component",
        "accept-language": "zh-CN,zh;q=0.9",
        "origin": BASE,
        "referer": LOGIN_URL,
        "next-action": form.action_id,
        "content-type": format!("multipart/form-data; boundary={boundary}"),
        "accept-encoding": "gzip, deflate"
    });
    let cookie = cookie_header(cookies);
    if !cookie.is_empty() {
        headers["cookie"] = json!(cookie);
    }
    let response = http::open_raw_timeout("POST", LOGIN_URL, headers, Some(&body), 30_000)?;
    let status = response.status;
    let headers_value = response.headers.clone();
    let location = response.header_values("location").first().map(|value| value.to_string());
    let action_redirect = response.header_values("x-action-redirect").first().map(|value| value.to_string());
    absorb_cookies(cookies, &response);
    let bytes = api::decode(&headers_value, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    let has_session = cookies.get("phanthy_session").is_some_and(|value| !value.is_empty());
    if !(200..400).contains(&status) {
        let message = action_error(&text).unwrap_or_else(|| format!("官网手机号登录失败（HTTP {status}）"));
        return Err(Error::http(if (400..500).contains(&status) { 400 } else { 502 }, message));
    }
    if let Some(message) = action_error(&text) {
        return Err(Error::http(400, message));
    }
    if !has_session {
        if let Some(target) = location.or(action_redirect) {
            if let Some(message) = error_from_location(&target) {
                return Err(Error::http(400, message));
            }
        }
        return Err(Error::http(502, "官网登录未返回有效会话，请确认验证码后重试"));
    }
    Ok(())
}

fn fetch_oauth_code(
    cookies: &mut BTreeMap<String, String>,
    challenge: &str,
    state: &str,
) -> Result<String> {
    let mut current = format!(
        "{BASE}/oauth/authorize?code=true&client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        form_encode(CLIENT_ID),
        form_encode(CALLBACK),
        form_encode(SCOPE),
        form_encode(challenge),
        form_encode(state)
    );
    for _ in 0..6 {
        if !current.starts_with(BASE) {
            return Err(Error::http(502, "官网授权发生跨域跳转，已停止跟随"));
        }
        let mut headers = json!({
            "user-agent": WEB_UA,
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "accept-language": "zh-CN,zh;q=0.9",
            "referer": LOGIN_URL,
            "accept-encoding": "gzip, deflate"
        });
        let cookie = cookie_header(cookies);
        if !cookie.is_empty() {
            headers["cookie"] = json!(cookie);
        }
        let response = http::open_raw_timeout("GET", &current, headers, None, 30_000)?;
        let status = response.status;
        let headers_value = response.headers.clone();
        let location = response.header_values("location").first().map(|value| value.to_string());
        absorb_cookies(cookies, &response);
        if (300..400).contains(&status) {
            let Some(target) = location else {
                return Err(Error::http(502, "官网授权跳转缺少地址"));
            };
            if let Some(code) = code_in_location(&target) {
                if let Some(returned) = state_in_location(&target) {
                    if returned != state {
                        return Err(Error::http(502, "官网授权 state 不匹配，请重新登录"));
                    }
                }
                return Ok(code);
            }
            let next = resolve_location(&current, &target);
            if next.starts_with(&format!("{BASE}/login")) || next == format!("{BASE}/login") {
                return Err(Error::http(400, "官网登录会话未生效，请重新使用手机号验证码登录"));
            }
            if !next.starts_with(BASE) {
                return Err(Error::http(502, "官网授权发生跨域跳转，已停止跟随"));
            }
            current = next;
            continue;
        }
        let bytes = api::decode(&headers_value, response.bytes(1024 * 1024).unwrap_or_default())?;
        if (200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            if let Some(code) = code_in_success_text(&text) {
                return Ok(code);
            }
            return Err(Error::http(502, "官网未自动返回 OAuth 授权码"));
        }
        return Err(Error::http(502, format!("官网 OAuth 授权失败（HTTP {status}）")));
    }
    Err(Error::http(502, "官网授权跳转次数过多"))
}

fn resolve_location(current: &str, location: &str) -> String {
    let target = location.trim();
    if target.starts_with("https://") || target.starts_with("http://") {
        return target.to_string();
    }
    if target.starts_with('/') {
        return format!("{BASE}{target}");
    }
    let base_path = current.split(['?', '#']).next().unwrap_or(current);
    let directory = base_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(BASE);
    format!("{directory}/{target}")
}

fn code_in_location(location: &str) -> Option<String> {
    let index = location.find("code=")?;
    let rest = &location[index + 5..];
    let end = rest
        .find(|ch: char| matches!(ch, '&' | '#' | '"' | '\'' | '\\') || ch.is_whitespace())
        .unwrap_or(rest.len());
    let code = percent_decode(&rest[..end]);
    (!code.is_empty() && code.len() <= 4096).then_some(code)
}

fn state_in_location(location: &str) -> Option<String> {
    let index = location.find("state=")?;
    let rest = &location[index + 6..];
    let end = rest
        .find(|ch: char| matches!(ch, '&' | '#' | '"' | '\'' | '\\') || ch.is_whitespace())
        .unwrap_or(rest.len());
    let state = percent_decode(&rest[..end]);
    (!state.is_empty() && state.len() <= 512).then_some(state)
}

fn code_in_success_text(text: &str) -> Option<String> {
    if let Some(index) = text.find("/oauth/code/success?") {
        let slice = &text[index..];
        let end = slice
            .find(|ch: char| matches!(ch, '"' | '\'' | '<' | '>' | '\\') || ch.is_whitespace())
            .unwrap_or(slice.len());
        if let Some(code) = code_in_location(&slice[..end]) {
            return Some(code);
        }
    }
    // 完成页也可能把授权码放在 JSON 字段里。
    if let Some(index) = text.find("\"code\":\"") {
        let rest = &text[index + 8..];
        let end = rest.find('"').unwrap_or(rest.len());
        let code = rest[..end].replace("\\/", "/");
        if !code.is_empty() && code.len() <= 4096 && !code.chars().any(char::is_control) {
            return Some(code);
        }
    }
    None
}

fn error_from_location(location: &str) -> Option<String> {
    for key in ["error_description=", "error=", "message="] {
        if let Some(index) = location.find(key) {
            let rest = &location[index + key.len()..];
            let end = rest.find(['&', '#']).unwrap_or(rest.len());
            let message = percent_decode(&rest[..end]);
            let message = message.trim();
            if !message.is_empty() {
                return Some(truncate(message, 300));
            }
        }
    }
    None
}

fn action_error(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some((prefix, rest)) = line.split_once(':') else { continue };
        if prefix.is_empty() || !prefix.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(rest.trim()) else { continue };
        if let Some(message) = value["error"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
        {
            return Some(truncate(message, 300));
        }
        if let Some(message) = value["error"]["message"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
        {
            return Some(truncate(message, 300));
        }
    }
    serde_json::from_str::<Value>(text).ok().and_then(|value| {
        value["error"]
            .as_str()
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .map(|message| truncate(message, 300))
    })
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn cookie_header(cookies: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (name, value) in cookies {
        let piece = format!("{name}={value}");
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&piece);
        if out.len() > 8192 {
            break;
        }
    }
    out
}

fn absorb_cookies(cookies: &mut BTreeMap<String, String>, response: &http::Response) {
    for header in response.header_values("set-cookie") {
        for piece in split_set_cookie_header(header) {
            let first = piece.split(';').next().unwrap_or("").trim();
            let Some((name, value)) = first.split_once('=') else { continue };
            let name = name.trim();
            let value = value.trim();
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            {
                continue;
            }
            if value.len() > 8192 || value.bytes().any(|byte| byte.is_ascii_control() || byte == b';') {
                continue;
            }
            if value.is_empty() {
                cookies.remove(name);
            } else {
                cookies.insert(name.to_string(), value.to_string());
            }
        }
    }
}

/// 兼容旧宿主把多条 `Set-Cookie` 合并成一个字符串的情况：
/// 只按「逗号 + 可选的空白 + cookie-name=」切分，不会误切 `Expires=Wed, 21 Oct ...` 里的逗号。
fn split_set_cookie_header(header: &str) -> Vec<&str> {
    let bytes = header.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b',' {
            let mut cursor = index + 1;
            while cursor < bytes.len() && bytes[cursor] == b' ' {
                cursor += 1;
            }
            let name_start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'-' | b'.'))
            {
                cursor += 1;
            }
            if cursor > name_start && cursor < bytes.len() && bytes[cursor] == b'=' {
                parts.push(&header[start..index]);
                start = name_start;
                index = cursor + 1;
                continue;
            }
        }
        index += 1;
    }
    parts.push(&header[start..]);
    parts
}

#[derive(Debug)]
struct LoginForm {
    action_id: String,
    ref_field: String,
    bound_field: String,
    arg_field: String,
    bound_value: String,
    bound_arg: String,
    action_key: String,
    next: String,
}

fn parse_login_form(html: &str) -> Result<LoginForm> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find("<form") {
        let start = search_from + relative;
        let Some(open_end) = lower[start..].find('>').map(|index| start + index) else { break };
        let Some(close_rel) = lower[open_end + 1..].find("</form>") else { break };
        let end = open_end + 1 + close_rel;
        let fragment = &html[start..end];
        let fragment_lower = &lower[start..end];
        search_from = end + "</form>".len();

        let has_phone = fragment_lower.contains("name=\"phone\"") || fragment_lower.contains("name='phone'");
        let has_code = fragment_lower.contains("name=\"code\"") || fragment_lower.contains("name='code'");
        let is_employee = fragment_lower.contains("name=\"password\"")
            || fragment_lower.contains("name=\"emaillocalpart\"");
        let is_register = fragment_lower.contains("name=\"invitecode\"");
        if !has_phone || !has_code || is_employee || is_register {
            continue;
        }
        let mut hidden = BTreeMap::new();
        let mut cursor = 0;
        while let Some(relative) = fragment_lower[cursor..].find("<input") {
            let tag_start = cursor + relative;
            let Some(tag_end_rel) = fragment_lower[tag_start..].find('>') else { break };
            let tag_end = tag_start + tag_end_rel + 1;
            let tag = &fragment[tag_start..tag_end];
            cursor = tag_end;
            let kind = attr_value(tag, "type").unwrap_or_default();
            if !kind.eq_ignore_ascii_case("hidden") {
                continue;
            }
            let Some(name) = attr_value(tag, "name") else { continue };
            let value = attr_value(tag, "value").unwrap_or_default();
            hidden.insert(name, value);
        }
        let Some((ref_field, suffix)) = hidden.iter().find_map(|(name, _)| {
            let suffix = name.strip_prefix("$ACTION_REF_")?;
            (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| (name.clone(), suffix.to_string()))
        }) else {
            return Err(Error::http(502, "官网手机号登录表单缺少动作标识"));
        };
        let bound_field = format!("$ACTION_{suffix}:0");
        let arg_field = format!("$ACTION_{suffix}:1");
        let bound_value = hidden
            .get(&bound_field)
            .cloned()
            .ok_or_else(|| Error::http(502, "官网手机号登录表单缺少动作参数"))?;
        let bound: Value = serde_json::from_str(&bound_value)
            .map_err(|_| Error::http(502, "官网手机号登录动作参数格式异常"))?;
        let action_id = bound["id"]
            .as_str()
            .map(str::trim)
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= 128
                    && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            .ok_or_else(|| Error::http(502, "官网手机号登录动作标识无效"))?
            .to_string();
        let bound_arg = hidden
            .get(&arg_field)
            .cloned()
            .unwrap_or_else(|| "[\"$undefined\"]".to_string());
        let action_key = hidden
            .get("$ACTION_KEY")
            .cloned()
            .filter(|value| !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control))
            .ok_or_else(|| Error::http(502, "官网手机号登录表单缺少动作密钥"))?;
        let next = hidden
            .get("next")
            .cloned()
            .unwrap_or_else(|| "/account".to_string());
        if bound_value.len() > 1024
            || bound_arg.len() > 512
            || !next.starts_with('/')
            || next.len() > 256
            || next.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(Error::http(502, "官网手机号登录表单参数无效"));
        }
        return Ok(LoginForm {
            action_id,
            ref_field,
            bound_field,
            arg_field,
            bound_value,
            bound_arg,
            action_key,
            next,
        });
    }
    Err(Error::http(502, "官网登录页未找到手机号登录表单，可能页面结构已更新"))
}

fn multipart_body(form: &LoginForm, phone: &str, code: &str, boundary: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    let mut push_field = |name: &str, value: &str| {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes());
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    push_field(&format!("_1_{}", form.ref_field), "");
    push_field(&format!("_1_{}", form.bound_field), &form.bound_value);
    push_field(&format!("_1_{}", form.arg_field), &form.bound_arg);
    push_field("_1_$ACTION_KEY", &form.action_key);
    push_field("_1_next", &form.next);
    push_field("_1_phone", phone);
    push_field("_1_code", code);
    push_field("0", "[\"$undefined\",\"$K1\"]");
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

fn tag_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        let mut from = 0;
        while let Some(relative) = lower[from..].find(&needle) {
            let index = from + relative;
            let boundary_ok = index == 0
                || matches!(lower.as_bytes()[index - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<');
            if boundary_ok {
                let start = index + needle.len();
                let end = tag[start..].find(quote)? + start;
                return Some(html_decode(&tag[start..end]));
            }
            from = index + needle.len();
        }
    }
    None
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    tag_attr(tag, name)
}

fn html_decode(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}
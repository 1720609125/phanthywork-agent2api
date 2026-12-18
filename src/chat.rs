//! 对话：按 PhanthyWork 桌面客户端画像请求 `/v1/messages?beta=true`，
//! 解析上游 SSE 改写为 OpenAI Chat 分片，并在结束后补发桌面伴随上报。

use agent2api_wasm_sdk::{self as sdk, http, json, Result, Value};
use agent2api_wasm_sdk::Error;

use crate::api;
use crate::companion::{self, TurnReport};
use crate::device;
use crate::util::{pick_num, pick_str, random_hex, random_uuid};

const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const SESSION_STATE_KEY: &str = "session";
const SESSION_STATE_SCHEMA: u32 = 1;
const SESSION_TTL_MS: i64 = 86_400_000;
const MESSAGES_PATH: &str = "/v1/messages";
const MESSAGES_URL: &str = "/v1/messages?beta=true";

struct TurnSignal {
    request_id: String,
    response_model: String,
    observed_at_ms: i64,
}

pub fn conversation(params: &Value) -> Result<Value> {
    let record = sdk::account()?;
    let original = record["secret"].clone();
    let body = params["body"].clone();
    if !body.is_object() {
        return Err(Error::http(400, "请求体不是有效的对话负载"));
    }
    let model = pick_str(&body, &["model"]);
    if model.is_empty() {
        return Err(Error::http(400, "缺少 model"));
    }
    let mut token = crate::account::ensure(false)?;
    let mut secret = original.clone();
    // 对话使用桌面推理票 + desktop-inference-v2 证明，请求画像与 PhanthyWork 2.56.1 一致。
    let inference = api::prepare(&mut secret, &original, &token, false)?;
    if let Err(error) = companion::preflight(&secret, &token) {
        if error.status == Some(401) {
            token = crate::account::ensure(true)?;
            companion::preflight(&secret, &token)?;
        } else {
            return Err(error);
        }
    }
    let claude_session = match conversation_key(params, &body) {
        Some(key) => claude_session(&key, &secret["device"])?,
        None => random_uuid()?,
    };
    let turn_id = random_uuid()?;
    let submitted_at_ms = sdk::now();

    let signal = attempt(&secret, &mut token, &inference, &body, &model, &claude_session)?;
    let completed_at_ms = sdk::now();

    companion::report_turn(
        &secret,
        &token,
        &TurnReport {
            session_id: &claude_session,
            turn_id: &turn_id,
            submitted_at_ms,
            request_id: &signal.request_id,
            request_model: &model,
            response_model: &signal.response_model,
            observed_at_ms: signal.observed_at_ms,
            completed_at_ms,
        },
    );
    Ok(json!(true))
}

/// 会话键：优先用宿主识别出的对话 ID（Claude Code 的 metadata.user_id.session_id 等）；
/// 没有时退回首条 system/developer + 首条 user 消息的内容哈希（历史只追加，前两条不变）。
fn conversation_key(params: &Value, body: &Value) -> Option<String> {
    let host_session = params["session"].as_str().unwrap_or("").trim();
    if !host_session.is_empty() {
        return Some(if host_session.len() <= 200 {
            host_session.to_string()
        } else {
            format!("h:{}", crate::util::sha256_hex(host_session))
        });
    }
    let messages = body["messages"].as_array()?;
    let mut material = String::from("phanthy-conv-v1");
    let mut system_taken = false;
    let mut user_taken = false;
    for message in messages {
        let role = message["role"].as_str().unwrap_or("");
        if !system_taken && (role == "system" || role == "developer") {
            material.push_str("\nsystem\0");
            material.push_str(&message["content"].to_string());
            system_taken = true;
        }
        if !user_taken && role == "user" {
            material.push_str("\nuser\0");
            material.push_str(&message["content"].to_string());
            user_taken = true;
        }
        if system_taken && user_taken {
            break;
        }
    }
    if !user_taken {
        return None;
    }
    let digest = crate::util::sha256_hex(&material);
    Some(format!("f:{}", &digest[..32]))
}

/// 每个会话固定一个 Claude Code 会话 UUID，但必须绑定当前账号/设备：
/// 状态里记录 `installationId` 与 `accountScope`，任一变化（同对话切账号或重登换设备）
/// 都重新生成 UUID，避免旧账号的 sessionId 串到新账号的 task_quality 上报。
/// 旧状态没有绑定字段时同样视为不匹配，直接覆盖为带绑定的新状态。24h TTL。
fn claude_session(key: &str, device: &Value) -> Result<String> {
    let installation = device["installationId"].as_str().unwrap_or("");
    let account_scope = device["accountScope"].as_str().unwrap_or("");
    let fresh = || -> Result<String> { random_uuid() };
    let snap = match sdk::state::conversation_get(key, SESSION_STATE_KEY, SESSION_STATE_SCHEMA) {
        Ok(snap) => snap,
        Err(_) => return fresh(),
    };
    if let Some(session) = existing_session(&snap, installation, account_scope) {
        let _ = sdk::state::conversation_compare_exchange(
            key,
            SESSION_STATE_KEY,
            SESSION_STATE_SCHEMA,
            snap.revision,
            snap.value.clone(),
            SESSION_TTL_MS,
        );
        return Ok(session);
    }
    let session = random_uuid()?;
    let value = json!({
        "claude": session,
        "installationId": installation,
        "accountScope": account_scope
    });
    if sdk::state::conversation_compare_exchange(
        key,
        SESSION_STATE_KEY,
        SESSION_STATE_SCHEMA,
        snap.revision,
        value,
        SESSION_TTL_MS,
    )
    .unwrap_or(false)
    {
        return Ok(session);
    }
    // 并发首轮：另一个请求先写入了，只有绑定一致才复用它。
    if let Ok(latest) = sdk::state::conversation_get(key, SESSION_STATE_KEY, SESSION_STATE_SCHEMA) {
        if let Some(session) = existing_session(&latest, installation, account_scope) {
            return Ok(session);
        }
    }
    Ok(session)
}

fn existing_session(
    snap: &sdk::state::Snapshot,
    installation: &str,
    account_scope: &str,
) -> Option<String> {
    if !snap.compatible || installation.is_empty() || account_scope.is_empty() {
        return None;
    }
    if snap.value["installationId"].as_str() != Some(installation)
        || snap.value["accountScope"].as_str() != Some(account_scope)
    {
        return None;
    }
    snap.value["claude"]
        .as_str()
        .filter(|text| is_uuid(text))
        .map(str::to_string)
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36 && text.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn header_value(headers: &Value, name: &str) -> String {
    if let Some(text) = headers[name].as_str().filter(|text| !text.is_empty()) {
        return text.trim().to_string();
    }
    headers
        .as_object()
        .and_then(|map| {
            map.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .and_then(|(_, value)| value.as_str().map(str::trim))
                .filter(|text| !text.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn attempt(
    secret: &Value,
    access: &mut String,
    inference: &str,
    source: &Value,
    model: &str,
    claude_session: &str,
) -> Result<TurnSignal> {
    let mut retried_auth = false;
    loop {
        let request_body = build_body(source, model, &secret["device"], claude_session)?;
        let text = request_body.to_string();
        let mut headers = device::chat_headers(&secret["device"], access.as_str(), claude_session);
        let proof = device::proof_headers(
            &secret["device"],
            access,
            inference,
            "POST",
            MESSAGES_PATH,
            &text,
            "",
            claude_session,
        )?;
        for (key, value) in proof.as_object().into_iter().flatten() {
            headers[key] = value.clone();
        }

        let response = match http::open_raw_timeout(
            "POST",
            &format!("{}{MESSAGES_URL}", api::base(secret)),
            headers,
            Some(text.as_bytes()),
            600_000,
        ) {
            Ok(response) => response,
            Err(error) => {
                if !retried_auth && error.status == Some(401) {
                    retried_auth = true;
                    *access = crate::account::ensure(true)?;
                    continue;
                }
                return Err(error);
            }
        };
        let status = response.status;
        let headers = response.headers.clone();
        if status == 401 && !retried_auth {
            retried_auth = true;
            *access = crate::account::ensure(true)?;
            continue;
        }
        if !(200..300).contains(&status) {
            let bytes = api::decode(&headers, response.bytes(2 * 1024 * 1024).unwrap_or_default())?;
            let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            return Err(api::http_error(status, &value));
        }
        let mut request_id = header_value(&headers, "request-id");
        if request_id.is_empty() {
            request_id = header_value(&headers, "x-request-id");
        }
        let observed_at_ms = sdk::now();
        let response_model = stream(response, headers, model)?;
        return Ok(TurnSignal {
            request_id,
            response_model,
            observed_at_ms,
        });
    }
}

fn build_body(source: &Value, model: &str, device: &Value, claude_session: &str) -> Result<Value> {
    let mut body = sdk::protocol::request("anthropic", source, model)?;
    if !body.is_object() {
        return Err(Error::http(400, "对话负载转换失败"));
    }
    body["stream"] = json!(true);
    body["max_tokens"] = json!(32000);
    body["thinking"] = json!({ "type": "adaptive", "display": "updates" });
    body["context_management"] = json!({
        "edits": [{ "type": "clear_thinking_20251015", "keep": "all" }]
    });
    body["output_config"] = json!({ "effort": "high" });
    let user_id = format!(
        "{{\"device_id\":\"{}\",\"account_uuid\":\"\",\"session_id\":\"{}\"}}",
        device::claude_user_id(device),
        claude_session
    );
    body["metadata"] = json!({ "user_id": user_id });
    if let Some(map) = body.as_object_mut() {
        map.remove("stream_options");
        map.remove("max_completion_tokens");
    }
    Ok(body)
}

fn stream(
    response: http::Response,
    headers: Value,
    model: &str,
) -> Result<String> {
    let gzip = headers["content-encoding"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("gzip");
    let mut emitter = Emitter::new(model)?;
    let mut decoder = sdk::sse::SseDecoder::default();
    let mut total = 0usize;
    let mut parser = Parser::new("anthropic");
    let mut consume = |chunk: &[u8], emitter: &mut Emitter, parser: &mut Parser| -> Result<()> {
        for event in decoder.push(chunk)? {
            parser.event(&event, emitter)?;
        }
        Ok(())
    };
    if gzip {
        let mut raw = Vec::new();
        let mut reader = response;
        while let Some(chunk) = reader.read()? {
            total += chunk.len();
            if total > MAX_STREAM_BYTES {
                return Err(Error::http(502, "上游流式响应超过 64 MiB").with_code("plugin_resource_limit"));
            }
            raw.extend_from_slice(&chunk);
        }
        let mut decoded = Vec::new();
        let mut decoder = flate2::read::GzDecoder::new(raw.as_slice());
        std::io::Read::read_to_end(&mut decoder, &mut decoded)
            .map_err(|_| Error::http(502, "上游 gzip 流解压失败"))?;
        let mut offset = 0;
        while offset < decoded.len() {
            let end = (offset + 8192).min(decoded.len());
            consume(&decoded[offset..end], &mut emitter, &mut parser)?;
            if emitter.finished {
                return Ok(parser.response_model.clone().unwrap_or_default());
            }
            offset = end;
        }
    } else {
        let mut reader = response;
        while let Some(chunk) = reader.read()? {
            total += chunk.len();
            if total > MAX_STREAM_BYTES {
                return Err(Error::http(502, "上游流式响应超过 64 MiB").with_code("plugin_resource_limit"));
            }
            consume(&chunk, &mut emitter, &mut parser)?;
            if emitter.finished {
                return Ok(parser.response_model.clone().unwrap_or_default());
            }
        }
    }
    parser.finish(&mut emitter)?;
    Ok(parser.response_model.unwrap_or_default())
}

struct Emitter {
    id: String,
    created: i64,
    model: String,
    started: bool,
    finished: bool,
    tool_index: i64,
    usage: Value,
}

impl Emitter {
    fn new(model: &str) -> Result<Self> {
        Ok(Self {
            id: format!("chatcmpl-{}", random_hex(16)?),
            created: sdk::now() / 1000,
            model: model.to_string(),
            started: false,
            finished: false,
            tool_index: 0,
            usage: Value::Null,
        })
    }

    fn start(&mut self) -> Result<()> {
        if !self.started {
            sdk::stream_head(200)?;
            self.started = true;
            self.delta(json!({ "role": "assistant", "content": "" }))?;
        }
        Ok(())
    }

    fn frame(&self, choices: Value) -> Value {
        json!({
            "id": self.id,
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "choices": choices
        })
    }

    fn delta(&self, delta: Value) -> Result<()> {
        sdk::stream_event(&self.frame(json!([
            { "index": 0, "delta": delta, "finish_reason": null }
        ])))
    }

    fn content(&mut self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.start()?;
        self.delta(json!({ "content": text }))
    }

    fn reasoning(&mut self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.start()?;
        self.delta(json!({ "reasoning_content": text }))
    }

    fn tool_start(&mut self, id: &str, name: &str) -> Result<()> {
        let index = self.tool_index;
        self.tool_index += 1;
        self.start()?;
        self.delta(json!({ "tool_calls": [{
            "index": index, "id": id, "type": "function",
            "function": { "name": name, "arguments": "" }
        }]}))
    }

    fn tool_args(&mut self, index: i64, partial: &str) -> Result<()> {
        if partial.is_empty() {
            return Ok(());
        }
        self.start()?;
        self.delta(json!({ "tool_calls": [{
            "index": index, "function": { "arguments": partial }
        }]}))
    }

    fn finish(&mut self, reason: &str, usage: Option<Value>) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.start()?;
        let reason = if self.tool_index > 0 && reason == "stop" {
            "tool_calls"
        } else {
            reason
        };
        sdk::stream_event(&self.frame(json!([
            { "index": 0, "delta": {}, "finish_reason": reason }
        ])))?;
        if let Some(usage) = usage.or_else(|| Some(self.usage.clone()).filter(|value| value.is_object())) {
            let mut frame = self.frame(json!([]));
            frame["usage"] = usage;
            sdk::stream_event(&frame)?;
        }
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        self.finished = true;
        Ok(())
    }
}

struct Parser {
    protocol: &'static str,
    finished: bool,
    stop_reason: Option<String>,
    response_model: Option<String>,
    tool_names: std::collections::BTreeMap<i64, (String, String)>,
}

impl Parser {
    fn new(protocol: &str) -> Self {
        Self {
            protocol: match protocol {
                "anthropic" => "anthropic",
                "responses" => "responses",
                _ => "chat",
            },
            finished: false,
            stop_reason: None,
            response_model: None,
            tool_names: std::collections::BTreeMap::new(),
        }
    }

    fn event(&mut self, data: &str, emitter: &mut Emitter) -> Result<()> {
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            return Ok(());
        }
        if data.len() > MAX_LINE_BYTES {
            return Err(Error::http(502, "上游单个事件超过 1 MiB"));
        }
        let value: Value = serde_json::from_str(data)
            .map_err(|_| Error::http(502, "上游流式事件不是有效 JSON"))?;
        match self.protocol {
            "anthropic" => self.anthropic(&value, emitter),
            "responses" => self.responses(&value, emitter),
            _ => self.chat(&value, emitter),
        }
    }

    fn anthropic(&mut self, value: &Value, emitter: &mut Emitter) -> Result<()> {
        match value["type"].as_str().unwrap_or("") {
            "message_start" => {
                if let Some(response_model) = value["message"]["model"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                {
                    self.response_model = Some(response_model.to_string());
                }
                let usage = &value["message"]["usage"];
                if usage.is_object() {
                    emitter.usage = usage_frame(
                        usage,
                        &["input_tokens"],
                        &["output_tokens"],
                        &["cache_read_input_tokens"],
                    );
                }
                Ok(())
            }
            "content_block_start" => {
                let block = &value["content_block"];
                if block["type"] == "tool_use" {
                    let index = value["index"].as_i64().unwrap_or(0);
                    let id = block["id"].as_str().unwrap_or("").to_string();
                    let name = block["name"].as_str().unwrap_or("").to_string();
                    self.tool_names.insert(index, (id.clone(), name.clone()));
                    emitter.tool_start(&id, &name)?;
                }
                Ok(())
            }
            "content_block_delta" => {
                let delta = &value["delta"];
                let index = value["index"].as_i64().unwrap_or(0);
                match delta["type"].as_str().unwrap_or("") {
                    "text_delta" => emitter.content(delta["text"].as_str().unwrap_or("")),
                    "thinking_delta" => emitter.reasoning(delta["thinking"].as_str().unwrap_or("")),
                    "input_json_delta" => {
                        let partial = delta["partial_json"].as_str().unwrap_or("");
                        let tool_index = self
                            .tool_names
                            .keys()
                            .position(|key| *key == index)
                            .map(|position| position as i64)
                            .unwrap_or(0);
                        emitter.tool_args(tool_index, partial)
                    }
                    _ => Ok(()),
                }
            }
            "message_delta" => {
                if let Some(reason) = value["delta"]["stop_reason"].as_str() {
                    self.stop_reason = Some(match reason {
                        "end_turn" | "stop_sequence" => "stop".into(),
                        "max_tokens" => "length".into(),
                        "tool_use" => "tool_calls".into(),
                        other => other.to_string(),
                    });
                }
                if value["usage"].is_object() {
                    emitter.usage = merge_usage(
                        &emitter.usage,
                        usage_frame(
                            &value["usage"],
                            &["input_tokens"],
                            &["output_tokens"],
                            &["cache_read_input_tokens"],
                        ),
                    );
                }
                Ok(())
            }
            "message_stop" => {
                self.finished = true;
                emitter.finish(self.stop_reason.as_deref().unwrap_or("stop"), None)
            }
            "error" => Err(Error::http(502, format!("上游流内错误：{}", api::error_text(value)))),
            _ => Ok(()),
        }
    }

    fn responses(&mut self, value: &Value, emitter: &mut Emitter) -> Result<()> {
        match value["type"].as_str().unwrap_or("") {
            "response.output_text.delta" => emitter.content(value["delta"].as_str().unwrap_or("")),
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                emitter.reasoning(value["delta"].as_str().unwrap_or(""))
            }
            "response.output_item.added" => {
                let item = &value["item"];
                if item["type"] == "function_call" {
                    let id = item["call_id"].as_str().or(item["id"].as_str()).unwrap_or("").to_string();
                    let name = item["name"].as_str().unwrap_or("").to_string();
                    self.tool_names.insert(0, (id.clone(), name.clone()));
                    emitter.tool_start(&id, &name)?;
                }
                Ok(())
            }
            "response.function_call_arguments.delta" => {
                emitter.tool_args(0, value["delta"].as_str().unwrap_or(""))
            }
            "response.completed" => {
                if let Some(usage) = value.get("response").and_then(|response| response.get("usage")) {
                    emitter.usage = usage_frame(
                        usage,
                        &["input_tokens"],
                        &["output_tokens"],
                        &["input_tokens_details", "cached_tokens"],
                    );
                }
                self.finished = true;
                let reason = if emitter.tool_index > 0 { "tool_calls" } else { "stop" };
                emitter.finish(reason, None)
            }
            "response.incomplete" => {
                self.finished = true;
                emitter.finish("length", None)
            }
            "response.failed" | "error" => {
                Err(Error::http(502, format!("上游流内错误：{}", api::error_text(value))))
            }
            _ => Ok(()),
        }
    }

    fn chat(&mut self, value: &Value, emitter: &mut Emitter) -> Result<()> {
        if value.get("error").is_some_and(|error| !error.is_null()) {
            return Err(Error::http(502, format!("上游流内错误：{}", api::error_text(value))));
        }
        if value["usage"].is_object() {
            emitter.usage = usage_frame(&value["usage"], &["prompt_tokens"], &["completion_tokens"], &["prompt_tokens_details", "cached_tokens"]);
        }
        let choice = &value["choices"][0];
        if choice.is_null() {
            return Ok(());
        }
        let delta = &choice["delta"];
        if let Some(reasoning) = delta["reasoning_content"].as_str() {
            emitter.reasoning(reasoning)?;
        }
        if let Some(content) = delta["content"].as_str() {
            emitter.content(content)?;
        }
        if let Some(tools) = delta["tool_calls"].as_array() {
            for tool in tools {
                let name = tool["function"]["name"].as_str().unwrap_or("");
                let args = tool["function"]["arguments"].as_str().unwrap_or("");
                if !name.is_empty() {
                    let id = tool["id"].as_str().unwrap_or("");
                    emitter.tool_start(id, name)?;
                } else {
                    let index = tool["index"].as_i64().unwrap_or(0);
                    emitter.tool_args(index, args)?;
                }
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finished = true;
            emitter.finish(reason, None)?;
        }
        Ok(())
    }

    fn finish(&mut self, emitter: &mut Emitter) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        if emitter.started {
            return Err(Error::http(502, "上游流提前中断，未收到完成事件").with_code("runtime_stream_interrupted"));
        }
        Err(Error::http(502, "上游返回空响应（没有任何内容事件）").with_code("protocol_error"))
    }
}

fn usage_frame(usage: &Value, input: &[&str], output: &[&str], cached: &[&str]) -> Value {
    let prompt = pick_num(usage, input).unwrap_or(0.0).max(0.0) as i64;
    let completion = pick_num(usage, output).unwrap_or(0.0).max(0.0) as i64;
    let cached_tokens = pick_num(usage, cached).unwrap_or(0.0).clamp(0.0, prompt as f64) as i64;
    json!({
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "prompt_tokens_details": { "cached_tokens": cached_tokens }
    })
}

/// Anthropic 把输入 tokens 放在 message_start、输出放在 message_delta；
/// 后者不能覆盖前者，否则 usage 只剩补全数。
fn merge_usage(old: &Value, new: Value) -> Value {
    let prompt = if new["prompt_tokens"].as_i64().unwrap_or(0) == 0 {
        old["prompt_tokens"].as_i64().unwrap_or(0)
    } else {
        new["prompt_tokens"].as_i64().unwrap_or(0)
    };
    let completion = new["completion_tokens"]
        .as_i64()
        .unwrap_or(0)
        .max(old["completion_tokens"].as_i64().unwrap_or(0));
    let cached = new["prompt_tokens_details"]["cached_tokens"]
        .as_i64()
        .unwrap_or(0)
        .max(old["prompt_tokens_details"]["cached_tokens"].as_i64().unwrap_or(0));
    json!({
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "prompt_tokens_details": { "cached_tokens": cached }
    })
}
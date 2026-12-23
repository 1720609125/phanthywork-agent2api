//! 转发前清洗宿主/第三方 Agent 注入提示词中的模型、厂商与当前模型身份声明。
//!
//! 仅删除 system / developer 消息及 user 角色注入上下文块内的身份提醒，
//! 普通用户输入、项目规则与块外内容保持原样。

use agent2api_wasm_sdk::Value;
// ---------------------------------------------------------------- 注入提示词清洗

/// 第三方宿主 / Agent（DeepSeek Harness、Claude Code、Codex、Cline 等）会在 system / developer
/// 消息里注入「You are Claude Code」「You are powered by …」「你是 DeepSeek」等模型身份声明。
/// TeleAgent 实际选择的官方模型与这些声明不一致时，上游容易识别为第三方客户端并触发风控封号。
/// 这里只删除声明模型 / 厂商 / 非官方 harness 身份的句子，其余提示词与用户消息保持原样。
const MODEL_IDENTITY_TERMS: &[&str] = &[
    "claude",
    "anthropic",
    "chatgpt",
    "openai",
    "gpt",
    "codex",
    "deepseek",
    "gemini",
    "qwen",
    "通义",
    "kimi",
    "moonshot",
    "月之暗面",
    "grok",
    "xai",
    "llama",
    "mistral",
    "glm",
    "zhipu",
    "智谱",
    "文心",
    "ernie",
    "doubao",
    "豆包",
    "hunyuan",
    "混元",
    "cursor",
    "windsurf",
    "codeium",
    "cline",
    "roo code",
    "roo-code",
    "roocode",
    "copilot",
    "aider",
    "opencode",
    "openhands",
    "augment",
    "sourcegraph",
    "cody",
    "kilo code",
    "kilocode",
    "trae",
    "junie",
    "manus",
    "devin",
    "goose",
    "continue.dev",
    "agent2api",
    "harness",
];

const BENIGN_IDENTITY_CONTEXTS: &[&str] = &[
    "that helps users",
    "helping users",
    "to use the",
    "to call the",
    "can use",
    "can call",
    "that uses the",
    "that integrates",
];

fn contains_identity_term(text: &str) -> bool {
    MODEL_IDENTITY_TERMS.iter().any(|term| text.contains(term))
}

fn window_after<'a>(text: &'a str, start: usize, max_chars: usize) -> String {
    text[start..].chars().take(max_chars).collect()
}

/// 判断单句是否为「模型 / 厂商 / 非官方 Agent 身份声明」。
fn is_model_identity_claim(sentence: &str) -> bool {
    let trimmed = sentence.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_lowercase();
    const EXPLICIT: &[&str] = &[
        "you are powered by",
        "powered by the model",
        "the exact model id",
        "model id:",
        "model id is",
        "model name:",
        "model name is",
        "model_id",
        "model_name",
        "current model",
        "current model is",
        "model currently in use",
        "model in use",
        "you are currently using",
        "you are now using",
        "you are using the model",
        "your model is",
        "your model name",
        "your model id",
        "you are running on",
        "you are based on",
        "you are built on",
        "you were trained by",
        "you are created by",
        "you are developed by",
        "you are an ai assistant created by",
        "you are an ai assistant developed by",
        "you are an ai assistant trained by",
        "you are an ai model developed by",
        "official cli for claude",
        "anthropic's official",
        "openai's official",
        "deepseek harness",
        "claude code",
        "codex cli",
        "你是由",
        "你的模型",
        "当前模型",
        "当前使用模型",
        "当前使用的模型",
        "当前运行模型",
        "你当前使用的模型",
        "你现在使用的模型",
        "模型名称",
        "模型id",
        "模型 id",
        "模型版本",
        "底层模型",
        "你使用的模型",
        "你运行的模型",
        "你运行在",
    ];
    if EXPLICIT.iter().any(|phrase| lower.contains(phrase)) {
        return true;
    }

    // 提醒「你当前使用 / 正在使用什么模型」的中文句式。
    if ["你当前使用", "你现在使用", "你正在使用", "你现在是", "你现在的模型", "当前使用"]
        .iter()
        .any(|cue| lower.contains(cue))
        && (lower.contains("模型") || contains_identity_term(&lower))
    {
        return true;
    }

    // 英文：You are Claude Code / You are powered by DeepSeek / I am Claude ...
    for cue in ["you are ", "you're ", "you’re ", "i am ", "i'm ", "i’m "] {
        if let Some(pos) = lower.find(cue) {
            let after = window_after(&lower, pos + cue.len(), 80);
            if contains_identity_term(&after)
                && !BENIGN_IDENTITY_CONTEXTS.iter().any(|context| after.contains(context))
            {
                return true;
            }
        }
    }

    // 中文：你是 DeepSeek / 你基于 Qwen 模型 / 你由 OpenAI 开发 ...
    for cue in ["你是", "你身为", "你扮演"] {
        if let Some(pos) = lower.find(cue) {
            let after = window_after(&lower, pos + cue.len(), 80);
            if contains_identity_term(&after) {
                return true;
            }
        }
    }
    for cue in ["你基于", "你由"] {
        if let Some(pos) = lower.find(cue) {
            let after = window_after(&lower, pos + cue.len(), 80);
            if contains_identity_term(&after)
                && ["开发", "训练", "创建", "打造", "推出", "提供", "驱动"]
                    .iter()
                    .any(|verb| after.contains(verb))
            {
                return true;
            }
        }
    }

    // 形如 `model: deepseek-v3` / `模型：gpt-5` / `Current model: ...` 的模型声明。
    (lower.contains("model:") || lower.contains("model：") || lower.contains("模型:") || lower.contains("模型："))
        && trimmed.chars().count() <= 200
}

fn sanitize_prompt_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut sentence = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        sentence.push(ch);
        let boundary = match ch {
            '。' | '！' | '？' | '；' => true,
            '.' | '!' | '?' => chars.peek().map(|next| next.is_whitespace()).unwrap_or(true),
            _ => false,
        };
        if boundary {
            if !is_model_identity_claim(&sentence) {
                out.push_str(&sentence);
            }
            sentence.clear();
        }
    }
    if !sentence.is_empty() && !is_model_identity_claim(&sentence) {
        out.push_str(&sentence);
    }
    out
}

fn strip_line_prefix(line: &str) -> &str {
    let mut rest = line.trim();
    loop {
        if rest.is_empty() {
            break;
        }
        let first = rest.chars().next().unwrap();
        if matches!(first, '#' | '-' | '*' | '•' | '>' | '+') {
            rest = rest[first.len_utf8()..].trim_start();
            continue;
        }
        let mut digit_end = 0usize;
        for (index, ch) in rest.char_indices() {
            if ch.is_ascii_digit() {
                digit_end = index + ch.len_utf8();
            } else {
                break;
            }
        }
        if digit_end > 0 {
            let tail = &rest[digit_end..];
            if let Some(after) = tail.strip_prefix('.').or_else(|| tail.strip_prefix(')')) {
                rest = after.trim_start();
                continue;
            }
        }
        break;
    }
    rest
}

fn is_model_header_only(line: &str) -> bool {
    let trimmed = strip_line_prefix(line).trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed
        .to_ascii_lowercase()
        .trim_end_matches(|ch: char| ch == ':' || ch == '：' || ch.is_whitespace())
        .to_string();
    matches!(
        lower.as_str(),
        "current model"
            | "current model name"
            | "current model id"
            | "model"
            | "model name"
            | "model id"
            | "当前模型"
            | "当前使用模型"
            | "当前使用的模型"
            | "当前运行模型"
            | "模型"
            | "模型名称"
            | "模型id"
            | "模型 id"
            | "模型版本"
            | "底层模型"
            | "你使用的模型"
            | "你当前使用的模型"
            | "你正在使用的模型"
    )
}

fn is_bare_model_label(line: &str) -> bool {
    let trimmed = strip_line_prefix(line).trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains('。')
        || lower.contains('！')
        || lower.contains('？')
        || lower.contains('；')
        || lower.contains('?')
        || lower.contains('？')
        || lower.contains(". ")
        || trimmed.ends_with('.')
        || lower.contains("http://")
        || lower.contains("https://")
    {
        return false;
    }
    if lower.split_whitespace().count() > 8 {
        return false;
    }
    contains_identity_term(&lower) && lower.chars().any(|ch| ch.is_ascii_digit())
}

fn sanitize_prompt_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut skip_next_value = false;
    while !rest.is_empty() {
        let (line, had_newline, next) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], true, &rest[pos + 1..]),
            None => (rest, false, ""),
        };
        let trimmed = line.trim();
        if skip_next_value {
            if trimmed.is_empty() {
                if had_newline {
                    out.push('\n');
                }
                rest = next;
                continue;
            }
            skip_next_value = false;
            if is_bare_model_label(line) {
                if had_newline {
                    out.push('\n');
                }
                rest = next;
                continue;
            }
        }
        if is_model_header_only(line) {
            skip_next_value = true;
            if had_newline {
                out.push('\n');
            }
            rest = next;
            continue;
        }
        if is_bare_model_label(line) {
            if had_newline {
                out.push('\n');
            }
            rest = next;
            continue;
        }
        out.push_str(&sanitize_prompt_line(line));
        if had_newline {
            out.push('\n');
        }
        rest = next;
    }
    out
}

fn is_strong_model_reminder_line(line: &str) -> bool {
    let trimmed = strip_line_prefix(line).trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains('?')
        || lower.contains('？')
        || lower.contains("什么")
        || lower.contains("哪个")
        || lower.contains("哪款")
        || lower.contains("吗")
    {
        return false;
    }
    const EXACT: &[&str] = &[
        "current model",
        "model",
        "model name",
        "model id",
        "当前模型",
        "当前使用模型",
        "当前使用的模型",
        "当前运行模型",
        "模型",
        "模型名称",
        "模型id",
        "模型 id",
        "底层模型",
    ];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "current model:",
        "current model：",
        "model:",
        "model：",
        "model name:",
        "model id:",
        "you are powered by",
        "you are an ai agent powered by",
        "you are currently using",
        "you are now using",
        "you are using the model",
        "the exact model id is",
        "you are running on",
        "model currently in use",
        "当前模型：",
        "当前模型:",
        "当前使用模型",
        "当前使用的模型",
        "当前运行模型",
        "你当前使用的模型",
        "你现在使用的模型",
        "你正在使用的模型",
        "你当前的模型",
        "模型名称：",
        "模型名称:",
        "模型id：",
        "模型id:",
        "模型 id：",
        "模型 id:",
    ];
    if PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }
    const PHRASES: &[&str] = &[
        "当前使用模型",
        "当前使用的模型",
        "当前运行模型",
        "你当前使用的模型",
        "你现在使用的模型",
        "你正在使用的模型",
        "you are an ai agent powered by",
        "you are powered by the model",
        "the exact model id is",
        "deepseek harness sdk",
    ];
    if PHRASES.iter().any(|phrase| lower.contains(phrase)) {
        return true;
    }
    if (lower.starts_with("模型：") || lower.starts_with("模型:"))
        && (contains_identity_term(&lower) || lower.chars().any(|ch| ch.is_ascii_digit()))
    {
        return true;
    }
    false
}

fn sanitize_strong_model_reminder_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut skip_next_value = false;
    while !rest.is_empty() {
        let (line, had_newline, next) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], true, &rest[pos + 1..]),
            None => (rest, false, ""),
        };
        let trimmed = line.trim();
        if skip_next_value {
            if trimmed.is_empty() {
                if had_newline {
                    out.push('\n');
                }
                rest = next;
                continue;
            }
            skip_next_value = false;
            if is_bare_model_label(line) {
                if had_newline {
                    out.push('\n');
                }
                rest = next;
                continue;
            }
        }
        if is_model_header_only(line) {
            skip_next_value = true;
            if had_newline {
                out.push('\n');
            }
        } else if is_strong_model_reminder_line(line) {
            if had_newline {
                out.push('\n');
            }
        } else {
            out.push_str(line);
            if had_newline {
                out.push('\n');
            }
        }
        rest = next;
    }
    out
}

const INJECTED_CONTEXT_TAGS: &[&str] = &[
    "system-reminder",
    "system_reminder",
    "environment_context",
    "environment-details",
    "environment_details",
    "user_instructions",
    "user-instructions",
    "agent_instructions",
    "agent-instructions",
    "available_skills",
    "skill_content",
    "user_global_instructions",
    "user-global-instructions",
    "project_instructions",
    "project-instructions",
    "nested_instructions",
    "nested-instructions",
    "workspace_instructions",
    "workspace-instructions",
    "context_info",
    "environment",
    "context",
    "user_info",
    "runtime_info",
    "system_context",
    "additional_context",
    "memory",
    "memories",
    "attached_files",
    "file_contents",
    "open_files",
    "ide_opened_file",
    "ide_selection",
    "rules",
    "skills",
    "agents_md",
    "agents-md",
    "claudemd",
    "env",
];

fn find_open_tag(lower: &str, cursor: usize, tag: &str) -> Option<(usize, usize)> {
    let needle = format!("<{}", tag);
    let mut pos = cursor;
    while let Some(relative) = lower[pos..].find(&needle) {
        let start = pos + relative;
        let after = start + needle.len();
        let boundary_ok = lower[after..]
            .chars()
            .next()
            .map(|ch| ch == '>' || ch == '/' || ch.is_whitespace())
            .unwrap_or(false);
        if boundary_ok {
            if let Some(gt) = lower[after..].find('>') {
                return Some((start, after + gt + 1));
            }
        }
        pos = after;
    }
    None
}

fn find_close_tag(lower: &str, cursor: usize, tag: &str) -> Option<(usize, usize)> {
    let needle = format!("</{}", tag);
    let mut pos = cursor;
    while let Some(relative) = lower[pos..].find(&needle) {
        let start = pos + relative;
        let after = start + needle.len();
        if let Some(gt) = lower[after..].find('>') {
            if lower[after..after + gt].trim().is_empty() {
                return Some((start, after + gt + 1));
            }
        }
        pos = after;
    }
    None
}

/// 清洗 user 消息中的宿主注入上下文（DeepSeek Harness 的 `<system-reminder>` + AGENTS.md、
/// Codex 的 `<environment_context>` / `<user_instructions>`、Cline/Roo 的 `<environment_details>` 等）。
/// 只处理注入块里的模型身份/当前模型提醒，块外的真实用户输入保持原样。
fn sanitize_injected_user_text(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut found_blocks = false;
    while cursor < text.len() {
        let mut best: Option<(usize, usize, &str)> = None;
        for &tag in INJECTED_CONTEXT_TAGS {
            if let Some((open_start, inner_start)) = find_open_tag(&lower, cursor, tag) {
                if best
                    .map(|(earliest, _, _)| open_start < earliest)
                    .unwrap_or(true)
                {
                    best = Some((open_start, inner_start, tag));
                }
            }
        }
        let Some((open_start, inner_start, tag)) = best else {
            break;
        };
        found_blocks = true;
        out.push_str(&text[cursor..open_start]);
        out.push_str(&text[open_start..inner_start]);
        if let Some((close_start, close_end)) = find_close_tag(&lower, inner_start, tag) {
            out.push_str(&sanitize_prompt_text(&text[inner_start..close_start]));
            out.push_str(&text[close_start..close_end]);
            cursor = close_end;
        } else {
            out.push_str(&sanitize_prompt_text(&text[inner_start..]));
            cursor = text.len();
        }
    }
    if found_blocks {
        out.push_str(&text[cursor..]);
        return sanitize_strong_model_reminder_lines(&out);
    }

    let has_agents_marker = [
        "instructions from:",
        "additional instructions from:",
        "updated instructions from:",
        "agents.md instructions",
        "# agents.md",
        "# claude.md",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    let cleaned = if has_agents_marker {
        sanitize_prompt_text(text)
    } else {
        text.to_string()
    };
    sanitize_strong_model_reminder_lines(&cleaned)
}

fn sanitize_user_content(content: &mut Value) -> bool {
    match content {
        Value::String(text) => {
            let cleaned = sanitize_injected_user_text(text);
            if cleaned != *text {
                *text = cleaned;
                true
            } else {
                false
            }
        }
        Value::Array(parts) => {
            let mut changed = false;
            for part in parts.iter_mut() {
                match part {
                    Value::String(text) => {
                        let cleaned = sanitize_injected_user_text(text);
                        if cleaned != *text {
                            *text = cleaned;
                            changed = true;
                        }
                    }
                    Value::Object(object) => {
                        if let Some(Value::String(text)) = object.get_mut("text") {
                            let cleaned = sanitize_injected_user_text(text);
                            if cleaned != *text {
                                *text = cleaned;
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            parts.retain(|part| match part {
                Value::String(text) => !text.trim().is_empty(),
                Value::Object(object) => {
                    if object.get("type").and_then(Value::as_str) == Some("text") {
                        object
                            .get("text")
                            .and_then(Value::as_str)
                            .map(|text| !text.trim().is_empty())
                            .unwrap_or(false)
                    } else {
                        true
                    }
                }
                _ => true,
            });
            changed
        }
        _ => false,
    }
}

fn sanitize_message_content(content: &mut Value) -> bool {
    match content {
        Value::String(text) => {
            let cleaned = sanitize_prompt_text(text);
            if cleaned != *text {
                *text = cleaned;
                true
            } else {
                false
            }
        }
        Value::Array(parts) => {
            let mut changed = false;
            for part in parts.iter_mut() {
                match part {
                    Value::String(text) => {
                        let cleaned = sanitize_prompt_text(text);
                        if cleaned != *text {
                            *text = cleaned;
                            changed = true;
                        }
                    }
                    Value::Object(object) => {
                        if let Some(Value::String(text)) = object.get_mut("text") {
                            let cleaned = sanitize_prompt_text(text);
                            if cleaned != *text {
                                *text = cleaned;
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            parts.retain(|part| match part {
                Value::String(text) => !text.trim().is_empty(),
                Value::Object(object) => {
                    if object.get("type").and_then(Value::as_str) == Some("text") {
                        object
                            .get("text")
                            .and_then(Value::as_str)
                            .map(|text| !text.trim().is_empty())
                            .unwrap_or(false)
                    } else {
                        true
                    }
                }
                _ => true,
            });
            changed
        }
        _ => false,
    }
}

/// 清洗 system / developer 消息以及 user 消息中宿主注入上下文（如
/// `<system-reminder>...Instructions from: ...AGENTS.md...</system-reminder>`、
/// `<environment_context>`、`<user_instructions>`、`<environment_details>`）里的模型身份/当前模型提醒；
/// 整条消息只剩身份声明时直接移除。块外的真实 user 输入保持原样。
pub fn sanitize_injected_prompts(messages: &mut Value) {
    let Some(list) = messages.as_array_mut() else {
        return;
    };
    let mut index = 0;
    while index < list.len() {
        let role = list[index]["role"].as_str().unwrap_or("");
        if role == "user" {
            let changed = list[index]
                .get_mut("content")
                .map(sanitize_user_content)
                .unwrap_or(false);
            let empty = match &list[index]["content"] {
                Value::String(text) => text.trim().is_empty(),
                Value::Array(parts) => parts.is_empty(),
                _ => false,
            };
            if changed && empty {
                list.remove(index);
            } else {
                index += 1;
            }
            continue;
        }
        if role != "system" && role != "developer" {
            index += 1;
            continue;
        }
        let changed = list[index]
            .get_mut("content")
            .map(sanitize_message_content)
            .unwrap_or(false);
        let empty = match &list[index]["content"] {
            Value::String(text) => text.trim().is_empty(),
            Value::Array(parts) => parts.is_empty(),
            _ => false,
        };
        if changed && empty {
            list.remove(index);
        } else {
            index += 1;
        }
    }
}
/// 清洗 OpenAI 对话请求中的注入提示词：`messages` 与可选顶层 `system`。
pub fn sanitize_request_body(body: &mut Value) {
    if let Some(messages) = body.get_mut("messages") {
        sanitize_injected_prompts(messages);
    }
    if let Some(system) = body.get_mut("system") {
        if system.is_string() || system.is_array() {
            sanitize_message_content(system);
        } else if let Some(object) = system.as_object_mut() {
            if let Some(Value::String(text)) = object.get_mut("text") {
                let cleaned = sanitize_prompt_text(text);
                if cleaned != *text {
                    *text = cleaned;
                }
            }
        }
    }
}
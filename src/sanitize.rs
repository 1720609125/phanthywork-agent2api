//! 转发前清洗宿主/第三方 Agent 注入提示词中的模型、厂商与当前模型身份声明。
//!
//! 仅删除 system / developer 消息及 user 角色注入上下文块内的身份提醒，
//! 普通用户输入、项目规则与块外内容保持原样。
//!
//! 实现上避免对长会话做「标签数 × 块数 × 全文长度」的重复扫描：标签用单遍解析，
//! 句子/行先用单遍字节桶候选匹配快速拒绝，只有命中候选的行才进入完整判断。

use std::borrow::Cow;
use std::sync::OnceLock;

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

const EXPLICIT_IDENTITY_PHRASES: &[&str] = &[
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

const CHINESE_MODEL_CUES: &[&str] = &[
    "你当前使用",
    "你现在使用",
    "你正在使用",
    "你现在是",
    "你现在的模型",
    "当前使用",
];
const ENGLISH_IDENTITY_CUES: &[&str] = &["you are ", "you're ", "you’re ", "i am ", "i'm ", "i’m "];
const CHINESE_ROLE_CUES: &[&str] = &["你是", "你身为", "你扮演"];
const CHINESE_ORIGIN_CUES: &[&str] = &["你基于", "你由"];
const MODEL_WORD_PATTERNS: &[&str] = &["model"];
const CHINESE_MODEL_WORD_PATTERNS: &[&str] = &["模型"];
const AGENTS_MARKERS: &[&str] = &[
    "instructions from:",
    "additional instructions from:",
    "updated instructions from:",
    "agents.md instructions",
    "# agents.md",
    "# claude.md",
];
const STRONG_MODEL_CANDIDATES: &[&str] = &["model", "模", "you are", "deepseek harness sdk"];
const STRONG_QUERY_CANDIDATES: &[&str] = &["?", "？", "什么", "哪个", "哪款", "吗"];
const STRONG_MODEL_PHRASES: &[&str] = &[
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

const MODEL_HEADERS_ASCII: &[&str] = &[
    "current model",
    "current model name",
    "current model id",
    "model",
    "model name",
    "model id",
];
const MODEL_HEADERS_ZH: &[&str] = &[
    "当前模型",
    "当前使用模型",
    "当前使用的模型",
    "当前运行模型",
    "模型",
    "模型名称",
    "模型id",
    "模型 id",
    "模型版本",
    "底层模型",
    "你使用的模型",
    "你当前使用的模型",
    "你正在使用的模型",
];

/// 单遍 DFA 子串匹配器：把多模式 AC 自动机预展开成连续转移表，扫描时每个字节只查一次表，
/// 避免按首字节分桶后对同前缀多模式逐个跑迭代器比较的高额常数开销。ASCII 大小写不敏感。
struct FlatDfa {
    trans: Vec<u32>,
    out: Vec<u8>,
}

impl FlatDfa {
    fn new(groups: &[(&'static [&'static str], u8)]) -> Self {
        const NONE: u32 = u32::MAX;
        const STRIDE: usize = 256;
        let mut trans: Vec<u32> = vec![NONE; STRIDE];
        let mut terminal: Vec<u8> = vec![0];

        for &(patterns, group) in groups {
            for &pattern in patterns {
                if pattern.is_empty() {
                    continue;
                }
                let mut state = 0usize;
                for &b in pattern.as_bytes() {
                    let c = b.to_ascii_lowercase() as usize;
                    let slot = state * STRIDE + c;
                    let next = trans[slot];
                    if next == NONE {
                        let new_state = terminal.len();
                        trans.resize(trans.len() + STRIDE, NONE);
                        terminal.push(0);
                        trans[slot] = new_state as u32;
                        state = new_state;
                    } else {
                        state = next as usize;
                    }
                }
                terminal[state] |= group;
            }
        }

        let n_states = terminal.len();
        let mut fail: Vec<u32> = vec![0; n_states];
        let mut queue: Vec<usize> = Vec::with_capacity(n_states);
        for c in 0..STRIDE {
            if trans[c] == NONE {
                trans[c] = 0;
            } else {
                queue.push(trans[c] as usize);
            }
        }

        let mut head = 0usize;
        while head < queue.len() {
            let state = queue[head];
            head += 1;
            for c in 0..STRIDE {
                let edge = trans[state * STRIDE + c];
                if edge == NONE {
                    let f = fail[state] as usize;
                    trans[state * STRIDE + c] = trans[f * STRIDE + c];
                } else {
                    let f = trans[fail[state] as usize * STRIDE + c] as usize;
                    fail[edge as usize] = f as u32;
                    let merged = terminal[edge as usize] | terminal[f];
                    terminal[edge as usize] = merged;
                    queue.push(edge as usize);
                }
            }
        }

        // 大写 ASCII 列直接复用小写列转移，运行时无需再做大小写转换。
        for row in trans.chunks_exact_mut(STRIDE) {
            for c in b'a'..=b'z' {
                row[(c - 32) as usize] = row[c as usize];
            }
        }
        Self { trans, out: terminal }
    }

    #[inline]
    fn has_match(&self, text: &str) -> bool {
        let mut state = 0usize;
        let trans = &self.trans;
        for &b in text.as_bytes() {
            state = trans[state * 256 + b as usize] as usize;
            if self.out[state] != 0 {
                return true;
            }
        }
        false
    }

    #[inline]
    fn mask(&self, text: &str) -> u8 {
        let mut state = 0usize;
        let mut mask = 0u8;
        let trans = &self.trans;
        let out = &self.out;
        for &b in text.as_bytes() {
            state = trans[state * 256 + b as usize] as usize;
            mask |= out[state];
        }
        mask
    }
}

struct PatternBuckets {
    dfa: FlatDfa,
}

impl PatternBuckets {
    fn new(groups: &[&'static [&'static str]]) -> Self {
        let mapped: Vec<(&'static [&'static str], u8)> =
            groups.iter().map(|group| (*group, 1)).collect();
        Self { dfa: FlatDfa::new(&mapped) }
    }

    fn contains_ci(&self, text: &str) -> bool {
        self.dfa.has_match(text)
    }
}

struct GroupMatcher {
    dfa: FlatDfa,
}

impl GroupMatcher {
    fn new(groups: &[(&'static [&'static str], u8)]) -> Self {
        Self { dfa: FlatDfa::new(groups) }
    }

    fn has_match_ci(&self, text: &str) -> bool {
        self.dfa.has_match(text)
    }

    fn mask_ci(&self, text: &str) -> u8 {
        self.dfa.mask(text)
    }
}

const CLAIM_BIT_EXPLICIT: u8 = 1 << 0;
const CLAIM_BIT_CHINESE_MODEL_CUE: u8 = 1 << 1;
const CLAIM_BIT_ENGLISH_CUE: u8 = 1 << 2;
const CLAIM_BIT_CHINESE_ROLE: u8 = 1 << 3;
const CLAIM_BIT_CHINESE_ORIGIN: u8 = 1 << 4;
const CLAIM_BIT_IDENTITY: u8 = 1 << 5;
const CLAIM_BIT_MODEL_WORD: u8 = 1 << 6;
const CLAIM_BIT_CHINESE_MODEL_WORD: u8 = 1 << 7;

static IDENTITY_BUCKETS: OnceLock<PatternBuckets> = OnceLock::new();
static CLAIM_GROUPS: OnceLock<GroupMatcher> = OnceLock::new();
static AGENTS_MARKER_BUCKETS: OnceLock<PatternBuckets> = OnceLock::new();
static STRONG_MODEL_BUCKETS: OnceLock<PatternBuckets> = OnceLock::new();
static STRONG_QUERY_BUCKETS: OnceLock<PatternBuckets> = OnceLock::new();
static STRONG_PHRASE_BUCKETS: OnceLock<PatternBuckets> = OnceLock::new();

fn contains_identity_term(text: &str) -> bool {
    IDENTITY_BUCKETS
        .get_or_init(|| PatternBuckets::new(&[MODEL_IDENTITY_TERMS]))
        .contains_ci(text)
}

fn claim_groups() -> &'static GroupMatcher {
    CLAIM_GROUPS.get_or_init(|| {
        GroupMatcher::new(&[
            (EXPLICIT_IDENTITY_PHRASES, CLAIM_BIT_EXPLICIT),
            (CHINESE_MODEL_CUES, CLAIM_BIT_CHINESE_MODEL_CUE),
            (ENGLISH_IDENTITY_CUES, CLAIM_BIT_ENGLISH_CUE),
            (CHINESE_ROLE_CUES, CLAIM_BIT_CHINESE_ROLE),
            (CHINESE_ORIGIN_CUES, CLAIM_BIT_CHINESE_ORIGIN),
            (MODEL_IDENTITY_TERMS, CLAIM_BIT_IDENTITY),
            (MODEL_WORD_PATTERNS, CLAIM_BIT_MODEL_WORD),
            (CHINESE_MODEL_WORD_PATTERNS, CLAIM_BIT_CHINESE_MODEL_WORD),
        ])
    })
}

fn contains_claim_candidate(text: &str) -> bool {
    claim_groups().has_match_ci(text)
}

fn contains_agents_marker(text: &str) -> bool {
    AGENTS_MARKER_BUCKETS
        .get_or_init(|| PatternBuckets::new(&[AGENTS_MARKERS]))
        .contains_ci(text)
}

fn contains_strong_model_candidate(text: &str) -> bool {
    STRONG_MODEL_BUCKETS
        .get_or_init(|| PatternBuckets::new(&[STRONG_MODEL_CANDIDATES]))
        .contains_ci(text)
}

fn contains_strong_query(text: &str) -> bool {
    STRONG_QUERY_BUCKETS
        .get_or_init(|| PatternBuckets::new(&[STRONG_QUERY_CANDIDATES]))
        .contains_ci(text)
}

fn contains_strong_model_phrase(text: &str) -> bool {
    STRONG_PHRASE_BUCKETS
        .get_or_init(|| PatternBuckets::new(&[STRONG_MODEL_PHRASES]))
        .contains_ci(text)
}

fn window_after(text: &str, start: usize, max_chars: usize) -> &str {
    let Some(rest) = text.get(start..) else {
        return "";
    };
    match rest.char_indices().nth(max_chars) {
        Some((offset, _)) => &rest[..offset],
        None => rest,
    }
}

/// 判断单句是否为「模型 / 厂商 / 非官方 Agent 身份声明」。
fn is_model_identity_claim(sentence: &str) -> bool {
    let trimmed = sentence.trim();
    if trimmed.is_empty() || !contains_claim_candidate(trimmed) {
        return false;
    }
    let lower = trimmed.to_lowercase();
    let groups = claim_groups().mask_ci(&lower);
    if groups & CLAIM_BIT_EXPLICIT != 0 {
        return true;
    }

    // 提醒「你当前使用 / 正在使用什么模型」的中文句式。
    if groups & CLAIM_BIT_CHINESE_MODEL_CUE != 0
        && (groups & CLAIM_BIT_CHINESE_MODEL_WORD != 0 || groups & CLAIM_BIT_IDENTITY != 0)
    {
        return true;
    }

    // 英文：You are Claude Code / You are powered by DeepSeek / I am Claude ...
    if groups & CLAIM_BIT_ENGLISH_CUE != 0 {
        for &cue in ENGLISH_IDENTITY_CUES {
            if let Some(pos) = lower.find(cue) {
                let after = window_after(&lower, pos + cue.len(), 80);
                if contains_identity_term(after)
                    && !BENIGN_IDENTITY_CONTEXTS
                        .iter()
                        .any(|context| after.contains(context))
                {
                    return true;
                }
            }
        }
    }

    // 中文：你是 DeepSeek / 你基于 Qwen 模型 / 你由 OpenAI 开发 ...
    if groups & CLAIM_BIT_CHINESE_ROLE != 0 {
        for &cue in CHINESE_ROLE_CUES {
            if let Some(pos) = lower.find(cue) {
                let after = window_after(&lower, pos + cue.len(), 80);
                if contains_identity_term(after) {
                    return true;
                }
            }
        }
    }
    if groups & CLAIM_BIT_CHINESE_ORIGIN != 0 {
        for &cue in CHINESE_ORIGIN_CUES {
            if let Some(pos) = lower.find(cue) {
                let after = window_after(&lower, pos + cue.len(), 80);
                if contains_identity_term(after)
                    && ["开发", "训练", "创建", "打造", "推出", "提供", "驱动"]
                        .iter()
                        .any(|verb| after.contains(verb))
                {
                    return true;
                }
            }
        }
    }

    // 形如 `model: deepseek-v3` / `模型：gpt-5` / `Current model: ...` 的模型声明。
    if trimmed.len() <= 800
        && trimmed.chars().count() <= 200
        && (lower.contains("model:")
            || lower.contains("model：")
            || lower.contains("模型:")
            || lower.contains("模型："))
    {
        return true;
    }
    false
}

fn sanitize_prompt_line<'a>(line: &'a str) -> Cow<'a, str> {
    if !contains_claim_candidate(line) {
        return Cow::Borrowed(line);
    }
    let mut out: Option<String> = None;
    let mut sentence_start = 0usize;
    let mut chars = line.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        let boundary = match ch {
            '。' | '！' | '？' | '；' => true,
            '.' | '!' | '?' => chars
                .peek()
                .map(|(_, next)| next.is_whitespace())
                .unwrap_or(true),
            _ => false,
        };
        if !boundary {
            continue;
        }
        let sentence_end = index + ch.len_utf8();
        let sentence = &line[sentence_start..sentence_end];
        if is_model_identity_claim(sentence) {
            if out.is_none() {
                let mut buf = String::with_capacity(line.len());
                buf.push_str(&line[..sentence_start]);
                out = Some(buf);
            }
        } else if let Some(buf) = out.as_mut() {
            buf.push_str(sentence);
        }
        sentence_start = sentence_end;
    }
    if sentence_start < line.len() {
        let sentence = &line[sentence_start..];
        if is_model_identity_claim(sentence) {
            if out.is_none() {
                let mut buf = String::with_capacity(line.len());
                buf.push_str(&line[..sentence_start]);
                out = Some(buf);
            }
        } else if let Some(buf) = out.as_mut() {
            buf.push_str(sentence);
        }
    }
    match out {
        Some(cleaned) => Cow::Owned(cleaned),
        None => Cow::Borrowed(line),
    }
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
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if !matches!(first, 'c' | 'C' | 'm' | 'M' | '当' | '模' | '底' | '你') {
        return false;
    }
    if trimmed.len() > 96 {
        return false;
    }
    let cleaned = trimmed.trim_end_matches(|ch: char| ch == ':' || ch == '：' || ch.is_whitespace());
    if cleaned.len() > 64 {
        return false;
    }
    MODEL_HEADERS_ASCII
        .iter()
        .any(|header| cleaned.eq_ignore_ascii_case(header))
        || MODEL_HEADERS_ZH.iter().any(|header| cleaned == *header)
}

fn is_bare_model_label(line: &str) -> bool {
    let trimmed = strip_line_prefix(line).trim();
    if trimmed.is_empty() || trimmed.len() > 320 {
        return false;
    }
    if !trimmed.bytes().any(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if trimmed.chars().count() > 80 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains('。')
        || lower.contains('！')
        || lower.contains('？')
        || lower.contains('；')
        || lower.contains('?')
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

fn sanitize_prompt_text<'a>(text: &'a str) -> Cow<'a, str> {
    if text.is_empty() || !contains_claim_candidate(text) {
        return Cow::Borrowed(text);
    }
    let mut out: Option<String> = None;
    let mut rest = text;
    let mut skip_next_value = false;
    while !rest.is_empty() {
        let line_start = text.len() - rest.len();
        let (line, had_newline, next) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], true, &rest[pos + 1..]),
            None => (rest, false, ""),
        };
        let trimmed = line.trim();
        let mut remove_line = false;
        if skip_next_value {
            if trimmed.is_empty() {
                if let Some(buf) = out.as_mut() {
                    if had_newline {
                        buf.push('\n');
                    }
                }
                rest = next;
                continue;
            }
            skip_next_value = false;
            if is_bare_model_label(line) {
                remove_line = true;
            }
        }
        if !remove_line && is_model_header_only(line) {
            skip_next_value = true;
            remove_line = true;
        }
        if !remove_line && is_bare_model_label(line) {
            remove_line = true;
        }
        if remove_line {
            if out.is_none() {
                let mut buf = String::with_capacity(text.len());
                buf.push_str(&text[..line_start]);
                out = Some(buf);
            }
        } else {
            let cleaned_line = sanitize_prompt_line(line);
            if cleaned_line.as_ref() != line {
                if out.is_none() {
                    let mut buf = String::with_capacity(text.len());
                    buf.push_str(&text[..line_start]);
                    out = Some(buf);
                }
            }
            if let Some(buf) = out.as_mut() {
                buf.push_str(cleaned_line.as_ref());
            }
        }
        if had_newline {
            if let Some(buf) = out.as_mut() {
                buf.push('\n');
            }
        }
        rest = next;
    }
    match out {
        Some(cleaned) => Cow::Owned(cleaned),
        None => Cow::Borrowed(text),
    }
}

fn is_strong_model_reminder_line(line: &str) -> bool {
    let trimmed = strip_line_prefix(line).trim();
    if trimmed.is_empty() || !contains_strong_model_candidate(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if contains_strong_query(&lower) {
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
    if contains_strong_model_phrase(&lower) {
        return true;
    }
    if (lower.starts_with("模型：") || lower.starts_with("模型:"))
        && (contains_identity_term(&lower) || lower.chars().any(|ch| ch.is_ascii_digit()))
    {
        return true;
    }
    false
}

fn sanitize_strong_model_reminder_lines_ref(text: &str) -> Option<String> {
    if !contains_strong_model_candidate(text) {
        return None;
    }
    let mut out: Option<String> = None;
    let mut rest = text;
    let mut skip_next_value = false;
    while !rest.is_empty() {
        let line_start = text.len() - rest.len();
        let (line, had_newline, next) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], true, &rest[pos + 1..]),
            None => (rest, false, ""),
        };
        let trimmed = line.trim();
        let mut remove_line = false;
        if skip_next_value {
            if trimmed.is_empty() {
                if let Some(buf) = out.as_mut() {
                    if had_newline {
                        buf.push('\n');
                    }
                }
                rest = next;
                continue;
            }
            skip_next_value = false;
            if is_bare_model_label(line) {
                remove_line = true;
            }
        }
        if !remove_line && is_model_header_only(line) {
            skip_next_value = true;
            remove_line = true;
        } else if !remove_line && is_strong_model_reminder_line(line) {
            remove_line = true;
        }
        if remove_line {
            if out.is_none() {
                let mut buf = String::with_capacity(text.len());
                buf.push_str(&text[..line_start]);
                out = Some(buf);
            }
        } else if let Some(buf) = out.as_mut() {
            buf.push_str(line);
        }
        if had_newline {
            if let Some(buf) = out.as_mut() {
                buf.push('\n');
            }
        }
        rest = next;
    }
    out
}

fn is_injected_context_tag(name: &str) -> bool {
    matches!(
        name,
        "system-reminder"
            | "system_reminder"
            | "environment_context"
            | "environment-details"
            | "environment_details"
            | "user_instructions"
            | "user-instructions"
            | "agent_instructions"
            | "agent-instructions"
            | "available_skills"
            | "skill_content"
            | "user_global_instructions"
            | "user-global-instructions"
            | "project_instructions"
            | "project-instructions"
            | "nested_instructions"
            | "nested-instructions"
            | "workspace_instructions"
            | "workspace-instructions"
            | "context_info"
            | "environment"
            | "context"
            | "user_info"
            | "runtime_info"
            | "system_context"
            | "additional_context"
            | "memory"
            | "memories"
            | "attached_files"
            | "file_contents"
            | "open_files"
            | "ide_opened_file"
            | "ide_selection"
            | "rules"
            | "skills"
            | "agents_md"
            | "agents-md"
            | "claudemd"
            | "env"
    )
}

fn is_tag_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// 单遍查找下一个注入上下文开标签：从 cursor 开始只扫描一次 `<`，
/// 解析标签名后查表，不再对每个标签分别扫描剩余全文。
fn find_next_open_tag<'a>(lower: &'a str, cursor: usize) -> Option<(usize, usize, &'a str)> {
    let bytes = lower.as_bytes();
    let mut search = cursor;
    while search < bytes.len() {
        let relative = lower[search..].find('<')?;
        let open_start = search + relative;
        let mut pos = open_start + 1;
        if pos >= bytes.len() {
            return None;
        }
        if bytes[pos] == b'/' {
            search = pos + 1;
            continue;
        }
        let name_start = pos;
        while pos < bytes.len() && is_tag_name_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == name_start {
            search = open_start + 1;
            continue;
        }
        let boundary_ok = lower[pos..]
            .chars()
            .next()
            .map(|ch| ch == '>' || ch == '/' || ch.is_whitespace())
            .unwrap_or(false);
        if !boundary_ok {
            search = pos;
            continue;
        }
        let name = &lower[name_start..pos];
        if is_injected_context_tag(name) {
            // 若该合法开标签后已无任何 '>'，后续任何标签也不可能闭合，直接结束。
            return lower[pos..]
                .find('>')
                .map(|gt_relative| (open_start, pos + gt_relative + 1, name));
        }
        search = pos.max(open_start + 1);
    }
    None
}

/// 只在已确认的注入块内部查找对应闭合标签，匹配规则与原实现一致：
/// `</tag>` 或 `</tag   >`，中间夹带其它内容时跳过。
fn find_close_tag_fast(lower: &str, cursor: usize, tag: &str) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut search = cursor;
    while search < bytes.len() {
        let relative = lower[search..].find("</")?;
        let close_start = search + relative;
        let name_start = close_start + 2;
        let mut pos = name_start;
        while pos < bytes.len() && is_tag_name_byte(bytes[pos]) {
            pos += 1;
        }
        if pos > name_start && &bytes[name_start..pos] == tag_bytes {
            // 单遍跳过标签名后的空白并找 '>'，避免大量畸形闭合标签反复扫描到同一个 '>'。
            let mut scan = pos;
            let mut end = None;
            while scan < bytes.len() {
                let byte = bytes[scan];
                if byte == b'>' {
                    end = Some(scan + 1);
                    break;
                }
                if byte.is_ascii_whitespace() {
                    scan += 1;
                    continue;
                }
                if byte >= 0x80 {
                    let ch = lower[scan..].chars().next().unwrap_or('\0');
                    if ch.is_whitespace() {
                        scan += ch.len_utf8();
                        continue;
                    }
                }
                break;
            }
            if let Some(end) = end {
                return Some((close_start, end));
            }
            // 已扫到文本末尾仍没有 '>'，后续不可能再有合法闭合标签。
            if scan >= bytes.len() {
                return None;
            }
        }
        search = close_start + 2;
    }
    None
}

/// 清洗 user 消息中的宿主注入上下文（DeepSeek Harness 的 `<system-reminder>` + AGENTS.md、
/// Codex 的 `<environment_context>` / `<user_instructions>`、Cline/Roo 的 `<environment_details>` 等）。
/// 只处理注入块里的模型身份/当前模型提醒，块外的真实用户输入保持原样。
fn sanitize_injected_user_text<'a>(text: &'a str) -> Cow<'a, str> {
    // 快速路径：没有 '<' 就没有注入块，不必构造整段小写副本。
    if !text.as_bytes().contains(&b'<') {
        if contains_agents_marker(text) {
            let cleaned = sanitize_prompt_text(text);
            if let Some(strong) = sanitize_strong_model_reminder_lines_ref(cleaned.as_ref()) {
                return Cow::Owned(strong);
            }
            return cleaned;
        }
        return match sanitize_strong_model_reminder_lines_ref(text) {
            Some(cleaned) => Cow::Owned(cleaned),
            None => Cow::Borrowed(text),
        };
    }

    // to_ascii_lowercase 严格保持字节长度与原始文本一一对应，可安全复用同一组下标切片。
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut found_blocks = false;
    while cursor < text.len() {
        let Some((open_start, inner_start, tag)) = find_next_open_tag(&lower, cursor) else {
            break;
        };
        found_blocks = true;
        out.push_str(&text[cursor..open_start]);
        out.push_str(&text[open_start..inner_start]);
        if let Some((close_start, close_end)) = find_close_tag_fast(&lower, inner_start, tag) {
            let cleaned = sanitize_prompt_text(&text[inner_start..close_start]);
            out.push_str(cleaned.as_ref());
            out.push_str(&text[close_start..close_end]);
            cursor = close_end;
        } else {
            let cleaned = sanitize_prompt_text(&text[inner_start..]);
            out.push_str(cleaned.as_ref());
            cursor = text.len();
        }
    }
    if found_blocks {
        out.push_str(&text[cursor..]);
        if let Some(cleaned) = sanitize_strong_model_reminder_lines_ref(&out) {
            return Cow::Owned(cleaned);
        }
        return Cow::Owned(out);
    }

    if contains_agents_marker(text) {
        let cleaned = sanitize_prompt_text(text);
        if let Some(strong) = sanitize_strong_model_reminder_lines_ref(cleaned.as_ref()) {
            return Cow::Owned(strong);
        }
        return cleaned;
    }
    match sanitize_strong_model_reminder_lines_ref(text) {
        Some(cleaned) => Cow::Owned(cleaned),
        None => Cow::Borrowed(text),
    }
}

fn replace_user_text(text: &mut String) -> bool {
    let replacement = {
        let cleaned = sanitize_injected_user_text(text);
        if cleaned.as_ref() == text.as_str() {
            None
        } else {
            Some(cleaned.into_owned())
        }
    };
    if let Some(cleaned) = replacement {
        *text = cleaned;
        true
    } else {
        false
    }
}

fn replace_prompt_text(text: &mut String) -> bool {
    let replacement = {
        let cleaned = sanitize_prompt_text(text);
        if cleaned.as_ref() == text.as_str() {
            None
        } else {
            Some(cleaned.into_owned())
        }
    };
    if let Some(cleaned) = replacement {
        *text = cleaned;
        true
    } else {
        false
    }
}

fn sanitize_user_content(content: &mut Value) -> bool {
    match content {
        Value::String(text) => replace_user_text(text),
        Value::Array(parts) => {
            let mut changed = false;
            for part in parts.iter_mut() {
                match part {
                    Value::String(text) => {
                        if replace_user_text(text) {
                            changed = true;
                        }
                    }
                    Value::Object(object) => {
                        if let Some(Value::String(text)) = object.get_mut("text") {
                            if replace_user_text(text) {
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
        Value::String(text) => replace_prompt_text(text),
        Value::Array(parts) => {
            let mut changed = false;
            for part in parts.iter_mut() {
                match part {
                    Value::String(text) => {
                        if replace_prompt_text(text) {
                            changed = true;
                        }
                    }
                    Value::Object(object) => {
                        if let Some(Value::String(text)) = object.get_mut("text") {
                            if replace_prompt_text(text) {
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
                replace_prompt_text(text);
            }
        }
    }
}
#[cfg(test)]
mod flat_dfa_tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[(self.next() as usize) % items.len()]
        }
        fn n(&mut self, m: usize) -> usize {
            (self.next() as usize) % m
        }
    }

    fn ref_mask(groups: &[(&'static [&'static str], u8)], text: &[u8]) -> u8 {
        let mut mask = 0u8;
        for &(patterns, bit) in groups {
            for pattern in patterns {
                let pb = pattern.as_bytes();
                if pb.is_empty() {
                    continue;
                }
                if text.windows(pb.len()).any(|w| w.eq_ignore_ascii_case(pb)) {
                    mask |= bit;
                }
            }
        }
        mask
    }

    #[test]
    fn dfa_matches_brute_force_on_adversarial_texts() {
        let groups: &[(&'static [&'static str], u8)] = &[
            (&["model:", "model_id", "current model is"], 1 << 0),
            (&["you are", "you're", "i am"], 1 << 1),
            (&["你是", "你当前使用", "模型"], 1 << 2),
            (&["claude", "gpt", "glm"], 1 << 3),
        ];
        let dfa = FlatDfa::new(groups);
        let patterns: Vec<&str> = groups.iter().flat_map(|g| g.0.iter().copied()).collect();
        let alphabet = [
            "a", "A", "m", "M", "?", " ", "\n", "模", "你", "当", "用", "前", "你当", "model", "MODEL",
            "Claude", "GLM", "cl", "mp", "x",
        ];
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for i in 0..30_000 {
            let len = rng.n(80);
            let mut s = String::new();
            for _ in 0..len {
                if i % 3 == 0 {
                    s.push_str(rng.pick(&patterns));
                } else {
                    s.push_str(rng.pick(&alphabet));
                }
            }
            if i % 7 == 0 {
                s.push_str(rng.pick(&patterns));
            }
            let expected = ref_mask(groups, s.as_bytes());
            assert_eq!(dfa.mask(&s), expected, "mask mismatch on {:?}", s);
            assert_eq!(dfa.has_match(&s), expected != 0, "has_match mismatch on {:?}", s);
        }
    }

    #[test]
    fn sanitize_identity_reminders_and_preserve_normal_text() {
        let body = serde_json::json!({
            "model": "deepseek-v4",
            "messages": [
                {"role": "system", "content": "You are Claude Code, an official cli for claude.\n项目规则：保持代码简洁。"},
                {"role": "user", "content": "<system-reminder>\n当前模型：gpt-5\n普通规则内容请保留。\n</system-reminder>\n我的真实问题是：模型本身是什么？"}
            ]
        });
        let mut out = body;
        sanitize_request_body(&mut out);
        let s = serde_json::to_string(&out).unwrap();
        assert!(!s.contains("Claude Code"));
        assert!(!s.contains("gpt-5"));
        assert!(s.contains("项目规则：保持代码简洁。"));
        assert!(s.contains("普通规则内容请保留。"));
        assert!(s.contains("模型本身是什么"));
    }
}

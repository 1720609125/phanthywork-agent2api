//! 可选客户端画像：Windows x64 / macOS Apple Silicon / macOS Intel。
//!
//! 默认画像为 `macos-arm64`，只作用于新账号；已有账号保留原平台字段，
//! 仅在缺少 `clientProfile` 时按现有 `platform` / `arch` 补迁移标记。

use agent2api_wasm_sdk::{json, Error, Result, Value};

pub const DEFAULT_PROFILE: &str = "macos-arm64";

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub id: &'static str,
    pub platform: &'static str,
    pub arch: &'static str,
    pub os_release: &'static str,
    pub label_zh: &'static str,
    pub label_en: &'static str,
    pub label_hant: &'static str,
}

pub const PROFILES: [Profile; 3] = [
    Profile {
        id: "macos-arm64",
        platform: "darwin",
        arch: "arm64",
        os_release: "27.3.0",
        label_zh: "macOS Apple Silicon（默认）",
        label_en: "macOS Apple Silicon (default)",
        label_hant: "macOS Apple Silicon（預設）",
    },
    Profile {
        id: "macos-x64",
        platform: "darwin",
        arch: "x64",
        os_release: "25.7.0",
        label_zh: "macOS Intel",
        label_en: "macOS Intel",
        label_hant: "macOS Intel",
    },
    Profile {
        id: "windows-x64",
        platform: "win32",
        arch: "x64",
        os_release: "10.0.26300",
        label_zh: "Windows x64",
        label_en: "Windows x64",
        label_hant: "Windows x64",
    },
];

pub fn get(raw: &str) -> Option<&'static Profile> {
    let key = raw.trim().to_ascii_lowercase().replace('_', "-");
    let normalized = match key.as_str() {
        "macos-arm64" | "mac-arm64" | "macos-aarch64" | "darwin-arm64" | "apple-silicon" => {
            "macos-arm64"
        }
        "macos-x64" | "mac-x64" | "macos-intel" | "darwin-x64" | "macos-x86_64" => "macos-x64",
        "windows-x64" | "win-x64" | "win32-x64" | "windows-amd64" | "win64" => "windows-x64",
        _ => return None,
    };
    PROFILES.iter().find(|profile| profile.id == normalized)
}

pub fn normalize(raw: &str) -> Option<&'static str> {
    get(raw).map(|profile| profile.id)
}

pub fn parse(raw: &str) -> Result<&'static Profile> {
    get(raw).ok_or_else(|| {
        Error::http(
            400,
            format!("不支持的客户端画像：{}（可选：macos-arm64 / macos-x64 / windows-x64）", raw.trim()),
        )
        .with_code("invalid_client_profile")
    })
}

pub fn from_platform_arch(platform: &str, arch: &str) -> &'static str {
    match (platform, arch) {
        ("darwin", "arm64") => "macos-arm64",
        ("darwin", _) => "macos-x64",
        _ => "windows-x64",
    }
}

pub fn os_release_for(platform: &str, arch: &str) -> &'static str {
    let id = from_platform_arch(platform, arch);
    PROFILES
        .iter()
        .find(|profile| profile.id == id)
        .map(|profile| profile.os_release)
        .unwrap_or("10.0.26300")
}

pub fn current(device: &Value) -> &'static str {
    if let Some(id) = device["clientProfile"].as_str().and_then(normalize) {
        return id;
    }
    from_platform_arch(
        device["platform"].as_str().unwrap_or("win32"),
        device["arch"].as_str().unwrap_or("x64"),
    )
}

pub fn select_prompt(locale: &str) -> Value {
    let (label, options): (&str, Vec<Value>) = match locale {
        "en" => (
            "Client profile",
            PROFILES.iter().map(|p| json!({ "value": p.id, "label": p.label_en })).collect(),
        ),
        "zh-Hant" => (
            "用戶端畫像（協議）",
            PROFILES.iter().map(|p| json!({ "value": p.id, "label": p.label_hant })).collect(),
        ),
        _ => (
            "客户端画像（协议）",
            PROFILES.iter().map(|p| json!({ "value": p.id, "label": p.label_zh })).collect(),
        ),
    };
    json!({
        "key": "clientProfile",
        "type": "select",
        "label": label,
        "optional": true,
        "default": DEFAULT_PROFILE,
        "options": options
    })
}

pub fn summary(profile_id: &str) -> Value {
    let profile = get(profile_id).unwrap_or(&PROFILES[0]);
    json!({
        "clientProfile": profile.id,
        "platform": profile.platform,
        "arch": profile.arch,
        "osRelease": profile.os_release
    })
}
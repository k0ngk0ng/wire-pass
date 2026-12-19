use serde::{Deserialize, Serialize};
use std::env;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppLocale {
    En,
    Zh,
}

impl AppLocale {
    pub fn code(self) -> &'static str {
        match self {
            AppLocale::En => "en",
            AppLocale::Zh => "zh",
        }
    }

    pub fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            AppLocale::Zh => zh,
            AppLocale::En => en,
        }
    }
}

pub fn normalize_language_pref(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "zh-hans" | "zh-hant" => "zh".to_string(),
        "en" | "en-us" | "en-gb" => "en".to_string(),
        _ => "system".to_string(),
    }
}

pub fn resolve_locale(pref: &str, system_locale: Option<&str>) -> AppLocale {
    match normalize_language_pref(pref).as_str() {
        "zh" => AppLocale::Zh,
        "en" => AppLocale::En,
        _ => match system_locale {
            Some(tag) if is_chinese_tag(tag) => AppLocale::Zh,
            _ => AppLocale::En,
        },
    }
}

fn is_chinese_tag(tag: &str) -> bool {
    let trimmed = tag.trim().to_ascii_lowercase();
    trimmed == "zh" || trimmed.starts_with("zh-") || trimmed.starts_with("zh_")
}

pub fn detect_system_locale() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim().trim_end_matches(',').trim_matches('"').trim();
                    if !trimmed.is_empty() && trimmed != "(" && trimmed != ")" {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", "(Get-UICulture).Name"])
            .output()
        {
            if out.status.success() {
                let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

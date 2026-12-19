use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use wire_pass_core::kdbx::file_sha256;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupTargetConfig {
    pub path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub max_keep: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupTargetResult {
    pub path: String,
    pub label: String,
    pub status: String,
    pub backup_file: Option<String>,
    pub pruned_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupRunReport {
    pub source_path: String,
    pub timestamp: String,
    pub copied: usize,
    pub unchanged: usize,
    pub failed: usize,
    pub results: Vec<BackupTargetResult>,
}

pub fn format_backup_filename(source_path: &Path, ts: DateTime<Local>) -> String {
    let stem = source_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("WirePass");
    let ext = source_path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty());
    let stamp = ts.format("%Y%m%d_%H%M%S");
    match ext {
        Some(e) => format!("{stem}_{stamp}.{e}"),
        None => format!("{stem}_{stamp}"),
    }
}

pub fn is_matching_backup_file(file_name: &str, stem: &str, ext: Option<&str>) -> bool {
    let prefix = format!("{stem}_");
    let Some(rest) = file_name.strip_prefix(&prefix) else {
        return false;
    };
    let core = match ext {
        Some(e) => {
            let suffix = format!(".{e}");
            let Some(stripped) = rest.strip_suffix(&suffix) else {
                return false;
            };
            stripped
        }
        None => rest,
    };
    if core.len() < 15 {
        return false;
    }
    let bytes = core.as_bytes();
    let date_ok = bytes[0..8].iter().all(u8::is_ascii_digit);
    let sep_ok = bytes[8] == b'_';
    let time_ok = bytes[9..15].iter().all(u8::is_ascii_digit);
    if !(date_ok && sep_ok && time_ok) {
        return false;
    }
    if core.len() == 15 {
        return true;
    }
    let extra = &core[15..];
    extra.starts_with('_') && extra.len() >= 2 && extra[1..].bytes().all(|b| b.is_ascii_digit())
}

fn is_unmounted_external_volume(dest_dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut comps = dest_dir.components();
        if let (Some(c0), Some(c1), Some(c2)) = (comps.next(), comps.next(), comps.next()) {
            if c0.as_os_str() == "/" && c1.as_os_str() == "Volumes" {
                let vol_root = Path::new("/Volumes").join(c2.as_os_str());
                return !vol_root.exists();
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut comps = dest_dir.components();
        if let (Some(c0), Some(c1), Some(c2)) = (comps.next(), comps.next(), comps.next()) {
            if c0.as_os_str() == "/" && (c1.as_os_str() == "mnt" || c1.as_os_str() == "media") {
                let vol_root = Path::new("/").join(c1.as_os_str()).join(c2.as_os_str());
                return !vol_root.exists();
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::path::Component;
        if let Some(Component::Prefix(prefix)) = dest_dir.components().next() {
            let mut root = PathBuf::from(prefix.as_os_str());
            root.push("\\");
            if !root.exists() {
                return true;
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = dest_dir;
    }
    false
}

fn list_matching_backups(dest_dir: &Path, stem: &str, ext: Option<&str>) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dest_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| is_matching_backup_file(name, stem, ext))
        .collect();
    names.sort();
    names
}

fn pick_unique_backup_name(dest_dir: &Path, base_name: &str, ext: Option<&str>) -> String {
    if !dest_dir.join(base_name).exists() {
        return base_name.to_string();
    }
    let without_ext = match ext {
        Some(e) => base_name
            .strip_suffix(&format!(".{e}"))
            .unwrap_or(base_name),
        None => base_name,
    };
    for idx in 1..=99u32 {
        let candidate = match ext {
            Some(e) => format!("{without_ext}_{idx:02}.{e}"),
            None => format!("{without_ext}_{idx:02}"),
        };
        if !dest_dir.join(&candidate).exists() {
            return candidate;
        }
    }
    base_name.to_string()
}

fn write_backup_atomic(dest_path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let file_name = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.kdbx");
    let tmp_path = dest_path.with_file_name(format!(".{file_name}.tmp"));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    if dest_path.exists() {
        let _ = fs::remove_file(dest_path);
    }
    fs::rename(&tmp_path, dest_path)
}

pub fn run_multi_cloud_backup(
    source_path: &Path,
    targets: &[BackupTargetConfig],
) -> BackupRunReport {
    let mut report = BackupRunReport {
        source_path: source_path.to_string_lossy().into_owned(),
        timestamp: Utc::now().to_rfc3339(),
        ..BackupRunReport::default()
    };

    let active_targets: Vec<&BackupTargetConfig> = targets
        .iter()
        .filter(|t| t.enabled && !t.path.trim().is_empty())
        .collect();
    if active_targets.is_empty() {
        return report;
    }

    let source_bytes = match fs::read(source_path) {
        Ok(b) => b,
        Err(err) => {
            for t in active_targets {
                report.failed += 1;
                report.results.push(BackupTargetResult {
                    path: t.path.clone(),
                    label: t.label.clone(),
                    status: "error".to_string(),
                    backup_file: None,
                    pruned_count: 0,
                    error: Some(err.to_string()),
                });
            }
            return report;
        }
    };

    let source_hash = file_sha256(&source_bytes);
    let stem = source_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("WirePass");
    let ext = source_path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty());
    let now_local = Local::now();
    let base_backup_name = format_backup_filename(source_path, now_local);

    for target in active_targets {
        let dest_dir = PathBuf::from(target.path.trim());
        let label = if target.label.trim().is_empty() {
            dest_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("备份目录")
                .to_string()
        } else {
            target.label.trim().to_string()
        };

        if !dest_dir.exists() {
            if is_unmounted_external_volume(&dest_dir) {
                report.failed += 1;
                report.results.push(BackupTargetResult {
                    path: target.path.clone(),
                    label,
                    status: "missing".to_string(),
                    backup_file: None,
                    pruned_count: 0,
                    error: Some("目标磁盘未挂载".to_string()),
                });
                continue;
            }
            if let Err(err) = fs::create_dir_all(&dest_dir) {
                report.failed += 1;
                report.results.push(BackupTargetResult {
                    path: target.path.clone(),
                    label,
                    status: "error".to_string(),
                    backup_file: None,
                    pruned_count: 0,
                    error: Some(err.to_string()),
                });
                continue;
            }
        }

        let existing = list_matching_backups(&dest_dir, stem, ext);
        if let Some(latest_name) = existing.last() {
            if let Ok(latest_bytes) = fs::read(dest_dir.join(latest_name)) {
                if file_sha256(&latest_bytes) == source_hash {
                    report.unchanged += 1;
                    report.results.push(BackupTargetResult {
                        path: target.path.clone(),
                        label,
                        status: "unchanged".to_string(),
                        backup_file: Some(latest_name.clone()),
                        pruned_count: 0,
                        error: None,
                    });
                    continue;
                }
            }
        }

        let final_name = pick_unique_backup_name(&dest_dir, &base_backup_name, ext);
        let dest_file = dest_dir.join(&final_name);
        if let Err(err) = write_backup_atomic(&dest_file, &source_bytes) {
            report.failed += 1;
            report.results.push(BackupTargetResult {
                path: target.path.clone(),
                label,
                status: "error".to_string(),
                backup_file: None,
                pruned_count: 0,
                error: Some(err.to_string()),
            });
            continue;
        }

        let mut pruned_count = 0usize;
        if target.max_keep > 0 {
            let after = list_matching_backups(&dest_dir, stem, ext);
            if after.len() > target.max_keep {
                let to_remove = after.len() - target.max_keep;
                for old_name in after.iter().take(to_remove) {
                    if old_name != &final_name && fs::remove_file(dest_dir.join(old_name)).is_ok() {
                        pruned_count += 1;
                    }
                }
            }
        }

        report.copied += 1;
        report.results.push(BackupTargetResult {
            path: target.path.clone(),
            label,
            status: "copied".to_string(),
            backup_file: Some(final_name),
            pruned_count,
            error: None,
        });
    }

    report
}

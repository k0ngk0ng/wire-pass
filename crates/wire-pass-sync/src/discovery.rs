use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudFolderInfo {
    pub provider: String,
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDatabase {
    pub path: String,
    pub provider: String,
    pub label: String,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn classify_provider(name: &str) -> (&'static str, String) {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("onedrive") {
        ("onedrive", "OneDrive".to_string())
    } else if lower.starts_with("googledrive") || lower.contains("google drive") {
        ("google_drive", "Google Drive".to_string())
    } else if lower.contains("dropbox") {
        ("dropbox", "Dropbox".to_string())
    } else if lower.contains("icloud") || lower.contains("clouddocs") {
        ("icloud", "iCloud Drive".to_string())
    } else if lower.contains("box") {
        ("box", "Box".to_string())
    } else if lower.contains("pcloud") {
        ("pcloud", "pCloud".to_string())
    } else if lower.contains("nextcloud") {
        ("nextcloud", "Nextcloud".to_string())
    } else if lower.contains("owncloud") {
        ("owncloud", "ownCloud".to_string())
    } else if lower.contains("synology") {
        ("synology", "Synology Drive".to_string())
    } else if lower.contains("mega") {
        ("mega", "MEGA".to_string())
    } else if lower.contains("smb") {
        ("smb", "SMB".to_string())
    } else if lower.contains("sftp") || lower.contains("ssh") {
        ("sftp", "SFTP".to_string())
    } else if lower.contains("dav") {
        ("webdav", "WebDAV".to_string())
    } else {
        ("cloud", name.to_string())
    }
}

fn push_unique_folder(out: &mut Vec<CloudFolderInfo>, provider: &str, label: &str, path: PathBuf) {
    if !path.is_dir() {
        return;
    }
    let s = path.to_string_lossy().into_owned();
    if !out.iter().any(|f| f.path == s) {
        out.push(CloudFolderInfo {
            provider: provider.to_string(),
            label: label.to_string(),
            path: s,
        });
    }
}

pub fn discover_cloud_folders() -> Vec<CloudFolderInfo> {
    let mut out = Vec::new();
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "macos")]
        {
            let cloud_storage = home.join("Library/CloudStorage");
            if let Ok(entries) = fs::read_dir(&cloud_storage) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let (prov, label) = classify_provider(&name);
                        push_unique_folder(&mut out, prov, &label, p);
                    }
                }
            }
            push_unique_folder(
                &mut out,
                "icloud",
                "iCloud Drive",
                home.join("Library/Mobile Documents/com~apple~CloudDocs"),
            );
            if let Ok(vols) = fs::read_dir("/Volumes") {
                for entry in vols.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if p.is_dir()
                        && !name.starts_with('.')
                        && !name.eq_ignore_ascii_case("Macintosh HD")
                        && fs::symlink_metadata(&p)
                            .map(|m| !m.file_type().is_symlink())
                            .unwrap_or(false)
                    {
                        push_unique_folder(&mut out, "network_volume", &name, p);
                    }
                }
            }
        }

        let common_dirs = [
            ("OneDrive", "onedrive", "OneDrive"),
            ("Google Drive", "google_drive", "Google Drive"),
            ("Dropbox", "dropbox", "Dropbox"),
            ("iCloudDrive", "icloud", "iCloud Drive"),
            ("Nextcloud", "nextcloud", "Nextcloud"),
            ("ownCloud", "owncloud", "ownCloud"),
            ("SynologyDrive", "synology", "Synology Drive"),
            ("pCloudDrive", "pcloud", "pCloud"),
            ("Box", "box", "Box"),
            ("MEGAsync", "mega", "MEGA"),
        ];
        for (dir_name, prov, label) in common_dirs {
            push_unique_folder(&mut out, prov, label, home.join(dir_name));
        }
    }

    #[cfg(target_os = "windows")]
    {
        for env_key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Ok(val) = std::env::var(env_key) {
                push_unique_folder(&mut out, "onedrive", "OneDrive", PathBuf::from(val));
            }
        }
        for drive in ['G', 'H', 'I'] {
            let p = PathBuf::from(format!("{drive}:\\My Drive"));
            push_unique_folder(&mut out, "google_drive", "Google Drive", p);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(runtime) = dirs::runtime_dir() {
            let gvfs = runtime.join("gvfs");
            if let Ok(entries) = fs::read_dir(&gvfs) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let (prov, label) = classify_provider(&name);
                        push_unique_folder(&mut out, prov, &label, p);
                    }
                }
            }
        }
    }

    out
}

fn scan_kdbx_shallow(
    dir: &Path,
    depth: usize,
    provider: &str,
    label: &str,
    out: &mut Vec<DiscoveredDatabase>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 20 {
            return;
        }
        let path = entry.path();
        if path.is_file() {
            if path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"))
            {
                let s = path.to_string_lossy().into_owned();
                if !s.ends_with(".old.kdbx") && !out.iter().any(|d| d.path == s) {
                    out.push(DiscoveredDatabase {
                        path: s,
                        provider: provider.to_string(),
                        label: label.to_string(),
                    });
                }
            }
        } else if depth > 0 && path.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                scan_kdbx_shallow(&path, depth - 1, provider, label, out);
            }
        }
    }
}

pub fn discover_cloud_databases() -> Vec<DiscoveredDatabase> {
    let mut found = Vec::new();
    for folder in discover_cloud_folders() {
        scan_kdbx_shallow(
            Path::new(&folder.path),
            2,
            &folder.provider,
            &folder.label,
            &mut found,
        );
    }
    found
}

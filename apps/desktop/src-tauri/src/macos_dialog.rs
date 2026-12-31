use objc2::MainThreadMarker;
use objc2_app_kit::{
    NSApplication, NSModalResponseOK, NSOpenPanel, NSResponder, NSSavePanel, NSWindow,
};
use objc2_foundation::{NSString, NSURL};
use std::path::PathBuf;

pub struct OpenPanelOptions {
    pub title: String,
    pub message: Option<String>,
    pub prompt: Option<String>,
    pub choose_files: bool,
    pub choose_directories: bool,
    pub show_hidden: bool,
    pub initial_dir: Option<PathBuf>,
}

pub struct SavePanelOptions {
    pub title: String,
    pub message: Option<String>,
    pub default_name: String,
    pub initial_dir: Option<PathBuf>,
}

fn run_open_panel_on_main(mtm: MainThreadMarker, opts: OpenPanelOptions) -> Option<String> {
    let app = NSApplication::sharedApplication(mtm);
    app.activate();

    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(opts.choose_files);
    panel.setCanChooseDirectories(opts.choose_directories);
    panel.setAllowsMultipleSelection(false);
    panel.setResolvesAliases(true);
    panel.setCanDownloadUbiquitousContents(true);
    panel.setShowsHiddenFiles(opts.show_hidden);

    let ns_title = NSString::from_str(&opts.title);
    panel.setTitle(Some(&ns_title));
    if let Some(msg) = opts.message {
        let ns_msg = NSString::from_str(&msg);
        panel.setMessage(Some(&ns_msg));
    }
    if let Some(prompt) = opts.prompt {
        let ns_prompt = NSString::from_str(&prompt);
        panel.setPrompt(Some(&ns_prompt));
    }
    if let Some(dir) = opts.initial_dir {
        if let Some(dir_str) = dir.to_str() {
            let ns_dir = NSString::from_str(dir_str);
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
    }

    if panel.runModal() == NSModalResponseOK {
        panel
            .URL()
            .and_then(|u| u.path())
            .map(|p| p.to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    }
}

fn run_save_panel_on_main(mtm: MainThreadMarker, opts: SavePanelOptions) -> Option<String> {
    let app = NSApplication::sharedApplication(mtm);
    app.activate();

    let panel = NSSavePanel::savePanel(mtm);
    let ns_title = NSString::from_str(&opts.title);
    panel.setTitle(Some(&ns_title));
    if let Some(msg) = opts.message {
        let ns_msg = NSString::from_str(&msg);
        panel.setMessage(Some(&ns_msg));
    }
    let ns_name = NSString::from_str(&opts.default_name);
    panel.setNameFieldStringValue(&ns_name);
    if let Some(dir) = opts.initial_dir {
        if let Some(dir_str) = dir.to_str() {
            let ns_dir = NSString::from_str(dir_str);
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
    }

    if panel.runModal() == NSModalResponseOK {
        panel
            .URL()
            .and_then(|u| u.path())
            .map(|p| p.to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    }
}

#[allow(deprecated)]
fn activate_ns_app(mtm: MainThreadMarker) {
    let ns_app = NSApplication::sharedApplication(mtm);
    ns_app.activateIgnoringOtherApps(true);
    ns_app.activate();
}

#[allow(unsafe_code)]
fn focus_webview_window_on_main(win: &tauri::WebviewWindow) {
    let _ = win.with_webview(|platform_wv| {
        let ns_win_ptr = platform_wv.ns_window() as *const NSWindow;
        let wv_ptr = platform_wv.inner() as *const NSResponder;
        if !ns_win_ptr.is_null() {
            let ns_win = unsafe { &*ns_win_ptr };
            ns_win.orderFrontRegardless();
            ns_win.makeKeyAndOrderFront(None);
            if !wv_ptr.is_null() {
                let wv = unsafe { &*wv_ptr };
                let _ = ns_win.makeFirstResponder(Some(wv));
            }
        }
    });
}

pub fn activate_and_focus_window(app: &tauri::AppHandle, win: &tauri::WebviewWindow) {
    if let Some(mtm) = MainThreadMarker::new() {
        activate_ns_app(mtm);
        focus_webview_window_on_main(win);
        return;
    }
    let win_clone = win.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(mtm) = MainThreadMarker::new() {
            activate_ns_app(mtm);
        }
        focus_webview_window_on_main(&win_clone);
    });
}

pub async fn pick_open_path(
    app: &tauri::AppHandle,
    opts: OpenPanelOptions,
) -> Result<Option<String>, String> {
    if let Some(mtm) = MainThreadMarker::new() {
        return Ok(run_open_panel_on_main(mtm, opts));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.run_on_main_thread(move || {
        let res = MainThreadMarker::new().and_then(|mtm| run_open_panel_on_main(mtm, opts));
        let _ = tx.send(res);
    })
    .map_err(|e| e.to_string())?;
    rx.await.map_err(|e| e.to_string())
}

pub async fn pick_save_path(
    app: &tauri::AppHandle,
    opts: SavePanelOptions,
) -> Result<Option<String>, String> {
    if let Some(mtm) = MainThreadMarker::new() {
        return Ok(run_save_panel_on_main(mtm, opts));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.run_on_main_thread(move || {
        let res = MainThreadMarker::new().and_then(|mtm| run_save_panel_on_main(mtm, opts));
        let _ = tx.send(res);
    })
    .map_err(|e| e.to_string())?;
    rx.await.map_err(|e| e.to_string())
}

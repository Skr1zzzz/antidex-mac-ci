//! Windows tray and the per-install startup entry.
use crate::protection::Status;
use crate::{e, App, R};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Window, WindowEvent};
use tauri_plugin_notification::NotificationExt;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
};

const TRAY: &str = "antidex";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const HIDDEN: &str = "--hidden";
static NOTICE: Once = Once::new();

pub(crate) fn configure_startup(
    mut context: tauri::Context<tauri::Wry>,
) -> tauri::Context<tauri::Wry> {
    // a shortcut's program or a link from a program starts the app without its window (it lives in the tray)
    if std::env::args_os().skip(1).any(|arg| arg == HIDDEN || arg == "--launch" || arg == "--open-url") {
        if let Some(window) = context
            .config_mut()
            .app
            .windows
            .iter_mut()
            .find(|win| win.label == "main")
        {
            window.visible = false;
        }
    }
    context
}

/// The tray menu's first line: the state the window reports (`tray_report`), not clickable.
struct TrayStatus(MenuItem<tauri::Wry>);

/// «Выключить защиту» / «Включить защиту»: the home's switch from the tray (screen 13), worded by the window (`tray_power`).
struct TrayPower(MenuItem<tauri::Wry>);

/// The window has reported its state at least once: from then on its words are in the tray, not the plain status.
static REPORTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq)]
enum TrayAction {
    Open,
    /// an event for the window, which does the work while staying hidden and answers with `tray_report`
    Emit(&'static str),
    Quit,
}

fn tray_action(id: &str) -> Option<TrayAction> {
    match id {
        "tray-open" => Some(TrayAction::Open),
        "tray-browser" => Some(TrayAction::Emit("tray:open-browser")),
        "tray-check" => Some(TrayAction::Emit("tray:check")),
        "tray-power" => Some(TrayAction::Emit("tray:power")),
        "tray-quit" => Some(TrayAction::Quit),
        _ => None,
    }
}

/// Made first thing at start (before anything slow), so a start with `--hidden` is never without its tray.
pub(crate) fn setup(app: &AppHandle) -> R<()> {
    let item = |id: &str, text: &str, enabled: bool| MenuItem::with_id(app, id, text, enabled, None::<&str>).map_err(e);
    let status = item("tray-status", status_text(Status::Disconnected), false)?;
    let open = item("tray-open", "Открыть Antidex", true)?;
    let browser = item("tray-browser", "Открыть браузер", true)?;
    let check = item("tray-check", "Проверить IP", true)?;
    let separator = PredefinedMenuItem::separator(app).map_err(e)?;
    let power = item("tray-power", "Выключить защиту", false)?;
    let quit = item("tray-quit", "Выход", true)?;
    let menu = Menu::with_items(app, &[&status, &open, &browser, &check, &separator, &power, &quit]).map_err(e)?;
    let icon = app
        .default_window_icon()
        .cloned()
        .ok_or("Antidex window icon is missing")?;
    app.manage(TrayStatus(status));
    app.manage(TrayPower(power));
    TrayIconBuilder::with_id(TRAY)
        .icon(icon)
        .tooltip(tooltip(Status::Disconnected))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match tray_action(event.id().as_ref()) {
            Some(TrayAction::Open) => crate::show_main(app),
            Some(TrayAction::Emit(name)) => {
                let _ = app.emit_to("main", name, ());
            }
            Some(TrayAction::Quit) => app.exit(0),
            None => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                crate::show_main(tray.app_handle());
            }
        })
        .build(app)
        .map_err(e)?;
    Ok(())
}

fn tooltip(status: Status) -> &'static str {
    match status {
        Status::Disconnected => "Antidex · Не подключено",
        Status::Protected => "Antidex · Защищено",
        Status::Leak => "Antidex · Утечка",
        Status::Reconnecting => "Antidex · Переподключение…",
    }
}

fn status_text(status: Status) -> &'static str {
    match status {
        Status::Disconnected => "Antidex — Прокси не подключён",
        Status::Protected => "Antidex — Защищено",
        Status::Leak => "Antidex — Утечка",
        Status::Reconnecting => "Antidex — Переподключение…",
    }
}

/// The menu's first line: «Antidex — <the window's words>» (screen 13).
fn status_line(text: &str) -> String {
    if text.is_empty() { "Antidex".to_string() } else { format!("Antidex — {text}") }
}

/// The plain protection status in the tray, until the window reports its own words (`tray_report`).
pub(crate) fn tray_status(app: &AppHandle, status: Status) {
    if REPORTED.load(Ordering::Relaxed) {
        return;
    }
    if let Some(tray) = app.tray_by_id(TRAY) {
        let _ = tray.set_tooltip(Some(tooltip(status)));
    }
    if let Some(item) = app.try_state::<TrayStatus>() {
        let _ = item.0.set_text(status_text(status));
    }
}

/// One line of at most `limit` UTF-16 units (Windows counts the tooltip that way: 127 and its end): control
/// characters and line breaks become spaces, runs of spaces one space.
fn one_line(text: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut units = 0;
    for word in text.split(|c: char| c.is_control() || c.is_whitespace()).filter(|w| !w.is_empty()) {
        for c in (!out.is_empty()).then_some(' ').into_iter().chain(word.chars()) {
            if units + c.len_utf16() > limit {
                return out.trim_end().to_string();
            }
            units += c.len_utf16();
            out.push(c);
        }
    }
    out
}

/// The window's words for the tray: the menu's first line (`text`), the icon's tooltip, and with `notify` a Windows
/// notification with that text. From the first report on, the plain status (`tray_status`) stays out of the tray.
#[tauri::command]
pub(crate) fn tray_report(app: AppHandle, text: String, tooltip: String, notify: Option<String>) -> R<()> {
    REPORTED.store(true, Ordering::Relaxed);
    let text = one_line(&text, 120);
    let text = status_line(&text);
    if let Some(item) = app.try_state::<TrayStatus>() {
        // `&` marks a menu's keyboard letter on Windows; `&&` is the sign itself
        item.0.set_text(text.replace('&', "&&")).map_err(e)?;
    }
    let tooltip = one_line(&tooltip, 127);
    if let Some(tray) = app.tray_by_id(TRAY) {
        tray.set_tooltip(Some(if tooltip.is_empty() { "Antidex" } else { tooltip.as_str() })).map_err(e)?;
    }
    if let Some(body) = notify.map(|body| one_line(&body, 250)).filter(|body| !body.is_empty()) {
        app.notification().builder().title("Antidex").body(body).show().map_err(e)?;
    }
    Ok(())
}

/// The switch's item in the tray: what a click does now, and whether it can (not while the switch is busy).
#[tauri::command]
pub(crate) fn tray_power(app: AppHandle, on: bool, ready: bool) -> R<()> {
    if let Some(item) = app.try_state::<TrayPower>() {
        item.0.set_text(power_text(on)).map_err(e)?;
        item.0.set_enabled(ready).map_err(e)?;
    }
    Ok(())
}

fn power_text(on: bool) -> &'static str {
    if on { "Выключить защиту" } else { "Включить защиту" }
}

pub(crate) fn close_to_tray(window: &Window, event: &WindowEvent) {
    let WindowEvent::CloseRequested { api, .. } = event else {
        return;
    };
    if window.label() != "main"
        || window.app_handle().tray_by_id(TRAY).is_none()
        || window.hide().is_err()
    {
        return;
    }
    api.prevent_close();
    NOTICE.call_once(|| {
        let app = window.state::<App>();
        let seen = app.root.join("tray-notice-shown");
        if !seen.is_file()
            && window
                .notification()
                .builder()
                .title("Antidex")
                .body("Antidex работает в трее")
                .show()
                .is_ok()
        {
            let _ = std::fs::create_dir_all(&app.root);
            let _ = std::fs::write(seen, []);
        }
    });
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn run_target(command: &str) -> Option<&std::path::Path> {
    let command = command.trim_start();
    let path = if let Some(quoted) = command.strip_prefix('"') {
        let (path, args) = quoted.split_once('"')?;
        if !args.is_empty() && !args.starts_with(char::is_whitespace) {
            return None;
        }
        path
    } else {
        command.split_ascii_whitespace().next()?
    };
    let path = std::path::Path::new(path);
    path.is_absolute().then_some(path)
}

#[tauri::command]
pub(crate) fn autostart_status(app: AppHandle) -> R<bool> {
    let path = wide(RUN_KEY);
    let name = wide(&app.config().identifier);
    let mut value = vec![0u16; 32_768];
    let mut size = (value.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &mut size,
        )
    };
    match status {
        ERROR_SUCCESS => {
            value.truncate(size as usize / 2);
            let command = String::from_utf16_lossy(&value);
            let exe = crate::connect::exe_key(&std::env::current_exe().map_err(e)?);
            Ok(run_target(command.trim_end_matches('\0')).is_some_and(|path| crate::connect::exe_key(path) == exe))
        }
        ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA | ERROR_UNSUPPORTED_TYPE => Ok(false),
        code => Err(format!("Не удалось прочитать автозапуск Windows ({code}).")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_menu_items_open_the_window_or_ask_it_to_act() {
        assert_eq!(tray_action("tray-open"), Some(TrayAction::Open));
        assert_eq!(tray_action("tray-browser"), Some(TrayAction::Emit("tray:open-browser")));
        assert_eq!(tray_action("tray-check"), Some(TrayAction::Emit("tray:check")));
        assert_eq!(tray_action("tray-quit"), Some(TrayAction::Quit));
        assert_eq!(tray_action("tray-power"), Some(TrayAction::Emit("tray:power")), "the home's switch, from the tray");
        assert_eq!(power_text(true), "Выключить защиту");
        assert_eq!(power_text(false), "Включить защиту");
        assert_eq!(status_line("Защищено"), "Antidex — Защищено");
        assert_eq!(status_line(""), "Antidex");
        assert_eq!(tray_action("tray-status"), None, "the status line does nothing");
    }

    #[test]
    fn tray_text_is_one_short_line() {
        assert_eq!(one_line("Всё гуд · Защищено · Украина / 203.0.113.24", 127), "Всё гуд · Защищено · Украина / 203.0.113.24");
        assert_eq!(one_line("  a\r\n\tb\u{0}  c  ", 127), "a b c");
        assert_eq!(one_line("", 127), "");
        let long = "Ж".repeat(200);
        assert_eq!(one_line(&long, 127).chars().count(), 127);
        // a sign of two UTF-16 units is never cut in half
        assert_eq!(one_line(&format!("{}🙂", "a".repeat(126)), 127), "a".repeat(126));
        assert_eq!(one_line("word another", 7), "word an");
        assert_eq!(one_line("word another", 5), "word", "no space left at the end");
    }

    #[test]
    fn run_target_requires_an_absolute_executable_path() {
        let exe = std::path::Path::new(r"C:\Program Files\Antidex\anon-client.exe");
        assert_eq!(run_target(r#""C:\Program Files\Antidex\anon-client.exe" --hidden"#), Some(exe));
        assert_ne!(run_target(r#""C:\Old\anon-client.exe" --hidden"#), Some(exe));
        assert_eq!(run_target(r#""anon-client.exe" --hidden"#), None);
        assert_eq!(run_target(r#""C:\Antidex\anon-client.exe".bak"#), None);
    }
}

#[tauri::command]
pub(crate) fn autostart_set(app: AppHandle, enabled: bool) -> R<()> {
    let path = wide(RUN_KEY);
    let name = wide(&app.config().identifier);
    let status = if enabled {
        let exe = std::env::current_exe().map_err(e)?;
        let mut command = OsString::from("\"");
        command.push(exe);
        command.push(format!("\" {HIDDEN}"));
        let command = wide(command);
        // REG_SZ uses UTF-16, with its terminator included in the byte count.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        }
    } else {
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, path.as_ptr(), name.as_ptr()) }
    };
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_FILE_NOT_FOUND if !enabled => Ok(()),
        code => Err(format!("Не удалось изменить автозапуск Windows ({code}).")),
    }
}

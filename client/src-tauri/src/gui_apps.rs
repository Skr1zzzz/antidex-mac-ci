//! Programs with a window on macOS, started the strict way: VS Code and its forks (Antigravity first). The bundle's own
//! binary runs under the relay's sandbox with the proxy variables (not `open`, which drops the environment). Its links
//! open in the Antidex browser through the `open` shim, and its loopback sign-in callbacks reach it (loopback.rs). A
//! Dock icon starts it through Antidex (dock.rs). The pure parts (the launcher's text, the process check, the flags)
//! are tested on every platform; the rest runs on a Mac only.
// Windows and Linux build the pure parts for their tests only
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use crate::loopback;
use serde::Serialize;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use crate::{dock, links};
#[cfg(target_os = "macos")]
use std::process::Stdio;

/// The folder of the `open` shim. It is first in the started program's PATH and never in the person's own shell.
const GUI_BIN: &str = "gui-bin";
const LAUNCH_FLAG: &str = "--launch";
const PROFILE_FLAG: &str = "--profile";
/// How long a program may take to close after «Закрыть и открыть через прокси» before Antidex gives up.
#[cfg(target_os = "macos")]
const QUIT_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// `--launch <tool> [--profile <id>]` on the command line: the Dock launcher's, or one forwarded to the running copy.
#[derive(Debug, PartialEq)]
pub struct LaunchRequest {
    pub tool: String,
    pub profile: Option<String>,
}

fn plain_id(text: &str) -> bool {
    !text.is_empty() && text.len() <= 80 && !text.starts_with('-')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn parse_launch(args: &[String]) -> Option<LaunchRequest> {
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
    let tool = value(LAUNCH_FLAG).filter(|t| plain_id(t))?;
    let profile = value(PROFILE_FLAG).filter(|p| plain_id(p));
    Some(LaunchRequest { tool, profile })
}

/// The launcher's name in the Dock and in ~/Applications: the program's name and «(Antidex)».
pub fn launcher_name(program: &str) -> String {
    format!("{program} (Antidex)")
}

pub fn launcher_bundle_id(tool: &str) -> String {
    format!("app.antidex.launch.{tool}")
}

fn xml_escape(text: &str) -> String {
    text.chars().map(|c| match c {
        '&' => "&amp;".to_string(),
        '<' => "&lt;".to_string(),
        '>' => "&gt;".to_string(),
        '"' => "&quot;".to_string(),
        '\'' => "&apos;".to_string(),
        c => c.to_string(),
    }).collect()
}

/// The launcher's Info.plist. Its executable is `launch`, and it is an ordinary app (it shows in the Dock).
pub fn launcher_info_plist(name: &str, bundle_id: &str, icon: bool) -> String {
    let icon_entry = if icon { "\t<key>CFBundleIconFile</key>\n\t<string>AppIcon</string>\n" } else { "" };
    let name = xml_escape(name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>CFBundleDevelopmentRegion</key>\n\t<string>ru</string>\n\
         \t<key>CFBundleDisplayName</key>\n\t<string>{name}</string>\n\
         \t<key>CFBundleExecutable</key>\n\t<string>launch</string>\n\
         \t<key>CFBundleIdentifier</key>\n\t<string>{}</string>\n\
         \t<key>CFBundleInfoDictionaryVersion</key>\n\t<string>6.0</string>\n\
         \t<key>CFBundleName</key>\n\t<string>{name}</string>\n\
         \t<key>CFBundlePackageType</key>\n\t<string>APPL</string>\n\
         \t<key>CFBundleShortVersionString</key>\n\t<string>1.0</string>\n\
         \t<key>CFBundleVersion</key>\n\t<string>1</string>\n\
         {icon_entry}</dict>\n</plist>\n",
        xml_escape(bundle_id)
    )
}

fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The launcher's executable: `exec`s the Antidex binary with the request, so the Dock sees one process. The paths are
/// quoted for sh; the profile is optional (the first profile then).
pub fn launcher_script(antidex: &Path, tool: &str, profile: Option<&str>) -> String {
    let mut line = format!("exec {} {LAUNCH_FLAG} {}", sh_quote(&antidex.to_string_lossy()), sh_quote(tool));
    if let Some(profile) = profile {
        line.push_str(&format!(" {PROFILE_FLAG} {}", sh_quote(profile)));
    }
    format!("#!/bin/sh\n# Antidex: starts the program through Antidex, its network only through the profile's proxy (written by Antidex)\n{line}\n")
}

/// AppleScript that asks a program to quit, by its name (it may still ask about unsaved work itself).
pub fn quit_script(program: &str) -> String {
    format!("quit app \"{}\"", program.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The first whitespace-separated field and the rest after it.
fn split_field(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    Some((&text[..end], &text[end..]))
}

/// Whether a running copy of `binary` conflicts with starting it under `(profile, relay)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunningConflict {
    None,
    /// At least one instance is running outside Antidex (without proxy).
    OutsideProxy(Vec<u32>),
    /// Running inside Antidex, but under a different profile or relay port.
    OtherProfile { pids: Vec<u32>, profiles: Vec<String> },
}

/// Checks whether `binary` is already running either outside Antidex or under a different
/// `(profile, relay)` pair so single-instance GUI apps never silently hand off to the wrong profile.
pub fn running_conflict(
    ps: &str,
    binary: &Path,
    launches: &[loopback::TrackedLaunch],
    profile: &str,
    relay: u16,
) -> RunningConflict {
    let parents = loopback::parse_parents(ps);
    let live: Vec<&loopback::TrackedLaunch> = launches
        .iter()
        .filter(|entry| parents.contains_key(&entry.pid))
        .collect();
    let all_roots: Vec<u32> = live.iter().map(|entry| entry.pid).collect();
    let matching_roots: Vec<u32> = live
        .iter()
        .filter(|entry| entry.profile == profile && entry.relay == relay)
        .map(|entry| entry.pid)
        .collect();
    let binary = binary.to_string_lossy().into_owned();
    let mut outside = Vec::new();
    let mut other_pids = Vec::new();
    let mut other_profiles = Vec::new();
    for line in ps.lines() {
        let Some((pid_str, rest)) = split_field(line) else { continue };
        let Some((_ppid, command)) = split_field(rest) else { continue };
        let command = command.trim_start();
        let same_binary = command == binary || command.starts_with(&format!("{binary} "));
        if !same_binary {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        if !loopback::in_tree(pid, &all_roots, &parents) {
            outside.push(pid);
        } else if !loopback::in_tree(pid, &matching_roots, &parents) {
            other_pids.push(pid);
            for entry in &live {
                if (entry.profile != profile || entry.relay != relay)
                    && loopback::in_tree(pid, &[entry.pid], &parents)
                    && !other_profiles.contains(&entry.profile)
                {
                    other_profiles.push(entry.profile.clone());
                }
            }
        }
    }
    if !outside.is_empty() {
        RunningConflict::OutsideProxy(outside)
    } else if !other_pids.is_empty() {
        RunningConflict::OtherProfile { pids: other_pids, profiles: other_profiles }
    } else {
        RunningConflict::None
    }
}

/// The processes running the program's own binary that Antidex did not start: the program is open without the proxy.
/// `ps` text as `loopback::snapshot` gives it (`pid ppid command`).
pub fn running_outside(ps: &str, binary: &Path, tracked: &[u32]) -> Vec<u32> {
    let parents = loopback::parse_parents(ps);
    let roots: Vec<u32> = tracked.iter().copied().filter(|pid| parents.contains_key(pid)).collect();
    let binary = binary.to_string_lossy().into_owned();
    ps.lines().filter_map(|line| {
        let (pid, rest) = split_field(line)?;
        let (_ppid, command) = split_field(rest)?;
        let command = command.trim_start();
        let same_binary = command == binary || command.starts_with(&format!("{binary} "));
        let pid: u32 = pid.parse().ok()?;
        (same_binary && !loopback::in_tree(pid, &roots, &parents)).then_some(pid)
    }).collect()
}

/// Whether a macOS GUI app spawns child helper/LSP/backend servers on dynamic ephemeral loopback ports
/// (e.g. Antigravity's `language_server_macos_arm`, VS Code/Cursor/Windsurf LSPs, OpenCode/T3/Cockpit backends).
/// Pure single-process desktop clients (`code-claude`, `code-codex`, `code-chatgpt`, `app-chatgpt`) stay on the
/// strict single-port `relay_only` Seatbelt profile that permits outbound loopback ONLY to the profile relay port.
pub fn needs_gui_loopback_ipc(tool: &str) -> bool {
    !matches!(tool, "code-claude" | "code-codex" | "code-chatgpt" | "app-chatgpt")
}

/// The flags Chromium and Electron read from their command line:
/// - the relay as the proxy, loopback kept off it (the program's helpers talk on loopback),
/// - no UDP around the proxy (WebRTC would show the real address),
/// - `--no-sandbox` / `--disable-gpu-sandbox` because macOS Seatbelt prohibits nested `sandbox_init()` inside
///   Antidex's outer `sandbox-exec` network jail.
pub fn proxy_flags(port: u16) -> [String; 5] {
    [
        format!("--proxy-server=http://127.0.0.1:{port}"),
        "--proxy-bypass-list=<local>;127.0.0.1;localhost;[::1]".to_string(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--no-sandbox".to_string(),
        "--disable-gpu-sandbox".to_string(),
    ]
}

/// The PATH of a started program: the `open` shim first, the usual CLI folders, then what Antidex inherited.
pub fn path_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".antidex").join(GUI_BIN), home.join(".local/bin")];
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from));
    if let Some(inherited) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&inherited).filter(|dir| dir.is_absolute()));
    }
    dirs
}

/// The one line under a program's row, from what is true now (the first that holds wins).
pub fn status_line(open_without_proxy: bool, dock: bool, launcher: bool) -> String {
    if open_without_proxy {
        "Открыт без прокси: нажми «Запустить через прокси»".into()
    } else if dock {
        "Иконка в Dock открывает программу через Antidex".into()
    } else if launcher {
        "Иконка Antidex готова, в Dock пока обычная".into()
    } else {
        "Запускается только через прокси профиля".into()
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Outcome {
    /// the program runs through the profile's proxy now
    pub started: bool,
    pub warning: bool,
    /// it is open without the proxy: Antidex asks whether to close it and start it again
    pub needs_restart: bool,
    pub message: String,
}

#[derive(Serialize)]
pub struct Status {
    /// the program is open without the proxy now
    pub open_without_proxy: bool,
    /// this program's Dock icon is Antidex's launcher
    pub dock: bool,
    /// Antidex has made the launcher in ~/Applications
    pub launcher: bool,
    /// any Dock change of Antidex is in place (so «Вернуть Dock» has something to return)
    pub restorable: bool,
    pub line: String,
}

#[cfg(target_os = "macos")]
fn home() -> crate::R<PathBuf> {
    crate::claude_cli::home_dir().filter(|h| h.is_absolute()).ok_or_else(|| "не нашёл домашнюю папку".to_string())
}

/// The program (VS Code family) found on this Mac by its id: its name and bundle.
#[cfg(target_os = "macos")]
fn program_in(home: &Path, tool: &str) -> crate::R<(String, PathBuf)> {
    crate::claude_route::code_app_named(home, tool).ok_or_else(|| "Этой программы больше нет на Маке".to_string())
}

/// Reads one key of a bundle's Info.plist with `plutil`.
#[cfg(target_os = "macos")]
fn plist_value(plist: &Path, key: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/plutil").args(["-extract", key, "raw", "-o", "-"]).arg(plist).output().ok()?;
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !value.is_empty()).then_some(value)
}

/// The bundle's own executable (`CFBundleExecutable` in `Contents/MacOS`).
#[cfg(target_os = "macos")]
pub(crate) fn main_binary(bundle: &Path) -> Option<PathBuf> {
    let name = plist_value(&bundle.join("Contents/Info.plist"), "CFBundleExecutable")?;
    if name.contains('/') {
        return None;
    }
    let path = bundle.join("Contents/MacOS").join(name);
    path.is_file().then_some(path)
}

/// The bundle's icon file (`CFBundleIconFile`, falling back to `CFBundleIconName` or `AppIcon.icns`), when it has one.
#[cfg(target_os = "macos")]
fn icon_source(bundle: &Path) -> Option<PathBuf> {
    let plist = bundle.join("Contents/Info.plist");
    let resources = bundle.join("Contents/Resources");
    for key in ["CFBundleIconFile", "CFBundleIconName"] {
        if let Some(name) = plist_value(&plist, key) {
            if name.contains('/') {
                continue;
            }
            let file = if name.ends_with(".icns") { name } else { format!("{name}.icns") };
            let path = resources.join(file);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let fallback = resources.join("AppIcon.icns");
    fallback.is_file().then_some(fallback)
}

/// The helpers a started program needs: BROWSER's link helper (the protection's file, written alone when the protection
/// is off) and the `open` shim.
#[cfg(target_os = "macos")]
fn write_helpers(home: &Path) -> crate::R<()> {
    crate::claude_route::write_open_url(home)?;
    crate::claude_route::write_atomic(&home.join(".antidex").join(GUI_BIN).join("open"), links::OPEN_SHIM, 0o700)
}

/// Keep the CLI's own runtime directories after the shim, including Node for npm launchers.
#[cfg(target_os = "macos")]
pub(crate) fn prepare_cli_links(home: &Path, profile_id: &str, cmd: &mut std::process::Command) -> crate::R<()> {
    write_helpers(home)?;
    let mut dirs = vec![home.join(".antidex").join(GUI_BIN)];
    if let Some((_, Some(path))) = cmd.get_envs().find(|(name, _)| *name == "PATH") {
        dirs.extend(std::env::split_paths(path));
    }
    cmd.env("PATH", std::env::join_paths(dirs).map_err(crate::e)?)
        .env("BROWSER", home.join(".antidex/bin/open-url"))
        .env("ANTIDEX_PROFILE", profile_id);
    Ok(())
}

/// One step of building the launcher, in order. The signature comes last: it covers every file of the bundle, and a
/// file changed after it breaks the signature, so the program refuses to open.
#[derive(Debug, PartialEq)]
pub enum Step {
    Dir(PathBuf),
    Write { path: PathBuf, text: String, mode: u32 },
    Copy { from: PathBuf, to: PathBuf },
    Sign { args: Vec<String> },
}

/// The arguments of the ad-hoc signature of a bundle (no developer identity: this Mac only).
pub fn sign_args(bundle: &Path) -> Vec<String> {
    vec!["--force".into(), "--deep".into(), "-s".into(), "-".into(), bundle.to_string_lossy().into_owned()]
}

/// The steps that make the launcher bundle: its folders, the plist, the executable, the program's icon (when it has
/// one), and the ad-hoc signature after all of them.
pub fn launcher_plan(antidex: &Path, bundle: &Path, name: &str, tool: &str, profile: Option<&str>, icon: Option<&Path>) -> Vec<Step> {
    let contents = bundle.join("Contents");
    let mut steps = vec![
        Step::Dir(contents.join("MacOS")),
        Step::Dir(contents.join("Resources")),
        Step::Write {
            path: contents.join("Info.plist"),
            text: launcher_info_plist(&launcher_name(name), &launcher_bundle_id(tool), icon.is_some()),
            mode: 0o644,
        },
        Step::Write { path: contents.join("MacOS/launch"), text: launcher_script(antidex, tool, profile), mode: 0o755 },
    ];
    if let Some(from) = icon {
        steps.push(Step::Copy { from: from.to_path_buf(), to: contents.join("Resources/AppIcon.icns") });
    }
    steps.push(Step::Sign { args: sign_args(bundle) });
    steps
}

/// Runs the plan. A failed signature is reported with codesign's own words.
#[cfg(target_os = "macos")]
fn run_plan(steps: &[Step]) -> crate::R<()> {
    for step in steps {
        match step {
            Step::Dir(dir) => std::fs::create_dir_all(dir).map_err(crate::e)?,
            Step::Write { path, text, mode } => crate::claude_route::write_atomic(path, text, *mode)?,
            Step::Copy { from, to } => {
                std::fs::copy(from, to).map_err(crate::e)?;
            }
            Step::Sign { args } => {
                let out = std::process::Command::new("/usr/bin/codesign").args(args).output().map_err(crate::e)?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(format!("Не удалось подписать значок Antidex, Dock его не примет: {err}"));
                }
            }
        }
    }
    Ok(())
}

/// The launcher bundle in ~/Applications: an executable that starts Antidex with the request, the program's icon and
/// the plist, signed last. Written again on every call, so a changed profile is picked up.
#[cfg(target_os = "macos")]
fn build_launcher(home: &Path, name: &str, program: &Path, tool: &str, profile: Option<&str>) -> crate::R<PathBuf> {
    let antidex = std::env::current_exe().map_err(crate::e)?;
    let bundle = home.join("Applications").join(format!("{}.app", launcher_name(name)));
    let icon = icon_source(program);
    run_plan(&launcher_plan(&antidex, &bundle, name, tool, profile, icon.as_deref()))?;
    Ok(bundle)
}

/// Asks the program to quit and waits for its processes to end. Past `QUIT_WAIT` the person closes it by hand.
/// Where Antidex keeps an APFS-cloned, user-owned copy of a bundle (e.g. `~/.antidex/apps/Antigravity.app`) when
/// macOS TCC App Management blocks patching the original bundle in `/Applications`.
pub fn staged_bundle_path(home: &Path, bundle: &Path) -> Option<PathBuf> {
    let name = bundle.file_name()?;
    Some(home.join(".antidex").join("apps").join(name))
}

/// Read-only selection shared with the standalone inspection. Do not repair a copy just to inspect it.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn current_staged_clone(home: &Path, src_bundle: &Path) -> Option<PathBuf> {
    let staged = staged_bundle_path(home, src_bundle)?;
    if !staged.is_dir() {
        return None;
    }
    let apps_dir = staged.parent()?;
    let bundle_name = src_bundle.file_name()?;
    let stamp_path = apps_dir.join(format!(".{}.stamp", bundle_name.to_string_lossy()));
    let want_stamp = crate::ag_patch::bundle_fingerprint(src_bundle);
    if want_stamp.is_empty()
        || std::fs::read_to_string(&stamp_path).ok().as_deref() != Some(want_stamp.as_str())
    {
        return None;
    }
    Some(staged)
}

#[cfg(target_os = "macos")]
fn reuse_staged_clone(home: &Path, src_bundle: &Path) -> Option<(PathBuf, crate::ag_patch::PatchSummary)> {
    let staged = current_staged_clone(home, src_bundle)?;
    let summary = crate::ag_patch::patch_install_bundle(&staged);
    (summary.failed == 0 && summary.ok > 0).then_some((staged, summary))
}

#[cfg(target_os = "macos")]
fn clone_and_patch_bundle(home: &Path, src_bundle: &Path) -> crate::R<(PathBuf, crate::ag_patch::PatchSummary)> {
    static CLONE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = CLONE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(reused) = reuse_staged_clone(home, src_bundle) {
        return Ok(reused);
    }
    let staged = staged_bundle_path(home, src_bundle).ok_or("нет имени .app")?;
    let apps_dir = staged.parent().ok_or("нет папки ~/.antidex/apps")?;
    std::fs::create_dir_all(apps_dir).map_err(crate::e)?;
    let bundle_name = src_bundle.file_name().ok_or("нет имени .app")?;
    let stamp_path = apps_dir.join(format!(".{}.stamp", bundle_name.to_string_lossy()));
    let want_stamp = crate::ag_patch::bundle_fingerprint(src_bundle);

    // Verify Google's Developer ID signature (or absence of quarantine on an already-unquarantined local copy)
    // before cloning without extended attributes: dropping `com.apple.provenance` + `com.apple.quarantine` via
    // `ditto --noextattr --noqtn` ensures macOS Sequoia/Tahoe treats the staged clone as owned by Antidex (no TCC
    // App Management EPERM), while never clearing quarantine from an unverified quarantined bundle.
    let google_signed = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(src_bundle)
        .status()
        .is_ok_and(|s| s.success())
        && std::process::Command::new("/usr/bin/codesign")
            .args(["-dvv"])
            .arg(src_bundle)
            .output()
            .ok()
            .is_some_and(|out| {
                let stderr = String::from_utf8_lossy(&out.stderr);
                crate::mac_installs::verify_codesign_authority(&stderr, &[crate::installs::GOOGLE]).is_ok()
            });
    let has_quarantine = match std::process::Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(src_bundle)
        .output()
    {
        Ok(out) => out.status.success(),
        Err(_) => true, // Fail closed if xattr cannot be executed.
    };
    let strip_xattrs_ok = google_signed || !has_quarantine;

    let temp = tempfile::Builder::new().prefix(".ag-clone-").tempdir_in(apps_dir).map_err(crate::e)?;
    let fresh = temp.path().join(bundle_name);
    // macOS BSD `cp` forbids combining `-c` and `-X` ("the -c and -X options may not be specified together").
    // For verified Google bundles (or unquarantined local copies), `ditto --noextattr --noqtn` (fallback `cp -RX`)
    // copies without foreign `com.apple.provenance` / `com.apple.quarantine` while preserving symlinks & permissions.
    let copied = if strip_xattrs_ok {
        let ditto_ok = std::process::Command::new("/usr/bin/ditto")
            .args(["--noextattr", "--noqtn"])
            .arg(src_bundle)
            .arg(&fresh)
            .status()
            .is_ok_and(|s| s.success());
        if ditto_ok {
            Ok(())
        } else {
            let _ = std::fs::remove_dir_all(&fresh);
            let cp = std::process::Command::new("/bin/cp")
                .args(["-RX"])
                .arg(src_bundle)
                .arg(&fresh)
                .output()
                .map_err(crate::e)?;
            if cp.status.success() {
                Ok(())
            } else {
                Err(format!("не удалось скопировать приложение: {}", String::from_utf8_lossy(&cp.stderr).trim()))
            }
        }
    } else {
        let cp_ok = std::process::Command::new("/bin/cp")
            .args(["-cR"])
            .arg(src_bundle)
            .arg(&fresh)
            .status()
            .is_ok_and(|s| s.success());
        if cp_ok {
            Ok(())
        } else {
            let _ = std::fs::remove_dir_all(&fresh);
            let ditto = std::process::Command::new("/usr/bin/ditto")
                .arg(src_bundle)
                .arg(&fresh)
                .output()
                .map_err(crate::e)?;
            if ditto.status.success() {
                Ok(())
            } else {
                Err(format!("не удалось скопировать приложение: {}", String::from_utf8_lossy(&ditto.stderr).trim()))
            }
        }
    };
    copied?;

    let summary = crate::ag_patch::patch_install_bundle(&fresh);
    if summary.failed > 0 || summary.ok == 0 {
        return Err(summary.note());
    }
    let old = apps_dir.join(format!(".{}.old", bundle_name.to_string_lossy()));
    crate::mac_installs::swap_app_bundle(&fresh, &staged, &old)?;
    if !want_stamp.is_empty() {
        let _ = std::fs::write(&stamp_path, want_stamp);
    }
    Ok((staged, summary))
}

#[cfg(target_os = "macos")]
async fn quit_and_wait_conflict(name: &str, binary: &Path, profile_id: &str, port: u16) -> crate::R<()> {
    let script = quit_script(name);
    let _ = tokio::process::Command::new("/usr/bin/osascript").args(["-e", script.as_str()]).kill_on_drop(true).output().await;
    let until = std::time::Instant::now() + QUIT_WAIT;
    while std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if running_conflict(&loopback::snapshot(), binary, &loopback::tracked_launches(), profile_id, port)
            == RunningConflict::None
        {
            return Ok(());
        }
    }
    Err(format!("{name} не закрылся. Закрой его вручную и попробуй ещё раз."))
}

/// Starts a program through the profile's proxy. Fail closed: without a checked exit nothing starts. A program that is
/// already open without the proxy is asked about first (`restart` closes it and starts it again).
pub async fn strict_launch(handle: &tauri::AppHandle, app: &crate::App, profile_id: &str, tool: &str, restart: bool) -> Result<Outcome, crate::LaunchError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (handle, app, profile_id, tool, restart);
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let _work = app.start_work()?;
        let profile = crate::get(app, profile_id)?;
        let is_ag = tool.starts_with("code-antigravity") || crate::apps::is_antigravity(tool);
        let mut progress = crate::ag_progress::Launch::begin(handle, is_ag, restart);
        let home = home()?;
        let (name, bundle) = program_in(&home, tool)?;
        let (port, exit) = crate::verified_exit_for_app(app, &profile, tool, &name, Some(&bundle)).await
            .map_err(|issue| crate::LaunchError::network(issue, profile_id, "Запуск остановлен."))?;
        crate::apps::antigravity_exit(tool, &exit)?;
        let orig_binary = main_binary(&bundle).ok_or("не нашёл исполняемый файл программы")?;
        let staged_binary = staged_bundle_path(&home, &bundle).filter(|p| p.is_dir()).and_then(|p| main_binary(&p));
        let ps = loopback::snapshot();
        let launches = loopback::tracked_launches();
        let orig_conflict = running_conflict(&ps, &orig_binary, &launches, profile_id, port);
        let staged_conflict = staged_binary
            .as_ref()
            .map(|b| running_conflict(&ps, b, &launches, profile_id, port))
            .unwrap_or(RunningConflict::None);
        let has_outside = matches!(orig_conflict, RunningConflict::OutsideProxy(_))
            || matches!(staged_conflict, RunningConflict::OutsideProxy(_));
        let has_other_profile = matches!(orig_conflict, RunningConflict::OtherProfile { .. })
            || matches!(staged_conflict, RunningConflict::OtherProfile { .. });
        if has_outside || has_other_profile {
            if !restart {
                let code = if has_outside { "app_already_running" } else { "app_running_other_profile" };
                crate::record(crate::Stage::Running, std::time::Instant::now(), Some(code), crate::Transport::Local);
                progress.awaiting_restart();
                let message = if has_outside {
                    format!("{name} уже открыт без прокси. Закрыть его и открыть через прокси?")
                } else {
                    format!("{name} уже открыт через другой профиль. Перезапустить его через выбранный профиль?")
                };
                return Ok(Outcome {
                    started: false,
                    warning: false,
                    needs_restart: true,
                    message,
                });
            }
            progress.closing();
            if orig_conflict != RunningConflict::None {
                quit_and_wait_conflict(&name, &orig_binary, profile_id, port).await?;
            }
            if let Some(sb) = &staged_binary {
                if staged_conflict != RunningConflict::None {
                    quit_and_wait_conflict(&name, sb, profile_id, port).await?;
                }
            }
        }
        // Patch the Antigravity bundle for eligibility bypass after closing any non-proxied instance.
        // If macOS TCC App Management blocks modifying `/Applications/Antigravity.app` (EPERM), create a zero-extra-space
        // APFS clone in `~/.antidex/apps/Antigravity.app`, patch that user-owned copy, and launch it seamlessly.
        let mut launch_bundle = bundle.clone();
        let mut patch = None;
        if is_ag {
            progress.checking();
            let (inst, home_c) = (bundle.clone(), home.clone());
            let (chosen, summary, reporter) = tokio::task::spawn_blocking(move || -> crate::R<_> {
                // If an up-to-date staged clone already exists, reuse it directly without poking TCC on /Applications.
                if let Some((staged, staged_summary)) = reuse_staged_clone(&home_c, &inst) {
                    return Ok((staged, staged_summary, progress));
                }
                let summary = crate::ag_patch::patch_install(&inst);
                if summary.bundle_permission_denied {
                    progress.copying();
                    let (staged, staged_summary) = clone_and_patch_bundle(&home_c, &inst)
                        .map_err(|err| format!("Не удалось подготовить копию Antigravity: {err}"))?;
                    return Ok((staged, staged_summary, progress));
                }
                Ok((inst, summary, progress))
            })
            .await
            .map_err(|e| format!("Не удалось подготовить Antigravity: {e}"))??;
            progress = reporter;
            launch_bundle = chosen;
            patch = Some(summary);
        }
        progress.starting(patch.as_ref());
        let binary = main_binary(&launch_bundle).ok_or("не нашёл исполняемый файл программы")?;
        write_helpers(&home)?;
        let mut cmd = std::process::Command::new(&binary);
        crate::apps::relay_proxy_env(&mut cmd, port);
        let (lang, region) = crate::geo::locale_of(&exit.country);
        cmd.env("TZ", &exit.timezone).env("LANG", format!("{lang}_{region}.UTF-8"))
            .env("BROWSER", home.join(".antidex/bin/open-url"))
            .env("ANTIDEX_PROFILE", profile_id)
            .env("PATH", std::env::join_paths(path_dirs(&home)).map_err(crate::e)?)
            .args(proxy_flags(port))
            .current_dir(&home);
        // the sandbox must start before the program goes in (the same check as the Terminal start)
        let wrap = |c: std::process::Command| {
            if needs_gui_loopback_ipc(tool) {
                crate::macos::relay_only_gui_ipc(c, port)
            } else {
                crate::macos::relay_only(c, port)
            }
        };
        let check = wrap(std::process::Command::new("/usr/bin/true")).output().map_err(crate::e)?;
        if !check.status.success() {
            return Err("macOS не удалось включить строгий режим.".into());
        }
        let started = std::time::Instant::now();
        let mut child = wrap(cmd)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|err| {
                let (code, message) = crate::diagnostics::spawn_error(&err, started);
                crate::LaunchError::Network { message: message.into(), profile_id: profile_id.into(), code }
            })?;
        crate::record(crate::Stage::Spawn, started, None, crate::Transport::Local);
        loopback::track(child.id(), profile_id, port);
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        let warning = is_ag && !patch.as_ref().is_some_and(|s| s.ok > 0 && s.failed == 0);
        let patch_note = progress.finish(patch);
        let login_hint = if is_ag {
            "Вход в Google откроется в браузере Antidex."
        } else {
            "Ссылки входа откроются в браузере Antidex."
        };
        Ok(Outcome {
            started: true,
            warning,
            needs_restart: false,
            message: match patch_note {
                Some(note) if warning => format!("{name} открыт с предупреждением. {note}"),
                Some(note) => format!("{name} открыт через прокси профиля. {login_hint} Обход: {note}."),
                None => format!("{name} открыт через прокси профиля. {login_hint}"),
            },
        })
    }
}

/// A `--launch` from the Dock launcher, or one the running copy was sent by the single-instance plugin: the same strict
/// start as the button. The window comes up only when the program did not start (a question, an error); the result
/// goes to the page as `gui-launch`.
pub fn start_from_args(handle: tauri::AppHandle, req: LaunchRequest) {
    tauri::async_runtime::spawn(async move {
        use tauri::{Emitter, Manager};
        let app = handle.state::<crate::App>();
        let profile = req.profile.clone().or_else(|| app.list.lock().unwrap().first().map(|p| p.id.clone()));
        let result = match profile {
            Some(id) => strict_launch(&handle, &app, &id, &req.tool, false).await.map_err(|err| crate::launch_error_text(&err)),
            None => Err("Сначала создай профиль в Antidex.".to_string()),
        };
        let outcome = match result {
            Ok(outcome) if outcome.started => {
                if outcome.warning { crate::notify(&handle, "Antidex", &outcome.message); }
                return;
            }
            Ok(outcome) => outcome,
            Err(message) => Outcome { started: false, warning: false, needs_restart: false, message },
        };
        crate::show_main(&handle);
        let _ = handle.emit("gui-launch", outcome);
    });
}

#[cfg(target_os = "macos")]
fn status_of(home: &Path, tool: &str) -> crate::R<Status> {
    let (name, bundle) = program_in(home, tool)?;
    let ps = loopback::snapshot();
    let tracked = loopback::tracked();
    let open_without_proxy = main_binary(&bundle).is_some_and(|b| !running_outside(&ps, &b, &tracked).is_empty())
        || staged_bundle_path(home, &bundle)
            .filter(|p| p.is_dir())
            .and_then(|p| main_binary(&p))
            .is_some_and(|b| !running_outside(&ps, &b, &tracked).is_empty());
    let launcher = home.join("Applications").join(format!("{}.app", launcher_name(&name)));
    let (launcher_made, dock_here) = (launcher.is_dir(), dock::swapped_for(home, &launcher));
    Ok(Status {
        open_without_proxy,
        dock: dock_here,
        launcher: launcher_made,
        restorable: dock_here,
        line: status_line(open_without_proxy, dock_here, launcher_made),
    })
}

/// What the program row shows: open without the proxy, the Dock icon, the launcher.
#[tauri::command]
pub async fn gui_status(tool: String) -> crate::R<Status> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = tool;
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let home = home()?;
        tokio::task::spawn_blocking(move || status_of(&home, &tool)).await.map_err(crate::e)?
    }
}

/// «Запустить через прокси».
#[tauri::command]
pub async fn gui_strict_launch(handle: tauri::AppHandle, app: tauri::State<'_, crate::App>, id: String, tool: String, restart: bool) -> Result<Outcome, crate::LaunchError> {
    strict_launch(&handle, &app, &id, &tool, restart).await
}

/// «Иконка в Dock», first step: the launcher is made in ~/Applications. Nothing in the Dock changes yet.
#[tauri::command]
pub async fn gui_dock_prepare(id: String, tool: String) -> crate::R<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (id, tool);
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let home = home()?;
        tokio::task::spawn_blocking(move || -> crate::R<String> {
            let (name, bundle) = program_in(&home, &tool)?;
            let launcher = build_launcher(&home, &name, &bundle, &tool, Some(&id))?;
            Ok(launcher.file_name().unwrap_or_default().to_string_lossy().trim_end_matches(".app").to_string())
        }).await.map_err(crate::e)?
    }
}

/// «Иконка в Dock», second step (after the person confirmed): the program's tile goes, the launcher's comes in.
#[tauri::command]
pub async fn gui_dock_swap(id: String, tool: String) -> crate::R<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (id, tool);
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let home = home()?;
        tokio::task::spawn_blocking(move || -> crate::R<String> {
            let (name, bundle) = program_in(&home, &tool)?;
            let launcher = build_launcher(&home, &name, &bundle, &tool, Some(&id))?;
            dock::swap(&home, &bundle, &launcher, &launcher_name(&name))?;
            Ok(format!("{name} открывается из Dock через Antidex. Обычная иконка убрана."))
        }).await.map_err(crate::e)?
    }
}

/// Restore just this app in the current Dock.
#[tauri::command]
pub async fn gui_dock_restore(tool: String) -> crate::R<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = tool;
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let home = home()?;
        tokio::task::spawn_blocking(move || -> crate::R<String> {
            let (name, _) = program_in(&home, &tool)?;
            let launcher = home.join("Applications").join(format!("{}.app", launcher_name(&name)));
            dock::restore(&home, &launcher)?;
            Ok(format!("Значок {name} в Dock восстановлен."))
        }).await.map_err(crate::e)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn the_launch_request_is_read_from_the_command_line() {
        assert_eq!(parse_launch(&args("anon-client --launch code-antigravity --profile 7f3a-x")),
            Some(LaunchRequest { tool: "code-antigravity".into(), profile: Some("7f3a-x".into()) }));
        assert_eq!(parse_launch(&args("anon-client --launch code-cursor")),
            Some(LaunchRequest { tool: "code-cursor".into(), profile: None }));
        assert_eq!(parse_launch(&args("anon-client --hidden")), None);
        assert_eq!(parse_launch(&args("anon-client --launch")), None, "a missing value");
        assert_eq!(parse_launch(&args("anon-client --launch --profile x")), None, "a flag is not a tool");
        assert_eq!(parse_launch(&args("anon-client --launch ../../etc")), None);
    }

    #[test]
    fn the_launcher_names_its_program_and_its_bundle_id() {
        assert_eq!(launcher_name("Antigravity"), "Antigravity (Antidex)");
        assert_eq!(launcher_bundle_id("code-antigravity"), "app.antidex.launch.code-antigravity");
    }

    #[test]
    fn the_info_plist_has_the_keys_the_launcher_needs() {
        let plist = launcher_info_plist("Antigravity & Co (Antidex)", "app.antidex.launch.code-antigravity", true);
        assert!(plist.contains("<key>CFBundleExecutable</key>\n\t<string>launch</string>"));
        assert!(plist.contains("<key>CFBundleIdentifier</key>\n\t<string>app.antidex.launch.code-antigravity</string>"));
        assert!(plist.contains("<string>Antigravity &amp; Co (Antidex)</string>"), "the name is escaped");
        assert!(plist.contains("<key>CFBundleIconFile</key>\n\t<string>AppIcon</string>"));
        assert!(!launcher_info_plist("A", "b", false).contains("CFBundleIconFile"));
        assert!(!plist.contains("LSUIElement"), "the launcher shows in the Dock");
        assert!(plist.trim_end().ends_with("</plist>"));
    }

    #[test]
    fn the_launcher_script_execs_the_antidex_binary_with_the_request() {
        let script = launcher_script(Path::new("/Applications/Antidex.app/Contents/MacOS/anon-client"), "code-antigravity", Some("p-1"));
        assert_eq!(script.lines().last(), Some("exec '/Applications/Antidex.app/Contents/MacOS/anon-client' --launch 'code-antigravity' --profile 'p-1'"));
        assert!(script.starts_with("#!/bin/sh\n"));
        let no_profile = launcher_script(Path::new("/A b/it's/anon-client"), "code-cursor", None);
        assert_eq!(no_profile.lines().last(), Some("exec '/A b/it'\\''s/anon-client' --launch 'code-cursor'"));
    }

    #[test]
    fn the_quit_script_escapes_the_name() {
        assert_eq!(quit_script("Antigravity"), "quit app \"Antigravity\"");
        assert_eq!(quit_script("A \"B\" \\ C"), "quit app \"A \\\"B\\\" \\\\ C\"");
    }

    #[test]
    fn only_processes_of_the_binary_outside_the_tree_count_as_open_without_proxy() {
        let ps = "\
  100     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity
  110   100 /Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper
  200   100 /Applications/Antigravity.app/Contents/MacOS/Antigravity --type=renderer
  300   200 /Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm
  400     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity-other
  500     1 /Applications/Other.app/Contents/MacOS/Antigravity
  600     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity
";
        let binary = Path::new("/Applications/Antigravity.app/Contents/MacOS/Antigravity");
        // the started program (100) and its renderer (200) are ours; a copy started by hand (600) is not
        assert_eq!(running_outside(ps, binary, &[100]), vec![600]);
        assert_eq!(running_outside(ps, binary, &[200]), vec![100, 600], "a child alone is not its parent's tree");
        assert_eq!(running_outside(ps, binary, &[]), vec![100, 200, 600], "nothing tracked: every copy is outside");
        assert!(running_outside("", binary, &[]).is_empty());
    }

    #[test]
    fn the_flags_send_the_program_through_the_relay_only() {
        let flags = proxy_flags(53001);
        assert_eq!(flags[0], "--proxy-server=http://127.0.0.1:53001");
        assert!(flags[1].starts_with("--proxy-bypass-list=") && flags[1].contains("<local>") && flags[1].contains("[::1]"));
        assert_eq!(flags[2], "--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        assert_eq!(flags[3], "--no-sandbox");
        assert_eq!(flags[4], "--disable-gpu-sandbox");
    }

    #[test]
    fn the_shim_folder_leads_the_program_path_and_is_not_the_users_bin() {
        let dirs = path_dirs(Path::new("/Users/ana"));
        assert_eq!(dirs[0], Path::new("/Users/ana/.antidex/gui-bin"));
        assert!(!dirs.contains(&PathBuf::from("/Users/ana/.antidex/bin")), "the person's shell PATH never gets the shim");
        assert!(dirs.contains(&PathBuf::from("/usr/bin")));
    }

    #[test]
    fn the_status_line_says_one_thing_in_priority_order() {
        assert!(status_line(true, true, true).starts_with("Открыт без прокси"));
        assert!(status_line(false, true, true).starts_with("Иконка в Dock"));
        assert!(status_line(false, false, true).starts_with("Иконка Antidex готова"));
        assert!(status_line(false, false, false).starts_with("Запускается только через прокси"));
    }

    #[test]
    fn the_launcher_is_signed_as_the_very_last_step() {
        let bundle = Path::new("/Users/ana/Applications/Antigravity (Antidex).app");
        let icon = Path::new("/Applications/Antigravity.app/Contents/Resources/electron.icns");
        let plan = launcher_plan(Path::new("/Applications/Antidex.app/Contents/MacOS/anon-client"), bundle, "Antigravity",
            "code-antigravity", Some("p-1"), Some(icon));
        assert_eq!(plan.last(), Some(&Step::Sign { args: vec!["--force".into(), "--deep".into(), "-s".into(), "-".into(),
            "/Users/ana/Applications/Antigravity (Antidex).app".into()] }));
        assert_eq!(plan.iter().filter(|step| matches!(step, Step::Sign { .. })).count(), 1, "one signature, at the end");
        // every file is written or copied before the signature
        let files = plan.iter().filter(|step| matches!(step, Step::Write { .. } | Step::Copy { .. })).count();
        assert_eq!(files, 3, "plist, executable and icon");
        let sign_at = plan.len() - 1;
        assert!(plan[..sign_at].iter().all(|step| !matches!(step, Step::Sign { .. })));
    }

    #[test]
    fn the_launcher_plan_writes_the_executable_and_the_plist_in_place() {
        let bundle = Path::new("/U/Applications/A (Antidex).app");
        let plan = launcher_plan(Path::new("/A/anon-client"), bundle, "A", "code-a", None, None);
        assert!(!plan.iter().any(|step| matches!(step, Step::Copy { .. })), "no icon, no copy");
        let writes: Vec<(&Path, u32)> = plan.iter().filter_map(|step| match step {
            Step::Write { path, mode, .. } => Some((path.as_path(), *mode)),
            _ => None,
        }).collect();
        let (plist_path, script_path) = (bundle.join("Contents/Info.plist"), bundle.join("Contents/MacOS/launch"));
        assert_eq!(writes, vec![(plist_path.as_path(), 0o644), (script_path.as_path(), 0o755)]);
        let plist = plan.iter().find_map(|step| match step {
            Step::Write { path, text, .. } if path.ends_with("Info.plist") => Some(text.clone()),
            _ => None,
        }).unwrap();
        assert!(!plist.contains("CFBundleIconFile"), "without an icon the plist says nothing about one");
    }

    #[test]
    fn staged_bundle_lives_under_antidex_apps_with_same_bundle_name() {
        let staged = staged_bundle_path(Path::new("/Users/ars"), Path::new("/Applications/Antigravity.app")).unwrap();
        assert_eq!(staged, PathBuf::from("/Users/ars").join(".antidex").join("apps").join("Antigravity.app"));
    }

    #[test]
    fn running_conflict_distinguishes_same_profile_other_profile_and_outside_proxy() {
        let ps = "\
  100     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity
  200   100 /Applications/Antigravity.app/Contents/MacOS/Antigravity --type=renderer
";
        let binary = Path::new("/Applications/Antigravity.app/Contents/MacOS/Antigravity");
        let launches = vec![loopback::TrackedLaunch {
            pid: 100,
            started: (1, 2),
            profile: "prof-a".into(),
            relay: 51001,
        }];
        // Same profile and relay -> no conflict.
        assert_eq!(running_conflict(ps, binary, &launches, "prof-a", 51001), RunningConflict::None);
        // Switched to profile B -> must detect conflict and require explicit restart!
        assert_eq!(
            running_conflict(ps, binary, &launches, "prof-b", 52002),
            RunningConflict::OtherProfile {
                pids: vec![100, 200],
                profiles: vec!["prof-a".into()],
            }
        );
        // Same profile but relay port changed -> also requires restart.
        assert_eq!(
            running_conflict(ps, binary, &launches, "prof-a", 52002),
            RunningConflict::OtherProfile {
                pids: vec![100, 200],
                profiles: vec!["prof-a".into()],
            }
        );
        // An additional copy started outside Antidex takes precedence as OutsideProxy.
        let ps_with_outside = format!("{ps}  600     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity\n");
        assert_eq!(
            running_conflict(&ps_with_outside, binary, &launches, "prof-b", 52002),
            RunningConflict::OutsideProxy(vec![600])
        );
    }

    #[test]
    fn desktop_clients_stay_strict_single_port_while_ides_allow_ephemeral_loopback_ipc() {
        for strict in ["code-claude", "code-codex", "code-chatgpt", "app-chatgpt"] {
            assert!(!needs_gui_loopback_ipc(strict), "{strict} should stay strict single-port");
        }
        for ide in ["code-antigravity", "code-cursor", "code-vscode", "code-windsurf", "code-t3code", "code-opencode", "app-cockpit"] {
            assert!(needs_gui_loopback_ipc(ide), "{ide} needs ephemeral loopback IPC for helper/language servers");
        }
    }
}

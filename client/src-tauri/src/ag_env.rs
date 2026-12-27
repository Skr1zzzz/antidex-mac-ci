//! The user-wide `AG_LS_PROXY` variable: who owns it, whether it is still alive, and when it goes.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/stale_env.rs` + `src/endpoint.rs` (the report that started it,
//! field report of 2026-11-08: `proxyconnect tcp: dial tcp 127.0.0.1:53129 … actively refused`).
//!
//! **Why a user variable at all.** The eligibility patch also renames the language server's proxy
//! literal `https_proxy` → `AG_LS_PROXY`, so the patched server takes its route from a name nothing
//! else on the machine reads. `apps::relay_proxy_env` sets it for programs *Antidex* starts. But the
//! person also starts Antigravity from the desktop shortcut and the tray, outside Antidex — that
//! process inherits whatever the Explorer has, so the variable has to exist there too.
//!
//! **Why it needs an owner.** A variable left behind after the relay is gone is worse than no variable
//! at all: the patched server reads it first (`getEnvAny` consults the lower-case name first), fails on
//! a closed port and never falls back to `HTTPS_PROXY`. That is exactly the "обход перестал работать"
//! report. So this module writes the variable only while a listener answers on that port, remembers
//! the value it wrote, and removes it again on exit.
//!
//! **What it never does.** It does not touch `HTTPS_PROXY` (git, npm, shells keep their route) and it
//! does not overwrite a value that is not ours. Windows only: on macOS the variable lives in the
//! launchd/shell profile, a different mechanism with a different restart story.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The variable the patched language server reads its route from (`AG_LS_PROXY`).
#[cfg(any(windows, test))]
pub const VAR: &str = "AG_LS_PROXY";

/// Our record of the value we wrote, inside the app data dir. A crash leaves it and the next start
/// can tell "ours, still alive" from "someone else's, dead".
pub const RECORD: &str = "ag-proxy";

/// Serialises the registry writers: publish, withdraw and restore run from several threads.
static GUARD: Mutex<()> = Mutex::new(());

fn record_path(root: &Path) -> PathBuf {
    root.join(RECORD)
}

/// The URL a language server should dial for a given relay port.
pub fn url_for(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// A value this module wrote: `http://127.0.0.1:<port>`.
fn parse_ours(value: &str) -> Option<u16> {
    value.trim().strip_prefix("http://127.0.0.1:")?.parse().ok()
}

/// `host:port` of any proxy URL, ours or not (`http://10.0.0.1:8080` → `("10.0.0.1", 8080)`).
///
/// Strips optional `userinfo@` credentials and IPv6 brackets, and resolves default HTTP (80)
/// and HTTPS (443) ports when omitted.
fn endpoint_of(value: &str) -> Option<(String, u16)> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, tail)) => (Some(scheme.to_ascii_lowercase()), tail),
        None => (None, raw),
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let (host, port_str) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']')?;
        let port = match tail {
            "" => None,
            _ => Some(tail.strip_prefix(':')?),
        };
        (h, port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        (h, Some(p))
    } else {
        (hostport, None)
    };
    if host.is_empty() {
        return None;
    }
    let port = match port_str {
        Some(p) => {
            let parsed = p.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        }
        None => match scheme.as_deref() {
            Some("http") => 80,
            Some("https") => 443,
            _ => return None,
        },
    };
    Some((host.to_string(), port))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeState {
    Reachable,
    Unreachable,
    Unknown,
}

/// Distinguishes a confirmed unreachable endpoint from a parse or DNS resolution failure.
fn probe_endpoint(value: &str) -> ProbeState {
    use std::net::ToSocketAddrs;
    let Some((host, port)) = endpoint_of(value) else {
        return ProbeState::Unknown;
    };
    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
        return ProbeState::Unknown;
    };
    let addrs: Vec<_> = addrs.collect();
    if addrs.is_empty() {
        return ProbeState::Unknown;
    }
    if addrs.into_iter().any(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
    }) {
        ProbeState::Reachable
    } else {
        ProbeState::Unreachable
    }
}

/// Whether anything answers on a value's endpoint, whatever its shape (IP or hostname).
fn reachable(value: &str) -> bool {
    probe_endpoint(value) == ProbeState::Reachable
}

/// Reachability alone is useful for diagnostics, but does not prove relay ownership.
pub fn is_alive(value: &str) -> bool {
    reachable(value)
}

fn current_relay(port: u16) -> bool {
    // The live relay registry excludes unrelated listeners even in this process.
    // Check ownership after the connect too, in case the listener changed hands.
    if port == 0 || !crate::server_connection::own_ports().contains(&port) {
        return false;
    }
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(_probe) = std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(300)) else {
        return false;
    };
    crate::loopback::loopback_allowed(port, &|pid| pid == std::process::id())
        && crate::server_connection::own_ports().contains(&port)
}

#[cfg(windows)]
fn user_value_in(key: &str) -> Option<String> {
    let out = crate::ag::fs::hidden_command("reg")
        .args(["query", key, "/v", VAR])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // `    AG_LS_PROXY    REG_SZ    http://127.0.0.1:1234`
    text.lines()
        .find(|line| line.trim_start().starts_with(VAR))
        .and_then(|line| line.split_once("REG_SZ"))
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// What the user environment holds right now, if anything.
pub fn user_value() -> Option<String> {
    #[cfg(windows)]
    {
        user_value_in(r"HKCU\Environment")
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn write_user_in(key: &str, value: Option<&str>, notify: bool) -> Result<(), String> {
    let out = match value {
        Some(value) => crate::ag::fs::hidden_command("reg")
            .args(["add", key, "/v", VAR, "/t", "REG_SZ", "/d", value, "/f"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output(),
        None => crate::ag::fs::hidden_command("reg")
            .args(["delete", key, "/v", VAR, "/f"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output(),
    }
    .map_err(|e| format!("{VAR}: {e}"))?;
    // A delete of an absent value is fine; a failed add is not.
    if !out.status.success() && value.is_some() {
        return Err(format!("{VAR}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    #[cfg(not(test))]
    if notify {
        broadcast();
    }
    #[cfg(test)]
    let _ = notify;
    Ok(())
}

#[cfg(all(windows, not(test)))]
fn write_user(value: Option<&str>) -> Result<(), String> {
    write_user_in(r"HKCU\Environment", value, true)
}

/// Tells the already-running Explorer (and everything started from it) to re-read its environment.
///
/// `reg add` alone reaches only processes started afterwards, and the desktop shortcut is started by
/// the Explorer: without this the variable is written and nobody ever sees it.
#[cfg(all(windows, not(test)))]
fn broadcast() {
    use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageTimeoutW;
    const HWND_BROADCAST: isize = 0xffff;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    let name: Vec<u16> = "Environment\u{0}".encode_utf16().collect();
    let mut result = 0usize;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST as *mut core::ffi::c_void,
            WM_SETTINGCHANGE,
            0,
            name.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            2000,
            &mut result,
        );
    }
}

#[cfg(all(not(windows), not(test)))]
fn write_user(_value: Option<&str>) -> Result<(), String> {
    Ok(())
}

// Unit tests must never replace or delete the user's actual proxy setting.
#[cfg(test)]
fn write_user(_value: Option<&str>) -> Result<(), String> {
    Err("registry unavailable in tests".into())
}

fn read_record(root: &Path) -> Option<String> {
    std::fs::read_to_string(record_path(root))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn write_record_atomic(root: &Path, url: &str) -> Result<(), String> {
    use std::io::Write;
    std::fs::create_dir_all(root).map_err(|e| format!("{RECORD}: {e}"))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".ag-proxy-")
        .tempfile_in(root)
        .map_err(|e| format!("{RECORD}: {e}"))?;
    tmp.write_all(url.as_bytes()).map_err(|e| format!("{RECORD}: {e}"))?;
    tmp.as_file().sync_all().map_err(|e| format!("{RECORD}: {e}"))?;
    tmp.persist(record_path(root)).map_err(|e| format!("{RECORD}: {}", e.error))?;
    Ok(())
}

fn publish_with(
    root: &Path,
    port: u16,
    verify_relay: impl FnOnce(u16) -> bool,
    read_env: impl FnOnce() -> Option<String>,
    mut write_env: impl FnMut(Option<&str>) -> Result<(), String>,
) -> Result<(), String> {
    if !verify_relay(port) {
        return Err("Не удалось подтвердить ретранслятор Antidex.".into());
    }
    let prev_record = read_record(root);
    let current = read_env().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(cur) = current.as_deref() {
        if prev_record.as_deref() != Some(cur) {
            // Foreign AG_LS_PROXY value: leave it untouched and never copy it to disk.
            if prev_record.is_some() {
                let _ = std::fs::remove_file(record_path(root));
            }
            return Ok(());
        }
    }
    let url = url_for(port);
    // Write owner record atomically BEFORE modifying the environment variable so an env var
    // can never be left behind without an owner record on disk.
    write_record_atomic(root, &url)?;
    if let Err(err) = write_env(Some(&url)) {
        if let Some(prev) = current.as_deref() {
            // Preserve previous Antidex ownership record when replacing an existing owned value failed.
            let _ = write_record_atomic(root, prev);
        }
        return Err(err);
    }
    Ok(())
}

/// Check here too: the command-line patch path can pass a port read from disk.
pub fn publish(root: &Path, port: u16) -> Result<(), String> {
    let _guard = GUARD.lock().unwrap_or_else(|e| e.into_inner());
    publish_with(root, port, current_relay, user_value, write_user)
}

fn withdraw_with(
    root: &Path,
    read_env: impl FnOnce() -> Option<String>,
    mut write_env: impl FnMut(Option<&str>) -> Result<(), String>,
) -> Option<u16> {
    let Some(ours) = read_record(root) else {
        return None;
    };
    let current = read_env().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if current.as_deref() == Some(ours.as_str()) {
        if write_env(None).is_err() {
            // Keep our owner record so a future withdraw or restore can retry cleanup.
            return None;
        }
        let _ = std::fs::remove_file(record_path(root));
        return parse_ours(&ours).filter(|&p| ours == url_for(p));
    }
    let _ = std::fs::remove_file(record_path(root));
    None
}

/// Takes the variable back if — and only if — it still holds what we wrote, returning the
/// withdrawn Antidex relay port when an owned route was removed. Someone else's value
/// (another unlocker, a hand edit) is left alone.
pub fn withdraw_and_remember(root: &Path) -> Option<u16> {
    let _guard = GUARD.lock().unwrap_or_else(|e| e.into_inner());
    withdraw_with(root, user_value, write_user)
}

/// Takes the variable back if — and only if — it still holds what we wrote. Someone else's value
/// (another unlocker, a hand edit) is left alone.
pub fn withdraw(root: &Path) {
    let _ = withdraw_and_remember(root);
}

fn restore_with(
    root: &Path,
    read_env: impl FnOnce() -> Option<String>,
    write_env: impl FnOnce(Option<&str>) -> Result<(), String>,
) {
    let Some(record) = read_record(root) else {
        // Without an Antidex owner record, ownership is unproven: never delete a user/foreign
        // AG_LS_PROXY setting (including HTTP/HTTPS URLs without an explicit port).
        return;
    };
    let current = read_env();
    restore_saved(root, &record, current.as_deref(), write_env);
}

/// Only restore a port already reclaimed by this instance's relay.
pub fn restore(root: &Path) {
    let _guard = GUARD.lock().unwrap_or_else(|e| e.into_inner());
    restore_with(root, user_value, write_user);
}

fn restore_saved(
    root: &Path, record: &str, current: Option<&str>,
    write: impl FnOnce(Option<&str>) -> Result<(), String>,
) {
    let unchanged = current.map(str::trim) == Some(record);
    if current.is_none() || unchanged {
        if let Some(port) = parse_ours(record).filter(|&p| record == url_for(p)) {
            if current_relay(port) {
                let _ = write(Some(record));
                return;
            }
            if unchanged && write(None).is_err() {
                // Retry cleanup next time instead of mistaking this for a foreign value.
                return;
            }
        }
    }
    let _ = std::fs::remove_file(record_path(root));
}

/// Proxy variables of one running Antigravity process, read from its own environment block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessRoute {
    pub ag_ls_proxy: Option<String>,
    pub https_proxy: Option<String>,
}

/// Value of `name` in a Windows environment block (`NAME=VALUE\0…\0\0`, UTF-16).
/// Names compare case-insensitively, as Windows does; a prefix is not a match.
#[cfg(any(windows, test))]
pub fn block_var_value(block: &[u16], name: &str) -> Option<String> {
    let want: Vec<u16> = name.encode_utf16().chain([u16::from(b'=')]).collect();
    block
        .split(|&c| c == 0)
        .take_while(|entry| !entry.is_empty())
        .find_map(|entry| {
            (entry.len() >= want.len()
                && entry[..want.len()]
                    .iter()
                    .zip(&want)
                    .all(|(&a, &b)| fold(a) == fold(b)))
                .then(|| String::from_utf16_lossy(&entry[want.len()..]))
        })
}

#[cfg(any(windows, test))]
fn fold(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) {
        c - 32
    } else {
        c
    }
}

/// What the running Antigravity processes carry, read from each process's environment block
/// (the same source AI Unlocker 2.41.1 `stale_env.rs` uses). Empty off Windows.
#[cfg(windows)]
pub fn process_routes() -> Vec<ProcessRoute> {
    let mut out = Vec::new();
    for (pid, exe) in crate::connect::sys::exes() {
        let name = Path::new(&exe).file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.eq_ignore_ascii_case("Antigravity.exe")
            && !name.eq_ignore_ascii_case("Antigravity IDE.exe")
        {
            continue;
        }
        let Some(block) = win_block::environment_of(pid) else { continue };
        out.push(ProcessRoute {
            ag_ls_proxy: block_var_value(&block, VAR).filter(|v| !v.trim().is_empty()),
            https_proxy: block_var_value(&block, LEGACY_HTTPS).filter(|v| !v.trim().is_empty()),
        });
    }
    out
}

#[cfg(not(windows))]
pub fn process_routes() -> Vec<ProcessRoute> {
    Vec::new()
}

#[cfg(any(windows, test))]
const LEGACY_HTTPS: &str = "HTTPS_PROXY";

/// One line for the bypass card: is the route alive, dead, or not ours to judge.
///
/// The machine-wide registry value decides when it is set. When it is not, the card must not
/// claim "AG_LS_PROXY не задана" while the running Antigravity was started by a launcher that
/// injects the variable into its own process (the desktop shortcut / a custom VBS): that process
/// already carries the route, and the language server it starts inherits it. The registry holds
/// only what future launches will see, so the running processes are the second source of truth.
#[derive(serde::Serialize)]
pub struct EnvState {
    /// `alive`, `dead`, `absent` or `foreign`.
    pub state: &'static str,
    pub detail: String,
}

fn distinct<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for value in values.map(str::trim).filter(|v| !v.is_empty()) {
        if !out.iter().any(|seen| seen.eq_ignore_ascii_case(value)) {
            out.push(value);
        }
    }
    out
}

/// Only reconstruct our own loopback URL for display. Other values may include
/// credentials, tokens in paths or queries, or malformed userinfo.
fn display_route(value: &str) -> String {
    parse_ours(value).map(url_for).unwrap_or_else(|| "адрес скрыт".into())
}

#[cfg(test)]
pub(crate) fn classify(
    registry: Option<&str>,
    processes: &[ProcessRoute],
    alive: &dyn Fn(&str) -> bool,
) -> EnvState {
    classify_probe(registry, processes, &|v| {
        if alive(v) { ProbeState::Reachable } else { ProbeState::Unreachable }
    })
}

fn classify_probe(
    registry: Option<&str>,
    processes: &[ProcessRoute],
    probe: &dyn Fn(&str) -> ProbeState,
) -> EnvState {
    if let Some(value) = registry.map(str::trim).filter(|v| !v.is_empty()) {
        let state = probe(value);
        let Some(port) = parse_ours(value) else {
            return match state {
                ProbeState::Reachable => EnvState {
                    state: "foreign",
                    detail: "AG_LS_PROXY задан извне и отвечает.".into(),
                },
                ProbeState::Unknown => EnvState {
                    state: "foreign",
                    detail: "AG_LS_PROXY задан извне.".into(),
                },
                ProbeState::Unreachable => EnvState {
                    state: "dead",
                    detail: "AG_LS_PROXY задан извне, порт закрыт — Antigravity останется без сети. Убери переменную или запусти Antigravity из Antidex.".into(),
                },
            };
        };
        let value = url_for(port);
        return if state == ProbeState::Reachable {
            EnvState { state: "alive", detail: format!("Маршрут для Antigravity: {value}") }
        } else {
            EnvState {
                state: "dead",
                detail: format!(
                    "AG_LS_PROXY указывает на закрытый порт ({value}) — Antigravity останется без сети. Запусти Antigravity из Antidex или сбрось переменную."
                ),
            }
        };
    }

    // No machine-wide value: what the running Antigravity processes actually carry decides.
    let ag = distinct(processes.iter().filter_map(|p| p.ag_ls_proxy.as_deref()));
    if let Some(value) = ag.iter().copied().find(|value| probe(value) == ProbeState::Reachable) {
        let value = display_route(value);
        return EnvState {
            state: "alive",
            detail: format!("AG_LS_PROXY задан запущенной Antigravity (лаунчер): {value}"),
        };
    }
    if let Some(value) = ag.first().copied() {
        let value = display_route(value);
        return EnvState {
            state: "dead",
            detail: format!(
                "AG_LS_PROXY у запущенной Antigravity указывает на закрытый порт ({value}) — она останется без сети. Перезапусти Antigravity через Antidex или свой лаунчер."
            ),
        };
    }
    let https = distinct(processes.iter().filter_map(|p| p.https_proxy.as_deref()));
    if let Some(value) = https.iter().copied().find(|value| probe(value) == ProbeState::Reachable) {
        let value = display_route(value);
        return EnvState {
            state: "alive",
            detail: format!("AG_LS_PROXY не задана; запущенная Antigravity использует HTTPS_PROXY: {value}"),
        };
    }
    if let Some(value) = https.first().copied() {
        let value = display_route(value);
        return EnvState {
            state: "dead",
            detail: format!(
                "AG_LS_PROXY не задана, а HTTPS_PROXY у запущенной Antigravity указывает на закрытый порт ({value}) — она останется без сети."
            ),
        };
    }
    EnvState {
        state: "absent",
        detail: "AG_LS_PROXY не задана: Antigravity вне Antidex возьмёт маршрут из HTTPS_PROXY (если он задан) или пойдёт напрямую.".into(),
    }
}

pub fn check() -> EnvState {
    let registry = user_value();
    let processes = process_routes();
    classify_probe(registry.as_deref(), &processes, &probe_endpoint)
}

#[cfg(windows)]
mod win_block {
    //! Reading another process's environment block (x64 PEB layout), as upstream
    //! AI Unlocker 2.41.1 `stale_env.rs` does. 32-bit processes are skipped: Antigravity is 64-bit.
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: isize,
        peb: usize,
        affinity: usize,
        base_priority: isize,
        pid: usize,
        parent: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn ReadProcessMemory(
            process: Handle,
            base: *const c_void,
            buf: *mut c_void,
            size: usize,
            read: *mut usize,
        ) -> i32;
        fn IsWow64Process(process: Handle, wow: *mut i32) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x10;
    // x64 layouts: PEB.ProcessParameters, and in RTL_USER_PROCESS_PARAMETERS the Environment
    // pointer and EnvironmentSize (exists since Windows 8).
    const PEB_PARAMS: usize = 0x20;
    const PARAMS_ENV: usize = 0x80;
    const PARAMS_ENV_SIZE: usize = 0x3F0;
    const MAX_ENV: usize = 1 << 20;

    struct Owned(Handle);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn read(process: Handle, at: usize, buf: &mut [u8]) -> bool {
        let mut got = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                process,
                at as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                &mut got,
            )
        };
        ok != 0 && got == buf.len()
    }

    fn read_usize(process: Handle, at: usize) -> Option<usize> {
        let mut b = [0u8; 8];
        read(process, at, &mut b).then(|| usize::from_le_bytes(b))
    }

    /// The process's UTF-16 environment block, or `None` when it cannot be opened/read or is 32-bit.
    pub fn environment_of(pid: u32) -> Option<Vec<u16>> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if h.is_null() {
            return None;
        }
        let h = Owned(h);
        let mut wow = 0i32;
        if unsafe { IsWow64Process(h.0, &mut wow) } == 0 || wow != 0 {
            return None;
        }
        let mut pbi: ProcessBasicInformation = unsafe { std::mem::zeroed() };
        let mut ret = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                0,
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret,
            )
        };
        if status < 0 || pbi.peb == 0 {
            return None;
        }
        let params = read_usize(h.0, pbi.peb + PEB_PARAMS)?;
        let env = read_usize(h.0, params + PARAMS_ENV)?;
        let size = read_usize(h.0, params + PARAMS_ENV_SIZE)?;
        if env == 0 || size == 0 || size > MAX_ENV {
            return None;
        }
        let mut bytes = vec![0u8; size];
        if !read(h.0, env, &mut bytes) {
            return None;
        }
        Some(bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_urls_of_our_shape_are_ours() {
        assert_eq!(parse_ours("http://127.0.0.1:53129"), Some(53129));
        assert_eq!(parse_ours(" http://127.0.0.1:49506 "), Some(49506));
        assert_eq!(parse_ours("http://10.0.0.1:53129"), None);
        assert_eq!(parse_ours("https://127.0.0.1:53129"), None);
        assert_eq!(parse_ours(""), None);
    }

    #[test]
    fn a_closed_port_is_not_alive() {
        // Bind, learn the port, drop the listener: nothing answers afterwards.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_alive(&url_for(port)));
        drop(listener);
        assert!(!is_alive(&url_for(port)));
    }

    /// A foreign value is a route too: the patched server dials it first. Parsing must not depend on
    /// it being loopback, or a live foreign route was deleted at start-up (I9).
    #[test]
    fn foreign_endpoints_are_parsed_and_probed() {
        assert_eq!(endpoint_of("socks5://10.0.0.1:8080/x"), Some(("10.0.0.1".to_string(), 8080)));
        assert_eq!(endpoint_of("http://127.0.0.1:53129"), Some(("127.0.0.1".to_string(), 53129)));
        assert_eq!(endpoint_of("127.0.0.1:53129"), Some(("127.0.0.1".to_string(), 53129)));
        assert_eq!(endpoint_of("  http://example.internal:8080  "), Some(("example.internal".to_string(), 8080)));
        assert_eq!(endpoint_of("http://user:pass@10.0.0.1:8080"), Some(("10.0.0.1".to_string(), 8080)));
        assert_eq!(endpoint_of("http://[::1]:8080"), Some(("::1".to_string(), 8080)));
        assert_eq!(endpoint_of("nonsense"), None);
        assert_eq!(endpoint_of("http://:8080"), None);
        assert_eq!(endpoint_of("http://10.0.0.1:notaport"), None);
        // A live foreign localhost listener with credentials must be detected as alive.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_alive(&format!("http://user:pass@localhost:{port}")));
        drop(listener);
        // A closed privileged port on localhost with credentials is not alive.
        assert!(!is_alive("http://user:pass@localhost:1"));
        // Nothing listens on a foreign closed port, so restore may drop that value.
        assert!(!is_alive("http://10.255.255.1:1"));
        // Our own shape still parses as ours.
        assert_eq!(parse_ours("http://127.0.0.1:53129"), Some(53129));
        assert_eq!(parse_ours("socks5://127.0.0.1:53129"), None);
    }

    #[test]
    fn a_reused_port_cannot_restore_or_publish_an_unrelated_listener() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let record = url_for(port);
        assert!(is_alive(&record));
        assert!(publish(dir.path(), port).is_err());
        assert!(!record_path(dir.path()).exists());
        for current in [None, Some(record.as_str()), Some("http://127.0.0.1:1")] {
            std::fs::write(record_path(dir.path()), &record).unwrap();
            let mut cleared = false;
            restore_saved(dir.path(), &record, current, |value| {
                assert!(value.is_none());
                cleared = true;
                Ok(())
            });
            assert_eq!(cleared, current == Some(record.as_str()));
            assert!(!record_path(dir.path()).exists());
        }
        std::fs::write(record_path(dir.path()), &record).unwrap();
        restore_saved(dir.path(), &record, Some(&record), |_| Err("registry locked".into()));
        assert_eq!(std::fs::read_to_string(record_path(dir.path())).unwrap(), record);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn restore_accepts_only_a_running_relay_even_after_a_failed_registry_write() {
        let dir = tempfile::tempdir().unwrap();
        let relays = crate::relay::Relays::default();
        let upstream = crate::relay::Upstream::Direct(crate::profiles::ProxyCfg {
            kind: "http".into(), host: "127.0.0.1".into(), port: 1, user: String::new(), pass: String::new(),
        });
        let port = relays.ensure("test", upstream, None).await.unwrap();
        assert!(publish(dir.path(), port).is_err()); // registry writes are disabled in tests
        let record = std::fs::read_to_string(record_path(dir.path())).unwrap();
        assert_eq!(record, url_for(port));
        let mut restored = None;
        restore_saved(dir.path(), &record, None, |value| {
            restored = value.map(str::to_owned);
            Ok(())
        });
        assert_eq!(restored.as_deref(), Some(record.as_str()));
        restore_saved(dir.path(), &record, Some("http://127.0.0.1:1"), |_| panic!("foreign value"));
        assert!(!record_path(dir.path()).exists());
        std::fs::write(record_path(dir.path()), &record).unwrap();
        relays.stop("test").await;
        restore_saved(dir.path(), &record, None, |_| panic!("stopped relay"));
        assert!(!record_path(dir.path()).exists());
    }

    fn env_block(entries: &[&str]) -> Vec<u16> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(entry.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out
    }

    #[test]
    fn finds_a_variable_in_a_process_block_in_any_case() {
        let block = env_block(&["PATH=C:\\x", "ag_ls_proxy=http://127.0.0.1:7897"]);
        assert_eq!(block_var_value(&block, VAR).as_deref(), Some("http://127.0.0.1:7897"));
        assert_eq!(block_var_value(&block, LEGACY_HTTPS), None);
        // A longer name and a value that merely looks like an assignment are not the variable.
        let block = env_block(&["AG_LS_PROXY_OLD=1", "X=AG_LS_PROXY=1"]);
        assert_eq!(block_var_value(&block, VAR), None);
        // Nothing after the terminating empty entry counts.
        let mut trailing = env_block(&["PATH=1"]);
        trailing.extend("AG_LS_PROXY=junk".encode_utf16());
        assert_eq!(block_var_value(&trailing, VAR), None);
    }

    #[test]
    fn a_launcher_injected_route_is_reported_instead_of_a_false_absent() {
        // The registry is clean, as it is when Antigravity was started by the desktop shortcut /
        // its own launcher: that process still carries AG_LS_PROXY, and its language server
        // inherits it. The card must say so rather than claim the variable is missing.
        let proc = vec![ProcessRoute {
            ag_ls_proxy: Some("http://127.0.0.1:7897".into()),
            https_proxy: Some("http://127.0.0.1:7897".into()),
        }];
        let state = classify(None, &proc, &|v| v.contains("7897"));
        assert_eq!(state.state, "alive");
        assert!(state.detail.contains("запущенной Antigravity"), "{}", state.detail);
        assert!(state.detail.contains("7897"), "{}", state.detail);

        let dead = classify(None, &proc, &|_| false);
        assert_eq!(dead.state, "dead");
        assert!(dead.detail.contains("закрытый порт"), "{}", dead.detail);
    }

    /// What the card would show on the real machine right now.
    ///
    ///     cargo test --lib prints_live_routes -- --ignored --nocapture
    #[test]
    #[ignore = "reads the real registry and process table; run with --ignored"]
    fn prints_live_routes() {
        let state = check();
        println!("AG_LS_PROXY: {} — {}", state.state, state.detail);
        assert!(!state.state.is_empty());
    }

    #[test]
    fn the_https_proxy_fallback_of_a_running_process_is_named() {
        let proc = vec![ProcessRoute {
            ag_ls_proxy: None,
            https_proxy: Some("http://127.0.0.1:7897".into()),
        }];
        let state = classify(None, &proc, &|_| true);
        assert_eq!(state.state, "alive");
        assert!(state.detail.contains("HTTPS_PROXY"), "{}", state.detail);
        assert!(state.detail.contains("7897"), "{}", state.detail);

        // Nothing running and nothing in the registry: honest wording, no promise that HTTPS_PROXY exists.
        let absent = classify(None, &[], &|_| true);
        assert_eq!(absent.state, "absent");
        assert!(absent.detail.contains("если он задан"), "{}", absent.detail);

        // The registry value still wins when it is set.
        let registry = classify(Some("http://127.0.0.1:53129"), &proc, &|value| value.contains("53129"));
        assert_eq!(registry.state, "alive");
        assert!(registry.detail.contains("Маршрут для Antigravity"), "{}", registry.detail);
    }

    #[test]
    fn default_http_and_https_ports_and_unknown_probes_are_handled() {
        assert_eq!(endpoint_of("http://proxy.corp.local"), Some(("proxy.corp.local".to_string(), 80)));
        assert_eq!(endpoint_of("https://proxy.corp.local/path"), Some(("proxy.corp.local".to_string(), 443)));
        assert_eq!(endpoint_of("http://[::1]"), Some(("::1".to_string(), 80)));
        assert_eq!(endpoint_of("https://user:pass@proxy.corp.local"), Some(("proxy.corp.local".to_string(), 443)));
        assert_eq!(endpoint_of("http://127.0.0.1:0"), None);
        assert_eq!(probe_endpoint("nonsense"), ProbeState::Unknown);
        assert_eq!(probe_endpoint("http://nonexistent.invalid"), ProbeState::Unknown);
        let foreign_unknown = classify_probe(Some("http://nonexistent.invalid"), &[], &probe_endpoint);
        assert_eq!(foreign_unknown.state, "foreign");
    }

    #[test]
    fn publish_fails_before_touching_env_when_owner_record_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let blocked_root = dir.path().join("not-a-dir");
        std::fs::write(&blocked_root, b"file").unwrap();
        let mut wrote = false;
        let res = publish_with(&blocked_root, 53129, |_| true, || None, |_| {
            wrote = true;
            Ok(())
        });
        assert!(res.is_err());
        assert!(!wrote, "env must never be modified when owner record write fails");
    }

    #[test]
    fn publish_and_withdraw_preserve_foreign_value_and_restore_preserves_unowned_urls() {
        use std::cell::RefCell;
        let dir = tempfile::tempdir().unwrap();
        let foreign = "http://corp.proxy.local".to_string();
        let env_slot = RefCell::new(Some(foreign.clone()));
        // Publish must leave a foreign value untouched and never copy it into ag-proxy.
        publish_with(dir.path(), 53129, |_| true, || env_slot.borrow().clone(), |v| {
            *env_slot.borrow_mut() = v.map(str::to_owned);
            Ok(())
        }).unwrap();
        assert_eq!(env_slot.borrow().as_deref(), Some(foreign.as_str()));
        assert!(!record_path(dir.path()).exists());
        // Withdraw must also leave the foreign value untouched.
        assert_eq!(withdraw_with(dir.path(), || env_slot.borrow().clone(), |v| {
            *env_slot.borrow_mut() = v.map(str::to_owned);
            Ok(())
        }), None);
        assert_eq!(env_slot.borrow().as_deref(), Some(foreign.as_str()));
        // Restore without an owner record must leave both http:// and https:// without ports untouched.
        for scheme_url in ["http://corp.proxy.local", "https://corp.proxy.local"] {
            let slot = RefCell::new(Some(scheme_url.to_string()));
            restore_with(dir.path(), || slot.borrow().clone(), |v| {
                *slot.borrow_mut() = v.map(str::to_owned);
                Ok(())
            });
            assert_eq!(slot.borrow().as_deref(), Some(scheme_url));
        }
    }

    #[cfg(windows)]
    #[test]
    fn isolated_registry_preserves_foreign_and_withdraws_owned_values() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let key = format!(
            r"HKCU\Software\AntidexTest\AgEnv_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = crate::ag::fs::hidden_command("reg")
                    .args(["delete", &self.0, "/f"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .output();
            }
        }
        let _cleanup = Cleanup(key.clone());
        let dir = tempfile::tempdir().unwrap();

        // 1. Foreign values (including http/https without explicit port) survive publish, withdraw, and restore.
        for foreign in ["http://corp.proxy.local", "https://corp.proxy.local", "http://10.0.0.2:8080"] {
            write_user_in(&key, Some(foreign), false).unwrap();
            publish_with(dir.path(), 53129, |_| true, || user_value_in(&key), |v| write_user_in(&key, v, false)).unwrap();
            assert_eq!(user_value_in(&key).as_deref(), Some(foreign));
            assert!(!record_path(dir.path()).exists());
            assert_eq!(withdraw_with(dir.path(), || user_value_in(&key), |v| write_user_in(&key, v, false)), None);
            assert_eq!(user_value_in(&key).as_deref(), Some(foreign));
            restore_with(dir.path(), || user_value_in(&key), |v| write_user_in(&key, v, false));
            assert_eq!(user_value_in(&key).as_deref(), Some(foreign));
        }

        // 2. Owned value publishes with owner record and withdraws cleanly.
        write_user_in(&key, None, false).unwrap();
        publish_with(dir.path(), 53129, |_| true, || user_value_in(&key), |v| write_user_in(&key, v, false)).unwrap();
        assert_eq!(user_value_in(&key).as_deref(), Some("http://127.0.0.1:53129"));
        assert_eq!(std::fs::read_to_string(record_path(dir.path())).unwrap(), "http://127.0.0.1:53129");
        assert_eq!(withdraw_with(dir.path(), || user_value_in(&key), |v| write_user_in(&key, v, false)), Some(53129));
        assert_eq!(user_value_in(&key), None);
        assert!(!record_path(dir.path()).exists());
    }
}

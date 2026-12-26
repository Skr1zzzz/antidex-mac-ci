//! Loopback callbacks of the programs Antidex starts. A sign-in ends with a redirect to a listener the program owns
//! (`http://127.0.0.1:<port>/…`, Antigravity's language server for one). The Antidex browser sends localhost through
//! the relay on purpose (browser.rs), and the relay sends every target upstream, where such a callback fails. The relay
//! checks for a port owned by launched programs, or a time-limited callback registered from a sign-in URL.
//! Unapproved HTTP callbacks are refused locally so their query never travels upstream.
//!
//! Who listens: Windows reads the TCP table, macOS asks `lsof`; other systems report nobody (the check denies).
//! Who counts as launched is the app's part (lib.rs): on Windows the exes of a launched program card, with a
//! process-tree check for CLI agents, and on macOS the strictly started GUI trees (`track`, read with `ps`).
//! macOS Terminal starts CLI agents outside those trees. Pin their sign-in to the process instance and profile relay.

// Windows and Linux build the process-tree parts for their tests only
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The relay's question: does this loopback port belong to a program Antidex launched, or is this the sign-in callback
/// Antidex waits for? The path is the plain HTTP request's (`/auth/callback?…`), None for a tunnel. Fail closed: false.
pub type Check = Arc<dyn Fn(u16, Option<&str>) -> bool + Send + Sync>;

/// A check that never allows anything (the relay's default, and every test without launched programs).
pub fn deny() -> Check {
    Arc::new(|_, _| false)
}

// The app's existing Check returns a bool. Give all its listener lookups the SAME
// snapshot. On macOS pin each process before the check and revalidate it after connect.
// sync_scope restores the previous value on return or panic, also on a blocking worker.
tokio::task_local! {
    static CHECKING: Permit;
}

#[derive(Clone)]
pub(crate) struct Permit {
    port: u16,
    pids: Vec<u32>,
    #[cfg(target_os = "macos")]
    starts: HashMap<u32, (u64, u64)>,
    callback: Option<uuid::Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Owner {
    profile: String,
    relay: u16,
    pid: u32,
    started: (u64, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CallbackOwner {
    Mac(Owner),
    Profile { profile: String, relay: u16, pid: Option<u32> },
    #[cfg(test)]
    Any,
}

struct Awaited {
    id: uuid::Uuid,
    port: u16,
    path: String,
    state: Option<[u8; 32]>,
    owner: CallbackOwner,
    until: Instant,
    used: bool,
}

static AWAITED: Mutex<Vec<Awaited>> = Mutex::new(Vec::new());
const AWAIT_FOR: Duration = Duration::from_secs(600);

impl Awaited {
    fn matches(&self, path: &str, state: Option<[u8; 32]>) -> bool {
        !self.used && self.path == path && self.state == state
    }

    fn belongs_to(&self, profile: &str, relay: u16, pid: u32) -> bool {
        match &self.owner {
            CallbackOwner::Mac(owner) => owner.profile == profile && owner.relay == relay && owner.pid == pid,
            // Windows also validates CLI process trees and WSL ownership in callback_listens.
            CallbackOwner::Profile { profile: expected, relay: expected_relay, pid: expected_pid } => {
                !cfg!(target_os = "macos")
                    && expected == profile
                    && *expected_relay == relay
                    && *expected_pid == Some(pid)
            }
            #[cfg(test)]
            CallbackOwner::Any => !cfg!(target_os = "macos"),
        }
    }
}

// A missing state matches only a missing state. Duplicate parameters are never a match.
fn oauth_state(url: &reqwest::Url) -> Result<Option<[u8; 32]>, ()> {
    use sha2::{Digest, Sha256};
    let mut states = url.query_pairs().filter(|(k, _)| k == "state");
    let Some((_, value)) = states.next() else { return Ok(None) };
    if states.next().is_some() { return Err(()); }
    Ok(Some(Sha256::digest(value.as_bytes()).into()))
}

fn callback_target(request: &str) -> Option<(&str, Option<[u8; 32]>)> {
    let path = request.split(['?', '#']).next()?;
    let url = reqwest::Url::parse(&format!("http://localhost{request}")).ok()?;
    Some((path, oauth_state(&url).ok()?))
}

fn listener_pid(pids: &[u32]) -> Option<u32> {
    let &pid = pids.first()?;
    (pid != 0 && pids.iter().all(|&p| p == pid)).then_some(pid)
}

/// The loopback `redirect_uri` of a sign-in link: its port and path, when it is `http://127.0.0.1|localhost:<port>/…`.
pub fn redirect_target(url: &str) -> Option<(u16, String)> {
    redirect_in(&reqwest::Url::parse(url).ok()?)
}

fn redirect_in(link: &reqwest::Url) -> Option<(u16, String)> {
    let mut redirects = link.query_pairs().filter(|(k, _)| k == "redirect_uri");
    let redirect = redirects.next()?.1;
    if redirects.next().is_some() { return None; }
    let back = reqwest::Url::parse(&redirect).ok()?;
    let local = matches!(back.host_str(), Some("127.0.0.1" | "localhost"));
    (back.scheme() == "http" && local && back.username().is_empty() && back.password().is_none()
        && back.fragment().is_none()).then_some(())?;
    Some((back.port().filter(|p| *p != 0)?, back.path().to_string()))
}

/// Bind a sign-in loopback callback to its originating profile and exact relay port.
/// On macOS the listener PID/profile/relay is still resolved from the running process itself.
pub fn await_callback_for_profile(url: &str, profile: &str, relay: u16) {
    await_callback_for_route(url, profile, relay, None);
}

/// Same as `await_callback_for_profile`, also allowing macOS CLI/app sign-in when the browser
/// uses a dedicated per-app proxy (`relay`) while the originating CLI runs on `profile_relay`.
pub fn await_callback_for_route(url: &str, profile: &str, relay: u16, profile_relay: Option<u16>) {
    let Ok(link) = reqwest::Url::parse(url) else { return };
    let Some((port, path)) = redirect_in(&link) else { return };
    let Ok(state) = oauth_state(&link) else { return };
    #[cfg(target_os = "macos")]
    let owner = {
        let Some(mut owner) = mac_owner::listener(port) else { return };
        if profile.is_empty() || relay == 0 { return; }
        if owner.profile.is_empty() {
            // CLI agents launched via `~/.antidex/bin/claude` (GUARD) carry our live relay
            // port and open-url BROWSER without ANTIDEX_PROFILE; accept either the browser's
            // relay or the profile's shared relay, then bind delivery to the browser's relay.
            if owner.relay != relay && profile_relay != Some(owner.relay) { return; }
            owner.profile = profile.to_string();
            owner.relay = relay;
        } else if owner.profile != profile {
            return;
        } else {
            // Process belongs to the same OS-verified Antidex profile; bind callback delivery
            // to the exact browser relay port (supports separate per-app browser proxies).
            owner.relay = relay;
        }
        CallbackOwner::Mac(owner)
    };
    #[cfg(not(target_os = "macos"))]
    let owner = {
        let _ = profile_relay;
        if profile.is_empty() || relay == 0 { return; }
        // Even an unknown or ambiguous owner must keep the port out of the general tunnel path.
        let pid = listener_pid(&system_listener_pids(port));
        CallbackOwner::Profile { profile: profile.to_string(), relay, pid }
    };
    register_callback(port, path, owner, state);
}

/// The legacy link handlers pass only a URL. On macOS obtain the profile from the
/// launched listener itself, never from a query parameter or the first incoming request.
#[cfg(any(target_os = "macos", test))]
pub fn await_callback(url: &str) {
    let Ok(link) = reqwest::Url::parse(url) else { return };
    let Some((port, path)) = redirect_in(&link) else { return };
    let Ok(state) = oauth_state(&link) else { return };
    #[cfg(target_os = "macos")]
    let Some(owner) = mac_owner::listener(port).filter(|o| !o.profile.is_empty()).map(CallbackOwner::Mac) else { return };
    #[cfg(all(not(target_os = "macos"), test))]
    let owner = CallbackOwner::Any;
    register_callback(port, path, owner, state);
}

fn register_callback(port: u16, path: String, owner: CallbackOwner, state: Option<[u8; 32]>) {
    let mut awaited = AWAITED.lock().unwrap();
    let now = Instant::now();
    awaited.retain(|a| a.until > now
        && !(a.port == port && a.owner == owner && a.path == path && a.state == state));
    awaited.push(Awaited { id: uuid::Uuid::new_v4(), port, path, state, owner, until: now + AWAIT_FOR, used: false });
}

/// Called by lib.rs inside the scoped check. Only the exact registered HTTP
/// request is eligible. The allowance is spent after checking the connected peer.
pub fn awaited_callback(port: u16, request: &str, confirm: impl FnOnce() -> bool) -> bool {
    let Ok(Some(id)) = CHECKING.try_with(|p| p.callback.filter(|_| p.port == port)) else { return false };
    let Some((path, state)) = callback_target(request) else { return false };
    let matches = AWAITED.lock().unwrap().iter()
        .any(|a| a.id == id && a.until > Instant::now() && a.matches(path, state));
    matches && confirm()
}

pub(crate) fn authorize(check: &Check, profile_id: &str, relay: u16, port: u16, request: Option<&str>) -> Option<Permit> {
    authorize_listeners(check, profile_id, relay, port, request, system_listener_pids(port))
}

fn authorize_listeners(check: &Check, profile: &str, relay: u16, port: u16, request: Option<&str>, pids: Vec<u32>) -> Option<Permit> {
    if pids.is_empty() || pids.contains(&0) { return None; }
    let callback = {
        let awaited = AWAITED.lock().unwrap();
        let now = Instant::now();
        let mut on_port = awaited.iter().filter(|a| a.port == port && a.until > now).peekable();
        if on_port.peek().is_some() {
            // Even spent entries block CONNECT and the broader launched-program fallback.
            let pid = listener_pid(&pids)?;
            let (path, state) = callback_target(request?)?;
            let mut matching = on_port.filter(|a| a.matches(path, state) && a.belongs_to(profile, relay, pid));
            let id = matching.next()?.id;
            if matching.next().is_some() { return None; }
            Some(id)
        } else {
            None
        }
    };
    let permit = Permit {
        #[cfg(target_os = "macos")]
        starts: listener_starts(&pids, mac_owner::started)?,
        port, pids, callback,
    };
    CHECKING.sync_scope(permit.clone(), || check(port, request)).then_some(permit)
}

#[cfg(any(target_os = "macos", test))]
fn listener_starts(pids: &[u32], started: impl Fn(u32) -> Option<(u64, u64)>) -> Option<HashMap<u32, (u64, u64)>> {
    pids.iter().map(|&pid| Some((pid, started(pid)?))).collect()
}

#[cfg(any(target_os = "macos", test))]
fn verified_start(starts: &HashMap<u32, (u64, u64)>, pid: u32, current: Option<(u64, u64)>) -> Option<(u64, u64)> {
    current.filter(|stamp| starts.get(&pid) == Some(stamp))
}

impl Permit {
    #[cfg(test)]
    pub(crate) fn for_pid(port: u16, pid: u32) -> Self {
        Self {
            port, pids: vec![pid], callback: None,
            #[cfg(target_os = "macos")]
            starts: HashMap::new(),
        }
    }

    pub(crate) fn single_request(&self) -> bool {
        self.callback.is_some()
    }

    pub(crate) fn verify(&self, socket: &tokio::net::TcpStream) -> bool {
        if socket.peer_addr().ok().map(|addr| addr.port()) != Some(self.port) { return false; }
        let peers = peer_pids(socket);
        if !all_peers_allowed(&peers, &self.pids) { return false; }
        #[cfg(target_os = "macos")]
        let mut verified_starts = Vec::with_capacity(peers.len());
        #[cfg(target_os = "macos")]
        for &pid in &peers {
            let Some(stamp) = verified_start(&self.starts, pid, mac_owner::started(pid)) else {
                return false;
            };
            verified_starts.push((pid, stamp));
        }
        let Some(id) = self.callback else { return true };
        if peers.len() != 1 { return false; }
        #[cfg(target_os = "macos")]
        {
            let (pid, started) = verified_starts[0];
            consume_callback(id, pid, Some(started))
        }
        #[cfg(not(target_os = "macos"))]
        consume_callback(id, peers[0], None)
    }
}

fn all_peers_allowed(peers: &[u32], allowed: &[u32]) -> bool {
    !peers.is_empty() && peers.iter().all(|pid| *pid != 0 && allowed.contains(pid))
}

fn consume_callback(id: uuid::Uuid, pid: u32, started: Option<(u64, u64)>) -> bool {
    let mut awaited = AWAITED.lock().unwrap();
    let Some(a) = awaited.iter_mut().find(|a| a.id == id && !a.used && a.until > Instant::now()) else {
        return false;
    };
    match &a.owner {
        CallbackOwner::Mac(owner) => {
            if owner.pid != pid || Some(owner.started) != started { return false; }
        }
        CallbackOwner::Profile { pid: expected, .. } => {
            if cfg!(target_os = "macos") || *expected != Some(pid) { return false; }
        }
        #[cfg(test)]
        CallbackOwner::Any => {
            if cfg!(target_os = "macos") { return false; }
        }
    }
    a.used = true;
    true
}

// KERN_PROCARGS2 starts with argc, the executable and padding, then argv and envp.
// Only exact environment entries count. Arguments can contain arbitrary lookalikes.
#[cfg(any(target_os = "macos", test))]
fn launch_route(data: &[u8]) -> Option<(Option<String>, u16)> {
    let argc = i32::from_ne_bytes(data.get(..4)?.try_into().ok()?);
    if argc <= 0 { return None; }
    let rest = data.get(4..)?;
    let tail = rest.get(rest.iter().position(|&b| b == 0)?..)?;
    let args = tail.get(tail.iter().position(|&b| b != 0)?..)?;
    let mut profile = None;
    let mut relay = None;
    let mut browser = false;
    for field in args.split(|&b| b == 0).skip(argc as usize).take_while(|f| !f.is_empty()) {
        if let Some(value) = field.strip_prefix(b"ANTIDEX_PROFILE=") {
            let id = std::str::from_utf8(value).ok()?;
            if !crate::links::valid_profile_id(id) || profile.is_some() { return None; }
            profile = Some(id.to_owned());
        } else if let Some(value) = field.strip_prefix(b"HTTPS_PROXY=") {
            if relay.is_some() { return None; }
            let port = value.strip_prefix(b"http://127.0.0.1:")?;
            relay = Some(std::str::from_utf8(port).ok()?.parse::<u16>().ok().filter(|p| *p != 0)?);
        } else if let Some(value) = field.strip_prefix(b"BROWSER=") {
            browser = value.starts_with(b"/")
                && value.ends_with(b"/.antidex/bin/open-url")
                && !value.windows(2).any(|w| w == b"..");
        }
    }
    browser.then_some((profile, relay?))
}

#[cfg(target_os = "macos")]
mod mac_owner {
    use super::*;

    fn info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: proc_pidinfo gets the size of the actual output buffer. Require a full record.
        let n = unsafe { libc::proc_pidinfo(pid.try_into().ok()?, libc::PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), size) };
        if n != size { return None; }
        let info = unsafe { info.assume_init() };
        (info.pbi_pid == pid).then_some(info)
    }

    pub(super) fn started(pid: u32) -> Option<(u64, u64)> {
        let info = info(pid)?;
        (info.pbi_uid == unsafe { libc::geteuid() }).then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
    }

    fn route(pid: u32) -> Option<(Option<String>, u16)> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid.try_into().ok()?];
        let mut data = vec![0u8; 1024 * 1024];
        let mut len = data.len();
        // SAFETY: read-only sysctl with a bounded output buffer and an in/out length.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, data.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0)
        };
        if rc != 0 { return None; }
        launch_route(data.get(..len)?)
    }

    pub(super) fn listener(port: u16) -> Option<Owner> {
        let pids = system_listener_pids(port);
        let pid = listener_pid(&pids)?;
        if pid == std::process::id() { return None; }
        let stamp = started(pid)?;
        let (profile, relay) = route(pid)?;
        if !crate::server_connection::own_ports().contains(&relay) || started(pid)? != stamp { return None; }
        Some(Owner { profile: profile.unwrap_or_default(), relay, pid, started: stamp })
    }
}

/// The port of a `host:port` target whose host is loopback (127.0.0.0/8, ::1, `localhost`), else None.
pub fn target_port(target: &str) -> Option<u16> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        });
    if !loopback {
        return None;
    }
    port.parse::<u16>().ok().filter(|port| *port > 0)
}

pub fn listener_pids(port: u16) -> Vec<u32> {
    CHECKING.try_with(|p| (p.port == port).then(|| p.pids.clone())).ok().flatten()
        .unwrap_or_else(|| system_listener_pids(port))
}

/// PIDs listening on 127.0.0.0/8, ::1 (or on every interface) at `port`, from Windows' TCP table.
#[cfg(windows)]
fn system_listener_pids(port: u16) -> Vec<u32> {
    const LISTEN: u32 = 2; // MIB_TCP_STATE_LISTEN
    crate::connect::sys::tcp_rows().into_iter()
        .filter(|row| row.state == LISTEN && row.local.port() == port)
        .filter(|row| row.local.ip().is_loopback() || row.local.ip().is_unspecified())
        .map(|row| row.pid)
        .collect()
}

/// The processes listening on a TCP port, from macOS `lsof`.
#[cfg(target_os = "macos")]
fn system_listener_pids(port: u16) -> Vec<u32> {
    let port_arg = format!("-iTCP:{port}");
    crate::process::output_within(
        std::process::Command::new("/usr/sbin/lsof").args(["-nP", &port_arg, "-sTCP:LISTEN", "-t"]),
        Duration::from_secs(2),
    ).ok().filter(|out| out.status.success())
        .map(|out| parse_pids(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default()
}

/// Other systems have no listener lookup yet: nobody listens, so nothing is let through.
#[cfg(not(any(windows, target_os = "macos")))]
fn system_listener_pids(_port: u16) -> Vec<u32> {
    Vec::new()
}

/// The rule itself: the port has listeners, and every one of them is a launched program. One foreign listener is
/// enough to refuse.
pub fn allowed_by(pids: &[u32], is_launched: &dyn Fn(u32) -> bool) -> bool {
    !pids.is_empty() && pids.iter().all(|&pid| is_launched(pid))
}

/// `allowed_by` for the listeners of `port` as the system reports them.
pub fn loopback_allowed(port: u16, is_launched: &dyn Fn(u32) -> bool) -> bool {
    allowed_by(&listener_pids(port), is_launched)
}

/// Collect all PIDs holding the server end of `target` (`n{peer}->{local}`) from `lsof -Fpn` output.
#[cfg(any(target_os = "macos", test))]
fn parse_lsof_peer_pids(text: &str, target: &str) -> Vec<u32> {
    let mut pid = None;
    let mut pids = Vec::new();
    for line in text.lines() {
        if let Some(id) = line.strip_prefix('p') {
            pid = id.parse().ok();
        } else if line == target {
            if let Some(p) = pid {
                if !pids.contains(&p) {
                    pids.push(p);
                }
            }
        }
    }
    pids
}

/// Verify all owners of the server end of this exact connection after connect. A port can
/// change owners or share an inherited socket across multiple processes.
#[cfg(windows)]
pub(crate) fn peer_pids(socket: &tokio::net::TcpStream) -> Vec<u32> {
    let (Ok(local), Ok(peer)) = (socket.local_addr(), socket.peer_addr()) else { return Vec::new() };
    if !peer.ip().is_loopback() {
        return Vec::new();
    }
    let mut pids = Vec::new();
    for row in crate::connect::sys::tcp_rows() {
        if row.state == 5 && row.local == peer && row.remote == local && !pids.contains(&row.pid) {
            pids.push(row.pid);
        }
    }
    pids
}

#[cfg(target_os = "macos")]
pub(crate) fn peer_pids(socket: &tokio::net::TcpStream) -> Vec<u32> {
    let (Ok(local), Ok(peer)) = (socket.local_addr(), socket.peer_addr()) else { return Vec::new() };
    if !peer.ip().is_loopback() {
        return Vec::new();
    }
    let port = format!("-iTCP:{}", peer.port());
    let Ok(out) = crate::process::output_within(
        std::process::Command::new("/usr/sbin/lsof").args(["-nP", &port, "-sTCP:ESTABLISHED", "-Fpn"]),
        std::time::Duration::from_secs(2),
    ) else { return Vec::new() };
    let Ok(text) = std::str::from_utf8(&out.stdout) else { return Vec::new() };
    parse_lsof_peer_pids(text, &format!("n{peer}->{local}"))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn peer_pids(_: &tokio::net::TcpStream) -> Vec<u32> {
    Vec::new()
}

/// Single unambiguous owner of the server end of this connection. Returns `None` when
/// no owner is found or when multiple processes share the socket descriptor.
pub(crate) fn peer_pid(socket: &tokio::net::TcpStream) -> Option<u32> {
    match peer_pids(socket).as_slice() {
        [pid] => Some(*pid),
        _ => None,
    }
}

/// A native agy.exe may also run outside Antidex. Its path alone must never authorize that other copy,
/// or the shell and unrelated tools in a CLI window. Both keys are normalized by connect::exe_key.
#[cfg(windows)]
pub(crate) fn agy_callback_owner(pid: u32, key: &str, root: u32, expected: &str) -> bool {
    std::path::Path::new(expected).is_absolute()
        && agy_in_launch(pid, key, root, expected, std::process::id(), crate::connect::sys::processes)
}

#[cfg(any(windows, test))]
pub(crate) fn agy_in_launch(pid: u32, key: &str, root: u32, expected: &str, launcher: u32,
                 snapshot: impl FnOnce() -> Vec<(u32, u32)>) -> bool {
    key == expected && key.ends_with(r"\agy.exe") && in_live_launch(pid, root, launcher, snapshot)
}

#[cfg(any(windows, test))]
pub(crate) fn in_live_launch(pid: u32, root: u32, launcher: u32, snapshot: impl FnOnce() -> Vec<(u32, u32)>) -> bool {
    if pid == 0 || root == 0 || launcher == 0 || pid == root || pid == launcher || root == launcher {
        return false;
    }
    // Windows retains the old parent PID when a process exits. Require a live root started directly by Antidex
    // in the same snapshot as the listener, so neither a missing root nor a PID reused elsewhere counts.
    let mut parents: HashMap<_, _> = snapshot().into_iter().collect();
    parents.remove(&launcher);
    parents.get(&root) == Some(&launcher) && in_tree(pid, &[root], &parents)
}

// ---------- macOS: the process trees of the programs started strictly (gui_apps.rs)

/// Pin each strict launch to its PID, kernel start time (seconds, microseconds), profile, and relay port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedLaunch {
    pub pid: u32,
    pub started: (u64, u64),
    pub profile: String,
    pub relay: u16,
}

static ROOTS: Mutex<Vec<TrackedLaunch>> = Mutex::new(Vec::new());

/// Remembers a program that Antidex started under a specific profile and relay port.
#[cfg(target_os = "macos")]
pub fn track(pid: u32, profile: &str, relay: u16) {
    let Some(started) = mac_owner::started(pid) else { return };
    let mut roots = ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    roots.retain(|entry| entry.pid != pid);
    roots.push(TrackedLaunch {
        pid,
        started,
        profile: profile.to_string(),
        relay,
    });
}

/// Only expose tracked launches that still belong to the exact programs we started.
pub fn tracked_launches() -> Vec<TrackedLaunch> {
    #[cfg(target_os = "macos")]
    {
        let mut roots = ROOTS.lock().unwrap_or_else(|e| e.into_inner());
        live_launches(&mut roots, mac_owner::started)
    }
    #[cfg(not(target_os = "macos"))]
    Vec::new()
}

/// Only expose PIDs that still belong to the programs we started.
pub fn tracked() -> Vec<u32> {
    tracked_launches().into_iter().map(|entry| entry.pid).collect()
}

/// `pid ppid command` for every process (macOS `ps`); empty elsewhere or when `ps` fails.
pub fn snapshot() -> String {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/bin/ps").args(["-axww", "-o", "pid=,ppid=,command="]).output()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        String::new()
    }
}

/// `pid ppid …` lines, as `snapshot` gives them, to child → parent. The rest of each line is ignored.
pub fn parse_parents(text: &str) -> HashMap<u32, u32> {
    text.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
    }).collect()
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn live_launches(
    roots: &mut Vec<TrackedLaunch>,
    started: impl Fn(u32) -> Option<(u64, u64)>,
) -> Vec<TrackedLaunch> {
    roots.retain(|entry| started(entry.pid) == Some(entry.started));
    roots.clone()
}

/// Whether `pid` is one of `roots` or starts from one (its parent chain, at most 64 steps).
pub fn in_tree(pid: u32, roots: &[u32], parents: &HashMap<u32, u32>) -> bool {
    let mut current = pid;
    for _ in 0..64 {
        if roots.contains(&current) {
            return true;
        }
        match parents.get(&current) {
            Some(&parent) if parent != current && parent != 0 => current = parent,
            _ => return false,
        }
    }
    false
}

/// `lsof -t` output: one pid per line.
pub fn parse_pids(text: &str) -> Vec<u32> {
    text.lines().filter_map(|line| line.trim().parse().ok()).collect()
}

/// Whether `pid` is in a tree Antidex started strictly (one process snapshot per call).
pub fn in_started_tree(pid: u32) -> bool {
    if ROOTS.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return false;
    }
    let parents = parse_parents(&snapshot());
    let mut roots = tracked();
    roots.retain(|pid| parents.contains_key(pid));
    in_tree(pid, &roots, &parents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_targets_have_a_port() {
        assert_eq!(target_port("127.0.0.1:5000"), Some(5000));
        assert_eq!(target_port("127.12.0.9:5001"), Some(5001));
        assert_eq!(target_port("localhost:5002"), Some(5002));
        assert_eq!(target_port("LOCALHOST:5003"), Some(5003));
        assert_eq!(target_port("[::1]:5004"), Some(5004));
        assert_eq!(target_port("[::ffff:127.0.0.1]:5005"), Some(5005));
        for bad in ["example.com:443", "192.168.1.10:80", "10.0.0.1:80", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1",
                    "127.0.0.1.evil.com:80", "localhost:x", "localhost.evil:80"] {
            assert_eq!(target_port(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_listener_must_be_a_launched_program() {
        let ours = |pid: u32| pid == 300 || pid == 301;
        assert!(allowed_by(&[300, 301], &ours));
        assert!(!allowed_by(&[300, 9], &ours), "one foreign listener refuses the port");
        assert!(!allowed_by(&[], &ours), "a port nobody listens on is not a callback");
    }

    #[test]
    fn agy_callback_requires_the_native_backend_in_this_live_launch() {
        let exe = r"c:\tools\agy.exe";
        let processes = || vec![(10, 1), (20, 10), (30, 20), (40, 30), (50, 10), (60, 50)];
        let ours = |pid| agy_in_launch(pid, exe, 20, exe, 10, processes);
        assert!(ours(30) && ours(40));
        assert!(!allowed_by(&[40, 60], &ours), "same executable in another window");
        for pid in [0, 10, 20, 99] {
            assert!(!ours(pid));
        }
        for path in ["", "agy.exe", r"c:\tools\not-agy.exe", r"c:\tools\agy.cmd", r"c:\tools\powershell.exe"] {
            assert!(!agy_in_launch(40, path, 20, path, 10, processes));
        }
        assert!(!agy_in_launch(40, r"d:\tools\agy.exe", 20, exe, 10, processes));
        assert!(!agy_in_launch(40, exe, 0, exe, 10, processes));
        for rows in [vec![], vec![(40, 20)], vec![(20, 99), (40, 20)], vec![(20, 10), (40, 30)],
                     vec![(20, 10), (40, 30), (30, 40)]] {
            assert!(!agy_in_launch(40, exe, 20, exe, 10, || rows));
        }
    }

    #[test]
    fn allowed_only_when_the_listener_is_a_launched_program() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::process::id();
        let lookup = cfg!(any(windows, target_os = "macos"));
        if lookup {
            assert!(listener_pids(port).contains(&me), "our own listener is in the system's list");
        }
        // this process is the listener: it counts only if it is one of the launched programs
        assert_eq!(loopback_allowed(port, &|pid| pid == me), lookup);
        assert!(!loopback_allowed(port, &|_| false));
        // nothing listens on this port any more: nobody is launched there
        drop(listener);
        assert!(!loopback_allowed(port, &|_| true));
    }

    #[test]
    fn a_listener_of_a_program_nobody_started_is_refused() {
        // this test process listens and was never tracked as a started tree
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!loopback_allowed(port, &in_started_tree));
    }

    #[test]
    fn the_default_check_allows_nothing() {
        assert!(!deny()(5000, None));
    }

    #[test]
    fn parses_ps_and_lsof_output() {
        let parents = parse_parents("  101     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity --flag\n  202   101 /x/language_server\nnoise\n");
        assert_eq!(parents.get(&202), Some(&101));
        assert_eq!(parents.get(&101), Some(&1));
        assert_eq!(parents.len(), 2, "a line without two numbers is skipped");
        assert_eq!(parse_pids("4321\n\n  99 \nx\n"), vec![4321, 99]);
    }

    #[test]
    fn a_descendant_of_a_root_is_in_the_tree_and_an_unrelated_process_is_not() {
        let parents = parse_parents("100 1 app\n200 100 helper\n300 200 language_server\n400 1 other\n");
        assert!(in_tree(100, &[100], &parents));
        assert!(in_tree(300, &[100], &parents));
        assert!(!in_tree(400, &[100], &parents));
        assert!(!in_tree(300, &[400], &parents));
        assert!(!in_tree(999, &[100], &parents), "an unknown pid is nobody's");
    }

    #[test]
    fn reused_or_unverifiable_root_pid_cannot_authorize_a_listener() {
        let parents = parse_parents("100 1 app\n200 100 helper\n");
        let mut launches = vec![TrackedLaunch {
            pid: 100,
            started: (123, 456),
            profile: "prof-a".into(),
            relay: 51001,
        }];
        let original = live_launches(&mut launches, |_| Some((123, 456)));
        assert_eq!(original.len(), 1);
        assert_eq!((original[0].profile.as_str(), original[0].relay), ("prof-a", 51001));
        let pids: Vec<u32> = original.iter().map(|e| e.pid).collect();
        assert!(in_tree(100, &pids, &parents));
        assert!(in_tree(200, &pids, &parents));

        for stamp in [Some((123, 457)), None] {
            let current: Vec<u32> = live_launches(&mut launches.clone(), |_| stamp)
                .into_iter()
                .map(|e| e.pid)
                .collect();
            assert!(!in_tree(100, &current, &parents));
            assert!(!in_tree(200, &current, &parents));
        }
    }

    #[test]
    fn a_parent_loop_ends() {
        let parents = parse_parents("5 6\n6 5\n");
        assert!(!in_tree(5, &[9], &parents));
    }
}

#[cfg(test)]
mod callback_tests {
    use super::*;

    #[test]
    fn only_unambiguous_loopback_redirects_are_registered() {
        let link = "https://auth.openai.com/api/accounts/authorize?client_id=x&redirect_uri=http%3A%2F%2F127.0.0.1%3A41455%2Fauth%2Fcallback&state=s";
        assert_eq!(redirect_target(link), Some((41455, "/auth/callback".to_string())));
        assert_eq!(redirect_target("https://claude.ai/oauth/authorize?redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb"), None);
        assert_eq!(redirect_target("https://x.example/?redirect_uri=http%3A%2F%2Fevil.example%3A80%2Fcb"), None);
        assert_eq!(redirect_target(&format!("{link}&redirect_uri=http://localhost:1234/x")), None);
        assert_eq!(redirect_target("https://x.example/?redirect_uri=http://user@localhost:1234/cb"), None);
        assert_eq!(redirect_target("https://x.example/?redirect_uri=http://localhost:0/cb"), None);
        assert!(!awaited_callback(41455, "/auth/callback?code=1", || panic!("asked")));
    }

    #[test]
    fn listener_identity_must_survive_the_handshake() {
        let pids = [73, 74];
        assert!(listener_starts(&pids, |pid| (pid == 73).then_some((123, 456))).is_none());
        let starts = listener_starts(&pids, |pid| Some((123, u64::from(pid)))).unwrap();
        assert_eq!(verified_start(&starts, 73, Some((123, 73))), Some((123, 73)));
        assert_eq!(verified_start(&starts, 73, Some((123, 74))), None);
        assert_eq!(verified_start(&starts, 73, None), None);
        assert_eq!(verified_start(&starts, 75, Some((123, 73))), None);
    }

    #[test]
    fn callback_is_bound_to_profile_relay_process_port_and_one_path() {
        let pid = std::process::id();
        let other = pid + 1;
        let owner = Owner { profile: "a".into(), relay: 1111, pid, started: (123, 456) };
        let port = 41455;
        let request = Some("/auth/callback?code=fixture&state=login%2B1");
        let state = oauth_state(&reqwest::Url::parse("https://example.invalid/?state=login%2B1").unwrap()).unwrap();
        register_callback(port, "/auth/callback".into(), CallbackOwner::Mac(owner.clone()), state);
        let check: Check = Arc::new(move |port, request| {
            request.is_some_and(|path| awaited_callback(port, path, || listener_pids(port) == [pid]))
        });
        let permit = |profile: &str, relay, port, path: Option<&str>, pids| {
            authorize_listeners(&check, profile, relay, port, path, pids)
        };
        assert!(permit("b", 1111, port, request, vec![pid]).is_none());
        assert!(permit("a", 2222, port, request, vec![pid]).is_none());
        assert!(permit("a", 1111, port + 1, request, vec![pid]).is_none());
        assert!(permit("a", 1111, port, request, vec![pid, other]).is_none());
        assert!(permit("a", 1111, port, request, vec![other]).is_none());
        for path in [None, Some("/admin"), Some("/auth/callback/extra"), Some("/auth/callback?code=fixture"),
                     Some("/auth/callback?state=other"), Some("/auth/callback?state=login%2B1&state=other")] {
            assert!(permit("a", 1111, port, path, vec![pid]).is_none());
        }
        let valid = || permit("a", 1111, port, request, vec![pid]).unwrap().callback.unwrap();
        let old = valid();
        register_callback(port, "/auth/callback".into(), CallbackOwner::Mac(owner.clone()), state);
        assert!(!consume_callback(old, pid, Some(owner.started)), "a re-arm revokes in-flight checks");
        let (first, racing) = (valid(), valid());
        assert!(!consume_callback(first, other, Some(owner.started)));
        assert!(!consume_callback(first, pid, Some((124, 456))), "reused PID");
        assert!(consume_callback(first, pid, Some(owner.started)));
        assert!(!consume_callback(racing, pid, Some(owner.started)));
        for path in [request, Some("/success"), Some("/admin"), None] {
            assert!(permit("a", 1111, port, path, vec![pid]).is_none());
        }
    }

    #[test]
    fn parallel_callbacks_on_one_listener_work_in_either_order() {
        let pid = std::process::id();
        let owner = Owner { profile: "a".into(), relay: 1111, pid, started: (123, 456) };
        let check: Check = Arc::new(|port, request| {
            request.is_some_and(|path| awaited_callback(port, path, || true))
        });
        for (port, order) in [(41460, ["one", "two"]), (41461, ["two", "one"])] {
            let register = |state| {
                let link = reqwest::Url::parse(&format!("https://example.invalid/?state={state}")).unwrap();
                register_callback(port, "/cb".into(), CallbackOwner::Mac(owner.clone()), oauth_state(&link).unwrap());
            };
            let permit = |state| {
                let request = format!("/cb?code=fixture&state={state}");
                authorize_listeners(&check, "a", 1111, port, Some(&request), vec![pid])?.callback
            };
            register("one");
            let original = permit("one").unwrap();
            register("two");
            assert_eq!(permit("one"), Some(original));
            let old = permit("two").unwrap();
            register("two");
            assert!(!consume_callback(old, pid, Some(owner.started)));
            assert_eq!(permit("one"), Some(original));
            for state in order {
                let id = permit(state).unwrap();
                assert!(consume_callback(id, pid, Some(owner.started)));
                assert!(!consume_callback(id, pid, Some(owner.started)));
                assert!(permit(state).is_none());
            }
        }
    }

    #[test]
    fn callbacks_with_distinct_paths_and_owners_do_not_replace_each_other() {
        let pid = std::process::id();
        let port = 41462;
        let owner = Owner { profile: "a".into(), relay: 1111, pid, started: (123, 456) };
        let launched: Check = Arc::new(|_, _| true);
        let permit = |who: &Owner, request| {
            authorize_listeners(&launched, &who.profile, who.relay, port, request, vec![who.pid])?.callback
        };
        let entries = [
            ("/cb", owner.clone()),
            ("/other", owner.clone()),
            ("/cb", Owner { profile: "b".into(), ..owner.clone() }),
            ("/cb", Owner { relay: 2222, ..owner.clone() }),
        ];
        for (path, who) in &entries {
            register_callback(port, path.to_string(), CallbackOwner::Mac(who.clone()), None);
        }
        for (path, who) in &entries {
            assert!(authorize_listeners(&launched, &who.profile, who.relay, port, None, vec![pid]).is_none());
            let id = permit(who, Some(*path)).unwrap();
            assert!(consume_callback(id, pid, Some(who.started)));
            assert!(authorize_listeners(&launched, &who.profile, who.relay, port, Some(path), vec![pid]).is_none());
        }
        assert!(authorize_listeners(&launched, "a", 1111, port, None, vec![pid]).is_none());
    }

    #[test]
    fn ambiguous_callbacks_cannot_fall_back_to_a_launched_program() {
        let pid = std::process::id();
        let port = 41464;
        // The PID alone cannot distinguish registrations from two process instances.
        for started in [(123, 456), (124, 456)] {
            let owner = Owner { profile: "a".into(), relay: 1111, pid, started };
            register_callback(port, "/cb".into(), CallbackOwner::Mac(owner), None);
        }
        let launched: Check = Arc::new(|_, _| true);
        assert!(authorize_listeners(&launched, "a", 1111, port, Some("/cb"), vec![pid]).is_none());
    }

    #[test]
    fn callbacks_without_state_do_not_accept_unknown_or_duplicate_states() {
        let pid = std::process::id();
        let port = 41463;
        let owner = Owner { profile: "a".into(), relay: 1111, pid, started: (123, 456) };
        register_callback(port, "/cb".into(), CallbackOwner::Mac(owner), None);
        let launched: Check = Arc::new(|_, _| true);
        let permit = |request| authorize_listeners(&launched, "a", 1111, port, Some(request), vec![pid]);
        assert!(permit("/cb?state=unknown").is_none());
        assert!(permit("/cb?state=one&state=two").is_none());
        assert!(permit("/cb?code=fixture").unwrap().single_request());
    }

    #[test]
    fn mac_launch_route_uses_exact_environment_fields_and_skips_arguments() {
        let args = |env: &str| {
            let mut data = 2i32.to_ne_bytes().to_vec();
            data.extend_from_slice(b"/bin/cli\0\0cli\0ANTIDEX_PROFILE=spoof\0");
            data.extend_from_slice(env.as_bytes());
            launch_route(&data)
        };
        let fields = "BROWSER=/home/test/.antidex/bin/open-url\0HTTPS_PROXY=http://127.0.0.1:51001\0";
        assert_eq!(args(&format!("{fields}ANTIDEX_PROFILE=p-1\0")), Some((Some("p-1".into()), 51001)));
        // `~/.antidex/bin/claude` (GUARD) exports BROWSER and HTTPS_PROXY without ANTIDEX_PROFILE (#348)
        assert_eq!(args(fields), Some((None, 51001)));
        assert_eq!(args(&format!("{fields}ANTIDEX_PROFILE=../other\0")), None);
        assert_eq!(args(&format!("{fields}ANTIDEX_PROFILE=a\0ANTIDEX_PROFILE=b\0")), None);
        assert_eq!(args("ANTIDEX_PROFILE=a\0HTTPS_PROXY=http://127.0.0.1:51001\0"), None);
        assert_eq!(args("BROWSER=/home/test/../.antidex/bin/open-url\0HTTPS_PROXY=http://127.0.0.1:51001\0"), None);
        assert_eq!(launch_route(&[1, 2, 3]), None);
    }

    #[test]
    fn shared_socket_requires_every_lsof_owner_to_be_allowed() {
        let target = "n127.0.0.1:41455->127.0.0.1:52000";
        let trusted_first = format!("p100\n{target}\np999\n{target}\n");
        let foreign_first = format!("p999\n{target}\np100\n{target}\n");
        let two_trusted = format!("p100\n{target}\np101\n{target}\n");
        assert_eq!(parse_lsof_peer_pids(&trusted_first, target), vec![100, 999]);
        assert_eq!(parse_lsof_peer_pids(&foreign_first, target), vec![999, 100]);
        assert!(!all_peers_allowed(&parse_lsof_peer_pids(&trusted_first, target), &[100, 101]));
        assert!(!all_peers_allowed(&parse_lsof_peer_pids(&foreign_first, target), &[100, 101]));
        assert!(all_peers_allowed(&parse_lsof_peer_pids(&two_trusted, target), &[100, 101]));
        assert!(!all_peers_allowed(&[], &[100, 101]));
    }

    #[cfg(windows)]
    #[test]
    fn profile_callback_pins_the_listener_at_registration() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pid = std::process::id();
        let url = format!("https://example.invalid/auth?redirect_uri=http://127.0.0.1:{port}/cb&state=ok1");
        await_callback_for_profile(&url, "prof-a", 0);
        let check: Check = Arc::new(|p, req| req.is_some_and(|path| awaited_callback(p, path, || true)));
        let req = Some("/cb?code=1&state=ok1");
        let permit = |profile, relay, pids| authorize_listeners(&check, profile, relay, port, req, pids);
        assert!(permit("prof-a", 12345, vec![pid]).is_none());
        await_callback_for_profile(&url, "prof-a", 12345);
        assert!(permit("prof-b", 12345, vec![pid]).is_none());
        assert!(permit("prof-a", 54321, vec![pid]).is_none());
        assert!(permit("prof-a", 12345, vec![pid + 1]).is_none());
        assert!(permit("prof-a", 12345, vec![pid, pid + 1]).is_none());
        let id = permit("prof-a", 12345, vec![pid]).unwrap().callback.unwrap();
        assert!(!consume_callback(id, pid + 1, None));
        assert!(consume_callback(id, pid, None));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn profile_bound_callback_rejects_other_profile_and_relay() {
        let port = 41465;
        let launched: Check = Arc::new(|_, _| true);
        let permit = |profile, relay, pid| {
            authorize_listeners(&launched, profile, relay, port, Some("/cb"), vec![pid])
        };
        let register = |pids: &[u32]| {
            let owner = CallbackOwner::Profile { profile: "a".into(), relay: 1111, pid: listener_pid(pids) };
            register_callback(port, "/cb".into(), owner, None);
        };
        for pids in [&[][..], &[0], &[99, 100]] {
            register(pids);
            assert!(permit("a", 1111, 99).is_none());
        }
        register(&[99, 99]); // IPv4 and IPv6 sockets of one process.
        register(&[100]);
        assert!(permit("b", 1111, 99).is_none());
        assert!(permit("a", 2222, 99).is_none());
        for pid in [99, 100] {
            let id = permit("a", 1111, pid).unwrap().callback.unwrap();
            assert!(consume_callback(id, pid, None));
            assert!(permit("a", 1111, pid).is_none());
        }
    }
}

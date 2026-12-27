//! Local HTTP and SOCKS5 proxy on 127.0.0.1 for each profile.
//! Two upstream modes:
//! - Gateway (the product): every connection is a WebSocket to our server's tunnel, authorized by the
//!   account's short access token. The proxy's address and password exist only on the server.
//! - Direct (development): the relay adds the given proxy's credentials itself.
//! If the upstream is down, nothing goes direct: the browser is configured with no fallback.
use crate::account::Account;
use crate::protection::Protection;
use crate::loopback;
use crate::profiles::ProxyCfg;
use crate::server_connection::{Failure, RequestKind};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, error::ProtocolError, Error as WsError, Message};

/// Every program of a profile shares its relay (the browser alone keeps dozens of connections open).
const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A tunnel with no byte either way for this long is closed: idle keep-alive connections must not hold every slot.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// The answer to a client when every slot is taken (instead of a silent close, which looks like a broken network).
const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// When a tunnel last moved a byte, shared by both directions.
#[derive(Clone)]
struct Activity {
    started: std::time::Instant,
    last: Arc<std::sync::atomic::AtomicU64>,
}

impl Activity {
    fn new() -> Self {
        Self { started: std::time::Instant::now(), last: Default::default() }
    }

    fn touch(&self) {
        self.last.store(self.started.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// Ends once nothing has moved for `idle`.
    async fn idle(&self, idle: Duration) {
        loop {
            let last = Duration::from_millis(self.last.load(std::sync::atomic::Ordering::Relaxed));
            let quiet = self.started.elapsed().saturating_sub(last);
            if quiet >= idle {
                return;
            }
            tokio::time::sleep(idle - quiet).await;
        }
    }
}

/// A client that found no free slot: an HTTP 503, or for SOCKS5 «no acceptable method», within two seconds.
async fn refuse(mut client: TcpStream) {
    let mut first = [0u8; 1];
    let peeked = tokio::time::timeout(Duration::from_millis(500), client.peek(&mut first)).await;
    let socks = matches!(peeked, Ok(Ok(1))) && first[0] == 5;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = client.write_all(if socks { &[5, 0xff][..] } else { BUSY }).await;
        let _ = client.shutdown().await;
        // read what the client sent: closing with unread data would reset the connection before it reads the answer
        let mut sink = [0u8; 4096];
        while matches!(client.read(&mut sink).await, Ok(n) if n > 0) {}
    }).await;
}

#[derive(Clone)]
pub enum Upstream {
    Gateway(Arc<Account>),
    GatewayApp(Arc<Account>, String),
    Direct(ProxyCfg),
}

impl Upstream {
    fn key(&self) -> String {
        match self {
            Upstream::Gateway(_) => "gateway".into(),
            Upstream::GatewayApp(_, app) => format!("gateway:app:{app}"),
            Upstream::Direct(p) => format!("direct:{}:{}:{}", p.host, p.port, p.user),
        }
    }
}

static NEXT_GEN: AtomicU64 = AtomicU64::new(1);

pub struct Relay {
    pub port: u16,
    /// the address it listens on: 127.0.0.1, or the host's WSL adapter for the cage (cage.rs)
    host: std::net::Ipv4Addr,
    key: String,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    generation: u64,
    claims: usize,
}

impl Relay {
    fn live(&self) -> bool {
        !self.cancel.is_cancelled() && self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    async fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if self.host == std::net::Ipv4Addr::LOCALHOST {
            crate::server_connection::unregister_own_port(self.port);
        }
    }
}

// Only an app route has a separate owner profile. In particular, never strip a cage suffix.
fn app_route(id: &str) -> Option<(&str, &str)> {
    let (profile, key) = id.split_once("#app:")?;
    (!profile.is_empty() && !profile.contains('#') && crate::account::is_valid_app_key(key)).then_some((profile, key))
}

pub(super) fn route_profile(id: &str) -> &str {
    app_route(id).map_or(id, |(profile, _)| profile)
}

/// Identity of the listener about to be probed. A rebind on the same port
/// cancels the old token, even when the profile and upstream are unchanged.
pub(crate) struct LaunchRoute {
    pub port: u16,
    id: String,
    generation: u64,
    stopped: CancellationToken,
    session: Option<CancellationToken>,
    subscription: Option<u64>,
}

impl LaunchRoute {
    pub fn id(&self) -> &str {
        &self.id
    }

    #[cfg(windows)]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(windows)]
    pub fn same_listener(&self, other: &Self) -> bool {
        self.generation == other.generation && self.id == other.id
    }

    pub fn app_key(&self) -> Option<&str> {
        app_route(&self.id).map(|(_, key)| key)
    }

    pub fn check_profile(&self, account: &Account, profile: &str) -> Result<(), crate::NetworkIssue> {
        if route_profile(&self.id) != profile {
            return Err(crate::NetworkIssue::RelayFailed);
        }
        self.check(account, &self.id)
    }

    pub fn check(&self, account: &Account, route_id: &str) -> Result<(), crate::NetworkIssue> {
        use crate::NetworkIssue;
        if self.session.as_ref().is_some_and(CancellationToken::is_cancelled)
            || self.session.is_some() != account.logged_in() {
            return Err(NetworkIssue::SessionRejected);
        }
        if let Some(revision) = self.subscription {
            if self.session.is_none() { return Err(NetworkIssue::NotSignedIn); }
            if account.subscription_blocked() { return Err(NetworkIssue::InactiveSubscription); }
            if account.subscription_revision() != revision { return Err(NetworkIssue::AccountCheckFailed); }
        }
        if self.stopped.is_cancelled() || self.id != route_id {
            return Err(NetworkIssue::RelayFailed);
        }
        Ok(())
    }
}

pub struct Relays {
    map: Mutex<HashMap<String, Relay>>,
    protection: Protection,
    /// does a loopback port belong to a program Antidex launched? (loopback.rs; deny until the app sets one)
    launched: loopback::Check,
}

struct Callbacks {
    profile_id: String,
    relay: u16,
    check: loopback::Check,
}

impl Default for Relays {
    fn default() -> Self {
        Self { map: Default::default(), protection: Default::default(), launched: loopback::deny() }
    }
}

impl Relays {
    #[cfg(test)]
    pub async fn launch_route(&self, id: &str, port: u16, account: &Account) -> Result<LaunchRoute, crate::NetworkIssue> {
        let map = self.map.lock().await;
        let relay = map.get(id).filter(|r| r.port == port && r.host == std::net::Ipv4Addr::LOCALHOST && r.live())
            .ok_or(crate::NetworkIssue::RelayFailed)?;
        Ok(LaunchRoute {
            port,
            id: id.into(),
            generation: relay.generation,
            stopped: relay.cancel.clone(),
            session: account.session_end(),
            subscription: relay.key.starts_with("gateway").then(|| account.subscription_revision()),
        })
    }

    /// Bind a `LaunchRoute` to the exact listener generation returned by `ensure_claimed`.
    /// If the listener was replaced in between, fail closed without touching the newer listener.
    pub async fn launch_route_for_generation(
        &self, id: &str, port: u16, generation: u64, account: &Account,
    ) -> Result<LaunchRoute, crate::NetworkIssue> {
        let map = self.map.lock().await;
        let relay = map.get(id)
            .filter(|r| r.port == port && r.generation == generation && r.host == std::net::Ipv4Addr::LOCALHOST && r.live())
            .ok_or(crate::NetworkIssue::RelayFailed)?;
        Ok(LaunchRoute {
            port,
            id: id.into(),
            generation: relay.generation,
            stopped: relay.cancel.clone(),
            session: account.session_end(),
            subscription: relay.key.starts_with("gateway").then(|| account.subscription_revision()),
        })
    }

    #[cfg(windows)]
    pub async fn live_port(&self, id: &str) -> Option<u16> {
        self.map.lock().await.get(id)
            .filter(|r| r.host == std::net::Ipv4Addr::LOCALHOST && r.live())
            .map(|r| r.port)
    }

    #[cfg(windows)]
    pub async fn active_generations(&self) -> Vec<u64> {
        self.map.lock().await.values().filter(|r| r.live()).map(|r| r.generation).collect()
    }

    /// Keep stop/rebind serialized with the short, synchronous spawn.
    pub async fn hold_for_launch(&self, route: &LaunchRoute) -> Result<impl Drop + '_, crate::NetworkIssue> {
        let map = self.map.lock().await;
        if route.stopped.is_cancelled() || !map.get(&route.id).is_some_and(|r|
            r.port == route.port && r.host == std::net::Ipv4Addr::LOCALHOST && r.live()) {
            return Err(crate::NetworkIssue::RelayFailed);
        }
        Ok(map)
    }

    pub fn new(protection: Protection) -> Self {
        Self { protection, ..Self::default() }
    }

    /// The check for loopback callbacks from launched programs (the app passes its own).
    pub fn with_launched(mut self, launched: loopback::Check) -> Self {
        self.launched = launched;
        self
    }

    /// Port of the profile's relay, starting (or restarting on an upstream change) as needed.
    /// The port stays the same for the profile: on a restart here and, via `preferred` (saved by the caller),
    /// after the app restarts. An open browser window keeps the port it was started with (a second launch
    /// only hands the URL to the running window), so a new port would leave it with "proxy refused".
    pub async fn ensure(&self, id: &str, up: Upstream, preferred: Option<u16>) -> anyhow::Result<u16> {
        self.ensure_on_inner(id, std::net::Ipv4Addr::LOCALHOST, up, preferred, false).await.map(|(port, _)| port)
    }

    /// Same as `ensure`, but refuses to fall back to a different port when `pinned` is unavailable (#270).
    #[cfg(test)]
    pub async fn ensure_pinned(&self, id: &str, up: Upstream, pinned: u16) -> anyhow::Result<u16> {
        self.ensure_on_inner(id, std::net::Ipv4Addr::LOCALHOST, up, Some(pinned), true).await.map(|(port, _)| port)
    }

    /// Same as `ensure`/`ensure_pinned`, returning `(port, generation)` so a failed caller can undo
    /// only its own claim without stopping a pre-existing or concurrently-joined shared listener.
    pub async fn ensure_claimed(&self, id: &str, up: Upstream, preferred: Option<u16>, pin: bool) -> anyhow::Result<(u16, u64)> {
        self.ensure_on_inner(id, std::net::Ipv4Addr::LOCALHOST, up, preferred, pin).await
    }

    /// `ensure` on another address of this computer: the cage's relay listens on the host side of the WSL network,
    /// which a guest reaches and nothing outside this computer does. The same upstream, the same no-fallback rules.
    #[cfg(any(windows, test))]
    pub async fn ensure_on(&self, id: &str, host: std::net::Ipv4Addr, up: Upstream, preferred: Option<u16>) -> anyhow::Result<u16> {
        self.ensure_on_inner(id, host, up, preferred, false).await.map(|(port, _)| port)
    }

    async fn ensure_on_inner(&self, id: &str, host: std::net::Ipv4Addr, up: Upstream, preferred: Option<u16>, pin: bool) -> anyhow::Result<(u16, u64)> {
        anyhow::ensure!(host.is_loopback() || host.is_private(), "ретранслятор слушает только адрес этого компьютера");
        let mut m = self.map.lock().await;
        if matches!(&up, Upstream::Gateway(account) | Upstream::GatewayApp(account, _) if account.subscription_blocked()) {
            anyhow::bail!("Нет активной подписки");
        }
        let mut want = preferred.filter(|p| *p != 0);
        anyhow::ensure!(!pin || want.is_some(), "неверный порт ретранслятора");
        if let Some(r) = m.get_mut(id) {
            if r.live() && r.key == up.key() && r.host == host {
                if !pin || want == Some(r.port) {
                    r.claims = r.claims.saturating_add(1);
                    return Ok((r.port, r.generation));
                }
                // Never stop a live shared listener on another port for a pinned request.
                anyhow::bail!("Ретранслятор уже работает на порту {}", r.port);
            }
            if !pin {
                want = Some(r.port);
            }
        }
        let cancel = match &up {
            Upstream::Gateway(account) | Upstream::GatewayApp(account, _) => {
                account.session_end().ok_or_else(|| anyhow::anyhow!("Нет активного входа"))?
            }
            Upstream::Direct(_) => CancellationToken::new(),
        };
        // Reserve a different endpoint before cancelling the current listener and its live tunnels.
        // Only a restart on the very same socket has to release it first.
        let same_socket = m.get(id).is_some_and(|r| r.host == host && Some(r.port) == want);
        let reserved = if same_socket { None } else { Some(bind(host, want, pin).await?) };
        if let Some(mut r) = m.remove(id) {
            r.stop().await;
        }
        let listener = match reserved {
            Some(listener) => listener,
            None => bind(host, want, pin).await?,
        };
        let port = listener.local_addr()?.port();
        if host == std::net::Ipv4Addr::LOCALHOST {
            crate::server_connection::register_own_port(port);
        }
        let key = up.key();
        let up = Arc::new(up);
        let protection = self.protection.clone();
        let profile_id = route_profile(id);
        let callbacks = Arc::new(Callbacks { profile_id: profile_id.to_owned(), relay: port, check: self.launched.clone() });
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let refusals = Arc::new(Semaphore::new(32));
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            // Stopping a listener must also close already accepted CONNECTs, including half-open pipes.
            let mut connections = JoinSet::new();
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                    accepted = listener.accept() => accepted,
                };
                let Ok((client, _)) = accepted else {
                    // Transient OS accept errors (e.g. after sleep/wake) must not kill the local relay listener.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    // full: say so (a bounded number of answers at a time; past that the connection just closes)
                    if let Ok(answer) = refusals.clone().try_acquire_owned() {
                        connections.spawn(async move {
                            let _answer = answer;
                            refuse(client).await;
                        });
                    }
                    continue;
                };
                let up = up.clone();
                let protection = protection.clone();
                let callbacks = callbacks.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    let _ = serve(client, &up, &protection, callbacks).await;
                });
            }
            drop(listener);
            connections.shutdown().await;
        });
        let generation = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
        m.insert(id.to_string(), Relay { port, host, key, cancel, task: Some(task), generation, claims: 1 });
        Ok((port, generation))
    }

    /// Undo one `ensure` claim on listener `generation`, stopping it only when no other caller holds a claim.
    pub async fn release_claim(&self, id: &str, generation: u64) {
        let mut map = self.map.lock().await;
        let stop = match map.get_mut(id) {
            Some(relay) if relay.generation == generation && relay.live() => {
                relay.claims = relay.claims.saturating_sub(1);
                relay.claims == 0
            }
            _ => false,
        };
        if stop {
            if let Some(mut relay) = map.remove(id) {
                relay.stop().await;
            }
        }
    }

    /// Like `release_claim`, but never stops a listener whose last remaining claim belongs to an earlier caller.
    pub async fn release_route(&self, route: &LaunchRoute, allow_stop: bool) {
        if route.stopped.is_cancelled() {
            return;
        }
        let mut map = self.map.lock().await;
        let stop = match map.get_mut(route.id()) {
            Some(relay) if relay.generation == route.generation && relay.live() => {
                if allow_stop {
                    relay.claims = relay.claims.saturating_sub(1);
                    relay.claims == 0
                } else {
                    if relay.claims > 1 {
                        relay.claims -= 1;
                    }
                    false
                }
            }
            _ => false,
        };
        if stop {
            if let Some(mut relay) = map.remove(route.id()) {
                relay.stop().await;
            }
        }
    }

    pub async fn stop(&self, id: &str) {
        if let Some(mut r) = self.map.lock().await.remove(id) {
            r.stop().await;
        }
    }

    #[cfg(windows)]
    pub async fn stop_route(&self, route: &LaunchRoute) {
        let mut map = self.map.lock().await;
        if !route.stopped.is_cancelled() {
            if let Some(mut relay) = map.remove(route.id()) {
                relay.stop().await;
            }
        }
    }

    pub async fn stop_profile(&self, profile_id: &str) {
        let prefix = format!("{profile_id}#");
        let mut map = self.map.lock().await;
        let ids: Vec<_> = map.keys()
            .filter(|k| k.as_str() == profile_id || k.starts_with(&prefix))
            .cloned()
            .collect();
        for id in ids {
            if let Some(mut r) = map.remove(&id) {
                r.stop().await;
            }
        }
    }

    #[cfg(windows)]
    pub async fn stop_suffix(&self, suffix: &str) {
        let mut map = self.map.lock().await;
        let ids: Vec<_> = map.keys()
            .filter(|k| k.ends_with(suffix))
            .cloned()
            .collect();
        for id in ids {
            if let Some(mut r) = map.remove(&id) {
                r.stop().await;
            }
        }
    }

    pub async fn stop_subscription(&self) {
        let mut map = self.map.lock().await;
        let ids: Vec<_> = map.iter().filter(|(_, relay)| relay.key == "gateway" || relay.key.starts_with("gateway:app:"))
            .map(|(id, relay)| {
                relay.cancel.cancel();
                id.clone()
            }).collect();
        for id in ids {
            if let Some(mut relay) = map.remove(&id) { relay.stop().await; }
        }
    }

    pub async fn stop_all(&self) {
        let mut map = self.map.lock().await;
        for relay in map.values() {
            relay.cancel.cancel();
        }
        for (_, mut relay) in map.drain() {
            relay.stop().await;
        }
    }
}

/// Bind `host` (127.0.0.1 for a profile) on the wanted port, or on a free one if it is taken by someone else.
/// When `pin` is true (an open Camoufox window is bound to `want`), refuse to fall back to another port (#270).
async fn bind(host: std::net::Ipv4Addr, want: Option<u16>, pin: bool) -> std::io::Result<TcpListener> {
    if let Some(p) = want {
        // the previous listener of this profile may still be closing (seen on macOS): retry briefly
        for _ in 0..10 {
            if let Ok(l) = TcpListener::bind((host, p)).await {
                return Ok(l);
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        if pin {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "порт открытого браузера профиля занят другой программой",
            ));
        }
    }
    TcpListener::bind((host, 0)).await
}

/// Read an HTTP head (up to \r\n\r\n). Returns head bytes and any extra bytes already read.
async fn read_head(s: &mut TcpStream) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("closed");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("head too large");
        }
    }
}

/// Plain-http request through a proxy: absolute URI -> (target host:port, origin-form head with Connection: close).
fn plain_http(text: &str) -> Option<(String, String)> {
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let (method, uri, ver) = (parts.next()?, parts.next()?, parts.next().unwrap_or("HTTP/1.1"));
    let rest = uri.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:80") };
    let mut out = format!("{method} {path} {ver}\r\n");
    for line in lines {
        let l = line.to_ascii_lowercase();
        if line.is_empty() || l.starts_with("proxy-") || l.starts_with("connection:") || l.starts_with("keep-alive:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    Some((target, out))
}

fn valid_target(t: &str) -> bool {
    let Some((h, p)) = t.rsplit_once(':') else { return false };
    !h.is_empty() && h.len() <= 253 && p.parse::<u16>().map(|x| x > 0).unwrap_or(false)
        && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-[]:".contains(c))
}

async fn serve(mut client: TcpStream, up: &Upstream, protection: &Protection, callbacks: Arc<Callbacks>) -> anyhow::Result<()> {
    client.set_nodelay(true).ok();
    let Some((target, reply, first_bytes)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut client)).await?? else {
        return Ok(());
    };
    tunnel(client, up, protection, callbacks, &target, reply, first_bytes).await
}

async fn handshake(client: &mut TcpStream) -> anyhow::Result<Option<(String, Reply, Vec<u8>)>> {
    let mut first = [0];
    if client.peek(&mut first).await? == 0 {
        return Ok(None);
    }
    if first[0] == 5 {
        return Ok(socks_target(client).await?.map(|target| (target, Reply::Socks, Vec::new())));
    }
    let (head, rest) = read_head(client).await?;
    let text = String::from_utf8_lossy(&head).to_string();
    let first = text.lines().next().unwrap_or("").to_string();
    let connect = first.starts_with("CONNECT ");
    let (target, first_bytes) = if connect {
        (first.split_whitespace().nth(1).unwrap_or("").to_string(), rest)
    } else {
        match plain_http(&text) {
            Some((t, h)) => {
                let mut b = h.into_bytes();
                b.extend_from_slice(&rest);
                (t, b)
            }
            None => {
                client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await.ok();
                anyhow::bail!("bad request");
            }
        }
    };
    if !valid_target(&target) {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await.ok();
        anyhow::bail!("bad target");
    }
    let reply = if connect {
        let id = text.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if !key.eq_ignore_ascii_case("x-antidex-check") { return None; }
            uuid::Uuid::parse_str(value.trim()).ok()
        });
        Reply::HttpConnect(id)
    } else { Reply::HttpForward };
    Ok(Some((target, reply, first_bytes)))
}

async fn socks_reply(client: &mut TcpStream, status: u8) -> std::io::Result<()> {
    // The remote proxy performs the connect, so its local bind address is unavailable.
    client.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn socks_target(client: &mut TcpStream) -> anyhow::Result<Option<String>> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    let mut methods = vec![0; greeting[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    client.write_all(&[5, 0]).await?;

    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut bytes = [0; 4];
            client.read_exact(&mut bytes).await?;
            std::net::Ipv4Addr::from(bytes).to_string()
        }
        3 => {
            let len = client.read_u8().await?;
            let mut name = vec![0; len as usize];
            client.read_exact(&mut name).await?;
            // Pass DNS names upstream as supplied. Never resolve them on the client.
            if name.iter().all(|b| b.is_ascii_alphanumeric() || b".-".contains(b)) {
                String::from_utf8(name)?
            } else {
                String::new()
            }
        }
        4 => {
            let mut bytes = [0; 16];
            client.read_exact(&mut bytes).await?;
            format!("[{}]", std::net::Ipv6Addr::from(bytes))
        }
        _ => {
            socks_reply(client, 8).await?;
            return Ok(None);
        }
    };
    let port = client.read_u16().await?;
    let target = format!("{host}:{port}");
    let status = if request[0] != 5 || request[2] != 0 {
        1 // general failure
    } else if request[1] != 1 {
        7 // command not supported (including BIND and UDP ASSOCIATE)
    } else if !valid_target(&target) {
        8 // invalid destination address
    } else {
        return Ok(Some(target));
    };
    socks_reply(client, status).await?;
    Ok(None)
}

#[derive(Clone, Copy)]
enum Reply {
    HttpConnect(Option<uuid::Uuid>),
    HttpForward,
    Socks,
}

impl Reply {
    async fn connected(self, client: &mut TcpStream) -> std::io::Result<()> {
        match self {
            Self::HttpConnect(_) => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await,
            Self::HttpForward => Ok(()),
            Self::Socks => socks_reply(client, 0).await,
        }
    }

    async fn failed(self, client: &mut TcpStream) {
        let _ = match self {
            Self::HttpConnect(_) | Self::HttpForward => client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await,
            Self::Socks => socks_reply(client, 1).await,
        };
    }
}

fn callback_path(first: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(first.split(|&b| b == b'\r').next()?).ok()?;
    let path = line.strip_prefix("GET ")?.split_once(' ')?.0;
    (path.starts_with('/') && !path.bytes().any(|b| b.is_ascii_control())).then_some(path)
}

async fn tunnel(mut client: TcpStream, up: &Upstream, protection: &Protection, callbacks: Arc<Callbacks>, target: &str, reply: Reply, first: Vec<u8>) -> anyhow::Result<()> {
    if let Some(port) = loopback::target_port(target) {
        let path = if matches!(reply, Reply::HttpForward) { callback_path(&first).map(str::to_owned) } else { None };
        let permit = tokio::task::spawn_blocking(move || {
            loopback::authorize(&callbacks.check, &callbacks.profile_id, callbacks.relay, port, path.as_deref())
        }).await.ok().flatten();
        if let Some(permit) = permit {
            return via_local(client, target, reply, first, permit).await;
        }
        // A denied local destination must never reach either upstream, even as a tunnel.
        reply.failed(&mut client).await;
        return Ok(());
    }
    match up {
        Upstream::Gateway(acc) => via_gateway(client, acc, None, protection, target, reply, first).await,
        Upstream::GatewayApp(acc, app) => via_gateway(client, acc, Some(app.as_str()), protection, target, reply, first).await,
        Upstream::Direct(p) => via_proxy(client, p, protection, target, reply, first).await,
    }
}

/// A loopback callback to a program Antidex launched (loopback.rs): straight to the local port, never upstream.
async fn via_local(mut client: TcpStream, target: &str, reply: Reply, first: Vec<u8>, permit: loopback::Permit) -> anyhow::Result<()> {
    let single = permit.single_request();
    let connect = async {
        let port = loopback::target_port(target)?;
        let host = target.rsplit_once(':')?.0.trim_matches(['[', ']']);
        let socket = if host.eq_ignore_ascii_case("localhost") {
            let addrs = [std::net::SocketAddr::from(([127, 0, 0, 1], port)), (std::net::Ipv6Addr::LOCALHOST, port).into()];
            TcpStream::connect(addrs.as_slice()).await.ok()?
        } else {
            let ip = host.parse::<std::net::IpAddr>().ok()?.to_canonical();
            TcpStream::connect((ip, port)).await.ok()?
        };
        // Keep this exact socket. Even the buffered request and CONNECT success
        // must wait for the OS to identify the server end of the established pair.
        tokio::task::spawn_blocking(move || permit.verify(&socket).then_some(socket)).await.ok()?
    };
    let mut local = match tokio::time::timeout(Duration::from_secs(5), connect).await {
        Ok(Some(local)) => local,
        _ => {
            reply.failed(&mut client).await;
            anyhow::bail!("unverified local program connection");
        }
    };
    local.set_nodelay(true).ok();
    if single {
        // A callback grants one GET, never a bidirectional tunnel or a second
        // pipelined request. Rebuild the head from the exact path we checked.
        let path = callback_path(&first).ok_or_else(|| anyhow::anyhow!("invalid callback"))?;
        local.write_all(format!("GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        tokio::time::timeout(IDLE_TIMEOUT, tokio::io::copy(&mut local, &mut client)).await??;
        return Ok(());
    }
    reply.connected(&mut client).await?;
    if !first.is_empty() {
        local.write_all(&first).await?;
    }
    pipe(&mut client, &mut local, IDLE_TIMEOUT).await;
    Ok(())
}

fn classify_gateway<T>(result: &anyhow::Result<T>) -> Option<Failure> {
    result.as_ref().err().map(|error| match error.downcast_ref::<WsError>() {
        Some(WsError::Io(_) | WsError::Tls(_) | WsError::ConnectionClosed
            | WsError::Protocol(ProtocolError::HandshakeIncomplete | ProtocolError::ResetWithoutClosingHandshake)) => Failure::Transport,
        Some(WsError::Http(response)) if matches!(response.status().as_u16(), 429 | 502..=504) => Failure::Unavailable,
        _ if error.downcast_ref::<std::io::Error>().is_some() => Failure::Transport,
        _ => Failure::Permanent,
    })
}

// One deadline covers the token, DNS, handshakes and all retry pauses.
const GATEWAY_BUDGET: Duration = Duration::from_secs(18);
const WS_ATTEMPT: Duration = Duration::from_secs(5);

#[test]
fn direct_attempts_fit_before_the_exit_deadline() {
    assert!(WS_ATTEMPT * 3 + Duration::from_millis(1600) < GATEWAY_BUDGET);
    assert!(GATEWAY_BUDGET + Duration::from_secs(3) <= crate::geo::EXIT_TIMEOUT);
}

fn gateway_issue(error: &anyhow::Error) -> crate::NetworkIssue {
    use crate::NetworkIssue::*;
    match error.downcast_ref::<WsError>() {
        Some(WsError::Tls(_)) => GatewayTls,
        Some(WsError::Io(err)) if err.kind() == std::io::ErrorKind::InvalidData => GatewayTls,
        Some(WsError::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut => GatewayTimeout,
        Some(WsError::Io(_)) => GatewayUnavailable,
        _ => GatewayWs,
    }
}

async fn via_gateway(mut client: TcpStream, acc: &Account, app_key: Option<&str>, protection: &Protection, target: &str, reply: Reply, first: Vec<u8>) -> anyhow::Result<()> {
    let probe = match reply { Reply::HttpConnect(id) => id, _ => None };
    let session = acc.session_end();
    let sub_rev = acc.subscription_revision();
    let report = |started, result: &anyhow::Result<_>| {
        if matches!(result.as_ref().err().and_then(|e| e.downcast_ref::<WsError>()),
            Some(WsError::Http(response)) if response.status().as_u16() == 402) {
            // The account worker drains this connection's JoinSet from outside.
            acc.payment_required_at(session.as_ref(), sub_rev);
        }
        if probe.is_some() {
            let issue = result.as_ref().err().map(gateway_issue);
            crate::geo::gateway_result(probe, issue);
            crate::diagnostics::record(crate::diagnostics::Stage::Gateway, started, issue.map(|i| i.reason().0),
                acc.server.transport().1);
        }
    };
    let connect = async {
        for auth_try in 0..2 {
            let token = acc.access().await.map_err(anyhow::Error::msg)?;
            let build_req = |base: &str| -> anyhow::Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
                let mut url = reqwest::Url::parse(&format!("{base}/gw/tunnel"))?;
                let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
                url.set_scheme(scheme).map_err(|_| anyhow::anyhow!("invalid gateway URL scheme"))?;
                url.query_pairs_mut().append_pair("target", target);
                if let Some(app) = app_key {
                    url.query_pairs_mut().append_pair("app", app);
                }
                let mut req = url.as_str().into_client_request()?;
                req.headers_mut().insert("Authorization", format!("Bearer {token}").parse()?);
                Ok(req)
            };
            let res = acc.server.retry(acc.server.order(), 3, RequestKind::Read, |base| {
                let req = build_req(&base);
                async move {
                    let started = std::time::Instant::now();
                    let result = async {
                        let (ws, _) = tokio::time::timeout(WS_ATTEMPT, tokio_tungstenite::connect_async(req?))
                            .await.map_err(|_| WsError::Io(std::io::ErrorKind::TimedOut.into()))??;
                        anyhow::Ok(ws)
                    }.await;
                    report(started, &result);
                    result
                }
            }, classify_gateway).await;
            let is_401 = matches!(
                res.as_ref().err().and_then(|e| e.downcast_ref::<WsError>()),
                Some(WsError::Http(response)) if response.status().as_u16() == 401
            );
            if auth_try == 0 && is_401 {
                // Access token may have expired while the laptop slept; refresh once and retry.
                acc.invalidate_access(&token);
                continue;
            }
            return res;
        }
        unreachable!()
    };
    let connected = tokio::time::timeout(GATEWAY_BUDGET, connect).await.unwrap_or_else(|_| {
        crate::geo::gateway_result(probe, Some(crate::NetworkIssue::GatewayTimeout));
        Err(WsError::Io(std::io::ErrorKind::TimedOut.into()).into())
    });
    let ws = match connected {
        Ok(ws) => ws,
        Err(error) => {
            protection.invalidate();
            reply.failed(&mut client).await;
            return Err(error);
        }
    };
    reply.connected(&mut client).await?;
    let (mut sink, mut stream) = ws.split();
    if !first.is_empty() {
        if let Err(error) = sink.send(Message::Binary(first.into())).await {
            protection.invalidate();
            return Err(error.into());
        }
    }
    let (mut cr, mut cw) = client.into_split();
    let activity = Activity::new();
    let (up_activity, down_activity) = (activity.clone(), activity.clone());
    let up = async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = cr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            up_activity.touch();
            if sink.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                protection.invalidate();
                break;
            }
        }
        let _ = sink.close().await;
    };
    let down = async move {
        // Server sends WS Ping every 20s; 75s without any frame means the tunnel is half-open (e.g. after sleep).
        const WS_LIVENESS: Duration = Duration::from_secs(75);
        while let Ok(Some(msg)) = tokio::time::timeout(WS_LIVENESS, stream.next()).await {
            match msg {
                Ok(Message::Binary(b)) => {
                    // only data counts as activity: the gateway's pings keep the socket, not an idle tunnel, alive
                    down_activity.touch();
                    if cw.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) => break,
                Err(_) => {
                    protection.invalidate();
                    break;
                }
                _ => {}
            }
        }
        let _ = cw.shutdown().await;
    };
    // A dropped socket ends this stream. The listener stays up and opens a fresh tunnel for the next client.
    let both = async move {
        tokio::pin!(down);
        tokio::select! {
            _ = &mut down => {},
            _ = up => (&mut down).await,
        }
    };
    tokio::select! {
        _ = both => {},
        _ = activity.idle(IDLE_TIMEOUT) => {},
    }
    Ok(())
}

/// Bytes both ways between two sockets until both sides are done or nothing moves for `idle` (half-close passed on,
/// like `copy_bidirectional`).
async fn pipe(a: &mut TcpStream, b: &mut TcpStream, idle: Duration) {
    async fn copy(from: &mut (impl AsyncReadExt + Unpin), to: &mut (impl AsyncWriteExt + Unpin), activity: &Activity) {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = from.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            activity.touch();
            if to.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    }
    let activity = Activity::new();
    let (mut ar, mut aw) = a.split();
    let (mut br, mut bw) = b.split();
    tokio::select! {
        _ = async { tokio::join!(copy(&mut ar, &mut bw, &activity), copy(&mut br, &mut aw, &activity)) } => {},
        _ = activity.idle(idle) => {},
    }
}

fn auth_header(up: &ProxyCfg) -> String {
    if up.user.is_empty() {
        return String::new();
    }
    let b = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", up.user, up.pass));
    format!("Proxy-Authorization: Basic {b}\r\n")
}

async fn via_proxy(mut client: TcpStream, up: &ProxyCfg, protection: &Protection, target: &str, reply: Reply, first: Vec<u8>) -> anyhow::Result<()> {
    let connect = async {
        anyhow::ensure!(up.kind == "http", "Для собственного прокси нужен адрес HTTP-прокси.");
        let mut upstream = TcpStream::connect((up.host.as_str(), up.port)).await?;
        upstream.set_nodelay(true).ok();
        upstream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n", auth_header(up)).as_bytes()).await?;
        let (head, extra) = read_head(&mut upstream).await?;
        anyhow::Ok((upstream, head, extra))
    };
    let connect = tokio::time::timeout(Duration::from_secs(15), connect).await
        .unwrap_or_else(|error| Err(error.into()));
    let (mut upstream, resp, extra) = match connect {
        Ok(connection) => connection,
        Err(error) => {
            protection.invalidate();
            if matches!(reply, Reply::Socks) {
                reply.failed(&mut client).await;
            }
            return Err(error);
        }
    };
    let response = String::from_utf8_lossy(&resp);
    let status = response.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        protection.invalidate();
        reply.failed(&mut client).await;
        anyhow::bail!("upstream refused: {status}");
    }
    reply.connected(&mut client).await?;
    if !extra.is_empty() {
        client.write_all(&extra).await?;
    }
    if !first.is_empty() {
        if let Err(error) = upstream.write_all(&first).await {
            protection.invalidate();
            return Err(error.into());
        }
    }
    pipe(&mut client, &mut upstream, IDLE_TIMEOUT).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(user: &str) -> Upstream {
        Upstream::Direct(ProxyCfg { kind: "http".into(), host: "127.0.0.1".into(), port: 9, user: user.into(), pass: String::new() })
    }

    #[tokio::test]
    async fn subscription_stop_drains_gateway_and_cage_but_keeps_custom() {
        let relays = Relays::default();
        let account = Arc::new(crate::account::tests::signed_in("127.0.0.1:9".parse().unwrap()));
        let gateway = Upstream::Gateway(account.clone());
        let port = relays.ensure("A", gateway.clone(), None).await.unwrap();
        let cage = relays.ensure("A#cage", gateway.clone(), None).await.unwrap();
        let own = relays.ensure("B", direct("admin"), None).await.unwrap();
        let mut clients = [socks_client(port).await, socks_client(cage).await];
        account.payment_required(account.session_end().as_ref());
        relays.stop_subscription().await;
        relays.stop_subscription().await;
        for client in &mut clients {
            let read = tokio::time::timeout(Duration::from_secs(2), client.read_u8()).await.unwrap();
            assert!(read.is_err());
        }
        for closed in [port, cage] {
            TcpListener::bind(("127.0.0.1", closed)).await.unwrap();
        }
        assert!(relays.ensure("A", gateway, None).await.is_err());
        drop(socks_client(own).await);
        relays.stop_all().await;
    }

    #[tokio::test]
    async fn direct_gateway_carries_app_bytes_only_after_websocket_upgrade() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = Arc::new(crate::account::tests::signed_in(server.local_addr().unwrap()));
        let relays = Relays::default();
        let port = relays.ensure("fixture", Upstream::Gateway(account), None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client.write_all(b"CONNECT remote-only.invalid:443 HTTP/1.1\r\n\r\nping").await.unwrap();
            let (socket, _) = server.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            assert!(read_head(&mut client).await.unwrap().0.starts_with(b"HTTP/1.1 200 "));
            let mut data = Vec::new();
            while data.len() < 4 {
                let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else { panic!("expected binary data") };
                data.extend_from_slice(&bytes);
            }
            assert_eq!(data, b"ping");
            ws.send(Message::Binary(b"pong".to_vec().into())).await.unwrap();
            let mut answer = [0; 4];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"pong");
        }).await.unwrap();
        relays.stop_all().await;
    }

    #[tokio::test]
    async fn websocket_402_signals_cutoff_without_waiting_for_listener_shutdown() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = Arc::new(crate::account::tests::signed_in(server.local_addr().unwrap()));
        let relays = Relays::default();
        let port = relays.ensure("A", Upstream::Gateway(account.clone()), None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client.write_all(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n").await.unwrap();
            let (mut socket, _) = server.accept().await.unwrap();
            let header = crate::downloads::tests::header(&mut socket).await;
            assert!(header.starts_with("GET /gw/tunnel?"));
            socket.write_all(b"HTTP/1.1 402 Payment Required\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            drop(socket);
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert!(account.subscription_blocked() && account.logged_in());
            relays.stop_subscription().await;
        }).await.unwrap();
    }

    async fn fake_proxy() -> (TcpListener, Upstream) {
        let proxy = bind(std::net::Ipv4Addr::LOCALHOST, None, false).await.unwrap();
        let Upstream::Direct(mut cfg) = direct("") else { unreachable!() };
        cfg.port = proxy.local_addr().unwrap().port();
        (proxy, Upstream::Direct(cfg))
    }

    async fn socks_client(port: u16) -> TcpStream {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&[5, 2, 2, 0]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        client
    }

    async fn read_socks_reply(client: &mut TcpStream, status: u8) {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, status, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn socks_and_http_tunnel_on_the_same_port() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (proxy, up) = fake_proxy().await;
            let relays = Relays::default();
            let port = relays.ensure("p", up, None).await.unwrap();
            let upstream = tokio::spawn(async move {
                // The hostname need not resolve locally. The upstream sees it in CONNECT.
                for target in ["remote-only.invalid:443", "192.0.2.1:80", "[2001:db8::1]:443", "http.invalid:443"] {
                    let (mut stream, _) = proxy.accept().await.unwrap();
                    let (head, _) = read_head(&mut stream).await.unwrap();
                    assert_eq!(String::from_utf8(head).unwrap(), format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nworld").await.unwrap();
                    let mut data = [0; 5];
                    stream.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"hello");
                }
            });
            let name = b"remote-only.invalid";
            let mut domain = vec![5, 1, 0, 3, name.len() as u8];
            domain.extend_from_slice(name);
            domain.extend_from_slice(&443u16.to_be_bytes());
            let ipv4 = vec![5, 1, 0, 1, 192, 0, 2, 1, 0, 80];
            let mut ipv6 = vec![5, 1, 0, 4];
            ipv6.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
            ipv6.extend_from_slice(&443u16.to_be_bytes());
            for mut header in [domain, ipv4, ipv6] {
                let mut client = socks_client(port).await;
                header.extend_from_slice(b"hello");
                client.write_all(&header).await.unwrap();
                read_socks_reply(&mut client, 0).await;
                let mut data = [0; 5];
                client.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"world");
            }
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client.write_all(b"CONNECT http.invalid:443 HTTP/1.1\r\n\r\nhello").await.unwrap();
            let (head, mut rest) = read_head(&mut client).await.unwrap();
            assert_eq!(head, b"HTTP/1.1 200 Connection established\r\n\r\n");
            client.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"world");
            upstream.await.unwrap();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn socks_rejects_unsupported_requests_and_reports_upstream_failure() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (proxy, up) = fake_proxy().await;
            let relays = Relays::default();
            let port = relays.ensure("p", up, None).await.unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client.write_all(&[5, 1, 2]).await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0xff]);
            for cmd in [2, 3] {
                let mut client = socks_client(port).await;
                client.write_all(&[5, cmd, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                read_socks_reply(&mut client, 7).await;
            }
            let mut client = socks_client(port).await;
            client.write_all(&[5, 1, 0, 2]).await.unwrap();
            read_socks_reply(&mut client, 8).await;
            let upstream = tokio::spawn(async move {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let (head, _) = read_head(&mut stream).await.unwrap();
                assert!(head.starts_with(b"CONNECT 192.0.2.1:80 "));
                stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await.unwrap();
            });
            let mut client = socks_client(port).await;
            client.write_all(&[5, 1, 0, 1, 192, 0, 2, 1, 0, 80]).await.unwrap();
            read_socks_reply(&mut client, 1).await;
            upstream.await.unwrap();
        }).await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "smoke test requires Windows curl.exe"]
    async fn curl_uses_the_profile_relay() {
        use crate::apps::{self, LaunchOptions, Program};
        use crate::geo::Geo;
        let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/curl.exe");
        let program = Program::new(curl).unwrap();
        let (proxy, up) = fake_proxy().await;
        let relays = Relays::default();
        let port = relays.ensure("p", up, None).await.unwrap();
        let upstream = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let (head, _) = read_head(&mut stream).await.unwrap();
                assert!(head.starts_with(b"CONNECT exit.proxy-smoke.invalid:80 HTTP/1.1\r\n"));
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let (head, _) = read_head(&mut stream).await.unwrap();
                assert!(head.starts_with(b"GET /ip HTTP/1.1\r\n"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n203.0.113.24\n").await.unwrap();
            }
        });
        let exit = Geo { ip: "203.0.113.24".into(), country: "DE".into(), timezone: "Europe/Berlin".into(), ..Geo::default() };
        for socks in [false, true] {
            let mut args = vec!["-q".into(), "--silent".into(), "--show-error".into(), "--max-time".into(), "5".into()];
            if socks {
                args.extend(["--proxy".into(), format!("socks5h://127.0.0.1:{port}")]);
            }
            args.push("http://exit.proxy-smoke.invalid/ip".into());
            let options = LaunchOptions { args, chromium: false, java: false, capture: true };
            let output = apps::collect(apps::start(&program, &options, port, &exit, "profile-test").unwrap()).await.unwrap();
            assert!(output.success, "{}", output.stderr);
            assert_eq!(output.stdout.trim(), exit.ip);
        }
        upstream.await.unwrap();
    }

    /// A connected pair of sockets on loopback.
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = bind(std::net::Ipv4Addr::LOCALHOST, None, false).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connect = tokio::spawn(async move { TcpStream::connect(("127.0.0.1", port)).await.unwrap() });
        let (accepted, _) = listener.accept().await.unwrap();
        (connect.await.unwrap(), accepted)
    }

    #[tokio::test]
    async fn an_idle_tunnel_is_closed_and_a_busy_one_is_not() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            // client ⇄ (inner | near) ⇄ far: the relay pipes inner and near
            let (mut client, mut inner) = socket_pair().await;
            let (mut near, mut far) = socket_pair().await;
            let piping = tokio::spawn(async move { pipe(&mut inner, &mut near, std::time::Duration::from_millis(400)).await });
            // traffic within the limit keeps it open
            for _ in 0..3 {
                client.write_all(b"ping").await.unwrap();
                let mut got = [0u8; 4];
                far.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"ping");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            // then silence: the pipe ends and both sides see the close
            piping.await.unwrap();
            let mut rest = Vec::new();
            assert_eq!(far.read_to_end(&mut rest).await.unwrap(), 0);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn a_full_relay_answers_busy_instead_of_dropping() {
        for (hello, expected) in [(&b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"[..], &b"HTTP/1.1 503 "[..]), (&[5u8, 1, 0][..], &[5u8, 0xff][..])] {
            let (mut client, server_side) = socket_pair().await;
            client.write_all(hello).await.unwrap();
            let refusing = tokio::spawn(refuse(server_side));
            let mut answer = Vec::new();
            let _ = client.read_to_end(&mut answer).await;
            assert!(answer.starts_with(expected), "{answer:?}");
            drop(client);
            refusing.await.unwrap();
        }
    }

    #[tokio::test]
    async fn profile_stop_and_logout_close_already_established_relay_connections() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let relays = Relays::default();
            let (proxy, upstream) = fake_proxy().await;
            let mut sockets = Vec::new();
            for id in ["first", "second"] {
                let port = relays.ensure(id, upstream.clone(), None).await.unwrap();
                let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                client.write_all(b"CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid:443\r\n\r\n").await.unwrap();
                let (mut remote, _) = proxy.accept().await.unwrap();
                read_head(&mut remote).await.unwrap();
                remote.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                assert!(read_head(&mut client).await.unwrap().0.starts_with(b"HTTP/1.1 200 "));
                sockets.push((client, remote));
            }
            relays.stop("first").await;
            let mut byte = [0];
            assert!(matches!(sockets[0].0.read(&mut byte).await, Ok(0) | Err(_)));
            assert!(matches!(sockets[0].1.read(&mut byte).await, Ok(0) | Err(_)));
            sockets[1].0.write_all(b"x").await.unwrap();
            assert_eq!(sockets[1].1.read_u8().await.unwrap(), b'x');
            relays.stop_all().await;
            assert!(matches!(sockets[1].0.read(&mut byte).await, Ok(0) | Err(_)));
            assert!(matches!(sockets[1].1.read(&mut byte).await, Ok(0) | Err(_)));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn port_survives_restart() {
        let r = Relays::default();
        let a = r.ensure("p", direct("a"), None).await.unwrap();
        assert_eq!(r.ensure("p", direct("a"), None).await.unwrap(), a);
        // upstream changed -> relay restarts on the same port
        assert_eq!(r.ensure("p", direct("b"), None).await.unwrap(), a);
        // app restart: a new set of relays takes the saved port
        r.stop("p").await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let r2 = Relays::default();
        assert_eq!(r2.ensure("p", direct("b"), Some(a)).await.unwrap(), a);
        // saved port taken by someone else -> a free one, no error
        let r3 = Relays::default();
        assert_ne!(r3.ensure("q", direct("b"), Some(a)).await.unwrap(), a);
    }

    /// The cage's relay listens where it is told (only this computer's addresses), and moving it restarts it.
    #[tokio::test]
    async fn a_relay_can_listen_on_another_local_address_only() {
        let relays = Relays::default();
        let port = relays.ensure_on("c", std::net::Ipv4Addr::LOCALHOST, direct(""), None).await.unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        assert!(relays.ensure_on("c", std::net::Ipv4Addr::new(8, 8, 8, 8), direct(""), None).await.is_err(), "a public address");
        // the same upstream on the same address: the same running relay
        assert_eq!(relays.ensure_on("c", std::net::Ipv4Addr::LOCALHOST, direct(""), None).await.unwrap(), port);
        relays.stop("c").await;
    }

    #[tokio::test]
    async fn denied_loopback_never_connects_to_the_destination_or_upstream() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = local.local_addr().unwrap().port();
            let (proxy, up) = fake_proxy().await;
            let relays = Relays::default();
            let relay = relays.ensure("denied", up, None).await.unwrap();
            let requests = async {
                for request in [
                    format!("GET http://localhost:{port}/cb?code=fixture HTTP/1.1\r\n\r\n"),
                    format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),
                    format!("CONNECT [::1]:{port} HTTP/1.1\r\n\r\n"),
                ] {
                    let mut client = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
                    client.write_all(request.as_bytes()).await.unwrap();
                    let mut response = Vec::new();
                    client.read_to_end(&mut response).await.unwrap();
                    assert!(response.starts_with(b"HTTP/1.1 502 "));
                }
                let mut client = socks_client(relay).await;
                let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
                request.extend_from_slice(&port.to_be_bytes());
                client.write_all(&request).await.unwrap();
                read_socks_reply(&mut client, 1).await;
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            };
            tokio::select! {
                biased;
                _ = proxy.accept() => panic!("denied loopback reached the upstream proxy"),
                _ = local.accept() => panic!("denied loopback reached the local listener"),
                () = requests => {}
            }
        }).await.unwrap();
    }

    /// A loopback callback reaches a port only when the check says a launched program listens there.
    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn loopback_callbacks_reach_only_launched_programs() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let program = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = program.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut stream, _) = program.accept().await.unwrap();
                let mut ping = [0; 4];
                stream.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
                stream.write_all(b"pong").await.unwrap();
            });
            let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\nping");
            // allowed: the callback is connected locally and the answer comes back
            let allowed = Relays::default().with_launched(Arc::new(move |p, _| p == port));
            let relay = allowed.ensure("p", direct(""), None).await.unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert!(answer.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&answer));
            assert!(answer.ends_with(b"pong"), "{}", String::from_utf8_lossy(&answer));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn loopback_wrong_established_owner_receives_no_bytes_or_success() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            for reply in [Reply::HttpConnect(None), Reply::HttpForward, Reply::Socks] {
                let (mut client, inside) = socket_pair().await;
                let permit = loopback::Permit::for_pid(target.port(), std::process::id().wrapping_add(1));
                let attempt = tokio::spawn(async move {
                    via_local(inside, &target.to_string(), reply, b"GET /callback?code=fixture HTTP/1.1\r\n\r\n".to_vec(), permit).await
                });
                let (mut peer, _) = listener.accept().await.unwrap();
                assert!(attempt.await.unwrap().is_err());
                let mut bytes = Vec::new();
                peer.read_to_end(&mut bytes).await.unwrap();
                assert!(bytes.is_empty());
                if matches!(reply, Reply::Socks) {
                    read_socks_reply(&mut client, 1).await;
                } else {
                    assert!(read_head(&mut client).await.unwrap().0.starts_with(b"HTTP/1.1 502 "));
                }
            }
        }).await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn dedicated_browser_relay_accepts_only_its_profile_port_and_oauth_state() {
        let program = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = program.local_addr().unwrap();
        let relays = Relays::default().with_launched(Arc::new(|port, request| {
            request.is_some_and(|path| loopback::awaited_callback(port, path, || {
                loopback::loopback_allowed(port, &|pid| pid == std::process::id())
            }))
        }));
        let account = Arc::new(crate::account::tests::signed_in("127.0.0.1:9".parse().unwrap()));
        let relay = relays.ensure("p#app:browser", Upstream::GatewayApp(account, "browser".into()), None).await.unwrap();
        let register = |profile, port, state| loopback::await_callback_for_profile(
            &format!("https://example.invalid/login?redirect_uri=http://{target}/cb&state={state}"), profile, port,
        );
        register("other", relay, "foreign");
        register("p", relay - 1, "wrong-port");
        register("p", relay, "valid");
        for state in ["foreign", "wrong-port", "unknown", "valid"] {
            let mut client = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
            let request = format!("GET http://{target}/cb?state={state} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            if state == "valid" {
                let (mut peer, _) = tokio::time::timeout(Duration::from_secs(3), program.accept()).await.unwrap().unwrap();
                assert!(read_head(&mut peer).await.unwrap().0.starts_with(b"GET /cb?state=valid "));
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                assert!(read_head(&mut client).await.unwrap().0.starts_with(b"HTTP/1.1 200 "));
            } else {
                assert!(read_head(&mut client).await.unwrap().0.starts_with(b"HTTP/1.1 502 "));
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn loopback_callback_allows_one_get_without_pipelining_or_upstream_replay() {
        async fn check(pipelined: bool) {
            let program = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = program.local_addr().unwrap();
            let relays = Relays::default().with_launched(Arc::new(|port, request| {
                request.is_some_and(|path| loopback::awaited_callback(port, path, || {
                    loopback::loopback_allowed(port, &|pid| pid == std::process::id())
                }))
            }));
            let (proxy, upstream) = fake_proxy().await;
            let relay = relays.ensure("p", upstream, None).await.unwrap();
            let link = format!("https://example.invalid/login?redirect_uri=http://{target}/cb&state=one");
            loopback::await_callback_for_profile(&link, "p", relay);
            let request = format!("GET http://{target}/cb?code=fixture&state=one HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let second = format!("GET /admin HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let mut first = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
            if pipelined {
                first.write_all(format!("{request}{second}").as_bytes()).await.unwrap();
            } else {
                first.write_all(request.as_bytes()).await.unwrap();
            }
            let (mut local, _) = program.accept().await.unwrap();
            let (head, extra) = read_head(&mut local).await.unwrap();
            assert_eq!(head, format!("GET /cb?code=fixture&state=one HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes());
            assert!(extra.is_empty());
            local.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            assert!(read_head(&mut first).await.unwrap().0.starts_with(b"HTTP/1.1 200 "));
            if !pipelined {
                // The relay has already delivered the first response. Keep both sockets open for this write.
                first.write_all(second.as_bytes()).await.unwrap();
                first.flush().await.unwrap();
            }
            local.shutdown().await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), local.read(&mut [0]))
                .await.expect("callback did not reach EOF").unwrap();
            assert_eq!(n, 0, "the relay forwarded extra bytes after the callback");
            let mut replay = TcpStream::connect(("127.0.0.1", relay)).await.unwrap();
            replay.write_all(request.as_bytes()).await.unwrap();
            assert!(read_head(&mut replay).await.unwrap().0.starts_with(b"HTTP/1.1 502 "));
            assert!(tokio::time::timeout(Duration::from_millis(50), proxy.accept()).await.is_err());
        }
        for pipelined in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), check(pipelined)).await.unwrap();
        }
    }

    #[test]
    fn plain_http_rewrites_to_origin_form() {
        let (t, h) = plain_http("GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n").unwrap();
        assert_eq!(t, "example.com:80");
        assert!(h.starts_with("GET /a?b=1 HTTP/1.1\r\n"));
        assert!(h.contains("Host: example.com\r\n") && h.contains("Accept: */*\r\n"));
        assert!(!h.to_ascii_lowercase().contains("proxy-connection") && h.ends_with("Connection: close\r\n\r\n"));
        assert_eq!(plain_http("GET http://h:8080 HTTP/1.1\r\n\r\n").unwrap().0, "h:8080");
        assert!(plain_http("GET /relative HTTP/1.1\r\n\r\n").is_none());
    }
    #[test]
    fn targets() {
        assert!(valid_target("example.com:443"));
        assert!(!valid_target("example.com"));
        assert!(!valid_target("bad host:80"));
        assert!(!valid_target("h:0"));
    }

    #[test]
    fn gateway_retries_io_but_preserves_gateway_denials() {
        use tokio_tungstenite::tungstenite::http::Response;
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(classify_gateway::<()>(&Err(refused.into())), Some(Failure::Transport));
        for (status, failure) in [(403u16, Failure::Permanent), (503, Failure::Unavailable)] {
            let response = Response::builder().status(status).body(None).unwrap();
            assert_eq!(classify_gateway::<()>(&Err(WsError::Http(response).into())), Some(failure));
        }
    }

    #[tokio::test]
    async fn busy_pin_keeps_the_existing_listener_and_connections() {
        let relays = Relays::default();
        let port = relays.ensure("p", direct("u"), None).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(relays.ensure_pinned("p", direct("u"), busy.local_addr().unwrap().port()).await.is_err());
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut answer = [0; 2];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 0]);
        TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    }

    #[tokio::test]
    async fn pinned_port_fails_closed_when_taken_by_another_listener() {
        let holder = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let taken = holder.local_addr().unwrap().port();
        let relays = Relays::default();
        assert!(relays.ensure_pinned("p", direct("u"), taken).await.is_err());
        drop(holder);
        let bound = relays.ensure_pinned("p", direct("u"), taken).await.unwrap();
        assert_eq!(bound, taken);
        relays.stop_all().await;
    }
}

//! The one HTTPS route used by «Телефон». Both TCP destinations are loopback:
//! the profile's relay, and the Caddy instance started for this link. The server
//! cannot select a local host, port, or executable.
#[cfg(test)]
pub(crate) mod tests;
mod yamux;

use crate::phone::{Pass, PHONE_DOMAIN};
use aes::cipher::{BlockEncrypt, KeyInit};
use futures_util::{stream::FuturesUnordered, StreamExt};
use md5::{Digest, Md5};
use serde_json::{json, Value};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, sleep_until, timeout, Instant};
use tokio_rustls::{rustls, TlsConnector};
use tokio_util::sync::CancellationToken;

const HOST: &str = "tunnel.phone.vamosvpnn.ru";
const CA: &[u8] = include_bytes!("phone-ca.crt");
const MAX_FRAME: usize = 1024 * 1024;
const SETUP: Duration = Duration::from_secs(20);
const PING: Duration = Duration::from_secs(30);
const PONG_TIMEOUT: Duration = Duration::from_secs(90);
const RETRY: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
const MAX_WORK: usize = 64;

fn invalid() -> io::Error {
    // Neither server-supplied errors nor frames belong in diagnostics.
    io::ErrorKind::InvalidData.into()
}

fn connector(mut pem: &[u8]) -> io::Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut pem) {
        roots.add(cert?).map_err(|_| invalid())?;
    }
    if roots.is_empty() {
        return Err(invalid());
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn connect(relay: u16, tls: &TlsConnector) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, relay)).await?;
    socket.set_nodelay(true)?;
    let request = format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n");
    socket.write_all(request.as_bytes()).await?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 8192 {
            return Err(invalid());
        }
        header.push(socket.read_u8().await?);
    }
    let mut status = std::str::from_utf8(&header)
        .map_err(|_| invalid())?
        .lines()
        .next()
        .ok_or_else(invalid)?
        .split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    // nginx on :443 selects the control listener by SNI. It must see ClientHello first.
    let name = rustls::pki_types::ServerName::try_from(HOST).map_err(|_| invalid())?;
    tls.connect(name, socket).await
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn login(ticket: &Pass) -> Value {
    let timestamp = now();
    // FRP v1 token auth uses MD5(shared token || decimal timestamp), even
    // with an empty shared token. Our account pass belongs only in metas.
    let key = hex::encode(Md5::digest(timestamp.to_string().as_bytes()));
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "x86" => "386",
        "aarch64" => "arm64",
        other => other,
    };
    json!({
        "version": "0.72.0", "hostname": "", "os": std::env::consts::OS,
        "arch": arch, "user": ticket.id, "timestamp": timestamp, "privilege_key": key,
        "run_id": "", "metas": { "token": ticket.pass }, "pool_count": 1
    })
}

// FRP's v1 control channel uses golib's AES-128-CFB wrapper after LoginResp,
// independently in each direction. The IV precedes the first encrypted frame.
// The pinned outer TLS connection provides authentication and confidentiality.
struct ControlCipher {
    aes: aes::Aes128,
    feedback: aes::Block,
    pos: usize,
}

impl ControlCipher {
    fn new(iv: [u8; 16]) -> Self {
        let key = pbkdf2::pbkdf2_hmac_array::<sha1::Sha1, 16>(b"", b"frp", 64);
        Self {
            aes: aes::Aes128::new(&key.into()),
            feedback: iv.into(),
            pos: 0,
        }
    }

    fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        for byte in data {
            if self.pos == 0 {
                self.aes.encrypt_block(&mut self.feedback);
            }
            let input = *byte;
            *byte ^= self.feedback[self.pos];
            self.feedback[self.pos] = if encrypt { *byte } else { input };
            self.pos = (self.pos + 1) % 16;
        }
    }
}

async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    cipher: Option<&mut ControlCipher>,
    kind: u8,
    data: &Value,
) -> io::Result<()> {
    let mut frame = vec![kind; 9];
    serde_json::to_writer(&mut frame, data).map_err(|_| invalid())?;
    let size = frame.len() - 9;
    if size > MAX_FRAME {
        return Err(invalid());
    }
    frame[1..9].copy_from_slice(&(size as i64).to_be_bytes());
    if let Some(cipher) = cipher {
        cipher.apply(&mut frame, true);
    }
    timeout(SETUP, stream.write_all(&frame)).await?
}

async fn receive(
    stream: &mut (impl AsyncRead + Unpin),
    mut cipher: Option<&mut ControlCipher>,
) -> io::Result<(u8, Value)> {
    let mut header = [0; 9];
    stream.read_exact(&mut header).await?;
    if let Some(cipher) = cipher.as_deref_mut() {
        cipher.apply(&mut header, false);
    }
    let size = i64::from_be_bytes(header[1..].try_into().unwrap());
    if !(1..=MAX_FRAME as i64).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0; size as usize];
    stream.read_exact(&mut body).await?;
    if let Some(cipher) = cipher {
        cipher.apply(&mut body, false);
    }
    let data: Value = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if !data.is_object() || data.get("error").is_some_and(|e| e.as_str() != Some("")) {
        return Err(invalid());
    }
    Ok((header[0], data))
}

/// Owns the child handle via the liveness probe, for exactly one tunnel.
pub(crate) struct Caddy {
    port: u16,
    pid: u32,
    alive: Box<dyn Fn() -> bool + Send + Sync>,
    dead: CancellationToken,
    backend: Option<tokio::net::TcpListener>,
    owner: Arc<AtomicU32>,
}

impl Caddy {
    pub fn new(port: u16, pid: u32, alive: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            port,
            pid,
            alive: Box::new(alive),
            dead: CancellationToken::new(),
            backend: None,
            owner: Arc::new(AtomicU32::new(0)),
        }
    }

    pub fn with_backend(mut self, listener: tokio::net::TcpListener, owner: Option<u32>) -> Self {
        self.backend = Some(listener);
        self.owner.store(owner.unwrap_or_default(), Ordering::Release);
        self
    }

    // Caddy sends decrypted requests to a socket held by this process. A prior
    // listener probe cannot authorize Caddy to dial a reusable port by itself.
    async fn bridge(&self, from: TcpStream, port: u16, trusted: fn(u32) -> bool) -> io::Result<()> {
        let (mut from, mut to) = timeout(SETUP, async {
            let pid = self.pid;
            let from = tokio::task::spawn_blocking(move || {
                (crate::loopback::peer_pid(&from) == Some(pid)).then_some(from)
            }).await.map_err(io::Error::other)?.ok_or(io::ErrorKind::PermissionDenied)?;
            self.check()?;
            let to = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
            let checked = tokio::task::spawn_blocking(move || {
                let pid = crate::loopback::peer_pid(&to)?;
                (pid != 0 && trusted(pid)).then_some((to, pid))
            }).await.map_err(io::Error::other)?;
            let Some((to, _)) = checked.filter(|(_, pid)| pin_owner(&self.owner, *pid)) else {
                self.dead.cancel();
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            self.check()?;
            Ok::<_, io::Error>((from, to))
        }).await??;
        tokio::io::copy_bidirectional(&mut from, &mut to).await?;
        Ok(())
    }

    async fn serve_backend(&self) {
        let Some(listener) = &self.backend else { return std::future::pending().await };
        self.serve_backend_with(|| listener.accept(), crate::phone::T3_PORT, crate::phone::t3_process).await
    }

    async fn serve_backend_with<F>(&self, mut accept: impl FnMut() -> F, port: u16, trusted: fn(u32) -> bool)
    where
        F: Future<Output = io::Result<(TcpStream, std::net::SocketAddr)>>,
    {
        let mut jobs = FuturesUnordered::new();
        let mut check_at = Instant::now() + RETRY;
        let mut retry_at = None;
        loop {
            tokio::select! {
                _ = sleep_until(check_at) => {
                    // Also notice a port takeover when all Caddy connections are idle.
                    match tokio::task::spawn_blocking(crate::phone::t3_listener).await {
                        Ok(Ok(None)) => {} // Certificate and health checks still work without T3.
                        Ok(Ok(Some(pid))) if pin_owner(&self.owner, pid) => {}
                        _ => return,
                    }
                    check_at = Instant::now() + RETRY;
                }
                _ = jobs.next(), if !jobs.is_empty() => {}
                // Back off only the listener. Existing streams and owner checks keep running.
                accepted = async {
                    if let Some(at) = retry_at { sleep_until(at).await; }
                    accept().await
                }, if jobs.len() < MAX_WORK => {
                    match accepted {
                        Ok((socket, _)) => {
                            retry_at = None;
                            jobs.push(self.bridge(socket, port, trusted));
                        }
                        Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                            retry_at = Some(Instant::now() + ACCEPT_RETRY);
                        }
                        Err(_) => return,
                    }
                }
            }
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.dead.is_cancelled() || !(self.alive)() {
            self.dead.cancel();
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }

    async fn watch(&self) {
        while self.check().is_ok() {
            tokio::select! {
                _ = self.dead.cancelled() => break,
                _ = sleep(Duration::from_millis(200)) => {}
            }
        }
    }

    async fn connect(&self) -> io::Result<TcpStream> {
        self.check()?;
        let socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port)).await?;
        // Check the established socket, including both ports, before sending a single byte.
        #[cfg(windows)]
        let socket = {
            let pid = self.pid;
            tokio::task::spawn_blocking(move || (crate::loopback::peer_pid(&socket) == Some(pid)).then_some(socket))
                .await.map_err(io::Error::other)?
                .ok_or_else(|| {
                    self.dead.cancel();
                    io::Error::from(io::ErrorKind::PermissionDenied)
                })?
        };
        self.check()?;
        Ok(socket)
    }
}

/// The desktop can start after Caddy. Only its first verified process may use this link.
fn pin_owner(owner: &AtomicU32, pid: u32) -> bool {
    pid != 0 && match owner.compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => true,
        Err(old) => old == pid,
    }
}

async fn work(mux: &yamux::Client, run_id: &str, name: &str, caddy: &Caddy) -> io::Result<()> {
    let mut stream = mux.open()?;
    let request = json!({"run_id": run_id, "privilege_key": "", "timestamp": now()});
    send(&mut stream, None, b'w', &request).await?;
    // The server can keep a pooled work stream idle until the phone connects.
    let (kind, start) = tokio::select! {
        biased;
        _ = mux.draining.cancelled() => return Ok(()),
        frame = receive(&mut stream, None) => frame?,
    };
    if kind != b's' || start["proxy_name"] != name {
        return Err(invalid());
    }
    let mut caddy = timeout(SETUP, caddy.connect()).await??;
    tokio::io::copy_bidirectional(&mut stream, &mut caddy).await?;
    Ok(())
}

async fn control(
    mux: &yamux::Client, ticket: &Pass, caddy: &Caddy, connected: &AtomicU64, registered: &mut bool,
) -> io::Result<()> {
    let (mut stream, response) = timeout(SETUP, async {
        let mut stream = mux.open()?;
        send(&mut stream, None, b'o', &login(ticket)).await?;
        let (kind, response) = receive(&mut stream, None).await?;
        if kind != b'1' {
            return Err(invalid());
        }
        Ok((stream, response))
    })
    .await??;
    let run_id = response["run_id"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 256)
        .ok_or_else(invalid)?;
    let mut iv = [0; 16];
    getrandom::fill(&mut iv).map_err(|_| invalid())?;
    timeout(SETUP, stream.write_all(&iv)).await??;
    let mut enc = ControlCipher::new(iv);
    // FRP v1 sends the fully qualified name on the wire, including in StartWorkConn.
    let name = format!("{}.phone", ticket.id);
    let proxy = json!({
        "proxy_name": name, "proxy_type": "https", "use_encryption": false,
        "use_compression": false, "custom_domains": [format!("{}.{PHONE_DOMAIN}", ticket.id)]
    });
    send(&mut stream, Some(&mut enc), b'p', &proxy).await?;
    timeout(SETUP, stream.read_exact(&mut iv)).await??;
    let mut dec = ControlCipher::new(iv);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut jobs = FuturesUnordered::new();
    let mut deadline = Instant::now() + SETUP;
    let mut ping_at = Instant::now() + PING;
    loop {
        // Keep a partial frame across ticks and work completions. read_exact is
        // not cancellation safe, and the cipher state spans frame boundaries.
        let message = receive(&mut reader, Some(&mut dec));
        tokio::pin!(message);
        let (kind, data) = loop {
            tokio::select! {
                biased;
                _ = mux.draining.cancelled() => {
                    connected.store(0, Ordering::Release);
                    // Idle entries close immediately. The yamux driver bounds the entire
                    // drain, including these copies and the last DATA/FIN writes.
                    while jobs.next().await.is_some() {}
                    return Ok(());
                }
                _ = sleep_until(deadline) => return Err(io::ErrorKind::TimedOut.into()),
                _ = sleep_until(ping_at), if *registered => {
                    send(&mut writer, Some(&mut enc), b'h', &json!({"timestamp": now()})).await?;
                    ping_at = Instant::now() + PING;
                }
                _ = jobs.next(), if !jobs.is_empty() => {}
                frame = &mut message => break frame?,
            }
        };
        match kind {
            b'2' if !*registered && data["proxy_name"] == name => {
                static NEXT: AtomicU64 = AtomicU64::new(1);
                connected.store(NEXT.fetch_add(1, Ordering::Relaxed), Ordering::Release);
                *registered = true;
                deadline = Instant::now() + PONG_TIMEOUT;
                ping_at = Instant::now() + PING;
            }
            // frps can ask to populate the pool before NewProxyResp.
            b'r' => {
                if jobs.len() < MAX_WORK {
                    jobs.push(work(mux, run_id, &name, caddy));
                }
            }
            b'h' => send(&mut writer, Some(&mut enc), b'4', &json!({})).await?,
            b'4' if *registered => deadline = Instant::now() + PONG_TIMEOUT,
            _ => return Err(invalid()),
        }
    }
}

async fn session(
    relay: u16, caddy: &Caddy, ticket: &Pass, tls: &TlsConnector, state: &AtomicU64, registered: &mut bool,
) -> io::Result<()> {
    let socket = timeout(SETUP, connect(relay, tls)).await??;
    let (mux, driver) = yamux::client(socket);
    tokio::pin!(driver);
    tokio::select! {
        result = &mut driver => result,
        result = control(&mux, ticket, caddy, state, registered) => {
            result?;
            // Flush the final DATA/FIN events after a normal GO_AWAY.
            driver.await
        },
    }
}

pub(crate) struct Tunnel {
    connected: Arc<AtomicU64>,
    owner: Arc<AtomicU32>,
    pub(crate) pairings: Arc<crate::phone::Pairings>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Tunnel {
    pub fn start(
        relay: u16,
        caddy: Caddy,
        ticket: Pass,
        account: Arc<crate::account::Account>,
        cancel: CancellationToken,
    ) -> Result<Self, String> {
        let tls = connector(CA).map_err(|_| "Не удалось прочитать сертификат сервера Antidex")?;
        Ok(Self::spawn(relay, caddy, ticket, tls, cancel, move || {
            let account = account.clone();
            async move {
                match crate::phone::lab_pass() {
                    Some(lab) => Ok(lab),
                    None => account.phone_pass(relay).await,
                }
            }
        }))
    }

    fn spawn<F: Future<Output = Result<Pass, String>> + Send>(
        relay: u16,
        caddy: Caddy,
        ticket: Pass,
        tls: TlsConnector,
        cancel: CancellationToken,
        renew: impl Fn() -> F + Send + Sync + 'static,
    ) -> Self {
        let stop = cancel.clone();
        let connected = Arc::new(AtomicU64::new(0));
        let owner = caddy.owner.clone();
        let pairings = Arc::new(crate::phone::Pairings::default());
        let codes = pairings.clone();
        let state = connected.clone();
        // The driver, control stream and all work streams are owned futures
        // within this one task. Dropping a session closes them together.
        let task = tokio::spawn(async move {
            let run = async {
                let id = ticket.id.clone();
                let mut next = Some(ticket);
                let mut delay = RETRY;
                loop {
                    if let Some(pass) = next.take() {
                        if pass.id != id {
                            break; // This Caddy and its certificate belong to the initial account.
                        }
                        // GO_AWAY clears availability before draining the registered session.
                        let mut registered = false;
                        let _ = session(relay, &caddy, &pass, &tls, &state, &mut registered).await;
                        state.store(0, Ordering::Release);
                        if registered {
                            delay = RETRY;
                        }
                        if codes.revoke_all().await.is_err() {
                            break; // Do not reopen this route with an unrevoked previous code.
                        }
                    }
                    sleep(delay).await;
                    delay = (delay * 2).min(RETRY_MAX);
                    // Never replay an expired or rejected pass, even when renewal fails.
                    next = renew().await.ok();
                }
            };
            tokio::select! {
                biased;
                _ = stop.cancelled() => {}
                _ = caddy.watch() => {}
                _ = caddy.serve_backend() => {}
                _ = run => {}
            }
            stop.cancel();
            state.store(0, Ordering::Release);
            let _ = tokio::task::spawn_blocking(move || drop(caddy)).await;
            let _ = codes.revoke_all().await;
        });
        Self {
            connected,
            owner,
            pairings,
            cancel,
            task,
        }
    }

    // Process-local registration generation shared by health checks and pairing QRs.
    // Never expose the server's run_id or pass to the UI.
    pub fn session_id(&self) -> Option<u64> {
        let id = self.connected.load(Ordering::Acquire);
        (id != 0 && !self.stopped()).then_some(id)
    }

    pub fn stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.task.is_finished()
    }

    #[cfg(test)]
    pub fn is_connected(&self) -> bool {
        self.session_id().is_some()
    }

    pub fn accepts_backend(&self, pid: u32) -> bool {
        pin_owner(&self.owner, pid)
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub async fn shutdown(mut self) {
        self.cancel();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;

    #[test]
    fn a_replacement_backend_cannot_inherit_a_live_tunnel() {
        let owner = AtomicU32::new(0);
        assert!(!pin_owner(&owner, 0));
        assert!(pin_owner(&owner, 123));
        assert!(pin_owner(&owner, 123));
        assert!(!pin_owner(&owner, 456));
        assert_eq!(owner.load(Ordering::Acquire), 123);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn bridge_checks_the_exact_peer_before_forwarding_any_bytes() {
        use tokio::net::TcpListener;
        timeout(Duration::from_secs(5), async {
            let bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = backend.local_addr().unwrap().port();
            for trusted in [true, false] {
                let caddy = Caddy::new(0, std::process::id(), || true);
                let mut client = TcpStream::connect(bridge.local_addr().unwrap()).await.unwrap();
                let (from, _) = bridge.accept().await.unwrap();
                client.write_all(b"request").await.unwrap();
                let verify: fn(u32) -> bool = if trusted { |pid| pid == std::process::id() } else { crate::phone::t3_process };
                let server = async {
                    let (mut socket, _) = backend.accept().await.unwrap();
                    let mut received = Vec::new();
                    if trusted {
                        let mut request = [0; 7];
                        socket.read_exact(&mut request).await.unwrap();
                        received.extend_from_slice(&request);
                        client.shutdown().await.unwrap();
                    }
                    socket.read_to_end(&mut received).await.unwrap();
                    received
                };
                let (result, received) = tokio::join!(caddy.bridge(from, port, verify), server);
                if trusted {
                    assert!(result.is_ok());
                    assert_eq!(received, b"request");
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                    assert!(received.is_empty() && caddy.dead.is_cancelled());
                }
            }
        }).await.unwrap();
    }
}

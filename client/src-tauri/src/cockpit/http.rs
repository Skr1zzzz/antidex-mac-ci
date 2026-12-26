//! Responses-only HTTP/1 bridge. No arbitrary paths, redirects, cookies or client credentials.
use super::{
    accounts::{self, Platform::Codex, Shared},
    native, R,
};
use futures_util::{stream, StreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Bytes, Frame, Incoming},
    header, Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Sleep};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

const DEAD: &str = "Native API недоступен. Запусти Cockpit Tools через Antidex и включи локальный API.";
const ALL: &str = "Cockpit исчерпал лимит запросов. Обнови квоты или выбери другой аккаунт.";
const NATIVE_TIMEOUT: Duration = Duration::from_secs(600);
const WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENCY: usize = 32;
type Body = UnsyncBoxBody<Bytes, std::io::Error>;
type Reply = Response<Body>;
type PeerCheck = fn(u32, u16) -> bool;

/// Wraps a TCP stream so a stalled HTTP response write closes after `idle` without progress (#179).
struct IdleWriteIo {
    inner: TcpStream,
    idle: Duration,
    timer: Option<Pin<Box<Sleep>>>,
}

impl IdleWriteIo {
    fn new(inner: TcpStream, idle: Duration) -> Self {
        Self { inner, idle, timer: None }
    }

    fn poll_idle(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let timer = self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(self.idle)));
        if timer.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "response write idle timeout"));
        }
        Ok(())
    }

    fn clear_idle(&mut self) {
        self.timer = None;
    }
}

impl AsyncRead for IdleWriteIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for IdleWriteIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                if matches!(&res, Ok(n) if *n > 0) {
                    self.clear_idle();
                }
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_idle(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                self.clear_idle();
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_idle(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(res) => {
                self.clear_idle();
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_idle(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }
}

/// Scans SSE (including multi-line `data:` events) or plain JSON response bodies for rate limits (#177).
struct LimitScanner {
    sse: bool,
    line: Vec<u8>,
    event: Vec<u8>,
    has_data: bool,
    triggered: bool,
}

impl LimitScanner {
    fn new(sse: bool) -> Self {
        Self { sse, line: Vec::new(), event: Vec::new(), has_data: false, triggered: false }
    }

    fn push(&mut self, chunk: &[u8]) -> bool {
        if self.triggered {
            return false;
        }
        if !self.sse {
            if self.event.len() < 65536 {
                let take = chunk.len().min(65536 - self.event.len());
                self.event.extend_from_slice(&chunk[..take]);
            }
            if limited(&self.event) {
                self.triggered = true;
                return true;
            }
            return false;
        }
        for part in chunk.split_inclusive(|c| *c == b'\n') {
            if self.line.len() < 65536 {
                let take = part.len().min(65536 - self.line.len());
                self.line.extend_from_slice(&part[..take]);
            }
            if part.ends_with(b"\n") {
                let hit = self.finish_line();
                self.line.clear();
                if hit {
                    self.triggered = true;
                    return true;
                }
            }
        }
        false
    }

    fn finish(&mut self) -> bool {
        if self.triggered {
            return false;
        }
        if !self.sse {
            if limited(&self.event) {
                self.triggered = true;
                return true;
            }
            return false;
        }
        if !self.line.is_empty() {
            if self.finish_line() {
                self.triggered = true;
                return true;
            }
            self.line.clear();
        }
        if self.has_data && limited(&self.event) {
            self.triggered = true;
            return true;
        }
        false
    }

    fn finish_line(&mut self) -> bool {
        let mut raw = self.line.as_slice();
        if let Some(stripped) = raw.strip_suffix(b"\n") {
            raw = stripped;
        }
        if let Some(stripped) = raw.strip_suffix(b"\r") {
            raw = stripped;
        }
        if raw.is_empty() {
            let hit = self.has_data && limited(&self.event);
            self.event.clear();
            self.has_data = false;
            return hit;
        }
        if let Some(rest) = raw.strip_prefix(b"data:") {
            let value = rest.strip_prefix(b" ").unwrap_or(rest);
            if self.has_data && self.event.len() < 65536 {
                self.event.push(b'\n');
            }
            if self.event.len() < 65536 {
                let take = value.len().min(65536 - self.event.len());
                self.event.extend_from_slice(&value[..take]);
            }
            self.has_data = true;
        }
        false
    }
}

pub(super) struct Server {
    pub port: u16,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}
impl Server {
    pub fn alive(&self) -> bool {
        !self.task.is_finished()
    }
}

pub(super) async fn bind(port: u16) -> R<TcpListener> {
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!("Порт {port} занят. Выбери следующий свободный порт и нажми «Применить».")
        } else {
            format!("Не удалось открыть локальный порт {port}. Выбери другой порт.")
        }
    })
}

pub(super) struct Bridge {
    pub home: PathBuf,
    pub cli: Option<PathBuf>,
    pub token: String,
    pub accounts: Shared,
    pub auto: Arc<AtomicBool>,
    pub route: fn(u16) -> R<u16>,
}

pub(super) fn start(listener: TcpListener, bridge: Bridge) -> R<Server> {
    // The Native API fixtures (including live_codex_exec) run in the test process.
    #[cfg(test)]
    let check: PeerCheck = |pid, _| pid == std::process::id();
    #[cfg(not(test))]
    let check: PeerCheck = launched_peer;
    start_checked(listener, bridge, check)
}

fn launched_peer(pid: u32, relay: u16) -> bool {
    super::launched().is_ok_and(|launch| launch == (pid, relay))
}

fn start_checked(listener: TcpListener, bridge: Bridge, check: PeerCheck) -> R<Server> {
    start_configured(listener, bridge, check, WRITE_IDLE_TIMEOUT, MAX_CONCURRENCY)
}

fn start_configured(
    listener: TcpListener,
    bridge: Bridge,
    check: PeerCheck,
    write_idle: Duration,
    max_concurrency: usize,
) -> R<Server> {
    let port = listener.local_addr().map_err(|_| DEAD)?.port();
    let bridge = Arc::new(bridge);
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        // Dropping the server cancels all in-flight connections, streams, and deferred rotations (#178).
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            let accept = tokio::select! {
                biased;
                _ = loop_cancel.cancelled() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                res = listener.accept() => res,
            };
            while tasks.try_join_next().is_some() {}
            let Ok((socket, _)) = accept else { break };
            if tasks.len() >= max_concurrency {
                continue;
            }
            let bridge = bridge.clone();
            let conn_cancel = loop_cancel.clone();
            tasks.spawn(async move {
                let svc = hyper::service::service_fn(move |request| {
                    let bridge = bridge.clone();
                    let req_cancel = conn_cancel.clone();
                    async move { Ok::<_, Infallible>(serve(request, &bridge, check, port, req_cancel).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(15))
                    .max_buf_size(65536)
                    .serve_connection(TokioIo::new(IdleWriteIo::new(socket, write_idle)), svc)
                    .await;
            });
        }
    });
    Ok(Server { port, cancel, task })
}

fn error(code: u16, text: &str) -> Reply {
    let data =
        serde_json::json!({"error":{"type":if code == 429 {"rate_limit_error"} else {"api_error"},"message":text}});
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(data.to_string())).map_err(|e| match e {}).boxed_unsync())
        .unwrap()
}

fn rate_limit_error(text: &str, headers: &header::HeaderMap) -> Reply {
    let mut reply = error(429, text);
    if let Some(after) = headers.get(header::RETRY_AFTER) {
        reply.headers_mut().insert(header::RETRY_AFTER, after.clone());
    }
    reply
}

fn limited(data: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return false;
    };
    let err = match v["type"].as_str() {
        Some("response.failed") => &v["response"]["error"],
        Some("error") if v["error"].is_null() => &v,
        _ => &v["error"],
    };
    ["code", "type", "status"].iter().any(|k| {
        matches!(
            err[k].as_str(),
            Some(
                "rate_limit_exceeded"
                    | "usage_limit_reached"
                    | "rate_limit_error"
                    | "insufficient_quota"
                    | "quota_exceeded"
                    | "429"
            )
        ) || err[k].as_u64() == Some(429)
    })
}

impl Bridge {
    async fn rotate(&self, port: u16, bound: String, cancel: &CancellationToken) -> R<bool> {
        if cancel.is_cancelled() || !self.auto.load(Ordering::Acquire) {
            return Ok(false);
        }
        let route = self.route;
        let home = self.home.clone();
        let cli = self.cli.clone();
        let auto = self.auto.clone();
        let cancel = cancel.clone();
        accounts::locked(&self.accounts, move |a| {
            if cancel.is_cancelled() || !auto.load(Ordering::Acquire) {
                return Ok(false);
            }
            let relay = route(port)?;
            let exe = cli.map(Ok).unwrap_or_else(accounts::executable)?;
            a.auto(&home, &exe, Codex, relay, accounts::Trigger::NativeLimit(&bound))
        })
        .await
    }
}

/// Check the established connection, then give that exact socket to Hyper. There is no second
/// connect, connection pool, redirect handling or automatic retry behind the PID check.
async fn native_socket(port: u16, route: fn(u16) -> R<u16>, check: PeerCheck) -> Result<TcpStream, Reply> {
    let relay = tokio::task::spawn_blocking(move || route(port))
        .await
        .map_err(|_| error(503, DEAD))?
        .map_err(|e| error(503, &e))?;
    let socket = timeout(Duration::from_secs(3), TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| error(502, DEAD))?;
    tokio::task::spawn_blocking(move || {
        let pid = crate::loopback::peer_pid(&socket)?;
        check(pid, relay).then_some(socket)
    })
    .await
    .ok()
    .flatten()
    .ok_or_else(|| error(503, super::START))
}

type NativeStream = stream::BoxStream<'static, std::io::Result<Bytes>>;

async fn native_request(
    socket: TcpStream,
    method: Method,
    endpoint: &str,
    headers: &header::HeaderMap,
    key: &str,
    body: Bytes,
) -> anyhow::Result<Response<NativeStream>> {
    let mut auth = header::HeaderValue::from_str(&format!("Bearer {key}"))?;
    auth.set_sensitive(true);
    let mut request = Request::builder()
        .method(method)
        .uri(endpoint)
        .header(header::HOST, socket.peer_addr()?.to_string())
        .header(header::CONNECTION, "close")
        .header(header::AUTHORIZATION, auth)
        .header(header::CONTENT_LENGTH, body.len())
        .body(Full::new(body))?;
    request.headers_mut().extend(headers.clone());
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    // The response body owns its driver, so cancellation or a retry also closes the upstream.
    let driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let response = timeout(NATIVE_TIMEOUT, client.send_request(request)).await??;
    let (parts, body) = response.into_parts();
    let data = stream::try_unfold((body.into_data_stream(), driver), |(mut body, driver)| async move {
        let Some(chunk) = timeout(NATIVE_TIMEOUT, body.next()).await? else { return Ok(None) };
        Ok(Some((chunk.map_err(std::io::Error::other)?, (body, driver))))
    });
    Ok(Response::from_parts(parts, data.boxed()))
}

async fn serve(
    request: Request<Incoming>,
    bridge: &Arc<Bridge>,
    check: PeerCheck,
    port: u16,
    cancel: CancellationToken,
) -> Reply {
    let (parts, body) = request.into_parts();
    let models = parts.method == Method::GET && parts.uri.path() == "/v1/models";
    let responses = parts.method == Method::POST && parts.uri.path() == "/v1/responses";
    if !(models || responses) || parts.uri.authority().is_some() || parts.headers.contains_key(header::UPGRADE) {
        return error(404, "Доступны только GET /v1/models и POST /v1/responses.");
    }
    let bearer = format!("Bearer {}", bridge.token);
    if parts.headers.get(header::AUTHORIZATION).map(|v| v.as_bytes()) != Some(bearer.as_bytes())
        || parts.headers.contains_key(header::ORIGIN)
        || parts.headers.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(&format!("127.0.0.1:{port}"))
    {
        return error(401, "Нет доступа к шлюзу Antidex. Примени настройки Codex ещё раз.");
    }
    let body = match tokio::time::timeout(Duration::from_secs(45), Limited::new(body, 64 * 1024 * 1024).collect()).await
    {
        Ok(Ok(data)) => data.to_bytes(),
        Ok(Err(_)) => return error(413, "Слишком большой или неполный запрос."),
        Err(_) => return error(408, "Истекло время приёма запроса."),
    };
    let endpoint = parts.uri.path_and_query().unwrap().as_str();
    let mut headers = header::HeaderMap::new();
    for name in [
        "accept",
        "content-type",
        "content-encoding",
        "openai-beta",
        "session_id",
        "conversation_id",
        "x-client-request-id",
        "x-codex-turn-state",
        "x-codex-turn-metadata",
        "x-codex-beta-features",
        "originator",
        "user-agent",
    ] {
        if let Some(value) = parts.headers.get(name) {
            headers.insert(name, value.clone());
        }
    }
    let mut bound = None;
    for attempt in 0..=1 {
        let cfg = match native(&bridge.home) {
            Ok(c) => c,
            Err(e) => return error(503, &e),
        };
        let key = match cfg.key() {
            Ok(k) => k,
            Err(e) => return error(503, &e),
        };
        if cfg.port == port {
            return error(503, "Порты Antidex и Cockpit Tools должны различаться.");
        }
        if responses && attempt == 0 && bridge.auto.load(Ordering::Acquire) {
            // A quota refresh must not stall normal inference. Re-read the binding under the lock on a 429.
            let exe = bridge.cli.clone();
            bound = tokio::task::spawn_blocking(move || {
                let cli = exe.map(Ok).unwrap_or_else(accounts::executable).ok()?;
                accounts::active_id(&cli).ok().flatten()
            })
            .await
            .ok()
            .flatten();
        }
        let socket = match native_socket(cfg.port, bridge.route, check).await {
            Ok(socket) => socket,
            Err(reply) => return reply,
        };
        let response = native_request(socket, parts.method.clone(), endpoint, &headers, key, body.clone()).await;
        let Ok(mut response) = response else {
            return error(502, DEAD);
        };
        let status = response.status();
        if !status.is_success() {
            let mut reason = Vec::new();
            if status != StatusCode::TOO_MANY_REQUESTS && !status.is_redirection() {
                while let Some(Ok(chunk)) = response.body_mut().next().await {
                    if reason.len() + chunk.len() > 65536 {
                        break;
                    }
                    reason.extend_from_slice(&chunk);
                }
            }
            if status == StatusCode::TOO_MANY_REQUESTS || limited(&reason) {
                if let Some(before) = bound.take() {
                    match bridge.rotate(cfg.port, before, &cancel).await {
                        Ok(true) if attempt == 0 => continue,
                        Err(e) => return rate_limit_error(&e, response.headers()),
                        _ => {}
                    }
                }
                return rate_limit_error(ALL, response.headers());
            }
            if status.is_redirection() {
                return error(502, "Перенаправление Native API запрещено.");
            }
            return error(
                status.as_u16(),
                &format!("Cockpit Tools отклонил запрос. {}", crate::gateway::status_reason(status.as_u16())),
            );
        }
        let mut reply = Response::builder().status(status);
        for name in [
            "content-type",
            "content-encoding",
            "cache-control",
            "x-request-id",
            "x-codex-turn-state",
            "x-codex-primary-used-percent",
            "x-codex-secondary-used-percent",
        ] {
            if let Some(value) = response.headers().get(name) {
                reply = reply.header(name, value);
            }
        }
        let is_sse = response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"));
        let bridge = bridge.clone();
        let upstream = cfg.port;
        let trigger_rotate = move |bound: &mut Option<String>, bridge: &Arc<Bridge>, cancel: &CancellationToken| {
            if cancel.is_cancelled() {
                return;
            }
            if let Some(before) = bound.take() {
                let bridge = bridge.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {}
                        _ = bridge.rotate(upstream, before, &cancel) => {}
                    }
                });
            }
        };
        // An SSE failure can follow already-delivered output. Switch for the next turn, never replay a partial answer.
        let data = stream::unfold(
            (response.into_body(), LimitScanner::new(is_sse), bound, bridge, cancel),
            move |(mut body, mut scanner, mut bound, bridge, cancel)| async move {
                match body.next().await {
                    Some(Ok(chunk)) => {
                        if bound.is_some() && scanner.push(&chunk) {
                            trigger_rotate(&mut bound, &bridge, &cancel);
                        }
                        Some((Ok::<_, std::io::Error>(Frame::data(chunk)), (body, scanner, bound, bridge, cancel)))
                    }
                    Some(Err(err)) => Some((Err(err), (body, scanner, bound, bridge, cancel))),
                    None => {
                        if bound.is_some() && scanner.finish() {
                            trigger_rotate(&mut bound, &bridge, &cancel);
                        }
                        None
                    }
                }
            },
        );
        return reply.body(StreamBody::new(data).boxed_unsync()).unwrap();
    }
    error(429, ALL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn fixture(home: &std::path::Path, upstream: u16) {
        let dir = home.join(".cockpit_tools");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("codex_local_access.json"),
            serde_json::json!({"enabled":true,"port":upstream,"apiKeys":[{"key":"native-secret"}]}).to_string(),
        )
        .unwrap();
    }
    async fn gateway(home: &std::path::Path) -> Server {
        start(
            bind(0).await.unwrap(),
            Bridge {
                home: home.into(),
                cli: None,
                token: "local-secret".into(),
                accounts: Default::default(),
                auto: Default::default(),
                route: |_| Ok(1),
            },
        )
        .unwrap()
    }
    #[tokio::test]
    async fn json_and_sse_use_only_the_native_key() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let dir = tempfile::tempdir().unwrap();
            let upstream = bind(0).await.unwrap();
            fixture(dir.path(), upstream.local_addr().unwrap().port());
            let server = gateway(dir.path()).await;
            let base = format!("http://127.0.0.1:{}", server.port);
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            assert_eq!(http.get(format!("{base}/v1/models")).send().await.unwrap().status(), 401);
            assert_eq!(
                http.get(format!("{base}/v1/private")).bearer_auth("local-secret").send().await.unwrap().status(),
                404
            );
            for (method, path, mime, body) in [
                (Method::GET, "/v1/models?client_version=1", "application/json", "{\"data\":[]}"),
                (Method::POST, "/v1/responses", "text/event-stream", "data: ok\n\ndata: [DONE]\n\n"),
            ] {
                let (mut socket, task) = {
                    let req = http
                        .request(method, format!("{base}{path}"))
                        .bearer_auth("local-secret")
                        .header("x-api-key", "do-not-forward")
                        .header("cookie", "private")
                        .header("session_id", "test-session")
                        .body("{}");
                    let task = tokio::spawn(req.send());
                    (upstream.accept().await.unwrap().0, task)
                };
                let mut buf = vec![0; 8192];
                let mut end = 0;
                while !buf[..end].ends_with(b"\r\n\r\n{}") {
                    let n = socket.read(&mut buf[end..]).await.unwrap();
                    assert!(n > 0);
                    end += n;
                }
                let s = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                assert!(s.contains(path) && s.contains("authorization: bearer native-secret"));
                assert!(
                    s.contains("session_id: test-session")
                        && !s.contains("do-not-forward")
                        && !s.contains("private")
                        && !s.contains("local-secret")
                );
                socket
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\r\n", body.len())
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                socket.write_all(&body.as_bytes()[..4]).await.unwrap();
                let mut response = task.await.unwrap().unwrap();
                assert_eq!(response.headers()["content-type"], mime);
                assert_eq!(response.chunk().await.unwrap().unwrap(), &body[..4]);
                socket.write_all(&body.as_bytes()[4..]).await.unwrap();
                assert_eq!(response.text().await.unwrap(), &body[4..]);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_native_429_switches_and_retries_only_once() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let cli = accounts::tests::fake_cli(home);
            let upstream = bind(0).await.unwrap();
            let port = upstream.local_addr().unwrap().port();
            std::fs::write(
                home.join(".cockpit_tools/codex_local_access.json"),
                serde_json::json!({"enabled":true,"port":port,"apiKey":"test","accountIds":["codex_a","codex_b"]})
                    .to_string(),
            )
            .unwrap();
            let server = start(
                bind(0).await.unwrap(),
                Bridge {
                    home: home.into(),
                    cli: Some(cli),
                    token: "local".into(),
                    accounts: Default::default(),
                    auto: Arc::new(AtomicBool::new(true)),
                    route: |_| Ok(51002),
                },
            )
            .unwrap();
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let request = || {
                http.post(format!("http://127.0.0.1:{}/v1/responses", server.port))
                    .bearer_auth("local")
                    .body("{}")
                    .send()
            };
            let task = tokio::spawn(request());
            for attempt in 0..2 {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                assert_eq!(home.join("changed").is_file(), attempt == 1);
                let retry = if attempt == 0 { "15" } else { "120" };
                let reply = format!(
                    "HTTP/1.1 429 Rate limit\r\nRetry-After: {retry}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
            let response = task.await.unwrap().unwrap();
            assert_eq!(response.status(), 429);
            assert_eq!(response.headers()[header::RETRY_AFTER], "120");
            // A second request hits the cooldown. The local error must keep the upstream delay too.
            let task = tokio::spawn(request());
            let (mut socket, _) = upstream.accept().await.unwrap();
            assert!(socket.read(&mut [0; 4096]).await.unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 429 Rate limit\r\nRetry-After: 75\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let response = task.await.unwrap().unwrap();
            assert_eq!(response.status(), 429);
            assert_eq!(response.headers()[header::RETRY_AFTER], "75");
            assert!(response.text().await.unwrap().contains("Недавно уже меняли аккаунт"));
            assert_eq!(std::fs::read_to_string(home.join("changed")).unwrap().lines().count(), 1);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn streaming_limit_switches_for_the_next_turn_without_replaying_output() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let cli = accounts::tests::fake_cli(home);
            let upstream = bind(0).await.unwrap();
            let port = upstream.local_addr().unwrap().port();
            std::fs::write(
                home.join(".cockpit_tools/codex_local_access.json"),
                serde_json::json!({"enabled":true,"port":port,"apiKey":"test","accountIds":["codex_a","codex_b"]})
                    .to_string(),
            ).unwrap();
            let server = start(bind(0).await.unwrap(), Bridge {
                home: home.into(), cli: Some(cli), token: "local".into(),
                accounts: Default::default(), auto: Arc::new(AtomicBool::new(true)), route: |_| Ok(51002),
            }).unwrap();
            let req = reqwest::Client::builder().no_proxy().build().unwrap()
                .post(format!("http://127.0.0.1:{}/v1/responses",server.port))
                .bearer_auth("local").body("{}").send();
            let task = tokio::spawn(req);
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            let partial = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\ndata: {\"type\":\"response.failed\",";
            let end = "\"response\":{\"error\":{\"code\":\"usage_limit_reached\"}}}\n\n";
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{partial}",partial.len()+end.len()).as_bytes()).await.unwrap();
            let mut response = task.await.unwrap().unwrap();
            assert_eq!(response.chunk().await.unwrap().unwrap(), partial);
            assert!(!home.join("changed").is_file());
            socket.write_all(end.as_bytes()).await.unwrap();
            assert_eq!(response.text().await.unwrap(), end);
            while !home.join("changed").is_file() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(tokio::time::timeout(Duration::from_millis(200), upstream.accept()).await.is_err());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn a_successful_listener_check_does_not_authorize_a_different_tcp_peer() {
        timeout(Duration::from_secs(10), async {
            let dir = tempfile::tempdir().unwrap();
            let upstream = bind(0).await.unwrap();
            fixture(dir.path(), upstream.local_addr().unwrap().port());
            let server = start_checked(
                bind(0).await.unwrap(),
                Bridge {
                    home: dir.path().into(),
                    cli: None,
                    token: "local".into(),
                    accounts: Default::default(),
                    auto: Default::default(),
                    route: |_| Ok(51002), // the previous listener passed the pre-connect check
                },
                launched_peer,
            )
            .unwrap();
            let request = reqwest::Client::builder().no_proxy().build().unwrap()
                .post(format!("http://127.0.0.1:{}/v1/responses", server.port))
                .bearer_auth("local").body("private prompt").send();
            let task = tokio::spawn(request);
            let (mut socket, _) = upstream.accept().await.unwrap();
            assert_eq!(task.await.unwrap().unwrap().status(), 503);
            assert!(matches!(socket.read(&mut [0]).await, Ok(0) | Err(_)), "no HTTP bytes may reach this peer");
        }).await.unwrap();
    }

    #[tokio::test]
    async fn disabled_cockpit_or_untrusted_listener_never_receives_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let upstream = bind(0).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        fixture(dir.path(), port);
        let server = start(
            bind(0).await.unwrap(),
            Bridge {
                home: dir.path().into(),
                cli: None,
                token: "local".into(),
                accounts: Default::default(),
                auto: Default::default(),
                route: super::super::route,
            },
        )
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let req = || client.get(format!("http://127.0.0.1:{}/v1/models", server.port)).bearer_auth("local");
        assert_eq!(req().header("origin", "https://example.org").send().await.unwrap().status(), 401);
        let res = req().send().await.unwrap();
        assert_eq!(res.status(), 503);
        assert!(res.text().await.unwrap().contains("через Antidex"));
        std::fs::write(dir.path().join(".cockpit_tools/codex_local_access.json"), r#"{"enabled":false}"#).unwrap();
        let res = req().send().await.unwrap();
        assert_eq!(res.status(), 503);
        assert!(res.text().await.unwrap().contains("выключен"));
        assert!(tokio::time::timeout(Duration::from_millis(100), upstream.accept()).await.is_err());
    }

    #[tokio::test]
    async fn busy_port_dead_upstream_and_no_redirects() {
        let dir = tempfile::tempdir().unwrap();
        let upstream = bind(0).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        assert!(bind(port).await.err().unwrap().contains("занят"));
        fixture(dir.path(), port);
        let server = gateway(dir.path()).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let req =
            || client.post(format!("http://127.0.0.1:{}/v1/responses", server.port)).bearer_auth("local-secret").send();
        for (code, result, retry) in [
            (302, 502, Some("10")),
            (429, 429, None),
            (429, 429, Some("Wed, 21 Oct 2037 07:28:00 GMT")),
            (400, 429, Some("60")),
        ] {
            let task = tokio::spawn(req());
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut buf = [0; 4096];
            socket.read(&mut buf).await.unwrap();
            let body = r#"{"error":{"code":"usage_limit_reached"}}"#;
            let body = if code == 400 { body } else { "" };
            let after = retry.map(|value| format!("Retry-After: {value}\r\n")).unwrap_or_default();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 {code} Error\r\n{after}Location: http://127.0.0.1:1\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let response = task.await.unwrap().unwrap();
            assert_eq!(response.status(), result);
            assert!(!response.headers().contains_key(header::LOCATION));
            assert_eq!(
                response.headers().get(header::RETRY_AFTER).map(|v| v.to_str().unwrap()),
                retry.filter(|_| result == 429)
            );
        }
        drop(upstream);
        let response = req().await.unwrap();
        assert_eq!(response.status(), 502);
        assert!(response.text().await.unwrap().contains("Запусти Cockpit Tools"));
        assert!(!limited(br#"{"type":"response.output_text.delta","delta":"usage_limit_reached"}"#));
    }

    #[test]
    fn sse_scanner_detects_single_and_multiline_limit_events() {
        let mut single = LimitScanner::new(true);
        assert!(single.push(b"data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"usage_limit_reached\"}}}\n\n"));

        let mut multi = LimitScanner::new(true);
        assert!(!multi.push(b"event: response.failed\n"));
        assert!(!multi.push(b"data: {\"type\":\"response.failed\",\n"));
        assert!(!multi.push(b"data: \"response\":{\"error\":{\"code\":\"usage_limit_reached\"}}}\n"));
        assert!(multi.push(b"\n"));

        // Event state resets between events.
        let mut reset = LimitScanner::new(true);
        assert!(!reset.push(b"data: {\"type\":\"response.output_text.delta\"}\n\n"));
        assert!(!reset.push(b"data: {\"type\":\"error\",\n"));
        assert!(!reset.push(b"data: \"code\":\"rate_limit_exceeded\"}\n"));
        assert!(reset.finish());
    }

    #[tokio::test]
    async fn dropping_server_cancels_deferred_stream_rotation() {
        timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let cli = accounts::tests::fake_cli(home);
            let upstream = bind(0).await.unwrap();
            let port = upstream.local_addr().unwrap().port();
            std::fs::write(
                home.join(".cockpit_tools/codex_local_access.json"),
                serde_json::json!({"enabled":true,"port":port,"apiKey":"test","accountIds":["codex_a","codex_b"]})
                    .to_string(),
            )
            .unwrap();
            let accounts = Shared::default();
            let server = start(
                bind(0).await.unwrap(),
                Bridge {
                    home: home.into(),
                    cli: Some(cli),
                    token: "local".into(),
                    accounts: accounts.clone(),
                    auto: Arc::new(AtomicBool::new(true)),
                    route: |_| Ok(51002),
                },
            )
            .unwrap();
            let req = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .post(format!("http://127.0.0.1:{}/v1/responses", server.port))
                .bearer_auth("local")
                .body("{}")
                .send();
            let task = tokio::spawn(req);
            let (mut socket, _) = upstream.accept().await.unwrap();
            assert!(socket.read(&mut [0; 4096]).await.unwrap() > 0);
            // Hold the accounts lock so the spawned streaming rotation pauses right before switching.
            let guard = accounts.lock().unwrap();
            let sse = "data: {\"type\":\"response.failed\",\ndata: \"response\":{\"error\":{\"code\":\"usage_limit_reached\"}}}\n\n";
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{sse}",
                        sse.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let response = task.await.unwrap().unwrap();
            assert_eq!(response.text().await.unwrap(), sse);
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(server);
            drop(guard);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!home.join("changed").is_file(), "rotation after Server::drop must be cancelled");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn stalled_stream_writer_times_out_and_frees_server_slot() {
        timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let upstream = bind(0).await.unwrap();
            fixture(dir.path(), upstream.local_addr().unwrap().port());
            let server = start_configured(
                bind(0).await.unwrap(),
                Bridge {
                    home: dir.path().into(),
                    cli: None,
                    token: "local-secret".into(),
                    accounts: Default::default(),
                    auto: Default::default(),
                    route: |_| Ok(1),
                },
                |pid, _| pid == std::process::id(),
                Duration::from_millis(250),
                1,
            )
            .unwrap();
            // Occupy the lone slot with a client that sends a valid request and never reads the huge body.
            let mut stalled = TcpStream::connect(("127.0.0.1", server.port)).await.unwrap();
            stalled
                .write_all(
                    format!(
                        "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer local-secret\r\nContent-Length: 2\r\n\r\n{{}}",
                        server.port
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let (mut up_sock, _) = upstream.accept().await.unwrap();
            let _ = up_sock.read(&mut [0; 4096]).await.unwrap();
            let total: usize = 64 * 1024 * 1024;
            let feeder = tokio::spawn(async move {
                let _ = up_sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {total}\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
                let chunk = vec![b'a'; 65536];
                for _ in 0..(total / chunk.len()) {
                    if up_sock.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
            // Wait until the stalled writer hits the 250 ms idle timeout and closes, then send a healthy request.
            tokio::time::sleep(Duration::from_millis(900)).await;
            let healthy = tokio::spawn(
                reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .get(format!("http://127.0.0.1:{}/v1/models", server.port))
                    .bearer_auth("local-secret")
                    .send(),
            );
            let (mut up2, _) = upstream.accept().await.unwrap();
            assert!(up2.read(&mut [0; 4096]).await.unwrap() > 0);
            up2.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"data\":[]}")
                .await
                .unwrap();
            assert_eq!(healthy.await.unwrap().unwrap().status(), 200);
            drop(stalled);
            feeder.abort();
        })
        .await
        .unwrap();
    }
}

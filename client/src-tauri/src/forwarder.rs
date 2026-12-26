//! «Свой шлюз» without the key in Claude Code's environment: everything Claude starts (Bash commands, MCP servers,
//! hooks) inherits that environment, so a key there is readable by anything the model runs. Claude talks to this
//! forwarder on 127.0.0.1 under a random path with a placeholder token; the forwarder puts the real key in and sends
//! the request on to the gateway, through the profile's relay for a remote one, streaming the answer back.

use futures_util::StreamExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const MAX_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: u64 = 8 * 1024;
/// A request with pictures is a few MB; anything far beyond is not Claude Code talking.
const MAX_BODY: usize = 64 * 1024 * 1024;
// All relay ports share this budget. 64 clients must not each allocate 64 MiB.
static BODY_BUDGET: Semaphore = Semaphore::const_new(2 * MAX_BODY);
const MAX_CLIENTS: usize = 64;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(45);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// What Claude Code gets as `ANTHROPIC_AUTH_TOKEN`: a non-empty placeholder, never the key.
pub const PLACEHOLDER: &str = "antidex-local-gateway";

/// A running forwarder. Dropping it stops it.
pub struct Forwarder {
    /// `http://127.0.0.1:<port>/<random>`: the base URL for Claude Code
    pub url: String,
    upstream: Arc<Upstream>,
    task: tokio::task::JoinHandle<()>,
}

impl Forwarder {
    pub fn matches(&self, base: &str, key: &str) -> bool {
        self.upstream.base == base && self.upstream.key == key
    }

    pub fn alive(&self) -> bool {
        !self.task.is_finished()
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.upstream.cancel.cancel();
        self.task.abort();
    }
}

struct Upstream {
    base: String,
    key: String,
    prefix: String,
    client: reqwest::Client,
    cancel: CancellationToken,
}

/// Starts a forwarder to `base` (normalized, see `gateway::normalize`) that adds `key`. `relay_port`: the profile's
/// relay for a remote gateway; a gateway on this computer is reached directly.
pub fn start(base: String, key: String, relay_port: Option<u16>) -> Result<Forwarder, String> {
    let builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(20)).read_timeout(Duration::from_secs(600));
    let builder = if crate::gateway::is_local(&base) {
        builder.no_proxy()
    } else {
        let port = relay_port.ok_or("Нет relay профиля: удалённый шлюз только через прокси профиля.")?;
        builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|e| e.to_string())?)
    };
    let client = builder.build().map_err(|e| e.to_string())?;
    // Bind without yielding so a synchronous settings save cannot race forwarder publication.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| {
            l.set_nonblocking(true)?;
            TcpListener::from_std(l)
        })
        .map_err(|e| format!("Не удалось открыть порт для шлюза: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let url = format!("http://127.0.0.1:{port}/{secret}");
    let upstream = Arc::new(Upstream { base, key, prefix: format!("/{secret}"), client, cancel: CancellationToken::new() });
    let up = upstream.clone();
    let task = tokio::spawn(async move {
        // Aborting this listener drops the JoinSet and aborts every accepted connection.
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            while connections.try_join_next().is_some() {}
            if connections.len() >= MAX_CLIENTS {
                let _ = write_client(&mut socket, &reply(503, "Слишком много одновременных запросов к шлюзу.")).await;
                continue;
            }
            let up = up.clone();
            connections.spawn(async move {
                tokio::select! {
                    biased;
                    _ = up.cancel.cancelled() => (),
                    _ = serve(socket, &up) => (),
                }
            });
        }
    });
    Ok(Forwarder { url, upstream, task })
}

async fn write_client(socket: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> std::io::Result<()> {
    timeout(WRITE_TIMEOUT, socket.write_all(bytes)).await?
}

/// A short answer in Anthropic's error shape, so Claude Code shows the reason.
fn reply(status: u16, message: &str) -> Vec<u8> {
    let body = serde_json::json!({"type": "error", "error": {"type": "api_error", "message": message}}).to_string();
    let reason = reqwest::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
    format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

fn hop_by_hop(name: &str) -> bool {
    matches!(name, "connection" | "keep-alive" | "te" | "trailer" | "transfer-encoding" | "upgrade" | "host" | "content-length")
        || name.starts_with("proxy-")
}

async fn read_head(socket: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = socket.read(&mut tmp).await?;
        anyhow::ensure!(n > 0, "closed");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            anyhow::ensure!(i + 4 <= MAX_HEAD, "head too large");
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        anyhow::ensure!(buf.len() <= MAX_HEAD, "head too large");
    }
}

/// Charge actual buffer growth, never an untrusted Content-Length or chunk size alone.
struct RequestBody {
    bytes: Vec<u8>,
    budget: SemaphorePermit<'static>,
}

impl AsRef<[u8]> for RequestBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl RequestBody {
    async fn append(&mut self, reader: &mut (impl AsyncBufRead + Unpin), size: usize) -> anyhow::Result<()> {
        let end = self.bytes.len().checked_add(size).filter(|&n| n <= MAX_BODY)
            .ok_or_else(|| anyhow::anyhow!("body too large"))?;
        while self.bytes.len() < end {
            let buf = reader.fill_buf().await?;
            anyhow::ensure!(!buf.is_empty(), "cut body");
            let n = buf.len().min(end - self.bytes.len());
            let needed = self.bytes.len() + n; // bounded by end above
            if needed > self.budget.num_permits() {
                let capacity = needed.next_power_of_two().max(4096);
                let extra = capacity - self.budget.num_permits();
                self.budget.merge(BODY_BUDGET.try_acquire_many(u32::try_from(extra)?)?);
                self.bytes.try_reserve_exact(capacity - self.bytes.len())?;
            }
            self.bytes.extend_from_slice(&buf[..n]);
            reader.consume(n);
        }
        Ok(())
    }
}

async fn chunk_line(reader: &mut (impl AsyncBufRead + Unpin), line: &mut String) -> anyhow::Result<()> {
    line.clear();
    reader.take(MAX_CHUNK_LINE).read_line(line).await?;
    anyhow::ensure!(line.ends_with("\r\n"), "cut or oversized chunk line");
    Ok(())
}

async fn read_body(reader: &mut (impl AsyncBufRead + Unpin), chunked: bool, length: usize) -> anyhow::Result<RequestBody> {
    let mut body = RequestBody { bytes: Vec::new(), budget: BODY_BUDGET.try_acquire_many(0)? };
    if !chunked {
        body.append(reader, length).await?;
        return Ok(body);
    }
    let mut line = String::new();
    loop {
        chunk_line(reader, &mut line).await?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)?;
        if size == 0 {
            let mut remaining = MAX_HEAD;
            loop {
                chunk_line(reader, &mut line).await?;
                remaining = remaining.checked_sub(line.len()).ok_or_else(|| anyhow::anyhow!("trailers too large"))?;
                if line == "\r\n" {
                    return Ok(body);
                }
            }
        }
        body.append(reader, size).await?;
        let mut end = [0; 2];
        reader.read_exact(&mut end).await?;
        anyhow::ensure!(&end == b"\r\n", "bad chunk terminator");
    }
}

fn url_within_base(base: &reqwest::Url, target: &reqwest::Url) -> bool {
    if target.scheme() != base.scheme()
        || target.host_str() != base.host_str()
        || target.port_or_known_default() != base.port_or_known_default()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return false;
    }
    let bp = base.path().trim_end_matches('/');
    let tp = target.path();
    if bp.is_empty() {
        tp.starts_with('/')
    } else {
        tp == bp || tp.strip_prefix(bp).is_some_and(|rest| rest.starts_with('/'))
    }
}

async fn serve(mut socket: impl AsyncRead + AsyncWrite + Unpin, up: &Upstream) -> anyhow::Result<()> {
    let (head, rest) = timeout(HEAD_TIMEOUT, read_head(&mut socket)).await??;
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    // only requests under the random path: other programs on this computer do not get the key's use for free
    let Some(path) = target.strip_prefix(up.prefix.as_str()).filter(|p| p.is_empty() || p.starts_with('/') || p.starts_with('?')) else {
        write_client(&mut socket, &reply(404, "Неизвестный адрес.")).await?;
        return Ok(());
    };
    let Ok(method) = reqwest::Method::from_bytes(method.as_bytes()) else {
        write_client(&mut socket, &reply(400, "Неверный запрос.")).await?;
        return Ok(());
    };
    let mut headers = reqwest::header::HeaderMap::new();
    let (mut length, mut chunked, mut expect, mut api_key) = (0usize, false, false, false);
    for line in lines.filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else { continue };
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        match name.as_str() {
            "content-length" => length = value.parse()?,
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "expect" => expect = value.eq_ignore_ascii_case("100-continue"),
            // the placeholder never travels on; the real key is put in below
            "authorization" => {}
            "x-api-key" => api_key = true,
            n if hop_by_hop(n) => {}
            _ => {
                if let (Ok(n), Ok(v)) = (reqwest::header::HeaderName::from_bytes(name.as_bytes()), reqwest::header::HeaderValue::from_str(value)) {
                    headers.append(n, v);
                }
            }
        }
    }
    if !chunked && length > MAX_BODY {
        write_client(&mut socket, &reply(413, "Слишком большой запрос.")).await?;
        return Ok(());
    }
    if expect {
        write_client(&mut socket, b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    let body = {
        let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(rest).chain(&mut socket));
        // One deadline for the entire upload, including all chunk metadata and trailers.
        timeout(BODY_TIMEOUT, read_body(&mut reader, chunked, length)).await??
    };
    // Normalize the target URL before attaching the gateway key so `..` segments cannot escape `up.base`.
    let base_url = reqwest::Url::parse(&up.base)?;
    let target_url = match reqwest::Url::parse(&format!("{}{path}", up.base)) {
        Ok(u) if url_within_base(&base_url, &u) => u,
        _ => {
            write_client(&mut socket, &reply(403, "Недопустимый путь шлюза.")).await?;
            return Ok(());
        }
    };
    anyhow::ensure!(!up.cancel.is_cancelled(), "gateway stopped");
    let key = reqwest::header::HeaderValue::from_str(&up.key)?;
    headers.insert(reqwest::header::AUTHORIZATION, reqwest::header::HeaderValue::from_str(&format!("Bearer {}", up.key))?);
    if api_key {
        headers.insert("x-api-key", key);
    }
    // Keep the memory charge until the transport drops its last copy, even on an early reply.
    let request = up.client.request(method.clone(), target_url)
        .headers(headers)
        .body(hyper::body::Bytes::from_owner(body));
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            let reason = crate::gateway::net_reason(&up.base, error);
            write_client(&mut socket, &reply(502, &reason)).await?;
            return Ok(());
        }
    };
    let status = response.status();
    let mut out = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), status.canonical_reason().unwrap_or("")).into_bytes();
    for (name, value) in response.headers() {
        if !hop_by_hop(name.as_str()) {
            out.extend_from_slice(name.as_str().as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    let bodyless = method == reqwest::Method::HEAD || status.is_informational() || matches!(status.as_u16(), 204 | 304);
    if bodyless {
        out.extend_from_slice(b"Content-Length: 0\r\nConnection: close\r\n\r\n");
        write_client(&mut socket, &out).await?;
        return Ok(());
    }
    out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    write_client(&mut socket, &out).await?;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        // a broken upstream ends the answer without its last chunk: the client sees a cut response, not a whole one
        let chunk = chunk?;
        if chunk.is_empty() {
            continue;
        }
        write_client(&mut socket, format!("{:x}\r\n", chunk.len()).as_bytes()).await?;
        write_client(&mut socket, &chunk).await?;
        write_client(&mut socket, b"\r\n").await?;
    }
    write_client(&mut socket, b"0\r\n\r\n").await?;
    timeout(WRITE_TIMEOUT, socket.shutdown()).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn chunk_sizes_lines_terminators_and_trailers_are_bounded() {
        let mut good = &b"3;ext=ok\r\nabc\r\n2\r\nde\r\n0\r\nX-Test: ok\r\n\r\n"[..];
        assert_eq!(read_body(&mut good, true, 0).await.unwrap().bytes, b"abcde");
        let long = "x".repeat(MAX_CHUNK_LINE as usize);
        for bad in [
            format!("1\r\na\r\n{:x}\r\n", usize::MAX),
            format!("{:x}\r\n", MAX_BODY + 1),
            format!("1;{long}\r\na\r\n0\r\n\r\n"),
            format!("0\r\nX: {long}\r\n\r\n"),
            format!("0\r\n{}\r\n", "X: abc\r\n".repeat(MAX_HEAD / 8 + 1)),
            "1\r\naXX0\r\n\r\n".into(),
            "0\r\nX: cut\r\n".into(),
        ] {
            assert!(read_body(&mut bad.as_bytes(), true, 0).await.is_err());
        }
        assert!(read_body(&mut &b""[..], false, usize::MAX).await.is_err());
        assert!(read_body(&mut &b"a"[..], false, 2).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_uploads_and_blocked_writes_expire() {
        let up = Upstream {
            base: "http://127.0.0.1:1".into(), key: "test".into(), prefix: "/secret".into(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(), cancel: CancellationToken::new(),
        };
        for partial in [
            "Content-Length: 2\r\n\r\na",
            "Transfer-Encoding: chunked\r\n\r\n1;unfinished",
            "Transfer-Encoding: chunked\r\n\r\n2\r\na",
            "Transfer-Encoding: chunked\r\n\r\n0\r\nX: unfinished",
        ] {
            let (mut client, socket) = tokio::io::duplex(1024);
            client.write_all(format!("POST /secret HTTP/1.1\r\n{partial}").as_bytes()).await.unwrap();
            let start = tokio::time::Instant::now();
            let err = serve(socket, &up).await.unwrap_err();
            assert!(err.is::<tokio::time::error::Elapsed>());
            assert!(start.elapsed() >= BODY_TIMEOUT);
        }
        let (mut socket, _blocked) = tokio::io::duplex(1);
        let err = write_client(&mut socket, b"more than one byte").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn dropping_a_forwarder_cuts_a_live_response_stream() {
        timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let f = start(format!("http://{}", listener.local_addr().unwrap()), "test".into(), None).unwrap();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let request = tokio::spawn(client.get(format!("{}/v1/messages", f.url)).send());
            let (mut peer, _) = listener.accept().await.unwrap();
            read_head(&mut peer).await.unwrap();
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello").await.unwrap();
            let mut response = request.await.unwrap().unwrap();
            assert_eq!(response.chunk().await.unwrap().unwrap(), "hello");
            drop(f);
            assert!(response.chunk().await.is_err(), "a revoked stream cannot finish normally");
            assert!(matches!(peer.read(&mut [0]).await, Ok(0) | Err(_)));
        }).await.unwrap();
    }

    /// A one-request gateway on loopback: hands back what it received and answers with a streamed body.
    async fn gateway() -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (head, mut rest) = read_head(&mut s).await.unwrap();
            let text = String::from_utf8_lossy(&head).to_string();
            let length: usize = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
            while rest.len() < length {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                rest.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n5\r\nevent\r\n6\r\n: done\r\n0\r\n\r\n").await.unwrap();
            format!("{text}{}", String::from_utf8_lossy(&rest))
        });
        (base, task)
    }

    #[tokio::test]
    async fn the_key_is_added_here_and_never_comes_from_the_client() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (base, seen) = gateway().await;
            let f = start(base, "sk-real-key".into(), None).unwrap();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let r = client.post(format!("{}/v1/messages?beta=true", f.url)).bearer_auth(PLACEHOLDER)
                .header("anthropic-version", "2023-06-01").body(r#"{"model":"m"}"#).send().await.unwrap();
            assert_eq!(r.status(), 200);
            assert_eq!(r.headers()["content-type"], "text/event-stream");
            assert_eq!(r.text().await.unwrap(), "event: done");
            let seen = seen.await.unwrap();
            let lower = seen.to_ascii_lowercase();
            assert!(seen.starts_with("POST /v1/messages?beta=true "), "{seen}");
            assert!(lower.contains("authorization: bearer sk-real-key"), "{seen}");
            assert!(!seen.contains(PLACEHOLDER) && lower.contains("anthropic-version: 2023-06-01"));
            assert!(seen.ends_with(r#"{"model":"m"}"#));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn another_path_or_a_dead_gateway_gets_an_error_not_the_gateway() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://127.0.0.1:{}", dead.local_addr().unwrap().port());
            drop(dead);
            let f = start(base, "k".into(), None).unwrap();
            let port = f.url.rsplit_once(':').unwrap().1.split('/').next().unwrap().to_string();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let r = client.get(format!("http://127.0.0.1:{port}/v1/models")).send().await.unwrap();
            assert_eq!(r.status(), 404, "without the random path nothing is forwarded");
            let r = client.get(format!("{}/v1/models", f.url)).send().await.unwrap();
            assert_eq!(r.status(), 502);
            assert!(r.text().await.unwrap().contains("api_error"));
            assert!(start("https://gateway.example".into(), "k".into(), None).is_err(), "a remote gateway needs the relay");
        }).await.unwrap();
    }

    #[tokio::test]
    async fn traversal_outside_base_path_is_rejected_without_sending_key() {
        let base = reqwest::Url::parse("https://api.example/tenant/v1").unwrap();
        assert!(url_within_base(&base, &reqwest::Url::parse("https://api.example/tenant/v1").unwrap()));
        assert!(url_within_base(&base, &reqwest::Url::parse("https://api.example/tenant/v1/messages").unwrap()));
        assert!(!url_within_base(&base, &reqwest::Url::parse("https://api.example/tenant/v1-evil/messages").unwrap()));
        assert!(!url_within_base(&base, &reqwest::Url::parse("https://api.example/tenant/v1/../other").unwrap()));
        assert!(!url_within_base(&base, &reqwest::Url::parse("https://other.example/tenant/v1/messages").unwrap()));

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://127.0.0.1:{}/tenant/v1", listener.local_addr().unwrap().port());
            let f = start(base, "sk-secret".into(), None).unwrap();
            let parsed = reqwest::Url::parse(&f.url).unwrap();
            let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", parsed.port().unwrap())).await.unwrap();
            let raw = format!("GET {}/../admin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", parsed.path());
            tcp.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tcp.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
        }).await.unwrap();
    }
}

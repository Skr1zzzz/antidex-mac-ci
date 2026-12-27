//! Downloads that Antidex makes for the person: the browser, the cage's Debian, the programs it installs. Each one goes
//! through the profile's relay (never directly: no relay, no download), resumes after a break, and is checked before
//! anything uses it: a pinned digest, or one read from the publisher's checksum file fetched the same way. A file that
//! does not match is deleted.
use futures_util::StreamExt;
use sha2::Digest as _;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// Includes large browser archives and VM images, across all resume attempts.
const MAX_FILE_BYTES: u64 = 4 << 30;

#[derive(Debug)]
pub(crate) enum ResponseError {
    Network(reqwest::Error),
    TooLarge,
}

impl From<reqwest::Error> for ResponseError {
    fn from(error: reqwest::Error) -> Self {
        Self::Network(error)
    }
}

impl std::fmt::Display for ResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(error) => std::fmt::Display::fmt(error, f),
            Self::TooLarge => f.write_str("ответ слишком большой"),
        }
    }
}

impl std::error::Error for ResponseError {}

/// Check each chunk before retaining it, even for chunked or close-delimited bodies.
pub(crate) async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, ResponseError> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ResponseError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - body.len() {
            return Err(ResponseError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// What a finished download must hash to (lowercase hex).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256(String),
    /// Debian's cloud images for the macOS cage come with SHA512SUMS
    #[cfg_attr(not(test), allow(dead_code))]
    Sha512(String),
    /// No digest is published: the caller checks the publisher's signature before anything runs (installs.rs).
    Signed,
}

impl Digest {
    fn matches(&self, path: &Path) -> std::io::Result<bool> {
        let mut file = std::fs::File::open(path)?;
        Ok(match self {
            Digest::Sha256(want) => {
                let mut h = sha2::Sha256::new();
                std::io::copy(&mut file, &mut h)?;
                hex::encode(h.finalize()) == want.to_ascii_lowercase()
            }
            Digest::Sha512(want) => {
                let mut h = sha2::Sha512::new();
                std::io::copy(&mut file, &mut h)?;
                hex::encode(h.finalize()) == want.to_ascii_lowercase()
            }
            Digest::Signed => true,
        })
    }
}

/// The digest of `name` in a checksum file (`<hex>  <name>` lines, as Debian's SHA512SUMS or `sha256sum` write them;
/// a `*` before the name marks binary mode). None when the file does not list it or the digest is not hex.
#[cfg_attr(not(test), allow(dead_code))]
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, file) = line.trim().split_once(char::is_whitespace)?;
        let file = file.trim_start().trim_start_matches('*');
        (file == name && !hash.is_empty() && hash.chars().all(|c| c.is_ascii_hexdigit())).then(|| hash.to_ascii_lowercase())
    })
}

/// A client that goes only through the relay on `relay` (127.0.0.1). Nothing here ever dials a server directly.
pub fn client(relay: u16, timeout: Duration) -> reqwest::Result<reqwest::Client> {
    relay_builder(relay, timeout, !cfg!(test))?.build()
}

fn relay_builder(relay: u16, timeout: Duration, https_only: bool) -> reqwest::Result<reqwest::ClientBuilder> {
    // Apply the scheme restriction to every redirect, including requests for checksums.
    Ok(reqwest::Client::builder().https_only(https_only)
        .connect_timeout(Duration::from_secs(20)).read_timeout(timeout)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Antidex")
        // HTTP/1.1 through the relay's tunnel: a big file over HTTP/2 stalled at 0 bytes (admin-14, VM: Claude's MSIX
        // from its CDN), while the same request over HTTP/1.1 came whole in 51 s
        .http1_only()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{relay}"))?))
}

/// A small text through the relay (a checksum file, a release manifest): https only, at most `limit` bytes.
pub async fn text(relay: u16, url: &str, limit: usize) -> anyhow::Result<String> {
    anyhow::ensure!(allowed_url(url), "адрес не https: {url}");
    let resp = client(relay, Duration::from_secs(30))?.get(url).send().await?.error_for_status()?;
    let body = bounded_body(resp, limit).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// https only; plain http only in tests (the test proxy below cannot speak TLS).
fn allowed_url(url: &str) -> bool {
    url.starts_with("https://") || (cfg!(test) && url.starts_with("http://"))
}

/// A plain 200 replaces the file even if we sent Range. A 206 must continue exactly where `have` ends.
pub(crate) fn download_extent(status: reqwest::StatusCode, have: u64, range: Option<&str>, length: Option<u64>) -> Option<(u64, Option<u64>)> {
    match status {
        reqwest::StatusCode::OK if range.is_none() => Some((0, length)),
        reqwest::StatusCode::PARTIAL_CONTENT if have > 0 => {
            let (span, total) = range?.strip_prefix("bytes ")?.split_once('/')?;
            let (start, end) = span.split_once('-')?;
            let (start, end, total) = (start.parse::<u64>().ok()?, end.parse::<u64>().ok()?, total.parse::<u64>().ok()?);
            (start == have && start <= end && end.checked_add(1) == Some(total)
                && length.is_none_or(|length| length == total - start)).then_some((start, Some(total)))
        }
        _ => None,
    }
}

fn host_allowed(url: &reqwest::Url, allowed_hosts: &[&str]) -> bool {
    let scheme_ok = url.scheme() == "https" || (cfg!(test) && url.scheme() == "http");
    scheme_ok
        && url.username().is_empty()
        && url.password().is_none()
        && (cfg!(test) || url.port().is_none())
        && url.host_str().is_some_and(|h| allowed_hosts.contains(&h))
        && !url.path().contains("..")
}

/// Hold this across verification, installation and cleanup when the caller uses a fixed file name.
pub(crate) struct Download<'a> {
    path: &'a Path,
    guard: Arc<tokio::sync::OwnedMutexGuard<()>>,
}

impl<'a> Download<'a> {
    pub(crate) async fn lock(path: &'a Path) -> std::io::Result<Self> {
        type Locks = HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>;
        static LOCKS: LazyLock<Mutex<Locks>> = LazyLock::new(Mutex::default);

        let key = std::path::absolute(path)?;
        #[cfg(windows)]
        let key = PathBuf::from(key.as_os_str().to_ascii_lowercase());
        let lock = {
            let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
            // Only the registry holds idle locks. Waiters and owners each hold another reference.
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            locks.entry(key).or_default().clone()
        };
        Ok(Self { path, guard: Arc::new(lock.lock_owned().await) })
    }

    pub(crate) async fn fetch(
        &mut self, relay: u16, url: &str, digest: &Digest, progress: impl Fn(u64, u64),
    ) -> anyhow::Result<PathBuf> {
        fetch_locked(relay, url, self, digest, MAX_FILE_BYTES, None, progress).await
    }

    /// Dropping an async installer cannot cancel a running checksum or unpack operation.
    pub(crate) async fn spawn_blocking<T: Send + 'static>(
        &self, job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, tokio::task::JoinError> {
        let guard = self.guard.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            job()
        }).await
    }
}

/// Downloads `url` through the relay into `part` (resumed when it is there), five attempts, then checks `digest`.
/// `progress(done, total)` follows the bytes (total 0 when unknown). Returns `part`, verified; a mismatch deletes it.
pub async fn fetch(relay: u16, url: &str, part: &Path, digest: &Digest, progress: impl Fn(u64, u64)) -> anyhow::Result<PathBuf> {
    fetch_limited(relay, url, part, digest, MAX_FILE_BYTES, None, progress).await
}

/// Same as `fetch`, additionally pinning the initial URL, every redirect hop, and the final URL to `allowed_hosts`.
pub async fn fetch_from_hosts(
    relay: u16, url: &str, part: &Path, digest: &Digest, allowed_hosts: &'static [&'static str], progress: impl Fn(u64, u64),
) -> anyhow::Result<PathBuf> {
    fetch_limited(relay, url, part, digest, MAX_FILE_BYTES, Some(allowed_hosts), progress).await
}

async fn fetch_limited(
    relay: u16, url: &str, part: &Path, digest: &Digest, limit: u64,
    allowed_hosts: Option<&'static [&'static str]>, progress: impl Fn(u64, u64),
) -> anyhow::Result<PathBuf> {
    let mut download = Download::lock(part).await?;
    fetch_locked(relay, url, &mut download, digest, limit, allowed_hosts, progress).await
}

async fn fetch_locked(
    relay: u16, url: &str, download: &mut Download<'_>, digest: &Digest, limit: u64,
    allowed_hosts: Option<&'static [&'static str]>, progress: impl Fn(u64, u64),
) -> anyhow::Result<PathBuf> {
    let part = download.path;
    anyhow::ensure!(allowed_url(url), "адрес не https: {url}");
    if let Some(hosts) = allowed_hosts {
        anyhow::ensure!(!url.contains(".."), "адрес загрузки вне разрешённых хостов");
        let parsed = reqwest::Url::parse(url).map_err(|_| anyhow::anyhow!("некорректный адрес загрузки"))?;
        anyhow::ensure!(host_allowed(&parsed, hosts), "адрес загрузки вне разрешённых хостов");
    }
    if let Some(dir) = part.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut builder = relay_builder(relay, Duration::from_secs(30), !cfg!(test))?;
    if let Some(hosts) = allowed_hosts {
        builder = builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("слишком много перенаправлений")
            } else if !host_allowed(attempt.url(), hosts) {
                attempt.error("перенаправление на неразрешённый хост")
            } else {
                attempt.follow()
            }
        }));
    }
    let client = builder.build()?;
    let mut done = false;
    let mut resume = true;
    let mut last_err = String::new();
    for attempt in 0..5 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(if cfg!(test) { 50 } else { 2000 })).await;
        }
        // Ignore an oversized leftover. Only truncate it once a valid full response arrives.
        let have = if resume {
            std::fs::metadata(part).ok().map(|m| m.len()).filter(|&n| n <= limit).unwrap_or(0)
        } else { 0 };
        let mut req = client.get(url);
        if have > 0 {
            req = req.header("Range", format!("bytes={have}-"));
        }
        // the answer's headers (redirects included) within a minute: a server that holds the connection open must not
        // hang an install silently (admin-14, VM: claude.ai's redirect)
        let wait = Duration::from_secs(if cfg!(test) { 5 } else { 60 });
        let resp = match tokio::time::timeout(wait, req.send()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => { last_err = e.to_string(); continue; }
            Err(_) => { last_err = format!("сервер не ответил за {} с", wait.as_secs()); continue; }
        };
        if let Some(hosts) = allowed_hosts {
            anyhow::ensure!(host_allowed(resp.url(), hosts), "конечный адрес загрузки вне разрешённых хостов");
        }
        let range = resp.headers().get(reqwest::header::CONTENT_RANGE);
        let range_text = range.and_then(|value| value.to_str().ok());
        if have > 0 && resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            // A pinned hash can validate a complete leftover. A signature alone cannot establish freshness.
            if !matches!(digest, Digest::Signed)
                && range_text.and_then(|r| r.strip_prefix("bytes */")).and_then(|n| n.parse().ok()) == Some(have)
            {
                done = true;
                break;
            }
            resume = false;
        }
        let extent = if range.is_some() && range_text.is_none() { None }
            else { download_extent(resp.status(), have, range_text, resp.content_length()) };
        let Some((start, total)) = extent else {
            if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT {
                resume = false;
            }
            last_err = format!("некорректный ответ на скачивание ({})", resp.status());
            continue;
        };
        anyhow::ensure!(total.is_none_or(|n| n <= limit), "файл слишком большой");
        resume = true;
        let partial = start > 0;
        let mut f = std::fs::OpenOptions::new().create(true).write(true).append(partial).truncate(!partial).open(part)?;
        let mut got = start;
        let mut stream = resp.bytes_stream();
        let mut ok = true;
        // no bytes for 30 s, or under 32 KB in 30 s (a trickle that keeps resetting a plain idle timer: admin-14, VM,
        // Node's zip at «38 из 39 МБ» for 15 min) ends this attempt; the next one resumes from the file
        let idle = Duration::from_secs(if cfg!(test) { 5 } else { 30 });
        let (mut window, mut window_bytes) = (std::time::Instant::now(), 0u64);
        loop {
            let chunk = match tokio::time::timeout(idle, stream.next()).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => { last_err = format!("загрузка остановилась: {} с без данных", idle.as_secs()); ok = false; break; }
            };
            if let Ok(c) = &chunk {
                window_bytes += c.len() as u64;
            }
            if window.elapsed() >= idle {
                if window_bytes < 32 * 1024 && !cfg!(test) {
                    last_err = "загрузка почти остановилась, начинаю попытку заново".into();
                    ok = false;
                    break;
                }
                (window, window_bytes) = (std::time::Instant::now(), 0);
            }
            match chunk {
                Ok(c) => {
                    if c.len() as u64 > limit - got {
                        drop(f);
                        std::fs::remove_file(part)?;
                        anyhow::bail!("файл слишком большой");
                    }
                    if total.is_some_and(|total| c.len() as u64 > total - got) {
                        last_err = "получено больше данных, чем указал сервер".into();
                        resume = false;
                        ok = false;
                        break;
                    }
                    f.write_all(&c)?;
                    got += c.len() as u64;
                    progress(got, total.unwrap_or(0));
                }
                Err(e) => { last_err = e.to_string(); ok = false; break; }
            }
        }
        f.flush()?;
        if ok && total.is_none_or(|total| got == total) {
            done = true;
            break;
        }
        if ok {
            last_err = "сервер не прислал файл целиком".into();
            resume = false;
        }
    }
    anyhow::ensure!(done, "не скачалось: {last_err}");
    let (path, want) = (part.to_path_buf(), digest.clone());
    let matches = download.spawn_blocking(move || want.matches(&path)).await??;
    if !matches {
        std::fs::remove_file(part).ok();
        anyhow::bail!("файл повреждён (контрольная сумма не совпала) - скачаю заново при следующей попытке");
    }
    Ok(part.to_path_buf())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use std::sync::Arc;
    use tokio_rustls::{rustls, TlsAcceptor};

    pub(crate) async fn header(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        let mut result = Vec::new();
        while !result.ends_with(b"\r\n\r\n") {
            assert!(result.len() < 8192);
            result.push(io.read_u8().await.unwrap());
        }
        String::from_utf8(result).unwrap()
    }

    pub(crate) fn tls(host: &str) -> (TlsAcceptor, reqwest::Certificate) {
        let identity = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let cert = identity.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        (TlsAcceptor::from(Arc::new(config)), reqwest::Certificate::from_der(&cert).unwrap())
    }

    /// Exercise the production policy against a TLS origin behind a loopback CONNECT proxy.
    pub(crate) async fn assert_no_downgrade(builder: impl FnOnce(u16) -> reqwest::ClientBuilder) {
        let (server, cert) = tls("files.test");
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = builder(relay.local_addr().unwrap().port()).add_root_certificate(cert).build().unwrap();
        let serve = async {
            let (mut socket, _) = relay.accept().await.unwrap();
            assert!(header(&mut socket).await.starts_with("CONNECT files.test:443 "));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut socket = server.accept(socket).await.unwrap();
            assert!(header(&mut socket).await.starts_with("GET /start "));
            socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://files.test/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client.get("https://files.test/start").send(), serve)
        }).await.unwrap();
        let error = result.unwrap_err();
        assert!(error.is_redirect(), "{error:?}");
    }

    #[tokio::test]
    async fn relay_downloads_reject_https_to_http_redirects() {
        assert_no_downgrade(|port| relay_builder(port, Duration::from_secs(5), true).unwrap()).await;
    }

    #[test]
    fn checksum_files_are_read_as_publishers_write_them() {
        let sums = "abc123  debian-13-genericcloud-amd64.qcow2\nDEF456 *debian-13-genericcloud-arm64.raw\nzz  other\n";
        assert_eq!(sum_for(sums, "debian-13-genericcloud-amd64.qcow2").as_deref(), Some("abc123"));
        assert_eq!(sum_for(sums, "debian-13-genericcloud-arm64.raw").as_deref(), Some("def456"));
        assert_eq!(sum_for(sums, "other"), None, "not hex");
        assert_eq!(sum_for(sums, "missing"), None);
        assert_eq!(sum_for(sums, "debian-13"), None, "a prefix is not the name");
    }

    #[test]
    fn a_resumed_answer_must_continue_exactly_where_the_file_ends() {
        use reqwest::StatusCode as S;
        assert_eq!(download_extent(S::OK, 0, None, Some(10)), Some((0, Some(10))));
        assert_eq!(download_extent(S::PARTIAL_CONTENT, 4, Some("bytes 4-9/10"), Some(6)), Some((4, Some(10))));
        assert_eq!(download_extent(S::PARTIAL_CONTENT, 4, Some("bytes 5-9/10"), None), None, "a gap");
        assert_eq!(download_extent(S::OK, 4, Some("bytes 0-9/10"), None), None);
        assert_eq!(download_extent(S::PARTIAL_CONTENT, 0, Some("bytes 0-9/10"), None), None);
    }

    /// A stand-in for the relay: a forward proxy that serves `body` for any GET, honours Range, and can cut the first
    /// answer short (a dropped connection).
    pub(crate) async fn fake_relay(body: &[u8], cut_first: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let body = std::sync::Arc::<[u8]>::from(body);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { return };
                let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let len = s.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..len]).to_string();
                    assert!(head.starts_with("GET http://files.test/"), "the download goes through the relay: {head}");
                    let from = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("range: bytes=").map(|r| r.trim_end_matches('-').parse::<usize>().unwrap_or(0)));
                    let answer = match from {
                        Some(from) => format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len() - 1, body.len(), body.len() - from),
                        None => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()),
                    };
                    let from = from.unwrap_or(0);
                    s.write_all(answer.as_bytes()).await.unwrap();
                    let end = if cut_first && n == 0 { body.len() / 2 } else { body.len() };
                    let _ = s.write_all(&body[from..end]).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, hits)
    }

    fn sha256(data: &[u8]) -> String {
        hex::encode(sha2::Sha256::digest(data))
    }

    const FULL: &str = "200 OK\r\nContent-Length: 6\r\n\r\nabcdef";
    const COMPLETE: &str = "416 Range Not Satisfiable\r\nContent-Range: bytes */6\r\nContent-Length: 0\r\n\r\n";

    /// Record the actual Range headers, including full GETs, at the loopback proxy.
    async fn range_relay(
        reply: impl Fn(Option<&str>) -> &'static str + Send + 'static,
    ) -> (u16, std::sync::mpsc::Receiver<Option<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, requests) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let head = header(&mut socket).await.to_ascii_lowercase();
                assert!(head.starts_with("get http://files.test/"));
                let range = head.lines().find_map(|line| line.strip_prefix("range:").map(str::trim));
                tx.send(range.map(str::to_owned)).unwrap();
                let response = format!("HTTP/1.1 {}", reply(range));
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        (port, requests)
    }

    #[tokio::test]
    async fn oversized_part_restarts_without_range_and_still_checks_size_and_digest() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("archive.part");
        let url = "http://files.test/x";
        let digest = Digest::Sha256(sha256(b"abcdef"));
        let (relay, requests) = range_relay(|_| FULL).await;
        std::fs::write(&part, b"1234567").unwrap();
        fetch_limited(relay, url, &part, &digest, 6, None, |_, _| {}).await.unwrap();
        assert_eq!(requests.try_recv().unwrap(), None);
        assert_eq!(std::fs::read(&part).unwrap(), b"abcdef");

        std::fs::write(&part, b"1234567").unwrap();
        let wrong = Digest::Sha256(sha256(b"old"));
        let error = fetch_limited(relay, url, &part, &wrong, 6, None, |_, _| {}).await.unwrap_err();
        assert_eq!(requests.try_recv().unwrap(), None);
        assert!(error.to_string().contains("контрольная сумма"));
        assert!(!part.exists());

        std::fs::write(&part, b"123456").unwrap();
        let error = fetch_limited(relay, url, &part, &digest, 5, None, |_, _| {}).await.unwrap_err();
        assert_eq!(requests.try_recv().unwrap(), None);
        assert!(error.to_string().contains("слишком большой"));
        assert_eq!(std::fs::read(&part).unwrap(), b"123456");
    }

    #[tokio::test]
    async fn signed_download_refetches_after_matching_416() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("setup.exe");
        std::fs::write(&part, b"oldzip").unwrap();
        let (relay, requests) = range_relay(|range| if range.is_some() { COMPLETE } else { FULL }).await;
        fetch(relay, "http://files.test/x", &part, &Digest::Signed, |_, _| {}).await.unwrap();
        assert_eq!(requests.try_iter().collect::<Vec<_>>(), [Some("bytes=6-".into()), None]);
        assert_eq!(std::fs::read(&part).unwrap(), b"abcdef");
    }

    #[tokio::test]
    async fn rejected_206_retries_without_range() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("archive.part");
        let digest = Digest::Sha256(sha256(b"abcdef"));
        for invalid in [
            "206 Partial Content\r\nContent-Range: bytes 4-5/6\r\nContent-Length: 2\r\n\r\nef",
            "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n0\r\n\r\n",
            "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndefg\r\n0\r\n\r\n",
        ] {
            std::fs::write(&part, b"old").unwrap();
            let (relay, requests) = range_relay(move |range| if range.is_some() { invalid } else { FULL }).await;
            let result = fetch(relay, "http://files.test/x", &part, &digest, |_, _| {}).await;
            assert_eq!(requests.try_iter().collect::<Vec<_>>(), [Some("bytes=3-".into()), None]);
            result.unwrap();
            assert_eq!(std::fs::read(&part).unwrap(), b"abcdef");
        }
    }

    #[tokio::test]
    async fn concurrent_downloads_resume_the_same_part_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("archive.part");
        std::fs::write(&part, b"abc").unwrap();
        let (relay, requests) = range_relay(|range| match range {
            Some("bytes=3-") => "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n\r\ndef",
            Some(_) => COMPLETE,
            None => FULL,
        }).await;
        let url = "http://files.test/x";
        let digest = Digest::Sha256(sha256(b"abcdef"));
        let (a, b) = tokio::join!(
            fetch(relay, url, &part, &digest, |_, _| {}),
            fetch_from_hosts(relay, url, &part, &digest, &["files.test"], |_, _| {}),
        );
        assert_eq!(requests.try_iter().collect::<Vec<_>>(), [Some("bytes=3-".into()), Some("bytes=6-".into())]);
        a.unwrap();
        b.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), b"abcdef");
    }

    #[tokio::test]
    async fn waiter_starts_fresh_after_bad_416_leftover_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("archive.part");
        std::fs::write(&part, b"oldzip").unwrap();
        let (relay, requests) = range_relay(|range| if range.is_some() { COMPLETE } else { FULL }).await;
        let digest = Digest::Sha256(sha256(b"abcdef"));
        let run = || fetch(relay, "http://files.test/x", &part, &digest, |_, _| {});
        let (first, second) = tokio::join!(biased; run(), run());
        assert!(first.unwrap_err().to_string().contains("контрольная сумма"));
        assert_eq!(std::fs::read(second.unwrap()).unwrap(), b"abcdef");
        assert_eq!(requests.try_iter().collect::<Vec<_>>(), [Some("bytes=6-".into()), None]);
    }

    #[tokio::test]
    async fn cancelled_download_keeps_only_its_path_locked_until_the_worker_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("archive.part");
        let other = dir.path().join("other.part");
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let timeout = Duration::from_secs(5);
        let download = Download::lock(&part).await.unwrap();
        tokio::select! {
            _ = download.spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(timeout).unwrap();
            }) => panic!("worker ended before release"),
            result = ready => result.unwrap(),
        }
        drop(download);
        // Poll the contended path first, then acquire another one without waiting for the worker.
        tokio::select! {
            biased;
            _ = Download::lock(&part) => panic!("released a path still in use"),
            result = Download::lock(&other) => drop(result.unwrap()),
            _ = tokio::time::sleep(timeout) => panic!("blocked an unrelated path"),
        }
        release.send(()).unwrap();
        tokio::time::timeout(timeout, Download::lock(&part)).await.unwrap().unwrap();
    }

    async fn chunked_relay() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            socket.read(&mut request).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n").await.unwrap();
        });
        port
    }

    #[tokio::test]
    async fn chunked_responses_respect_text_and_file_limits() {
        let url = "http://files.test/chunked";
        assert_eq!(text(chunked_relay().await, url, 6).await.unwrap(), "abcdef");
        let error = text(chunked_relay().await, url, 5).await.unwrap_err();
        assert!(matches!(error.downcast_ref::<ResponseError>(), Some(ResponseError::TooLarge)));

        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("download.part");
        let error = fetch_limited(chunked_relay().await, url, &part, &Digest::Signed, 5, None, |n, _| {
            assert!(n <= 5);
        }).await.unwrap_err();
        assert!(error.to_string().contains("слишком большой"));
        assert!(!part.exists());
        fetch_limited(chunked_relay().await, url, &part, &Digest::Signed, 6, None, |_, _| {}).await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), b"abcdef");
    }

    #[tokio::test]
    async fn resumed_response_limit_includes_bytes_already_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("download.part");
        std::fs::write(&part, b"abc").unwrap();
        let (relay, _) = fake_relay(b"abcdef", false).await;
        let error = fetch_limited(relay, "http://files.test/x", &part, &Digest::Signed, 5, None, |_, _| {}).await.unwrap_err();
        assert!(error.to_string().contains("слишком большой"));
        assert_eq!(std::fs::read(&part).unwrap(), b"abc");
    }

    #[tokio::test]
    async fn a_download_resumes_through_the_relay_and_is_checked() {
        static BODY: &[u8] = b"debian rootfs bytes, quite a few of them, enough to cut in the middle";
        let (relay, hits) = fake_relay(BODY, true).await;
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("x.part");
        let seen = std::sync::Mutex::new(Vec::new());
        let got = fetch(relay, "http://files.test/x", &part, &Digest::Sha256(sha256(BODY)), |d, t| seen.lock().unwrap().push((d, t))).await.unwrap();
        assert_eq!(std::fs::read(got).unwrap(), BODY);
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 2, "the cut answer was resumed");
        assert_eq!(seen.lock().unwrap().last(), Some(&(BODY.len() as u64, BODY.len() as u64)));
    }

    #[tokio::test]
    async fn a_file_that_does_not_match_is_deleted() {
        static BODY: &[u8] = b"something else entirely";
        let (relay, _) = fake_relay(BODY, false).await;
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("y.part");
        let err = fetch(relay, "http://files.test/y", &part, &Digest::Sha512("00".repeat(64)), |_, _| {}).await.unwrap_err();
        assert!(err.to_string().contains("контрольная сумма"), "{err}");
        assert!(!part.exists());
    }

    #[tokio::test]
    async fn no_relay_means_no_download() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let err = fetch(dead, "http://files.test/z", &dir.path().join("z.part"), &Digest::Sha256(String::new()), |_, _| {}).await.unwrap_err();
        assert!(err.to_string().contains("не скачалось"), "{err}");
        assert!(fetch(dead, "ftp://files.test/z", &dir.path().join("z.part"), &Digest::Sha256(String::new()), |_, _| {}).await.is_err());
    }
}

//! The account API, gateway and updater share the server list and retry status.
use crate::protection::Protection;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

static OWN_RELAY_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// Only ports bound on the profile relay host (127.0.0.1) belong in this list.
pub(crate) fn register_own_port(port: u16) {
    let mut ports = OWN_RELAY_PORTS.lock().unwrap_or_else(|p| p.into_inner());
    if !ports.contains(&port) {
        ports.push(port);
    }
}

pub(crate) fn unregister_own_port(port: u16) {
    let mut ports = OWN_RELAY_PORTS.lock().unwrap_or_else(|p| p.into_inner());
    ports.retain(|&p| p != port);
}

pub(crate) fn own_ports() -> Vec<u16> {
    OWN_RELAY_PORTS.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

fn host_ip(host: &str) -> Option<std::net::IpAddr> {
    if host.eq_ignore_ascii_case("localhost") {
        return Some(std::net::Ipv4Addr::LOCALHOST.into());
    }
    host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// network_context pairs this predicate with own_ports(). Other loopback
/// addresses, including ::1, can host a different proxy on the same port.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    host_ip(host) == Some(std::net::Ipv4Addr::LOCALHOST.into())
}

#[derive(Clone, Copy)]
pub(crate) enum RequestKind {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Connect,
    Transport,
    Unavailable,
    Permanent,
}

pub(crate) fn may_retry(request: RequestKind, failure: Failure) -> bool {
    match (request, failure) {
        (_, Failure::Connect) => true,
        (RequestKind::Read, Failure::Transport | Failure::Unavailable) => true,
        _ => false,
    }
}

/// True only for remote `https://` endpoints (never loopback test servers or local plain HTTP).
pub(crate) fn is_remote_https(base: &str) -> bool {
    reqwest::Url::parse(base).ok().is_some_and(|u| {
        u.scheme() == "https" && u.host_str().is_some_and(|h| !host_ip(h).is_some_and(|ip| ip.is_loopback()))
    })
}

pub(crate) fn http_failure(error: &reqwest::Error) -> Failure {
    // Reqwest's connector includes the TLS handshake. An ordinary request timeout may occur after a write.
    if error.is_connect() {
        Failure::Connect
    } else if error.is_timeout() || error.is_request() || error.is_body() || error.is_decode() {
        // Account retries read raw bytes, so a decode error here came from the response body.
        Failure::Transport
    } else {
        Failure::Permanent
    }
}

fn endpoint_order(primary: &str, mirrors: &[String], preferred: Option<&str>) -> Vec<String> {
    let mut order = Vec::new();
    if let Some(first) = preferred.filter(|url| *url == primary || mirrors.iter().any(|m| m == url))
    {
        order.push(first.to_string());
    }
    for url in std::iter::once(primary).chain(mirrors.iter().map(String::as_str)) {
        if !order.iter().any(|seen| seen == url) {
            order.push(url.to_string());
        }
    }
    order
}

fn mirror_url(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw).ok()?;
    let host = url.host_str()?;
    (url.scheme() == "https"
        && (host == "antidex.ru" || host.ends_with(".antidex.ru"))
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.as_str().trim_end_matches('/').to_string())
}

#[derive(Deserialize, Serialize)]
struct MirrorCache {
    primary: String,
    #[serde(default)]
    mirrors: Vec<String>,
    #[serde(default)]
    preferred: Option<String>,
}

impl MirrorCache {
    // Apply the same trust boundary to saved preferences and fresh /api/me replies.
    fn set_mirrors(&mut self, mirrors: Vec<String>) -> bool {
        let stale = self.preferred.as_ref().is_some_and(|url| url != &self.primary && !mirrors.contains(url));
        if stale {
            self.preferred = None;
        }
        let changed = stale || mirrors != self.mirrors;
        self.mirrors = mirrors;
        changed
    }
}

pub(crate) struct ServerConnection {
    cache: Mutex<MirrorCache>,
    path: PathBuf,
    pub protection: Protection,
}

impl ServerConnection {
    pub fn new(root: &Path, primary: &str) -> Self {
        let primary = primary.trim_end_matches('/').to_string();
        let path = root.join("server-mirrors.json");
        let mut cache: MirrorCache = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<MirrorCache>(&bytes).ok())
            .filter(|cache| cache.primary == primary)
            .unwrap_or(MirrorCache {
                primary,
                mirrors: Vec::new(),
                preferred: None,
            });
        let mirrors = cache.mirrors.iter().filter_map(|url| mirror_url(url)).collect();
        if cache.set_mirrors(mirrors) {
            Self::save(&path, &cache).ok();
        }
        Self {
            cache: Mutex::new(cache),
            path,
            protection: Protection::default(),
        }
    }

    /// Server traffic never inherits OS or environment proxy settings.
    pub fn transport(&self) -> (Option<reqwest::Url>, crate::diagnostics::Transport) {
        (None, crate::diagnostics::Transport::Direct)
    }

    pub fn order(&self) -> Vec<String> {
        let cache = self.cache.lock().unwrap();
        endpoint_order(&cache.primary, &cache.mirrors, cache.preferred.as_deref())
    }

    pub fn learn_mirrors<'a>(&self, urls: impl Iterator<Item = &'a str>) {
        let mut cache = self.cache.lock().unwrap();
        if cache.set_mirrors(urls.filter_map(mirror_url).collect()) {
            Self::save(&self.path, &cache).ok();
        }
    }

    fn remember(&self, first: &str, worked: &str) {
        if first == worked {
            return;
        }
        let mut cache = self.cache.lock().unwrap();
        // A request already in flight cannot undo another request's successful switch.
        if first == cache.preferred.as_deref().unwrap_or(&cache.primary)
            && (worked == cache.primary || cache.mirrors.iter().any(|url| url == worked))
        {
            cache.preferred = Some(worked.to_string());
            Self::save(&self.path, &cache).ok();
        }
    }

    fn save(path: &Path, cache: &MirrorCache) -> std::io::Result<()> {
        let dir = path.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&serde_json::to_vec(cache)?)?;
        file.persist(path)?;
        Ok(())
    }

    /// Try each advertised base once, with extra attempts when only one or two bases are known.
    pub async fn retry<T, Fut>(
        &self,
        order: Vec<String>,
        minimum_attempts: usize,
        kind: RequestKind,
        mut attempt: impl FnMut(String) -> Fut,
        failure: impl Fn(&T) -> Option<Failure>,
    ) -> T
    where
        Fut: Future<Output = T>,
    {
        let attempts = order.len().max(minimum_attempts);
        let mut retry: Option<crate::protection::RetryGuard> = None;
        for i in 0..attempts {
            let base = &order[i % order.len()];
            let result = attempt(base.clone()).await;
            match failure(&result) {
                None => {
                    if let Some(retry) = &mut retry {
                        retry.succeeded();
                    }
                    self.remember(&order[0], base);
                    return result;
                }
                Some(error) if i + 1 < attempts && may_retry(kind, error) => {
                    retry.get_or_insert_with(|| self.protection.retrying());
                    tokio::time::sleep(Duration::from_millis(if i == 0 { 400 } else { 1200 }))
                        .await;
                }
                Some(_) => {
                    if let Some(retry) = &mut retry {
                        retry.failed();
                    }
                    return result;
                }
            }
        }
        unreachable!("at least one server attempt")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_keep_foreign_loopback_proxies_on_an_owned_port() {
        for host in ["127.0.0.2", "[::1]", "[::ffff:127.0.0.2]"] {
            assert!(!is_loopback_host(host));
            assert!(!is_remote_https(&format!("https://{host}/")));
        }
        assert!(is_loopback_host("[::ffff:127.0.0.1]"));
        // Isolate the proxy environment from all other tests.
        const CHILD: &str = "ANTIDEX_TEST_SAME_PORT_PROXY";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "server_connection::tests::diagnostics_keep_foreign_loopback_proxies_on_an_owned_port"])
                .env(CHILD, "1").env("HTTPS_PROXY", "http://127.0.0.2:51789")
                .env("HTTP_PROXY", "http://127.0.0.1:51789").env_remove("ALL_PROXY")
                .output().unwrap();
            let output = String::from_utf8_lossy(&result.stdout);
            assert!(result.status.success() && output.contains("1 passed"), "{output}");
            return;
        }
        register_own_port(51789);
        let proxy = crate::network_context::system_proxy_url().as_deref().and_then(crate::network_context::local_proxy);
        assert_eq!(proxy, Some("127.0.0.2:51789".parse().unwrap()));
    }

    #[test]
    fn only_connect_or_tls_failure_can_replay_a_write() {
        use Failure::*;
        assert!(may_retry(RequestKind::Write, Connect));
        for failure in [Transport, Unavailable, Permanent] {
            assert!(!may_retry(RequestKind::Write, failure));
        }
        for failure in [Connect, Transport, Unavailable] {
            assert!(may_retry(RequestKind::Read, failure));
        }
        assert!(!may_retry(RequestKind::Read, Permanent));
    }

    #[test]
    fn legacy_mirrors_cannot_be_loaded_learned_or_preferred() {
        let dir = tempfile::tempdir().unwrap();
        let primary = crate::account::DEFAULT_SERVER;
        let old = ["https://vamosvpnn.online/anon", "https://ru.vamosvpnn.ru/anon"];
        let path = dir.path().join("server-mirrors.json");
        let saved = serde_json::json!({ "primary": primary, "mirrors": old, "preferred": old[0] });
        std::fs::write(&path, saved.to_string()).unwrap();
        let conn = ServerConnection::new(dir.path(), primary);
        assert_eq!(conn.order(), [primary]);
        let cleaned: MirrorCache = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(cleaned.mirrors.is_empty() && cleaned.preferred.is_none());

        let valid = "https://mirror.antidex.ru/anon";
        conn.learn_mirrors([old[0], valid, old[1]].into_iter());
        conn.remember(primary, old[0]);
        assert_eq!(ServerConnection::new(dir.path(), primary).order(), [primary, valid]);
        conn.remember(primary, valid);
        assert_eq!(ServerConnection::new(dir.path(), primary).order(), [valid, primary]);
        conn.learn_mirrors(old.into_iter());
        assert_eq!(ServerConnection::new(dir.path(), primary).order(), [primary]);
    }

    #[test]
    fn primary_then_advertised_mirrors_unless_one_already_worked() {
        let mirrors = ["first", "primary", "second", "first"].map(str::to_string);
        assert_eq!(
            endpoint_order("primary", &mirrors, None),
            ["primary", "first", "second"]
        );
        assert_eq!(
            endpoint_order("primary", &mirrors, Some("second")),
            ["second", "primary", "first"]
        );
        assert_eq!(
            endpoint_order("primary", &mirrors, Some("removed")),
            ["primary", "first", "second"]
        );
        assert_eq!(endpoint_order("primary", &[], None), ["primary"]);
    }

    #[test]
    fn mirrors_are_https_base_urls_on_owned_domains() {
        assert_eq!(
            mirror_url("https://Mirror.antidex.ru/service/"),
            Some("https://mirror.antidex.ru/service".into())
        );
        assert_eq!(mirror_url("https://antidex.ru/anon/").as_deref(), Some("https://antidex.ru/anon"));
        for url in [
            "https://vamosvpnn.online/anon",
            "https://mirror.vamosvpnn.online/anon",
            "https://vamosvpnn.ru/anon",
            "https://ru.vamosvpnn.ru/anon",
            "https://antidex.ru:8443/",
            "http://mirror.antidex.ru/",
            "https://login@mirror.antidex.ru/",
            "https://mirror.antidex.ru/?x=y",
            "https://antidex.ru.example/",
            "https://notantidex.ru/",
            "https://mirror.invalid/",
            "file:///x",
        ] {
            assert_eq!(mirror_url(url), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_preserves_protection_on_recovery_and_invalidates_on_exhaustion() {
        let dir = tempfile::tempdir().unwrap();
        let conn = ServerConnection::new(dir.path(), "https://antidex.ru/anon");
        let revision = conn.protection.revision();
        for last in [Ok(()), Err(Failure::Permanent)] {
            let mut replies = [Err(Failure::Connect), last].into_iter();
            let result = conn.retry(conn.order(), 3, RequestKind::Read,
                |_| std::future::ready(replies.next().unwrap()), |r| r.err()).await;
            assert_eq!(result, last);
            assert_eq!(conn.protection.revision() != revision, last.is_err());
        }
    }
}

//! Where a connection to our server stops: DNS, TCP, TLS with our site name, TLS with a neutral name, HTTP.
//!
//! The diagnostics run it when the server does not answer. Each stage opens its own connection, so one
//! stage's leftovers never decide the next. The comparison that matters: TCP connects and TLS with a neutral
//! name gets an answer (any answer: a certificate for another name, an alert) while TLS with our name hangs —
//! then something on the way filters by site name (DPI), and the app cannot fix that by retrying.
//! The result holds only fixed codes and timings: no addresses, so it can go into the support report.
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::rustls;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Stage {
    pub key: &'static str,
    pub code: &'static str,
    pub ms: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Probe {
    pub stages: Vec<Stage>,
    /// ok | dns | tcp | tls | sni | http | not_https
    pub verdict: &'static str,
}

const STEP: Duration = Duration::from_secs(6);
/// Any well-known name works: only whether the server answers matters, not what it answers.
const NEUTRAL_NAME: &str = "example.com";

/// The production probe: our server's address from `account::base()`.
pub async fn server() -> Probe {
    probe(&crate::account::base(), STEP).await
}

fn host_port(base: &str) -> Option<(String, u16)> {
    let authority = base.strip_prefix("https://")?.split('/').next()?;
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') { Some(p) => p.parse().ok()?, None => 443 };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => Some((authority.to_string(), 443)),
    }
}

/// 198.18.0.0/15 is where Clash/mihomo-style tunnels hand out fake addresses: the name never reached real DNS.
fn fake_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

fn ms(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// rustls reports its own errors inside an io::Error; a certificate for another name or an alert still means the
/// server answered.
fn tls_code(e: &std::io::Error) -> &'static str {
    if let Some(r) = e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
        return match r {
            rustls::Error::InvalidCertificate(_) => "cert",
            rustls::Error::AlertReceived(_) => "alert",
            _ => "tls_error",
        };
    }
    match e.kind() {
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => "reset",
        std::io::ErrorKind::UnexpectedEof => "closed",
        _ => "failed",
    }
}

fn answered(code: &str) -> bool {
    matches!(code, "ok" | "cert" | "alert" | "tls_error")
}

async fn tls(key: &'static str, addr: SocketAddr, name: &str, cfg: Arc<rustls::ClientConfig>, step: Duration) -> Stage {
    let Ok(Ok(sock)) = tokio::time::timeout(step, TcpStream::connect(addr)).await else {
        return Stage { key, code: "no_tcp", ms: 0 };
    };
    let Ok(server) = rustls::pki_types::ServerName::try_from(name.to_string()) else {
        return Stage { key, code: "failed", ms: 0 };
    };
    let t = Instant::now();
    let code = match tokio::time::timeout(step, tokio_rustls::TlsConnector::from(cfg).connect(server, sock)).await {
        Ok(Ok(_)) => "ok",
        Ok(Err(e)) => tls_code(&e),
        Err(_) => "timeout",
    };
    Stage { key, code, ms: ms(t) }
}

async fn probe(base: &str, step: Duration) -> Probe {
    let Some((host, port)) = host_port(base) else { return Probe { stages: vec![], verdict: "not_https" } };
    let mut stages = Vec::new();
    let t = Instant::now();
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(step, tokio::net::lookup_host((host.as_str(), port))).await {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(_)) => vec![],
        Err(_) => {
            stages.push(Stage { key: "dns", code: "timeout", ms: ms(t) });
            return Probe { verdict: verdict(&stages), stages };
        }
    };
    let Some(addr) = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied() else {
        stages.push(Stage { key: "dns", code: "failed", ms: ms(t) });
        return Probe { verdict: verdict(&stages), stages };
    };
    stages.push(Stage { key: "dns", code: if fake_ip(addr.ip()) { "fake_ip" } else { "ok" }, ms: ms(t) });

    let t = Instant::now();
    stages.push(Stage {
        key: "tcp",
        code: match tokio::time::timeout(step, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => "ok",
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => "refused",
            Ok(Err(_)) => "failed",
            Err(_) => "timeout",
        },
        ms: ms(t),
    });
    let cfg = tls_config();
    stages.push(tls("tls_name", addr, &host, cfg.clone(), step).await);
    stages.push(tls("tls_other", addr, NEUTRAL_NAME, cfg, step).await);

    // a fresh client (no pooled connection) on the real name, as the app itself talks to the server
    let http = reqwest::Client::builder().no_proxy().pool_max_idle_per_host(0).timeout(step)
        .redirect(reqwest::redirect::Policy::none()).build();
    let t = Instant::now();
    let code = match http {
        Ok(c) => match c.get(format!("{}/health", base.trim_end_matches('/'))).send().await {
            Ok(r) if r.status().is_success() => "ok",
            Ok(_) => "status",
            Err(e) if e.is_timeout() => "timeout",
            Err(_) => "failed",
        },
        Err(_) => "failed",
    };
    stages.push(Stage { key: "http", code, ms: ms(t) });
    Probe { verdict: verdict(&stages), stages }
}

fn verdict(stages: &[Stage]) -> &'static str {
    let code = |key: &str| stages.iter().find(|s| s.key == key).map_or("skip", |s| s.code);
    if !matches!(code("dns"), "ok" | "fake_ip") {
        return "dns";
    }
    if code("tcp") != "ok" {
        return "tcp";
    }
    match (code("tls_name"), code("http")) {
        ("ok", "ok") => "ok",
        ("ok", _) => "http",
        _ if answered(code("tls_other")) => "sni",
        _ => "tls",
    }
}

/// One line for people: what the probe means, then the stages with their timings.
pub fn summary(p: &Probe) -> String {
    let what = match p.verdict {
        "ok" => "Сейчас подключение к серверу проходит: сбой был временным.",
        "dns" => "Имя сервера не находится (DNS).",
        "tcp" => "До адреса сервера нет соединения из этой сети.",
        "tls" => "TCP до сервера проходит, но защищённое соединение не устанавливается.",
        "sni" => "Сервер доступен, но соединение с его именем глушится по пути (фильтр по имени сайта в сети или у провайдера).",
        "http" => "Соединение есть, но сервер не ответил на запрос.",
        _ => "Проверка подключения недоступна для этого адреса сервера.",
    };
    let stage = |s: &Stage| {
        let name = match s.key {
            "dns" => "DNS",
            "tcp" => "TCP",
            "tls_name" => "TLS",
            "tls_other" => "TLS с другим именем",
            _ => "HTTP",
        };
        match s.code {
            "ok" => format!("{name} {} мс", s.ms),
            "fake_ip" => format!("{name}: адрес от локального туннеля"),
            "cert" | "alert" | "tls_error" => format!("{name}: ответил за {} мс", s.ms),
            "timeout" => format!("{name}: нет ответа"),
            "no_tcp" => format!("{name}: нет TCP"),
            other => format!("{name}: {other}"),
        }
    };
    let stages: Vec<String> = p.stages.iter().map(stage).collect();
    if stages.is_empty() { what.into() } else { format!("{what} {}.", stages.join(" · ")) }
}

/// For the support report: fixed codes only.
pub fn codes(p: &Probe) -> String {
    let mut s = format!("probe={}", p.verdict);
    for st in &p.stages {
        s.push_str(&format!(" {}:{}", st.key, st.code));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn st(key: &'static str, code: &'static str) -> Stage {
        Stage { key, code, ms: 1 }
    }

    #[test]
    fn host_port_and_fake_ip() {
        assert_eq!(host_port("https://antidex.ru/anon"), Some(("antidex.ru".into(), 443)));
        assert_eq!(host_port("https://127.0.0.1:8443/anon"), Some(("127.0.0.1".into(), 8443)));
        assert_eq!(host_port("https://[::1]:9/x"), Some(("::1".into(), 9)));
        assert_eq!(host_port("https://[::1]/x"), Some(("::1".into(), 443)));
        assert_eq!(host_port("http://127.0.0.1:8098"), None);
        assert!(fake_ip("198.18.0.2".parse().unwrap()) && fake_ip("198.19.255.1".parse().unwrap()));
        assert!(!fake_ip("198.20.0.1".parse().unwrap()) && !fake_ip("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn verdicts() {
        let v = |s: &[Stage]| verdict(s);
        assert_eq!(v(&[st("dns", "timeout")]), "dns");
        assert_eq!(v(&[st("dns", "ok"), st("tcp", "timeout")]), "tcp");
        assert_eq!(v(&[st("dns", "ok"), st("tcp", "ok"), st("tls_name", "timeout"), st("tls_other", "cert"), st("http", "timeout")]), "sni");
        assert_eq!(v(&[st("dns", "ok"), st("tcp", "ok"), st("tls_name", "timeout"), st("tls_other", "timeout"), st("http", "timeout")]), "tls");
        assert_eq!(v(&[st("dns", "fake_ip"), st("tcp", "ok"), st("tls_name", "ok"), st("tls_other", "cert"), st("http", "ok")]), "ok");
        assert_eq!(v(&[st("dns", "ok"), st("tcp", "ok"), st("tls_name", "ok"), st("tls_other", "cert"), st("http", "status")]), "http");
        let p = Probe { stages: vec![st("dns", "ok"), st("tls_name", "timeout")], verdict: "sni" };
        assert_eq!(codes(&p), "probe=sni dns:ok tls_name:timeout");
        assert!(summary(&p).contains("TLS: нет ответа"));
    }

    /// A stand-in for a filter on the way: holds the connection when the ClientHello carries our name, answers
    /// with a TLS alert for any other name.
    #[tokio::test]
    async fn a_name_filter_is_told_apart_from_a_dead_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if buf[..n].windows(9).any(|w| w == b"localhost") {
                        tokio::time::sleep(Duration::from_secs(5)).await; // our name: silence
                    } else if n > 0 {
                        let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).await; // fatal handshake_failure
                    }
                });
            }
        });
        let p = probe(&format!("https://localhost:{port}/anon"), Duration::from_millis(700)).await;
        let code = |k: &str| p.stages.iter().find(|s| s.key == k).unwrap().code;
        assert_eq!((code("dns"), code("tcp"), code("tls_name"), code("tls_other")), ("ok", "ok", "timeout", "alert"), "{p:?}");
        assert_eq!(p.verdict, "sni");
        assert!(summary(&p).contains("глушится"));
    }

    #[tokio::test]
    async fn a_silent_address_is_tls_not_sni() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await { held.push(s); } // accepts, never says a word
        });
        let p = probe(&format!("https://127.0.0.1:{port}/anon"), Duration::from_millis(500)).await;
        assert_eq!(p.verdict, "tls", "{p:?}");
    }
}

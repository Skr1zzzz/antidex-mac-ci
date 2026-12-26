//! «Проверка защиты»: the key checks behind the home's «Защищено». Antidex works on the person's own computer, not in
//! a virtual machine, so it proves what it set up instead: the exit, that a dead proxy leaves no network, that Claude
//! Code can only start through Antidex and goes out through its relay with the exit's timezone and language, that its
//! names are closed without Antidex, and that the Antidex browser has no direct path. Each check reads the real files
//! or runs the real relay code; nothing here trusts a flag Antidex wrote about itself.
//!
//! The report for support carries fixed codes only: no address of the proxy, no path of the person's.
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Fail,
    /// not applicable now (the protection is off, the browser never opened): neither a pass nor a failure
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub key: &'static str,
    pub title: &'static str,
    pub state: State,
    pub detail: String,
    /// what to do when it failed (empty otherwise)
    pub fix: &'static str,
}

impl Check {
    pub fn ok(key: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self { key, title, state: State::Ok, detail: detail.into(), fix: "" }
    }
    pub fn fail(key: &'static str, title: &'static str, detail: impl Into<String>, fix: &'static str) -> Self {
        Self { key, title, state: State::Fail, detail: detail.into(), fix }
    }
    pub fn skip(key: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self { key, title, state: State::Skip, detail: detail.into(), fix: "" }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub checks: Vec<Check>,
    pub passed: usize,
    pub failed: usize,
    /// for «Скопировать отчёт»: the version, the system and one `key state` line per check
    pub report: String,
}

pub fn report(checks: Vec<Check>) -> Report {
    let passed = checks.iter().filter(|c| c.state == State::Ok).count();
    let failed = checks.iter().filter(|c| c.state == State::Fail).count();
    let mut text = format!("Antidex {} · {}\nПроверка защиты: {passed} из {} пройдено\n", env!("CARGO_PKG_VERSION"),
        std::env::consts::OS, checks.iter().filter(|c| c.state != State::Skip).count());
    for c in &checks {
        let state = match c.state { State::Ok => "ok", State::Fail => "fail", State::Skip => "skip" };
        text.push_str(&format!("{} {state}\n", c.key));
    }
    Report { checks, passed, failed, report: text }
}

// ---------- the exit

/// The exit answered through the profile's relay. `want`: the subscription's country (none for an own proxy).
/// `admin`: the team's build may show the address; a person's build never does.
pub fn exit(exit: Option<&crate::geo::Geo>, want: Option<&str>, admin: bool) -> Check {
    const KEY: &str = "exit";
    const TITLE: &str = "Выход через прокси";
    let Some(g) = exit else {
        return Check::fail(KEY, TITLE, "Прокси не ответил: выхода в интернет нет.", "Проверь подписку и интернет, затем перепроверь.");
    };
    if g.country.is_empty() || g.timezone.is_empty() {
        return Check::fail(KEY, TITLE, "Выход не назвал страну или часовой пояс.", "Перепроверь через минуту. Если не пройдёт, напиши в поддержку.");
    }
    if let Some(want) = want.filter(|w| !w.is_empty()) {
        if !want.eq_ignore_ascii_case(&g.country) {
            return Check::fail(KEY, TITLE, format!("Выход в стране {}, а подписка на {want}.", g.country),
                "Напиши в поддержку: прокси выдал не ту страну.");
        }
    }
    let place = [g.country.as_str(), g.city.as_str(), g.timezone.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ");
    Check::ok(KEY, TITLE, if admin && !g.ip.is_empty() { format!("{place} · {}", g.ip) } else { place })
}

// ---------- a dead proxy leaves no network

/// The relay's own code with a proxy that refuses a tunnel and then goes silent. A scratch
/// relay on a free port, stopped afterwards; the profile's relay is not touched.
pub async fn fail_closed() -> Check {
    dead_proxy_check(dead_proxy_answer().await)
}

fn dead_proxy_check(status: anyhow::Result<u16>) -> Check {
    const KEY: &str = "fail_closed";
    const TITLE: &str = "Прокси упал — сети нет";
    match status {
        // Reply::failed sends 502. A busy listener (503) has not tested the upstream.
        Ok(502) => Check::ok(KEY, TITLE, "Без ответа прокси запрос не уходит в обход: проверено на ретрансляторе Antidex."),
        Ok(200..=299) => Check::fail(KEY, TITLE, "Ретранслятор пропустил запрос без прокси.", "Не работай, пока не исправим: напиши в поддержку."),
        Ok(_) => Check::fail(KEY, TITLE, "Ретранслятор не подтвердил блокировку запроса.", "Перезапусти Antidex и перепроверь."),
        Err(error) => Check::fail(KEY, TITLE, format!("Проверку не удалось провести: {error}."), "Перезапусти Antidex и перепроверь."),
    }
}

async fn relay_status(reader: impl tokio::io::AsyncRead + Unpin) -> anyhow::Result<u16> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    let mut reader = BufReader::new(reader.take(1024));
    let mut line = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(20), reader.read_until(b'\n', &mut line))
        .await.map_err(|_| anyhow::anyhow!("ретранслятор не ответил вовремя"))??;
    let line = line.strip_suffix(b"\r\n").ok_or_else(|| anyhow::anyhow!("неполный ответ ретранслятора"))?;
    let mut parts = line.splitn(3, |&b| b == b' ');
    let (Some(b"HTTP/1.0" | b"HTTP/1.1"), Some(status), Some(reason)) = (parts.next(), parts.next(), parts.next()) else {
        anyhow::bail!("некорректный ответ ретранслятора");
    };
    anyhow::ensure!(status.len() == 3 && status.iter().all(u8::is_ascii_digit)
        && !reason.iter().any(u8::is_ascii_control), "некорректный ответ ретранслятора");
    Ok(std::str::from_utf8(status)?.parse()?)
}

async fn dead_proxy_answer() -> anyhow::Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    const REQUEST: &[u8] = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";

    async fn accept_connect(proxy: &TcpListener) -> anyhow::Result<TcpStream> {
        let (mut stream, _) = proxy.accept().await?;
        let mut head = [0; REQUEST.len()];
        stream.read_exact(&mut head).await?;
        anyhow::ensure!(head == REQUEST, "прокси не получил ожидаемый запрос");
        Ok(stream)
    }

    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let relays = crate::relay::Relays::default();
    let id = "antidex-fail-closed-check";
    let up = crate::relay::Upstream::Direct(crate::profiles::ProxyCfg {
        kind: "http".into(), host: "127.0.0.1".into(), port: proxy.local_addr()?.port(), user: String::new(), pass: String::new(),
    });
    let port = relays.ensure(id, up, None).await?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
        client.write_all(REQUEST).await?;
        let mut upstream = accept_connect(&proxy).await?;
        upstream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await?;
        let status = relay_status(client).await?;
        if status != 502 { return Ok(status); }

        // On transport failure the HTTP path closes without a status. SOCKS5
        // gives an explicit failure reply for this case, so require it too.
        let mut socks = TcpStream::connect(("127.0.0.1", port)).await?;
        socks.write_all(b"\x05\x01\x00").await?;
        let mut greeting = [0; 2];
        socks.read_exact(&mut greeting).await?;
        anyhow::ensure!(greeting == [5, 0], "ошибка согласования SOCKS5");
        socks.write_all(b"\x05\x01\x00\x03\x0bexample.com\x01\xbb").await?;
        drop(accept_connect(&proxy).await?);
        let mut reply = [0; 10];
        socks.read_exact(&mut reply).await?;
        anyhow::ensure!(reply == [5, 1, 0, 1, 0, 0, 0, 0, 0, 0], "SOCKS5 не подтвердил блокировку запроса");
        Ok(status)
    }).await;
    relays.stop(id).await;
    result.map_err(|_| anyhow::anyhow!("ретранслятор не ответил вовремя"))?
}

// ---------- the Antidex browser

const BROWSER_TITLE: &str = "Браузер Antidex без прямого выхода";
const BROWSER_FIX: &str = "Закрой браузер Antidex и открой снова: настройки перепишутся.";

pub fn browser_file(path: &std::path::Path, relay_port: u16) -> Check {
    match std::fs::read_to_string(path) {
        Ok(text) => browser(Some(&text), relay_port),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => browser(None, relay_port),
        Err(_) => Check::fail("browser", BROWSER_TITLE, "Не удалось прочитать настройки браузера.", BROWSER_FIX),
    }
}

// The launcher writes one preference per line with JSON arguments. Reject
// ambiguous input instead of silently ignoring a potential later override.
fn browser_prefs(text: &str) -> Option<std::collections::HashMap<String, serde_json::Value>> {
    let mut prefs = std::collections::HashMap::new();
    // A lone CR also ends a preference comment.
    for line in text.split(['\r', '\n']).map(str::trim) {
        if line.is_empty() || line.starts_with("//") { continue; }
        let args = line.strip_prefix("user_pref")?.trim_start().strip_prefix('(')?
            .strip_suffix(';')?.trim_end().strip_suffix(')')?;
        let (key, value) = serde_json::from_str::<(String, serde_json::Value)>(&format!("[{args}]")).ok()?;
        if !matches!(value, serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::String(_)) {
            return None;
        }
        prefs.insert(key, value);
    }
    Some(prefs)
}

/// What the browser was last started with (`user.js` in its profile folder, written on every start): the profile's
/// relay, no direct fallback, no DNS of its own, WebRTC only through the proxy. Missing when it never opened.
pub fn browser(user_js: Option<&str>, relay_port: u16) -> Check {
    use serde_json::Value;
    const KEY: &str = "browser";
    let Some(text) = user_js else {
        return Check::skip(KEY, BROWSER_TITLE, "Браузер ещё не открывался: проверю после первого запуска.");
    };
    let Some(prefs) = browser_prefs(text) else {
        return Check::fail(KEY, BROWSER_TITLE, "Не удалось проверить настройки браузера.", BROWSER_FIX);
    };
    let wrong_relay = "прокси указывает не на ретранслятор профиля";
    let needed = [
        ("network.proxy.type", Value::from(1), "прокси не включён"),
        ("network.proxy.http", Value::from("127.0.0.1"), wrong_relay),
        ("network.proxy.http_port", Value::from(relay_port), wrong_relay),
        ("network.proxy.ssl", Value::from("127.0.0.1"), wrong_relay),
        ("network.proxy.ssl_port", Value::from(relay_port), wrong_relay),
        ("network.proxy.failover_direct", Value::from(false), "разрешён обход прокси"),
        ("network.proxy.no_proxies_on", Value::from(""), "есть адреса мимо прокси"),
        ("network.trr.mode", Value::from(5), "браузер может спрашивать DNS сам"),
        ("media.peerconnection.ice.proxy_only", Value::from(true), "WebRTC может идти мимо прокси"),
    ];
    match needed.iter().find(|(name, value, _)| prefs.get(*name) != Some(value)) {
        None => Check::ok(KEY, BROWSER_TITLE, "Только через ретранслятор профиля: без обхода, DNS и WebRTC через прокси."),
        Some((_, _, why)) => Check::fail(KEY, BROWSER_TITLE, format!("Последний запуск: {why}."), BROWSER_FIX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(country: &str, tz: &str) -> crate::geo::Geo {
        crate::geo::Geo { ip: "203.0.113.7".into(), country: country.into(), city: "Águilas".into(), timezone: tz.into(), ..Default::default() }
    }

    #[test]
    fn the_exit_must_answer_in_the_subscription_s_country_and_the_user_build_hides_the_address() {
        let es = geo("ES", "Europe/Madrid");
        let ok = exit(Some(&es), Some("es"), false);
        assert_eq!(ok.state, State::Ok);
        assert!(!ok.detail.contains("203.0.113.7"), "a person's build never shows the proxy address: {}", ok.detail);
        assert!(exit(Some(&es), Some("ES"), true).detail.contains("203.0.113.7"), "the team's build may");
        assert_eq!(exit(Some(&es), Some("DE"), false).state, State::Fail);
        assert_eq!(exit(Some(&es), None, false).state, State::Ok, "an own proxy has no country to match");
        assert_eq!(exit(Some(&geo("ES", "")), None, false).state, State::Fail);
        assert_eq!(exit(None, Some("ES"), false).state, State::Fail);
    }

    #[tokio::test]
    async fn a_dead_proxy_leaves_no_network() {
        let check = fail_closed().await;
        assert_eq!(check.state, State::Ok, "{}", check.detail);
    }

    #[tokio::test]
    async fn only_a_complete_relay_rejection_proves_the_proxy_failed_closed() {
        use tokio::io::AsyncWriteExt;
        for (line, expected) in [
            ("HTTP/1.1 502 Bad Gateway\r\n", State::Ok),
            ("HTTP/1.1 200 Connection established\r\n", State::Fail),
            ("HTTP/1.0 204 No Content\r\n", State::Fail),
            ("HTTP/1.1 503 Service Unavailable\r\n", State::Fail),
            ("HTTP/1.1 5020 Bad Gateway\r\n", State::Fail),
            ("HTTP/1.1 502 Bad Gateway", State::Fail),
            ("not HTTP\r\n", State::Fail),
            ("", State::Fail),
        ] {
            // A one-byte pipe forces fragmentation even on a fast test host.
            let (mut writer, reader) = tokio::io::duplex(1);
            let send = async move { writer.write_all(line.as_bytes()).await.unwrap(); };
            let (_, result) = tokio::join!(send, relay_status(reader));
            assert_eq!(dead_proxy_check(result).state, expected, "{line:?}");
        }
        let long = format!("HTTP/1.1 502 {}\r\n", "a".repeat(1024));
        assert!(relay_status(long.as_bytes()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_response_is_not_a_pass() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, reader) = tokio::io::duplex(32);
        writer.write_all(b"HTTP/1.1 502 ").await.unwrap();
        let status = relay_status(reader).await;
        assert!(status.is_err());
        assert_eq!(dead_proxy_check(status).state, State::Fail);
    }

    fn user_js(port: u16) -> String {
        format!("// x\nuser_pref(\"network.proxy.type\", 1);\n\
                 user_pref(\"network.proxy.http\", \"127.0.0.1\");\nuser_pref(\"network.proxy.http_port\", {port});\n\
                 user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\nuser_pref(\"network.proxy.ssl_port\", {port});\n\
                 user_pref(\"network.proxy.failover_direct\", false);\nuser_pref(\"network.proxy.no_proxies_on\", \"\");\n\
                 user_pref(\"network.trr.mode\", 5);\nuser_pref(\"media.peerconnection.ice.proxy_only\", true);\n")
    }

    #[test]
    fn browser_checks_the_last_setting_for_both_protocols() {
        let valid = user_js(5555);
        for override_line in [
            r#"user_pref("network.proxy.type",0);"#,
            "// comment\ruser_pref(\"network.proxy.type\", 0);",
            r#"user_pref("network.proxy.http", "192.0.2.1");"#,
            r#"user_pref("network.proxy.ssl", "localhost");"#,
            r#"user_pref("network.proxy.http_port", 4444);"#,
            r#"user_pref("network.proxy.ssl_port", 4444);"#,
            r#"user_pref("network.proxy.failover_direct", true);"#,
            r#"user_pref("network.trr.mode", 0);"#,
        ] {
            assert_eq!(browser(Some(&format!("{valid}{override_line}")), 5555).state, State::Fail, "{override_line}");
            assert_eq!(browser(Some(&format!("{override_line}\n{valid}")), 5555).state, State::Ok);
        }
        for ambiguous in [
            "user_pref('network.proxy.type', 0);",
            r#"user_pref("other", 1); user_pref("network.proxy.type", 0);"#,
            r#"user_pref("network.proxy.type", false"#,
        ] {
            assert_eq!(browser(Some(&format!("{valid}{ambiguous}")), 5555).state, State::Fail);
        }
    }

    #[test]
    fn only_a_missing_browser_file_can_be_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("user.js");
        assert_eq!(browser_file(&path, 5555).state, State::Skip);
        std::fs::write(&path, [0xff]).unwrap();
        assert_eq!(browser_file(&path, 5555).state, State::Fail);
        std::fs::write(&path, user_js(5555)).unwrap();
        assert_eq!(browser_file(&path, 5555).state, State::Ok);
    }

    #[test]
    fn the_browser_must_have_gone_only_through_this_profile_s_relay() {
        assert_eq!(browser(Some(&user_js(5555)), 5555).state, State::Ok);
        assert_eq!(browser(None, 5555).state, State::Skip);
        let other_port = browser(Some(&user_js(4444)), 5555);
        assert_eq!(other_port.state, State::Fail);
        assert!(other_port.detail.contains("не на ретранслятор"), "{}", other_port.detail);
        let fallback = user_js(5555).replace("failover_direct\", false", "failover_direct\", true");
        assert_eq!(browser(Some(&fallback), 5555).state, State::Fail);
        let webrtc = user_js(5555).replace("proxy_only\", true", "proxy_only\", false");
        assert!(browser(Some(&webrtc), 5555).detail.contains("WebRTC"));
    }

    /// The browser's own launcher writes what this check reads: the two stay in step.
    #[test]
    fn the_check_reads_what_the_browser_launcher_writes() {
        let dir = tempfile::tempdir().unwrap();
        let fake_exe = dir.path().join("camoufox.exe");
        let es = geo("ES", "Europe/Madrid");
        // the launch itself fails (no browser here); user.js is written before the process starts
        let _ = crate::browser::launch(&fake_exe, &dir.path().join("profile"), 6100, &es, None);
        let text = std::fs::read_to_string(dir.path().join("profile").join("user.js")).unwrap();
        assert_eq!(browser(Some(&text), 6100).state, State::Ok, "{text}");
    }

    #[test]
    fn the_report_has_codes_only() {
        let r = report(vec![Check::ok("exit", "x", "ES · 203.0.113.7"), Check::fail("hosts", "y", "z", "w"), Check::skip("browser", "b", "c")]);
        assert_eq!((r.passed, r.failed), (1, 1));
        assert!(r.report.contains("exit ok\nhosts fail\nbrowser skip\n"), "{}", r.report);
        assert!(r.report.contains("1 из 2"), "a skipped check is not counted: {}", r.report);
        assert!(!r.report.contains("203.0.113.7"));
    }
}

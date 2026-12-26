//! «Телефон»: T3 Code's phone app drives the agents on this computer. Its desktop app (a known program, started through
//! the relay) runs the T3 server on 127.0.0.1:3773; the phone reaches it through Antidex's tunnel once there is one.
//! Pairing codes and the paired devices go through T3's own CLI, which Antidex installs into its tools folder and runs
//! with its telemetry off and a dead proxy, so it can only talk to the local server.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub(crate) const T3_PORT: u16 = 3773;

fn app_path() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"Programs\t3code\T3 Code (Beta).exe");
    (path.is_absolute() && path.is_file()).then_some(path)
}

pub fn app_installed() -> bool {
    app_path().is_some()
}

pub fn cli() -> Option<PathBuf> {
    crate::installs::tool_path(&crate::installs::T3_CLI).filter(|path| path.is_file())
}

/// Trust only the installed desktop image, never a basename or a generic node.exe.
#[cfg(windows)]
pub(crate) fn t3_process(pid: u32) -> bool {
    let (Some(expected), Some(actual)) = (app_path(), crate::connect::sys::exe_path(pid)) else { return false };
    crate::connect::exe_key(&actual) == crate::connect::exe_key(&expected)
}

#[cfg(not(windows))]
pub(crate) fn t3_process(_: u32) -> bool { false }

/// T3 may be closed while Caddy is obtaining its certificate. A foreign or ambiguous
/// listener is a hard failure. The bridge also verifies each established connection.
pub(crate) fn t3_listener() -> Result<Option<u32>, String> {
    listener_owner(&crate::loopback::listener_pids(T3_PORT), t3_process)
}

fn listener_owner(pids: &[u32], is_t3: impl FnOnce(u32) -> bool) -> Result<Option<u32>, String> {
    let Some(&pid) = pids.first() else { return Ok(None) };
    if pid != 0 && pids.iter().all(|&p| p == pid) && is_t3(pid) {
        Ok(Some(pid))
    } else {
        Err("Порт T3 Code занят другой программой. Связь с телефоном заблокирована.".into())
    }
}

// The server routes by SNI. Only the local Caddy holds the account certificate and
// terminates phone TLS. Its health endpoint works even when T3 is closed.
pub const PHONE_DOMAIN: &str = "phone.vamosvpnn.ru";
const HEALTH: &str = "/antidex-health";

struct Link {
    profile: String,
    domain: String,
    relay: u16,
    tunnel: crate::phone_tunnel::Tunnel,
    healthy: Option<u64>,
    health_seq: u64,
}

// A stop invalidates starts still waiting for a checked exit or a pass. Neither
// lock is held during those requests, so logout doesn't wait on the network.
static CHANGES: tokio::sync::Mutex<u64> = tokio::sync::Mutex::const_new(0);
static LINK: std::sync::Mutex<Option<Link>> = std::sync::Mutex::new(None);

/// The account's stable DNS label and the pass for the server's account plugin.
pub struct Pass {
    pub id: String,
    pub pass: String,
}

impl Pass {
    pub fn from_server(v: &serde_json::Value) -> Result<Self, String> {
        let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let (id, pass) = (text("id"), text("pass"));
        if !label(&id) || pass.is_empty() || pass.len() > 2048 || pass.contains(char::is_whitespace) {
            return Err("Сервер Antidex не дал пропуск для связи с телефоном".into());
        }
        Ok(Self { id, pass })
    }
}

/// A DNS label of ours: a–z, 0–9 and inner dashes, up to 63.
fn label(id: &str) -> bool {
    !id.is_empty() && id.len() <= 63 && !id.starts_with('-') && !id.ends_with('-') && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A debug build's lab account (`ANTIDEX_PHONE_LAB=<id>:<pass>`) until the server hands out passes.
pub fn lab_pass() -> Option<Pass> {
    #[cfg(debug_assertions)]
    if let Some((id, pass)) = std::env::var("ANTIDEX_PHONE_LAB").ok().as_deref().and_then(|v| v.split_once(':')) {
        if label(id) && !pass.is_empty() {
            return Some(Pass { id: id.to_string(), pass: pass.to_string() });
        }
    }
    None
}

pub fn tools_ready() -> bool {
    crate::installs::PHONE_TOOLS.iter().all(|t| crate::installs::tool_path(t).is_some_and(|p| p.is_file()))
}

/// The person switched the link on (kept until switched off, so it comes back with Antidex).
pub fn wanted(root: &std::path::Path) -> bool {
    root.join("phone").join("on").is_file()
}

fn free_ports() -> std::io::Result<(u16, u16)> {
    let https = std::net::TcpListener::bind("127.0.0.1:0")?;
    let http = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok((https.local_addr()?.port(), http.local_addr()?.port()))
}

pub fn caddyfile(domain: &str, https_port: u16, http_port: u16, backend: u16, data: &std::path::Path) -> String {
    let data = data.display().to_string().replace('\\', "/").replace('"', "");
    format!(r#"{{
	admin off
	persist_config off
	https_port {https_port}
	http_port {http_port}
	auto_https disable_redirects
	storage file_system "{data}"
}}
{domain} {{
	bind 127.0.0.1
	tls {{
		issuer acme {{
			disable_http_challenge
		}}
	}}
	handle {HEALTH} {{
		respond "ok" 200
	}}
	handle {{
		reverse_proxy 127.0.0.1:{backend}
	}}
}}
"#)
}

struct Helper(std::process::Child, #[allow(dead_code)] crate::process::Tied);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_caddy(
    root: &std::path::Path,
    domain: &str,
    relay: u16,
    backend: tokio::net::TcpListener,
) -> Result<crate::phone_tunnel::Caddy, String> {
    // A previous shutdown may have lost T3 before the revoke command completed.
    // Never expose that backend again with a still-valid QR from an earlier tunnel.
    recover_pairing(&pairing_record(root), &run)?;
    let owner = t3_listener()?;
    let caddy = crate::installs::tool("caddy").and_then(crate::installs::tool_path)
        .filter(|p| p.is_file()).ok_or("Сначала установи Caddy для связи с телефоном")?;
    let dir = root.join("phone");
    std::fs::create_dir_all(dir.join("caddy-data")).map_err(|e| e.to_string())?;
    let (https_port, http_port) = free_ports().map_err(|_| "Нет свободного порта")?;
    let port = backend.local_addr().map_err(|e| e.to_string())?.port();
    let config = caddyfile(domain, https_port, http_port, port, &dir.join("caddy-data"));
    std::fs::write(dir.join("Caddyfile"), config).map_err(|e| e.to_string())?;
    let proxy = format!("http://127.0.0.1:{relay}");
    let mut c = Command::new(caddy);
    c.args(["run", "--config"]).arg(dir.join("Caddyfile")).args(["--adapter", "caddyfile"]).current_dir(&dir)
        .env_remove("ANTIDEX_PHONE_LAB")
        .envs([("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy)]).env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("XDG_DATA_HOME", &dir).env("XDG_CONFIG_HOME", &dir);
    let (child, tied) = crate::process::spawn_tied(&mut c).map_err(|_| "Caddy не запустился")?;
    let pid = child.id();
    let helper = Mutex::new(Helper(child, tied));
    Ok(crate::phone_tunnel::Caddy::new(https_port, pid, move || {
        helper.lock().is_ok_and(|mut h| matches!(h.0.try_wait(), Ok(None)))
    }).with_backend(backend, owner))
}

/// Replacing a link waits for all streams of the previous profile to close.
pub async fn start(app: &crate::App, profile: String) -> Result<(), String> {
    let generation = *CHANGES.lock().await;
    let selected = crate::get(app, &profile)?;
    let lab = lab_pass();
    let cancel = match app.account.session_end() {
        Some(end) => end,
        None if lab.is_some() => CancellationToken::new(),
        None => return Err("Для связи с телефоном войди в аккаунт Antidex".into()),
    };
    let prepare = async {
        let (relay, _) = crate::program_exit(app, &selected).await?;
        let ticket = match lab {
            Some(ticket) => ticket,
            None => app.account.phone_pass(relay).await?,
        };
        Ok::<_, String>((relay, ticket))
    };
    let (relay, ticket) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("Включение связи с телефоном отменено".into()),
        result = prepare => result?,
    };
    let mut change = CHANGES.lock().await;
    if *change != generation || cancel.is_cancelled() {
        return Err("Включение связи с телефоном отменено".into());
    }
    crate::get(app, &profile)?;
    *change += 1;
    stop_running().await;
    let root = app.root.clone();
    let domain = format!("{}.{PHONE_DOMAIN}", ticket.id);
    let name = domain.clone();
    let marker = root.join("phone").join("on");
    // Keep ownership of the exact socket from before Caddy starts until its child is stopped.
    let backend = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.map_err(|_| "Нет свободного порта для связи с T3 Code")?;
    let caddy = tokio::task::spawn_blocking(move || start_caddy(&root, &name, relay, backend))
        .await.map_err(|_| "Не удалось запустить Caddy")??;
    let tunnel = crate::phone_tunnel::Tunnel::start(relay, caddy, ticket, app.account.clone(), cancel)?;
    let _ = std::fs::write(marker, b"");
    *LINK.lock().unwrap() = Some(Link { profile, domain, relay, tunnel, healthy: None, health_seq: 0 });
    Ok(())
}

async fn stop_running() {
    let taken = LINK.lock().unwrap().take();
    if let Some(link) = taken {
        link.tunnel.shutdown().await;
    }
}

/// On app exit keep the user's choice for the next launch.
pub async fn shutdown() {
    let mut change = CHANGES.lock().await;
    *change += 1;
    stop_running().await;
}

fn remove_marker(root: &std::path::Path) -> Result<(), String> {
    let marker = root.join("phone").join("on");
    match std::fs::remove_file(&marker) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Выключение не сохранено: не удалось убрать автозапуск ({e})")),
    }
}

pub async fn stop(root: &std::path::Path, profile: Option<&str>) -> Result<(), String> {
    let mut change = CHANGES.lock().await;
    if let Some(id) = profile {
        // A pending start also rechecks the profile list under CHANGES.
        if !LINK.lock().unwrap().as_ref().is_some_and(|link| link.profile == id) {
            return Ok(());
        }
    }
    *change += 1;
    stop_running().await;
    remove_marker(root)
}

#[derive(Default)]
pub struct LinkStatus {
    pub on: bool,
    pub up: bool,
    pub session: Option<u64>,
    pub problem: Option<String>,
}

impl Link {
    fn pairing_session(&self) -> Option<u64> {
        self.tunnel.session_id().filter(|id| Some(*id) == self.healthy)
    }

    fn status(&self) -> LinkStatus {
        if self.tunnel.stopped() {
            return LinkStatus {
                problem: Some("Связь остановлена. Чтобы подключиться заново, нажми «Включить».".into()),
                ..LinkStatus::default()
            };
        }
        let session = self.tunnel.session_id();
        let problem = if session.is_none() {
            Some("подключаюсь к серверу Antidex")
        } else if session != self.healthy {
            Some("жду сертификат и проверяю путь через сервер")
        } else {
            None
        };
        LinkStatus { on: true, up: problem.is_none(), session, problem: problem.map(str::to_string) }
    }
}

async fn health(relay: u16, domain: &str, builder: reqwest::ClientBuilder) -> bool {
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{relay}")) else { return false };
    let Ok(client) = builder.proxy(proxy).redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10)).build() else { return false };
    let Ok(mut response) = client.get(format!("https://{domain}{HEALTH}")).send().await else { return false };
    if response.status() != reqwest::StatusCode::OK {
        return false;
    }
    let mut text = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(bytes)) if text.len() + bytes.len() <= 64 => text.extend_from_slice(&bytes),
            Ok(None) => return text.trim_ascii() == b"ok",
            _ => return false,
        }
    }
}

/// Only a successful round trip through this exact live session enables pairing.
pub async fn link_status() -> LinkStatus {
    link_status_with(&LINK, |relay, domain| async move {
        health(relay, &domain, reqwest::Client::builder()).await
    }).await
}

async fn link_status_with<F: std::future::Future<Output = bool>>(
    links: &Mutex<Option<Link>>, probe: impl FnOnce(u16, String) -> F,
) -> LinkStatus {
    let (domain, relay, session, seq) = {
        let mut guard = links.lock().unwrap();
        let Some(link) = guard.as_mut() else { return LinkStatus::default() };
        let Some(session) = link.tunnel.session_id() else { return link.status() };
        link.health_seq += 1;
        (link.domain.clone(), link.relay, session, link.health_seq)
    };
    let answered = probe(relay, domain).await;
    let mut guard = links.lock().unwrap();
    let Some(link) = guard.as_mut() else { return LinkStatus::default() };
    // Overlapping probes can finish out of order, even within the same tunnel session.
    if link.health_seq == seq && link.tunnel.session_id() == Some(session) {
        link.healthy = answered.then_some(session);
    }
    link.status()
}

const SESSION_LIST: &[&str] = &["auth", "session", "list", "--json"];

/// T3 can access its session store offline. Pairing still requires the live desktop.
/// Check the listener again for each command, including between list and revoke.
fn run_checked(args: &[&str], listener: Result<Option<u32>, String>, execute: &Cli<'_>) -> Result<String, String> {
    if listener?.is_none() && args != SESSION_LIST
        && !matches!(args, ["auth", "session", "revoke", id] if plain_id(id))
    {
        return Err("Сначала запусти T3 Code".into());
    }
    execute(args)
}

fn run(args: &[&str]) -> Result<String, String> {
    run_checked(args, t3_listener(), &run_cli)
}

/// One `t3` call after checking the listener.
fn run_cli(args: &[&str]) -> Result<String, String> {
    let exe = cli().ok_or("T3 CLI ещё не установлен")?;
    let dead = "http://127.0.0.1:9";
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env("DO_NOT_TRACK", "1")
        .env("T3CODE_TELEMETRY_ENABLED", "false")
        .env("T3CODE_OTEL_SDK_DISABLED", "true")
        .envs([("HTTP_PROXY", dead), ("HTTPS_PROXY", dead), ("ALL_PROXY", dead), ("http_proxy", dead), ("https_proxy", dead)])
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("no_proxy", "localhost,127.0.0.1,::1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = crate::process::output_within(&mut cmd, Duration::from_secs(30)).map_err(|_| "T3 CLI не ответил")?;
    if !out.status.success() {
        // a crash prints a Node stack: only a plain «Error: …» line of T3's own says something to the person
        let why = String::from_utf8_lossy(&out.stderr);
        let own = why.lines().map(str::trim).find(|l| l.starts_with("Error:") && !l.contains("Cannot find module") && !l.contains(":\\"));
        return Err(match own {
            Some(line) => format!("T3: {}", line.trim_start_matches("Error:").trim().chars().take(160).collect::<String>()),
            None => "T3 CLI не запустился".into(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Default)]
pub(crate) struct DeviceState {
    pub cli: bool,
    pub running: bool,
    pub devices: Option<Vec<serde_json::Value>>,
    pub problem: Option<String>,
    pub listener_problem: Option<String>,
}

pub(crate) fn device_state() -> DeviceState {
    read_devices(cli().is_some(), t3_listener(), &run_cli)
}

fn read_devices(cli: bool, listener: Result<Option<u32>, String>, execute: &Cli<'_>) -> DeviceState {
    let mut state = DeviceState { cli, running: matches!(listener, Ok(Some(_))), ..Default::default() };
    if let Err(why) = listener {
        // A port conflict is a link problem. Reinstalling the CLI cannot fix it.
        state.listener_problem = Some(why);
    } else if cli {
        match run_checked(SESSION_LIST, listener, execute).and_then(|out| json(&out)) {
            Ok(v) => state.devices = Some(phones(&v)),
            Err(why) => state.problem = Some(why),
        }
    }
    state
}

pub(crate) fn revoke_session(session: &str) -> Result<(), String> {
    revoke_listed(session, &run)
}

fn revoke_listed(session: &str, cli: &Cli<'_>) -> Result<(), String> {
    if !plain_id(session) { return Err("Странный номер устройства".into()); }
    let listed = json(&cli(SESSION_LIST)?)?;
    if !phones(&listed).iter().any(|d| d["id"].as_str() == Some(session)) {
        return Err("Такого телефона нет среди привязанных".into());
    }
    cli(&["auth", "session", "revoke", session]).map(drop)
}

/// The JSON a `--json` call printed (a log line before it is skipped).
pub fn json(out: &str) -> Result<serde_json::Value, String> {
    let start = out.find(['{', '[']).ok_or("T3 ответил не в JSON")?;
    serde_json::from_str(out[start..].trim()).map_err(|_| "T3 ответил не в JSON".into())
}

/// Accept only the account's HTTPS origin. Keep the token in the URL fragment,
/// never in a query or a redirect. A foreign ready-made link is an error even
/// when T3 also returned a credential.
pub fn pairing_link(v: &serde_json::Value, base: &str) -> Option<String> {
    let origin = reqwest::Url::parse(base).ok()?;
    if origin.scheme() != "https" || base != format!("https://{}", origin.host_str()?) {
        return None;
    }
    let ready = ["pairUrl", "pairingUrl", "url"].iter().find_map(|k| v.get(k).filter(|x| !x.is_null()));
    let token = if let Some(value) = ready {
        value.as_str()?.strip_prefix(base)?.strip_prefix("/pair#token=")?
    } else {
        v.get("credential").or_else(|| v.get("token"))?.as_str()?
    };
    (!token.is_empty() && token.len() <= 2048 && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .then(|| format!("{base}/pair#token={token}"))
}

/// One displayed or in-flight credential per tunnel. All T3 calls run on blocking
/// workers. Holding this lock through creation lets shutdown wait for a late code
/// and revoke it even if the original IPC request was cancelled.
#[derive(Default)]
pub(crate) struct Pairings(Mutex<Option<Pending>>);

type Cli<'a> = dyn Fn(&[&str]) -> Result<String, String> + 'a;

struct Pending {
    id: String,
    record: PathBuf,
}

fn pairing_record(root: &Path) -> PathBuf {
    root.join("phone").join("pending-pairing-id")
}

/// Only the non-secret revocation ID survives a restart. Never persist the QR, its URL or credential.
fn recover_pairing(record: &Path, cli: &Cli<'_>) -> Result<(), String> {
    let id = match std::fs::read_to_string(record) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        value => value.map_err(crate::e)?,
    };
    if !plain_id(&id) { return Err("Не удалось проверить прошлый код привязки телефона".into()); }
    revoke_unused(&mut Some(Pending { id, record: record.to_owned() }), cli)
}

fn revoke_unused(pending: &mut Option<Pending>, cli: &Cli<'_>) -> Result<(), String> {
    let Some(Pending { id, record }) = pending.as_ref() else { return Ok(()) };
    let listed = json(&cli(&["auth", "pairing", "list", "--json"])?)?;
    let list = listed.as_array().ok_or("T3 не дал список кодов привязки")?;
    if list.iter().any(|p| p.get("id").and_then(|x| x.as_str()) == Some(id.as_str())) {
        cli(&["auth", "pairing", "revoke", id])?;
    }
    if let Err(e) = std::fs::remove_file(record) {
        if e.kind() != std::io::ErrorKind::NotFound { return Err(crate::e(e)); }
    }
    *pending = None;
    Ok(())
}

impl Pairings {
    fn create(
        &self, base: &str, record: &Path, session: u64, current: impl Fn() -> bool, cli: &Cli<'_>,
    ) -> Result<serde_json::Value, String> {
        const STALE: &str = "Связь с телефоном изменилась. Создай новый QR-код.";
        let mut pending = self.0.lock().unwrap();
        if !current() { return Err(STALE.into()); }
        revoke_unused(&mut pending, cli)?;
        if !current() { return Err(STALE.into()); }
        let out = cli(&["auth", "pairing", "create", "--json", "--ttl", "10m", "--label", "Телефон", "--base-url", base])?;
        let v = json(&out)?;
        let id = v.get("id").and_then(|x| x.as_str()).filter(|id| plain_id(id)).ok_or("T3 не дал номер кода привязки")?;
        *pending = Some(Pending { id: id.to_string(), record: record.to_owned() });
        let build = || -> Result<_, String> {
            crate::claude_route::write_atomic(record, id, 0o600)?;
            let link = pairing_link(&v, base).ok_or("T3 не дал безопасную ссылку для привязки")?;
            let expires = v.get("expiresAt").or_else(|| v.get("expires")).cloned().unwrap_or_default();
            let qr = qr_svg(&link)?;
            if !current() { return Err(STALE.into()); }
            Ok(serde_json::json!({ "qr": qr, "expires": expires, "id": id, "session": session }))
        };
        let result = build();
        if result.is_err() { revoke_unused(&mut pending, cli)?; }
        result
    }

    pub(crate) async fn revoke_all(self: &std::sync::Arc<Self>) -> Result<(), String> {
        if self.0.try_lock().is_ok_and(|pending| pending.is_none()) { return Ok(()); }
        let codes = self.clone();
        tokio::task::spawn_blocking(move || revoke_unused(&mut codes.0.lock().unwrap(), &run)).await.map_err(crate::e)?
    }

    async fn drop_code(self: &std::sync::Arc<Self>, id: String) -> Result<(), String> {
        let codes = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut pending = codes.0.lock().unwrap();
            if pending.as_ref().is_some_and(|p| p.id == id) { revoke_unused(&mut pending, &run)?; }
            Ok(())
        }).await.map_err(crate::e)?
    }
}

fn current_session(codes: &std::sync::Arc<Pairings>, session: u64, pid: Option<u32>) -> bool {
    LINK.lock().unwrap().as_ref().is_some_and(|link| {
        std::sync::Arc::ptr_eq(codes, &link.tunnel.pairings)
            && link.pairing_session() == Some(session)
            && pid.is_none_or(|pid| link.tunnel.accepts_backend(pid))
    })
}

pub async fn pair(root: &Path) -> Result<serde_json::Value, String> {
    let (codes, session, base) = {
        let guard = LINK.lock().unwrap();
        let link = guard.as_ref().ok_or("Связь с телефоном ещё не настроена")?;
        let session = link.pairing_session().ok_or("Связь с телефоном ещё не проверена")?;
        (link.tunnel.pairings.clone(), session, format!("https://{}", link.domain))
    };
    let active = codes.clone();
    let record = pairing_record(root);
    let result = tokio::task::spawn_blocking(move || {
        active.create(&base, &record, session, || {
            let Ok(Some(pid)) = t3_listener() else { return false };
            current_session(&active, session, Some(pid))
        }, &run)
    }).await.map_err(crate::e)??;
    // The blocking worker may have finished while shutdown was taking LINK.
    if !current_session(&codes, session, None) {
        if let Some(id) = result["id"].as_str() { codes.drop_code(id.to_string()).await?; }
        return Err("Связь с телефоном изменилась. Создай новый QR-код.".into());
    }
    Ok(result)
}

pub async fn drop_code(id: String) -> Result<(), String> {
    let codes = LINK.lock().unwrap().as_ref().map(|link| link.tunnel.pairings.clone());
    let Some(codes) = codes else { return Ok(()) };
    codes.drop_code(id).await
}

/// Only the bootstrap session belongs to T3 itself. Paired browsers can also report a desktop device type.
pub fn phones(v: &serde_json::Value) -> Vec<serde_json::Value> {
    v.as_array().into_iter().flatten()
        .filter(|d| d.get("subject").and_then(|x| x.as_str()) != Some("desktop-bootstrap")
            && d.get("sessionId").and_then(|x| x.as_str()).is_some_and(plain_id))
        .map(|d| serde_json::json!({
            "id": d["sessionId"],
            "name": d.pointer("/client/label").cloned().unwrap_or_default(),
            // the label is the pairing's («Телефон» each time): the phone's system tells them apart (its address is
            // always 127.0.0.1, T3 sees Caddy, so it is never shown)
            "os": d.pointer("/client/os").and_then(|x| x.as_str()).map(|s| s.chars().take(40).collect::<String>()).unwrap_or_default(),
            "kind": d.pointer("/client/deviceType").cloned().unwrap_or_default(),
            "connected": d.get("connected").and_then(|x| x.as_bool()).unwrap_or(false),
            "seen": d.get("lastConnectedAt").or_else(|| d.get("issuedAt")).cloned().unwrap_or_default(),
        }))
        .collect()
}

/// A session id goes on T3's command line as is: only plain id characters.
pub fn plain_id(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('-') && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The pairing code as an SVG picture.
pub fn qr_svg(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| "Не удалось нарисовать QR-код")?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(216, 216).build())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both stop tests use the process-wide LINK, even with separate scratch directories.
    static LINK_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn paired_desktops_are_listed_and_revocable_online_and_offline() {
        for listener in [None, Some(42)] {
            let revoked = std::cell::Cell::new(false);
            let cli = |args: &[&str]| match args {
                ["auth", "session", "list", "--json"] => Ok(r#"[
                    {"sessionId":"own","subject":"desktop-bootstrap"},
                    {"sessionId":"paired","subject":"one-time-token","client":{"deviceType":"desktop"}},
                    {"sessionId":"unknown","client":{"deviceType":"desktop"}},
                    {"sessionId":"--bad","subject":"one-time-token","client":{"deviceType":"desktop"}}
                ]"#.to_owned()),
                ["auth", "session", "revoke", "paired"] => { revoked.set(true); Ok(String::new()) }
                _ => panic!("unexpected command: {args:?}"),
            };
            let devices = read_devices(true, Ok(listener), &cli).devices.unwrap();
            assert_eq!(devices.iter().map(|d| d["id"].as_str().unwrap()).collect::<Vec<_>>(), ["paired", "unknown"]);
            assert_eq!(devices[0]["kind"], "desktop");
            let call = |args: &[&str]| run_checked(args, Ok(listener), &cli);
            assert!(revoke_listed("own", &call).is_err());
            assert!(revoke_listed("--bad", &call).is_err());
            assert!(!revoked.get());
            revoke_listed("paired", &call).unwrap();
            assert!(revoked.get());
        }
    }

    #[test]
    fn closed_desktop_lists_and_revokes_phones_without_enabling_pairing() {
        let revoked = std::cell::Cell::new(false);
        let cli = |args: &[&str]| match args {
            ["auth", "session", "list", "--json"] => Ok(
                r#"[{"sessionId":"pc","subject":"desktop-bootstrap"},{"sessionId":"phone-1"}]"#.to_owned()
            ),
            ["auth", "session", "revoke", "phone-1"] => { revoked.set(true); Ok(String::new()) }
            _ => panic!("unexpected command: {args:?}"),
        };
        let offline = || listener_owner(&[], |_| panic!("no listener"));
        let state = read_devices(true, offline(), &cli);
        assert!(state.cli && !state.running && state.problem.is_none() && state.listener_problem.is_none());
        let devices = state.devices.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0]["id"], "phone-1");
        let call = |args: &[&str]| run_checked(args, offline(), &cli);
        for id in ["pc", "unknown", "--help"] {
            assert!(revoke_listed(id, &call).is_err());
        }
        assert!(!revoked.get());
        revoke_listed("phone-1", &call).unwrap();
        assert!(revoked.get());
        assert!(call(&["auth", "pairing", "create", "--json"]).is_err());
        assert!(call(&["auth", "session", "revoke", "--help"]).is_err());
    }

    #[test]
    fn foreign_t3_listener_blocks_even_a_revoke_after_an_offline_list() {
        let owner = |pids: &[u32]| listener_owner(pids, |pid| pid == 17);
        let never = |_: &[&str]| panic!("must not start the CLI");
        for pids in [&[0][..], &[18], &[17, 18]] {
            let state = read_devices(true, owner(pids), &never);
            assert!(!state.running && state.devices.is_none() && state.problem.is_none());
            assert!(state.listener_problem.is_some());
            assert!(run_checked(SESSION_LIST, owner(pids), &never).is_err());
        }
        let cli = |args: &[&str]| {
            if args == SESSION_LIST {
                run_checked(args, owner(&[]), &|_| Ok(r#"[{"sessionId":"phone"}]"#.into()))
            } else {
                run_checked(args, owner(&[18]), &never)
            }
        };
        assert_eq!(revoke_listed("phone", &cli).unwrap_err(), owner(&[18]).unwrap_err());
        let state = read_devices(true, owner(&[17, 17]), &|_| Err("CLI failed".into()));
        assert!(state.running && state.listener_problem.is_none());
        assert_eq!(state.problem.as_deref(), Some("CLI failed"));
    }

    #[tokio::test]
    async fn only_the_bound_profile_or_logout_stops_the_link_and_clears_autostart() {
        use crate::phone_tunnel::{tests::header, Caddy, Tunnel};
        use tokio::io::AsyncReadExt;
        let _guard = LINK_TEST.lock().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            let scratch = tempfile::tempdir().unwrap();
            let root = scratch.path();
            std::fs::create_dir(root.join("phone")).unwrap();
            let account = std::sync::Arc::new(crate::account::Account::new(root, "test.phone.stop"));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = listener.local_addr().unwrap().port();
            for profile in [Some("bound"), None] {
                let ticket = Pass { id: "device1".into(), pass: "synthetic-ticket".into() };
                let caddy = Caddy::new(0, std::process::id(), || true);
                let end = CancellationToken::new();
                let tunnel = Tunnel::start(relay, caddy, ticket, account.clone(), end.clone()).unwrap();
                *LINK.lock().unwrap() = Some(Link {
                    profile: "bound".into(), domain: format!("device1.{PHONE_DOMAIN}"), relay, tunnel, healthy: None, health_seq: 0,
                });
                std::fs::write(root.join("phone/on"), b"").unwrap();
                let (mut client, _) = listener.accept().await.unwrap();
                assert!(header(&mut client).await.starts_with("CONNECT "));
                stop(root, Some("unrelated")).await.unwrap();
                assert!(wanted(root) && !end.is_cancelled() && link_status().await.on);
                if profile.is_none() {
                    // Account revocation cancels the link even before the logout command cleans it up.
                    end.cancel();
                    let stopped = link_status().await;
                    assert!(!stopped.on && !stopped.up && stopped.problem.is_some());
                    assert_eq!(stopped.session, None);
                }
                // Stop even during the handshake, with the relay still waiting for a reply.
                stop(root, profile).await.unwrap();
                assert!(!wanted(root) && end.is_cancelled() && !link_status().await.on);
                assert!(client.read_u8().await.is_err());
            }
        }).await.unwrap();
    }

    #[test]
    fn pairing_link_takes_a_ready_link_or_builds_one_from_the_token() {
        let ready = serde_json::json!({ "id": "6863fb41", "credential": "abc", "pairUrl": "https://a.example/pair#token=abc" });
        assert_eq!(pairing_link(&ready, "https://a.example").unwrap(), "https://a.example/pair#token=abc");
        assert!(pairing_link(&ready, "https://b.example").is_none());
        for bad in ["http://a.example", "https://a.example.evil", "https://a.example@evil.example",
                    "https://u@a.example", "https://a.example:8080", "https://a.example\\@evil.example"] {
            let forged = serde_json::json!({ "pairingUrl": format!("{bad}/pair#token=abc"), "token": "abc" });
            assert!(pairing_link(&forged, "https://a.example").is_none());
        }
        let token = serde_json::json!({ "credential": "Abc_12-x" });
        assert!(pairing_link(&token, "http://b.example").is_none());
        assert!(pairing_link(&serde_json::json!({ "token": "" }), "https://b.example").is_none());
        assert_eq!(pairing_link(&token, "https://b.example").unwrap(), "https://b.example/pair#token=Abc_12-x");
        assert!(pairing_link(&serde_json::json!({ "token": "a b" }), "https://b.example").is_none());
        assert!(json("warn: x\n{\"a\":1}").is_ok() && json("nothing").is_err());
        assert!(plain_id("ses_1-2") && !plain_id("a;b") && !plain_id(""));
        assert!(qr_svg("https://b.example/pair#token=abc").unwrap().contains("<svg"));
    }

    #[test]
    fn late_or_invalid_codes_are_revoked_before_any_qr_is_returned() {
        use std::cell::Cell;
        let scratch = tempfile::tempdir().unwrap();
        let record = pairing_record(scratch.path());
        let current = Cell::new(true);
        let revoked = Cell::new(0);
        let codes = Pairings::default();
        let cli = |args: &[&str]| match args[2] {
            "create" => {
                current.set(false); // logout, replacement or a reconnect while the CLI was working
                Ok(r#"{"id":"c-1","credential":"example"}"#.into())
            }
            "list" => Ok(r#"[{"id":"other"},{"id":"c-1"}]"#.into()),
            "revoke" => {
                assert_eq!(args[3], "c-1");
                revoked.set(revoked.get() + 1);
                Ok(String::new())
            }
            _ => panic!("unexpected command"),
        };
        assert!(codes.create("https://a.example", &record, 1, || current.get(), &cli).is_err());
        assert_eq!(revoked.get(), 1);
        assert!(!record.exists());
        assert!(codes.0.lock().unwrap().is_none());
        assert!(codes.create("https://a.example", &record, 1, || false, &|_| panic!("stale generation")).is_err());
        let bad = |args: &[&str]| if args[2] == "create" {
            Ok(r#"{"id":"c-1","pairUrl":"https://other.example/pair#token=abc"}"#.into())
        } else { cli(args) };
        assert!(codes.create("https://a.example", &record, 1, || true, &bad).is_err());
        assert_eq!(revoked.get(), 2);
        assert!(!record.exists());
    }

    #[test]
    fn pairing_reply_identifies_the_registration_that_issued_the_qr() {
        let scratch = tempfile::tempdir().unwrap();
        let record = pairing_record(scratch.path());
        let codes = Pairings::default();
        let session = 37_u64;
        let reply = codes.create("https://a.example", &record, session, || true, &|_| {
            Ok(r#"{"id":"c-1","credential":"abc","session":"untrusted"}"#.into())
        }).unwrap();
        assert_eq!(reply["session"], session);
        assert!(reply["qr"].as_str().unwrap().contains("<svg"));
        assert_eq!(std::fs::read_to_string(record).unwrap(), "c-1");
    }

    #[test]
    fn cleanup_preserves_consumed_codes_and_retries_cli_failures() {
        let scratch = tempfile::tempdir().unwrap();
        let record = pairing_record(scratch.path());
        let codes = Pairings::default();
        let qr = codes.create("https://a.example", &record, 1, || true, &|_| Ok(r#"{"id":"c-1","credential":"abc"}"#.into())).unwrap();
        assert_eq!(qr["id"], "c-1");
        let mut pending = codes.0.lock().unwrap();
        assert!(revoke_unused(&mut pending, &|_| Err("CLI unavailable".into())).is_err());
        assert_eq!(pending.as_ref().unwrap().id, "c-1");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), "c-1");
        revoke_unused(&mut pending, &|args| {
            assert_eq!(args[2], "list");
            Ok(r#"[{"id":"other"}]"#.into())
        }).unwrap();
        assert!(pending.is_none());
        assert!(!record.exists());
    }

    #[test]
    fn a_new_tunnel_must_finish_a_failed_revoke_even_after_restart() {
        let scratch = tempfile::tempdir().unwrap();
        let record = pairing_record(scratch.path());
        crate::claude_route::write_atomic(&record, "c-1", 0o600).unwrap();
        let calls = std::cell::RefCell::new(Vec::new());
        assert!(recover_pairing(&record, &|_| Err("offline".into())).is_err());
        assert!(record.exists());
        recover_pairing(&record, &|args| {
            calls.borrow_mut().push(args.join(" "));
            Ok(r#"[{"id":"other"},{"id":"c-1"}]"#.into())
        }).unwrap();
        assert_eq!(*calls.borrow(), ["auth pairing list --json", "auth pairing revoke c-1"]);
        assert!(!record.exists());
        recover_pairing(&record, &|_| panic!("no pending code")).unwrap();
    }

    #[test]
    fn only_caddy_is_installed_and_its_listeners_are_local() {
        let (https, http) = free_ports().unwrap();
        assert_ne!(https, http);
        assert!(crate::installs::tool("frpc").is_none());
        assert_eq!(crate::installs::PHONE_TOOLS.map(|tool| tool.id), ["caddy"]);
        let caddy = caddyfile("ab12cd34ef56gh78.phone.vamosvpnn.ru", 18443, 18480, 41001, std::path::Path::new(r"C:\a b\caddy-data"));
        assert!(caddy.contains("storage file_system \"C:/a b/caddy-data\"") && caddy.contains("reverse_proxy 127.0.0.1:41001"));
        assert!(!caddy.contains(":3773"));
        assert!(caddy.contains("admin off") && caddy.contains("disable_http_challenge"));
        assert!(caddy.contains("bind 127.0.0.1") && caddy.contains("handle /antidex-health"));
        assert!(Pass::from_server(&serde_json::json!({ "id": "Bad.Id", "pass": "x" })).is_err());
        assert!(Pass::from_server(&serde_json::json!({ "id": "ab12", "pass": "p.q" })).is_ok());
    }

    #[test]
    fn the_desktop_apps_own_session_is_not_a_phone() {
        let list = serde_json::json!([
            { "sessionId": "b85a104c-1", "subject": "desktop-bootstrap", "client": { "label": "T3 Code Desktop", "deviceType": "desktop" }, "connected": false },
            { "sessionId": "c1-phone", "subject": "one-time-token", "client": { "label": "iPhone", "deviceType": "mobile", "ipAddress": "127.0.0.1", "os": "Android 15" }, "connected": true, "lastConnectedAt": "2026-12-10T20:00:00Z" },
            { "sessionId": "bad id", "client": { "deviceType": "mobile" } }
        ]);
        let found = phones(&list);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["id"], "c1-phone");
        assert_eq!(found[0]["name"], "iPhone");
        assert_eq!(found[0]["connected"], true);
        assert_eq!(found[0]["os"], "Android 15");
        assert!(found[0].get("ipAddress").is_none());
    }

    #[tokio::test]
    async fn stale_health_results_cannot_block_or_enable_pairing() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tunnel, _peer) = crate::phone_tunnel::tests::registered_tunnel().await;
            let session = tunnel.session_id().unwrap();
            let links = Mutex::new(Some(Link {
                profile: "bound".into(), domain: format!("device1.{PHONE_DOMAIN}"), relay: 0, tunnel, healthy: None, health_seq: 0,
            }));
            for latest in [true, false] {
                let (release, wait) = tokio::sync::oneshot::channel();
                let slow = link_status_with(&links, |_, _| async move {
                    wait.await.unwrap();
                    !latest
                });
                let fast = async {
                    let status = link_status_with(&links, |_, _| async { latest }).await;
                    assert_eq!(status.up, latest);
                    // A failed probe blocks pairing but does not replace the registration.
                    assert_eq!(status.session, Some(session));
                    release.send(()).unwrap();
                };
                let (late, ()) = tokio::join!(biased; slow, fast);
                let guard = links.lock().unwrap();
                assert_eq!(guard.as_ref().unwrap().pairing_session(), latest.then_some(session));
                assert_eq!(late.up, latest);
                assert_eq!(late.session, Some(session));
            }
            links.into_inner().unwrap().unwrap().tunnel.shutdown().await;
        }).await.unwrap();
    }

    #[tokio::test]
    async fn health_checks_the_account_round_trip_and_rejects_redirects_and_wrong_bodies() {
        use crate::phone_tunnel::tests::{header, tls};
        use tokio::io::AsyncWriteExt;
        const DOMAIN: &str = "device1.phone.vamosvpnn.ru";
        let (server, _, cert) = tls(DOMAIN);
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        for (status, body, expected) in [
            ("200 OK", "ok\n", true),
            ("200 OK", "wrong", false),
            ("503 Unavailable", "ok", false),
            ("302 Found\r\nLocation: /another", "ok", false),
        ] {
            let serve = async {
                let (mut socket, _) = relay.accept().await.unwrap();
                let connect = header(&mut socket).await;
                assert!(connect.starts_with(&format!("CONNECT {DOMAIN}:443 HTTP/1.1\r\n")));
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut socket = server.accept(socket).await.unwrap();
                assert_eq!(socket.get_ref().1.server_name(), Some(DOMAIN));
                assert!(header(&mut socket).await.starts_with("GET /antidex-health HTTP/1.1\r\n"));
                let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            };
            let client = reqwest::Client::builder().add_root_certificate(cert.clone());
            let (got, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(health(port, DOMAIN, client), serve)
            }).await.unwrap();
            assert_eq!(got, expected);
        }
        drop(relay);
        assert!(!health(port, DOMAIN, reqwest::Client::builder()).await);
    }

    #[tokio::test]
    async fn stop_reports_non_not_found_marker_removal_errors() {
        let _guard = LINK_TEST.lock().await;
        let dir = tempfile::tempdir().unwrap();
        // Missing marker succeeds cleanly.
        stop(dir.path(), None).await.unwrap();
        // Regular marker is removed cleanly.
        let marker = dir.path().join("phone").join("on");
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, b"").unwrap();
        assert!(wanted(dir.path()));
        stop(dir.path(), None).await.unwrap();
        assert!(!wanted(dir.path()));
        // A non-removable marker (directory at the marker path) returns an error instead of hiding failure.
        std::fs::create_dir_all(marker.join("locked")).unwrap();
        let err = stop(dir.path(), None).await.unwrap_err();
        assert!(err.contains("Выключение не сохранено"), "{err}");
    }
}

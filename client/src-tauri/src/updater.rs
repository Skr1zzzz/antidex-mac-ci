//! Auto-update (#15): signed artifacts in a manifest served by our server
//! (`/anon/update/latest.json`, see `scripts/release.py`). The plugin checks the signature with the public key
//! in `tauri.conf.json` before it runs anything.
//!
//! At start, when nothing runs yet, a newer version is downloaded and installed right away: the NSIS installer
//! shows a small progress window and starts the app again. A check while the app runs (every 6 hours or from
//! «Настройки») only downloads; the installer then runs on exit or from the «Перезапустить»
//! button. A version whose install did not finish is not installed on its own again for a day.
//! If recording an automatic attempt fails, the downloaded package stays available for manual install only.

use crate::server_connection::{http_failure, Failure, RequestKind, ServerConnection};
use std::{path::{Path, PathBuf}, sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

const FIRST_CHECK: Duration = Duration::from_secs(3);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// After a failed check or download: try again sooner than the 6-hour timer.
const RETRY_SOON: Duration = Duration::from_secs(15 * 60);
const RETRY_AFTER: u64 = 24 * 3600;
// The signed macOS app includes the original Camoufox ZIP. Windows updates omit it.
const MAX_UPDATE_BYTES: usize = if cfg!(target_os = "macos") { 2048 } else { 256 } * 1024 * 1024;

#[derive(Clone, Serialize, Default, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Downloading { version: String, percent: Option<u8> },
    Ready { version: String },
    Installing { version: String },
    Failed { message: String },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trigger {
    /// The first check after start: installs at once when the app is idle.
    Launch,
    /// The 6-hour timer: downloads, installs later.
    Timer,
    /// «Проверить обновления»: like the timer, but the user sees «последняя версия».
    Manual,
}

/// The version whose installer was started last, and when. Lives in the app data dir.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Attempt {
    version: String,
    at: u64,
}

struct ReadyUpdate {
    update: Update,
    bytes: Vec<u8>,
    manual_only: bool,
}

impl ReadyUpdate {
    fn new(update: Update, bytes: Vec<u8>) -> Self {
        Self { update, bytes, manual_only: false }
    }

    /// Called only when the installer can start immediately, both at launch and on exit.
    fn prepare_automatic_install(&mut self, root: &Path) -> bool {
        let version = &self.update.version;
        if self.manual_only || !may_install_alone(read_attempt(root).as_ref(), version, now()) {
            return false;
        }
        if let Err(e) = write_attempt(root, version) {
            eprintln!("update: cannot record automatic install, leaving it for manual retry: {e}");
            self.manual_only = true;
            return false;
        }
        true
    }
}

#[derive(Default)]
pub struct Updater {
    status: Mutex<Status>,
    ready: Mutex<Option<ReadyUpdate>>,
    cycle: tokio::sync::Mutex<()>,
}

fn parse_custom_update_url(raw: Option<String>) -> Result<Option<String>, &'static str> {
    match raw {
        Some(raw) => match raw.parse::<reqwest::Url>() {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => Ok(Some(raw)),
            _ => Err("некорректный адрес ANON_UPDATE_URL"),
        },
        None => Ok(None),
    }
}

/// Dev builds never update themselves from the production manifest: the installer would replace the installed
/// app. ANON_UPDATE_URL turns the updater on for testing.
pub fn enabled() -> bool {
    !cfg!(debug_assertions) || crate::dev_env("ANON_UPDATE_URL").is_some()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn attempt_path(root: &Path) -> PathBuf {
    root.join("update-attempt.json")
}

fn read_attempt(root: &Path) -> Option<Attempt> {
    serde_json::from_slice(&std::fs::read(attempt_path(root)).ok()?).ok()
}

fn write_attempt(root: &Path, version: &str) -> std::io::Result<()> {
    let a = Attempt { version: version.to_string(), at: now() };
    std::fs::create_dir_all(root)?;
    // A failed write must not truncate an earlier cooldown record.
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    std::io::Write::write_all(&mut file, &serde_json::to_vec(&a)?)?;
    file.as_file().sync_all()?;
    file.persist(attempt_path(root))?;
    Ok(())
}

/// Install on its own? Not when the last installer for this same version started less than a day ago and we
/// are still on the old version: that install failed or was cancelled, so wait for the user or a day.
fn may_install_alone(last: Option<&Attempt>, version: &str, now: u64) -> bool {
    match last {
        Some(a) if a.version == version => now.saturating_sub(a.at) >= RETRY_AFTER,
        _ => true,
    }
}

fn failure<T>(result: &tauri_plugin_updater::Result<T>) -> Option<Failure> {
    result.as_ref().err().map(|error| match error {
        Error::Reqwest(e) if e.is_connect() || e.is_timeout() || e.is_request() || e.is_body() || e.is_decode() => Failure::Transport,
        Error::Network(_) | Error::ReleaseNotFound => Failure::Unavailable,
        _ => Failure::Permanent,
    })
}

enum DownloadError {
    Request(reqwest::Error),
    Status(reqwest::StatusCode),
    TooLarge,
    UntrustedUrl,
    Verification(Error),
}

impl From<reqwest::Error> for DownloadError {
    fn from(error: reqwest::Error) -> Self { Self::Request(error) }
}

impl DownloadError {
    fn failure(&self) -> Failure {
        match self {
            Self::Request(error) => http_failure(error),
            Self::Status(_) => Failure::Unavailable,
            _ => Failure::Permanent,
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::Request(_) => "сервер обновлений недоступен".into(),
            Self::Status(status) => format!("сервер обновлений вернул ошибку ({status})"),
            Self::TooLarge => "файл обновления превышает допустимый размер".into(),
            Self::UntrustedUrl => "недопустимый адрес файла обновления".into(),
            Self::Verification(error) => reason(error),
        }
    }
}

fn checked_update_size(current: usize, incoming: usize) -> Option<usize> {
    current.checked_add(incoming).filter(|&size| size <= MAX_UPDATE_BYTES)
}

fn artifact_builder(https_only: bool) -> reqwest::ClientBuilder {
    // The release service serves both files and manifests directly. Fail on the first redirect.
    reqwest::Client::builder().no_proxy().https_only(https_only)
        .redirect(reqwest::redirect::Policy::limited(0)).connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(20 * 60))
        .user_agent(concat!("Antidex/", env!("CARGO_PKG_VERSION")))
}

/// Tauri verifies the capped payload with the same signature and signed-version checks as install.
async fn fetch_artifact(update: &Update, url: &str, mut progress: impl FnMut(usize, Option<u64>)) -> Result<Vec<u8>, DownloadError> {
    let mut request = artifact_builder(!cfg!(test)).build()?.get(url).headers(update.headers.clone());
    if !update.headers.contains_key(reqwest::header::ACCEPT) {
        request = request.header(reqwest::header::ACCEPT, "application/octet-stream");
    }
    let mut response = request.send().await?;
    if !response.status().is_success() {
        return Err(DownloadError::Status(response.status()));
    }
    let total = response.content_length();
    if total.is_some_and(|total| total > MAX_UPDATE_BYTES as u64) {
        return Err(DownloadError::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let next = checked_update_size(bytes.len(), chunk.len()).ok_or(DownloadError::TooLarge)?;
        if next > bytes.capacity() {
            let capacity = next.max(bytes.capacity().saturating_mul(2)).min(MAX_UPDATE_BYTES);
            bytes.try_reserve_exact(capacity - bytes.len()).map_err(|_| DownloadError::TooLarge)?;
        }
        bytes.extend_from_slice(&chunk);
        progress(next, total);
    }
    update.verify(&bytes).map_err(DownloadError::Verification)?;
    Ok(bytes)
}

/// Only artifacts under a known base can be requested from another mirror. Keep the signed version and
/// signature from the original manifest. Never use an unknown host as a fallback.
fn artifact_suffix<'a>(url: &'a str, bases: &[String]) -> Option<&'a str> {
    // Already published manifests still name the previous host. Serve those same
    // signed files from the RU deployment without adding the old host as a mirror.
    if bases.iter().any(|base| base == crate::account::DEFAULT_SERVER) {
        if let Some(path) = url.strip_prefix("https://vamosvpnn.online/anon") {
            if path.starts_with("/update/files/") || path.starts_with("/update/admin/files/") {
                return Some(path);
            }
        }
    }
    bases.iter().filter_map(|base| {
        let suffix = url.strip_prefix(base.as_str())?;
        suffix.starts_with('/').then_some((base.len(), suffix))
    }).max_by_key(|(length, _)| *length).map(|(_, suffix)| suffix)
}

/// Short Russian reason for the settings line; the plugin's own text stays in English for support.
fn reason(e: &tauri_plugin_updater::Error) -> String {
    use tauri_plugin_updater::Error as E;
    match e {
        E::Reqwest(_) | E::Network(_) => "сервер обновлений недоступен".into(),
        E::Minisign(_) | E::SignatureUtf8(_) | E::Base64(_) => "подпись обновления не прошла проверку - не устанавливаю".into(),
        E::ReleaseNotFound => "на сервере нет описания версии".into(),
        E::TargetNotFound(_) | E::TargetsNotFound(_) => "для этой системы обновлений пока нет".into(),
        other => format!("не получилось: {other}"),
    }
}

impl Updater {
    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }

    fn set<R: tauri::Runtime>(&self, app: &AppHandle<R>, s: Status) {
        *self.status.lock().unwrap() = s.clone();
        let _ = app.emit("update:status", s);
    }

    async fn check<R: tauri::Runtime>(app: &AppHandle<R>, endpoint: String) -> tauri_plugin_updater::Result<Option<Update>> {
        app.updater_builder().no_proxy().timeout(Duration::from_secs(8))
            .configure_client(|c| c.https_only(!cfg!(test))
                .redirect(updater_http::redirect::Policy::limited(0))
                .connect_timeout(Duration::from_secs(5)).read_timeout(Duration::from_secs(5)))
            .endpoints(vec![endpoint.parse()?])?.build()?.check().await
    }

    async fn download(
        &self, app: &AppHandle, server: &ServerConnection, update: &Update, custom_endpoint: bool,
    ) -> Result<Vec<u8>, DownloadError> {
        let original = update.download_url.as_str();
        let bases = server.order();
        let (order, suffix) = if custom_endpoint {
            (vec![original.to_string()], "")
        } else {
            let path = artifact_suffix(original, &bases).ok_or(DownloadError::UntrustedUrl)?;
            (bases, path)
        };
        server.retry(order, 3, RequestKind::Read, |base| {
            async move {
                let url = format!("{base}{suffix}");
                let mut shown = None;
                let version = update.version.clone();
                self.set(app, Status::Downloading { version: version.clone(), percent: None });
                fetch_artifact(update, &url, move |got, total| {
                    let percent = total.filter(|t| *t > 0).map(|t| (got as u64 * 100 / t).min(100) as u8);
                    if percent.map(|p| p / 5) != shown.map(|p: u8| p / 5) {
                        shown = percent;
                        self.set(app, Status::Downloading { version: version.clone(), percent });
                    }
                }).await
            }
        }, |result| result.as_ref().err().map(DownloadError::failure)).await
    }

    /// One check → download → (install). `busy` says whether the user has something running.
    pub async fn cycle(&self, app: &AppHandle, root: &Path, trigger: Trigger, busy: bool) {
        let Ok(_one) = self.cycle.try_lock() else { return };
        if !enabled() {
            return self.set(app, Status::Failed { message: "в сборке разработчика обновления выключены".into() });
        }
        if matches!(self.status(), Status::Ready { .. } | Status::Installing { .. }) {
            return; // already downloaded: it installs on exit or from the button
        }
        if trigger == Trigger::Manual {
            self.set(app, Status::Checking);
        }
        let state = app.state::<crate::App>();
        let server = &state.account.server;
        let custom = match parse_custom_update_url(crate::dev_env("ANON_UPDATE_URL")) {
            Ok(url) => url,
            Err(message) => return self.set(app, Status::Failed { message: message.into() }),
        };
        let order = custom.as_ref().map_or_else(|| server.order(), |url| vec![url.clone()]);
        let channel = if crate::is_admin() { "/update/admin/latest.json" } else { "/update/latest.json" };
        let attempts = if trigger == Trigger::Manual { 2 } else { 3 };
        let check_res = server.retry(order, attempts, RequestKind::Read, |base| {
            let endpoint = if custom.is_some() { base } else { format!("{base}{channel}") };
            Self::check(app, endpoint)
        }, failure).await;
        let update = match check_res {
            Ok(Some(u)) => u,
            Ok(None) => return self.set(app, Status::UpToDate),
            Err(e) => {
                eprintln!("update check: {e}");
                return self.set(app, Status::Failed { message: reason(&e) });
            }
        };
        let version = update.version.clone();
        let bytes = self.download(app, server, &update, custom.is_some()).await;
        let bytes = match bytes {
            Ok(b) => b,
            Err(error) => return self.set(app, Status::Failed { message: error.reason() }),
        };
        let mut package = ReadyUpdate::new(update, bytes);
        if trigger == Trigger::Launch && !busy {
            if let Ok(_exclusive) = state.update_gate.try_write() {
                if !crate::busy(app) && package.prepare_automatic_install(root) {
                    self.set(app, Status::Installing { version });
                    state.cockpit_login.shutdown();
                    let _ = self.install_and_restart(app, root, package);
                    return;
                }
            }
        }
        *self.ready.lock().unwrap() = Some(package);
        self.set(app, Status::Ready { version });
    }

    /// «Перезапустить и обновить»: run the downloaded installer, the app starts again after it.
    pub fn install_now<R: tauri::Runtime>(&self, app: &AppHandle<R>, root: &Path) -> Result<(), String> {
        let Some(package) = self.ready.lock().unwrap().take() else {
            return Err("Обновление ещё не скачано.".into());
        };
        self.set(app, Status::Installing { version: package.update.version.clone() });
        if let Err(e) = write_attempt(root, &package.update.version) {
            eprintln!("update: cannot record manual install: {e}");
        }
        self.install_and_restart(app, root, package)
    }

    fn install_and_restart<R: tauri::Runtime>(
        &self, app: &AppHandle<R>, root: &Path, package: ReadyUpdate,
    ) -> Result<(), String> {
        // The Windows installer may terminate this process inside `install`, before RunEvent::Exit runs.
        // Withdraw Antidex's owned AG_LS_PROXY beforehand, and on install failure restore it only if
        // our own relay is still verified alive (which `ag_env::publish` enforces).
        run_install_with_route_guard(
            root,
            crate::ag_env::withdraw_and_remember,
            || package.update.install(&package.bytes),
            crate::ag_env::publish,
        )
        .map_err(|e| {
            eprintln!("update install: {e}");
            let m = reason(&e);
            self.set(app, Status::Failed { message: m.clone() });
            m
        })?;
        restart_after_success(std::env::consts::OS, || app.request_restart());
        Ok(())
    }

    /// Recheck the cooldown at exit, including for updates found by a timer or a manual check.
    pub fn install_on_exit(&self, root: &Path) {
        let ready = self.ready.lock().unwrap().take_if(|package| package.prepare_automatic_install(root));
        if let Some(package) = ready {
            crate::ag_env::withdraw(root);
            if let Err(e) = package.update.restart_after_install(false).install(&package.bytes) {
                eprintln!("update install on exit: {e}");
            }
        }
    }
}

fn restart_after_success(os: &str, request_restart: impl FnOnce()) {
    // The plugin replaces the running app in place on macOS and Linux. NSIS handles its own restart.
    if matches!(os, "macos" | "linux") {
        request_restart();
    }
}

fn run_install_with_route_guard<E>(
    root: &Path,
    withdraw: impl FnOnce(&Path) -> Option<u16>,
    install: impl FnOnce() -> Result<(), E>,
    restore: impl FnOnce(&Path, u16) -> Result<(), String>,
) -> Result<(), E> {
    let withdrawn = withdraw(root);
    match install() {
        Ok(()) => Ok(()),
        Err(err) => {
            if let Some(port) = withdrawn {
                if let Err(restore_err) = restore(root, port) {
                    eprintln!("ag_env restore after failed update install: {restore_err}");
                }
            }
            Err(err)
        }
    }
}

/// The background loop: a check soon after start, then every 6 hours (15 minutes after a failure).
pub fn spawn(app: AppHandle, root: PathBuf, busy: impl Fn(&AppHandle) -> bool + Send + 'static) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        let mut trigger = Trigger::Launch;
        loop {
            let u = app.state::<Updater>();
            u.cycle(&app, &root, trigger, busy(&app)).await;
            trigger = Trigger::Timer;
            let failed = matches!(u.status(), Status::Failed { .. });
            tokio::time::sleep(if failed { RETRY_SOON } else { CHECK_EVERY }).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // The Tauri mock runtime imports TaskDialogIndirect, which requires Common Controls v6.
    #[cfg(target_env = "msvc")]
    #[link(name = "resource", kind = "static", modifiers = "-bundle")]
    extern "C" {}

    // Set process-wide proxy variables only in a child test harness. A listening trap
    // catches even an attempted proxy fallback that eventually recovered directly.
    #[tokio::test]
    async fn server_traffic_ignores_environment_proxies() {
        const CHILD: &str = "ANTIDEX_TEST_PROXY_TRAP";
        if std::env::var_os(CHILD).is_none() {
            let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", trap.local_addr().unwrap());
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                child.env(key, &url);
            }
            let output = child.env(CHILD, &url).env_remove("NO_PROXY").env_remove("no_proxy")
                .env_remove("ANON_SERVER").arg("--exact").arg("updater::tests::server_traffic_ignores_environment_proxies")
                .output().unwrap();
            trap.set_nonblocking(true).unwrap();
            assert_eq!(trap.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
            return;
        }
        let trap = std::env::var(CHILD).unwrap();
        assert_eq!(crate::network_context::system_proxy_url(), Some(format!("{trap}/")));
        assert_eq!(crate::account::base(), "https://antidex.ru/anon");
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["plugins"]["updater"]["endpoints"], serde_json::json!(["https://antidex.ru/anon/update/latest.json"]));
        tokio::time::timeout(Duration::from_secs(8), exercise_server_connections()).await.unwrap();
    }

    async fn exercise_server_connections() {
        use crate::phone_tunnel::tests::header;
        use crate::relay::{Relays, Upstream};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let account = Arc::new(crate::account::tests::needs_refresh(address));
        assert!(matches!(account.server.transport(), (None, crate::diagnostics::Transport::Direct)));
        let serve = tokio::spawn(async move {
            for (path, body) in [
                ("POST /api/token ", r#"{"access":"fixture","expires_in":900}"#),
                ("GET /gw/tunnel?", ""),
                ("GET /update/latest.json ", ""),
                ("GET /installer ", "artifact"),
                ("GET /manifest-redirect ", ""),
                ("GET /installer-redirect ", ""),
            ] {
                let (mut socket, _) = origin.accept().await.unwrap();
                let request = header(&mut socket).await;
                assert!(request.starts_with(path), "expected {path}");
                assert!(!request.to_ascii_lowercase().contains("proxy-authorization"));
                if path.starts_with("GET /gw/") {
                    assert!(request.to_ascii_lowercase().contains("authorization: bearer fixture"));
                    socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                } else if path.contains("-redirect") {
                    let reply = format!("HTTP/1.1 302 Found\r\nLocation: https://localhost:{}/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", address.port());
                    socket.write_all(reply.as_bytes()).await.unwrap();
                } else {
                    if path.starts_with("POST") {
                        use tokio::io::AsyncReadExt;
                        let mut buf = [0; br#"{"refresh":"device"}"#.len()];
                        socket.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, br#"{"refresh":"device"}"#);
                    }
                    let status = if body.is_empty() { "204 No Content" } else { "200 OK" };
                    let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    socket.write_all(reply.as_bytes()).await.unwrap();
                }
            }
        });
        let relays = Relays::default();
        let port = relays.ensure("fixture", Upstream::Gateway(account.clone()), None).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"CONNECT example.invalid:443 HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(header(&mut client).await.starts_with("HTTP/1.1 502 "));
        relays.stop_all().await;

        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        context.config_mut().plugins.0.insert("updater".into(), serde_json::json!({
            "pubkey": "fixture", "dangerousInsecureTransportProtocol": true
        }));
        let app = tauri::test::mock_builder().plugin(tauri_plugin_updater::Builder::new().build())
            .build(context).unwrap();
        let endpoint = format!("http://{address}/update/latest.json");
        let checked = Updater::check(app.handle(), endpoint).await.unwrap();
        assert!(checked.is_none());
        let artifact = artifact_builder(false).build().unwrap().get(format!("http://{address}/installer"))
            .send().await.unwrap().text().await.unwrap();
        assert_eq!(artifact, "artifact");
        let redirect = Updater::check(app.handle(), format!("http://{address}/manifest-redirect")).await;
        assert!(matches!(redirect, Err(Error::Reqwest(e)) if e.is_redirect()));
        let err = artifact_builder(false).build().unwrap().get(format!("http://{address}/installer-redirect"))
            .send().await.unwrap_err();
        assert!(err.is_redirect(), "{err:?}");
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn update_artifacts_reject_https_to_http_redirects() {
        crate::downloads::tests::assert_no_downgrade(|port| {
            artifact_builder(true).proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
        }).await;
    }

    #[test]
    fn successful_in_place_installs_request_a_restart_but_nsis_handles_its_own() {
        let mut requests = Vec::new();
        for os in ["linux", "macos", "windows"] {
            restart_after_success(os, || requests.push(os));
        }
        assert_eq!(requests, ["linux", "macos"]);
    }

    #[test]
    fn install_guard_withdraws_route_before_install_and_restores_only_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let events = std::cell::RefCell::new(Vec::new());
        run_install_with_route_guard(
            dir.path(),
            |_| {
                events.borrow_mut().push("withdraw");
                Some(53129)
            },
            || -> Result<(), &'static str> {
                events.borrow_mut().push("install");
                Ok(())
            },
            |_, _| {
                events.borrow_mut().push("restore");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*events.borrow(), ["withdraw", "install"]);

        let events = std::cell::RefCell::new(Vec::new());
        let restored = std::cell::Cell::new(None);
        let err = run_install_with_route_guard(
            dir.path(),
            |_| {
                events.borrow_mut().push("withdraw");
                Some(53129)
            },
            || -> Result<(), &'static str> {
                events.borrow_mut().push("install");
                Err("installer failed")
            },
            |_, port| {
                events.borrow_mut().push("restore");
                restored.set(Some(port));
                Ok(())
            },
        );
        assert_eq!(err, Err("installer failed"));
        assert_eq!(*events.borrow(), ["withdraw", "install", "restore"]);
        assert_eq!(restored.get(), Some(53129));

        // When no Antidex route was withdrawn (e.g. foreign or absent), failure does not publish.
        let mut called = false;
        let _ = run_install_with_route_guard(
            dir.path(),
            |_| None,
            || -> Result<(), &'static str> { Err("failed") },
            |_, _| {
                called = true;
                Ok(())
            },
        );
        assert!(!called);
    }

    #[test]
    fn update_limit_applies_to_the_stream_even_without_a_length() {
        assert_eq!(checked_update_size(MAX_UPDATE_BYTES - 1, 1), Some(MAX_UPDATE_BYTES));
        assert_eq!(checked_update_size(MAX_UPDATE_BYTES, 1), None);
        assert_eq!(checked_update_size(usize::MAX, 1), None);
    }

    #[test]
    fn installs_alone_unless_the_same_version_failed_within_a_day() {
        let t = 1_000_000;
        assert!(may_install_alone(None, "0.10.0", t));
        let failed = Attempt { version: "0.10.0".into(), at: t - 60 };
        assert!(!may_install_alone(Some(&failed), "0.10.0", t), "same version a minute ago: wait");
        assert!(may_install_alone(Some(&failed), "0.10.1", t), "a newer version is tried at once");
        let old = Attempt { version: "0.10.0".into(), at: t - RETRY_AFTER };
        assert!(may_install_alone(Some(&old), "0.10.0", t), "a day later: try again");
    }

    // Offline metadata only. An invalid signature keeps even a regressing test from running an installer.
    fn fixture_update() -> Update {
        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        context.config_mut().plugins.0.insert("updater".into(), serde_json::json!({
            "pubkey": "fixture", "endpoints": ["https://example.invalid/latest.json"]
        }));
        let app = tauri::test::mock_builder().plugin(tauri_plugin_updater::Builder::new().build())
            .build(context).unwrap();
        app.updater().unwrap().restore_update(serde_json::json!({
            "version": "99.0.0", "url": "https://example.invalid/package", "signature": "invalid"
        })).unwrap().unwrap()
    }

    fn assert_manual_retry_reaches_installer(updater: &Updater, root: &Path) {
        let app = tauri::test::mock_app();
        let error = updater.install_now(app.handle(), root).unwrap_err();
        assert_eq!(error, "подпись обновления не прошла проверку - не устанавливаю",
            "the explicit retry should reach the plugin's signature check");
    }

    #[test]
    fn exit_does_not_retry_or_extend_a_recent_cancelled_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let update = fixture_update();
        let cancelled = Attempt { version: update.version.clone(), at: now() - 60 };
        std::fs::write(attempt_path(dir.path()), serde_json::to_vec(&cancelled).unwrap()).unwrap();
        let updater = Updater::default();
        let mut package = ReadyUpdate::new(update, vec![1, 2, 3]);
        assert!(!package.prepare_automatic_install(dir.path()));
        *updater.ready.lock().unwrap() = Some(package);

        updater.install_on_exit(dir.path());

        assert_eq!(read_attempt(dir.path()), Some(cancelled));
        assert_manual_retry_reaches_installer(&updater, dir.path());
    }

    #[test]
    fn exit_retries_after_a_day_and_records_the_new_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let update = fixture_update();
        let old = Attempt { version: update.version.clone(), at: now() - RETRY_AFTER };
        std::fs::write(attempt_path(dir.path()), serde_json::to_vec(&old).unwrap()).unwrap();
        let updater = Updater::default();
        *updater.ready.lock().unwrap() = Some(ReadyUpdate::new(update, vec![1, 2, 3]));

        updater.install_on_exit(dir.path());

        assert!(updater.ready.lock().unwrap().is_none());
        let retry = read_attempt(dir.path()).unwrap();
        assert_eq!(retry.version, old.version);
        assert!(retry.at >= old.at + RETRY_AFTER);
    }

    #[test]
    fn exit_keeps_the_package_for_manual_install_if_history_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(attempt_path(dir.path())).unwrap();
        let updater = Updater::default();
        *updater.ready.lock().unwrap() = Some(ReadyUpdate::new(fixture_update(), vec![1, 2, 3]));

        updater.install_on_exit(dir.path());

        let ready = updater.ready.lock().unwrap();
        assert_eq!(ready.as_ref().unwrap().bytes, [1, 2, 3]);
    }

    #[test]
    fn failed_launch_record_disables_exit_install_but_allows_explicit_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = attempt_path(dir.path());
        std::fs::create_dir(&path).unwrap();
        let mut package = ReadyUpdate::new(fixture_update(), vec![1, 2, 3]);
        assert!(write_attempt(dir.path(), &package.update.version).is_err());
        assert!(!package.prepare_automatic_install(dir.path()));

        let updater = Updater::default();
        *updater.ready.lock().unwrap() = Some(package);
        std::fs::remove_dir(&path).unwrap();
        updater.install_on_exit(dir.path());
        assert!(!path.exists(), "a recovered disk must not opt the package back into automatic installation");

        std::fs::create_dir(&path).unwrap();
        assert_manual_retry_reaches_installer(&updater, dir.path());
    }

    #[test]
    fn only_known_artifact_paths_are_mirrored() {
        let bases = ["https://gateway.invalid", "https://gateway.invalid/anon"].map(str::to_string);
        assert_eq!(artifact_suffix("https://gateway.invalid/anon/update/install.exe", &bases), Some("/update/install.exe"));
        assert_eq!(artifact_suffix("https://gateway.invalid.example/anon/update/install.exe", &bases), None);
    }

    #[test]
    fn published_legacy_installers_use_the_ru_base_without_a_stockholm_retry() {
        let bases = [crate::account::DEFAULT_SERVER.to_string()];
        for path in ["/update/files/client.exe", "/update/admin/files/client.app.tar.gz"] {
            let url = format!("https://vamosvpnn.online/anon{path}");
            assert_eq!(artifact_suffix(&url, &bases), Some(path));
            assert_eq!(artifact_suffix(&url, &["https://custom.invalid/anon".into()]), None);
        }
        assert_eq!(artifact_suffix("https://vamosvpnn.online/anon/other/client.exe", &bases), None);
        assert_eq!(artifact_suffix("https://vamosvpnn.online.invalid/anon/update/files/client.exe", &bases), None);
    }

    #[test]
    fn updater_retries_transport_and_preserves_manifest_errors() {
        assert!(matches!(failure(&Err::<(), _>(Error::Network("dropped".into()))), Some(Failure::Unavailable)));
        assert!(matches!(failure(&Err::<(), _>(Error::TargetNotFound("other".into()))), Some(Failure::Permanent)));
    }

    #[test]
    fn the_attempt_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_attempt(dir.path()), None);
        write_attempt(dir.path(), "0.10.0").unwrap();
        let a = read_attempt(dir.path()).unwrap();
        assert_eq!(a.version, "0.10.0");
        assert!(now() - a.at < 5);
        std::fs::write(attempt_path(dir.path()), b"garbage").unwrap();
        assert_eq!(read_attempt(dir.path()), None, "a broken file means no attempt, not a crash");
    }

    #[test]
    fn invalid_custom_update_url_fails_closed_without_falling_back() {
        assert_eq!(parse_custom_update_url(None), Ok(None));
        assert_eq!(parse_custom_update_url(Some("https://update.example/latest.json".into())), Ok(Some("https://update.example/latest.json".into())));
        for bad in ["not-a-url", "ftp://update.example/latest.json", "file:///etc/passwd", "https://", ""] {
            assert!(parse_custom_update_url(Some(bad.into())).is_err(), "{bad}");
        }
    }

    #[test]
    fn status_reaches_the_ui_as_tagged_json() {
        let s = serde_json::to_value(Status::Downloading { version: "0.10.0".into(), percent: Some(40) }).unwrap();
        assert_eq!(s, serde_json::json!({ "state": "downloading", "version": "0.10.0", "percent": 40 }));
        assert_eq!(serde_json::to_value(Status::UpToDate).unwrap(), serde_json::json!({ "state": "up_to_date" }));
    }
}

//! Windows account gateway. Cockpit owns the pool and model routing. Only its local Native API
//! sees its API key. The Codex provider uses a separate Credential Manager entry via an auth command.
mod accounts;
mod agy;
mod config;
mod http;
#[cfg(test)]
mod live;

use crate::{cockpit_exit, get, App, LaunchCommand, LaunchRoute, NetworkIssue, R};
pub(crate) use accounts::add_pool_member;
use accounts::{Platform, Shared};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tauri::{Manager, State};
use tokio::sync::Mutex;

const AUTH_ARG: &str = "--codex-gateway-auth";
const SERVICE: &str = if cfg!(debug_assertions) { "Antidex.debug.CodexGateway" } else { "Antidex.admin.CodexGateway" };
const START: &str = "Открой Cockpit Tools через Antidex и включи Native API.";
const DESKTOP: &str = "Открой Cockpit Tools через Antidex (кнопка «Открыть Cockpit» или закреплённый ярлык).";
const PROFILE: &str = "Сначала выбери профиль в Antidex и проверь подключение.";
const SIGN_IN: &str = "Войди в Antidex, чтобы подключить Cockpit.";
const BAD_CONFIG: &str = "Не удалось прочитать настройки Native API. Запусти Cockpit Tools и проверь локальный доступ.";

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Native {
    enabled: bool,
    port: u16,
    api_key: Option<String>,
    api_keys: Vec<Key>,
    account_ids: Vec<String>,
}
#[derive(Deserialize)]
struct Key {
    key: Option<String>,
}

impl Native {
    fn key(&self) -> R<&str> {
        if !self.enabled {
            return Err("Локальный API выключен. Запусти Cockpit Tools и включи Native API.".into());
        }
        if self.port == 0 {
            return Err(BAD_CONFIG.into());
        }
        self.api_key
            .as_deref()
            .into_iter()
            .chain(self.api_keys.iter().filter_map(|k| k.key.as_deref()))
            .map(str::trim)
            .find(|key| !key.is_empty() && key.bytes().all(|c| c.is_ascii_graphic()))
            .ok_or_else(|| "В Cockpit Tools не задан ключ Native API.".into())
    }
}

fn native(home: &Path) -> R<Native> {
    let text = std::fs::read_to_string(home.join(".cockpit_tools/codex_local_access.json")).map_err(|_| BAD_CONFIG)?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| BAD_CONFIG.into())
}

fn home() -> R<PathBuf> {
    crate::claude_cli::home_dir().filter(|p| p.is_absolute()).ok_or_else(|| "Не найдена домашняя папка.".into())
}

fn codex_home_from(home: &Path, configured: Option<&Path>) -> PathBuf {
    configured
        .filter(|path| path.is_absolute() && path.is_dir())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".codex"))
}

fn codex_home(home: &Path) -> PathBuf {
    let configured = std::env::var_os("CODEX_HOME").map(PathBuf::from);
    codex_home_from(home, configured.as_deref())
}

struct VerifiedLaunch {
    pid: u32,
    relay: u16,
    profile: String,
    exe: PathBuf,
}

impl VerifiedLaunch {
    fn matches(&self, id: Option<&str>, cli: &Path) -> bool {
        id.is_none_or(|id| !id.is_empty() && id == self.profile)
            && crate::connect::exe_key(&self.exe.with_file_name("cockpit-cli-bundled.exe")) == crate::connect::exe_key(cli)
    }
}

/// The bundled CLI asks the desktop process to perform account operations. Setting proxy
/// variables on the helper alone cannot protect a separately started desktop instance.
fn verified_launch() -> R<VerifiedLaunch> {
    let (root, relay, verified, profile) = {
        let launched = crate::LAUNCHED.lock().unwrap();
        let launch = launched.get("cockpit").ok_or(DESKTOP)?;
        (launch.root, launch.port, launch.verified.clone(), launch.profile.clone())
    };
    let exe = crate::connect::sys::exe_path(root)
        .filter(|p| {
            p.is_absolute()
                && p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("cockpit-tools.exe"))
                && verified.contains(&crate::connect::exe_key(p))
        })
        .ok_or(DESKTOP)?;
    if !crate::connect::sys::processes().contains(&(root, std::process::id()))
        || !crate::server_connection::own_ports().contains(&relay)
        || !crate::loopback::loopback_allowed(relay, &|pid| pid == std::process::id())
    {
        return Err(DESKTOP.into());
    }
    Ok(VerifiedLaunch { pid: root, relay, profile, exe })
}

fn launched() -> R<(u32, u16)> {
    verified_launch().map(|launch| (launch.pid, launch.relay))
}

fn checked_cli(relay: u16) -> R<PathBuf> {
    let cli = accounts::executable()?;
    let launch = verified_launch()?;
    if launch.relay != relay || !launch.matches(None, &cli) {
        return Err(DESKTOP.into());
    }
    Ok(cli)
}

fn route(port: u16) -> R<u16> {
    let (root, relay) = launched()?;
    if !crate::loopback::loopback_allowed(port, &|pid| pid == root) {
        return Err(START.into());
    }
    Ok(relay)
}

fn credential(port: u16, create: bool) -> R<String> {
    let account = format!("localhost-{port}");
    let failed = "Не удалось открыть хранилище учётных данных Windows.";
    if let Some(key) = crate::secrets::get(SERVICE, &account).map_err(|_| failed)?.filter(|s| !s.is_empty()) {
        return Ok(key);
    }
    if !create {
        return Err("Примени настройки шлюза ещё раз.".into());
    }
    let key = uuid::Uuid::new_v4().simple().to_string();
    crate::secrets::set(SERVICE, &account, &key).map_err(|_| failed)?;
    Ok(key)
}

/// Handle before the single-instance plugin. Only a pipe to the CLI gets a token, never a console.
/// A stale config pointing at a port taken by another app must not send it a prompt or credential.
pub(crate) fn auth_command() {
    use std::io::{IsTerminal, Write};
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(AUTH_ARG)) {
        return;
    }
    let mut ok = || -> Option<()> {
        let port = args.next()?.to_str()?.parse::<u16>().ok()?;
        if args.next().is_some() || std::io::stdout().is_terminal() {
            return None;
        }
        let exe = crate::connect::exe_key(&std::env::current_exe().ok()?);
        if !crate::loopback::loopback_allowed(port, &|pid| {
            crate::connect::sys::exe_path(pid).is_some_and(|p| crate::connect::exe_key(&p) == exe)
        }) {
            return None;
        }
        writeln!(std::io::stdout().lock(), "{}", credential(port, false).ok()?).ok()
    };
    std::process::exit(if ok().is_some() { 0 } else { 1 });
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(default)]
struct Settings {
    port: u16,
    enabled: bool,
    auto_codex: bool,
    auto_agy: bool,
    profile: Option<String>,
    always_on: bool,
    binding_profile: Option<String>,
    binding_relay_port: Option<u16>,
    binding_route_id: Option<String>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            port: 58270, enabled: false, auto_codex: false, auto_agy: false, profile: None,
            always_on: false, binding_profile: None, binding_relay_port: None, binding_route_id: None,
        }
    }
}

impl Settings {
    fn with_binding(&self, id: &str, route_id: &str, port: u16) -> Self {
        Self {
            always_on: true, binding_profile: Some(id.into()), binding_relay_port: Some(port),
            binding_route_id: Some(route_id.into()),
            ..self.clone()
        }
    }

    fn pin_for(&self, profile: &str) -> Pin {
        let same = self.binding_profile.as_deref() == Some(profile)
            && self.binding_route_id.as_deref().is_none_or(|id| crate::relay::route_profile(id) == profile);
        let route_id = self.binding_route_id.clone().filter(|_| same);
        // Only a legacy active binding may claim its port on the first /me response.
        let port = self.binding_relay_port.filter(|_| same && (route_id.is_some() || self.always_on));
        Pin { profile: profile.into(), port, route_id }
    }

    fn for_codex(&self, id: &str) -> Self {
        Self { enabled: true, auto_codex: true, profile: Some(id.into()), ..self.clone() }
    }
}

#[derive(Default)]
struct Runtime {
    settings: Settings,
    binding_route: Option<LaunchRoute>,
    binding_note: Option<String>,
    revision: u64,
    limits: agy::Limits,
    server: Option<http::Server>,
    error: Option<String>,
    check_error: Option<String>,
    stopped: bool,
    poller: Option<(tokio_util::sync::CancellationToken, tokio::task::JoinHandle<()>)>,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct AgyGuard {
    revision: u64,
    active: bool,
    profile: Option<String>,
}

impl Runtime {
    fn binding_status(&self, app: &App, strict: bool, autostart_warning: bool) -> BindingStatus {
        let s = &self.settings;
        let account = &app.account;
        let ready = self.binding_ready(app);
        let note = if !s.always_on {
            None
        } else if !account.logged_in() {
            Some(SIGN_IN.into())
        } else if account.subscription_blocked() {
            Some(NetworkIssue::InactiveSubscription.to_string())
        } else if !ready {
            Some(self.binding_note.clone().unwrap_or_else(|| "Проверяем подключение Cockpit…".into()))
        } else if autostart_warning {
            Some("Не удалось включить автозапуск Windows. Запускай Antidex вручную.".into())
        } else {
            None
        };
        BindingStatus {
            always_on: s.always_on,
            binding_profile: s.binding_profile.clone(),
            binding_relay_port: s.binding_relay_port,
            binding_strict_ok: strict,
            binding_ready: ready,
            binding_note: note,
        }
    }

    fn binding_ready(&self, app: &App) -> bool {
        self.settings.always_on && app.account.logged_in() && !app.account.subscription_blocked()
            && self.binding_route.as_ref().is_some_and(|route| {
                self.settings.binding_relay_port == Some(route.port)
                    && self.settings.binding_route_id.as_deref() == Some(route.id())
                    && app.cockpit.pin.lock().unwrap().as_ref().is_some_and(|pin| {
                        self.settings.binding_profile.as_ref() == Some(&pin.profile)
                            && pin.port == Some(route.port) && route.check(&app.account, pin.relay_id()).is_ok()
                    })
            })
    }

    fn set_settings(&mut self, settings: Settings) {
        if !settings.auto_agy {
            self.limits = agy::Limits::default();
        }
        if self.settings != settings {
            self.revision = self.revision.wrapping_add(1);
        }
        self.settings = settings;
    }

    fn agy_guard(&self) -> AgyGuard {
        AgyGuard {
            revision: self.revision,
            active: !self.stopped && self.settings.auto_agy,
            profile: self.settings.profile.clone(),
        }
    }
}

// A CLI launch can already hold the runtime lock when it starts a relay.
// Keep the routing decision independent of that lock. The grant comes from /me.
#[derive(Clone)]
struct Pin {
    profile: String,
    port: Option<u16>,
    route_id: Option<String>,
}

impl Pin {
    fn relay_id(&self) -> &str {
        self.route_id.as_deref().unwrap_or(&self.profile)
    }
}

enum BindingChange<'a> {
    Enable(&'a str),
    Disable,
    Restore,
}

#[derive(Default)]
pub(crate) struct Hub {
    accounts: Shared,
    binding_change: Mutex<()>,
    autostart_warning: AtomicBool,
    strict_ok: AtomicBool,
    exiting: AtomicBool,
    pin: std::sync::Mutex<Option<Pin>>,
    state: Mutex<Runtime>,
    auto: Arc<AtomicBool>,
    agy_guard: Arc<std::sync::Mutex<AgyGuard>>,
}

impl Hub {
    pub(super) async fn pause_binding(&self, app: &App) {
        // A team profile can use an own proxy, outside stop_subscription().
        let pin = self.pin.lock().unwrap().clone();
        if let Some(pin) = pin {
            app.relays.stop(pin.relay_id()).await;
            let mut state = self.state.lock().await;
            state.binding_route = None;
            state.binding_note = Some(if app.account.logged_in() {
                NetworkIssue::InactiveSubscription.to_string()
            } else {
                SIGN_IN.into()
            });
        }
    }

    pub(super) async fn shutdown_binding(&self, app: &App) {
        self.exiting.store(true, Ordering::Release);
        self.pause_binding(app).await;
    }

    // Serialize deletion with restore. Roll the settings back if the profile could not be retired.
    pub(super) async fn retire_profile(
        &self, root: &Path, id: &str, retire: impl FnOnce() -> R<Option<PathBuf>>,
    ) -> R<Option<PathBuf>> {
        let _change = self.binding_change.lock().await;
        let mut state = self.state.lock().await;
        if state.settings.binding_profile.as_deref() != Some(id) {
            return retire();
        }
        let next = Settings {
            always_on: false, binding_profile: None, binding_relay_port: None, binding_route_id: None,
            ..state.settings.clone()
        };
        let retired = self.persist(root, &next, |_| Ok(()), async { retire() }).await?;
        state.set_settings(next);
        self.sync_agy_guard(&state);
        state.binding_route = None;
        state.binding_note = None;
        *self.pin.lock().unwrap() = None;
        Ok(retired)
    }

    async fn change_binding<F>(
        &self, app: &App, change: BindingChange<'_>, verify: impl FnOnce(crate::Profile) -> F,
    ) -> R<()>
    where
        F: Future<Output = Result<LaunchRoute, NetworkIssue>>,
    {
        let _change = self.binding_change.lock().await;
        let mut state = self.state.lock().await;
        let id = match change {
            BindingChange::Restore => {
                if !state.settings.always_on || state.binding_ready(app) {
                    return Ok(());
                }
                state.settings.binding_profile.clone().unwrap_or_default()
            }
            BindingChange::Disable => {
                let next = Settings { always_on: false, ..state.settings.clone() };
                self.persist(&app.root, &next, |_| Ok(()), async { Ok(()) }).await?;
                state.set_settings(next);
                self.sync_agy_guard(&state);
                state.binding_route = None;
                state.binding_note = None;
                *self.pin.lock().unwrap() = None;
                return Ok(());
            }
            BindingChange::Enable(id) => id.to_owned(),
        };
        let mut candidate = state.settings.pin_for(&id);
        drop(state);
        let restoring = matches!(change, BindingChange::Restore);
        if !restoring {
            let relay_id = candidate.relay_id().to_owned();
            if let Some(live) = app.relays.live_port(&relay_id).await {
                candidate.route_id = Some(relay_id);
                candidate.port = Some(live);
            }
        }
        let old = self.pin.lock().unwrap().clone();
        let existed_before = app.relays.active_generations().await;
        let mut acquired: Option<LaunchRoute> = None;
        let result: R<()> = async {
            let session = app.account.session_end().ok_or(SIGN_IN)?;
            if self.exiting.load(Ordering::Acquire) || app.account.subscription_blocked() {
                return Err(NetworkIssue::InactiveSubscription.to_string());
            }
            let profile = get(app, &id).map_err(|_| PROFILE)?;
            if !restoring {
                *self.pin.lock().unwrap() = Some(candidate);
            }
            let route = verify(profile).await.map_err(|issue| match (issue, self.pin.lock().unwrap().as_ref().and_then(|p| p.port)) {
                (NetworkIssue::RelayFailed, Some(port)) =>
                    format!("Порт {port} занят или недоступен. Освободи его и повтори подключение Cockpit."),
                _ => issue.to_string(),
            })?;
            acquired = Some(route);
            let route_ref = acquired.as_ref().unwrap();
            let check = || {
                if self.exiting.load(Ordering::Acquire) || session.is_cancelled() || app.account.subscription_blocked() {
                    return Err("Для подключения Cockpit нужны вход в Antidex и активная подписка.".into());
                }
                get(app, &id).map_err(|_| PROFILE)?;
                self.check_binding(&id, route_ref).map_err(crate::e)?;
                route_ref.check_profile(&app.account, &id).map_err(crate::e)
            };
            let mut state = self.state.lock().await;
            check()?;
            let next = state.settings.with_binding(&id, route_ref.id(), route_ref.port);
            if next != state.settings {
                self.persist(&app.root, &next, |_| Ok(()), async { check() }).await?;
                state.set_settings(next);
                self.sync_agy_guard(&state);
            }
            let route = acquired.take().unwrap();
            let previous = state.binding_route.replace(route);
            state.binding_note = None;
            let (dup_claim, retired) = match previous {
                Some(old) if state.binding_route.as_ref().is_some_and(|cur| old.same_listener(cur)) => (Some(old), None),
                Some(old) if old.app_key().is_some()
                    && state.settings.binding_route_id.as_deref() != Some(old.id()) => (None, Some(old)),
                _ => (None, None),
            };
            drop(state);
            if let Some(dup) = dup_claim {
                app.relays.release_route(&dup, false).await;
            }
            if let Some(old) = retired {
                app.relays.stop_route(&old).await;
            }
            Ok(())
        }.await;
        if let Err(error) = &result {
            if restoring && (!app.account.logged_in() || app.account.subscription_blocked()) {
                // Refresh rejection can end the session without a logout IPC.
                self.pause_binding(app).await;
                return result;
            }
            // Undo only this binding attempt's own claim: stop an uncommitted sole listener,
            // never tear down a pre-existing or concurrently-joined shared listener.
            if let Some(route) = acquired.take() {
                let allow_stop = !existed_before.contains(&route.generation());
                app.relays.release_route(&route, allow_stop).await;
            }
            if restoring {
                self.state.lock().await.binding_note = Some(error.clone());
            } else {
                *self.pin.lock().unwrap() = old;
            }
        }
        result
    }

    pub(super) fn select_grant(&self, profile: &str, grant: Option<&crate::account::AppProxyGrant>) -> bool {
        let mut pin = self.pin.lock().unwrap();
        let Some(pin) = pin.as_mut().filter(|pin| pin.profile == profile) else { return false };
        let route_id = grant.map_or_else(|| profile.to_owned(), |g| format!("{profile}#app:{}", g.app_key));
        if pin.route_id.as_ref().is_some_and(|old| old != &route_id) {
            pin.port = None;
        }
        pin.route_id = Some(route_id);
        true
    }

    // Re-check the actual desktop route after asynchronous account and exit checks.
    // The isolated sign-in browser has its own, deliberately different listener.
    pub(super) fn check_binding(&self, profile: &str, route: &LaunchRoute) -> Result<(), NetworkIssue> {
        let pin = self.pin.lock().unwrap();
        if pin.as_ref().is_some_and(|p| p.profile == profile && (p.port != Some(route.port) || p.relay_id() != route.id())) {
            return Err(NetworkIssue::RelayFailed);
        }
        Ok(())
    }

    // The pinned port remains reserved even when a different relay starts first.
    pub(super) fn relay_pin(&self, relay_id: &str) -> Result<(bool, Option<u16>), NetworkIssue> {
        let pin = self.pin.lock().unwrap();
        let Some(pin) = pin.as_ref() else { return Ok((false, None)) };
        let bound = pin.relay_id() == relay_id;
        if bound && self.exiting.load(Ordering::Acquire) {
            return Err(NetworkIssue::RelayFailed);
        }
        Ok((bound, pin.port))
    }

    pub(super) fn accept_relay(&self, relay_id: &str, port: u16, bound: bool) -> bool {
        let mut pin = self.pin.lock().unwrap();
        let Some(pin) = pin.as_mut() else { return !bound };
        if !bound {
            return pin.port != Some(port) && pin.relay_id() != relay_id;
        }
        if self.exiting.load(Ordering::Acquire) || pin.relay_id() != relay_id {
            return false;
        }
        pin.route_id.get_or_insert_with(|| relay_id.to_owned());
        *pin.port.get_or_insert(port) == port
    }

    fn sync_agy_guard(&self, state: &Runtime) {
        *self.agy_guard.lock().unwrap_or_else(|e| e.into_inner()) = state.agy_guard();
    }

    fn agy_still_allowed(guard: &std::sync::Mutex<AgyGuard>, expected: &AgyGuard) -> bool {
        let current = guard.lock().unwrap_or_else(|e| e.into_inner());
        current.active && *current == *expected
    }

    pub(crate) async fn needs_before_agy(&self, from_cockpit: bool) -> bool {
        if from_cockpit {
            return true;
        }
        let state = self.state.lock().await;
        !state.stopped && state.settings.auto_agy
    }

    pub(crate) async fn stop(&self) {
        // Stop background rotation before removing the server so no poll/auto() runs after stop (#114).
        let (poller, server) = {
            let mut state = self.state.lock().await;
            state.stopped = true;
            state.revision = state.revision.wrapping_add(1);
            self.sync_agy_guard(&state);
            (state.poller.take(), state.server.take())
        };
        if let Some((cancel, handle)) = poller {
            cancel.cancel();
            handle.abort();
            let _ = handle.await;
        }
        drop(server);
    }

    async fn is_stopped(&self) -> bool {
        self.state.lock().await.stopped
    }

    async fn start(&self, port: u16) -> R<http::Server> {
        if port < 1024 {
            return Err("Выбери порт от 1024 до 65535.".into());
        }
        let home = home()?;
        if native(&home).is_ok_and(|cfg| cfg.port == port) {
            return Err("Выбери порт, отличный от порта Cockpit Tools.".into());
        }
        let listener = http::bind(port).await?;
        http::start(
            listener,
            http::Bridge {
                home,
                cli: accounts::executable().ok(),
                token: credential(port, true)?,
                accounts: self.accounts.clone(),
                auto: self.auto.clone(),
                route,
            },
        )
    }

    // Load the pin before startup shortcuts or a hidden WebView can request a relay.
    pub(super) fn restore(root: &Path) -> Self {
        let mut hub = Self::default();
        let state = hub.state.get_mut();
        let path = root.join("cockpit-gateway.json");
        if !path.exists() {
            return hub;
        }
        let Ok(saved) = config::read(&path).and_then(|s| serde_json::from_str::<Settings>(&s).map_err(crate::e)) else {
            state.error = Some("Не удалось прочитать настройки шлюза. Примени их заново.".into());
            return hub;
        };
        if saved.port < 1024 {
            // The Codex listener and the pinned Cockpit relay are independent.
            state.error = Some("Выбери порт от 1024 до 65535.".into());
        }
        hub.auto.store(saved.auto_codex, Ordering::Release);
        if saved.always_on {
            *hub.pin.get_mut().unwrap() = saved.binding_profile.as_deref().map(|id| saved.pin_for(id));
        }
        state.set_settings(saved);
        *hub.agy_guard.lock().unwrap() = state.agy_guard();
        hub
    }

    async fn restore_server(&self) {
        let mut state = self.state.lock().await;
        if !state.stopped && state.settings.enabled && state.server.is_none() {
            match self.start(state.settings.port).await {
                Ok(server) => {
                    state.server = Some(server);
                    state.error = None;
                }
                Err(e) => state.error = Some(e),
            }
        }
    }

    // Keep the old runtime and listener until the terminal starts. Never hold the
    // accounts lock across launch: the Google preflight needs it too.
    async fn persist<T: Send + 'static>(
        &self,
        root: &Path,
        next: &Settings,
        configure_codex: impl FnOnce(&mut config::Changes) -> R<()> + Send + 'static,
        launch: impl Future<Output = R<T>>,
    ) -> R<T> {
        let path = root.join("cockpit-gateway.json");
        let saved = serde_json::to_string_pretty(next).map_err(crate::e)?;
        let changes = accounts::locked(&self.accounts, move |_| save_settings(&path, saved, configure_codex)).await?;
        match launch.await {
            Ok(value) => Ok(value),
            Err(error) => accounts::locked(&self.accounts, move |_| Err(changes.rollback(error))).await,
        }
    }

    // agy uses Cockpit's account pool independently of the Codex listener and config.toml.
    async fn enable_google(&self, root: &Path, home: &Path, id: &str, launch: impl Future<Output = R<()>>) -> R<()> {
        let mut state = self.state.lock().await;
        let next = Settings { auto_agy: true, profile: Some(id.into()), ..state.settings.clone() };
        // The launch holds the runtime lock. Commit the pre-launch cursor only on success.
        let mut limits = state.limits;
        limits.prime(home);
        self.persist(root, &next, |_| Ok(()), launch).await?;
        state.limits = limits;
        state.set_settings(next);
        self.sync_agy_guard(&state);
        state.check_error = None;
        Ok(())
    }

    // "other" has always meant quota settings only in cockpit.js. A delayed
    // status (or a failed config read) cannot authorize a listener change.
    async fn apply_quotas(&self, root: &Path, profile: Option<String>, auto_codex: bool, auto_agy: bool) -> R<()> {
        let mut state = self.state.lock().await;
        let next = Settings { profile, auto_codex, auto_agy, ..state.settings.clone() };
        self.persist(root, &next, |_| Ok(()), async { Ok(()) }).await?;
        state.set_settings(next);
        self.sync_agy_guard(&state);
        state.check_error = None;
        self.auto.store(auto_codex, Ordering::Release);
        Ok(())
    }

    pub(crate) async fn before_agy(&self, port: u16, from_cockpit: bool) -> R<()> {
        // An explicit launch already holds the runtime lock and has yet to commit auto_agy.
        if !from_cockpit {
            let mut state = self.state.lock().await;
            if !state.settings.auto_agy {
                return Ok(());
            }
            state.limits.prime(&home()?);
        }
        self.check(Platform::Antigravity, port).await
    }

    async fn check(&self, platform: Platform, relay: u16) -> R<()> {
        accounts::locked(&self.accounts, move |a| {
            // A healthy account needs no switch. A missing Google binding is an error in rotate().
            a.auto(&home()?, &checked_cli(relay)?, platform, relay, accounts::Trigger::Check)?;
            Ok(())
        })
        .await
    }

    async fn poll(&self, app: &App, settings: &Settings) -> R<()> {
        if self.is_stopped().await {
            return Ok(());
        }
        let profile = get(app, settings.profile.as_deref().ok_or(PROFILE)?).map_err(|_| PROFILE)?;
        launched()?;
        let (relay, exit) = cockpit_exit(app, &profile).await?;
        // The user may have changed profiles, stopped the Hub, or disabled either switch during the exit check.
        {
            let state = self.state.lock().await;
            if state.stopped || state.settings != *settings {
                return Ok(());
            }
        }
        let mut result = Ok(());
        if settings.auto_agy {
            result = match crate::apps::antigravity_exit("agy", &exit) {
                Ok(()) => self.before_agy(relay, false).await,
                Err(e) => Err(e),
            };
        }
        if settings.auto_codex && self.auto.load(Ordering::Acquire) && !self.is_stopped().await {
            result = result.and(self.check(Platform::Codex, relay).await);
        }
        result
    }
}

async fn verify_binding(app: &App, profile: crate::Profile) -> Result<LaunchRoute, NetworkIssue> {
    crate::cockpit_route(app, &profile).await.map(|(route, _)| route)
}

pub(crate) fn setup(handle: tauri::AppHandle) {
    // Subscription expiry stops the quota poller. Keep watching for a later sign-in
    // or renewal independently, including while the window stays hidden in the tray.
    let binding_handle = handle.clone();
    tauri::async_runtime::spawn(async move {
        let app = binding_handle.state::<App>();
        let hub = &app.cockpit;
        while !hub.exiting.load(Ordering::Acquire) {
            let result = hub.change_binding(&app, BindingChange::Restore, |p| verify_binding(&app, p)).await;
            let retry = result.is_err() && app.account.logged_in() && !app.account.subscription_blocked();
            tokio::time::sleep(Duration::from_secs(if retry { 30 } else { 3 })).await;
        }
    });
    tauri::async_runtime::spawn(start_services(handle, None));
}

// Only an active /me for the same login may undo an expiry. Check and publish the poller under
// the same lock as stop(), so concurrent status replies cannot replace a live quota check.
pub(super) async fn start_services<Rt: tauri::Runtime>(
    handle: tauri::AppHandle<Rt>, renewal: Option<tokio_util::sync::CancellationToken>,
) {
    let app = handle.state::<App>();
    let hub = &app.cockpit;
    {
        let mut state = hub.state.lock().await;
        if hub.exiting.load(Ordering::Acquire) || app.account.subscription_blocked() || state.poller.is_some()
            || renewal.as_ref().map_or(state.stopped, |session| session.is_cancelled() || !state.stopped) {
            return;
        }
        state.stopped = false;
        hub.sync_agy_guard(&state);
        let cancel = tokio_util::sync::CancellationToken::new();
        let loop_cancel = cancel.clone();
        let app_handle = handle.clone();
        let task = tokio::spawn(async move {
            let app = app_handle.state::<App>();
            let hub = &app.cockpit;
            let mut last_check: Option<(Settings, std::time::Instant)> = None;
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                }
                let (s, agy_snapshot, limited) = {
                    let mut state = hub.state.lock().await;
                    if state.stopped {
                        break;
                    }
                    let limited = if state.settings.auto_agy {
                        home().ok().filter(|dir| state.limits.poll(dir))
                    } else {
                        None
                    };
                    (state.settings.clone(), state.agy_guard(), limited)
                };
                if let Some(dir) = limited {
                    if Hub::agy_still_allowed(&hub.agy_guard, &agy_snapshot) {
                        if let (Some(relay), Some(before)) = (agy::active_relay(), agy::email(&dir)) {
                            let guard = hub.agy_guard.clone();
                            let expected = agy_snapshot.clone();
                            let dir_for_relaunch = dir.clone();
                            let switched = accounts::locked(&hub.accounts, move |a| {
                                if !Hub::agy_still_allowed(&guard, &expected) {
                                    return Ok(false);
                                }
                                a.auto(
                                    &dir,
                                    &checked_cli(relay)?,
                                    Platform::Antigravity,
                                    relay,
                                    accounts::Trigger::AgyLimit(&before),
                                )
                            })
                            .await;
                            if matches!(switched, Ok(true)) {
                                agy::signal_relaunch(&dir_for_relaunch);
                            }
                        }
                    }
                }
                if !s.auto_codex && !s.auto_agy {
                    last_check = None;
                    continue;
                }
                if last_check.as_ref().is_some_and(|(prev, time)| *prev == s && time.elapsed() < Duration::from_secs(180)) {
                    continue;
                }
                last_check = Some((s.clone(), std::time::Instant::now()));
                let result = hub.poll(&app, &s).await;
                let mut state = hub.state.lock().await;
                if state.stopped {
                    break;
                }
                if state.settings == s {
                    state.check_error = result.err().map(|e| format!("Автопереключение. {e}"));
                }
            }
        });
        state.poller = Some((cancel, task));
    }
    hub.restore_server().await;
}

#[derive(Default, Serialize)]
struct BindingStatus {
    always_on: bool,
    binding_profile: Option<String>,
    binding_relay_port: Option<u16>,
    binding_strict_ok: bool,
    binding_ready: bool,
    binding_note: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Status {
    #[serde(flatten)]
    binding: BindingStatus,
    port: u16,
    listening: bool,
    auto_codex: bool,
    auto_agy: bool,
    mode: &'static str,
    mode_known: bool,
    mismatch: bool,
    provider_note: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    codex_sandbox_elevated: bool,
    error: Option<String>,
    running: bool,
    profile_matches: bool,
    install_error: Option<String>,
    version: Option<String>,
    native_port: Option<u16>,
    native_enabled: bool,
    native_ready: bool,
    native_error: Option<String>,
}

// Keep the three legacy mode strings. On a read/parse error the mode is only
// a hint from the runtime, and the original config error goes to the UI.
fn status_mode(selection: &R<config::Selection>, enabled: bool) -> (&'static str, bool) {
    match selection.as_ref().map(|s| s.provider.as_str()) {
        Ok(config::PROVIDER) => ("gateway", true),
        Ok("openai") => ("account", true),
        Ok(_) => ("other", true),
        Err(_) => (if enabled { "gateway" } else { "other" }, false),
    }
}

fn provider_status(mode: &str, known: bool, enabled: bool, gateway_matches: impl FnOnce() -> bool) -> (bool, Option<String>) {
    if !known {
        return (true, None);
    }
    match mode {
        "gateway" => (!enabled || !gateway_matches(), None),
        "account" if enabled => (false, Some("Сейчас Codex работает напрямую через OpenAI. Выбери «Шлюз Antidex», чтобы вернуть пул аккаунтов.".into())),
        _ => (false, None),
    }
}

fn cockpit_gui_pids(exe: &Path) -> Vec<u32> {
    let key = crate::connect::exe_key(&exe.with_file_name("cockpit-tools.exe"));
    crate::connect::sys::exes().into_iter().filter_map(|(pid, path)| (path == key).then_some(pid)).collect()
}

#[tauri::command]
pub(crate) async fn cockpit_status(
    handle: tauri::AppHandle, app: State<'_, App>, id: Option<String>, quick: Option<bool>,
) -> R<Status> {
    if app.cockpit.autostart_warning.load(Ordering::Acquire)
        && crate::desktop::autostart_status(handle).ok() == Some(true)
    {
        app.cockpit.autostart_warning.store(false, Ordering::Release);
    }
    status(&app, id, quick == Some(true), false).await
}

#[tauri::command]
pub(crate) async fn cockpit_always_on(
    handle: tauri::AppHandle, app: State<'_, App>, enabled: bool, id: Option<String>,
) -> R<Status> {
    let _work = app.start_work()?;
    let _cockpit = crate::ProgramChange::begin(["cockpit"])?;
    let change = if enabled {
        BindingChange::Enable(id.as_deref().filter(|s| !s.is_empty()).ok_or(PROFILE)?)
    } else {
        BindingChange::Disable
    };
    app.cockpit.change_binding(&app, change, |p| verify_binding(&app, p)).await?;
    if enabled {
        let failed = crate::desktop::autostart_set(handle, true).is_err();
        app.cockpit.autostart_warning.store(failed, Ordering::Release);
    }
    status(&app, id, true, enabled).await
}

async fn status(app: &App, id: Option<String>, quick: bool, check_strict: bool) -> R<Status> {
    let hub = &app.cockpit;
    let (s, listening, error) = {
        let state = hub.state.lock().await;
        (
            state.settings.clone(),
            state.server.as_ref().is_some_and(http::Server::alive),
            state.error.clone().or_else(|| state.check_error.clone()),
        )
    };
    let root = app.root.clone();
    let check_strict = check_strict || (s.always_on && !quick);
    let mut result = tokio::task::spawn_blocking(move || -> R<Status> {
        let home = home()?;
        let exe = accounts::executable();
        let mut binding = BindingStatus::default();
        if check_strict {
            let rules = crate::connect_rules();
            let exes = crate::strict_exes(&root, "cockpit", "").ok();
            binding.binding_strict_ok = crate::connect::current_status(
                rules.as_ref(), &crate::connect::rule_name("cockpit"), exes.as_deref(),
            ) == crate::connect::StrictStatus::On;
        }
        // A version probe can block for six seconds. Readiness polls never spawn the CLI.
        let version = exe.as_deref().ok().filter(|_| !quick).and_then(accounts::version);
        let launch = verified_launch().ok().filter(|l| exe.as_deref().is_ok_and(|cli| l.matches(id.as_deref(), cli)));
        let profile_matches = launch.is_some();
        let running = profile_matches || exe.as_deref().is_ok_and(|path| !cockpit_gui_pids(path).is_empty());
        let cfg = native(&home);
        let install_error = exe.err();
        let native_error = install_error.clone().or_else(|| match (&launch, &cfg) {
            (None, _) => Some(DESKTOP.into()),
            (_, Err(e)) => Some(e.clone()),
            (Some(l), Ok(n)) => n.key().err().or_else(|| {
                (!crate::loopback::loopback_allowed(n.port, &|pid| pid == l.pid)).then(|| START.into())
            }),
        });
        let contents = config::read(&codex_home(&home).join("config.toml"));
        let selection = contents.as_deref().map_err(Clone::clone).and_then(config::selection);
        let (mode, mode_known) = status_mode(&selection, listening || s.enabled);
        let (mismatch, provider_note) = provider_status(mode, mode_known, s.enabled, || {
            std::env::current_exe().is_ok_and(|exe|
                config::matches_gateway(contents.as_deref().unwrap_or_default(), s.port, &exe))
        });
        Ok(Status {
            binding,
            port: s.port,
            listening,
            auto_codex: s.auto_codex,
            auto_agy: s.auto_agy,
            mode,
            mode_known,
            mismatch,
            provider_note,
            model: selection.as_ref().ok().and_then(|s| s.model.clone()),
            effort: selection.as_ref().ok().and_then(|s| s.effort.clone()),
            codex_sandbox_elevated: cfg!(windows)
                && selection.as_ref().is_ok_and(|s| s.windows_sandbox.as_deref() == Some("elevated")),
            error: selection.err().or(error).or_else(|| {
                mismatch.then(|| "Настройки Codex и Antidex различаются. Выбери режим и нажми «Применить».".into())
            }),
            running,
            profile_matches,
            install_error,
            version,
            native_port: cfg.as_ref().ok().map(|c| c.port),
            native_enabled: cfg.is_ok_and(|c| c.enabled),
            native_ready: native_error.is_none(),
            native_error,
        })
    })
    .await
    .map_err(|_| "Не удалось проверить Cockpit Tools.")??;
    if check_strict {
        hub.strict_ok.store(result.binding.binding_strict_ok, Ordering::Release);
    }
    // Clear a stale auto-switch prompt once Cockpit is confirmed live via Antidex, and refresh
    // binding status in case the session or listener changed during a slow Firewall/CLI probe.
    let mut state = hub.state.lock().await;
    if result.native_ready && result.profile_matches
        && state.check_error.as_deref().is_some_and(|e| e.starts_with("Автопереключение."))
    {
        state.check_error = None;
        if result.error.as_deref().is_some_and(|e| e.starts_with("Автопереключение.")) {
            result.error = result.mismatch.then(|| {
                "Настройки Codex и Antidex различаются. Выбери режим и нажми «Применить».".into()
            });
        }
    }
    result.binding = state.binding_status(
        app, hub.strict_ok.load(Ordering::Acquire), hub.autostart_warning.load(Ordering::Acquire),
    );
    Ok(result)
}

fn focus_result(set_ok: bool, foreground: usize, target: usize) -> bool {
    set_ok && foreground != 0 && foreground == target
}

pub(crate) fn focus_pids(pids: &[u32]) -> bool {
    if pids.is_empty() {
        return false;
    }
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow, ShowWindow,
        SW_RESTORE,
    };
    struct Target<'a> {
        pids: &'a [u32],
        found: HWND,
    }
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let target = &mut *(lparam as *mut Target<'_>);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if target.pids.contains(&pid) && IsWindowVisible(hwnd) != 0 {
            target.found = hwnd;
            return 0;
        }
        1
    }
    let mut target = Target { pids, found: std::ptr::null_mut() };
    unsafe {
        EnumWindows(Some(each), (&mut target as *mut Target<'_>) as LPARAM);
        if !target.found.is_null() {
            ShowWindow(target.found, SW_RESTORE);
            let set_ok = SetForegroundWindow(target.found) != 0;
            let foreground = GetForegroundWindow();
            return focus_result(set_ok, foreground as usize, target.found as usize);
        }
    }
    false
}

// A tray app also owns invisible event sinks. Only consider unowned application
// windows, preferring the Cockpit title over an incidental visible window.
fn window_rank(owned: bool, ex_style: u32, visible: bool, title: &str) -> Option<(bool, bool)> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{WS_EX_APPWINDOW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW};
    if owned || ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE) != 0 {
        return None;
    }
    let main = title.to_ascii_lowercase().contains("cockpit") || ex_style & WS_EX_APPWINDOW != 0;
    (visible || main).then_some((main, visible))
}

fn focus_cockpit(pids: &[u32]) -> bool {
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, FlashWindowEx, GetForegroundWindow, GetWindow, GetWindowLongW, GetWindowTextW,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindowAsync,
        FLASHWINFO, FLASHW_TRAY, GWL_EXSTYLE, GW_OWNER, SW_RESTORE, SW_SHOW,
    };
    struct Target<'a> {
        pids: &'a [u32],
        best: Option<((bool, bool), HWND, u32)>,
    }
    unsafe extern "system" fn each(hwnd: HWND, param: LPARAM) -> BOOL {
        let target = &mut *(param as *mut Target<'_>);
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if target.pids.contains(&pid) {
            let mut title = [0u16; 256];
            let len = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
            if let Some(rank) = window_rank(
                !GetWindow(hwnd, GW_OWNER).is_null(),
                GetWindowLongW(hwnd, GWL_EXSTYLE) as u32,
                IsWindowVisible(hwnd) != 0,
                &String::from_utf16_lossy(&title[..len as usize]),
            ) {
                if target.best.is_none_or(|(best, ..)| rank > best) {
                    target.best = Some((rank, hwnd, pid));
                }
            }
        }
        1
    }
    if pids.is_empty() {
        return false;
    }
    let mut target = Target { pids, best: None };
    unsafe {
        // The verified process can precede its WebView window on a cold start.
        // Wait only for creation. A denied activation never starts another process.
        for attempt in 0..=20 {
            if attempt != 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            EnumWindows(Some(each), (&mut target as *mut Target<'_>) as LPARAM);
            if target.best.is_some() {
                break;
            }
        }
        let Some((_, hwnd, pid)) = target.best else { return false };
        let still_owned = || {
            let mut owner = 0;
            GetWindowThreadProcessId(hwnd, &mut owner);
            owner == pid
        };
        if !still_owned() {
            return false;
        }
        if IsIconic(hwnd) != 0 {
            ShowWindowAsync(hwnd, SW_RESTORE);
        } else if IsWindowVisible(hwnd) == 0 {
            ShowWindowAsync(hwnd, SW_SHOW);
        }
        for _ in 0..2 {
            if !still_owned() {
                return false;
            }
            SetForegroundWindow(hwnd);
            std::thread::sleep(Duration::from_millis(60));
            if GetForegroundWindow() == hwnd && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 && still_owned() {
                return true;
            }
        }
        if still_owned() {
            FlashWindowEx(&FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_TRAY,
                uCount: 3,
                dwTimeout: 0,
            });
        }
    }
    false
}

#[tauri::command]
pub(crate) async fn cockpit_focus() -> R<bool> {
    tokio::task::spawn_blocking(|| {
        if let Ok((pid, _)) = launched() {
            return Ok(focus_cockpit(&[pid]));
        }
        let Ok(exe) = accounts::executable() else { return Ok(false) };
        Ok(focus_cockpit(&cockpit_gui_pids(&exe)))
    })
    .await
    .map_err(|_| "Не удалось переключиться на Cockpit Tools.")?
}

#[tauri::command]
pub(crate) async fn cockpit_free_port(from: u16) -> R<u16> {
    let native_port = native(&home()?).ok().map(|c| c.port);
    for port in (from.saturating_add(1).max(1024)..=65535).take(100) {
        if Some(port) != native_port && http::bind(port).await.is_ok() {
            return Ok(port);
        }
    }
    http::bind(0).await?.local_addr().map(|a| a.port()).map_err(crate::e)
}

#[tauri::command]
pub(crate) async fn cockpit_apply(
    app: State<'_, App>,
    id: Option<String>,
    mode: String,
    port: u16,
    auto_codex: bool,
    auto_agy: bool,
) -> R<()> {
    if auto_codex || auto_agy {
        get(&app, id.as_deref().ok_or(PROFILE)?)?;
    }
    let _cockpit = crate::ProgramChange::begin(["cockpit"])?;
    let enabled = match mode.as_str() {
        "gateway" => true,
        "account" => false,
        "other" => return app.cockpit.apply_quotas(&app.root, id, auto_codex, auto_agy).await,
        _ => return Err("Выбери способ входа в Codex.".into()),
    };
    if port < 1024 {
        return Err("Выбери порт от 1024 до 65535.".into());
    }
    let mut state = app.cockpit.state.lock().await;
    let next = Settings { port, enabled, auto_codex, auto_agy, profile: id, ..state.settings.clone() };
    let file = codex_home(&home()?).join("config.toml");
    apply_settings(
        &app.cockpit,
        &app.root,
        &mut state,
        next,
        move |changes| {
            let exe = std::env::current_exe().map_err(crate::e)?;
            changes.apply(&file, enabled.then_some(port), &exe, None)
        },
        async { Ok(()) },
    )
    .await
}

/// A new listener is already usable by a spawning Codex process. On failure it is
/// dropped here, while the original listener (including any open streams) stays intact.
async fn apply_settings(
    hub: &Hub,
    root: &Path,
    state: &mut Runtime,
    next: Settings,
    configure_codex: impl FnOnce(&mut config::Changes) -> R<()> + Send + 'static,
    launch: impl Future<Output = R<()>>,
) -> R<()> {
    let new_server = if next.enabled && !state.server.as_ref().is_some_and(|s| s.alive() && s.port == next.port) {
        Some(hub.start(next.port).await?)
    } else {
        None
    };
    hub.persist(root, &next, configure_codex, launch).await?;
    if new_server.is_some() || !next.enabled {
        state.server = new_server;
    }
    state.set_settings(next);
    hub.sync_agy_guard(state);
    state.error = None;
    state.check_error = None;
    hub.auto.store(state.settings.auto_codex, Ordering::Release);
    Ok(())
}

fn save_settings(
    path: &Path,
    saved: String,
    configure_codex: impl FnOnce(&mut config::Changes) -> R<()>,
) -> R<config::Changes> {
    let mut changes = config::Changes::default();
    changes.save(path, saved)?;
    if let Err(error) = configure_codex(&mut changes) {
        return Err(changes.rollback(error));
    }
    Ok(changes)
}

async fn launch_cli(handle: &tauri::AppHandle, app: &App, id: &str, command: LaunchCommand) -> R<()> {
    crate::launch_connected(handle, app, id.into(), "terminal".into(), None, false, None, command)
        .await
        .map(drop)
        .map_err(|error| crate::launch_error_text(&error))
}

#[tauri::command]
pub(crate) async fn cockpit_launch_codex_cli(
    handle: tauri::AppHandle,
    app: State<'_, App>,
    id: String,
    effort: Option<String>,
) -> R<String> {
    if let Some(value) = &effort {
        config::validate_effort(value)?;
    }
    let profile = get(&app, &id)?;
    let _work = app.start_work()?;
    let _cockpit = crate::ProgramChange::begin(["cockpit"])?;
    launched()?;
    let home = home()?;
    let api = native(&home)?;
    api.key()?;
    // Fail before changing the user's config if the CLI is missing or Cockpit uses a different profile.
    crate::apps_catalogue::prepare_terminal(true, Some("codex"))?;
    let (relay, _) = cockpit_exit(&app, &profile).await?;
    if route(api.port)? != relay {
        return Err(DESKTOP.into());
    }

    let dir = codex_home(&home);
    let file = dir.join("config.toml");
    let exe = std::env::current_exe().map_err(crate::e)?;
    let mut state = app.cockpit.state.lock().await;
    let next = state.settings.for_codex(&id);
    let port = next.port;
    let detail = effort.as_ref().map(|value| format!(" (глубина рассуждения {value})")).unwrap_or_default();
    apply_settings(
        &app.cockpit,
        &app.root,
        &mut state,
        next,
        move |changes| changes.apply(&file, Some(port), &exe, effort.as_deref()),
        launch_cli(&handle, &app, &id, LaunchCommand::CockpitCodex(dir)),
    )
    .await?;
    Ok(format!("Codex CLI (GPT) запущен через шлюз 127.0.0.1:{port}{detail}."))
}

#[tauri::command]
pub(crate) async fn cockpit_launch_google_cli(handle: tauri::AppHandle, app: State<'_, App>, id: String) -> R<String> {
    let _work = app.start_work()?;
    let _cockpit = crate::ProgramChange::begin(["cockpit"])?;
    let relay = checked(&app, Some(&id), Platform::Antigravity).await?;
    checked_cli(relay)?;
    crate::apps_catalogue::prepare_terminal(true, Some("agy"))?;
    let launch = launch_cli(&handle, &app, &id, LaunchCommand::CockpitGoogle);
    app.cockpit.enable_google(&app.root, &home()?, &id, launch).await?;
    Ok("Antigravity CLI (Google) запущен через пул Cockpit с автопереключением аккаунтов.".into())
}

async fn checked(app: &App, id: Option<&str>, p: Platform) -> R<u16> {
    let profile = get(app, id.ok_or(PROFILE)?)?;
    let (relay, exit) = cockpit_exit(app, &profile).await?;
    if p == Platform::Antigravity {
        crate::apps::antigravity_exit("agy", &exit)?;
    }
    Ok(relay)
}

#[tauri::command]
pub(crate) async fn cockpit_accounts(
    app: State<'_, App>,
    platform: Platform,
    id: Option<String>,
    refresh: bool,
) -> R<accounts::Group> {
    let relay = if refresh { Some(checked(&app, id.as_deref(), platform).await?) } else { None };
    accounts::locked(&app.cockpit.accounts, move |a| {
        let cli = match relay {
            Some(port) => checked_cli(port)?,
            None => accounts::executable()?,
        };
        Ok(a.group(&home()?, &cli, platform, relay))
    })
    .await
}

#[tauri::command]
pub(crate) async fn cockpit_switch(
    app: State<'_, App>,
    platform: Platform,
    id: Option<String>,
    account_id: String,
) -> R<()> {
    let relay = checked(&app, id.as_deref(), platform).await?;
    accounts::locked(&app.cockpit.accounts, move |a| {
        let dir = home()?;
        a.manual(&dir, &checked_cli(relay)?, platform, &account_id, relay)?;
        if platform == Platform::Antigravity {
            agy::signal_relaunch(&dir);
        }
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_provider_is_an_informational_choice_and_invalid_gateways_still_warn() {
        let check = |text: &str, enabled: bool, port, exe: &str| {
            let (mode, known) = status_mode(&config::selection(text), enabled);
            let (mismatch, note) = provider_status(mode, known, enabled, || config::matches_gateway(text, port, Path::new(exe)));
            (mode, known, mismatch, note)
        };
        let exe = r"C:\Antidex\anon-client.exe";
        for text in ["", "model_provider = 'openai'"] {
            let (mode, known, mismatch, note) = check(text, true, 58000, exe);
            assert_eq!((mode, known, mismatch), ("account", true, false));
            assert!(note.unwrap().contains("напрямую через OpenAI"));
            assert_eq!(check(text, false, 58000, exe), ("account", true, false, None));
        }
        let gateway = config::render("", Some(58000), exe).unwrap();
        assert_eq!(check(&gateway, true, 58000, exe), ("gateway", true, false, None));
        assert!(check(&gateway, false, 58000, exe).2);
        assert!(check(&gateway, true, 58001, exe).2);
        assert!(check(&gateway, true, 58000, "stale.exe").2);
        assert_eq!(check("[", false, 58000, exe), ("other", false, true, None));
    }

    // Keep real account/relay lifetimes, replacing only the remote exit probe.
    async fn local_route(app: &App, p: crate::Profile) -> Result<crate::LaunchRoute, crate::NetworkIssue> {
        let (port, generation) = crate::start_relay_claimed(app, &p, crate::Upstream::Gateway(app.account.clone()), false).await?;
        match app.relays.launch_route_for_generation(&p.id, port, generation, &app.account).await {
            Ok(route) => Ok(route),
            Err(err) => {
                app.relays.release_claim(&p.id, generation).await;
                Err(err)
            }
        }
    }

    #[tokio::test]
    async fn confirmed_renewal_restores_one_codex_server_and_one_quota_poller() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let mut app = crate::tests::cockpit_test_app(dir.path());
        let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        app.account = Arc::new(crate::account::tests::signed_in(api.local_addr().unwrap()));
        tokio::spawn(async move {
            for active in [false, true, true] {
                let (mut client, _) = api.accept().await.unwrap();
                client.read(&mut [0; 4096]).await.unwrap();
                let body = format!(r#"{{"subscription":{{"active":{active}}}}}"#);
                client.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
        });
        let tauri = tauri::test::mock_app();
        tauri.manage(app);
        let app = tauri.state::<App>();
        let hub = &app.cockpit;
        let port = http::bind(0).await.unwrap().local_addr().unwrap().port();
        hub.state.lock().await.set_settings(Settings { enabled: true, port, ..Settings::default() });
        hub.restore_server().await;
        assert!(hub.state.lock().await.server.as_ref().is_some_and(http::Server::alive));
        hub.stop().await;
        let status = || crate::account_status(tauri.handle().clone(), tauri.state());
        assert!(!status().await.unwrap().me.unwrap().active);
        assert!(hub.is_stopped().await);
        // A renewal can arrive while expire_subscription still owns the lifecycle lock.
        let cleanup = crate::CAGE_LIFECYCLE.lock().await;
        assert!(app.account.begin_expiry());
        let expired = app.account.subscription_revision();
        let (renewed, ()) = tokio::join!(biased; status(), async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while app.account.subscription_revision() == expired {
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            app.account.finish_expiry();
            drop(cleanup);
        });
        assert!(renewed.unwrap().me.unwrap().active);
        let first = {
            let state = hub.state.lock().await;
            assert!(!state.stopped && state.server.as_ref().is_some_and(http::Server::alive));
            state.poller.as_ref().unwrap().0.clone()
        };
        assert!(status().await.unwrap().me.unwrap().active);
        assert!(!first.is_cancelled());
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        hub.stop().await;
        assert!(first.is_cancelled());
    }

    #[tokio::test]
    async fn deleting_the_bound_profile_clears_the_pin_and_stops_restore_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let tauri = tauri::test::mock_app();
        tauri.manage(crate::tests::cockpit_test_app(dir.path()));
        let app = tauri.state::<App>();
        let hub = &app.cockpit;
        let mut other = get(&app, "p").unwrap();
        other.id = "other".into();
        app.list.lock().unwrap().push(other);
        hub.change_binding(&app, BindingChange::Enable("p"), |p| local_route(&app, p)).await.unwrap();
        crate::delete_profile(tauri.state(), "other".into()).await.unwrap();
        assert!(hub.state.lock().await.binding_ready(&app));
        let profiles = dir.path().join("profiles.json");
        let saved = std::fs::read(&profiles).unwrap();
        std::fs::write(&profiles, b"broken").unwrap();
        assert!(crate::delete_profile(tauri.state(), "p".into()).await.is_err());
        assert!(hub.state.lock().await.binding_ready(&app));
        assert_eq!(Hub::restore(dir.path()).relay_pin("p").unwrap(), hub.relay_pin("p").unwrap());
        std::fs::write(&profiles, saved).unwrap();
        crate::delete_profile(tauri.state(), "p".into()).await.unwrap();
        assert_eq!(hub.relay_pin("p").unwrap(), (false, None));
        hub.change_binding(&app, BindingChange::Restore, |_| async {
            panic!("must not probe a deleted profile")
        }).await.unwrap();
        let restored = Hub::restore(dir.path());
        let state = restored.state.lock().await;
        assert!(!state.settings.always_on);
        assert!(state.settings.binding_profile.is_none());
        assert!(state.settings.binding_relay_port.is_none());
        assert!(state.settings.binding_route_id.is_none());
    }

    #[tokio::test]
    async fn changing_cockpit_grants_preserves_shared_relay_and_rechecks_the_exact_route() {
        let dir = tempfile::tempdir().unwrap();
        let app = &crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        let p = get(app, "p").unwrap();
        let grant = serde_json::from_value(serde_json::json!({"app_key":"cockpit-tools","country":"FR"})).unwrap();
        hub.change_binding(app, BindingChange::Enable("p"), |p| local_route(app, p)).await.unwrap();
        let shared = local_route(app, p.clone()).await.unwrap();
        assert!(hub.select_grant("p", Some(&grant)));
        let ordinary = local_route(app, p.clone()).await.unwrap();
        assert_eq!(ordinary.port, shared.port);
        shared.check(&app.account, "p").unwrap();
        assert!(!hub.state.lock().await.binding_ready(app));

        hub.change_binding(app, BindingChange::Restore, |p| async move {
            let up = crate::Upstream::GatewayApp(app.account.clone(), "cockpit-tools".into());
            let port = crate::start_relay(app, &p, up).await?;
            app.relays.launch_route("p#app:cockpit-tools", port, &app.account).await
        }).await.unwrap();
        let dedicated = hub.state.lock().await.settings.binding_relay_port.unwrap();
        assert_ne!(dedicated, shared.port);
        assert!(hub.state.lock().await.binding_ready(app));
        let old = app.relays.launch_route("p#app:cockpit-tools", dedicated, &app.account).await.unwrap();
        assert!(old.check(&app.account, "p").is_err());
        assert!(hub.select_grant("p", None));
        assert!(!hub.state.lock().await.binding_ready(app));
        assert_eq!(local_route(app, p).await.unwrap().port, shared.port);
        assert!(hub.change_binding(app, BindingChange::Restore, |_| async {
            Err(NetworkIssue::ExitUnavailable)
        }).await.is_err());
        old.check(&app.account, "p#app:cockpit-tools").unwrap();
        shared.check(&app.account, "p").unwrap();
        hub.change_binding(app, BindingChange::Restore, |p| local_route(app, p)).await.unwrap();
        assert_eq!(hub.state.lock().await.settings.binding_relay_port, Some(shared.port));
        assert!(hub.state.lock().await.binding_ready(app));
        shared.check(&app.account, "p").unwrap();
        assert!(app.relays.launch_route("p#app:cockpit-tools", dedicated, &app.account).await.is_err());
    }

    #[test]
    fn a_saved_binding_cannot_reserve_another_profiles_route() {
        for id in ["other", "other#app:cockpit-tools", "p#app:bad/key", "p#cage"] {
            let pin = Settings::default().with_binding("p", id, 12345).pin_for("p");
            assert_eq!(pin.relay_id(), "p");
            assert_eq!(pin.port, None);
        }
    }

    #[tokio::test]
    async fn moving_always_on_to_another_profile_preserves_its_live_program() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let mut b = get(&app, "p").unwrap();
        b.id = "b".into();
        app.list.lock().unwrap().push(b.clone());
        let hub = &app.cockpit;
        let change = |action| hub.change_binding(&app, action, |p| local_route(&app, p));
        change(BindingChange::Enable("p")).await.unwrap();
        let program = local_route(&app, b).await.unwrap();
        change(BindingChange::Disable).await.unwrap();
        change(BindingChange::Enable("b")).await.unwrap();
        program.check(&app.account, "b").unwrap();
        let state = hub.state.lock().await;
        assert_eq!(state.settings.binding_profile.as_deref(), Some("b"));
        assert_eq!(state.settings.binding_relay_port, Some(program.port));
        assert!(state.binding_ready(&app));
    }

    #[tokio::test]
    async fn always_on_enable_disable_and_reenable_keep_one_pin_and_leave_codex_alone() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        let file = dir.path().join("config.toml");
        std::fs::write(&file, "model = 'keep'").unwrap();
        hub.apply_quotas(&app.root, Some("other".into()), true, false).await.unwrap();
        let change = |action| hub.change_binding(&app, action, |p| local_route(&app, p));
        change(BindingChange::Enable("p")).await.unwrap();
        let path = dir.path().join("cockpit-gateway.json");
        let read = || serde_json::from_str::<Settings>(&config::read(&path).unwrap()).unwrap();
        let first = read();
        let port = first.binding_relay_port.unwrap();
        assert!(first.always_on && first.auto_codex && !first.enabled);
        assert_eq!(first.profile.as_deref(), Some("other"));
        assert_eq!(first.binding_profile.as_deref(), Some("p"));
        assert!(hub.state.lock().await.binding_ready(&app));
        change(BindingChange::Disable).await.unwrap();
        assert!(!read().always_on);
        assert!(!hub.state.lock().await.binding_ready(&app));
        app.relays.stop_all().await;
        let busy = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let err = change(BindingChange::Enable("p")).await.unwrap_err();
        assert!(err.contains(&port.to_string()) && err.contains("занят"));
        assert!(!read().always_on);
        drop(busy);
        change(BindingChange::Enable("p")).await.unwrap();
        assert!(read() == first);
        assert_eq!(std::fs::read_to_string(file).unwrap(), "model = 'keep'");
        app.relays.stop_all().await;
    }

    #[tokio::test]
    async fn always_on_session_loss_without_logout_ipc_stops_a_team_relay() {
        let dir = tempfile::tempdir().unwrap();
        let app = &crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        hub.change_binding(app, BindingChange::Enable("p"), |p| async move {
            let up = crate::Upstream::Direct(crate::profiles::ProxyCfg {
                kind: "http".into(), host: "127.0.0.1".into(), port: 9, user: String::new(), pass: String::new(),
            });
            let port = crate::start_relay(app, &p, up).await?;
            app.relays.launch_route("p", port, &app.account).await
        }).await.unwrap();
        let port = hub.state.lock().await.settings.binding_relay_port.unwrap();
        app.account.logout();
        // A server-side rejection can end the session outside the logout command.
        let result = hub.change_binding(app, BindingChange::Restore, |_| async {
            panic!("must not verify an inactive account")
        }).await;
        assert!(result.is_err());
        assert!(app.relays.launch_route("p", port, &app.account).await.is_err());
    }

    #[tokio::test]
    async fn always_on_never_replaces_a_pin_with_a_different_live_route() {
        let dir = tempfile::tempdir().unwrap();
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        let saved = Settings::default().with_binding("p", "p", port);
        let path = dir.path().join("cockpit-gateway.json");
        std::fs::write(&path, serde_json::to_string(&saved).unwrap()).unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        // A grant changing during verification must not turn a valid *other*
        // listener into Cockpit's new pinned port.
        let other = app.relays.ensure("p", crate::Upstream::Gateway(app.account.clone()), None).await.unwrap();
        let result = hub.change_binding(&app, BindingChange::Restore, |_| {
            app.relays.launch_route("p", other, &app.account)
        }).await;
        assert!(result.is_err());
        assert!(!hub.state.lock().await.binding_ready(&app));
        assert!(serde_json::from_str::<Settings>(&config::read(&path).unwrap()).unwrap() == saved);
        app.relays.stop_all().await;
    }

    #[tokio::test]
    async fn always_on_status_distinguishes_the_route_from_firewall_and_autostart() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        hub.change_binding(&app, BindingChange::Enable("p"), |p| local_route(&app, p)).await.unwrap();
        let state = hub.state.lock().await;
        let snapshot = |strict, warning| serde_json::to_value(state.binding_status(&app, strict, warning)).unwrap();
        let ready = snapshot(false, true);
        assert_eq!(ready["always_on"], true);
        assert_eq!(ready["binding_profile"], "p");
        assert_eq!(ready["binding_relay_port"], state.binding_route.as_ref().unwrap().port);
        assert_eq!(ready["binding_ready"], true);
        assert_eq!(ready["binding_strict_ok"], false);
        assert!(ready["binding_note"].as_str().unwrap().contains("автозапуск"));
        assert!(snapshot(true, false)["binding_note"].is_null());
        app.relays.stop_all().await;
        let stopped = snapshot(true, false);
        assert_eq!(stopped["binding_ready"], false);
        assert_eq!(stopped["binding_strict_ok"], true);
    }

    #[tokio::test]
    async fn always_on_failed_save_cannot_publish_or_leave_an_uncommitted_listener() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        std::fs::create_dir(app.root.join("cockpit-gateway.json")).unwrap();
        let hub = &app.cockpit;
        let result = hub.change_binding(&app, BindingChange::Enable("p"), |p| local_route(&app, p)).await;
        assert!(result.is_err());
        let state = hub.state.lock().await;
        assert!(!state.settings.always_on && !state.binding_ready(&app));
        let port = std::fs::read_to_string(app.store.profile_dir("p").join("relay.port")).unwrap();
        assert!(app.relays.launch_route("p", port.parse().unwrap(), &app.account).await.is_err());
    }

    #[tokio::test]
    async fn always_on_failed_save_keeps_a_concurrently_joined_shared_listener_alive() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        std::fs::create_dir(app.root.join("cockpit-gateway.json")).unwrap();
        let hub = &app.cockpit;
        let app_ref = &app;
        let result = hub.change_binding(&app, BindingChange::Enable("p"), |p| async move {
            let route = local_route(app_ref, p.clone()).await?;
            // Another program concurrently joins the same shared profile listener before persist fails.
            let joined = app_ref.relays.ensure(&p.id, crate::Upstream::Gateway(app_ref.account.clone()), Some(route.port)).await.unwrap();
            assert_eq!(joined, route.port);
            Ok(route)
        }).await;
        assert!(result.is_err());
        let port: u16 = std::fs::read_to_string(app.store.profile_dir("p").join("relay.port")).unwrap().parse().unwrap();
        assert!(app.relays.launch_route("p", port, &app.account).await.is_ok());
        app.relays.stop_all().await;
    }

    #[tokio::test]
    async fn always_on_re_enable_keeps_a_live_shared_listener_on_another_port() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        let old_busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_port = old_busy.local_addr().unwrap().port();
        drop(old_busy);
        // Simulate a previously disabled Always-On remembering an older free port while a live shared listener runs on another port.
        let saved = Settings {
            always_on: false,
            binding_profile: Some("p".into()),
            binding_relay_port: Some(old_port),
            binding_route_id: Some("p".into()),
            ..Settings::default()
        };
        std::fs::write(dir.path().join("cockpit-gateway.json"), serde_json::to_string(&saved).unwrap()).unwrap();
        {
            let mut state = hub.state.lock().await;
            state.set_settings(saved);
        }
        let live_port = app.relays.ensure("p", crate::Upstream::Gateway(app.account.clone()), None).await.unwrap();
        assert_ne!(live_port, old_port);
        // A pinned request for the stale port must fail closed without tearing down the live listener.
        assert!(app.relays.ensure_pinned("p", crate::Upstream::Gateway(app.account.clone()), old_port).await.is_err());
        assert!(app.relays.launch_route("p", live_port, &app.account).await.is_ok());
        // Re-enabling Always-On adopts the live listener cleanly without interrupting it.
        hub.change_binding(&app, BindingChange::Enable("p"), |p| local_route(&app, p)).await.unwrap();
        assert_eq!(hub.state.lock().await.settings.binding_relay_port, Some(live_port));
        assert!(app.relays.launch_route("p", live_port, &app.account).await.is_ok());
        app.relays.stop_all().await;
    }

    #[tokio::test]
    async fn always_on_restore_requires_a_session_and_drains_on_logout_or_expiry() {
        for expired in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = busy.local_addr().unwrap().port();
            let saved = Settings::default().with_binding("p", "p", port);
            std::fs::write(dir.path().join("cockpit-gateway.json"), serde_json::to_string(&saved).unwrap()).unwrap();
            let app = crate::tests::cockpit_test_app(dir.path());
            let hub = &app.cockpit;
            drop(busy);
            hub.change_binding(&app, BindingChange::Restore, |p| local_route(&app, p)).await.unwrap();
            assert!(hub.state.lock().await.binding_ready(&app));
            assert!(app.relays.launch_route("p", port, &app.account).await.is_ok());
            if expired {
                app.account.payment_required(app.account.session_end().as_ref());
                assert!(app.account.begin_expiry());
                app.relays.stop_subscription().await;
                hub.pause_binding(&app).await;
                app.account.finish_expiry();
            } else {
                app.account.logout();
                hub.pause_binding(&app).await;
                crate::stop_logout_relays(&app.relays).await;
            }
            assert!(!hub.state.lock().await.binding_ready(&app));
            let _free = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            let retry = hub.change_binding(&app, BindingChange::Restore, |_| async {
                panic!("an inactive session must not start a relay")
            }).await;
            assert!(retry.is_err());
            let state = hub.state.lock().await;
            assert!(state.settings == saved);
            let note = state.binding_note.as_deref().unwrap();
            assert!(note.contains(if expired { "подписк" } else { "Войди" }));
        }
    }

    #[tokio::test]
    async fn always_on_shutdown_drains_the_pin_and_rejects_late_relay_starts() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        let hub = &app.cockpit;
        hub.change_binding(&app, BindingChange::Enable("p"), |p| local_route(&app, p)).await.unwrap();
        let port = hub.state.lock().await.settings.binding_relay_port.unwrap();
        hub.shutdown_binding(&app).await;
        assert!(app.relays.launch_route("p", port, &app.account).await.is_err());
        // A request which passed its account check before Exit must not reopen the listener.
        assert!(local_route(&app, get(&app, "p").unwrap()).await.is_err());
        let _free = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    }

    #[tokio::test]
    async fn always_on_invalid_codex_port_cannot_remove_the_relay_pin() {
        let dir = tempfile::tempdir().unwrap();
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        let settings = Settings { port: 0, enabled: true, ..Settings::default().with_binding("p", "p", port) };
        std::fs::write(dir.path().join("cockpit-gateway.json"), serde_json::to_string(&settings).unwrap()).unwrap();
        let app = crate::tests::cockpit_test_app(dir.path());
        app.cockpit.restore_server().await;
        assert!(app.cockpit.state.lock().await.server.is_none());
        let result = local_route(&app, get(&app, "p").unwrap()).await;
        assert!(matches!(result, Err(NetworkIssue::RelayFailed)));
    }

    #[tokio::test]
    async fn always_on_survives_gateway_edits_and_defaults_off_for_legacy_settings() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cockpit-gateway.json");
        std::fs::write(&path, r#"{"port":58765,"auto_agy":true,"profile":"quotas"}"#).unwrap();
        let hub = Hub::restore(temp.path());
        let legacy = serde_json::to_value(&hub.state.lock().await.settings).unwrap();
        assert_eq!(legacy["always_on"], false);
        assert!(legacy["binding_profile"].is_null() && legacy["binding_relay_port"].is_null());

        std::fs::write(&path, r#"{"port":58765,"always_on":true,"binding_profile":"bound","binding_relay_port":51234}"#).unwrap();
        let hub = Hub::restore(temp.path());
        hub.apply_quotas(temp.path(), Some("quotas".into()), true, false).await.unwrap();
        let saved: serde_json::Value = serde_json::from_str(&config::read(&path).unwrap()).unwrap();
        assert_eq!(saved["always_on"], true);
        assert_eq!(saved["binding_profile"], "bound");
        assert_eq!(saved["binding_relay_port"], 51234);
        assert_eq!(saved["port"], 58765);
        assert_eq!(saved["profile"], "quotas");
    }

    #[tokio::test]
    async fn unreadable_codex_config_does_not_stop_or_rebind_gateway_on_quota_apply() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let hub = Hub::default();
        let server = http::start(
            http::bind(0).await.unwrap(),
            http::Bridge {
                home: root.into(),
                cli: None,
                token: "test".into(),
                accounts: hub.accounts.clone(),
                auto: hub.auto.clone(),
                route: |_| Err("offline".into()),
            },
        ).unwrap();
        let port = server.port;
        {
            let mut state = hub.state.lock().await;
            state.settings = Settings { enabled: true, port, ..Settings::default() };
            state.server = Some(server);
        }
        let path = root.join("config.toml");
        std::fs::create_dir(&path).unwrap();
        let selection = config::read(&path).and_then(|s| config::selection(&s));
        assert!(selection.is_err());
        assert_eq!(status_mode(&selection, true), ("gateway", false));
        assert_eq!(status_mode(&config::selection("["), true), ("gateway", false));
        assert_eq!(status_mode(&config::selection("model_provider = 'custom'"), true), ("other", true));
        assert_eq!(status_mode(&config::selection(""), true), ("account", true));
        hub.apply_quotas(root, Some("selected".into()), true, false).await.unwrap();
        let state = hub.state.lock().await;
        let saved: Settings = serde_json::from_str(&config::read(&root.join("cockpit-gateway.json")).unwrap()).unwrap();
        assert!(saved == state.settings && saved.enabled && saved.auto_codex && saved.port == port);
        assert!(state.server.as_ref().is_some_and(|s| s.alive() && s.port == port));
        assert!(hub.auto.load(Ordering::Acquire) && path.is_dir());
        assert!(http::bind(port).await.is_err());
    }

    #[test]
    fn codex_launch_keeps_gateway_port_and_antigravity_switch() {
        let defaults = Settings::default().for_codex("first");
        assert_eq!(defaults.port, 58270);
        assert!(defaults.enabled && defaults.auto_codex && !defaults.auto_agy);

        let saved = Settings { port: 58765, auto_agy: true, profile: Some("old".into()), ..Settings::default() };
        let next = saved.for_codex("selected");
        let restored: Settings = serde_json::from_str(&serde_json::to_string(&next).unwrap()).unwrap();
        assert_eq!(restored.port, 58765);
        assert_eq!(restored.profile.as_deref(), Some("selected"));
        assert!(restored.enabled && restored.auto_codex && restored.auto_agy);
        assert!(restored.for_codex("selected") == restored);
    }

    #[test]
    fn codex_home_uses_only_an_existing_absolute_codex_home() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("user");
        let configured = temp.path().join("custom-codex");
        std::fs::create_dir_all(&configured).unwrap();
        let file = configured.join("config.toml");
        std::fs::write(&file, "").unwrap();

        assert_eq!(codex_home_from(&home, Some(&configured)), configured);
        assert_eq!(codex_home_from(&home, None), home.join(".codex"));
        assert_eq!(codex_home_from(&home, Some(&file)), home.join(".codex"));
        assert_eq!(codex_home_from(&home, Some(Path::new("relative"))), home.join(".codex"));
        assert_eq!(codex_home_from(&home, Some(&temp.path().join("missing"))), home.join(".codex"));
    }

    #[tokio::test]
    async fn codex_spawn_failure_restores_files_and_preserves_the_live_runtime() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let gateway = root.join("cockpit-gateway.json");
        let file = root.join("config.toml");
        let backup = file.with_extension("toml.antidex.bak");
        let original = "\u{feff}model = 'gpt-custom' # keep\r\n";
        let hub = Hub::default();
        let server = http::start(
            http::bind(0).await.unwrap(),
            http::Bridge {
                home: root.into(),
                cli: None,
                token: "test".into(),
                accounts: hub.accounts.clone(),
                auto: hub.auto.clone(),
                route: |_| Err("offline".into()),
            },
        )
        .unwrap();
        let port = server.port;
        let old = Settings { port, enabled: true, profile: Some("old".into()), ..Settings::default() };
        let saved = serde_json::to_string(&old).unwrap();
        let mut state = hub.state.lock().await;
        state.settings = old.clone();
        state.server = Some(server);
        state.error = Some("old error".into());
        state.check_error = Some("old check".into());
        for existing in [false, true] {
            if existing {
                std::fs::write(&gateway, &saved).unwrap();
                std::fs::write(&file, original).unwrap();
                std::fs::write(&backup, "older backup").unwrap();
            }
            let target = file.clone();
            let result = apply_settings(
                &hub,
                root,
                &mut state,
                old.for_codex("selected"),
                move |changes| changes.apply(&target, Some(port), Path::new("test.exe"), Some("high")),
                async {
                    let staged: Settings = serde_json::from_str(&config::read(&gateway)?).unwrap();
                    assert!(staged == old.for_codex("selected"));
                    assert!(config::matches_gateway(&config::read(&file)?, port, Path::new("test.exe")));
                    if existing {
                        assert_eq!(config::read(&backup)?, original);
                    }
                    Err("spawn failed".into())
                },
            )
            .await;
            assert_eq!(result.unwrap_err(), "spawn failed");
            assert!(state.settings == old);
            assert!(state.server.as_ref().is_some_and(|s| s.alive() && s.port == port));
            assert_eq!(state.error.as_deref(), Some("old error"));
            assert_eq!(state.check_error.as_deref(), Some("old check"));
            assert!(!hub.auto.load(Ordering::Acquire));
            if existing {
                assert_eq!(config::read(&gateway).unwrap(), saved);
                assert_eq!(config::read(&file).unwrap(), original);
                assert_eq!(config::read(&backup).unwrap(), "older backup");
            } else {
                assert!(!gateway.exists() && !file.exists() && !backup.exists());
            }
        }
    }

    #[tokio::test]
    async fn google_spawn_failure_preserves_auto_flags_profile_and_gateway_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cockpit-gateway.json");
        let hub = Hub::default();
        let old = Settings { auto_codex: true, profile: Some("old".into()), ..Settings::default() };
        let saved = serde_json::to_string(&old).unwrap();
        std::fs::write(&path, &saved).unwrap();
        hub.state.lock().await.settings = old.clone();
        hub.auto.store(true, Ordering::Release);
        let result = hub
            .enable_google(temp.path(), temp.path(), "selected", async {
                let staged: Settings = serde_json::from_str(&config::read(&path)?).unwrap();
                assert!(staged.auto_agy && staged.auto_codex);
                assert_eq!(staged.profile.as_deref(), Some("selected"));
                Err("launch failed".into())
            })
            .await;
        assert_eq!(result.unwrap_err(), "launch failed");
        assert_eq!(config::read(&path).unwrap(), saved);
        let state = hub.state.lock().await;
        assert!(state.settings == old && state.server.is_none());
        assert!(hub.auto.load(Ordering::Acquire));
    }

    #[test]
    fn codex_launch_rolls_back_on_conflict_and_preserves_model_and_unspecified_effort() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cockpit-gateway.json");
        let file = temp.path().join("config.toml");
        let previous = r#"{"enabled":false,"port":58765,"auto_agy":true}"#;
        std::fs::write(&path, previous).unwrap();
        let next = serde_json::from_str::<Settings>(previous).unwrap().for_codex("selected");
        let saved = serde_json::to_string_pretty(&next).unwrap();
        let configure = |effort| {
            save_settings(&path, saved.clone(), |changes| {
                changes.apply(&file, Some(next.port), Path::new("test.exe"), effort)
            })
        };
        let foreign = "[model_providers.antidex_gateway]\nname = 'foreign'\n";
        std::fs::write(&file, foreign).unwrap();
        assert!(configure(Some("max")).is_err());
        assert_eq!(config::read(&path).unwrap(), previous);
        assert_eq!(config::read(&file).unwrap(), foreign);

        let original = "model = 'gpt-custom'\nmodel_reasoning_effort = 'xhigh' # keep\n";
        std::fs::write(&file, original).unwrap();
        configure(None).unwrap();
        assert_eq!(config::read(&path).unwrap(), saved);
        assert!(config::read(&file).unwrap().starts_with(original));
        configure(Some("low")).unwrap();
        configure(None).unwrap();
        let out = config::read(&file).unwrap();
        assert!(config::matches_gateway(&out, 58765, Path::new("test.exe")));
        let current = config::selection(&out).unwrap();
        assert_eq!(current.model.as_deref(), Some("gpt-custom"));
        assert_eq!(current.effort.as_deref(), Some("low"));
    }

    #[tokio::test]
    async fn google_launch_preserves_codex_settings_in_memory_and_on_disk() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cockpit-gateway.json");
        for (enabled, auto_codex) in [(false, false), (false, true), (true, false), (true, true)] {
            let hub = Hub::default();
            let previous = Settings { port: 58765, enabled, auto_codex, auto_agy: false, profile: Some("old".into()), ..Settings::default() };
            std::fs::write(&path, serde_json::to_string(&previous).unwrap()).unwrap();
            hub.state.lock().await.settings = previous.clone();
            hub.auto.store(auto_codex, Ordering::Release);
            for _ in 0..2 {
                hub.enable_google(temp.path(), temp.path(), "selected", async { Ok(()) }).await.unwrap();
            }
            let saved: Settings = serde_json::from_str(&config::read(&path).unwrap()).unwrap();
            let expected = Settings { auto_agy: true, profile: Some("selected".into()), ..previous };
            assert!(saved == expected);
            let state = hub.state.lock().await;
            assert!(state.settings == expected);
            assert!(state.server.is_none());
            assert_eq!(hub.auto.load(Ordering::Acquire), auto_codex);
        }
    }

    #[tokio::test]
    async fn google_launch_tracks_the_log_before_spawn_and_resets_after_disable() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("cli.log");
        let warning = "E1218 02:10:30.429010     42 client.go:120] HTTP 429";
        let mut log = std::fs::File::create(&file).unwrap();
        writeln!(log, "{warning}").unwrap();
        let hub = Hub::default();
        hub.enable_google(root, root, "selected", async {
            writeln!(log, "{warning}").unwrap();
            Ok(())
        })
        .await
        .unwrap();
        {
            let mut state = hub.state.lock().await;
            assert!(state.limits.poll(root), "the first poll must see a warning emitted at launch");
            assert!(!state.limits.poll(root));
        }
        hub.apply_quotas(root, None, false, false).await.unwrap();
        writeln!(log, "{warning}").unwrap();
        let failed = hub
            .enable_google(root, root, "selected", async {
                writeln!(log, "{warning}").unwrap();
                Err("launch failed".into())
            })
            .await;
        assert!(failed.is_err());
        hub.enable_google(root, root, "selected", async { Ok(()) }).await.unwrap();
        assert!(!hub.state.lock().await.limits.poll(root), "disabled and failed launches are history");
    }

    #[tokio::test]
    async fn google_launch_does_not_enable_watcher_if_settings_cannot_be_saved() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("cockpit-gateway.json")).unwrap();
        let hub = Hub::default();
        assert!(hub
            .enable_google(temp.path(), temp.path(), "selected", async { panic!("must not launch") })
            .await
            .is_err());
        assert!(hub.state.lock().await.settings == Settings::default());
    }

    #[test]
    fn native_config_primary_fallback_and_disabled() {
        let d = tempfile::tempdir().unwrap();
        assert!(native(d.path()).is_err());
        let file = d.path().join(".cockpit_tools/codex_local_access.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        for (text, expected) in [
            (r#"{"enabled":true,"port":58269,"apiKey":"test","apiKeys":[{"key":"v2"}]}"#, Some("test")),
            (r#"{"enabled":true,"port":58269,"apiKey":"","apiKeys":[{"key":"v2"}]}"#, Some("v2")),
            (r#"{"enabled":true,"port":58269,"apiKey":"","apiKeys":[{"key":""},{"key":"   "},{"key":"bad key"},{"key":"v3"}]}"#, Some("v3")),
            (r#"{"enabled":true,"port":58269,"apiKeys":[{},{"key":"v4"}]}"#, Some("v4")),
            (r#"{"enabled":false,"port":58269,"apiKey":"test"}"#, None),
            (r#"{"enabled":true,"port":0,"apiKey":"test"}"#, None),
            (r#"{"enabled":true,"port":58269,"apiKeys":[]}"#, None),
        ] {
            std::fs::write(&file, text).unwrap();
            let n = native(d.path()).unwrap();
            assert_eq!(n.key().ok(), expected);
        }
        assert!(route(0).is_err());
    }
    #[test]
    fn access_is_scoped_to_the_gateway_port() {
        let token = credential(52005, true).unwrap();
        assert_eq!(credential(52005, false).unwrap(), token);
        assert!(credential(52006, false).is_err());
    }

    #[tokio::test]
    async fn stop_cancels_background_poller_and_prevents_rotation() {
        use std::sync::atomic::AtomicUsize;
        let hub = Hub::default();
        let ticks = Arc::new(AtomicUsize::new(0));
        let cancel = tokio_util::sync::CancellationToken::new();
        let loop_cancel = cancel.clone();
        let ticks_clone = ticks.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {
                        ticks_clone.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        hub.state.lock().await.poller = Some((cancel, task));
        hub.stop().await;
        assert!(hub.is_stopped().await);
        let after_stop = ticks.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), after_stop);
    }

    #[test]
    fn focus_result_requires_api_success_and_matching_foreground_window() {
        assert!(!focus_result(false, 42, 42));
        assert!(!focus_result(true, 99, 42));
        assert!(!focus_result(true, 0, 0));
        assert!(focus_result(true, 42, 42));
    }

    #[test]
    fn tray_window_beats_incidental_windows_but_never_shows_hidden_helpers() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{WS_EX_APPWINDOW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW};
        let tray = window_rank(false, 0, false, "Cockpit Tools").unwrap();
        assert!(tray > window_rank(false, 0, true, "Info").unwrap());
        assert!(tray < window_rank(false, 0, true, "COCKPIT").unwrap());
        assert_eq!(window_rank(false, 0, false, ""), None);
        assert_eq!(window_rank(false, WS_EX_APPWINDOW, false, ""), Some(tray));
        assert_eq!(window_rank(true, 0, true, "Cockpit"), None);
        for style in [WS_EX_TOOLWINDOW, WS_EX_NOACTIVATE] {
            assert_eq!(window_rank(false, style, true, "Cockpit"), None);
        }
    }

    #[test]
    fn verified_gui_must_match_the_selected_profile_and_cli_installation() {
        let launch = VerifiedLaunch {
            pid: 7, relay: 1234, profile: "selected".into(), exe: r"C:\Apps\cockpit-tools.exe".into(),
        };
        let cli = Path::new(r"c:\apps\cockpit-cli-bundled.exe");
        assert!(launch.matches(None, cli));
        assert!(launch.matches(Some("selected"), cli));
        assert!(!launch.matches(Some("other"), cli));
        assert!(!launch.matches(Some(""), cli));
        assert!(!launch.matches(Some("selected"), Path::new(r"D:\Apps\cockpit-cli-bundled.exe")));
    }

    #[tokio::test]
    async fn agy_guard_rejects_rotation_after_disable_or_profile_change() {
        let temp = tempfile::tempdir().unwrap();
        let hub = Hub::default();
        hub.apply_quotas(temp.path(), Some("p1".into()), false, true).await.unwrap();
        let snapshot = hub.state.lock().await.agy_guard();
        assert!(Hub::agy_still_allowed(&hub.agy_guard, &snapshot));

        // Disabling auto_agy invalidates the previously captured snapshot.
        hub.apply_quotas(temp.path(), Some("p1".into()), false, false).await.unwrap();
        assert!(!Hub::agy_still_allowed(&hub.agy_guard, &snapshot));

        // Re-enabling and then switching profile invalidates the snapshot too.
        hub.apply_quotas(temp.path(), Some("p1".into()), false, true).await.unwrap();
        let snapshot_p1 = hub.state.lock().await.agy_guard();
        assert!(Hub::agy_still_allowed(&hub.agy_guard, &snapshot_p1));
        hub.apply_quotas(temp.path(), Some("p2".into()), false, true).await.unwrap();
        assert!(!Hub::agy_still_allowed(&hub.agy_guard, &snapshot_p1));
    }
}

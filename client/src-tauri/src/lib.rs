mod account;
mod ag;
mod ag_asar;
mod ag_env;
mod ag_guard;
mod ag_ide_patch;
mod ag_patch;
mod ag_progress;
mod apps;
mod apps_catalogue;
mod browser;
mod geo;
mod google_doctor;
mod profiles;
mod relay;
mod claude_cli;
mod process;
mod diagnostics;
mod disk;
mod protection;
mod server_connection;
#[cfg(windows)]
mod desktop;
mod netprobe;
mod network_context;
mod updater;
mod connect;
mod admin_extras;
#[allow(dead_code)]
mod gateway;
#[cfg(windows)]
mod cockpit;
mod forwarder;
mod secrets;
mod installed;
mod claude_route;
mod dock;
mod gui_apps;
mod links;
mod loopback;
mod shortcuts;
mod checks;
mod downloads;
mod cage;
mod cage_wsl;
mod wsl;
mod installs;
mod mac_installs;
mod phone;
mod phone_tunnel;
mod shop_accounts;
mod cockpit_login;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "macos")]
mod xcode;

use account::{Account, Me};
use ag_patch::AgPatchStatus;
use diagnostics::{LaunchError, NetworkIssue, Stage, Transport, record};
use profiles::{parse_proxy, Profile, ProfileView, Store};
use relay::{LaunchRoute, Upstream};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;

struct App {
    root: PathBuf,
    store: Store,
    list: Mutex<Vec<Profile>>,
    relays: relay::Relays,
    browser_install: tokio::sync::Mutex<()>,
    update_gate: tokio::sync::RwLock<()>,
    work_processes: Mutex<Vec<WorkProcess>>,
    account: Arc<Account>,
    #[cfg(windows)]
    cockpit: cockpit::Hub,
    cockpit_login: Arc<cockpit_login::Manager>,
    google_checks: google_doctor::Checks,
}

enum WorkProcess {
    Browser { profile: String, port: u16, child: std::process::Child },
    Program(tokio::process::Child),
}

impl WorkProcess {
    fn running(&mut self) -> bool {
        let status = match self {
            Self::Browser { child, .. } => child.try_wait(),
            Self::Program(child) => child.try_wait(),
        };
        !matches!(status, Ok(Some(_)))
    }
}

fn clear_subscription_exits(profiles: &mut [Profile], admin: bool) {
    for profile in profiles {
        if !admin || profile.proxy.is_none() {
            profile.country.clear();
            profile.exit_ip.clear();
        }
    }
}

impl App {
    async fn expire_subscription(&self, handle: Option<&tauri::AppHandle>) {
        #[cfg(any(windows, test))]
        let _cage = CAGE_LIFECYCLE.lock().await;
        // A renewal or logout may have arrived while waiting for the cage.
        {
            let _profiles = self.list.lock().unwrap();
            if !self.account.begin_expiry() { return; }
        }
        invalidate_protection_checks();
        self.account.server.protection.invalidate();
        self.cockpit_login.cancel(None, None);
        self.google_checks.cancel();
        self.relays.stop_subscription().await;
        #[cfg(windows)]
        self.cockpit.pause_binding(self).await;
        if let Err(err) = phone::stop(&self.root, None).await {
            eprintln!("phone::stop on subscription expiry: {err}");
        }
        #[cfg(windows)]
        self.cockpit.stop().await;
        {
            let mut list = self.list.lock().unwrap();
            clear_subscription_exits(&mut list, is_admin());
            let _ = self.store.save(&list);
        }
        #[cfg(windows)]
        {
            self.relays.stop_suffix("#cage").await;
            cage_clear_profile(self);
        }
        let root = self.root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            ag_env::withdraw(&root);
            let _ = claude_route::subscription_off();
            #[cfg(windows)]
            if wsl::exists(&wsl::System, cage::NAME) {
                let _ = cage_wsl::hold(&wsl::System);
            }
        }).await;
        invalidate_protection_checks();
        self.account.finish_expiry();
        if let Some(handle) = handle {
            let _ = handle.emit("account:expired", ());
        }
    }

    fn start_work(&self) -> R<tokio::sync::RwLockReadGuard<'_, ()>> {
        self.update_gate.try_read().map_err(|_| "Устанавливается обновление Antidex.".into())
    }

    fn track_process(&self, child: WorkProcess) {
        let mut processes = self.work_processes.lock().unwrap();
        processes.retain_mut(WorkProcess::running);
        processes.push(child);
    }

    // Confirm the original child by its retained OS handle per profile, so switching profiles
    // (A -> B -> A) or a recycled PID cannot lose or spoof a live Camoufox window's port.
    fn live_browser_port(&self, id: &str) -> Option<u16> {
        let mut processes = self.work_processes.lock().unwrap();
        processes.retain_mut(WorkProcess::running);
        processes.iter().find_map(|process| match process {
            WorkProcess::Browser { profile, port, .. } if profile == id => Some(*port),
            _ => None,
        })
    }

    fn live_browser_root(&self, id: &str) -> Option<(u32, u16)> {
        let mut processes = self.work_processes.lock().unwrap();
        processes.retain_mut(WorkProcess::running);
        processes.iter().find_map(|process| match process {
            WorkProcess::Browser { profile, port, child } if profile == id => Some((child.id(), *port)),
            _ => None,
        })
    }

    fn remember_browser(&self, id: &str, port: u16, child: std::process::Child, verified: Vec<String>, already_open: bool) {
        // A second Camoufox process only forwards the URL; preserve the profile's existing live root.
        let existing = if already_open { self.live_browser_root(id) } else { None };
        let (root, active_port) = existing.unwrap_or((child.id(), port));
        remember_launch("browser".into(), active_port, id.to_owned(), root, verified, Vec::new(), None);
        if existing.is_none() {
            self.track_process(WorkProcess::Browser { profile: id.to_owned(), port: active_port, child });
        } else {
            // Reap the short-lived handoff child without replacing the profile's live root entry.
            self.track_process(WorkProcess::Browser { profile: String::new(), port: 0, child });
        }
    }
}

type R<T> = Result<T, String>;
fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn get(app: &App, id: &str) -> R<Profile> {
    app.list.lock().unwrap().iter().find(|p| p.id == id).cloned().ok_or_else(|| "профиль не найден".to_string())
}

/// Where a profile's traffic goes. Subscription profiles need a login, an active subscription and a country.
/// An own proxy works only in the team's build: in the user build people pay for our proxies, so a profile
/// with an own proxy (made in an admin build, then copied) goes through the subscription like any other.
async fn upstream(app: &App, p: &Profile) -> Result<Upstream, NetworkIssue> {
    if let Some(own) = p.proxy.as_ref().filter(|_| is_admin()) {
        #[cfg(windows)]
        if app.cockpit.select_grant(&p.id, None) {
            NetworkIssue::check_subscription(&app.account.me().await?)?;
        }
        return Ok(Upstream::Direct(own.clone()));
    }
    let me = app.account.me().await?;
    NetworkIssue::check_subscription(&me)?;
    // A grant for Cockpit leaves the ordinary profile relay independent of its pin.
    #[cfg(windows)]
    app.cockpit.select_grant(&p.id, me.match_app_proxy("cockpit", "Cockpit Tools", None));
    Ok(Upstream::Gateway(app.account.clone()))
}

fn relay_port_file(profile_dir: &std::path::Path, app_key: Option<&str>) -> PathBuf {
    match app_key {
        Some(key) => profile_dir.join(format!("relay-app-{key}.port")),
        None => profile_dir.join("relay.port"),
    }
}

fn browser_port_file(profile_dir: &std::path::Path) -> PathBuf {
    profile_dir.join("browser-active.port")
}

async fn start_relay(app: &App, p: &Profile, up: Upstream) -> Result<u16, NetworkIssue> {
    start_relay_claimed(app, p, up, false).await.map(|(port, _)| port)
}

pub(crate) async fn start_relay_claimed(app: &App, p: &Profile, up: Upstream, for_browser: bool) -> Result<(u16, u64), NetworkIssue> {
    // the relay keeps one port per profile, also across app restarts (a browser window left open uses it)
    let profile_dir = app.store.profile_dir(&p.id);
    let app_key = match &up {
        Upstream::GatewayApp(_, key) if account::is_valid_app_key(key) => Some(key.as_str()),
        Upstream::GatewayApp(..) => return Err(NetworkIssue::RelayFailed),
        _ => None,
    };
    let relay_id = app_key.map_or_else(|| p.id.clone(), |key| format!("{}#app:{key}", p.id));
    let saved = relay_port_file(&profile_dir, app_key);
    let preferred = std::fs::read_to_string(&saved).ok().and_then(|s| s.trim().parse().ok());
    // Never silently switch to a new port while a Camoufox window for this profile is still open on `preferred` (#270).
    let browser_alive = (app_key.is_none() || for_browser) && browser::profile_running(&profile_dir.join("browser"));
    let browser_pin = preferred.filter(|p| browser_alive && *p != 0);
    #[cfg(windows)]
    let (bound, reserved) = app.cockpit.relay_pin(&relay_id)?;
    #[cfg(not(windows))]
    let (bound, reserved) = (false, None);
    let binding = reserved.filter(|_| bound);
    // A grant can move Cockpit off a shared profile relay between starts.
    // Never let that profile's stale preference claim the dedicated port.
    let available = preferred.filter(|port| bound || reserved != Some(*port));
    let session = if bound {
        if app.account.subscription_blocked() {
            return Err(NetworkIssue::InactiveSubscription);
        }
        Some(app.account.session_end().ok_or(NetworkIssue::NotSignedIn)?)
    } else {
        None
    };
    if binding == Some(0) || (browser_pin.is_some() && (available.is_none() || binding.is_some() && browser_pin != binding)) {
        return Err(NetworkIssue::RelayFailed);
    }
    let (port, generation) = match binding.or(browser_pin) {
        Some(pinned) => app.relays.ensure_claimed(&relay_id, up, Some(pinned), true).await,
        None => app.relays.ensure_claimed(&relay_id, up, available, false).await,
    }
    .map_err(|_| NetworkIssue::RelayFailed)?;
    {
        // Deletion holds the same lock while removing the directory. A check in flight must not recreate it.
        let list = app.list.lock().unwrap();
        let current = session.as_ref().is_none_or(|end| !end.is_cancelled() && !app.account.subscription_blocked());
        #[cfg(windows)]
        let current = current && app.cockpit.accept_relay(&relay_id, port, bound);
        if current && list.iter().any(|entry| entry.id == p.id) {
            if preferred == Some(port) || claude_route::write_atomic(&saved, &port.to_string(), 0o600).is_ok() || !bound {
                return Ok((port, generation));
            }
        }
    }
    // Undo only this probe's claim so an existing or concurrently-joined shared listener stays up.
    app.relays.release_claim(&relay_id, generation).await;
    Err(NetworkIssue::RelayFailed)
}

async fn lookup_exit(port: u16) -> Result<geo::Geo, NetworkIssue> {
    let exit = geo::checked(port).await?;
    exit.ip.parse::<std::net::IpAddr>().map_err(|_| NetworkIssue::ExitUnavailable)?;
    Ok(exit)
}

/// Start the profile's relay and check the exit through it (fail-closed: no answer = error).
async fn relay_and_geo(app: &App, p: &Profile) -> Result<(u16, geo::Geo), NetworkIssue> {
    let (route, _, exit) = relay_and_geo_for(app, p, None).await?;
    Ok((route.port, exit))
}

// Cockpit's desktop keeps the profile (or per-app) relay port. Its temporary browser
// must use the exact same upstream without the desktop relay's local-program exceptions.
pub(crate) async fn relay_and_geo_for_cockpit(
    app: &App,
    p: &Profile,
    isolated: &relay::Relays,
) -> Result<(u16, u16, geo::Geo), NetworkIssue> {
    if p.proxy.as_ref().filter(|_| is_admin()).is_none() {
        let me = app.account.me().await?;
        NetworkIssue::check_subscription(&me)?;
        let exe = tokio::task::spawn_blocking(|| connect::resolve_exe("cockpit", None).ok())
            .await
            .ok()
            .flatten();
        let grant = me.match_app_proxy("cockpit", "Cockpit Tools", exe.as_deref());
        #[cfg(windows)]
        app.cockpit.select_grant(&p.id, grant);
        if let Some(grant) = grant {
            let key = grant.app_key.clone();
            if !account::is_valid_app_key(&key) {
                return Err(NetworkIssue::RelayFailed);
            }
            let (route, _) = with_retries(3, std::time::Duration::from_secs(1), passing, || {
                relay_and_geo_for_app(app, p, &key, false)
            })
            .await?;
            let relay_id = format!("{}#app:{key}", p.id);
            let up = Upstream::GatewayApp(app.account.clone(), key);
            let isolated_port = isolated
                .ensure(&relay_id, up, None)
                .await
                .map_err(|_| NetworkIssue::RelayFailed)?;
            let exit = lookup_exit(isolated_port).await?;
            if !apps::exit_ready(&exit) {
                return Err(NetworkIssue::ExitUnavailable);
            }
            #[cfg(windows)]
            app.cockpit.check_binding(&p.id, &route)?;
            return Ok((route.port, isolated_port, exit));
        }
    }
    let (route, port, exit) = relay_and_geo_for(app, p, Some(isolated)).await?;
    #[cfg(windows)]
    app.cockpit.check_binding(&p.id, &route)?;
    Ok((route.port, port, exit))
}

// Cockpit's desktop keeps the profile port. Its temporary browser must have
// the same upstream without the desktop relay's local-program exceptions.
async fn relay_and_geo_for(
    app: &App,
    p: &Profile,
    isolated: Option<&relay::Relays>,
) -> Result<(LaunchRoute, u16, geo::Geo), NetworkIssue> {
    let result = async {
        let started = std::time::Instant::now();
        let up = upstream(app, p).await;
        let transport = if matches!(up, Ok(Upstream::Direct(_))) { Transport::Profile }
            else { app.account.server.transport().1 };
        record(Stage::Account, started, up.as_ref().err().map(|i| i.reason().0), transport);
        let started = std::time::Instant::now();
        let up = up?;
        let isolated_port = match isolated {
            Some(relays) => Some(relays.ensure(&p.id, up.clone(), None).await.map_err(|_| NetworkIssue::RelayFailed)?),
            None => None,
        };
        let claimed = start_relay_claimed(app, p, up, false).await;
        record(Stage::Relay, started, claimed.as_ref().err().map(|i| i.reason().0), Transport::Local);
        let (port, generation) = claimed?;
        let route = match app.relays.launch_route_for_generation(&p.id, port, generation, &app.account).await {
            Ok(route) => route,
            Err(err) => {
                app.relays.release_claim(&p.id, generation).await;
                return Err(err);
            }
        };
        let started = std::time::Instant::now();
        let browser_port = isolated_port.unwrap_or(port);
        let exit = lookup_exit(browser_port).await;
        record(Stage::Exit, started, exit.as_ref().err().map(|i| i.reason().0), Transport::Profile);
        let exit = match exit {
            Ok(exit) => exit,
            Err(err) => {
                app.relays.release_route(&route, true).await;
                return Err(err);
            }
        };
        if let Err(err) = route.check(&app.account, &p.id) {
            app.relays.release_route(&route, true).await;
            return Err(err);
        }
        Ok((route, browser_port, exit))
    }.await;
    if result.is_err() {
        app.account.server.protection.invalidate();
    }
    result
}

#[tauri::command]
async fn diagnose(app: State<'_, App>, id: String) -> R<diagnostics::Diagnosis> {
    let profile = get(&app, &id)?;
    Ok(diagnostics::check(&app, &profile).await)
}

// ---------- profiles

#[tauri::command]
fn list_profiles(app: State<App>) -> Vec<ProfileView> {
    app.list.lock().unwrap().iter().map(|p| p.view()).collect()
}

/// A profile name as shown everywhere: control and invisible formatting characters dropped (a NUL or a
/// right-to-left override in a name broke lists, QA round 2), spaces collapsed, at most 40 characters.
fn profile_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'))
        .collect();
    let name = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() { "Профиль".into() } else { name.chars().take(40).collect() }
}

/// `proxy` empty = the subscription's proxy (product); a proxy line = own proxy (development).
/// First-run setup uses `if_empty` so retries reuse an existing profile.
#[tauri::command]
fn add_profile(app: State<App>, name: String, proxy: Option<String>, if_empty: Option<bool>) -> R<ProfileView> {
    let own = match proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(_) if !is_admin() => return Err("Свой прокси доступен только в сборке для разработки.".into()),
        Some(line) => Some(parse_proxy(line).ok_or("не понял адрес прокси: нужен host:port, host:port:логин:пароль или http://логин:пароль@host:port")?),
        None => None,
    };
    let name = profile_name(&name);
    let p = Profile {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        name,
        proxy: own,
        created: now(),
        country: String::new(),
        exit_ip: String::new(),
        programs: Vec::new(),
    };
    let mut l = app.list.lock().unwrap();
    if if_empty == Some(true) {
        if let Some(existing) = l.first() {
            return Ok(existing.view());
        }
    }
    l.push(p.clone());
    if let Err(error) = app.store.save(&l) {
        l.pop();
        return Err(e(error));
    }
    Ok(p.view())
}

#[tauri::command]
async fn delete_profile(app: State<'_, App>, id: String) -> R<()> {
    invalidate_protection_checks();
    #[cfg(windows)]
    let _cage = CAGE_LIFECYCLE.lock().await;
    let retire = || -> R<Option<PathBuf>> {
        let mut l = app.list.lock().unwrap();
        let mut matches = l.iter().enumerate().filter(|(_, p)| p.id.eq_ignore_ascii_case(&id));
        let (index, _) = matches.next().filter(|(_, p)| p.id == id).ok_or("профиль не найден")?;
        if matches.next().is_some() {
            return Err("Неоднозначный идентификатор профиля".into());
        }
        // Under the lock only a rename (a folder an open browser still holds refuses it, and the profile stays);
        // the slow removal of the browser data happens after the lock is released.
        let retired = app.store.retire_profile_dir(&id).map_err(e)?;
        let profile = l.remove(index);
        if let Err(error) = app.store.save(&l) {
            l.insert(index, profile);
            if let Some(path) = &retired {
                app.store.restore_profile_dir(&id, path).ok();
            }
            return Err(e(error));
        }
        Ok(retired)
    };
    #[cfg(windows)]
    let retired = app.cockpit.retire_profile(&app.root, &id, retire).await?;
    #[cfg(not(windows))]
    let retired = retire()?;
    app.cockpit_login.cancel(None, Some(&id));
    if let Err(err) = phone::stop(&app.root, Some(&id)).await {
        eprintln!("phone::stop on profile delete: {err}");
    }
    app.relays.stop_profile(&id).await;
    if let Some(path) = retired {
        tokio::task::spawn_blocking(move || profiles::purge(&path)).await.ok();
    }
    Ok(())
}

#[derive(Serialize)]
struct Check {
    exit: geo::Geo,
    direct_ip: String,
    direct_checked: bool,
    hidden: bool,
    revision: u64,
}

#[tauri::command]
fn protection_status(app: State<App>) -> protection::Status {
    app.account.server.protection.status()
}

#[tauri::command]
fn protection_update(app: State<App>, verdict: protection::Verdict, revision: Option<u64>) {
    app.account.server.protection.set_verdict(verdict, revision);
}

/// «Твой адрес скрыт» only with evidence: both addresses known and different. A failed direct lookup means
/// nothing to compare with, never a green verdict (QA 29.11).
fn exit_hidden(exit_ip: &str, direct_ip: &str) -> bool {
    !exit_ip.is_empty() && !direct_ip.is_empty() && exit_ip != direct_ip
}

fn profile_check_result(mut exit: geo::Geo, direct_ip: String, direct_checked: bool, revision: u64, admin: bool) -> Check {
    let hidden = exit_hidden(&exit.ip, &direct_ip);
    if !admin {
        exit.ip = geo::masked_ip(&exit.ip);
    }
    Check { exit, direct_ip, direct_checked, hidden, revision }
}

#[tauri::command]
async fn check_profile(app: State<'_, App>, id: String, compare_direct: Option<bool>) -> Result<Check, LaunchError> {
    let p = get(&app, &id)?;
    let revision = app.account.server.protection.revision();
    let (_, exit) = relay_and_geo(&app, &p).await.map_err(|issue| LaunchError::network(issue, &id, "Проверка остановлена."))?;
    let direct_checked = compare_direct.unwrap_or(false);
    let direct_ip = if direct_checked { geo::lookup(None).await.map(|g| g.ip).unwrap_or_default() } else { String::new() };
    {
        let mut l = app.list.lock().unwrap();
        if let Some(q) = l.iter_mut().find(|q| q.id == id) {
            if (!is_admin() || q.proxy.is_none()) && app.account.subscription_blocked() {
                return Err(LaunchError::network(NetworkIssue::InactiveSubscription, &id, "Проверка остановлена."));
            }
            q.country = exit.country.clone();
            q.exit_ip = exit.ip.clone();
        }
        app.store.save(&l).ok();
    }
    Ok(profile_check_result(exit, direct_ip, direct_checked, revision, is_admin()))
}

// ---------- profile apps

#[tauri::command]
fn list_programs(app: State<App>, id: String) -> R<Vec<apps::Program>> {
    require_admin()?;
    Ok(get(&app, &id)?.programs)
}

#[tauri::command]
async fn add_program(app: State<'_, App>, window: tauri::WebviewWindow, id: String) -> R<Option<apps::Program>> {
    use tauri_plugin_dialog::DialogExt;
    require_admin()?;
    apps::require_launch_support()?;
    get(&app, &id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let picker = window.dialog().file().set_parent(&window).set_title("Выбрать приложение");
    #[cfg(windows)]
    let picker = picker.add_filter("Приложения", &["exe"]);
    picker.pick_file(move |file| { let _ = tx.send(file); });
    let Some(file) = rx.await.map_err(e)? else { return Ok(None) };
    save_program(&app, &id, file.into_path().map_err(e)?).map(Some)
}

/// Adds a program chosen in the picker of installed programs (`installed_programs`).
#[tauri::command]
fn add_program_path(app: State<App>, id: String, path: String) -> R<apps::Program> {
    require_admin()?;
    apps::require_launch_support()?;
    get(&app, &id)?;
    save_program(&app, &id, std::path::PathBuf::from(path))
}

fn save_program(app: &App, id: &str, path: std::path::PathBuf) -> R<apps::Program> {
    let program = apps::Program::new(path)?;
    edit_programs(app, id, |programs| {
        if programs.iter().any(|entry| entry.path == program.path) {
            return Err("Это приложение уже добавлено.".into());
        }
        programs.push(program.clone());
        Ok(())
    })?;
    Ok(program)
}

/// Start Menu programs with their icons for the picker (installed.rs); takes a second or two, so off the main thread.
#[tauri::command]
async fn installed_programs() -> R<Vec<installed::Installed>> {
    require_admin()?;
    tokio::task::spawn_blocking(installed::scan).await.map_err(e)
}

#[tauri::command]
fn remove_program(app: State<App>, id: String, program_id: String) -> R<()> {
    require_admin()?;
    edit_programs(&app, &id, |programs| {
        programs.retain(|program| program.id != program_id);
        Ok(())
    })
}

fn edit_programs(app: &App, id: &str, edit: impl FnOnce(&mut Vec<apps::Program>) -> R<()>) -> R<()> {
    let mut list = app.list.lock().unwrap();
    let mut updated = list.clone();
    let profile = updated.iter_mut().find(|p| p.id == id).ok_or("профиль не найден")?;
    edit(&mut profile.programs)?;
    app.store.save(&updated).map_err(e)?;
    *list = updated;
    Ok(())
}

/// Up to `tries` attempts, pausing 1×, 2×… `pause` between them, while `again` says the error may pass (a blip of the
/// shared proxy, live runs 4–5: two of three cage tries failed on a one-second gap). The last error comes back: still
/// fail-closed, only patient.
async fn with_retries<T, E, Fut>(
    tries: u32,
    pause: std::time::Duration,
    again: impl Fn(&E) -> bool,
    mut attempt: impl FnMut() -> Fut,
) -> Result<T, E>
where
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut n = 1;
    loop {
        match attempt().await {
            Ok(value) => return Ok(value),
            Err(err) if n >= tries || !again(&err) => return Err(err),
            Err(_) => {
                tokio::time::sleep(pause * n).await;
                n += 1;
            }
        }
    }
}

/// The network issues that can pass in a second (not a sign-in, subscription or country problem).
fn passing(issue: &NetworkIssue) -> bool {
    matches!(issue, NetworkIssue::ExitUnavailable | NetworkIssue::RelayFailed | NetworkIssue::GatewayUnavailable
        | NetworkIssue::GatewayTimeout | NetworkIssue::GatewayTls | NetworkIssue::GatewayWs)
}

async fn program_exit(app: &App, profile: &Profile) -> R<(u16, geo::Geo)> {
    verified_exit(app, profile).await.map(|(route, exit)| (route.port, exit)).map_err(e)
}

#[cfg(windows)]
pub(crate) async fn cockpit_exit(app: &App, profile: &Profile) -> R<(u16, geo::Geo)> {
    cockpit_route(app, profile).await.map(|(route, exit)| (route.port, exit)).map_err(e)
}

#[cfg(windows)]
async fn cockpit_route(app: &App, profile: &Profile) -> Result<(LaunchRoute, geo::Geo), NetworkIssue> {
    let exe = tokio::task::spawn_blocking(|| connect::resolve_exe("cockpit", None).ok())
        .await
        .ok()
        .flatten();
    verified_route_for_app(app, profile, "cockpit", "Cockpit Tools", exe.as_deref()).await
}

async fn verified_exit(app: &App, profile: &Profile) -> Result<(LaunchRoute, geo::Geo), NetworkIssue> {
    // a program or the cage starts only on a checked exit; three tries ride out a blip of the shared proxy
    let (route, _, exit) = with_retries(3, std::time::Duration::from_secs(1), passing, || relay_and_geo_for(app, profile, None))
        .await?;
    if !apps::exit_ready(&exit) {
        app.relays.release_route(&route, true).await;
        record(Stage::Exit, std::time::Instant::now(), Some("exit_check_failed"), Transport::Profile);
        return Err(NetworkIssue::ExitUnavailable);
    }
    Ok((route, exit))
}

async fn relay_and_geo_for_app(app: &App, p: &Profile, app_key: &str, for_browser: bool) -> Result<(LaunchRoute, geo::Geo), NetworkIssue> {
    if !account::is_valid_app_key(app_key) {
        return Err(NetworkIssue::RelayFailed);
    }
    let relay_id = format!("{}#app:{app_key}", p.id);
    let up = Upstream::GatewayApp(app.account.clone(), app_key.to_string());
    let (port, generation) = start_relay_claimed(app, p, up, for_browser).await?;
    let route = match app.relays.launch_route_for_generation(&relay_id, port, generation, &app.account).await {
        Ok(route) => route,
        Err(err) => {
            app.relays.release_claim(&relay_id, generation).await;
            return Err(err);
        }
    };
    let exit = match lookup_exit(port).await {
        Ok(exit) => exit,
        Err(err) => {
            app.relays.release_route(&route, true).await;
            return Err(err);
        }
    };
    if let Err(err) = route.check(&app.account, &relay_id) {
        app.relays.release_route(&route, true).await;
        return Err(err);
    }
    Ok((route, exit))
}

/// Like `verified_exit`, but uses an admin-assigned per-app proxy grant from `/api/me` when one matches this app.
#[cfg(target_os = "macos")]
pub(crate) async fn verified_exit_for_app(
    app: &App,
    profile: &Profile,
    tool_id: &str,
    app_name: &str,
    exe_path: Option<&std::path::Path>,
) -> Result<(u16, geo::Geo), NetworkIssue> {
    verified_route_for_app(app, profile, tool_id, app_name, exe_path).await.map(|(route, exit)| (route.port, exit))
}

async fn verified_route_for_app(
    app: &App, profile: &Profile, tool_id: &str, app_name: &str, exe_path: Option<&std::path::Path>,
) -> Result<(LaunchRoute, geo::Geo), NetworkIssue> {
    if profile.proxy.as_ref().filter(|_| is_admin()).is_none() {
        let me = app.account.me().await?;
        NetworkIssue::check_subscription(&me)?;
        let grant = me.match_app_proxy(tool_id, app_name, exe_path);
        #[cfg(windows)]
        if tool_id == "cockpit" {
            app.cockpit.select_grant(&profile.id, grant);
        }
        if let Some(grant) = grant {
            let key = grant.app_key.clone();
            let (route, exit) = with_retries(3, std::time::Duration::from_secs(1), passing, || {
                relay_and_geo_for_app(app, profile, &key, tool_id == "browser")
            })
            .await?;
            if !apps::exit_ready(&exit) {
                app.relays.release_route(&route, true).await;
                record(Stage::Exit, std::time::Instant::now(), Some("exit_check_failed"), Transport::Profile);
                return Err(NetworkIssue::ExitUnavailable);
            }
            #[cfg(windows)]
            if tool_id == "cockpit" {
                if let Err(err) = app.cockpit.check_binding(&profile.id, &route) {
                    app.relays.release_route(&route, true).await;
                    return Err(err);
                }
            }
            return Ok((route, exit));
        }
    }
    let checked = verified_exit(app, profile).await?;
    #[cfg(windows)]
    if tool_id == "cockpit" {
        if let Err(err) = app.cockpit.check_binding(&profile.id, &checked.0) {
            app.relays.release_route(&checked.0, true).await;
            return Err(err);
        }
    }
    Ok(checked)
}

#[tauri::command]
async fn program_relay(app: State<'_, App>, id: String) -> R<String> {
    let profile = get(&app, &id)?;
    let (port, _) = program_exit(&app, &profile).await?;
    Ok(format!("127.0.0.1:{port}"))
}

#[derive(Serialize)]
struct ProgramRun {
    relay: String,
    output: Option<apps::Output>,
    patch_note: Option<String>,
}

fn profile_proxy(p: &Profile) -> Option<(&str, &str, u16, &str, &str)> {
    p.proxy.as_ref().map(|proxy| (proxy.kind.as_str(), proxy.host.as_str(), proxy.port, proxy.user.as_str(), proxy.pass.as_str()))
}

/// Validate the exact checked route and card after all asynchronous preparation.
/// Keep both locks through spawn so neither deletion nor relay shutdown can slip in.
async fn with_launch<T, E: From<String>>(
    list: &Mutex<Vec<Profile>>, account: &Account, relays: &relay::Relays,
    profile: &Profile, program: Option<&apps::Program>, route: &LaunchRoute,
    spawn: impl FnOnce(u16) -> Result<T, E>,
) -> Result<T, E> {
    let _relay = relays.hold_for_launch(route).await.map_err(e)?;
    let list = list.lock().unwrap();
    let current = list.iter().find(|p| p.id == profile.id).ok_or_else(|| "Профиль удалён.".to_string())?;
    if current.created != profile.created || profile_proxy(current) != profile_proxy(profile) {
        return Err("Профиль изменился. Повтори запуск.".to_string().into());
    }
    if let Some(program) = program {
        if !current.programs.iter().any(|p| p.id == program.id && p.path == program.path
            && p.chromium == program.chromium && p.java == program.java) {
            return Err("Программа удалена или изменилась. Обнови список программ.".to_string().into());
        }
    }
    route.check_profile(account, &profile.id).map_err(e)?;
    spawn(route.port)
}

#[tauri::command]
async fn launch_program(app: State<'_, App>, id: String, program_id: String, options: apps::LaunchOptions) -> R<ProgramRun> {
    let _work = app.start_work()?;
    require_admin()?;
    apps::require_launch_support()?;
    let profile = get(&app, &id)?;
    let (route, exit) = verified_exit(&app, &profile).await.map_err(|err| format!("Приложение не запущено: {err}"))?;
    let port = route.port;
    let (program, patch_inst) = {
        let list = app.list.lock().unwrap();
        let program = list.iter().find(|p| p.id == id)
            .and_then(|p| p.programs.iter().find(|program| program.id == program_id))
            .ok_or("приложение не найдено в профиле")?
            .clone();
        apps::antigravity_exit(&program.path.to_string_lossy(), &exit)?;
        let patch_inst = apps::is_antigravity(&program.path.to_string_lossy())
            .then(|| program.path.parent().unwrap_or(&program.path).to_path_buf());
        (program, patch_inst)
    };
    let patch_note = if let Some(inst) = patch_inst {
        // Every install, not only the one being started: the desktop shortcut usually starts the
        // other copy, and leaving it unpatched is the "обход не применяется" report.
        Some(match tokio::task::spawn_blocking(ag_patch::patch_all_installs).await {
            Ok(summary) => {
                // The patched server reads AG_LS_PROXY first: it must name this live relay, and the
                // person's own shortcut launches must find it too.
                let mut note = summary.note();
                if let Err(err) = ag_env::publish(&app.root, port) {
                    eprintln!("ag_env::publish failed: {err}");
                    note = format!("{note} (AG_LS_PROXY не обновлён: {err})");
                }
                let _ = inst;
                note
            }
            Err(_) => "Не удалось проверить результат изменения Antigravity.".to_string(),
        })
    } else {
        None
    };
    let child = with_launch(&app.list, &app.account, &app.relays, &profile, Some(&program), &route, |port| {
        apps::start(&program, &options, port, &exit, &id).map_err(|err| format!("Приложение не запущено: {err}"))
    }).await?;
    let output = if options.capture { Some(apps::collect(child).await?) } else {
        app.track_process(WorkProcess::Program(child));
        None
    };
    Ok(ProgramRun { relay: format!("127.0.0.1:{port}"), output, patch_note })
}

// ---------- «Подключить»: the person's own programs through the profile's proxy (connect.rs)

/// What «Подключить» started, for its live check and its stop button. Verified executable paths also cover launcher
/// handoffs. Keyed by the card: a KNOWN id, "app:<path>", "terminal", a console agent's catalogue id or "browser".
#[derive(Clone)]
struct Launched {
    port: u16,
    profile: String,
    root: u32,
    stamp: connect::LaunchStamp,
    /// the program's own exes: every process of them is it, wherever it was started from
    verified: Vec<String>,
    /// exes that are only its own inside its process tree (the terminal's PowerShell and the tools run in it)
    tree_exes: Vec<String>,
    /// The native CLI resolved when starting the agy card, for its loopback callback.
    #[cfg_attr(not(windows), allow(dead_code))]
    agy_exe: Option<String>,
}
static LAUNCHED: std::sync::LazyLock<Mutex<std::collections::HashMap<String, Launched>>> = std::sync::LazyLock::new(Default::default);

fn remember_launch(card: String, port: u16, profile: String, root: u32, verified: Vec<String>, tree_exes: Vec<String>, agy_exe: Option<String>) {
    #[cfg(windows)]
    let Some(stamp) = connect::sys::launch_stamp(root) else {
        LAUNCHED.lock().unwrap().remove(&card);
        return;
    };
    #[cfg(not(windows))]
    let stamp = connect::LaunchStamp::default();
    LAUNCHED.lock().unwrap().insert(card, Launched { port, profile, root, stamp, verified, tree_exes, agy_exe });
}

#[cfg(windows)]
fn forget_launch(card: &str, old: &Launched) {
    let mut launched = LAUNCHED.lock().unwrap();
    if launched.get(card).is_some_and(|entry| entry.root == old.root && entry.stamp.created == old.stamp.created) {
        launched.remove(card);
    }
}

// UI, shop and shortcuts can race, including a second confirmed restart while the first is
// checking the exit. Never queue a destructive operation to run on a newly started instance.
static CHANGING_PROGRAMS: std::sync::LazyLock<Mutex<std::collections::HashSet<String>>> = std::sync::LazyLock::new(Default::default);

struct ProgramChange(Vec<String>);

impl ProgramChange {
    #[cfg(windows)]
    fn begin_launch(card: &str, status: impl FnOnce() -> connect::StrictStatus) -> R<Self> {
        let change = Self::begin([card])?;
        match status() {
            connect::StrictStatus::Stale => {
                return Err("Правила строгого режима устарели — подтверди обновление защиты или выключи строгий режим.".into());
            }
            connect::StrictStatus::Unknown => {
                return Err("Не удалось проверить правила строгого режима Windows — повтори проверку или выключи строгий режим.".into());
            }
            connect::StrictStatus::On | connect::StrictStatus::Off => {}
        }
        Ok(change)
    }

    fn begin<'a>(cards: impl IntoIterator<Item = &'a str>) -> R<Self> {
        let keys: Vec<_> = cards.into_iter().map(|card| {
            let path = std::path::Path::new(card.strip_prefix("app:").unwrap_or(""));
            connect::known_for(card, path).map_or_else(|| card.to_lowercase(), |k| k.id.to_string())
        }).collect();
        let mut active = CHANGING_PROGRAMS.lock().unwrap();
        if keys.iter().any(|key| active.contains(key)) {
            return Err("Для этой программы уже выполняется операция. Дождись её завершения.".into());
        }
        active.extend(keys.iter().cloned());
        Ok(Self(keys))
    }
}

impl Drop for ProgramChange {
    fn drop(&mut self) {
        let mut active = CHANGING_PROGRAMS.lock().unwrap();
        for key in &self.0 { active.remove(key); }
    }
}

/// Every process with its exe path (`connect::exe_key`); empty where processes are not read.
fn running_exes() -> Vec<(u32, String)> {
    #[cfg(windows)]
    { connect::sys::exes() }
    #[cfg(not(windows))]
    { Vec::new() }
}

fn any_running(processes: &[(u32, String)], exes: &[String]) -> bool {
    processes.iter().any(|(pid, path)| *pid != std::process::id() && exes.contains(path))
}

fn live_launched_profile_in(
    card: &str,
    launched: &std::collections::HashMap<String, Launched>,
    processes: &[(u32, String)],
    own_ports: &[u16],
) -> Option<(String, u32)> {
    let entry = launched.get(card)?;
    if entry.profile.is_empty() || !own_ports.contains(&entry.port) {
        return None;
    }
    let alive = processes.iter().any(|(pid, path)| {
        *pid == entry.root
            && *pid != std::process::id()
            && if !entry.verified.is_empty() {
                entry.verified.contains(path)
            } else if !entry.tree_exes.is_empty() {
                entry.tree_exes.contains(path)
            } else {
                true
            }
    });
    alive.then(|| (entry.profile.clone(), entry.root))
}

fn live_launched_profile(card: &str, processes: &[(u32, String)]) -> Option<(String, u32)> {
    let launched = LAUNCHED.lock().unwrap();
    #[cfg(windows)]
    {
        let entry = launched.get(card)?;
        if connect::sys::process_identity(entry.root)?.created != entry.stamp.created { return None; }
    }
    let own_ports = server_connection::own_ports();
    live_launched_profile_in(card, &launched, processes, &own_ports)
}

/// The system's Windows PowerShell (the terminal's private copy is made from it).
fn system_powershell() -> R<std::path::PathBuf> {
    #[cfg(windows)]
    { connect::sys::system_powershell() }
    #[cfg(not(windows))]
    { Ok(powershell()) }
}

/// The terminal's private PowerShell and every exe its strict mode closes, with short names (`connect::terminal_exes_checked`;
/// the copy first, when strict mode may go on it), plus whether discovery was complete (#251). Fails when the copy cannot be made.
fn terminal_set(root: &std::path::Path) -> R<(PathBuf, Vec<(&'static str, PathBuf)>, bool)> {
    let copy = connect::private_powershell(&system_powershell()?, &root.join("terminal"))
        .map_err(|error| format!("Не удалось подготовить терминал: {error}"))?;
    let copy = dunce::canonicalize(&copy).map_err(|error| format!("Не удалось подготовить терминал: {error}"))?;
    let antidex = std::env::current_exe().map_err(e)?;
    let env_path = |var: &str, rel: &str| std::env::var_os(var).map(|v| PathBuf::from(v).join(rel));
    let agents = apps_catalogue::console_agents();
    let tools = connect::ConsoleTools {
        powershell: copy.clone(),
        path: std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default(),
        agents: agents.exes,
        agents_incomplete: agents.incomplete,
        git_roots: [env_path("ProgramFiles", "Git"), env_path("LOCALAPPDATA", r"Programs\Git")].into_iter().flatten().collect(),
        extra: env_path("APPDATA", r"npm\node_modules\opencode-ai\bin\opencode.exe").map(|p| ("opencode", p)).into_iter().collect(),
        windows_apps: env_path("LOCALAPPDATA", r"Microsoft\WindowsApps"),
    };
    let (exes, complete) = connect::terminal_exes_checked(&tools, |exe| connect::strict_allowed(exe, &antidex).is_ok());
    Ok((copy, exes, complete))
}

/// The terminal's strict set, only when discovery was complete (#251) and closes the terminal's own PowerShell.
fn terminal_strict_exes(copy: &std::path::Path, exes: &[(&'static str, PathBuf)], complete: bool) -> Option<Vec<PathBuf>> {
    if !complete {
        return None;
    }
    let first = exes.first().map(|(_, first)| connect::exe_key(first));
    (first == Some(connect::exe_key(copy))).then(|| exes.iter().map(|(_, exe)| exe.clone()).collect())
}

/// The `duo` script, written next to the app's data (rewritten when this build carries another version).
/// The bytes keep their UTF-8 BOM: Windows PowerShell 5.1 reads a file without one as ANSI.
fn duo_script(root: &std::path::Path) -> Option<std::path::PathBuf> {
    const DUO: &[u8] = include_bytes!("../duo/duo.ps1");
    let path = root.join("duo").join("duo.ps1");
    if std::fs::read(&path).ok().as_deref() != Some(DUO) {
        std::fs::create_dir_all(path.parent()?).ok()?;
        std::fs::write(&path, DUO).ok()?;
    }
    Some(path)
}

#[cfg(not(windows))]
fn powershell() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

#[derive(Serialize)]
struct ConnectList {
    tools: Vec<connect::Tool>,
    /// command-line tools found on PATH (they work inside the terminal)
    clis: Vec<&'static str>,
    others: Vec<OtherApp>,
    strict_others: std::collections::HashMap<String, connect::StrictStatus>,
    #[serde(default)]
    shortcut_others: std::collections::HashSet<String>,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    via_antidex_others: std::collections::HashMap<String, String>,
}

/// Another installed program; `ide`: it is a code editor (VS Code family or JetBrains, `connect::is_ide`).
#[derive(Serialize)]
struct OtherApp {
    #[serde(flatten)]
    app: installed::Installed,
    ide: bool,
}

#[cfg(windows)]
static FIREWALL: Mutex<Option<(std::time::Instant, Option<connect::Firewall>)>> = Mutex::new(None);

/// Antidex's strict rules in Windows Firewall (a PowerShell run, about a second), reused for 5 seconds.
fn connect_rules() -> Option<connect::Firewall> {
    #[cfg(windows)]
    { connect::cached(&FIREWALL, std::time::Duration::from_secs(5), connect::sys::strict_rules_now) }
    #[cfg(not(windows))]
    { Some(connect::Firewall::default()) }
}

/// After a change the rules are read again.
#[cfg(windows)]
fn forget_rules() {
    *FIREWALL.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// The installed programs and the strict rules, read side by side.
fn installs_and_rules() -> ((Vec<installed::Installed>, connect::Hints), Option<connect::Firewall>) {
    std::thread::scope(|scope| {
        let rules = scope.spawn(connect_rules);
        let installs = connect::installs();
        (installs, rules.join().ok().flatten())
    })
}

fn known_connect_tools(
    installed: &[installed::Installed],
    hints: &connect::Hints,
    firewall: Option<&connect::Firewall>,
    processes: &[(u32, String)],
) -> Vec<connect::Tool> {
    let antidex = std::env::current_exe().unwrap_or_default();
    connect::KNOWN.iter().map(|k| {
        let found = connect::locate(k, installed, hints);
        let exe = found.as_ref().and_then(|(path, _)| dunce::canonicalize(path).ok());
        let required = exe.as_deref().and_then(|exe| connect::verified_exes(exe, Some(k)).ok());
        let can_strict = required.as_ref().is_some_and(|paths| paths.iter().all(|exe| connect::strict_allowed(exe, &antidex).is_ok()));
        let running = required.as_ref().is_some_and(|paths| {
            any_running(processes, &paths.iter().map(|path| connect::exe_key(path)).collect::<Vec<_>>())
        });
        let rule = connect::rule_name(k.id);
        let strict = connect::current_status(firewall, &rule, required.as_deref());
        let icon = found.as_ref().and_then(|(_, icon)| icon.clone())
            .or_else(|| exe.as_deref().and_then(installed::exe_icon));
        connect::Tool { id: k.id.into(), name: k.name.into(), hint: k.hint.into(),
            path: found.map(|(p, _)| p), icon, running,
            strict, can_strict, covers: Vec::new(), shortcut_managed: false, via_antidex: None }
    }).collect()
}

/// «Терминал через прокси»: its private PowerShell, and strict mode over it and the console tools found on this PC.
fn terminal_tool(root: &std::path::Path, firewall: Option<&connect::Firewall>, processes: &[(u32, String)]) -> connect::Tool {
    let set = terminal_set(root).ok();
    let exes = set.as_ref().and_then(|(copy, exes, complete)| terminal_strict_exes(copy, exes, *complete));
    let copy = set.as_ref().map(|(copy, _, _)| connect::exe_key(copy));
    connect::Tool { id: "terminal".into(), name: "Терминал через прокси".into(),
        hint: "Всё, что запустишь в нём, идёт через прокси".into(),
        path: set.as_ref().map(|(copy, _, _)| copy.display().to_string()), icon: None,
        running: copy.is_some_and(|copy| any_running(processes, &[copy])),
        strict: connect::current_status(firewall, &connect::rule_name("terminal"), exes.as_deref()),
        can_strict: cfg!(windows) && exes.is_some(),
        covers: set.as_ref().filter(|_| exes.is_some()).map(|(_, exes, _)| connect::covers(exes)).unwrap_or_default(),
        shortcut_managed: false, via_antidex: None }
}

/// «Браузер Antidex»: Camoufox, which talks only to the profile's relay (browser.rs), so strict mode cannot break it.
fn browser_tool(root: &std::path::Path, firewall: Option<&connect::Firewall>, processes: &[(u32, String)]) -> connect::Tool {
    let antidex = std::env::current_exe().unwrap_or_default();
    let exe = browser::exe(root).and_then(|p| dunce::canonicalize(p).ok());
    let exes = exe.clone().map(|exe| vec![exe]);
    connect::Tool { id: "browser".into(), name: "Браузер Antidex".into(), hint: "Camoufox с отпечатком профиля".into(),
        path: exe.as_ref().map(|p| p.display().to_string()), icon: None,
        running: exe.as_ref().is_some_and(|exe| any_running(processes, &[connect::exe_key(exe)])),
        strict: connect::strict_status(firewall, &connect::rule_name("browser"), exes.as_deref()),
        can_strict: cfg!(windows) && exe.as_ref().is_some_and(|exe| connect::strict_allowed(exe, &antidex).is_ok()),
        covers: Vec::new(),
        shortcut_managed: false, via_antidex: None }
}

#[tauri::command]
async fn connect_tools(app: State<'_, App>) -> R<ConnectList> {
    apps::require_launch_support()?;
    let root = app.root.clone();
    tokio::task::spawn_blocking(move || connect_list(&root)).await.map_err(e)
}

/// A local inspection in either edition. No profile, relay, installer or launch is needed.
#[tauri::command]
async fn antigravity_patch_status(app: State<'_, App>, path: Option<String>) -> R<AgPatchStatus> {
    let _work = app.start_work()?;
    let path = path.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
    tokio::task::spawn_blocking(move || ag_patch::patch_status(path.as_deref()))
        .await
        .map_err(|_| "Не удалось проверить файлы Antigravity.".to_owned())
}

/// Everything «Подключить» shows (blocking: files, the registry, processes and the firewall).
fn connect_list(root: &std::path::Path) -> ConnectList {
    let ((installed, hints), rules) = installs_and_rules();
    let processes = running_exes();
    let mut tools = Vec::new();
    if cfg!(windows) {
        tools.push(terminal_tool(root, rules.as_ref(), &processes));
    }
    tools.push(browser_tool(root, rules.as_ref(), &processes));
    tools.extend(known_connect_tools(&installed, &hints, rules.as_ref(), &processes));
    #[cfg(windows)]
    let managed_shortcuts = shortcuts::managed_cards();
    #[cfg(not(windows))]
    let managed_shortcuts: std::collections::HashSet<String> = Default::default();
    for tool in &mut tools {
        tool.shortcut_managed = managed_shortcuts.contains(&tool.id);
        tool.via_antidex = live_launched_profile(&tool.id, &processes).map(|(profile, _)| profile);
    }
    let known_paths: Vec<String> = tools.iter().filter_map(|t| t.path.as_ref().map(|p| p.to_lowercase())).collect();
    // not the known ones again, and never Antidex itself (any installed copy: it is the proxy, not a program for it)
    let others: Vec<OtherApp> = installed.into_iter()
        .filter(|a| !known_paths.contains(&a.path.to_lowercase()))
        .filter(|a| !connect::is_cockpit_helper(std::path::Path::new(&a.path)))
        .filter(|a| !std::path::Path::new(&a.path).file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("anon-client.exe")))
        .map(|app| OtherApp { ide: connect::is_ide(std::path::Path::new(&app.path)), app })
        .collect();
    let strict_others = others.iter().map(|other| {
        let path = other.app.path.to_lowercase();
        let exes = dunce::canonicalize(&other.app.path).ok()
            .and_then(|exe| connect::verified_exes(&exe, connect::known_for("", &exe)).ok());
        let status = connect::strict_status(rules.as_ref(), &connect::rule_name(&format!("app:{path}")),
            exes.as_ref().map(|exes| exes.as_slice()));
        (path, status)
    }).collect();
    let shortcut_others = others.iter()
        .map(|other| other.app.path.to_lowercase())
        .filter(|path| managed_shortcuts.contains(&format!("app:{path}")))
        .collect();
    let via_antidex_others = others.iter()
        .filter_map(|other| {
            let path = other.app.path.to_lowercase();
            let (profile, _) = live_launched_profile(&format!("app:{path}"), &processes)?;
            Some((path, profile))
        })
        .collect();
    ConnectList { tools, clis: connect::clis_on_path(), others, strict_others, shortcut_others, via_antidex_others }
}

#[derive(Serialize)]
struct ConnectRun {
    relay: String,
    /// the program was already open without the proxy: nothing started, ask before restarting it
    running: bool,
    /// Antigravity only: what the eligibility patch did ("обход применён" / "обход не применён: …")
    patch: Option<String>,
    /// Confirmation token binding a confirmed restart to the exact running processes snapshotted before the dialog (#370).
    #[serde(skip_serializing_if = "Option::is_none")]
    restart_token: Option<String>,
}

#[cfg(any(windows, test))]
struct RestartApproval {
    card: String,
    profile: String,
    exe: String,
    allowed: Vec<connect::ProcessIdentity>,
    expires: std::time::Instant,
}

#[cfg(any(windows, test))]
static RESTART_APPROVALS: std::sync::LazyLock<Mutex<std::collections::HashMap<String, RestartApproval>>> =
    std::sync::LazyLock::new(Default::default);

#[cfg(any(windows, test))]
fn issue_restart_approval(card: &str, profile: &str, exe: &str, allowed: Vec<connect::ProcessIdentity>) -> String {
    let now = std::time::Instant::now();
    let token = uuid::Uuid::new_v4().to_string();
    let mut map = RESTART_APPROVALS.lock().unwrap();
    map.retain(|_, item| item.expires > now);
    map.insert(token.clone(), RestartApproval {
        card: card.to_owned(),
        profile: profile.to_owned(),
        exe: exe.to_owned(),
        allowed,
        expires: now + std::time::Duration::from_secs(300),
    });
    token
}

#[cfg(any(windows, test))]
fn take_restart_approval(token: Option<&str>, card: &str, profile: &str, exe: &str) -> R<Vec<connect::ProcessIdentity>> {
    let stale = || "Подтверждение перезапуска устарело. Нажми «Запустить» ещё раз.".to_string();
    let token = token.filter(|t| !t.is_empty()).ok_or_else(stale)?;
    let now = std::time::Instant::now();
    let mut map = RESTART_APPROVALS.lock().unwrap();
    map.retain(|_, item| item.expires > now);
    let approval = map.remove(token).ok_or_else(stale)?;
    if approval.card != card || approval.profile != profile || approval.exe != exe {
        return Err(stale());
    }
    Ok(approval.allowed)
}

#[cfg(windows)]
fn already_running(restart_token: Option<String>) -> ConnectRun {
    record(Stage::Running, std::time::Instant::now(), Some("app_already_running"), Transport::Local);
    ConnectRun { relay: String::new(), running: true, patch: None, restart_token }
}

/// Detect the runtime and all helper paths against the real executable, even when Windows
/// needs a different entry point to activate the package with its identity and environment.
fn desktop_program(tool: &str, path: Option<&str>) -> R<(apps::Program, Option<PathBuf>, Vec<String>)> {
    let exe = connect::resolve_exe(tool, path)?;
    let me = std::env::current_exe().map_err(e)?;
    if exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("anon-client.exe"))
        || connect::exe_key(&me) == connect::exe_key(&exe) {
        return Err("Ярлык ведёт на сам Antidex. Проверь путь к программе.".into());
    }
    let known = connect::known_for(tool, &exe);
    let alias = connect::launch_alias(&exe)?;
    let program = apps::Program::new(exe.clone())?;
    let candidates = connect::verified_exes(&exe, known)?;
    let mut verified = Vec::new();
    for path in &candidates {
        match connect::strict_allowed(path, &me) {
            Ok(()) => verified.push(connect::exe_key(path)),
            Err(error) if known.is_some() => return Err(error),
            Err(_) => {} // A manually selected system app must never be killed by path.
        }
    }
    Ok((program, alias, verified))
}

fn desktop_command(program: &apps::Program, alias: Option<&std::path::Path>, mut options: apps::LaunchOptions,
    port: u16, exit: &geo::Geo, profile: &str) -> std::process::Command {
    // ChatGPT's Electron frontend needs flags even if its package layout hides the usual markers.
    // The bundled Codex process and Cockpit's CLI also need the inherited relay environment.
    match connect::known_for("", &program.path).map(|k| k.id) {
        Some("chatgpt") => options.chromium = true,
        Some("telegram") => {
            options.chromium = false;
            options.args.extend(["--".to_string(), claude_route::telegram_socks_url(port)]);
        }
        Some("cockpit") => options.chromium = false, // WebView2 takes its flags from apps::command.
        _ => {}
    }
    let mut entry = program.clone();
    if let Some(alias) = alias { entry.path = alias.to_path_buf(); }
    let mut cmd = apps::command(&entry, &options, port, exit, profile);
    cmd.current_dir(program.path.parent().unwrap());
    cmd
}

/// Starts a program through the profile's proxy. `path` is the exe (from connect_tools); the terminal is the app's
/// private PowerShell copy (so its strict mode never touches the system's PowerShell), and so is the console window
/// of a catalogue agent (`command`). An app that is already open would ignore the proxy (a second start only wakes
/// the first window): without `restart` it is reported as running; with it, its processes are closed first.
#[tauri::command]
async fn connect_launch(
    handle: tauri::AppHandle,
    app: State<'_, App>,
    id: String,
    tool: String,
    path: Option<String>,
    restart: bool,
    restart_token: Option<String>,
    command: Option<String>,
) -> Result<ConnectRun, LaunchError> {
    launch_connected(&handle, &app, id, tool, path, restart, restart_token, LaunchCommand::Standard(command)).await
}

// Only the internal Cockpit commands can supply a config directory or request the
// Google preflight before auto_agy has been committed. Neither is an IPC parameter.
enum LaunchCommand {
    Standard(Option<String>),
    #[cfg(windows)]
    CockpitCodex(PathBuf),
    #[cfg(windows)]
    CockpitGoogle,
}

/// The start behind «Запустить» in the UI and behind the program shortcuts (`--launch`): the same exit check, proxy,
/// profile and running-program check.
async fn launch_connected(
    handle: &tauri::AppHandle,
    app: &App,
    id: String,
    tool: String,
    path: Option<String>,
    restart: bool,
    restart_token: Option<String>,
    source: LaunchCommand,
) -> Result<ConnectRun, LaunchError> {
    #[cfg(not(windows))]
    let _ = &restart_token;
    let command = match &source {
        LaunchCommand::Standard(command) => command.as_deref(),
        #[cfg(windows)]
        LaunchCommand::CockpitCodex(_) => Some("codex"),
        #[cfg(windows)]
        LaunchCommand::CockpitGoogle => Some("agy"),
    };
    let _work = app.start_work()?;
    #[cfg(target_os = "macos")]
    if tool == "terminal" && command == Some("claude") && !restart {
        let cli = macos::cli_command("claude").ok_or("Claude Code CLI не установлен. Установи его и обнови список программ.")?;
        let profile = get(&app, &id)?;
        let (port, exit) = verified_exit_for_app(app, &profile, "claude-cli", "claude", None)
            .await
            .map_err(|issue| LaunchError::network(issue, &id, "Запуск остановлен."))?;
        let root = app.root.clone();
        tokio::task::spawn_blocking(move || macos::open_claude_terminal(&root, cli, port, &exit, None, &id)).await.map_err(e)??;
        return Ok(ConnectRun { relay: format!("127.0.0.1:{port}"), running: false, patch: None, restart_token: None });
    }
    apps::require_launch_support()?;
    let profile = get(&app, &id)?;
    let terminal = tool == "terminal";
    if !terminal && !connect::KNOWN.iter().any(|k| k.id == tool)
        && !tool.strip_prefix("app:").is_some_and(|p| !p.is_empty()) {
        return Err("Неизвестная программа.".into());
    }
    let terminal_command = apps_catalogue::prepare_terminal(terminal, command)?;
    let card = command.and_then(apps_catalogue::cli_id).unwrap_or(&tool).to_owned();
    #[cfg(windows)]
    let _change = {
        let (root, card, path) = (app.root.clone(), card.clone(), path.clone());
        tokio::task::spawn_blocking(move || ProgramChange::begin_launch(&card, || {
            // A cancelled or partial UAC operation can leave the UI and its cached snapshot out of date.
            let rules = connect::sys::strict_rules_now();
            let name = connect::rule_name(&card);
            let exes = rules.as_ref().filter(|fw| connect::rules_present(fw, &name))
                .and_then(|_| strict_exes(&root, &card, path.as_deref().unwrap_or_default()).ok());
            connect::current_status(rules.as_ref(), &name, exes.as_deref())
        })).await.map_err(e)??
    };
    #[cfg(not(windows))]
    let _change = ProgramChange::begin([card.as_str()])?;
    let agy_exe = terminal_command.as_ref().filter(|_| cfg!(windows) && command == Some("agy"))
        .map(|cli| std::path::Path::new(cli.get_program()))
        .filter(|path| path.is_absolute() && path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("agy.exe")))
        .and_then(|path| dunce::canonicalize(path).ok())
        .map(|path| connect::exe_key(&path));
    // the terminal's PowerShell and the console tools its stop button may close inside its window
    let (program, alias, verified, tree_exes) = if terminal {
        let root = app.root.clone();
        let (copy, exes, _) = tokio::task::spawn_blocking(move || terminal_set(&root)).await.map_err(e)??;
        let mut tree: Vec<String> = exes.iter().map(|(_, p)| connect::exe_key(p)).collect();
        if !tree.contains(&connect::exe_key(&copy)) {
            tree.push(connect::exe_key(&copy));
        }
        (apps::Program::new(copy)?, None, Vec::new(), tree)
    } else {
        let name = tool.clone();
        let (program, alias, verified) = tokio::task::spawn_blocking(move || desktop_program(&name, path.as_deref()))
            .await.map_err(e)??;
        (program, alias, verified, Vec::new())
    };
    let exe = &program.path;
    #[cfg(windows)]
    let approved_restart = if !terminal {
        let open = connect::sys::matching_identities(&verified)?;
        if !restart {
            if !open.is_empty() {
                let token = issue_restart_approval(&card, &id, &connect::exe_key(exe), open);
                return Ok(already_running(Some(token)));
            }
            None
        } else {
            let allowed = take_restart_approval(restart_token.as_deref(), &card, &id, &connect::exe_key(exe))?;
            // Reject already-appeared unconfirmed instances before spending time checking the exit (#370).
            connect::check_restart_targets(&open, &allowed)?;
            Some(allowed)
        }
    } else {
        None
    };
    // everything that can fail before anything is closed: the person's open app is not lost for nothing
    let is_ag = if terminal { command == Some("agy") } else { apps::is_antigravity(&exe.to_string_lossy()) };
    let mut progress = ag_progress::Launch::begin(handle, is_ag, cfg!(windows) && !terminal && restart);
    let app_lookup_id = command.and_then(apps_catalogue::cli_id).unwrap_or(&tool);
    let app_lookup_name = connect::KNOWN.iter().find(|k| k.id == tool).map(|k| k.name)
        .or(command)
        .unwrap_or(&tool);
    let (route, exit) = verified_route_for_app(app, &profile, app_lookup_id, app_lookup_name, (!terminal).then_some(exe.as_path()))
        .await
        .map_err(|issue| LaunchError::network(issue, &id, "Запуск остановлен."))?;
    let port = route.port;
    apps::antigravity_exit(command.unwrap_or(&tool), &exit)?;
    apps::antigravity_exit(&exe.to_string_lossy(), &exit)?;
    #[cfg(windows)]
    if terminal && command == Some("agy") {
        let from_cockpit = matches!(source, LaunchCommand::CockpitGoogle);
        if app.cockpit.needs_before_agy(from_cockpit).await {
            let cockpit_port = if LAUNCHED.lock().unwrap().get("cockpit").is_some_and(|l| l.port == port) {
                port
            } else {
                cockpit_exit(app, &profile).await?.0
            };
            app.cockpit.before_agy(cockpit_port, from_cockpit).await?;
        }
    }
    get(app, &id)?;
    #[cfg(windows)]
    if !terminal && restart {
        let allowed = approved_restart.as_deref().unwrap_or(&[]);
        if !exe.is_file() || connect::launch_alias(exe)? != alias {
            return Err("Программа обновилась. Проверь список программ и повтори запуск.".into());
        }
        progress.closing();
        let started = std::time::Instant::now();
        loop {
            let open = connect::sys::matching_identities(&verified)?;
            let remaining = connect::check_restart_targets(&open, allowed)?;
            if remaining.is_empty() {
                break;
            }
            if started.elapsed() > std::time::Duration::from_secs(8) {
                let name = exe.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                return Err(format!("{name} не закрылся — закрой его сам и запусти снова.").into());
            }
            connect::sys::kill_confirmed(&remaining);
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
        LAUNCHED.lock().unwrap().remove(&card);
    }
    // Patch the Antigravity binaries for eligibility bypass before launching. A program that is not
    // Antigravity is left alone; the CLI card patches the `agy` its terminal actually starts (the resolved
    // program, so Windows and macOS both work). The outcome goes back to the page: a miss (a new Antigravity,
    // a locked file, a Program Files install) must not look like a silent success.
    let mut patch = None;
    if is_ag { progress.checking(); }
    if terminal && command == Some("agy") {
        if let Some(bin) = terminal_command.as_ref().map(|c| PathBuf::from(c.get_program())).filter(|p| p.is_file()) {
            let summary = tokio::task::spawn_blocking(move || ag_patch::patch_cli(&bin))
                .await
                .map_err(|e| format!("не удалось запатчить Antigravity: {e}"))?;
            patch = Some(summary);
        }
    } else if is_ag {
        if let Some(inst) = exe.parent() {
            let inst = inst.to_path_buf();
            let summary = tokio::task::spawn_blocking(move || {
                let summary = ag_patch::patch_all_installs();
                let _ = inst;
                summary
            })
            .await
            .map_err(|e| format!("не удалось запатчить Antigravity: {e}"))?;
            // The patched language server reads AG_LS_PROXY before anything else, so the live relay
            // has to be published machine-wide — including for the shortcut the person may use later.
            let mut summary = summary;
            if let Err(err) = ag_env::publish(&app.root, port) {
                eprintln!("ag_env::publish failed: {err}");
                summary.proxy_var_retryable = true;
                if summary.last_error.is_none() {
                    summary.last_error = Some(format!("AG_LS_PROXY: {err}"));
                }
            }
            patch = Some(summary);
        }
    }
    progress.starting(patch.as_ref());
    let args = if terminal {
        let country = exit.country.clone();
        // «Дуэт» in the terminal: the `duo` command (GPT talks, Claude Code does, each sees the other); it runs in the
        // same private PowerShell, so the terminal's strict mode covers it too
        let quote = |p: &std::path::Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
        let duo = duo_script(&app.root).map(|p| format!(
            "function duo {{ & {} -NoProfile -ExecutionPolicy Bypass -File {} @args }}; \
             Write-Host 'duo — «Дуэт»: GPT и Claude в одном окне, каждый видит другого (/help внутри).'; ",
            quote(&exe), quote(&p))).unwrap_or_default();
        let startup = terminal_command.as_ref().map_or_else(String::new, |cmd| {
            let base = apps_catalogue::terminal_startup(cmd);
            if command == Some("agy") {
                format!(
                    "$__sig = Join-Path $env:USERPROFILE '.gemini\\antigravity-cli\\.antidex-switch'; \
                     Remove-Item -LiteralPath $__sig -Force -ErrorAction SilentlyContinue; \
                     $__extra = @(); \
                     while ($true) {{ \
                       {base} @__extra; \
                       if (-not (Test-Path -LiteralPath $__sig)) {{ break }}; \
                       $__cid = (Get-Content -LiteralPath $__sig -Raw -ErrorAction SilentlyContinue); \
                       Remove-Item -LiteralPath $__sig -Force -ErrorAction SilentlyContinue; \
                       $__cid = if ($__cid) {{ $__cid.Trim() }} else {{ '' }}; \
                       Write-Host '[Antidex] Аккаунт переключён — продолжаю сессию…' -ForegroundColor Yellow; \
                       if ($__cid -match '^[0-9a-f-]{{36}}$') {{ $__extra = @('--resume', $__cid, '--prompt-interactive', 'Продолжай с места остановки') }} \
                       else {{ $__extra = @('--continue', '--prompt-interactive', 'Продолжай с места остановки') }} \
                     }}"
                )
            } else {
                base
            }
        });
        let mut args = vec!["-NoExit".into(), "-NoLogo".into()];
        if terminal_command.is_some() {
            args.push("-NoProfile".into());
        }
        args.extend(["-Command".into(), format!(
            "Set-Location -LiteralPath $HOME; $Host.UI.RawUI.WindowTitle = 'Antidex: терминал через прокси ({country})'; \
             Write-Host 'Antidex: этот терминал выходит в интернет через прокси профиля ({country}).' -ForegroundColor Green; \
             Write-Host 'claude, codex, git, npm и другие команды здесь идут через него.'; {duo}{startup}")]);
        args
    } else {
        Vec::new()
    };
    let options = apps::LaunchOptions { args, chromium: program.chromium, java: program.java, capture: false };
    let mut launch = desktop_command(&program, alias.as_deref(), options, port, &exit, &id);
    // T3 Code's own usage events and relay traces stay off (its docs: DO_NOT_TRACK wins)
    if tool == "t3code" {
        launch.env("DO_NOT_TRACK", "1").env("T3CODE_TELEMETRY_ENABLED", "false").env("T3CODE_OTEL_SDK_DISABLED", "true");
        // the agents Antidex installed live in its own folders: T3 finds them on PATH
        if let Some(path) = apps_catalogue::agents_path() {
            launch.env("PATH", path);
        }
    }
    if let Some(cli) = &terminal_command {
        launch.envs(cli.get_envs().filter_map(|(name, value)| value.map(|value| (name, value))));
    }
    #[cfg(windows)]
    if terminal {
        use std::os::windows::process::CommandExt;
        launch.creation_flags(0x0000_0010); // CREATE_NEW_CONSOLE: its own window
    }
    #[cfg(windows)]
    if let LaunchCommand::CockpitCodex(dir) = source {
        launch.env("CODEX_HOME", dir);
    }
    // An external instance can appear during the exit check or while a helper is shutting down.
    // Do not hand it a second launch (it would keep its old proxy), or kill it without consent.
    #[cfg(windows)]
    if !terminal {
        if connect::launch_alias(exe)? != alias {
            return Err("Программа обновилась. Проверь список программ и повтори запуск.".into());
        }
        let open = connect::sys::matching_identities(&verified)?;
        if !open.is_empty() {
            if !restart {
                let token = issue_restart_approval(&card, &id, &connect::exe_key(exe), open);
                return Ok(already_running(Some(token)));
            }
            return Err("Программа снова открылась. Закрой её вручную и повтори запуск.".into());
        }
    }
    let started = std::time::Instant::now();
    let child = with_launch(&app.list, &app.account, &app.relays, &profile, None, &route, |_| {
        if !exe.is_file() || connect::launch_alias(exe)? != alias {
            return Err("Программа обновилась. Проверь список программ и повтори запуск.".into());
        }
        apps::spawn(launch, false).map_err(|err| {
            let (code, message) = diagnostics::spawn_error(&err, started);
            LaunchError::Network { message: message.into(), profile_id: id.clone(), code }
        })
    }).await?;
    record(Stage::Spawn, started, None, Transport::Local);
    // Windows 11 hands the console to Windows Terminal, which can come up minimized (an Antidex started hidden or
    // from a task passes that on): the window with the terminal's title is restored and brought forward
    #[cfg(windows)]
    if terminal && terminal_command.is_none() {
        let title = format!("Antidex: терминал через прокси ({})", exit.country);
        std::thread::spawn(move || show_window_titled(&title, std::time::Duration::from_secs(8)));
    }
    // A catalogue CLI gets its own terminal window under its catalogue id, leaving the plain terminal's card alone.
    let root = child.id().ok_or("Не удалось определить процесс программы.")?;
    let event_card = card.clone();
    remember_launch(card, port, id.clone(), root, verified, tree_exes, agy_exe);
    app.track_process(WorkProcess::Program(child));
    let _ = handle.emit("connect:launched", serde_json::json!({ "tool": event_card, "profile": id }));
    if connect::known_for("", exe).is_some_and(|k| k.id == "telegram") {
        notify(handle, "Telegram", "Нажми «Включить» в Telegram, чтобы подключить SOCKS5-прокси профиля.");
    }
    let patch_note = progress.finish(patch);
    Ok(ConnectRun { relay: format!("127.0.0.1:{port}"), running: false, patch: patch_note, restart_token: None })
}

/// Restores and brings forward the first visible top-level window whose title contains `title`, waiting up to `wait`.
#[cfg(windows)]
fn show_window_titled(title: &str, wait: std::time::Duration) {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindow, SW_RESTORE};
    struct Find { title: String, found: HWND }
    unsafe extern "system" fn each(hwnd: HWND, data: LPARAM) -> i32 {
        let find = unsafe { &mut *(data as *mut Find) };
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let mut buf = [0u16; 512];
        let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if n > 0 && String::from_utf16_lossy(&buf[..n as usize]).contains(&find.title) {
            find.found = hwnd;
            return 0;
        }
        1
    }
    let until = std::time::Instant::now() + wait;
    while std::time::Instant::now() < until {
        let mut find = Find { title: title.to_string(), found: std::ptr::null_mut() };
        unsafe { EnumWindows(Some(each), &mut find as *mut Find as LPARAM) };
        if !find.found.is_null() {
            unsafe {
                if IsIconic(find.found) != 0 {
                    ShowWindow(find.found, SW_RESTORE);
                }
                SetForegroundWindow(find.found);
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// One firewall change at a time (each holds a UAC prompt and the elevated helper).
#[cfg(windows)]
static STRICT_CHANGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The exes strict mode closes for a card, without the safety check: the terminal's set (already checked), the
/// Antidex browser's Camoufox, or a program's verified exes. `path` is not trusted for the terminal and the browser.
#[cfg(windows)]
fn strict_exes(root: &std::path::Path, tool: &str, path: &str) -> R<Vec<PathBuf>> {
    match tool {
        "terminal" => {
            let (copy, exes, complete) = terminal_set(root)?;
            terminal_strict_exes(&copy, &exes, complete)
                .ok_or_else(|| "Не удалось проверить все исполняемые файлы терминала: строгий режим не подтверждён.".into())
        }
        "browser" => {
            let exe = browser::exe(root).and_then(|p| dunce::canonicalize(p).ok()).ok_or("Браузер ещё не скачан.")?;
            apps::Program::new(exe.clone())?;
            Ok(vec![exe])
        }
        id if apps_catalogue::is_cli_id(id) => {
            // Use the single catalogue resolution for CLI cards so rules always match the launched binary (#253).
            apps_catalogue::cli_strict_exe(id)
        }
        _ => {
            let exe = connect::resolve_exe(tool, Some(path))?;
            apps::Program::new(exe.clone())?;
            connect::verified_exes(&exe, connect::known_for(tool, &exe))
        }
    }
}

/// `strict_exes` that strict mode may go on: never Antidex itself, never Windows' own programs.
#[cfg(windows)]
fn strict_allowed_all(exes: &[PathBuf]) -> R<()> {
    let antidex = std::env::current_exe().map_err(e)?;
    exes.iter().try_for_each(|exe| connect::strict_allowed(exe, &antidex))
}

/// Strict mode on or off for a program: Windows Firewall blocks every connection of its exes except to this
/// computer, so nothing can go past the proxy (and without Antidex the program has no internet). Windows asks
/// for administrator rights once per change. For the terminal it closes its private PowerShell and the console
/// tools found on this PC (`terminal_set`), wherever they are started from.
#[tauri::command]
async fn connect_strict(app: State<'_, App>, tool: String, path: Option<String>, on: bool) -> R<connect::StrictStatus> {
    apps::require_launch_support()?;
    #[cfg(windows)]
    {
        let root = app.root.clone();
        let change_guard = ProgramChange::begin([tool.as_str()])?;
        let guard = STRICT_CHANGE.lock().await;
        tokio::task::spawn_blocking(move || {
            let _guards = (guard, change_guard);
            let exes = if on {
                let exes = strict_exes(&root, &tool, path.as_deref().unwrap_or_default())?;
                strict_allowed_all(&exes)?;
                exes
            } else {
                Vec::new()
            };
            let changes = [(connect::rule_name(&tool), exes)];
            let item = StrictItem { tool, path };
            let statuses = apply_strict_changes(&root, std::slice::from_ref(&item), on, &changes)?;
            Ok(statuses[&item.tool])
        }).await.map_err(e)?
    }
    #[cfg(not(windows))]
    {
        let _ = (app, tool, path, on);
        Err("Строгий режим пока только для Windows".into())
    }
}

#[derive(serde::Deserialize)]
struct StrictItem {
    tool: String,
    /// the card's exe (null or missing for the terminal and the browser: their exes are found here)
    #[serde(default)]
    path: Option<String>,
}

#[cfg(windows)]
fn apply_strict_changes(
    root: &std::path::Path,
    items: &[StrictItem],
    on: bool,
    changes: &[(String, Vec<PathBuf>)],
) -> R<std::collections::HashMap<String, connect::StrictStatus>> {
    let helper = if changes.is_empty() {
        Ok(0)
    } else {
        let result = connect::sys::run_elevated(changes);
        forget_rules();
        result
    };
    // An installer can add a sidecar or swap the package during the UAC prompt.
    strict_change_outcome(items, on, helper, connect_rules, |item| {
        strict_exes(root, &item.tool, item.path.as_deref().unwrap_or_default())
    })
}

/// Always refresh the cached snapshot, even after an elevation error or a partial rollback.
/// The UI has one error channel for the whole batch. List only cards that missed their target.
#[cfg(windows)]
fn strict_change_outcome(
    items: &[StrictItem],
    on: bool,
    helper: R<u32>,
    read_rules: impl FnOnce() -> Option<connect::Firewall>,
    resolve: impl Fn(&StrictItem) -> R<Vec<PathBuf>>,
) -> R<std::collections::HashMap<String, connect::StrictStatus>> {
    use connect::StrictStatus;
    let rules = read_rules();
    let wanted = if on { StrictStatus::On } else { StrictStatus::Off };
    let mut statuses = std::collections::HashMap::new();
    let mut warnings = Vec::new();
    for item in items {
        let name = connect::rule_name(&item.tool);
        // After a failed disable, remaining rules can still provide complete protection.
        let exes = rules.as_ref().filter(|fw| connect::rules_present(fw, &name)).and_then(|_| resolve(item).ok());
        let status = connect::current_status(rules.as_ref(), &name, exes.as_deref());
        statuses.insert(item.tool.clone(), status);
        if status != wanted {
            let label = match item.tool.as_str() {
                "terminal" => "Терминал",
                "browser" => "Браузер Antidex",
                id => connect::KNOWN.iter().find(|k| k.id == id).map(|k| k.name)
                    .unwrap_or_else(|| id.trim_start_matches("app:").rsplit(['/', '\\']).next().unwrap_or(id)),
            };
            let state = match status {
                StrictStatus::Off => "строгий режим выключен",
                StrictStatus::On => "строгий режим включён",
                StrictStatus::Stale => "полная защита не подтверждена",
                StrictStatus::Unknown => "не удалось проверить правила",
            };
            warnings.push(format!("{label} — {state}"));
        }
    }
    let result = helper.and_then(connect::sys::strict_helper_result);
    if warnings.is_empty() {
        result?;
        return Ok(statuses);
    }
    let reason = result.err().unwrap_or_else(|| "Не удалось применить настройки строгого режима.".into());
    Err(format!("{reason} {}. Обнови список программ.", warnings.join(". ")))
}

#[cfg(all(test, windows))]
mod strict_change_tests {
    use super::*;
    use connect::StrictStatus::{Off, On};

    fn cards() -> [StrictItem; 2] {
        ["cursor", "vscode"].map(|tool| StrictItem {
            tool: tool.into(), path: Some(format!(r"C:\Mock\{tool}.exe")),
        })
    }

    fn exes(item: &StrictItem) -> R<Vec<PathBuf>> {
        Ok(vec![PathBuf::from(item.path.as_deref().unwrap())])
    }

    fn snapshot(enabled: &[StrictItem]) -> connect::Firewall {
        let rules: Vec<_> = enabled.iter().map(|item| serde_json::json!({
            "name": format!("{} gen-0", connect::rule_name(&item.tool)),
            "path": item.path, "blocking": true,
        })).collect();
        serde_json::from_value(serde_json::json!({ "enabled": true, "rules": rules })).unwrap()
    }

    #[test]
    fn connected_launch_rechecks_rules_after_cancelled_uac_and_allows_off_and_on() {
        let [item, _] = cards();
        let mut current = exes(&item).unwrap();
        let begin = |rules: &connect::Firewall, paths: &[PathBuf]| {
            ProgramChange::begin_launch(&item.tool, || {
                connect::current_status(Some(rules), &connect::rule_name(&item.tool), Some(paths))
            })
        };
        let installed = snapshot(std::slice::from_ref(&item));
        assert!(begin(&snapshot(&[]), &current).is_ok());
        assert!(begin(&installed, &current).is_ok());
        current.push(PathBuf::from(r"C:\Mock\new-sidecar.exe"));
        for _ in 0..2 {
            let err = begin(&installed, &current).err().expect("stale rules allowed a launch");
            assert!(err.contains("Правила строгого режима устарели"));
        }
        let unknown_err = ProgramChange::begin_launch(&item.tool, || {
            connect::current_status(None, &connect::rule_name(&item.tool), Some(&current))
        }).err().expect("unknown firewall state allowed a launch");
        assert!(unknown_err.contains("Не удалось проверить правила строгого режима"));
        assert!(begin(&snapshot(&[]), &current).is_ok());
    }

    #[test]
    fn partial_strict_change_refreshes_both_cards_and_warns_only_for_the_rollback() {
        let items = cards();
        for on in [true, false] {
            let mut cached = if on { snapshot(&[]) } else { snapshot(&items) };
            let error = strict_change_outcome(&items, on, Ok(1), || {
                cached = snapshot(if on { &items[..1] } else { &items[1..] });
                Some(cached.clone())
            }, exes).unwrap_err();
            let actual = items.each_ref().map(|item| {
                connect::current_status(Some(&cached), &connect::rule_name(&item.tool), Some(&exes(item).unwrap()))
            });
            assert_eq!(actual, if on { [On, Off] } else { [Off, On] });
            assert!(error.contains("код 1") && error.contains("VS Code") && !error.contains("Cursor"), "{error}");
            assert!(error.contains(if on { "выключен" } else { "включён" }), "{error}");
        }
    }

    #[test]
    fn strict_success_keeps_the_ipc_map_and_never_masks_helper_errors() {
        let items = cards();
        for on in [true, false] {
            let read = || Some(snapshot(if on { &items } else { &[] }));
            let result = strict_change_outcome(&items, on, Ok(0), read, exes).unwrap();
            let expected = if on { "on" } else { "off" };
            assert_eq!(serde_json::to_value(result).unwrap(), serde_json::json!({"cursor":expected,"vscode":expected}));
            let error = strict_change_outcome(&items, on, Ok(2), read, exes).unwrap_err();
            assert!(error.contains("откат"), "{error}");
        }
    }

    #[test]
    fn strict_failed_read_and_elevation_still_report_the_actual_result() {
        let items = cards();
        let error = strict_change_outcome(&items, true, Err("Ошибка UAC.".into()), || None, exes).unwrap_err();
        assert!(error.contains("UAC") && error.contains("не удалось проверить") && error.contains("Cursor"), "{error}");
        let error = strict_change_outcome(&items, true, Ok(0), || Some(snapshot(&items[..1])), exes).unwrap_err();
        assert!(error.contains("VS Code") && !error.contains("Cursor"), "{error}");
    }
}

/// Strict mode on or off for many cards with one administrator prompt. Cards strict mode cannot go on (Windows' own
/// programs, Antidex, a program that is gone) are left as they are. On success return statuses keyed by card id.
#[tauri::command]
async fn connect_strict_many(app: State<'_, App>, items: Vec<StrictItem>, on: bool) -> R<std::collections::HashMap<String, connect::StrictStatus>> {
    apps::require_launch_support()?;
    #[cfg(windows)]
    {
        let root = app.root.clone();
        let change_guard = ProgramChange::begin(items.iter().map(|item| item.tool.as_str()))?;
        let guard = STRICT_CHANGE.lock().await;
        tokio::task::spawn_blocking(move || {
            let _guards = (guard, change_guard);
            let mut changes: std::collections::BTreeMap<String, Vec<PathBuf>> = Default::default();
            for item in &items {
                let name = connect::rule_name(&item.tool);
                if !on {
                    changes.insert(name, Vec::new());
                } else if let Ok(exes) = strict_exes(&root, &item.tool, item.path.as_deref().unwrap_or_default()) {
                    if strict_allowed_all(&exes).is_ok() { changes.insert(name, exes); }
                }
            }
            let changes: Vec<_> = changes.into_iter().collect();
            apply_strict_changes(&root, &items, on, &changes)
        }).await.map_err(e)?
    }
    #[cfg(not(windows))]
    {
        let _ = (app, items, on);
        Err("Строгий режим пока только для Windows".into())
    }
}

/// The card's launch, or why there is nothing to stop.
fn stop_target(tool: &str) -> R<Launched> {
    let known = matches!(tool, "terminal" | "browser") || connect::KNOWN.iter().any(|k| k.id == tool)
        || apps_catalogue::is_cli_id(tool) || tool.strip_prefix("app:").is_some_and(|path| !path.is_empty());
    if !known {
        return Err("Неизвестная программа.".into());
    }
    let launched = LAUNCHED.lock().unwrap();
    let entry = launched.get(tool).ok_or("Ничего не запущено.")?;
    Ok(entry.clone())
}

/// Closes what a card started: its process tree and every process of the program's own exes (for the terminal and a
/// console agent's window: the window's PowerShell and the console tools inside it). Never Antidex, never anything
/// outside those exes.
#[tauri::command]
async fn connect_stop(tool: String) -> R<()> {
    let change = ProgramChange::begin([tool.as_str()])?;
    let target = stop_target(&tool)?;
    #[cfg(windows)]
    {
        let result = tokio::task::spawn_blocking(move || {
            let _change = change;
            let me = std::process::id();
            let my_exe = std::env::current_exe().ok().and_then(|p| dunce::canonicalize(p).ok()).map(|p| connect::exe_key(&p));
            let mine = |path: &String| Some(path) == my_exe.as_ref();
            let verified: Vec<String> = target.verified.iter().filter(|p| !mine(p)).cloned().collect();
            let closable: Vec<String> = verified.iter().chain(target.tree_exes.iter().filter(|p| !mine(p))).cloned().collect();
            if closable.is_empty() {
                return Err("Эту программу Antidex закрыть не может: закрой её вручную.".to_string());
            }
            let mut found = false;
            for round in 0..=12 {
                let mut targets = connect::sys::launched_processes(target.root, &target.stamp, &verified)?;
                targets.retain(|id| id.pid != me && closable.contains(&id.exe));
                if targets.is_empty() {
                    forget_launch(&tool, &target);
                    return if found { Ok(()) } else { Err("Ничего не запущено.".to_string()) };
                }
                if round == 12 { break; }
                found = true;
                connect::sys::kill_confirmed(&targets);
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Err("Программа не закрылась — закрой её вручную.".to_string())
        }).await.map_err(e)?;
        result
    }
    #[cfg(not(windows))]
    {
        let _ = (target, change);
        Err("Пока только для Windows".into())
    }
}

/// Where a started program's connections go right now.
#[tauri::command]
async fn connect_check(tool: String) -> R<connect::Traffic> {
    let launch = {
        let l = LAUNCHED.lock().unwrap();
        let Some(x) = l.get(&tool) else { return Ok(connect::Traffic::default()) };
        x.clone()
    };
    tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        {
            let all = connect::sys::launched_processes(launch.root, &launch.stamp, &launch.verified)?;
            if all.is_empty() {
                forget_launch(&tool, &launch);
                return Ok(connect::Traffic::default());
            }
            // never Antidex itself (installed in the same folder its own upstream connections would look like a leak);
            // compared in the process table's form (`\\?\` and `/` dropped, lower case)
            let me = std::env::current_exe().ok().and_then(|p| dunce::canonicalize(p).ok())
                .map(|p| connect::exe_key(&p)).unwrap_or_default();
            let my_dir = me.rsplit_once('\\').map(|(d, _)| format!("{d}\\")).unwrap_or_default();
            let pids = all.into_iter().filter(|id| id.pid != std::process::id() && id.exe != me
                && (my_dir.is_empty() || !id.exe.starts_with(&my_dir))).map(|id| id.pid).collect();
            let proxy = network_context::system_proxy_url().as_deref().and_then(network_context::local_proxy);
            let rows = connect::sys::checked_tcp_rows().map_err(|_| "Не удалось проверить все соединения Windows.".to_owned())?;
            let traffic = connect::sys::traffic(&rows, &pids, launch.port, proxy);
            if traffic.foreign_proxy > 0 {
                record(Stage::Traffic, std::time::Instant::now(), Some("foreign_proxy_detected"), Transport::SystemProxy);
            }
            Ok(traffic)
        }
        #[cfg(not(windows))]
        {
            let _ = launch;
            Ok(connect::Traffic::default())
        }
    }).await.map_err(e)?
}

// ---------- account

#[derive(Serialize)]
struct AccountState {
    logged_in: bool,
    me: Option<Me>,
    error: Option<String>,
    server: String,
}

#[tauri::command]
async fn account_status<Rt: tauri::Runtime>(handle: tauri::AppHandle<Rt>, app: State<'_, App>) -> R<AccountState> {
    #[cfg(not(windows))]
    let _ = handle;
    if !app.account.logged_in() {
        return Ok(AccountState { logged_in: false, me: None, error: None, server: account::base() });
    }
    #[cfg(windows)]
    let session = app.account.session_end();
    match app.account.me().await {
        Ok(me) => {
            #[cfg(windows)]
            if let Some(session) = session.filter(|_| me.active) {
                // An active reply may arrive before expire_subscription finishes stopping Cockpit.
                // Wait only in that case, then start_services rechecks the login and subscription.
                let _cleanup = if app.account.subscription_blocked() {
                    Some(CAGE_LIFECYCLE.lock().await)
                } else {
                    None
                };
                cockpit::start_services(handle, Some(session)).await;
            }
            Ok(AccountState { logged_in: true, me: Some(me), error: None, server: account::base() })
        }
        Err(x) => Ok(AccountState { logged_in: app.account.logged_in(), me: None, error: Some(x.to_string()), server: account::base() }),
    }
}

/// The person's Telegram photo (the bot sends it at login) as a data: URL for the sidebar; None when there is none.
#[tauri::command]
async fn account_avatar(app: State<'_, App>) -> R<Option<String>> {
    use base64::Engine;
    Ok(app.account.avatar().await?.map(|(kind, bytes)| {
        format!("data:{kind};base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes))
    }))
}

#[tauri::command]
async fn account_plans(app: State<'_, App>) -> R<Option<Vec<account::PlanOffer>>> {
    app.account.plans().await
}

/// If the system browser cannot open the link, return it so the user can still use the same invoice.
#[tauri::command]
async fn account_pay(
    handle: tauri::AppHandle, app: State<'_, App>, plan: String, proxies: Option<u64>, country: Option<String>,
) -> R<Option<String>> {
    let url = app.account.pay(&plan, proxies, country.as_deref()).await?;
    if handle.opener().open_url(url.as_str(), None::<&str>).is_ok() { Ok(None) } else { Ok(Some(url)) }
}

#[tauri::command]
async fn shop_catalog(app: State<'_, App>) -> R<serde_json::Value> {
    app.account.shop_catalog().await
}

#[tauri::command]
async fn shop_checkout(
    handle: tauri::AppHandle, app: State<'_, App>, uid: String, qty: u64, method: Option<u64>,
) -> R<serde_json::Value> {
    let res = app.account.shop_checkout(&uid, qty, method).await?;
    if let Some(url) = res.get("url").and_then(|v| v.as_str()) {
        let _ = handle.opener().open_url(url, None::<&str>);
    }
    Ok(res)
}

#[tauri::command]
async fn shop_orders(app: State<'_, App>) -> R<serde_json::Value> {
    app.account.shop_orders().await
}

#[tauri::command]
async fn account_team_invite(app: State<'_, App>, proxy_id: i64) -> R<String> {
    app.account.team_invite(proxy_id).await
}

#[tauri::command]
async fn account_team_revoke(app: State<'_, App>, tg_id: i64) -> R<()> {
    app.account.team_revoke(tg_id).await
}

#[tauri::command]
async fn account_logout_others(app: State<'_, App>) -> R<()> {
    app.account.logout_others().await
}

/// https://t.me/<bot>?start=<p>  ->  tg://resolve?domain=<bot>&start=<p> (opens the installed Telegram app)
fn tg_link(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://t.me/")?;
    let (bot, query) = rest.split_once('?').unwrap_or((rest, ""));
    if bot.is_empty() || !bot.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let start = query.split('&').find_map(|kv| kv.strip_prefix("start="));
    Some(match start {
        Some(s) if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') => format!("tg://resolve?domain={bot}&start={s}"),
        _ => format!("tg://resolve?domain={bot}"),
    })
}

/// Is a Telegram app registered for tg:// links? (Windows: registry; elsewhere assume yes and let the OS decide)
fn telegram_installed() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("reg")
            .args(["query", r"HKEY_CLASSES_ROOT\tg\shell\open\command"])
            .creation_flags(0x0800_0000) // no console window
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn open_telegram_desktop(handle: &tauri::AppHandle, url: &str) -> bool {
    tg_link(url).filter(|_| telegram_installed())
        .is_some_and(|tg| handle.opener().open_url(tg, None::<&str>).is_ok())
}

// Only public bot actions may leave the profile on expiry. Never forward a login payload.
fn offer_telegram_browser(url: &str, error: &LaunchError) -> bool {
    matches!(error, LaunchError::Network { code, .. } if *code == NetworkIssue::InactiveSubscription.reason().0)
        && matches!(url.split_once('?'), Some((_, "start=anon_sub" | "start=support" | "start=redeem")))
        && tg_link(url).is_some()
}

/// A signed-in user can open Telegram links through a profile when Telegram Desktop is unavailable.
async fn open_telegram(handle: &tauri::AppHandle, url: &str) -> R<()> {
    if open_telegram_desktop(handle, url) {
        return Ok(());
    }
    let app = handle.state::<App>();
    let has_profile = app.account.logged_in() && !app.list.lock().unwrap().is_empty();
    if has_profile && browser::exe(&app.root).is_none() {
        // the installer's browser may still be unpacking (seconds): wait for it; never start a 1.3 GB download here
        install_bundled_browser(handle, &app).await;
    }
    if has_profile && browser::exe(&app.root).is_some() {
        match open_url_in_profile(&app, url, None).await {
            Ok(_) => return Ok(()),
            Err(error) if offer_telegram_browser(url, &error) => {
                use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
                let (tx, rx) = tokio::sync::oneshot::channel();
                handle.dialog()
                    .message("Подписка неактивна. Открыть ссылку Telegram в системном браузере без прокси Antidex?")
                    .buttons(MessageDialogButtons::OkCancelCustom("Открыть".into(), "Отмена".into()))
                    .show(move |yes| { let _ = tx.send(yes); });
                if !rx.await.unwrap_or(false) {
                    return Err("Открытие ссылки отменено.".into());
                }
            }
            Err(LaunchError::Other(m) | LaunchError::Network { message: m, .. }) => return Err(m),
        }
    }
    handle.opener().open_url(url, None::<&str>).map_err(e)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    pub(super) fn cockpit_test_app(root: &std::path::Path) -> super::App {
        let profile = serde_json::from_value(serde_json::json!({
            "id": "p", "name": "Test", "created": 123
        })).unwrap();
        super::App {
            root: root.into(),
            store: super::Store::new(root),
            list: std::sync::Mutex::new(vec![profile]),
            relays: Default::default(),
            browser_install: Default::default(),
            update_gate: Default::default(),
            work_processes: Default::default(),
            account: std::sync::Arc::new(super::account::tests::signed_in("127.0.0.1:9".parse().unwrap())),
            cockpit: super::cockpit::Hub::restore(root),
            cockpit_login: Default::default(),
            google_checks: Default::default(),
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn damaged_browser_bundle_retries_only_through_a_checked_relay() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("broken.zip");
        std::fs::write(&bundle, b"invalid archive").unwrap();
        let attempts = std::cell::RefCell::new(Vec::new());
        let checked = async {
            assert_eq!(*attempts.borrow(), [None]);
            Ok(31234)
        };
        let install = |relay| {
            attempts.borrow_mut().push(relay);
            let (root, bundle) = (dir.path(), &bundle);
            async move {
                if relay == Some(31234) { return Ok(()); }
                super::browser::install(root, Some(bundle), None, |_, _, _| {}).await.map(|_| ()).map_err(super::e)
            }
        };
        super::install_from_sources(true, Some(checked), install).await.unwrap();
        assert_eq!(*attempts.borrow(), [None, Some(31234)]);

        let offline = || async { Err::<u16, _>("exit unavailable".to_string()) };
        attempts.borrow_mut().clear();
        assert_eq!(super::install_from_sources(true, Some(offline()), install).await.unwrap_err(), "exit unavailable");
        assert_eq!(*attempts.borrow(), [None]);
        let no_profile = None::<std::future::Ready<super::R<u16>>>;
        assert!(super::install_from_sources(true, no_profile, install).await.is_err());
        assert_eq!(*attempts.borrow(), [None, None]);
        super::install_from_sources(true, Some(offline()), |relay| async move {
            assert!(relay.is_none());
            Ok(())
        }).await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn browser_handoff_keeps_the_live_root_of_the_same_profile() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let app = cockpit_test_app(dir.path());
        let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let verified = vec![super::connect::exe_key(&exe)];
        let child = || std::process::Command::new(&exe).args(["/d", "/c", "set /p answer="])
            .creation_flags(0x08000000).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let browser = child();
        let root = browser.id();
        app.remember_browser("p", 12345, browser, verified.clone(), false);
        app.remember_browser("p", 12345, child(), verified.clone(), true);
        let saved = super::LAUNCHED.lock().unwrap().get("browser").map(|entry| entry.root);
        // A newly selected grant cannot move the running window onto a different port.
        app.remember_browser("p", 12346, child(), verified.clone(), true);
        let after_grant = super::LAUNCHED.lock().unwrap().get("browser").map(|entry| (entry.root, entry.port));
        let other = child();
        let other_root = other.id();
        app.remember_browser("other", 12345, other, verified.clone(), false);
        assert_eq!(app.live_browser_port("p"), Some(12345));
        assert_eq!(app.live_browser_port("other"), Some(12345));
        // Returning to profile A after opening B must still preserve A's live root and port.
        app.remember_browser("p", 12345, child(), verified, true);
        let returned_a = super::LAUNCHED.lock().unwrap().remove("browser").map(|entry| (entry.profile, entry.root, entry.port));
        for process in app.work_processes.lock().unwrap().iter_mut() {
            if let super::WorkProcess::Browser { child, .. } = process {
                child.stdin.take();
                child.wait().unwrap();
            }
        }
        assert_eq!(saved, Some(root));
        assert_eq!(after_grant, Some((root, 12345)));
        assert_ne!(other_root, root);
        assert_eq!(returned_a, Some(("p".into(), root, 12345)));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn open_browser_checks_the_port_of_its_selected_route() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let app = cockpit_test_app(dir.path());
        let p = super::get(&app, "p").unwrap();
        let profile_dir = app.store.profile_dir(&p.id);
        let shared = super::start_relay(&app, &p, super::Upstream::Gateway(app.account.clone())).await.unwrap();
        let port = super::start_relay(&app, &p, super::Upstream::GatewayApp(app.account.clone(), "browser".into())).await.unwrap();
        let route = app.relays.launch_route("p#app:browser", port, &app.account).await.unwrap();
        assert_ne!(shared, port);
        // With an untracked surviving window (live=None) and an older shared relay.port on disk,
        // switching onto a dedicated browser route must fail closed until the window is restarted.
        assert!(super::check_open_browser_port(&profile_dir, &route, None).is_err());
        super::check_open_browser_port(&profile_dir, &route, Some(port)).unwrap();
        assert!(super::check_open_browser_port(&profile_dir, &route, Some(shared)).is_err());
        // Once browser-active.port records the exact port the window was spawned with, a surviving
        // window on that same port is accepted, and a different port is rejected.
        std::fs::write(super::browser_port_file(&profile_dir), port.to_string()).unwrap();
        super::check_open_browser_port(&profile_dir, &route, None).unwrap();
        std::fs::write(super::browser_port_file(&profile_dir), shared.to_string()).unwrap();
        assert!(super::check_open_browser_port(&profile_dir, &route, None).is_err());
        std::fs::write(profile_dir.join("relay-app-browser.port"), shared.to_string()).unwrap();
        assert!(super::check_open_browser_port(&profile_dir, &route, None).is_err());

        app.relays.stop_route(&route).await;
        let browser_dir = profile_dir.join("browser");
        std::fs::create_dir_all(&browser_dir).unwrap();
        let _lock = std::fs::OpenOptions::new().write(true).create_new(true).share_mode(0)
            .open(browser_dir.join("parent.lock")).unwrap();
        let up = super::Upstream::GatewayApp(app.account.clone(), "browser".into());
        assert!(matches!(super::start_relay_claimed(&app, &p, up, true).await, Err(super::NetworkIssue::RelayFailed)));
        assert_eq!(std::fs::read_to_string(profile_dir.join("relay-app-browser.port")).unwrap(), shared.to_string());
        app.relays.launch_route("p", shared, &app.account).await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cockpit_always_on_pins_only_the_assigned_app_relay_and_requires_a_durable_port() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        std::fs::write(dir.path().join("cockpit-gateway.json"), serde_json::json!({
            "always_on": true, "binding_profile": "p", "binding_relay_port": port
        }).to_string()).unwrap();
        let mut app = cockpit_test_app(dir.path());
        let me = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        app.account = std::sync::Arc::new(super::account::tests::signed_in(me.local_addr().unwrap()));
        tokio::spawn(async move {
            let (mut client, _) = me.accept().await.unwrap();
            let mut buf = [0; 4096];
            client.read(&mut buf).await.unwrap();
            let body = r#"{"subscription":{"active":true},"assignment":{"country":"DE"},"app_proxies":[{"app_key":"cockpit-tools","country":"FR"}]}"#;
            client.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        });
        let p = super::get(&app, "p").unwrap();
        let up = super::upstream(&app, &p).await.unwrap();
        // A previous shared route can leave this same preferred port in relay.port.
        // On startup an ordinary profile request must leave it for Cockpit's grant.
        let previous = app.store.profile_dir("p").join("relay.port");
        std::fs::create_dir_all(previous.parent().unwrap()).unwrap();
        std::fs::write(&previous, port.to_string()).unwrap();
        drop(busy);
        let shared = super::start_relay(&app, &p, up).await.unwrap();
        assert_ne!(shared, port);
        let busy = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let start = || super::start_relay(&app, &p, super::Upstream::GatewayApp(app.account.clone(), "cockpit-tools".into()));
        assert_eq!(start().await, Err(super::NetworkIssue::RelayFailed));
        drop(busy);
        let saved = app.store.profile_dir("p").join("relay-app-cockpit-tools.port");
        std::fs::create_dir(&saved).unwrap();
        assert_eq!(start().await, Err(super::NetworkIssue::RelayFailed));
        assert!(app.relays.launch_route("p#app:cockpit-tools", port, &app.account).await.is_err());
        std::fs::remove_dir(&saved).unwrap();
        assert_eq!(start().await.unwrap(), port);
        assert_eq!(std::fs::read_to_string(saved).unwrap(), port.to_string());
        assert!(app.relays.launch_route("p", shared, &app.account).await.is_ok());
        app.relays.stop_all().await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cockpit_always_on_refuses_a_busy_port_even_without_an_open_browser() {
        let dir = tempfile::tempdir().unwrap();
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        std::fs::write(dir.path().join("cockpit-gateway.json"), serde_json::json!({
            "always_on": true, "binding_profile": "p", "binding_relay_port": port
        }).to_string()).unwrap();
        let app = cockpit_test_app(dir.path());
        let profile = super::get(&app, "p").unwrap();
        let start = || super::start_relay(&app, &profile, super::Upstream::Gateway(app.account.clone()));
        assert_eq!(start().await, Err(super::NetworkIssue::RelayFailed));
        let saved = app.store.profile_dir("p").join("relay.port");
        assert!(!saved.exists());
        drop(busy);
        assert_eq!(start().await.unwrap(), port);
        assert_eq!(std::fs::read_to_string(saved).unwrap(), port.to_string());
        app.relays.stop_all().await;
    }

    #[tokio::test]
    async fn pending_launch_cannot_spawn_after_logout_even_if_the_profile_remains() {
        let account = std::sync::Arc::new(super::account::tests::signed_in("127.0.0.1:9".parse().unwrap()));
        let profile: super::Profile = serde_json::from_value(serde_json::json!({
            "id": "p", "name": "Test", "created": 123
        })).unwrap();
        let list = std::sync::Mutex::new(vec![profile.clone()]);
        let relays = super::relay::Relays::default();
        let port = relays.ensure("p", super::Upstream::Gateway(account.clone()), None).await.unwrap();
        let route = relays.launch_route("p", port, &account).await.unwrap();
        let spawned = std::cell::Cell::new(false);
        let attempt = || super::with_launch(&list, &account, &relays, &profile, None, &route, |p| {
            spawned.set(true);
            Ok::<_, String>(p)
        });
        assert_eq!(attempt().await.unwrap(), port);
        spawned.set(false);
        account.logout();
        assert!(attempt().await.is_err());
        assert!(!spawned.get());
        relays.stop_all().await;
    }

    #[test]
    fn subscription_expiry_clears_only_effective_gateway_exits() {
        let subscription: super::Profile = serde_json::from_value(serde_json::json!({
            "id": "A", "name": "A", "created": 0, "country": "DE", "exit_ip": "203.0.113.8"
        })).unwrap();
        let mut own = subscription.clone();
        let super::Upstream::Direct(proxy) = cage_test_upstream() else { unreachable!() };
        own.proxy = Some(proxy);
        let mut profiles = [subscription, own];
        super::clear_subscription_exits(&mut profiles, true);
        assert!(profiles[0].country.is_empty() && profiles[0].exit_ip.is_empty());
        assert_eq!(profiles[1].exit_ip, "203.0.113.8");
        super::clear_subscription_exits(&mut profiles, false);
        assert!(profiles[1].country.is_empty() && profiles[1].exit_ip.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn cockpit_card_without_a_shortcut_has_an_icon_and_detects_a_running_cli() {
        use super::connect;
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let gui = root.join("cockpit-tools.exe");
        let cli = root.join("cockpit-cli-bundled.exe");
        // A PE with a known icon, used only as data.
        std::fs::copy(std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("explorer.exe"), &gui).unwrap();
        std::fs::write(&cli, []).unwrap();
        let hints = connect::Hints { exes: vec![gui.clone()], ..Default::default() };
        let processes = [(u32::MAX, connect::exe_key(&cli))];
        let card = super::known_connect_tools(&[], &hints, Some(&connect::Firewall::default()), &processes)
            .into_iter().find(|t| t.id == "cockpit").unwrap();
        assert_eq!(card.path.as_deref(), gui.to_str());
        assert!(card.running && card.can_strict);
        assert_eq!(super::strict_exes(&root, &card.id, card.path.as_deref().unwrap()).unwrap(), [gui, cli]);
        assert!(card.icon.as_deref().is_some_and(|icon| icon.starts_with("data:image/png;base64,")));
    }

    #[tokio::test]
    async fn the_exit_check_rides_out_a_blip_but_still_fails_closed() {
        use super::{passing, with_retries, NetworkIssue};
        use std::cell::Cell;
        let zero = std::time::Duration::ZERO;
        // two blips, then the exit answers: one start, three tries
        let calls = Cell::new(0);
        let ok = with_retries(3, zero, passing, || {
            calls.set(calls.get() + 1);
            let n = calls.get();
            async move { if n < 3 { Err(NetworkIssue::ExitUnavailable) } else { Ok(n) } }
        }).await;
        assert_eq!((ok.ok(), calls.get()), (Some(3), 3));
        // the exit never answers: three tries, then the error (no start)
        calls.set(0);
        let down: Result<(), _> = with_retries(3, zero, passing, || { calls.set(calls.get() + 1); async { Err(NetworkIssue::ExitUnavailable) } }).await;
        assert!(matches!(down, Err(NetworkIssue::ExitUnavailable)) && calls.get() == 3);
        // not signed in does not pass by waiting: one try
        calls.set(0);
        let out: Result<(), _> = with_retries(3, zero, passing, || { calls.set(calls.get() + 1); async { Err(NetworkIssue::NotSignedIn) } }).await;
        assert!(matches!(out, Err(NetworkIssue::NotSignedIn)) && calls.get() == 1);
    }

    #[test]
    fn the_user_build_ignores_development_variables() {
        // PATH is set wherever tests run
        assert!(super::dev_env_in(true, "PATH").is_some());
        assert!(super::dev_env_in(false, "PATH").is_none());
        assert!(super::dev_env_in(true, "ANON_NO_SUCH_VARIABLE").is_none());
    }

    use super::{exit_hidden, lookup_exit, profile_name, tg_link, NetworkIssue};

    #[test]
    fn profile_names_drop_control_and_invisible_characters() {
        assert_eq!(profile_name("\u{0}nul"), "nul");
        assert_eq!(profile_name("  Работа \t\n дом  "), "Работа дом");
        assert_eq!(profile_name("a\u{202E}b\u{200B}c"), "abc");
        assert_eq!(profile_name("\u{0}\u{200B}  "), "Профиль");
        assert_eq!(profile_name(&"Ж".repeat(60)).chars().count(), 40);
        assert_eq!(profile_name("QA-<img src=x>"), "QA-<img src=x>", "HTML stays text; the UI escapes it");
    }

    #[test]
    fn hidden_needs_both_addresses() {
        assert!(exit_hidden("91.210.28.226", "203.0.113.5"));
        assert!(!exit_hidden("203.0.113.5", "203.0.113.5"), "same address: not hidden");
        assert!(!exit_hidden("91.210.28.226", ""), "direct lookup failed: nothing to compare with");
        assert!(!exit_hidden("", "203.0.113.5"));
    }

    #[test]
    fn profile_check_compares_raw_ips_and_masks_the_user_result_before_serialization() {
        for ip in ["203.0.113.8", "2001:db8::8", ""] {
            let exit = super::geo::Geo { ip: ip.into(), country: "ES".into(), ..Default::default() };
            let check = super::profile_check_result(exit.clone(), "192.0.2.1".into(), true, 12, false);
            assert_eq!(check.exit.ip, super::geo::masked_ip(ip));
            assert_eq!(check.hidden, !ip.is_empty());
            assert_eq!(serde_json::to_value(&check).unwrap()["exit"]["ip"], check.exit.ip);
            assert_eq!(check.exit.country, "ES");
            let same = super::profile_check_result(exit.clone(), ip.into(), true, 12, false);
            assert!(!same.hidden);
            let admin = super::profile_check_result(exit, String::new(), false, 12, true);
            assert_eq!(admin.exit.ip, ip);
            assert!(!admin.hidden);
        }
    }

    fn cage_test_upstream() -> super::Upstream {
        super::Upstream::Direct(super::profiles::ProxyCfg {
            kind: "http".into(), host: "127.0.0.1".into(), port: 9, user: String::new(), pass: String::new(),
        })
    }

    #[tokio::test]
    async fn logout_waits_for_an_in_flight_cage_bind_and_drains_its_listener() {
        use super::{relay::Relays, stop_logout_relays, CAGE_LIFECYCLE};
        let relays = Relays::default();
        let operation = CAGE_LIFECYCLE.lock().await;
        let mut logout = std::pin::pin!(stop_logout_relays(&relays));
        assert!(futures_util::poll!(&mut logout).is_pending());
        let queued_check = Some(super::next_protection_check());
        // An admin's direct upstream does not have a session cancellation token.
        let port = relays.ensure("A#cage", cage_test_upstream(), None).await.unwrap();
        assert!(tokio::net::TcpListener::bind(("127.0.0.1", port)).await.is_err());
        drop(operation);
        logout.await;
        assert!(super::check_current(queued_check).is_err());
        let _released = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    }

    #[tokio::test]
    async fn stale_cage_check_cannot_start_a_switch_or_publish_a_report() {
        use super::{cage_switch, invalidate_protection_checks, next_protection_check, with_current_check, CAGE_LIFECYCLE};
        let _operation = CAGE_LIFECYCLE.lock().await;
        let old = Some(next_protection_check());
        invalidate_protection_checks();
        let result = cage_switch(old, async { panic!("stale switch started"); }, |_: ()| Ok(()),
            async { panic!("the active cage must stay untouched"); }).await;
        assert!(result.is_err());
        assert!(with_current_check(old, || Ok(super::checks::report(vec![]))).is_err());
        let fresh = Some(next_protection_check());
        let report = cage_switch(fresh, async { Ok(7) }, |value| Ok(value + 1),
            async { panic!("current switch was closed"); }).await.unwrap();
        assert_eq!(report, 8);
        // When both prepare/commit and emergency close fail, both errors are preserved (#201).
        let both = cage_switch(None, async { Err::<(), String>("primary fail".into()) }, Ok,
            async { Err("hold+terminate fail".into()) }).await.unwrap_err();
        assert!(both.contains("primary fail") && both.contains("hold+terminate fail"), "{both}");
    }

    #[tokio::test]
    async fn invalidation_mid_switch_holds_the_cage_and_preserves_the_saved_profile() {
        use super::{cage_switch, check_current, invalidate_protection_checks, next_protection_check, CAGE_LIFECYCLE};
        use std::cell::Cell;
        let _operation = CAGE_LIFECYCLE.lock().await;
        for before_activate in [true, false] {
            let relays = super::relay::Relays::default();
            let check_gen = Some(next_protection_check());
            let saved = Cell::new("B");
            let held = Cell::new(false);
            let activated = Cell::new(false);
            let (bound, wait_for_bind) = tokio::sync::oneshot::channel();
            let (resume, invalidated) = tokio::sync::oneshot::channel();
            let switch = cage_switch(check_gen, async {
                let port = relays.ensure("A#cage", cage_test_upstream(), None).await.unwrap();
                if !before_activate { activated.set(true); }
                bound.send(port).unwrap();
                invalidated.await.unwrap();
                if before_activate {
                    check_current(check_gen)?;
                    activated.set(true);
                }
                Ok("A")
            }, |profile| {
                saved.set(profile);
                Ok(super::checks::report(vec![]))
            }, async {
                relays.stop("A#cage").await;
                held.set(true);
                Ok(())
            });
            let back_to_b = async {
                let port = wait_for_bind.await.unwrap();
                invalidate_protection_checks();
                resume.send(()).unwrap();
                port
            };
            let (result, port) = tokio::join!(switch, back_to_b);
            assert!(result.is_err() && held.get());
            assert_eq!(activated.get(), !before_activate);
            assert_eq!(saved.get(), "B");
            let _released = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn exit_check_requires_a_valid_address_from_the_relay() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let server = async {
            let mut client = BufReader::new(relay.accept().await.unwrap().0);
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("CONNECT ipinfo.io:443 "));
            loop {
                line.clear();
                if client.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" { break; }
            }
            client.get_mut().write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(lookup_exit(port), server)
        }).await.unwrap();
        assert_eq!(result.unwrap_err(), NetworkIssue::ExitUnavailable);
    }

    /// The stop button only closes what a card started: an unknown card or one that started nothing is refused.
    #[test]
    fn stop_refuses_unknown_and_not_started_cards() {
        for unknown in ["", "notepad", "app:", "../terminal", "Terminal", "claude-cli2"] {
            assert_eq!(super::stop_target(unknown).err().as_deref(), Some("Неизвестная программа."), "{unknown}");
        }
        for not_started in ["app:c:\\nothing\\started-by-tests.exe", "windsurf"] {
            assert_eq!(super::stop_target(not_started).err().as_deref(), Some("Ничего не запущено."), "{not_started}");
        }
        let card = "app:c:\\tests\\stop-target.exe";
        super::LAUNCHED.lock().unwrap().insert(card.into(), super::Launched {
            port: 1, profile: "p1".into(), stamp: Default::default(), root: 42, verified: vec!["c:\\tests\\stop-target.exe".into()], tree_exes: Vec::new(), agy_exe: None });
        let target = super::stop_target(card).unwrap();
        assert_eq!((target.root, target.verified.len(), target.tree_exes.len()), (42, 1, 0));
        super::LAUNCHED.lock().unwrap().remove(card);
    }

    #[cfg(windows)]
    #[test]
    fn awaited_cli_callback_requires_a_known_exe_in_a_live_cli_tree() {
        use super::{cli_callback_pid_for, launched_program_pid_for, Launched};
        let exe = r"c:\tools\node.exe";
        let shell = r"c:\tools\powershell.exe";
        let launch = |root| Launched {
            port: 1, profile: "p1".into(), stamp: Default::default(), root, verified: Vec::new(), tree_exes: vec![exe.into(), shell.into()], agy_exe: None,
        };
        let launched = std::collections::HashMap::from([
            ("gemini".into(), launch(20)), ("terminal".into(), launch(50)), ("browser".into(), launch(60)),
        ]);
        let processes = || vec![(20, 10), (30, 20), (31, 30), (50, 10), (51, 50), (60, 10), (61, 60)];
        let allowed = |pid, key: &str| cli_callback_pid_for(pid, key, &launched, 10, processes);
        assert!(allowed(30, exe) && allowed(31, exe));
        assert!(!launched_program_pid_for(30, exe, &launched, |_, _, _, _| false));
        for pid in [0, 10, 20, 51, 61, 90] {
            assert!(!allowed(pid, exe));
        }
        assert!(!allowed(31, shell));
        assert!(!allowed(31, r"d:\other\node.exe"));
        assert!(!cli_callback_pid_for(30, exe, &launched, 10, || vec![(30, 20)]));
        assert!(!cli_callback_pid_for(30, exe, &launched, 10, || vec![(30, 20), (20, 99)]));
    }

    #[cfg(windows)]
    #[test]
    fn launched_program_pid_accepts_only_the_agy_cards_native_listener() {
        use super::{launched_program_pid_for, loopback, Launched};
        let exe = r"c:\tools\agy.exe";
        let shell = r"c:\tools\powershell.exe";
        let other_tool = r"c:\tools\other.exe";
        let owner = |pid, key: &str, root, expected: &str| {
            loopback::agy_in_launch(pid, key, root, expected, 10, || {
                vec![(20, 10), (30, 20), (31, 20), (32, 20), (40, 99)]
            })
        };
        let mut launched = std::collections::HashMap::from([
            ("terminal".into(), Launched {
                port: 1, profile: "p1".into(), stamp: Default::default(), root: 20, verified: vec![shell.into()], tree_exes: vec![exe.into()], agy_exe: None,
            }),
            (format!("app:{exe}"), Launched {
                port: 1, profile: "p1".into(), stamp: Default::default(), root: 40, verified: vec![exe.into()], tree_exes: Vec::new(), agy_exe: None,
            }),
        ]);
        assert!(!launched_program_pid_for(30, exe, &launched, owner));
        launched.insert("agy".into(), Launched {
            port: 1, profile: "p1".into(), stamp: Default::default(), root: 20, verified: Vec::new(), tree_exes: vec![shell.into(), other_tool.into()],
            agy_exe: Some(exe.into()),
        });
        assert!(launched_program_pid_for(30, exe, &launched, owner));
        assert!(!launched_program_pid_for(20, shell, &launched, owner));
        assert!(!launched_program_pid_for(31, other_tool, &launched, owner));
        assert!(!launched_program_pid_for(32, r"d:\tools\agy.exe", &launched, owner));
        assert!(!launched_program_pid_for(40, exe, &launched, owner));
    }

    /// On this PC: the private copy comes first and runs as itself, and nothing of Windows or Antidex is in the set.
    #[cfg(windows)]
    #[test]
    fn the_terminal_set_of_this_pc() {
        let dir = tempfile::tempdir().unwrap();
        let (copy, exes, complete) = super::terminal_set(dir.path()).unwrap();
        assert!(copy.starts_with(dunce::canonicalize(dir.path()).unwrap().join("terminal")));
        // Incomplete scan must refuse strict mode (#251).
        assert!(super::terminal_strict_exes(&copy, &exes, false).is_none());
        if complete {
            let strict = super::terminal_strict_exes(&copy, &exes, true).expect("strict mode covers the copy");
            assert_eq!(strict[0], copy);
        }
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
        for (_, exe) in &exes {
            let key = super::connect::exe_key(exe);
            assert!(!key.starts_with(&windows) && !key.contains(r"\microsoft\windowsapps\"), "{key}");
        }
        eprintln!("terminal covers {:?}: {exes:?}", super::connect::covers(&exes));
        let out = std::process::Command::new(&copy)
            .args(["-NoProfile", "-NonInteractive", "-Command", "[Net.ServicePointManager]::SecurityProtocol; (Get-Process -Id $PID).Path"])
            .output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout).to_lowercase();
        assert!(out.contains("systemdefault"), "the copy keeps the system's TLS settings: {out}");
        assert!(out.contains(&super::connect::exe_key(&copy)), "it runs as the copy: {out}");
    }

    #[test]
    fn shortcut_strict_guard_blocks_stale_and_allows_off_and_on() {
        assert!(super::shortcut_strict_guard(super::connect::StrictStatus::Stale).is_err());
        assert!(super::shortcut_strict_guard(super::connect::StrictStatus::Off).is_ok());
        assert!(super::shortcut_strict_guard(super::connect::StrictStatus::On).is_ok());
        assert!(super::shortcut_strict_guard(super::connect::StrictStatus::Unknown).is_ok());
    }

    #[test]
    fn live_launched_profile_matches_only_active_owned_root_and_relay() {
        let exe = r"c:\tools\cockpit-tools.exe".to_string();
        let launched = std::collections::HashMap::from([(
            "cockpit".to_string(),
            super::Launched {
                port: 51234,
                profile: "prof-a".into(),
                root: 777, stamp: Default::default(),
                verified: vec![exe.clone()],
                tree_exes: Vec::new(),
                agy_exe: None,
            },
        )]);
        let alive = vec![(777, exe.clone())];
        assert_eq!(
            super::live_launched_profile_in("cockpit", &launched, &alive, &[51234]),
            Some(("prof-a".into(), 777))
        );
        // Dead/restarted under a different PID must NOT falsely report as Antidex-launched.
        let different_pid = vec![(888, exe.clone())];
        assert_eq!(super::live_launched_profile_in("cockpit", &launched, &different_pid, &[51234]), None);
        // Reused PID with another executable must not match.
        let reused_pid = vec![(777, r"c:\windows\notepad.exe".into())];
        assert_eq!(super::live_launched_profile_in("cockpit", &launched, &reused_pid, &[51234]), None);
        // Stopped relay port must not match.
        assert_eq!(super::live_launched_profile_in("cockpit", &launched, &alive, &[59999]), None);
    }

    #[test]
    fn restart_approval_token_is_single_use_and_bound_to_card_profile_and_exe() {
        let proc = super::connect::ProcessIdentity { pid: 77, exe: r"c:\app\tool.exe".into(), created: 12345 };
        let tok = super::issue_restart_approval("cursor", "prof-1", r"c:\app\tool.exe", vec![proc.clone()]);
        assert!(super::take_restart_approval(None, "cursor", "prof-1", r"c:\app\tool.exe").is_err());
        let tok2 = super::issue_restart_approval("cursor", "prof-1", r"c:\app\tool.exe", vec![proc.clone()]);
        assert!(super::take_restart_approval(Some(&tok2), "cursor", "prof-2", r"c:\app\tool.exe").is_err());
        assert_eq!(super::take_restart_approval(Some(&tok), "cursor", "prof-1", r"c:\app\tool.exe").unwrap(), vec![proc]);
        // Single-use: a replay fails closed (#370).
        assert!(super::take_restart_approval(Some(&tok), "cursor", "prof-1", r"c:\app\tool.exe").is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stale_launch_is_pruned_without_removing_a_replacement_with_the_same_pid_and_exe() {
        let card = "app:recycled-test.exe";
        let root = std::process::id();
        let mut stamp = super::connect::sys::launch_stamp(root).unwrap();
        stamp.created -= 1;
        let stale = super::Launched {
            port: 1, profile: "old".into(), root, stamp, tree_exes: vec![], agy_exe: None,
            verified: vec![super::connect::sys::process_identity(root).unwrap().exe],
        };
        super::LAUNCHED.lock().unwrap().insert(card.into(), stale.clone());
        assert_eq!(super::connect_check(card.into()).await.unwrap(), super::connect::Traffic::default());
        assert!(!super::LAUNCHED.lock().unwrap().contains_key(card));
        let current = super::Launched { stamp: super::connect::sys::launch_stamp(root).unwrap(), ..stale.clone() };
        super::LAUNCHED.lock().unwrap().insert(card.into(), current);
        super::forget_launch(card, &stale);
        assert!(super::LAUNCHED.lock().unwrap().remove(card).is_some());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stop_reports_a_card_whose_program_is_gone() {
        // started once (a pid that is not alive, an exe nothing runs): nothing to close, said in words
        let card = "app:c:\\tests\\gone.exe";
        super::LAUNCHED.lock().unwrap().insert(card.into(), super::Launched {
            port: 1, profile: "p1".into(), stamp: Default::default(), root: u32::MAX - 3, verified: vec!["c:\\tests\\gone.exe".into()], tree_exes: Vec::new(), agy_exe: None });
        assert_eq!(super::connect_stop(card.into()).await.unwrap_err(), "Ничего не запущено.");
        // a launch that may close nothing (all its exes refused) is not pretended to be stopped
        super::LAUNCHED.lock().unwrap().insert(card.into(), super::Launched {
            port: 1, profile: "p1".into(), stamp: Default::default(), root: u32::MAX - 3, verified: Vec::new(), tree_exes: Vec::new(), agy_exe: None });
        assert!(super::connect_stop(card.into()).await.unwrap_err().contains("закрой её вручную"));
        super::LAUNCHED.lock().unwrap().remove(card);
    }

    #[test]
    fn telegram_browser_fallback_is_limited_to_public_actions_on_expiry() {
        use super::{offer_telegram_browser, LaunchError};
        let expired = LaunchError::network(NetworkIssue::InactiveSubscription, "p", "");
        for url in ["https://t.me/test_bot?start=anon_sub", "https://t.me/test_bot?start=support", super::REDEEM_URL] {
            assert!(offer_telegram_browser(url, &expired));
            for issue in [NetworkIssue::RelayFailed, NetworkIssue::ExitUnavailable, NetworkIssue::GatewayUnavailable] {
                assert!(!offer_telegram_browser(url, &LaunchError::network(issue, "p", "")));
            }
        }
        for url in ["https://t.me/test_bot?start=login_123", "https://t.me/test_bot?start=support&token=x",
                    "https://t.me.example/test_bot?start=anon_sub", "https://t.me/bot/path?start=redeem"] {
            assert!(!offer_telegram_browser(url, &expired));
        }
    }

    #[test]
    fn telegram_links() {
        assert_eq!(tg_link(super::REDEEM_URL).as_deref(), Some("tg://resolve?domain=AntidexAppBot&start=redeem"));
        assert_eq!(tg_link("https://t.me/some_bot?start=login_Ab9-x").as_deref(), Some("tg://resolve?domain=some_bot&start=login_Ab9-x"));
        assert_eq!(tg_link("https://t.me/some_bot").as_deref(), Some("tg://resolve?domain=some_bot"));
        assert_eq!(tg_link("https://t.me/bad bot?start=x"), None);
        assert_eq!(tg_link("https://example.com/x"), None);
        assert_eq!(tg_link("https://t.me/b?start=a%20b").as_deref(), Some("tg://resolve?domain=b"));
    }
}

/// Opens the bot in Telegram; returns the code the UI then polls with.
#[tauri::command]
async fn login_start(handle: tauri::AppHandle, app: State<'_, App>) -> R<String> {
    let device = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "ПК".into());
    let (code, url) = app.account.login_start(&device).await?;
    if url.starts_with("https://t.me/") && !open_telegram_desktop(&handle, &url) {
        handle.opener().open_url(&url, None::<&str>).map_err(e)?;
    }
    Ok(code)
}

#[tauri::command]
async fn login_poll(app: State<'_, App>, code: String) -> R<bool> {
    app.account.login_poll(&code).await
}

#[tauri::command]
async fn logout(app: State<'_, App>) -> R<()> {
    invalidate_protection_checks();
    app.cockpit_login.cancel(None, None);
    app.google_checks.cancel();
    {
        // Serialize the session change with the final synchronous launch check.
        let _profiles = app.list.lock().unwrap();
        app.account.logout();
    }
    #[cfg(windows)]
    app.cockpit.pause_binding(&app).await;
    if let Err(err) = phone::stop(&app.root, None).await {
        eprintln!("phone::stop on logout: {err}");
    }
    stop_logout_relays(&app.relays).await;
    Ok(())
}

async fn stop_logout_relays(relays: &relay::Relays) {
    // Cancel the session immediately, then wait for any owner of the cage
    // to finish binding its listener before draining the relay map.
    #[cfg(any(windows, test))]
    let _cage = CAGE_LIFECYCLE.lock().await;
    relays.stop_all().await;
    // Also retire diagnostics started while logout was waiting for the cage.
    invalidate_protection_checks();
}

#[tauri::command]
async fn choose_country(app: State<'_, App>, country: String) -> R<()> {
    app.cockpit_login.cancel(None, None);
    app.google_checks.cancel();
    app.account.assign(&country).await
}

/// Subscription page in the bot (payment; the website comes later). The link comes from the server.
#[tauri::command]
async fn open_subscribe(handle: tauri::AppHandle, app: State<'_, App>) -> R<()> {
    let url = app.account.me().await.map_err(e)?.subscribe_url;
    if !url.starts_with("https://t.me/") {
        return Err("сервер не дал ссылку на оплату".into());
    }
    open_telegram(&handle, &url).await
}

// ---------- browser

#[derive(Serialize)]
struct BrowserState {
    installed: bool,
    version: String,
}

#[tauri::command]
fn browser_status(app: State<App>) -> BrowserState {
    BrowserState { installed: browser::exe(&app.root).is_some(), version: browser::VERSION.into() }
}

#[derive(Clone, Serialize)]
struct Progress {
    stage: String,
    got: u64,
    total: u64,
}

/// `id`: the profile whose relay a download goes through. Without one only the installer's archive can be used.
#[tauri::command]
async fn install_browser(handle: tauri::AppHandle, app: State<'_, App>, id: Option<String>) -> R<()> {
    let app = app.inner();
    let bundled = handle.path().resource_dir().ok().and_then(|d| browser::bundled(&d)).is_some();
    let checked = id.filter(|id| !id.is_empty() && browser::exe(&app.root).is_none()).map(|id| async move {
        let p = get(app, &id)?;
        Ok(relay_and_geo(app, &p).await.map_err(|x| format!("{x} Браузер не скачан."))?.0)
    });
    install_from_sources(bundled, checked, |relay| install_browser_now(&handle, app, relay)).await
}

async fn install_from_sources<F: std::future::Future<Output = R<()>>>(
    bundled: bool, checked: Option<impl std::future::Future<Output = R<u16>>>, install: impl Fn(Option<u16>) -> F,
) -> R<()> {
    let Some(checked) = checked else { return install(None).await };
    if bundled && install(None).await.is_ok() {
        return Ok(());
    }
    // The profile lookup and exit probe are lazy. No download can start without both.
    install(Some(checked.await?)).await
}

/// Only the archive the full installer brought (waits for an unpack already running); no download.
async fn install_bundled_browser(handle: &tauri::AppHandle, app: &App) {
    if handle.path().resource_dir().ok().and_then(|d| browser::bundled(&d)).is_some() {
        let _ = install_browser_now(handle, app, None).await;
    } else {
        let _wait = app.browser_install.lock().await; // the start-up unpack may have just taken the archive
    }
}

/// From the installer archive, otherwise from the download through `relay` (none: no download).
async fn install_browser_now(handle: &tauri::AppHandle, app: &App, relay: Option<u16>) -> R<()> {
    let _work = app.start_work()?;
    let _operation = app.browser_install.lock().await;
    let bundle = if relay.is_none() {
        handle.path().resource_dir().ok().and_then(|d| browser::bundled(&d))
    } else {
        None // The checked download must not try a rejected archive a second time.
    };
    let last = Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
    browser::install(&app.root, bundle.as_deref(), relay, |stage, got, total| {
        let mut l = last.lock().unwrap();
        if stage != "download" || l.elapsed().as_millis() > 200 {
            *l = std::time::Instant::now();
            let _ = handle.emit("browser-progress", Progress { stage: stage.into(), got, total });
        }
    })
    .await
    .map_err(e)?;
    // the installer's archive is not needed once the browser is unpacked (~425 MB in the install folder)
    if let Ok(resources) = handle.path().resource_dir() {
        browser::drop_bundled(&app.root, &resources);
    }
    Ok(())
}

async fn open_in_browser(app: &App, id: &str, url: Option<&str>) -> Result<String, LaunchError> {
    open_in_browser_inner(app, id, url, false).await
}

fn check_open_browser_port(profile_dir: &std::path::Path, route: &LaunchRoute, live: Option<u16>) -> R<()> {
    let read_port = |path: PathBuf| std::fs::read_to_string(path).ok().and_then(|s| s.trim().parse::<u16>().ok());
    let saved = read_port(relay_port_file(profile_dir, route.app_key()));
    if saved != Some(route.port) || live.is_some_and(|port| port != route.port) {
        return Err("Окно браузера этого профиля работает на старом порту. Закрой его и открой браузер заново.".into());
    }
    if live.is_none() {
        let active = read_port(browser_port_file(profile_dir));
        let shared = read_port(relay_port_file(profile_dir, None));
        let mismatch = match active {
            Some(port) => port != route.port,
            // Legacy window without browser-active.port: fail closed if a different shared port exists.
            None => route.app_key().is_some() && shared.is_some_and(|port| port != route.port),
        };
        if mismatch {
            return Err("Окно браузера этого профиля работает на старом порту. Закрой его и открой браузер заново.".into());
        }
    }
    Ok(())
}

async fn open_in_browser_inner(app: &App, id: &str, url: Option<&str>, await_oauth: bool) -> Result<String, LaunchError> {
    let _work = app.start_work()?;
    let exe = browser::exe(&app.root).ok_or("браузер ещё не скачан")?;
    let p = get(app, id)?;
    let (route, g) = verified_route_for_app(app, &p, "browser", "Браузер Antidex", Some(&exe))
        .await
        .map_err(|x| LaunchError::network(x, id, "Браузер не открыт."))?;
    let port = route.port;
    let (child, already_open) = {
        let list = app.list.lock().unwrap();
        if !list.iter().any(|entry| entry.id == id) { return Err("Профиль удалён.".into()); }
        let profile_dir = app.store.profile_dir(id);
        let browser_dir = profile_dir.join("browser");
        // Verify that an already-open Camoufox window is bound to this exact relay port (#270).
        let already_open = browser::profile_running(&browser_dir);
        if already_open {
            check_open_browser_port(&profile_dir, &route, app.live_browser_port(id))?;
        }
        if await_oauth {
            if let Some(link) = url {
                let shared_relay = std::fs::read_to_string(relay_port_file(&profile_dir, None))
                    .ok().and_then(|s| s.trim().parse::<u16>().ok());
                loopback::await_callback_for_route(link, id, port, shared_relay);
            }
        }
        if !already_open {
            claude_route::write_atomic(&browser_port_file(&profile_dir), &port.to_string(), 0o600)
                .map_err(|_| "Не удалось сохранить порт браузера.")?;
        }
        let child = match browser::launch(&exe, &browser_dir, port, &g, url) {
            Ok(child) => child,
            Err(err) => {
                if !already_open {
                    let _ = std::fs::remove_file(browser_port_file(&profile_dir));
                }
                return Err(e(err).into());
            }
        };
        (child, already_open)
    };
    // the «Браузер Antidex» card: its live check and its stop button (every Camoufox window of this install)
    let verified = dunce::canonicalize(&exe).map(|exe| vec![connect::exe_key(&exe)]).unwrap_or_default();
    app.remember_browser(id, port, child, verified, already_open);
    // the exit address only in the team build: a user's screenshot or stream never shows the proxy
    Ok(if is_admin() { format!("{} {} · {}", g.country, g.city, g.ip) } else { format!("{} {}", g.country, g.city).trim().to_string() })
}

#[tauri::command]
fn cockpit_pending_oauth(app: State<'_, App>) -> R<cockpit_login::PendingOAuth> {
    cockpit_login::read_pending_oauth(&app.root)
}

#[tauri::command]
async fn cockpit_auto_login_start(
    handle: tauri::AppHandle,
    app: State<'_, App>,
    id: String,
    email: String,
    auth_url: Option<String>,
    expected_login_id: Option<String>,
    password: Option<String>,
    totp_secret: Option<String>,
) -> R<u64> {
    let credentials = cockpit_login::Credentials::new(password, totp_secret);
    if !cfg!(windows) { return Err("Вход в Cockpit Tools доступен только в Windows.".into()); }
    let email = cockpit_login::checked_email(&email)?;
    let _work = app.start_work()?;
    let ticket = app.cockpit_login.reserve_with_credentials(&id, credentials)?;
    Ok(ticket.start(handle, id, email, auth_url, expected_login_id))
}

#[tauri::command]
fn cockpit_auto_login_stop(app: State<'_, App>, session_id: u64) -> R<bool> {
    if !cfg!(windows) { return Ok(false); }
    Ok(app.cockpit_login.cancel(Some(session_id), None))
}

#[tauri::command]
async fn open_browser(app: State<'_, App>, id: String) -> Result<String, LaunchError> {
    open_in_browser(&app, &id, None).await
}

#[tauri::command]
async fn google_account_check(app: State<'_, App>, id: String) -> R<google_doctor::Report> {
    google_doctor::check(&app, &id).await
}

/// A program's page in the Microsoft Store app, for the person to press «Получить» (ChatGPT for Windows): winget is
/// old or missing on many machines (admin-14, VM). Only a Store product id: 12 letters and digits.
#[tauri::command]
fn open_store(product: String) -> R<()> {
    if product.len() != 12 || !product.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return Err("это не номер приложения в Microsoft Store".into());
    }
    // opened as a link by the shell (the Store's protocol); handed to explorer.exe it opened «Документы» (the owner)
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let (verb, uri) = (wide("open"), wide(&format!("ms-windows-store://pdp/?ProductId={product}")));
        let done = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), uri.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
        // ShellExecute reports success with a value above 32
        if done as isize > 32 { Ok(()) } else { Err("Не удалось открыть Microsoft Store".into()) }
    }
    #[cfg(not(windows))]
    {
        Err("Microsoft Store есть только в Windows".into())
    }
}

/// Any link from the app (a program's site in «Программы») goes to the antidetect browser: the given profile, else
/// the first one. Never the ordinary browser.
#[tauri::command]
async fn open_link(app: State<'_, App>, url: String, id: Option<String>) -> Result<String, LaunchError> {
    open_url_in_profile(&app, &url, id).await
}

async fn open_url_in_profile(app: &App, url: &str, id: Option<String>) -> Result<String, LaunchError> {
    open_url_in_profile_inner(app, url, id, false).await
}

async fn open_program_url_in_profile(app: &App, url: &str, id: Option<String>) -> Result<String, LaunchError> {
    open_url_in_profile_inner(app, url, id, true).await
}

async fn open_url_in_profile_inner(app: &App, url: &str, id: Option<String>, await_oauth: bool) -> Result<String, LaunchError> {
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains(char::is_whitespace) {
        return Err("это не ссылка".into());
    }
    let pid = id
        .or_else(|| app.list.lock().unwrap().first().map(|p| p.id.clone()))
        .ok_or("нет профиля - создай профиль, чтобы открывать ссылки")?;
    open_in_browser_inner(app, &pid, Some(url), await_oauth).await
}

// ---------- links from programs and shortcuts (links.rs, shortcuts.rs, loopback.rs)

/// The launcher's arguments, for the first start and for a second start that reaches the running app: a program's
/// link opens in its profile, a shortcut starts its program.
fn from_arguments(handle: &tauri::AppHandle, argv: &[String]) {
    let args = links::parse_args(argv);
    if let Some(url) = args.open_url {
        if let Some(profile) = args.profile.filter(|_| links::program_link(&url)) {
            let handle = handle.clone();
            tauri::async_runtime::spawn(async move { open_link_from_program(&handle, &url, &profile).await });
        }
    } else if args.launch.is_some() {
        // macOS: a Dock icon's request starts the program strictly under the relay's sandbox (gui_apps.rs)
        #[cfg(target_os = "macos")]
        if let Some(req) = gui_apps::parse_launch(argv) {
            gui_apps::start_from_args(handle.clone(), req);
        }
        #[cfg(not(target_os = "macos"))]
        match (args.launch, args.profile) {
            (Some(card), Some(profile)) => {
                let handle = handle.clone();
                tauri::async_runtime::spawn(async move { launch_from_shortcut(&handle, &card, &profile).await });
            }
            _ => notify(handle, "Antidex", "В ярлыке не указан профиль. Создай ярлык заново на главном экране."),
        }
    }
}

/// A program's link goes to its profile's browser, never to an ordinary one. When that fails, the link is copied and
/// the person pastes it where they choose.
async fn open_link_from_program(handle: &tauri::AppHandle, url: &str, profile: &str) {
    let app = handle.state::<App>();
    if let Err(error) = open_program_url_in_profile(&app, url, Some(profile.to_string())).await {
        let copied = links::copy_text(url);
        let tail = if copied { "Ссылка скопирована: вставь её в браузер Antidex." }
            else { "Скопируй ссылку из окна программы и открой её в браузере Antidex." };
        notify(handle, "Ссылка не открыта в браузере Antidex", &format!("{} {tail}", launch_error_text(&error)));
    }
}

fn shortcut_strict_guard(status: connect::StrictStatus) -> R<()> {
    if status == connect::StrictStatus::Stale {
        return Err("Строгий режим для этой программы устарел (программа обновилась или изменился брандмауэр Windows). Открой Antidex → «Программы» и включи строгий режим заново.".into());
    }
    Ok(())
}

async fn shortcut_target(app: &App, card: &str) -> R<(Option<String>, connect::StrictStatus)> {
    #[cfg(windows)]
    forget_rules();
    if let Some(path) = card.strip_prefix("app:") {
        let card_owned = card.to_string();
        let path_owned = path.to_string();
        let status = tokio::task::spawn_blocking(move || {
            let rules = connect_rules();
            let exes = dunce::canonicalize(&path_owned).ok()
                .and_then(|exe| connect::verified_exes(&exe, connect::known_for("", &exe)).ok());
            connect::current_status(rules.as_ref(), &connect::rule_name(&card_owned), exes.as_deref())
        }).await.map_err(e)?;
        return Ok((Some(path.to_string()), status));
    }
    let root = app.root.clone();
    let list = tokio::task::spawn_blocking(move || connect_list(&root)).await.map_err(e)?;
    let tool = list.tools.into_iter().find(|tool| tool.id == card)
        .ok_or("Программа не найдена. Открой Antidex и проверь список программ.")?;
    Ok((tool.path, tool.strict))
}

async fn launch_from_shortcut(handle: &tauri::AppHandle, card: &str, profile: &str) {
    let app = handle.state::<App>();
    // If this program is already running through Antidex, focus it instead of warning "без прокси".
    let processes = tokio::task::spawn_blocking(running_exes).await.unwrap_or_default();
    if let Some((running_profile, root)) = live_launched_profile(card, &processes) {
        if running_profile == profile {
            #[cfg(windows)]
            let focused = tokio::task::spawn_blocking(move || cockpit::focus_pids(&[root]))
                .await
                .unwrap_or(false);
            #[cfg(not(windows))]
            let focused = {
                let _ = root;
                false
            };
            if !focused {
                notify(handle, "Antidex", "Программа уже открыта через прокси профиля.");
            }
            return;
        }
        notify(handle, "Antidex", "Программа уже открыта через другой профиль. Перезапусти её в Antidex.");
        return;
    }
    let result: R<ConnectRun> = async {
        if card == "browser" {
            return Err("Браузер Antidex открывается из «Прокси», ярлык для него не нужен.".to_string());
        }
        let (path, strict) = shortcut_target(&app, card).await?;
        shortcut_strict_guard(strict)?;
        launch_connected(handle, &app, profile.to_string(), card.to_string(), path, false, None, LaunchCommand::Standard(None)).await.map_err(|err| launch_error_text(&err))
    }.await;
    match result {
        // the program is open already without the proxy: nothing is closed without asking the person
        Ok(run) if run.running => notify(handle, "Antidex", "Программа уже открыта без прокси. Закрой её и запусти ярлыком снова."),
        Ok(run) if run.patch.is_some() => notify(handle, "Antidex",
            &format!("Программа запущена через прокси профиля. {}", run.patch.unwrap_or_default())),
        Ok(_) => notify(handle, "Antidex", "Программа запущена через прокси профиля."),
        Err(error) => notify(handle, "Antidex", &error),
    }
}

/// The exe a program card starts: from the program list (the terminal's private copy included), or the path inside an
/// `app:` card id.
async fn program_path(app: &App, card: &str) -> R<Option<String>> {
    if let Some(path) = card.strip_prefix("app:") {
        return Ok(Some(path.to_string()));
    }
    let root = app.root.clone();
    let list = tokio::task::spawn_blocking(move || connect_list(&root)).await.map_err(e)?;
    let tool = list.tools.into_iter().find(|tool| tool.id == card)
        .ok_or("Программа не найдена. Открой Antidex и проверь список программ.")?;
    Ok(tool.path)
}

fn launch_error_text(error: &LaunchError) -> String {
    match error {
        LaunchError::Other(message) | LaunchError::Network { message, .. } => message.clone(),
    }
}

fn notify(handle: &tauri::AppHandle, title: &str, body: &str) {
    let _ = handle.notification().builder().title(title).body(body).show();
}

/// The relay's loopback rule (loopback.rs): a loopback port belongs to a launched program when one of that program's
/// own exes listens on it. On Windows the agy card also verifies the listener's process tree.
fn launched_program_listens(port: u16, request: Option<&str>) -> bool {
    loopback::loopback_allowed(port, &launched_program_pid)
        || request.is_some_and(|request| loopback::awaited_callback(port, request, || callback_listens(port)))
}

/// Only reached for the awaited HTTP callback. WSL must also confirm the cage user owns the port.
#[cfg(windows)]
fn callback_listens(port: u16) -> bool {
    let pids = loopback::listener_pids(port);
    if loopback::allowed_by(&pids, &|pid| {
        let Some(exe) = connect::sys::exe_path(pid) else { return false };
        cli_callback_pid_for(pid, &connect::exe_key(&exe), &LAUNCHED.lock().unwrap(), std::process::id(), connect::sys::processes)
    }) {
        return true;
    }
    let wsl_relay = !pids.is_empty() && pids.iter().all(|pid| {
        connect::sys::exe_path(*pid).is_some_and(|exe| exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("wslrelay.exe")))
    });
    wsl_relay && wsl::exists(&wsl::System, cage::NAME) && cage_wsl::user_listens(&wsl::System, port)
}

/// Shared runtimes (Node, Python) count only inside a live catalogue CLI window.
/// The native agy backend has its own narrower check in launched_program_pid_for.
#[cfg(windows)]
fn cli_callback_pid_for(
    pid: u32,
    key: &str,
    launched: &std::collections::HashMap<String, Launched>,
    launcher: u32,
    snapshot: impl Fn() -> Vec<(u32, u32)>,
) -> bool {
    !key.ends_with(r"\agy.exe") && !key.ends_with(r"\powershell.exe") && launched.iter().any(|(card, launch)| {
        card != "agy" && apps_catalogue::is_cli_id(card)
            && launch.tree_exes.iter().any(|exe| exe == key)
            && loopback::in_live_launch(pid, launch.root, launcher, &snapshot)
    })
}

/// Terminal starts macOS CLI agents outside the GUI trees tracked by Antidex.
/// The port and path must already match the sign-in link (loopback.rs).
#[cfg(not(windows))]
fn callback_listens(port: u16) -> bool {
    !loopback::listener_pids(port).is_empty()
}

#[cfg(windows)]
fn launched_program_pid(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let Some(exe) = connect::sys::exe_path(pid) else { return false };
    let key = connect::exe_key(&exe);
    launched_program_pid_for(pid, &key, &LAUNCHED.lock().unwrap(), loopback::agy_callback_owner)
}

#[cfg(windows)]
fn launched_program_pid_for(
    pid: u32,
    key: &str,
    launched: &std::collections::HashMap<String, Launched>,
    agy_owner: impl FnOnce(u32, &str, u32, &str) -> bool,
) -> bool {
    if key.ends_with(r"\agy.exe") {
        return launched.get("agy").is_some_and(|launch| {
            launch.agy_exe.as_deref().is_some_and(|expected| agy_owner(pid, key, launch.root, expected))
        });
    }
    launched.iter().any(|(card, launch)| {
        !matches!(card.as_str(), "browser" | "terminal" | "agy")
            && launch.verified.iter().any(|exe| exe == key)
    })
}

/// macOS: a process in the tree of a program started strictly (gui_apps.rs tracks the roots).
#[cfg(target_os = "macos")]
fn launched_program_pid(pid: u32) -> bool {
    pid != std::process::id() && loopback::in_started_tree(pid)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn launched_program_pid(_pid: u32) -> bool {
    false
}

/// «Ссылки входа из программ → браузер Antidex»: the state, as Windows has it.
#[tauri::command]
fn link_status() -> links::Status {
    links::status(&links::Scope::user())
}

/// Registers Antidex as a browser for this person and opens Windows' default-browser settings, where the person picks
/// Antidex. Windows does not allow the choice to be made by an app.
#[tauri::command]
fn link_enable(handle: tauri::AppHandle) -> R<links::Status> {
    let scope = links::Scope::user();
    links::enable(&scope, &std::env::current_exe().map_err(e)?)?;
    handle.opener().open_url(links::SETTINGS_URL, None::<&str>).map_err(e)?;
    Ok(links::status(&scope))
}

/// Removes Antidex's registration and opens the settings again: the person picks the browser they had (its name comes back).
#[tauri::command]
fn link_disable(handle: tauri::AppHandle) -> R<links::Status> {
    let scope = links::Scope::user();
    let previous = links::disable(&scope)?;
    handle.opener().open_url(links::SETTINGS_PLAIN, None::<&str>).map_err(e)?;
    Ok(links::Status { previous, ..links::status(&scope) })
}

/// Opens Windows' default-browser settings without changing anything (to pick the previous browser back).
#[tauri::command]
fn link_settings(handle: tauri::AppHandle) -> R<()> {
    handle.opener().open_url(links::SETTINGS_PLAIN, None::<&str>).map_err(e)
}

#[cfg(windows)]
#[tauri::command]
async fn shortcut_create(app: State<'_, App>, id: String, card: String, name: String, action: shortcuts::Action) -> R<shortcuts::Status> {
    let profile = get(&app, &id)?;
    if card == "browser" { return Err("Для браузера ярлык не нужен.".into()); }
    let path = program_path(&app, &card).await?.ok_or("Программа не найдена.")?;
    tokio::task::spawn_blocking(move || shortcuts::manage(std::path::Path::new(&path), &card, &profile.id, &name, action))
        .await.map_err(e)?
}

#[cfg(windows)]
#[tauri::command]
async fn revert_app_shortcut(card: String) -> R<()> {
    tokio::task::spawn_blocking(move || shortcuts::revert(Some(&card))).await.map_err(e)?
}

// ---------- «Клетка для Claude» (cage.rs, cage_wsl.rs, wsl.rs): Claude Code in its own Debian whose only way out is the
// relay. Windows (WSL2) first; macOS (Lima) and Linux later (docs/plan-cage.md).

#[derive(Serialize, serde::Deserialize, Default)]
struct CageSaved {
    /// the cage relay's port on the WSL gateway (kept, so the firewall rule stays valid)
    port: u16,
    /// the profile the cage was made for
    profile: String,
}

fn cage_saved(app: &App) -> CageSaved {
    std::fs::read_to_string(app.root.join("cage.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn cage_save(app: &App, saved: &CageSaved) -> R<()> {
    claude_route::write_atomic(&app.root.join("cage.json"), &serde_json::to_string(saved).map_err(e)?, 0o600)
}

#[cfg(windows)]
fn cage_clear_profile(app: &App) {
    let saved = cage_saved(app);
    if !saved.profile.is_empty() {
        let _ = cage_save(app, &CageSaved { port: saved.port, profile: String::new() });
    }
}

/// The profile confirmed for the running WSL cage, used strictly for guest sign-in links (#205).
pub(crate) fn cage_confirmed_profile(app: &App) -> Option<String> {
    #[cfg(windows)]
    {
        if claude_route::is_off() {
            return None;
        }
        let profile = cage_saved(app).profile;
        (!profile.is_empty()).then_some(profile)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

#[cfg(any(windows, test))]
static CAGE_LIFECYCLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(windows)]
fn cage_lock() -> R<tokio::sync::MutexGuard<'static, ()>> {
    CAGE_LIFECYCLE.try_lock().map_err(|_| "С клеткой уже идёт операция. Дождись её завершения.".into())
}

#[derive(Serialize)]
struct CageStatus {
    /// this system has a cage (Windows today)
    supported: bool,
    /// WSL 2 answers
    wsl: bool,
    exists: bool,
    /// a firewall rule kept from an earlier attempt (cage.json without a machine): «Удалить» clears it
    leftover: bool,
    /// why the cage cannot run here (WSL's networking mode), if so
    problem: Option<String>,
    /// a build is running now (the window may have been reloaded meanwhile)
    building: bool,
}

/// One cage build at a time; the status tells a reloaded window that one runs.
static CAGE_BUILDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The person's `.wslconfig` networking mode allows the cage (NAT only: cage.rs).
#[cfg(windows)]
fn cage_mode_ok() -> R<()> {
    let text = claude_cli::home_dir().map(|h| std::fs::read_to_string(h.join(".wslconfig")).unwrap_or_default()).unwrap_or_default();
    // Configuration is only an early warning. The running guest must positively report NAT.
    if let Some(mode) = cage::wslconfig_mode(&text) {
        cage::mode_allows_cage(Some(&mode))?;
    }
    Ok(())
}

#[tauri::command]
async fn cage_status(app: State<'_, App>) -> R<CageStatus> {
    #[cfg(windows)]
    {
        let saved = app.root.join("cage.json").is_file();
        tokio::task::spawn_blocking(move || {
            let r = wsl::System;
            let wsl = wsl::available(&r);
            let exists = wsl && wsl::exists(&r, cage::NAME);
            let building = CAGE_BUILDING.load(std::sync::atomic::Ordering::SeqCst);
            Ok(CageStatus { supported: true, wsl, exists, leftover: saved && !exists, problem: cage_mode_ok().err(), building })
        }).await.map_err(e)?
    }
    #[cfg(not(windows))]
    {
        let _ = &app;
        Ok(CageStatus { supported: false, wsl: false, exists: false, leftover: false, problem: None, building: false })
    }
}

#[cfg(any(windows, test))]
async fn cage_stop_previous(relays: &relay::Relays, previous: &str, next: &str) {
    if !previous.is_empty() && previous != next {
        relays.stop(&format!("{previous}#cage")).await;
    }
}

/// Only a switch that actually started may close the guest on failure. The
/// caller holds CAGE_LIFECYCLE through the switch, commit and any cleanup.
/// Preserves both the primary error and any emergency close error (#201).
#[cfg(any(windows, test))]
async fn cage_switch<T, U>(
    check_gen: Option<u64>,
    prepare: impl std::future::Future<Output = R<T>>,
    commit: impl FnOnce(T) -> R<U>,
    close: impl std::future::Future<Output = R<()>>,
) -> R<U> {
    check_current(check_gen)?;
    let result = prepare.await.and_then(|value| with_current_check(check_gen, || commit(value)));
    if let Err(why) = result {
        if let Err(close_err) = close.await {
            return Err(format!("{why} Аварийное закрытие клетки: {close_err}"));
        }
        return Err(why);
    }
    result
}

#[cfg(windows)]
async fn cage_close(app: &App, profile: &Profile) -> R<()> {
    app.relays.stop(&format!("{}#cage", profile.id)).await;
    app.relays.stop_suffix("#cage").await;
    cage_clear_profile(app);
    tokio::task::spawn_blocking(|| {
        if wsl::exists(&wsl::System, cage::NAME) {
            cage_wsl::hold(&wsl::System)?;
        }
        Ok(())
    }).await.map_err(e)?
}

/// Turn off the WSL cage when the user switches Claude protection OFF (#203).
#[cfg(windows)]
pub(crate) async fn cage_disable(app: &App) -> R<()> {
    let _lifecycle = CAGE_LIFECYCLE.lock().await;
    invalidate_protection_checks();
    app.relays.stop_suffix("#cage").await;
    cage_clear_profile(app);
    tokio::task::spawn_blocking(|| {
        if wsl::exists(&wsl::System, cage::NAME) {
            cage_wsl::hold(&wsl::System)?;
        }
        Ok(())
    }).await.map_err(e)?
}

/// Lock any existing WSL cage before a profile switch checks the new exit (#205).
#[cfg(windows)]
pub(crate) async fn cage_hold_if_exists(app: &App) -> R<()> {
    let _lifecycle = CAGE_LIFECYCLE.lock().await;
    app.relays.stop_suffix("#cage").await;
    cage_clear_profile(app);
    tokio::task::spawn_blocking(|| {
        if wsl::exists(&wsl::System, cage::NAME) {
            cage_wsl::hold(&wsl::System)?;
        }
        Ok(())
    }).await.map_err(e)?
}

/// Synchronize an existing WSL cage to `profile` outside cached `protection_checks` (#205).
#[cfg(windows)]
pub(crate) async fn cage_sync_for_route(app: &App, profile: &Profile, exit: &geo::Geo) -> R<()> {
    let _lifecycle = CAGE_LIFECYCLE.lock().await;
    let exists = tokio::task::spawn_blocking(|| wsl::exists(&wsl::System, cage::NAME)).await.map_err(e)?;
    if !exists {
        return Ok(());
    }
    if claude_route::is_off() {
        app.relays.stop_suffix("#cage").await;
        cage_clear_profile(app);
        return tokio::task::spawn_blocking(|| cage_wsl::hold(&wsl::System)).await.map_err(e)?;
    }
    cage_switch(
        None,
        cage_prepare(app, profile, Some(exit), None),
        |endpoint| {
            if claude_route::is_off() {
                return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
            }
            cage_save(app, &CageSaved { port: endpoint.port, profile: profile.id.clone() })
        },
        cage_close(app, profile),
    ).await
}

#[cfg(windows)]
async fn cage_for_launch(app: &App, profile: &Profile) -> R<cage::Relay> {
    cage_switch(
        None,
        cage_prepare(app, profile, None, None),
        |endpoint| {
            if claude_route::is_off() {
                return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
            }
            cage_save(app, &CageSaved { port: endpoint.port, profile: profile.id.clone() })?;
            Ok(endpoint)
        },
        cage_close(app, profile),
    ).await
}

/// Run inside cage_switch. A diagnostic must remain current across every
/// asynchronous step, including work queued on the blocking thread pool.
#[cfg(windows)]
async fn cage_prepare(app: &App, profile: &Profile, checked_exit: Option<&geo::Geo>, check_gen: Option<u64>) -> R<cage::Relay> {
    if claude_route::is_off() {
        return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
    }
    // Retire the old listener even if looking up the new profile's exit fails.
    let previous = cage_saved(app).profile;
    check_current(check_gen)?;
    cage_stop_previous(&app.relays, &previous, &profile.id).await;
    cage_clear_profile(app);
    cage_mode_ok()?;
    tokio::task::spawn_blocking(move || {
        check_current(check_gen)?;
        cage_wsl::hold(&wsl::System)
    }).await.map_err(e)??;
    check_current(check_gen)?;
    if claude_route::is_off() {
        return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
    }
    let fresh;
    let exit = match checked_exit {
        Some(exit) => exit,
        None => {
            fresh = program_exit(app, profile).await?.1;
            &fresh
        }
    };
    let relay = cage_relay_on(app, profile, &|_| {}, check_gen).await?;
    let route = claude_route::Route::new(relay.port, exit);
    let want = exit.ip.clone();
    tokio::task::spawn_blocking(move || {
        check_current(check_gen)?;
        if claude_route::is_off() {
            return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
        }
        cage_wsl::activate(&wsl::System, relay, &route.tz, &route.lang)?;
        check_current(check_gen)?;
        cage_wsl::verify_exit(&wsl::System, relay, &want)
    }).await.map_err(e)??;
    check_current(check_gen)?;
    if claude_route::is_off() {
        return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
    }
    Ok(relay)
}

#[cfg(windows)]
static CAGE_FW_ATTEMPTED: std::sync::Mutex<Option<cage::Relay>> = std::sync::Mutex::new(None);

#[cfg(windows)]
async fn cage_ensure_firewall(relay: cage::Relay, say: &(dyn Fn(String) + Send + Sync), check_gen: Option<u64>) -> R<()> {
    check_current(check_gen)?;
    let probe = tokio::task::spawn_blocking(move || cage_firewall_probe(relay)).await.map_err(e)?;
    if probe.as_ref().is_none_or(cage::FirewallProbe::needs_repair) {
        if check_gen.is_some() && *CAGE_FW_ATTEMPTED.lock().unwrap_or_else(|e| e.into_inner()) == Some(relay) {
            return Err("Правило брандмауэра для клетки не применено. Перезапусти Antidex или открой клетку вручную.".into());
        }
        check_current(check_gen)?;
        *CAGE_FW_ATTEMPTED.lock().unwrap_or_else(|e| e.into_inner()) = Some(relay);
        say(format!("Разрешаю Antidex принимать соединения от клетки: только порт {}, только из WSL. Windows спросит права администратора.", relay.port));
        tokio::task::spawn_blocking(move || {
            check_current(check_gen)?;
            cage_firewall(Some(relay), relay.port)
        }).await.map_err(e)??;
    }
    check_current(check_gen)
}

/// Provision the firewall before binding to avoid Windows' automatic block rules.
#[cfg(windows)]
async fn cage_relay_on(app: &App, profile: &Profile, say: &(dyn Fn(String) + Send + Sync), check_gen: Option<u64>) -> R<cage::Relay> {
    let host = tokio::task::spawn_blocking(|| {
        cage_wsl::require_nat(&wsl::System)?;
        cage_wsl::gateway(&wsl::System)
    }).await.map_err(e)??;
    if !host.is_private() {
        return Err("Не удалось определить частный адрес шлюза WSL.".into());
    }
    check_current(check_gen)?;
    let up = upstream(app, profile).await.map_err(e)?;
    check_current(check_gen)?;
    let saved = cage_saved(app);
    let port = match saved.port {
        0 => std::net::TcpListener::bind(("127.0.0.1", 0)).and_then(|l| l.local_addr()).map(|a| a.port()).map_err(e)?,
        port => port,
    };
    let requested = cage::Relay { host, port };
    // Keep a cleanup record even on failure. The active profile is committed only after
    // guest verification passes (#205, #207).
    if saved.port == 0 {
        with_current_check(check_gen, || cage_save(app, &CageSaved { port, profile: String::new() }))?;
    }
    cage_ensure_firewall(requested, say, check_gen).await?;
    if !app.list.lock().unwrap().iter().any(|entry| entry.id == profile.id) {
        app.relays.stop(&format!("{}#cage", profile.id)).await;
        return Err("Профиль удалён.".into());
    }
    check_current(check_gen)?;
    let actual = app.relays.ensure_on(&format!("{}#cage", profile.id), host, up, Some(port)).await.map_err(e)?;
    check_current(check_gen)?;
    if !app.list.lock().unwrap().iter().any(|entry| entry.id == profile.id) {
        app.relays.stop(&format!("{}#cage", profile.id)).await;
        return Err("Профиль удалён.".into());
    }
    let relay = cage::Relay { host, port: actual };
    if relay != requested {
        cage_ensure_firewall(relay, say, check_gen).await?;
    }
    if saved.port != actual {
        with_current_check(check_gen, || cage_save(app, &CageSaved { port: actual, profile: String::new() }))?;
    }
    Ok(relay)
}

/// Our firewall rule's state and the block rules for Antidex (read without elevation).
#[cfg(windows)]
fn cage_firewall_probe(relay: cage::Relay) -> Option<cage::FirewallProbe> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::current_exe().ok()?;
    let mut cmd = std::process::Command::new(connect::sys::system_powershell().ok()?);
    cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &connect::sys::encoded_command(&cage::firewall_probe_script(&exe.to_string_lossy(), relay))])
        .creation_flags(0x08000000);
    let out = process::output_within(&mut cmd, std::time::Duration::from_secs(30)).ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

/// Waits until the guest reaches the relay, up to 90 s, re-checking the firewall rules once halfway. Live runs: both
/// failures came right after the rules were made in the same attempt, and every retry with the rules in place passed,
/// so a new rule takes effect late (or the listener must be older than it).
#[cfg(windows)]
async fn cage_wait_reach(relay: cage::Relay, say: &(dyn Fn(String) + Send + Sync)) -> R<()> {
    use std::time::{Duration, Instant};
    let port = relay.port;
    let start = Instant::now();
    let mut rechecked = false;
    loop {
        let reach = tokio::task::spawn_blocking(move || wsl::script(&wsl::System, cage::NAME, "root", &cage::reach_script(port)).ok()
            .and_then(|out| cage::parse_checks(&out).get("reach").cloned())).await.map_err(e)?;
        if reach.as_deref() == Some("open") {
            return Ok(());
        }
        let waited = start.elapsed();
        if waited >= Duration::from_secs(90) {
            return Err("Клетка не достучалась до ретранслятора за 90 секунд.".into());
        }
        if !rechecked && waited >= Duration::from_secs(45) {
            rechecked = true;
            cage_ensure_firewall(relay, say, None).await?;
        }
        if waited >= Duration::from_secs(6) {
            say(format!("Жду, пока Windows пропустит клетку к ретранслятору: {} с", waited.as_secs()));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// What the host and the guest see when the guest cannot reach the relay (added to the install error).
#[cfg(windows)]
fn cage_diagnosis(gw: std::net::Ipv4Addr, port: u16) -> String {
    let listening = std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from((gw, port)), std::time::Duration::from_secs(2)).is_ok();
    let reach = wsl::script(&wsl::System, cage::NAME, "root", &cage::reach_script(port)).ok()
        .and_then(|out| cage::parse_checks(&out).get("reach").cloned());
    cage::diagnosis(gw, port, listening, reach.as_deref(), cage_firewall_probe(cage::Relay { host: gw, port }).as_ref())
}

/// The Windows Firewall rule that lets the WSL network reach the cage's relay port (one administrator prompt).
#[cfg(windows)]
fn cage_firewall(relay: Option<cage::Relay>, saved_port: u16) -> R<()> {
    let exe = std::env::current_exe().map_err(e)?;
    let script = cage::firewall_script(&exe.to_string_lossy(), relay, saved_port);
    let params = format!("-WindowStyle Hidden -NoProfile -NonInteractive -EncodedCommand {}", connect::sys::encoded_command(&script));
    match connect::sys::shell_runas(&params)? {
        0 => Ok(()),
        code => Err(format!("Брандмауэр Windows не принял правило для клетки (код {code})")),
    }
}

/// Builds the cage for profile `id`, step by step (`cage-step` events). Any failure after the machine exists removes
/// it again: there is never a half-made cage.
#[tauri::command]
async fn cage_create(app: State<'_, App>, handle: tauri::AppHandle, id: String, project: Option<String>) -> R<checks::Report> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id, &project);
        Err("Клетка пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use cage::{Progress, Step};
        use std::sync::atomic::Ordering;
        invalidate_protection_checks();
        let _lifecycle = cage_lock()?;
        if CAGE_BUILDING.swap(true, Ordering::SeqCst) {
            return Err("Клетка уже создаётся: дождись, пока закончится".into());
        }
        struct Building;
        impl Drop for Building { fn drop(&mut self) { CAGE_BUILDING.store(false, Ordering::SeqCst); } }
        let _building = Building;
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("cage-step", &p); };
        let mut run = cage::Run::new();
        let step = |run: &mut cage::Run, s: Step| -> R<()> { emit(run.start(s)?); Ok(()) };
        if claude_route::is_off() {
            return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
        }
        cage_mode_ok()?;
        let profile = get(&app, &id)?;

        step(&mut run, Step::Download)?;
        let (relay, exit) = program_exit(&app, &profile).await.inspect_err(|err| emit(run.fail(Step::Download, err.clone())))?;
        let dir = app.root.join("cage");
        let file = dir.join("debian.wsl");
        let fetched: R<()> = async {
            let manifest = downloads::text(relay, cage::MANIFEST, 4 << 20).await.map_err(e)?;
            let (url, sha) = cage::debian_from_manifest(&manifest, cfg!(target_arch = "aarch64"))?;
            downloads::fetch(relay, &url, &file, &downloads::Digest::Sha256(sha), |done, total| emit(Progress::bytes(Step::Download, done, total)))
                .await.map(|_| ()).map_err(e)
        }.await;
        fetched.inspect_err(|err| emit(run.fail(Step::Download, err.clone())))?;
        emit(run.done(Step::Download, "Debian скачан и проверен"));

        step(&mut run, Step::Create)?;
        let made: R<()> = {
            let (dir, file) = (dir.clone(), file.clone());
            tokio::task::spawn_blocking(move || {
                let r = wsl::System;
                if !wsl::available(&r) {
                    return Err("WSL 2 не включён. Включи его: в PowerShell от администратора выполни wsl --install, потом перезагрузи компьютер.".to_string());
                }
                if wsl::try_exists(&r, cage::NAME)? {
                    return Err("Клетка уже есть. Удали её в настройках, чтобы создать заново.".to_string());
                }
                wsl::import(&r, cage::NAME, &dir.join("vm"), &file)
            }).await.map_err(e)?
        };
        made.inspect_err(|err| emit(run.fail(Step::Create, err.clone())))?;
        let _ = std::fs::remove_file(&file);

        // from here on a failure removes the machine again
        let rest: R<checks::Report> = async {
            // the rules (or their repair) come first inside, before the relay binds; they stay between attempts on
            // purpose (a retry needs no second prompt) and «Удалить» takes them away
            let say = |text: String| emit(Progress::new(Step::Create, cage::StepState::Run, text));
            cage_stop_previous(&app.relays, &cage_saved(&app).profile, &profile.id).await;
            let endpoint = cage_relay_on(&app, &profile, &say, None).await?;
            let cage::Relay { host: gw, port } = endpoint;
            if let Err(err) = cage_wait_reach(endpoint, &say).await {
                let diag = tokio::task::spawn_blocking(move || cage_diagnosis(gw, port)).await.unwrap_or_default();
                let err = format!("{err}\n{diag}");
                emit(run.fail(Step::Create, err.clone()));
                return Err(err);
            }
            emit(run.done(Step::Create, "Машина создана"));

            step(&mut run, Step::Install)?;
            let route = claude_route::Route::new(port, &exit);
            let inbox = claude_cli::home_dir().ok_or("не нашёл домашнюю папку")?.join(".antidex").join("open");
            std::fs::create_dir_all(&inbox).map_err(e)?;
            let (tz, lang, inbox, project) = (route.tz.clone(), route.lang.clone(), inbox.to_string_lossy().into_owned(), project.clone());
            let installing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let watch = {
                let (installing, handle) = (installing.clone(), handle.clone());
                tokio::spawn(async move {
                    while installing.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                        let size = tokio::task::spawn_blocking(|| cage_wsl::download_size(&wsl::System)).await.ok().flatten();
                        if let (Some(bytes), true) = (size, installing.load(Ordering::SeqCst)) {
                            let text = format!("скачано {} МБ из примерно 300", bytes / 1_048_576);
                            let _ = handle.emit("cage-step", &Progress::new(Step::Install, cage::StepState::Run, text));
                        }
                    }
                })
            };
            let installed = tokio::task::spawn_blocking(move || -> R<()> {
                let r = wsl::System;
                let guest = cage_wsl::Guest { port, tz: &tz, lang: &lang, inbox: &inbox, project: project.as_deref() };
                cage_wsl::write_files(&r, &guest)?;
                cage_wsl::setup(&r, &lang)?;
                cage_wsl::network_closed(&r, endpoint)?;
                cage_wsl::install_claude(&r)
            }).await.map_err(e)?;
            installing.store(false, Ordering::SeqCst);
            watch.abort();
            let installed = match installed {
                Ok(()) => Ok(()),
                Err(err) => {
                    let diag = tokio::task::spawn_blocking(move || cage_diagnosis(gw, port)).await.unwrap_or_default();
                    Err(format!("{err}\n{diag}"))
                }
            };
            installed.inspect_err(|err| emit(run.fail(Step::Install, err.clone())))?;
            emit(run.done(Step::Install, "Claude Code установлен официальным установщиком"));

            step(&mut run, Step::Network)?;
            let closed = tokio::task::spawn_blocking(move || cage_wsl::network_closed(&wsl::System, endpoint)).await.map_err(e)?;
            closed.inspect_err(|err| emit(run.fail(Step::Network, err.clone())))?;
            emit(run.done(Step::Network, "Сеть закрыта: выход только через ретранслятор"));

            step(&mut run, Step::Check)?;
            let want = exit.ip.clone();
            let list = tokio::task::spawn_blocking(move || cage_wsl::check(&wsl::System, endpoint, relay, &want)).await.map_err(e)?;
            let report = checks::report(list);
            if report.failed > 0 {
                let what = report.checks.iter().filter(|c| c.state == checks::State::Fail).map(|c| c.title).collect::<Vec<_>>().join(", ");
                emit(run.fail(Step::Check, format!("Не прошло: {what}")));
                return Err(format!("Проверка клетки не прошла: {what}"));
            }
            cage_save(&app, &CageSaved { port: endpoint.port, profile: profile.id.clone() })?;
            emit(run.done(Step::Check, "Клетка готова"));
            Ok(report)
        }.await;
        if let Err(why) = &rest {
            if let Err(err) = cage_remove_guest(&app, &profile.id).await {
                return Err(format!("{why} Не удалось удалить клетку: {err}"));
            }
        }
        rest
    }
}

/// Opens a console window in the cage (Claude Code is `claude` there). The cage's relay comes up first.
#[tauri::command]
async fn cage_open(app: State<'_, App>, id: String) -> R<()> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &id);
        Err("Клетка пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        invalidate_protection_checks();
        let _lifecycle = cage_lock()?;
        let profile = get(&app, &id)?;
        cage_for_launch(&app, &profile).await?;
        std::process::Command::new("cmd.exe").args(["/c", "start", "Claude Code — клетка Antidex", "wsl.exe", "-d", cage::NAME, "--cd", "~"])
            .creation_flags(0x08000000).spawn().map_err(e)?;
        Ok(())
    }
}

/// Freehand in the cage (for a test, the owner): the first press installs it there through the relay, step by step in
/// its row; then its window opens in the cage, like Claude Code's.
#[tauri::command]
async fn cage_freehand(app: State<'_, App>, handle: tauri::AppHandle, id: String) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Клетка пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        use std::os::windows::process::CommandExt;
        const ME: &str = "freehand";
        invalidate_protection_checks();
        let _lifecycle = cage_lock()?;
        let exists = tokio::task::spawn_blocking(|| wsl::exists(&wsl::System, cage::NAME)).await.map_err(e)?;
        if !exists {
            return Err("Сначала создай клетку для Claude: Freehand работает только в ней".into());
        }
        let _work = app.start_work()?;
        let profile = get(&app, &id)?;
        let endpoint = cage_for_launch(&app, &profile).await?;
        let ready = tokio::task::spawn_blocking(|| cage_wsl::freehand_ready(&wsl::System)).await.map_err(e)?;
        if !ready {
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            emit(Progress::new(ME, Step::Download, "uv и Python 3.12 через прокси, около 6 минут"));
            let installed = tokio::task::spawn_blocking(|| cage_wsl::install_freehand(&wsl::System)).await.map_err(e)?;
            let version = installed.map_err(|why| format!("Freehand не поставился в клетку: {}", why.lines().last().unwrap_or("ошибка")))?;
            let closed = tokio::task::spawn_blocking(move || cage_wsl::network_closed(&wsl::System, endpoint)).await.map_err(e)?;
            if let Err(why) = closed {
                if let Err(close_err) = cage_close(&app, &profile).await {
                    return Err(format!("{why} Аварийное закрытие клетки: {close_err}"));
                }
                return Err(why);
            }
            emit(Progress::new(ME, Step::Install, version));
            emit(Progress::new(ME, Step::Setup, "Готов: открывается в клетке"));
        }
        let run = format!("{} || true; exec bash -l", cage::FREEHAND_BIN);
        std::process::Command::new("cmd.exe")
            .args(["/c", "start", "Freehand — клетка Antidex", "wsl.exe", "-d", cage::NAME, "--cd", "~", "--exec", "bash", "-lc", &run])
            .creation_flags(0x08000000).spawn().map_err(e)?;
        Ok(if ready { "Freehand открыт в клетке: выход только через прокси" } else { "Freehand поставлен и открыт в клетке: войди командой freehand login" }.into())
    }
}

#[cfg(windows)]
async fn cage_remove_guest(app: &App, profile: &str) -> R<()> {
    // Keep ownership of the allowed port until WSL has stopped the guest. Retire
    // the listener even if unregister fails, but leave the cleanup record intact.
    let removed = tokio::task::spawn_blocking(|| cage_wsl::remove(&wsl::System)).await;
    if !profile.is_empty() {
        app.relays.stop(&format!("{profile}#cage")).await;
    }
    app.relays.stop_suffix("#cage").await;
    cage_clear_profile(app);
    removed.map_err(e)?
}

/// Remove the machine and its relay, then the firewall rule and the saved state.
#[tauri::command]
async fn cage_remove(app: State<'_, App>) -> R<()> {
    #[cfg(not(windows))]
    {
        let _ = &app;
        Err("Клетка пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        invalidate_protection_checks();
        let _lifecycle = cage_lock()?;
        let saved = cage_saved(&app);
        cage_remove_guest(&app, &saved.profile).await?;
        let root = app.root.clone();
        tokio::task::spawn_blocking(move || cage_finish_removal(&root, || cage_firewall(None, saved.port))).await.map_err(e)?
    }
}

#[cfg(any(windows, test))]
fn cage_finish_removal(root: &std::path::Path, firewall: impl FnOnce() -> R<()>) -> R<()> {
    // The UI can retry cleanup after UAC cancellation even if unregister already succeeded.
    firewall()?;
    let removed = |result: std::io::Result<()>| match result {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(e(err)),
        _ => Ok(()),
    };
    removed(std::fs::remove_dir_all(root.join("cage")))?;
    removed(std::fs::remove_file(root.join("cage.json")))
}

// ---------- programs Antidex installs (installs.rs): Antigravity on Windows first

/// Installs a program for profile `id` (`install-step` events): the installer through the relay, its signature
/// checked (valid, the publisher's), a silent install, then a read-only shortcut check.
#[tauri::command]
async fn install_program(app: State<'_, App>, handle: tauri::AppHandle, id: String, program: String) -> R<String> {
    #[cfg(target_os = "macos")]
    {
        return mac_installs::install(&app, &handle, &id, &program).await;
    }
    #[cfg(not(target_os = "macos"))]
    {
    if program == "claude-desktop" {
        return install_claude_desktop(app, handle, id).await;
    }
    if program == "agy" {
        return install_agy(app, handle, id).await;
    }
    if program == "codex" {
        return install_codex(app, handle, id).await;
    }
    if program == "hermes" {
        return install_hermes(app, handle, id).await;
    }
    if let Some(tool) = installs::tool(&program) {
        return install_tool(app, handle, id, tool).await;
    }
    if let Some(vendor) = installs::vendor(&program) {
        return install_vendor(app, handle, id, vendor).await;
    }
    if program != "antigravity" {
        return Err("Этот способ установки пока есть только для программ из каталога Antidex".into());
    }
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Установка из Antidex поддерживается на Windows и macOS".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new("antigravity", Step::Download, "Ищу последнюю версию"));
        let (relay, _) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let page = downloads::text(relay, installs::ANTIGRAVITY_PAGE, 4 << 20).await.map_err(e)?;
        let url = installs::antigravity_installer(&page, cfg!(target_arch = "aarch64"))
            .ok_or("На странице Antigravity не нашёл установщик для Windows")?;
        let file = app.root.join("installs").join("Antigravity-setup.exe");
        downloads::fetch(relay, &url, &file, &downloads::Digest::Signed, |done, total| {
            let text = if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
            emit(Progress { done, total, ..Progress::new("antigravity", Step::Download, text) });
        }).await.map_err(e)?;

        emit(Progress::new("antigravity", Step::Verify, "Подпись Google LLC"));
        let checked = { let file = file.clone(); tokio::task::spawn_blocking(move || installs::check_signature(&file, installs::GOOGLE)).await.map_err(e)? };
        if let Err(err) = checked {
            let _ = std::fs::remove_file(&file);
            return Err(format!("Установщик Antigravity не прошёл проверку: {err}. Он удалён и не запускался."));
        }

        emit(Progress::new("antigravity", Step::Install, "Тихая установка для этого пользователя"));
        let installed = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || -> R<PathBuf> {
                use std::os::windows::process::CommandExt;
                let mut cmd = std::process::Command::new(&file);
                cmd.arg("/S").creation_flags(0x08000000);
                let out = process::output_within(&mut cmd, std::time::Duration::from_secs(600)).map_err(e)?;
                if !out.status.success() {
                    return Err(format!("Установщик Antigravity завершился с ошибкой ({})", out.status));
                }
                let exe = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("нет папки LOCALAPPDATA")?).join(r"Programs\Antigravity\Antigravity.exe");
                if !exe.is_file() {
                    return Err("Antigravity не появился после установки".into());
                }
                installs::check_signature(&exe, installs::GOOGLE).map_err(|err| format!("Установленный Antigravity: {err}"))?;
                Ok(exe)
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&file);
        installed?;
        let _ = tokio::task::spawn_blocking(shortcuts::startup).await;
        Ok("Antigravity установлен. Подключить ярлык можно в карточке программы.".into())
    }
    }
}

/// Hermes Agent (`NousResearch/hermes-agent`) on Windows: downloads the official bootstrap script through the relay
/// and runs it non-interactively with proxy env vars.
#[cfg(not(target_os = "macos"))]
async fn install_hermes(app: State<'_, App>, handle: tauri::AppHandle, id: String) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Установка Hermes Agent поддерживается на Windows и macOS".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        const ME: &str = "hermes";
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(ME, Step::Download, "Скачиваю установщик Hermes Agent через прокси"));
        let (relay, exit) = program_exit(&app, &profile).await?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let script_path = app.root.join("installs").join(format!("hermes-install-{}-{nanos}.ps1", std::process::id()));
        let bytes = |done: u64, total: u64| if total > 0 { format!("{} из {} КБ", done >> 10, total >> 10) } else { format!("{} КБ", done >> 10) };
        downloads::fetch(
            relay,
            installs::HERMES_INSTALL_PS1,
            &script_path,
            &downloads::Digest::Sha256(installs::HERMES_INSTALL_PS1_SHA256.to_string()),
            |d, t| emit(Progress { done: d, total: t, ..Progress::new(ME, Step::Download, bytes(d, t)) }),
        ).await.map_err(e)?;
        emit(Progress::new(ME, Step::Verify, "Контрольная сумма SHA-256 скрипта Hermes совпала"));
        emit(Progress::new(ME, Step::Install, "Устанавливаю Hermes Agent через прокси (может занять пару минут)"));
        let installed = {
            let script_path = script_path.clone();
            let proxy = format!("http://127.0.0.1:{relay}");
            let (tz, lang) = (exit.timezone.clone(), crate::geo::locale_of(&exit.country).0.to_string());
            tokio::task::spawn_blocking(move || -> R<()> {
                use std::os::windows::process::CommandExt;
                let mut cmd = std::process::Command::new(connect::sys::system_powershell()?);
                cmd.args([
                    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", &script_path.to_string_lossy(),
                    "-NonInteractive", "-SkipBrowser", "-SkipComputerUse", "-NoGatewayService",
                ])
                .creation_flags(0x08000000)
                .envs([
                    ("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy), ("ALL_PROXY", &proxy),
                    ("https_proxy", &proxy), ("http_proxy", &proxy), ("all_proxy", &proxy),
                ])
                .env("NO_PROXY", "localhost,127.0.0.1,::1")
                .env("TZ", &tz)
                .env("LANG", &lang);
                let out = process::output_within(&mut cmd, std::time::Duration::from_secs(900)).map_err(e)?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let why = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("ошибка установщика");
                    return Err(format!("Hermes Agent не установился: {why}"));
                }
                if apps_catalogue::hermes_path().is_none() && connect::cli_on_path("hermes").is_none() {
                    return Err("Установщик завершился, но команда hermes не появилась".into());
                }
                Ok(())
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&script_path);
        installed?;
        emit(Progress::new(ME, Step::Setup, "Готов к запуску в терминале через прокси"));
        Ok("Hermes Agent установлен: запускай его из списка программ, он откроется в терминале через прокси".into())
    }
}

/// «Телефон»: T3 Code on this computer, its CLI, the tunnel's address and the paired devices.
#[tauri::command]
async fn phone_state(app: State<'_, App>) -> R<serde_json::Value> {
    let phone::DeviceState { cli, running, devices, problem, listener_problem } =
        tokio::task::spawn_blocking(phone::device_state).await.map_err(e)?;
    let link = phone::link_status().await;
    let up = link.up && listener_problem.is_none();
    Ok(serde_json::json!({ "supported": cfg!(windows), "app": phone::app_installed(), "cli": cli, "t3_running": running,
                           "on": link.on, "up": up, "session": link.session, "wanted": phone::wanted(&app.root), "linkProblem": listener_problem.or(link.problem),
                           "tools": phone::tools_ready(), "link": up, "pairable": up && running,
                           "devices": devices, "problem": problem }))
}

/// The phone link on: the pass from Antidex's server, then the built-in tunnel and Caddy. It stays on across
/// restarts of Antidex until it is switched off.
#[tauri::command]
async fn phone_link_start(app: State<'_, App>, id: String) -> R<()> {
    phone::start(&app, id).await
}

#[tauri::command]
async fn phone_link_stop(app: State<'_, App>) -> R<()> {
    phone::stop(&app.root, None).await
}

/// A pairing code for the phone: T3 makes it for 10 minutes on the tunnel's address, Antidex draws it as a QR code.
#[tauri::command]
async fn phone_pair(app: State<'_, App>) -> R<serde_json::Value> {
    phone::pair(&app.root).await
}

/// Only a pending code issued by this tunnel can be revoked here.
#[tauri::command]
async fn phone_drop_code(pairing: String) -> R<()> {
    phone::drop_code(pairing).await
}

/// A paired phone loses its access: only one of the listed phones, never the desktop app's own session.
#[tauri::command]
async fn phone_revoke(session: String) -> R<()> {
    tokio::task::spawn_blocking(move || phone::revoke_session(&session)).await.map_err(e)?
}

/// The catalogue's programs that are not on this computer (the «Программы» list offers to install them).
#[tauri::command]
fn install_catalog() -> Vec<serde_json::Value> {
    #[cfg(target_os = "macos")]
    {
        let installed = claude_cli::home_dir()
            .filter(|h| h.is_absolute())
            .map(|home| claude_route::installed_tool_ids(&home))
            .unwrap_or_default();
        return mac_installs::mac_catalog_entries(&installed);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let mut items: Vec<serde_json::Value> = installs::VENDORS.iter()
            .filter(|v| !local.as_ref().is_some_and(|l| l.join(v.exe).is_file()))
            .map(|v| serde_json::json!({ "id": v.id, "name": v.name, "kind": "app" }))
            .chain(installs::TOOLS.iter()
                .filter(|t| !installs::tool_path(t).is_some_and(|p| p.is_file()))
                .map(|t| {
                    let kind = if matches!(t.id, "opencode-cli" | "openclaw") { "autonomous" } else { "agent" };
                    serde_json::json!({ "id": t.id, "name": t.name, "kind": kind })
                }))
            .collect();
        if apps_catalogue::hermes_path().is_none() && connect::cli_on_path("hermes").is_none() {
            items.push(serde_json::json!({ "id": "hermes", "name": "Hermes Agent", "kind": "autonomous" }));
        }
        items
    }
}

/// A console agent into Antidex's tools folder: a GitHub release's exe (SHA-256 checked), or an npm package on
/// Antidex's own Node (the Node zip checked against nodejs.org's SHASUMS256, npm itself checks each package), all
/// through the relay. It then runs in the proxied terminal, and the terminal's strict closes it.
async fn install_tool(app: State<'_, App>, handle: tauri::AppHandle, id: String, tool: &'static installs::Tool) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id, tool);
        Err("Установка из Antidex пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step, ToolKind};
        use std::io::Read;
        let me = tool.id;
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(me, Step::Download, "Ищу последнюю версию"));
        let (relay, _) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let bytes = |done: u64, total: u64| if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
        // one zip entry (or all of them, `strip` dropped from their paths) into `dest`
        fn unzip(archive: &std::path::Path, dest: &std::path::Path, only: Option<&str>, strip: Option<&str>) -> R<()> {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(archive).map_err(e)?).map_err(e)?;
            let mut wrote = false;
            for i in 0..zip.len() {
                let mut file = zip.by_index(i).map_err(e)?;
                let Some(rel) = file.enclosed_name() else { return Err("в архиве странный путь".into()) };
                let rel = match strip { Some(top) => match rel.strip_prefix(top) { Ok(r) => r.to_path_buf(), Err(_) => continue }, None => rel };
                if let Some(name) = only {
                    if !rel.file_name().is_some_and(|n| n.eq_ignore_ascii_case(name)) || file.is_dir() { continue; }
                }
                let path = if only.is_some() { dest.join(rel.file_name().unwrap()) } else { dest.join(&rel) };
                if file.is_dir() { std::fs::create_dir_all(&path).map_err(e)?; continue; }
                std::fs::create_dir_all(path.parent().ok_or("нет папки")?).map_err(e)?;
                let mut out = std::fs::File::create(&path).map_err(e)?;
                let mut buf = vec![0u8; 1 << 20];
                loop {
                    let n = file.read(&mut buf).map_err(e)?;
                    if n == 0 { break; }
                    std::io::Write::write_all(&mut out, &buf[..n]).map_err(e)?;
                }
                wrote = true;
                if only.is_some() { break; }
            }
            if wrote { Ok(()) } else { Err("в архиве нет нужной программы".into()) }
        }
        match tool.kind {
            ToolKind::Github { repo, prefix, suffix, exe, whole } => {
                let releases = downloads::text(relay, &format!("https://api.github.com/repos/{repo}/releases/latest"), 8 << 20).await.map_err(e)?;
                let (tag, url, sha) = installs::github_asset(&releases, repo, prefix, suffix)?;
                let archive = app.root.join("installs").join(format!("{me}.zip"));
                downloads::fetch(relay, &url, &archive, &downloads::Digest::Sha256(sha), |d, t| emit(Progress { done: d, total: t, ..Progress::new(me, Step::Download, bytes(d, t)) })).await.map_err(e)?;
                emit(Progress::new(me, Step::Verify, format!("{tag}: контрольная сумма SHA-256 совпала")));
                emit(Progress::new(me, Step::Install, "Кладу в свою папку"));
                let target = installs::tool_path(tool).ok_or("нет папки LOCALAPPDATA")?;
                let placed = {
                    let (archive, dir) = (archive.clone(), target.parent().ok_or("нет папки")?.to_path_buf());
                    tokio::task::spawn_blocking(move || -> R<()> {
                        if !whole {
                            return unzip(&archive, &dir, Some(exe), None);
                        }
                        // the whole package from the exe's own folder in the archive, swapped in only once it is all there
                        let top = {
                            let mut zip = zip::ZipArchive::new(std::fs::File::open(&archive).map_err(e)?).map_err(e)?;
                            let names: Vec<String> = zip.file_names().map(str::to_string).collect();
                            let found = names.iter().find(|n| n.rsplit(['/', '\\']).next().is_some_and(|f| f.eq_ignore_ascii_case(exe)))
                                .ok_or("в архиве нет нужной программы")?.clone();
                            let _ = zip.by_name(&found).map_err(e)?;
                            found.rsplit_once(['/', '\\']).map(|(dir, _)| dir.to_string())
                        };
                        let fresh = dir.with_extension("new");
                        let _ = std::fs::remove_dir_all(&fresh);
                        unzip(&archive, &fresh, None, top.as_deref())?;
                        if !fresh.join(exe).is_file() {
                            let _ = std::fs::remove_dir_all(&fresh);
                            return Err("в архиве нет нужной программы".into());
                        }
                        let old = dir.with_extension("old");
                        let _ = std::fs::remove_dir_all(&old);
                        let had = dir.exists();
                        if had {
                            std::fs::rename(&dir, &old).map_err(|_| "старая версия ещё запущена: закрой её и повтори")?;
                        }
                        if let Err(why) = std::fs::rename(&fresh, &dir) {
                            if had {
                                let _ = std::fs::rename(&old, &dir);
                            }
                            return Err(e(why));
                        }
                        let _ = std::fs::remove_dir_all(&old);
                        Ok(())
                    }).await.map_err(e)?
                };
                let _ = std::fs::remove_file(&archive);
                placed?;
            }
            ToolKind::Npm { package, bin } => {
                static WIN_NODE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
                let _node_guard = WIN_NODE_LOCK.lock().await;
                let node = installs::node_dir().ok_or("нет папки LOCALAPPDATA")?;
                if !node.join("node.exe").is_file() {
                    let index = downloads::text(relay, "https://nodejs.org/dist/index.json", 8 << 20).await.map_err(e)?;
                    let (version, zip_name) = installs::node_lts(&index, cfg!(target_arch = "aarch64"))?;
                    let sums = downloads::text(relay, &format!("https://nodejs.org/dist/{version}/SHASUMS256.txt"), 1 << 20).await.map_err(e)?;
                    let sha = downloads::sum_for(&sums, &zip_name).ok_or("у Node нет контрольной суммы для Windows")?;
                    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                    let archive = app.root.join("installs").join(format!("{}-{nanos}-{zip_name}", std::process::id()));
                    emit(Progress::new(me, Step::Download, format!("Сначала Node.js {version} для агентов")));
                    downloads::fetch(relay, &format!("https://nodejs.org/dist/{version}/{zip_name}"), &archive, &downloads::Digest::Sha256(sha),
                        |d, t| emit(Progress { done: d, total: t, ..Progress::new(me, Step::Download, format!("Node.js: {}", bytes(d, t))) })).await.map_err(e)?;
                    emit(Progress::new(me, Step::Verify, format!("Node.js {version}: контрольная сумма совпала")));
                    let top = zip_name.trim_end_matches(".zip").to_string();
                    let placed = {
                        let (archive, node) = (archive.clone(), node.clone());
                        tokio::task::spawn_blocking(move || -> R<()> {
                            let parent = node.parent().ok_or("нет папки для Node.js")?;
                            std::fs::create_dir_all(parent).map_err(e)?;
                            let stage = tempfile::Builder::new().prefix(".node-new-").tempdir_in(parent).map_err(e)?;
                            let fresh = stage.path().join("node");
                            unzip(&archive, &fresh, None, Some(&top))?;
                            let old = parent.join(".node.old");
                            mac_installs::swap_app_bundle(&fresh, &node, &old)
                        }).await.map_err(e)?
                    };
                    let _ = std::fs::remove_file(&archive);
                    placed?;
                }
                emit(Progress::new(me, Step::Install, format!("npm ставит {package} через прокси")));
                let installed = {
                    let node = node.clone();
                    let proxy = format!("http://127.0.0.1:{relay}");
                    tokio::task::spawn_blocking(move || -> R<()> {
                        use std::os::windows::process::CommandExt;
                        let mut npm = std::process::Command::new(node.join("npm.cmd"));
                        npm.args(["install", "--global", "--no-fund", "--no-audit", package]).current_dir(&node).creation_flags(0x08000000)
                            .env("npm_config_prefix", &node).env("npm_config_proxy", &proxy).env("npm_config_https_proxy", &proxy)
                            .envs([("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy)]).env("NO_PROXY", "localhost,127.0.0.1,::1")
                            .env("PATH", format!("{};{}", node.display(), std::env::var("PATH").unwrap_or_default()));
                        let out = process::output_within(&mut npm, std::time::Duration::from_secs(900)).map_err(e)?;
                        if !out.status.success() {
                            let why = String::from_utf8_lossy(&out.stderr);
                            return Err(format!("npm не поставил {package}: {}", why.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("ошибка")));
                        }
                        Ok(())
                    }).await.map_err(e)?
                };
                installed?;
                let shim = node.join(format!("{bin}.cmd"));
                if !shim.is_file() {
                    return Err(format!("После установки нет команды {bin}"));
                }
            }
        }
        if me == installs::T3_CLI.id {
            emit(Progress::new(me, Step::Setup, "T3 CLI готов"));
            return Ok("T3 CLI установлен: телефон можно привязать на экране «Телефон»".into());
        }
        if installs::PHONE_TOOLS.iter().any(|t| t.id == me) {
            emit(Progress::new(me, Step::Setup, format!("{} готов", tool.name)));
            return Ok(format!("{} установлен", tool.name));
        }
        emit(Progress::new(me, Step::Setup, "Готов к запуску в терминале через прокси"));
        Ok(format!("{} установлен: запускай его из списка программ, он откроется в терминале через прокси", tool.name))
    }
}

/// A catalogue program from its vendor's signed installer: through the relay, the signature's organisation checked,
/// the silent per-user install, the exe in its place.
async fn install_vendor(app: State<'_, App>, handle: tauri::AppHandle, id: String, vendor: &'static installs::Vendor) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id, vendor);
        Err("Установка из Antidex пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        let me = vendor.id;
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(me, Step::Download, format!("Запрашиваю установщик {} через прокси", vendor.name)));
        let (relay, _) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let file = app.root.join("installs").join(format!("{me}-setup.exe"));
        let (link, digest) = match vendor.source {
            installs::Source::Direct => (vendor.url.to_string(), downloads::Digest::Signed),
            installs::Source::Json { pointer, allow } => {
                let body = downloads::text(relay, vendor.url, 1 << 20).await.map_err(e)?;
                (installs::json_link(&body, pointer, allow)?, downloads::Digest::Signed)
            }
            installs::Source::Github { repo, prefix, suffix } => {
                let body = downloads::text(relay, vendor.url, 8 << 20).await.map_err(e)?;
                let (_, link, sha) = installs::github_asset(&body, repo, prefix, suffix)?;
                (link, downloads::Digest::Sha256(sha))
            }
        };
        downloads::fetch(relay, &link, &file, &digest, |done, total| {
            let text = if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
            emit(Progress { done, total, ..Progress::new(me, Step::Download, text) });
        }).await.map_err(e)?;
        emit(Progress::new(me, Step::Verify, if vendor.publisher.is_empty() { "Контрольная сумма выпуска совпала".to_string() } else { format!("Подпись {}", vendor.publisher) }));
        let checked = if vendor.publisher.is_empty() { Ok(()) } else {
            let file = file.clone();
            tokio::task::spawn_blocking(move || installs::check_signature(&file, vendor.publisher)).await.map_err(e)?
        };
        if let Err(err) = checked {
            let _ = std::fs::remove_file(&file);
            return Err(format!("Установщик {} не прошёл проверку: {err}. Он удалён и не запускался.", vendor.name));
        }
        emit(Progress::new(me, Step::Install, "Тихая установка для этого пользователя"));
        let installed = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || -> R<PathBuf> {
                use std::os::windows::process::CommandExt;
                let mut cmd = std::process::Command::new(&file);
                cmd.args(vendor.args).creation_flags(0x08000000);
                let out = process::output_within(&mut cmd, std::time::Duration::from_secs(900)).map_err(e)?;
                if !out.status.success() {
                    return Err(format!("Установщик {} завершился с ошибкой ({})", vendor.name, out.status));
                }
                let exe = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("нет папки LOCALAPPDATA")?).join(vendor.exe);
                if !exe.is_file() {
                    return Err(format!("{} не появился после установки", vendor.name));
                }
                if !vendor.publisher.is_empty() {
                    installs::check_signature(&exe, vendor.publisher).map_err(|err| format!("Установленный {}: {err}", vendor.name))?;
                }
                Ok(exe)
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&file);
        installed?;
        let _ = tokio::task::spawn_blocking(shortcuts::startup).await;
        Ok(format!("{} установлен. Подключить ярлык можно в карточке программы.", vendor.name))
    }
}

/// Codex CLI («ChatGPT в консоли») for the person: OpenAI's own Windows build from its GitHub release through the relay,
/// checked by the SHA-256 the release lists, unpacked to `%LOCALAPPDATA%\codex\bin\codex.exe`. It runs in the proxied
/// terminal from the list, with strict mode like the other console agents.
async fn install_codex(app: State<'_, App>, handle: tauri::AppHandle, id: String) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Установка из Antidex пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        use std::io::Read;
        const ME: &str = "codex";
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(ME, Step::Download, "Ищу последний выпуск OpenAI"));
        let (relay, _) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let releases = downloads::text(relay, installs::CODEX_RELEASES, 8 << 20).await.map_err(e)?;
        let (tag, url, sha) = installs::codex_release(&releases, cfg!(target_arch = "aarch64"))?;
        let archive = app.root.join("installs").join("codex.zip");
        downloads::fetch(relay, &url, &archive, &downloads::Digest::Sha256(sha), |done, total| {
            let text = if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
            emit(Progress { done, total, ..Progress::new(ME, Step::Download, text) });
        }).await.map_err(e)?;
        emit(Progress::new(ME, Step::Verify, format!("{tag}: контрольная сумма SHA-256 совпала")));

        emit(Progress::new(ME, Step::Install, "Распаковываю пакет Codex в свою папку"));
        let dir = apps_catalogue::codex_dir().ok_or("нет папки LOCALAPPDATA")?;
        let main = apps_catalogue::codex_path().ok_or("нет папки LOCALAPPDATA")?;
        let unpacked = {
            let (archive, dir, main) = (archive.clone(), dir.clone(), main.clone());
            tokio::task::spawn_blocking(move || -> R<()> {
                // the whole package with its layout (the CLI finds its resources next to itself), into a fresh folder
                let fresh = dir.with_extension("new");
                let _ = std::fs::remove_dir_all(&fresh);
                let mut zip = zip::ZipArchive::new(std::fs::File::open(&archive).map_err(e)?).map_err(e)?;
                for i in 0..zip.len() {
                    let mut file = zip.by_index(i).map_err(e)?;
                    let Some(rel) = file.enclosed_name() else { return Err("в архиве Codex странный путь".into()) };
                    let path = fresh.join(rel);
                    if file.is_dir() {
                        std::fs::create_dir_all(&path).map_err(e)?;
                        continue;
                    }
                    std::fs::create_dir_all(path.parent().ok_or("нет папки")?).map_err(e)?;
                    let mut out = std::fs::File::create(&path).map_err(e)?;
                    let mut buf = vec![0u8; 1 << 20];
                    loop {
                        let n = file.read(&mut buf).map_err(e)?;
                        if n == 0 { break; }
                        std::io::Write::write_all(&mut out, &buf[..n]).map_err(e)?;
                    }
                }
                let entry = fresh.join(main.file_name().ok_or("нет имени")?);
                if !entry.is_file() {
                    let _ = std::fs::remove_dir_all(&fresh);
                    return Err("в пакете Codex нет самой программы".into());
                }
                // it must be the CLI, not one of its servers
                {
                    use std::os::windows::process::CommandExt;
                    let mut version = std::process::Command::new(&entry);
                    version.arg("--version").creation_flags(0x08000000);
                    let out = process::output_within(&mut version, std::time::Duration::from_secs(30)).map_err(e)?;
                    let said = String::from_utf8_lossy(&out.stdout).to_lowercase();
                    if !said.contains("codex-cli") {
                        let _ = std::fs::remove_dir_all(&fresh);
                        return Err(format!("в пакете Codex не та программа ({})", said.trim()));
                    }
                }
                let old = dir.with_extension("old");
                let _ = std::fs::remove_dir_all(&old);
                if dir.exists() {
                    std::fs::rename(&dir, &old).map_err(|err| format!("Не удалось заменить прежний Codex: {err} (может, он сейчас запущен?)"))?;
                }
                std::fs::rename(&fresh, &dir).map_err(e)?;
                let _ = std::fs::remove_dir_all(&old);
                Ok(())
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&archive);
        unpacked?;
        emit(Progress::new(ME, Step::Setup, "Готов к запуску в терминале через прокси"));
        Ok("Codex CLI установлен: запускай его из списка программ, он откроется в терминале через прокси".into())
    }
}

/// Antigravity CLI (`agy`) for the person, the way its official installer does it but through the relay: the
/// manifest, the binary with its SHA-512, `%LOCALAPPDATA%\agy\bin\agy.exe`, then its own `agy install` (PATH) with the
/// relay in env. It runs in the proxied terminal from the list, with strict mode like the other console agents.
async fn install_agy(app: State<'_, App>, handle: tauri::AppHandle, id: String) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Установка из Antidex пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        const ME: &str = "agy";
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(ME, Step::Download, "Ищу последнюю версию"));
        let (relay, exit) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let manifest_url = if cfg!(target_arch = "aarch64") { installs::AGY_MANIFEST_ARM64 } else { installs::AGY_MANIFEST_X64 };
        let manifest = downloads::text(relay, manifest_url, 64 << 10).await.map_err(e)?;
        let (version, url, sha) = installs::agy_release(&manifest)?;
        let staging = app.root.join("installs").join("agy.exe");
        downloads::fetch_from_hosts(relay, &url, &staging, &downloads::Digest::Sha512(sha), installs::AGY_ALLOWED_HOSTS, |done, total| {
            let text = if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
            emit(Progress { done, total, ..Progress::new(ME, Step::Download, text) });
        }).await.map_err(e)?;
        emit(Progress::new(ME, Step::Verify, format!("Версия {version}: контрольная сумма SHA-512 совпала")));

        emit(Progress::new(ME, Step::Install, "Кладу agy в свою папку"));
        let target = apps_catalogue::agy_path().ok_or("нет папки LOCALAPPDATA")?;
        let placed = {
            let (staging, target) = (staging.clone(), target.clone());
            let proxy = format!("http://127.0.0.1:{relay}");
            let (tz, lang) = (exit.timezone.clone(), crate::geo::locale_of(&exit.country).0.to_string());
            tokio::task::spawn_blocking(move || -> R<()> {
                use std::os::windows::process::CommandExt;
                std::fs::create_dir_all(target.parent().ok_or("нет папки")?).map_err(e)?;
                std::fs::copy(&staging, &target).map_err(|err| format!("Не удалось положить agy.exe: {err} (может, он сейчас запущен?)"))?;
                // its own setup (PATH and the like), through the relay; a soft failure leaves a working binary, as the official installer does
                let mut setup = std::process::Command::new(&target);
                setup.arg("install").creation_flags(0x08000000)
                    .envs([("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy), ("ALL_PROXY", &proxy)])
                    .env("NO_PROXY", "localhost,127.0.0.1,::1").env("TZ", &tz).env("LANG", &lang);
                let _ = process::output_within(&mut setup, std::time::Duration::from_secs(90));
                Ok(())
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&staging);
        placed?;
        emit(Progress::new(ME, Step::Setup, "Готов к запуску в терминале через прокси"));
        Ok("Antigravity CLI установлен: запускай его из списка программ, он откроется в терминале через прокси".into())
    }
}

/// Claude Desktop for the person: Anthropic's MSIX through the relay, its signature (valid, «Anthropic, PBC»), one
/// administrator prompt to install (the package carries a service), then a read-only shortcut check. It is
/// started through the relay with strict mode (admin-14: without the proxy flag it reaches Anthropic directly).
async fn install_claude_desktop(app: State<'_, App>, handle: tauri::AppHandle, id: String) -> R<String> {
    #[cfg(not(windows))]
    {
        let _ = (&app, &handle, &id);
        Err("Установка из Antidex пока есть только в Windows".into())
    }
    #[cfg(windows)]
    {
        use installs::{Progress, Step};
        const ME: &str = "claude-desktop";
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(&app, &id)?;
        emit(Progress::new(ME, Step::Download, "Ищу последнюю версию"));
        let (relay, _) = program_exit(&app, &profile).await?;   // fail closed: no checked exit, no download
        let url = if cfg!(target_arch = "aarch64") { installs::CLAUDE_MSIX_ARM64 } else { installs::CLAUDE_MSIX_X64 };
        let file = app.root.join("installs").join("Claude.msix");
        emit(Progress::new(ME, Step::Download, "Запрашиваю файл у Anthropic через прокси"));
        downloads::fetch(relay, url, &file, &downloads::Digest::Signed, |done, total| {
            let text = if total > 0 { format!("{} из {} МБ", done >> 20, total >> 20) } else { format!("{} МБ", done >> 20) };
            emit(Progress { done, total, ..Progress::new(ME, Step::Download, text) });
        }).await.map_err(e)?;

        emit(Progress::new(ME, Step::Verify, "Подпись Anthropic, PBC"));
        let checked = { let file = file.clone(); tokio::task::spawn_blocking(move || installs::check_signature(&file, installs::ANTHROPIC)).await.map_err(e)? };
        if let Err(err) = checked {
            let _ = std::fs::remove_file(&file);
            return Err(format!("Установщик Claude Desktop не прошёл проверку: {err}. Он удалён и не запускался."));
        }

        emit(Progress::new(ME, Step::Install, "Windows спросит права администратора: у Claude Desktop есть своя служба"));
        let installed = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || -> R<PathBuf> {
                let log = tempfile::Builder::new().prefix("antidex-msix-").suffix(".log").tempfile().map_err(e)?.into_temp_path();
                let script = installs::msix_install_script(&file.to_string_lossy(), &log.to_string_lossy());
                let params = format!("-WindowStyle Hidden -NoProfile -NonInteractive -EncodedCommand {}", connect::sys::encoded_command(&script));
                match connect::sys::shell_runas(&params)? {
                    0 => {}
                    1223 => return Err("Установка отменена: без прав администратора Windows не ставит Claude Desktop".into()),
                    code => {
                        let why = std::fs::read_to_string(&log).unwrap_or_default();
                        return Err(format!("Windows не поставила Claude Desktop (код {code}). {}", why.trim()));
                    }
                }
                let claude = connect::KNOWN.iter().find(|k| k.id == "claude").and_then(|k| k.package.as_ref()).ok_or("нет описания Claude")?;
                let root = connect::sys::package_root(claude).ok_or("Claude Desktop не появился после установки")?;
                let exe = root.join(claude.exe);
                installs::check_signature(&exe, installs::ANTHROPIC).map_err(|err| format!("Установленный Claude Desktop: {err}"))?;
                Ok(exe)
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&file);
        installed?;
        let _ = tokio::task::spawn_blocking(shortcuts::startup).await;
        Ok("Claude Desktop установлен. Подключить ярлык можно в карточке программы.".into())
    }
}

// ---------- «Проверка защиты» (checks.rs): the key checks behind the home's «Защищено»

// Serialize invalidation with the short final save/report commit. Never hold
// this mutex across an await, a network request or a WSL command.
static PROTECTION_CHECKS_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PROTECTION_CHECKS_COMMIT: Mutex<()> = Mutex::new(());

fn next_protection_check() -> u64 {
    let _commit = PROTECTION_CHECKS_COMMIT.lock().unwrap();
    PROTECTION_CHECKS_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst).wrapping_add(1)
}

pub(crate) fn invalidate_protection_checks() {
    next_protection_check();
}

fn with_current_check<T>(check_gen: Option<u64>, work: impl FnOnce() -> R<T>) -> R<T> {
    let _commit = check_gen.map(|_| PROTECTION_CHECKS_COMMIT.lock().unwrap());
    check_current(check_gen)?;
    work()
}

fn check_current(check_gen: Option<u64>) -> R<()> {
    if check_gen.is_some_and(|expected| PROTECTION_CHECKS_GEN.load(std::sync::atomic::Ordering::SeqCst) != expected) {
        return Err("Проверка устарела. Запусти её снова.".into());
    }
    Ok(())
}

#[tauri::command]
async fn protection_checks(app: State<'_, App>, id: String) -> R<checks::Report> {
    let check_gen = next_protection_check();
    let profile = get(&app, &id)?;
    let exit = relay_and_geo(&app, &profile).await.ok();
    check_current(Some(check_gen))?;
    // a subscription's exit must be in its country; an own proxy has nothing to match
    let want = if profile.proxy.is_some() { None } else { app.account.me().await.ok().and_then(|me| me.subscription_country()) };
    let mut list = vec![checks::exit(exit.as_ref().map(|(_, g)| g), want.as_deref(), is_admin()), checks::fail_closed().await];
    check_current(Some(check_gen))?;
    if let Some((port, geo)) = &exit {
        if let Ok(paths) = claude_route::home_paths() {
            let route = claude_route::Route::new(*port, geo);
            let first = tokio::task::spawn_blocking(claude_route::find_claude).await.ok().flatten();
            list.extend(claude_route::protection_checks(&paths, &route, first));
        }
        let user_js = app.store.profile_dir(&id).join("browser").join("user.js");
        list.push(checks::browser_file(&user_js, *port));
        // the cage, when there is one: checked from inside (Windows)
        #[cfg(windows)]
        if tokio::task::spawn_blocking(|| wsl::exists(&wsl::System, cage::NAME)).await.unwrap_or(false) {
            if claude_route::is_off() {
                // Never reactivate a held/disabled cage during manual or automatic diagnostics (#203).
                list.push(checks::Check::skip("cage_network", "Клетка: выход только через ретранслятор", "Выключено кнопкой: клетка отключена от сети."));
            } else {
                let checked = async {
                    let _lifecycle = cage_lock()?;
                    if !app.list.lock().unwrap().iter().any(|entry| entry.id == profile.id) {
                        return Err("Профиль удалён.".into());
                    }
                    if claude_route::is_off() {
                        list.push(checks::Check::skip("cage_network", "Клетка: выход только через ретранслятор", "Выключено кнопкой: клетка отключена от сети."));
                        return with_current_check(Some(check_gen), || Ok(checks::report(std::mem::take(&mut list))));
                    }
                    let prepare = async {
                        let endpoint = cage_prepare(&app, &profile, Some(geo), Some(check_gen)).await?;
                        let (host_port, want) = (*port, geo.ip.clone());
                        let extra = tokio::task::spawn_blocking(move || {
                            check_current(Some(check_gen))?;
                            Ok::<_, String>(cage_wsl::check(&wsl::System, endpoint, host_port, &want))
                        }).await.map_err(e)??;
                        Ok((endpoint, extra))
                    };
                    // Check mandatory guest results BEFORE saving cage.json; on failure close the cage
                    // while preserving every individual check detail in the report (#207).
                    let failed_checks = std::sync::Mutex::new(None::<Vec<checks::Check>>);
                    let switched = cage_switch(Some(check_gen), prepare, |(endpoint, extra)| {
                        if claude_route::is_off() {
                            return Err("Защита Claude выключена. Включи её кнопкой в Antidex.".into());
                        }
                        if let Err(why) = cage::required_checks_ok(&extra) {
                            *failed_checks.lock().unwrap() = Some(extra);
                            return Err(why);
                        }
                        let saved = cage_saved(&app);
                        if saved.port != endpoint.port || saved.profile != id {
                            cage_save(&app, &CageSaved { port: endpoint.port, profile: id.clone() })?;
                        }
                        list.extend(extra);
                        Ok(checks::report(std::mem::take(&mut list)))
                    }, cage_close(&app, &profile)).await;
                    match switched {
                        Ok(report) => Ok(report),
                        Err(err) => {
                            if let Some(extra) = failed_checks.into_inner().unwrap() {
                                list.extend(extra);
                                if err.contains("Аварийное закрытие клетки:") {
                                    list.push(checks::Check::fail("cage_close", "Клетка: аварийное закрытие", err, "Перезапусти Antidex и перепроверь."));
                                }
                                with_current_check(Some(check_gen), || Ok(checks::report(std::mem::take(&mut list))))
                            } else {
                                Err(err)
                            }
                        }
                    }
                }.await;
                match checked {
                    Ok(report) => return Ok(report),
                    Err(err) => list.push(checks::Check::fail("cage_network", "Клетка: выход только через ретранслятор", err, "Перезапусти Antidex и перепроверь.")),
                }
            }
        }
    }
    with_current_check(Some(check_gen), || Ok(checks::report(list)))
}

// ---------- edition, support, window and app info

/// Which build this is, fixed at compile time. "admin" (our team: diagnostics, exit check, developer mode and custom programs;
/// updates from the admin channel) or "user" (everyone else). Release builds are "user" unless
/// `ANON_EDITION=admin` is set (scripts/release.py --edition admin); debug builds default to "admin".
pub const EDITION: &str = match option_env!("ANON_EDITION") {
    Some(e) => e,
    None if cfg!(debug_assertions) => "admin",
    None => "user",
};

pub fn is_admin() -> bool {
    EDITION == "admin"
}

/// An environment variable that changes how the app behaves (another server, another update manifest): read only
/// in debug and admin builds. The user build ignores it (docs/editions.md).
pub fn dev_env(name: &str) -> Option<String> {
    dev_env_in(cfg!(debug_assertions) || is_admin(), name)
}

fn dev_env_in(team: bool, name: &str) -> Option<String> {
    team.then(|| std::env::var(name).ok()).flatten().filter(|v| !v.is_empty())
}

/// Team-only commands (apps) refuse in the user build, not only hide in the UI (QA 29.11).
pub fn require_admin() -> R<()> {
    if is_admin() { Ok(()) } else { Err("Доступно только в сборке для разработки.".into()) }
}

/// Telegram bot chat for «Написать в поддержку» (`/start support` in @AntidexAppBot); ANON_SUPPORT_URL overrides it.
fn support_url() -> String {
    dev_env("ANON_SUPPORT_URL").unwrap_or_else(|| "https://t.me/AntidexAppBot?start=support".to_string())
}

/// Opens our bot's support chat (Telegram app when installed, else the browser).
#[tauri::command]
async fn open_support_chat(handle: tauri::AppHandle) -> R<()> {
    open_telegram(&handle, &support_url()).await
}

// Voucher redemption always belongs to AntidexAppBot, even with a different subscription bot.
const REDEEM_URL: &str = "https://t.me/AntidexAppBot?start=redeem";

#[tauri::command]
async fn open_redeem_chat(handle: tauri::AppHandle) -> R<()> {
    open_telegram(&handle, REDEEM_URL).await
}

/// Apply the native backdrop and tell the WebView whether it can reveal it.
#[tauri::command]
fn set_window_material(window: tauri::WebviewWindow, dark: bool, follow_system: Option<bool>, use_mica: Option<bool>) -> bool {
    #[cfg(windows)]
    {
        use tauri::window::Color;
        use windows_sys::Win32::{Graphics::Dwm::DwmExtendFrameIntoClientArea, UI::Controls::MARGINS};

        if window.label() != "main" {
            return false;
        }
        let Ok(hwnd) = window.hwnd() else { return false };
        // Pin the window to the app's own theme. Unpinned, tao re-applies the system theme on every WM_SETTINGCHANGE
        // (Windows sends it often), and under a dark app on a light Windows the Mica backdrop turned light: the
        // half-transparent sidebar went white. «Как в системе» leaves the window to the system theme.
        let theme = match (follow_system.unwrap_or(true), dark) {
            (true, _) => None,
            (false, true) => Some(tauri::Theme::Dark),
            (false, false) => Some(tauri::Theme::Light),
        };
        let _ = window.set_theme(theme);
        if use_mica == Some(false) {
            let _ = window_vibrancy::clear_mica(&window);
            let _ = unsafe { DwmExtendFrameIntoClientArea(hwnd.0, &MARGINS::default()) };
            let color = if dark { Color(0, 0, 0, 255) } else { Color(246, 248, 247, 255) };
            let _ = window.set_background_color(Some(color));
            return false;
        }
        if window_vibrancy::apply_mica(&window, Some(dark)).is_err() {
            return false;
        }

        // Let DWM paint the backdrop behind the transparent part of the WebView.
        let margins = MARGINS { cxLeftWidth: -1, ..Default::default() };
        // The window owns this HWND and the margins live through the call.
        let result = unsafe { DwmExtendFrameIntoClientArea(hwnd.0, &margins) };
        result >= 0 && window.set_background_color(Some(Color(0, 0, 0, 0))).is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = (window, dark, follow_system, use_mica);
        false
    }
}

/// Version, edition and the change list (CHANGELOG.md is compiled in) for «Что нового».
#[tauri::command]
fn app_info(handle: tauri::AppHandle) -> serde_json::Value {
    serde_json::json!({ "version": handle.package_info().version.to_string(), "edition": EDITION, "changelog": include_str!("../../../CHANGELOG.md") })
}

/// «Написать в поддержку»: the support report (versions and fixed reason codes only, diagnostics.rs) for the
/// selected profile, and the bot link. The UI copies the report and opens the link.
#[tauri::command]
async fn support_report(app: State<'_, App>, id: Option<String>) -> R<serde_json::Value> {
    let report = match id.as_deref().map(|id| get(&app, id)) {
        Some(Ok(p)) => format!("Сборка {EDITION}\n{}", diagnostics::check(&app, &p).await.report),
        Some(Err(_)) => format!("Сборка {EDITION}\nВерсия приложения {}\nпрофиль не найден\n", env!("CARGO_PKG_VERSION")),
        None => format!("Сборка {EDITION}\nВерсия приложения {}\nпрофиль не выбран\n", env!("CARGO_PKG_VERSION")),
    };
    Ok(serde_json::json!({ "report": report, "url": support_url() }))
}

// ---------- disk use (disk.rs)

/// The app data root, the resource folder (the install folder on Windows) and the exe.
fn disk_places(handle: &tauri::AppHandle, app: &App) -> (PathBuf, Option<PathBuf>, Option<PathBuf>) {
    (app.root.clone(), handle.path().resource_dir().ok(), std::env::current_exe().ok())
}

/// What Antidex takes on disk, in MB, for «Настройки».
#[tauri::command]
async fn disk_usage(handle: tauri::AppHandle, app: State<'_, App>) -> R<disk::Usage> {
    let (root, resources, exe) = disk_places(&handle, &app);
    tokio::task::spawn_blocking(move || disk::usage(&disk::Places { root: &root, resources: resources.as_deref(), exe: exe.as_deref() }))
        .await.map_err(e)
}

#[derive(Serialize)]
struct Freed {
    freed_mb: u64,
}

/// Removes the leftovers `disk_usage` counts (old wallpapers, other browser versions, data of removed features, the
/// installer's extras); never the current browser, the profiles or the settings.
#[tauri::command]
async fn disk_cleanup(handle: tauri::AppHandle, app: State<'_, App>) -> R<Freed> {
    let _work = app.start_work()?;
    // no browser install (and its unpack folder) while browser folders are removed
    let _install = app.browser_install.lock().await;
    let (root, resources, exe) = disk_places(&handle, &app);
    let freed = tokio::task::spawn_blocking(move || disk::cleanup(&disk::Places { root: &root, resources: resources.as_deref(), exe: exe.as_deref() }))
        .await.map_err(e)?;
    Ok(Freed { freed_mb: disk::mb(freed) })
}

// ---------- auto-update (updater.rs)

#[tauri::command]
fn update_status(u: State<updater::Updater>) -> updater::Status {
    u.status()
}

#[tauri::command]
async fn update_check(handle: tauri::AppHandle, app: State<'_, App>, u: State<'_, updater::Updater>) -> R<updater::Status> {
    u.cycle(&handle, &app.root, updater::Trigger::Manual, true).await;
    Ok(u.status())
}

#[tauri::command]
fn update_install(handle: tauri::AppHandle, app: State<App>, u: State<updater::Updater>) -> R<()> {
    // The Windows updater may terminate the process directly from the install
    // call, before Tauri emits its normal exit event. Retire Cockpit secrets
    // and clear any owned clipboard contents first.
    app.cockpit_login.shutdown();
    u.install_now(&handle, &app.root)
}

/// Something the user started that an installer would cut off.
fn busy(h: &tauri::AppHandle) -> bool {
    let a = h.state::<App>();
    {
        let mut processes = a.work_processes.lock().unwrap();
        processes.retain_mut(WorkProcess::running);
        if !processes.is_empty() {
            return true;
        }
    }
    // Do not let the launch updater start an installer while Cockpit still owns
    // credentials or a password in the clipboard.
    if a.cockpit_login.is_active() {
        return true;
    }
    #[cfg(windows)]
    {
        let browser = browser::exe(&a.root).and_then(|path| dunce::canonicalize(path).ok())
            .map(|path| connect::exe_key(&path));
        let launched = LAUNCHED.lock().unwrap();
        if connect::sys::exes().iter().any(|(_, path)| {
            browser.as_ref() == Some(path) || launched.values().any(|launch| launch.verified.contains(path))
        }) {
            return true;
        }
    }
    false
}

/// Debug builds only: PROTO_SELFTEST=<file> runs relay -> exit -> plain http -> browser for the first profile
/// and writes the results (no secrets) to <file>. Lets the path be tested without clicking the UI.
#[cfg(debug_assertions)]
async fn selftest(h: tauri::AppHandle, out: String) {
    let app = h.state::<App>();
    let mut log = Vec::new();
    let first = app.list.lock().unwrap().first().cloned();
    match first {
        None => log.push("no profiles".to_string()),
        Some(p) => {
            log.push(format!("profile mode: {}", p.view().mode));
            match relay_and_geo(&app, &p).await {
                Ok((port, g)) => {
                    log.push(format!("relay 127.0.0.1:{port} exit ip={} country={} tz={}", g.ip, g.country, g.timezone));
                    let direct = geo::lookup(None).await.map(|g| g.ip).unwrap_or_default();
                    log.push(format!("direct ip={direct}"));
                    let c = reqwest::Client::builder().proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).unwrap()).build().unwrap();
                    match c.get("http://ip-api.com/line/?fields=query").send().await {
                        Ok(r) => log.push(format!("plain http via relay: {} {}", r.status(), r.text().await.unwrap_or_default().trim())),
                        Err(x) => log.push(format!("plain http via relay FAILED: {x}")),
                    }
                    if browser::exe(&app.root).is_some() && std::env::var("PROTO_SELFTEST_BROWSER").is_ok() {
                        let r = open_browser(app.clone(), p.id.clone()).await;
                        log.push(format!("open_browser: {r:?}"));
                    }
                }
                Err(x) => log.push(format!("relay/exit FAILED: {x}")),
            }
        }
    }
    let _ = std::fs::write(out, log.join("\n"));
    if let Ok(tab) = std::env::var("PROTO_SELFTEST_TAB") {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await; // let the page load first
        let _ = h.emit("dev-tab", tab); // debug: show a tab for screenshots
    }
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Set when the app's setup has finished: the window and the tray are there.
static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A start that never gets as far as its window ends itself after two minutes. Otherwise it stays as a windowless
/// process that every later start hands over to (single instance), and Antidex «doesn't open» until it is killed by
/// hand (admin-14, VM).
fn start_watchdog() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(120));
        if !STARTED.load(std::sync::atomic::Ordering::SeqCst) {
            cockpit_login::shutdown_global();
            std::process::exit(3);
        }
    });
}

/// `--ag-patch`: patch every Antigravity install and report, for support runs and for checking a
/// build against real files. Publishes the route only when something answers on the recorded relay
/// port — a route variable to a closed port is the failure this whole module exists to avoid.
fn run_ag_patch() -> i32 {
    let summary = ag_patch::patch_all_installs();
    for inst in ag_patch::installs() {
        println!("{}: {}", inst.display(), ag_patch::describe_targets(&inst));
    }
    println!(
        "обход: ok={} failed={} без проверки={} маршрут={} — {}",
        summary.ok, summary.failed, summary.not_applicable, summary.proxy_var, summary.note()
    );
    let root = std::env::var_os("APPDATA").map(|base| std::path::PathBuf::from(base).join("app.anonclient.prototype"));
    if let Some(root) = root {
        let recorded = std::fs::read_to_string(root.join(ag_env::RECORD)).unwrap_or_default();
        let recorded = recorded.trim();
        if !recorded.is_empty() && ag_env::is_alive(recorded) {
            if let Some(port) = recorded.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
                if let Err(err) = ag_env::publish(&root, port) {
                    eprintln!("AG_LS_PROXY: {err}");
                }
            }
        }
    }
    if summary.failed > 0 {
        1
    } else {
        0
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    cockpit::auth_command();
    #[cfg(windows)]
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--restore-shortcuts")]) {
        cockpit_login::shutdown_global();
        std::process::exit(if shortcuts::revert(None).is_ok() { 0 } else { 1 });
    }
    // `anon-client.exe --ag-patch`: apply the Antigravity bypass without opening the window. For support
    // runs and for checking a built binary against the real installs.
    #[cfg_attr(not(windows), allow(dead_code))]
    if std::env::args().skip(1).eq(["--ag-patch".to_string()]) {
        cockpit_login::shutdown_global();
        std::process::exit(run_ag_patch());
    }
    start_watchdog();
    // Windows hands a web link to `anon-client.exe --open-url <link>`: answered here, before the single instance and
    // the window exist. A link from a program carries the profile in ANTIDEX_PROFILE (apps.rs) and goes on to the app.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match links::route(&links::parse_args(&argv), std::env::var(links::PROFILE_ENV)) {
        links::Route::Previous { url } => {
            links::open_previous(&url);
            cockpit_login::shutdown_global();
            std::process::exit(0);
        }
        links::Route::Forward { url, profile } => {
            links::forward(&url, &profile);
            cockpit_login::shutdown_global();
            std::process::exit(0);
        }
        links::Route::Refused => {
            cockpit_login::shutdown_global();
            std::process::exit(0);
        }
        links::Route::Normal | links::Route::Open { .. } => {}
    }
    let context = tauri::generate_context!();
    #[cfg(windows)]
    let context = desktop::configure_startup(context);
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.menu(macos::menu);
    #[cfg(windows)]
    let builder = builder.on_window_event(desktop::close_to_tray);
    builder
        .plugin(tauri_plugin_single_instance::init(|a, argv, _cwd| {
            let rest = argv.get(1..).unwrap_or_default();
            let args = links::parse_args(rest);
            // the user opened it again; a second autostart (--hidden) leaves the window as it is, and a link or a
            // launcher (a Windows shortcut, a Dock icon) does its work without the window
            if args.open_url.is_none() && args.launch.is_none() && !rest.iter().any(|arg| arg == "--hidden") {
                show_main(a);
            }
            from_arguments(a, rest);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|a| {
            // Nothing slow before the window paints: setup runs before the event loop. The tray comes first, so a
            // start with --hidden always has it.
            #[cfg(debug_assertions)]
            let started = std::time::Instant::now();
            #[cfg(windows)]
            if let Err(error) = desktop::setup(a.handle()) {
                eprintln!("Antidex tray: {error}");
                show_main(a.handle());
            }
            let root = a.path().app_data_dir()?;
            cockpit_login::cleanup_stale_sessions(&root);
            let root_for_browser = root.clone();
            let store = Store::new(&root);
            let list = store.load();
            let account = Arc::new(Account::new(&root, &a.config().identifier));
            {
                // folders of deleted profiles an earlier run could not remove (profiles.rs)
                let store = Store::new(&root);
                std::thread::spawn(move || store.purge_retired());
            }
            {
                // the data of removed features (once per version, disk.rs) and the installer's browser archive once
                // the browser is unpacked
                let (root, resources) = (root.clone(), a.path().resource_dir().ok());
                std::thread::spawn(move || {
                    disk::startup(&root);
                    if let Some(resources) = resources {
                        browser::drop_bundled(&root, &resources);
                    }
                });
            }
            {
                // The bypass has to survive what the app does to itself: an auto-update puts Google's
                // binaries back, and a `AG_LS_PROXY` left over from the last run can point at a closed
                // port. The guard re-applies the patch, keeps that variable honest, and never fights
                // a running installer.
                let root = root.clone();
                std::thread::spawn(move || ag_guard::start(root));
            }
            let cockpit_login = Arc::new(cockpit_login::Manager::default());
            cockpit_login::register_global(&cockpit_login);
            a.manage(App { root: root.clone(), store, list: Mutex::new(list), relays: relay::Relays::new(account.server.protection.clone()).with_launched(Arc::new(launched_program_listens)),
                           browser_install: tokio::sync::Mutex::new(()), account: account.clone(),
                           update_gate: tokio::sync::RwLock::new(()), work_processes: Mutex::new(Vec::new()),
                           #[cfg(windows)]
                           cockpit: cockpit::Hub::restore(&root),
                           cockpit_login,
                           google_checks: google_doctor::Checks::default() });
            #[cfg(windows)]
            cockpit::setup(a.handle().clone());
            let subscription_handle = a.handle().clone();
            tauri::async_runtime::spawn(async move {
                let app = subscription_handle.state::<App>();
                app.account.watch_subscription(&app, &subscription_handle).await;
            });
            a.manage(updater::Updater::default());
            #[cfg(windows)]
            {
                let handle = a.handle().clone();
                std::thread::spawn(move || {
                    if matches!(shortcuts::startup(), Ok(true)) {
                        notify(&handle, "Antidex", "После обновления ярлык снова открывает программу напрямую. Подключи его заново в карточке программы.");
                    }
                });
            }
            // a first start from a link, a Windows shortcut or a Dock icon (links.rs, gui_apps.rs)
            from_arguments(a.handle(), &std::env::args().skip(1).collect::<Vec<_>>());
            #[cfg(any(target_os = "macos", windows))]
            claude_route::watch(a.handle().clone());
            account.server.protection.publish(a.handle().clone());
            // the team's build: own-proxy profiles packed into the full admin installer, added once
            if is_admin() {
                if let Ok(resources) = a.path().resource_dir() {
                    let handle = a.handle().clone();
                    std::thread::spawn(move || {
                        let app = handle.state::<App>();
                        let added = admin_extras::apply(&resources.join("admin-extras"), &app.root, &app.store, &app.list);
                        if added > 0 {
                            handle.emit("app:extras-added", added).ok();
                        }
                    });
                }
            }
            // the full installer brought the browser: unpack it now, so the first «Открыть браузер» is instant
            if browser::exe(&root_for_browser).is_none() && a.path().resource_dir().ok().and_then(|d| browser::bundled(&d)).is_some() {
                let h = a.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let app = h.state::<App>();
                    match install_browser_now(&h, &app, None).await {
                        Ok(()) => { let _ = h.emit("browser-ready", ()); }
                        Err(x) => eprintln!("bundled browser: {x}"),
                    }
                });
            }
            if updater::enabled() {
                updater::spawn(a.handle().clone(), a.path().app_data_dir()?, busy);
            }
            #[cfg(debug_assertions)]
            if let Ok(out) = std::env::var("PROTO_SELFTEST") {
                let h = a.handle().clone();
                tauri::async_runtime::spawn(async move { selftest(h, out).await });
            }
            #[cfg(debug_assertions)]
            eprintln!("Antidex setup: {:?}", started.elapsed());
            STARTED.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            claude_route::claude_route_status,
            claude_route::claude_route_sync,
            claude_route::claude_route_enable,
            claude_route::claude_route_remove,
            claude_route::claude_power,
            claude_route::claude_envs,
            claude_route::claude_open,
            claude_route::claude_signed_in,
            claude_route::claude_pick_folder,
            gui_apps::gui_status,
            gui_apps::gui_strict_launch,
            gui_apps::gui_dock_prepare,
            gui_apps::gui_dock_swap,
            gui_apps::gui_dock_restore,
            shop_accounts::parse_shop_drop,
            shop_accounts::shop_totp_code,
            cockpit_pending_oauth,
            cockpit_auto_login_start,
            cockpit_auto_login_stop,
            shop_orders,
            list_profiles,
            add_profile,
            delete_profile,
            check_profile,
            protection_status,
            protection_update,
            #[cfg(windows)]
            desktop::autostart_status,
            #[cfg(windows)]
            desktop::tray_report,
            #[cfg(windows)]
            desktop::tray_power,
            #[cfg(windows)]
            desktop::autostart_set,
            diagnose,
            list_programs,
            add_program,
            add_program_path,
            installed_programs,
            remove_program,
            program_relay,
            launch_program,
            connect_tools,
            antigravity_patch_status,
            google_account_check,
            apps_catalogue::apps_catalogue,
            apps_catalogue::apps_claude_extensions,
            connect_launch,
            connect_check,
            connect_strict,
            connect_strict_many,
            connect_stop,
            #[cfg(windows)]
            cockpit::cockpit_status,
            #[cfg(windows)]
            cockpit::cockpit_always_on,
            #[cfg(windows)]
            cockpit::cockpit_launch_codex_cli,
            #[cfg(windows)]
            cockpit::cockpit_launch_google_cli,
            #[cfg(windows)]
            cockpit::cockpit_accounts,
            #[cfg(windows)]
            cockpit::cockpit_switch,
            #[cfg(windows)]
            cockpit::cockpit_apply,
            #[cfg(windows)]
            cockpit::cockpit_free_port,
            #[cfg(windows)]
            cockpit::cockpit_focus,
            account_status,
            account_avatar,
            account_plans,
            account_pay,
            account_team_invite,
            account_team_revoke,
            account_logout_others,
            login_start,
            login_poll,
            logout,
            choose_country,
            open_subscribe,
            browser_status,
            install_browser,
            open_browser,
            app_info,
            set_window_material,
            support_report,
            disk_usage,
            disk_cleanup,
            open_support_chat,
            open_redeem_chat,
            update_status,
            update_check,
            update_install,
            open_link,
            open_store,
            protection_checks,
            cage_status,
            cage_create,
            cage_open,
            cage_remove,
            cage_freehand,
            install_program,
            install_catalog,
            phone_state,
            phone_pair,
            phone_revoke,
            phone_drop_code,
            phone_link_start,
            phone_link_stop,
            link_status,
            link_enable,
            link_disable,
            link_settings,
            network_context::network_context,
            diagnostics::launch_diagnostics,
            #[cfg(windows)]
            shortcut_create,
            #[cfg(windows)]
            revert_app_shortcut,
            #[cfg(target_os = "macos")]
            xcode::xcode_available,
        ])
        .build(context)
        .expect("error while building the app")
        .run(|handle, event| {
            if matches!(event, tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit) {
                // Clear while the main HWND still exists, even if the worker never runs again.
                handle.state::<App>().cockpit_login.shutdown();
            }
            if matches!(event, tauri::RunEvent::Exit) {
                let app = handle.state::<App>();
                #[cfg(windows)]
                tauri::async_runtime::block_on(app.cockpit.shutdown_binding(&app));
                tauri::async_runtime::block_on(phone::shutdown());
                app.google_checks.cancel();
                // Withdraw our owned AG_LS_PROXY BEFORE launching any exit installer (which on
                // Windows can terminate this process before later lines run).
                ag_env::withdraw(&app.root);
                // Hiding the window leaves running work alone. Install a ready update on actual exit.
                handle.state::<updater::Updater>().install_on_exit(&app.root);
            }
        });
}

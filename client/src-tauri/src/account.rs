//! Account: login via Telegram, the device's refresh token, short access tokens, subscription and the
//! user's proxy slot. The server never tells the client the proxy's address or password - only the
//! country and exit IP; traffic goes through the server's tunnel (see relay.rs, gateway mode).
use crate::diagnostics::NetworkIssue;
use crate::downloads::{bounded_body, ResponseError};
use crate::server_connection::{http_failure, Failure, RequestKind, ServerConnection};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Serialize, Deserialize)]
pub struct MobileQr {
    code: String,
    uri: String,
    #[serde(skip_deserializing)]
    qr_svg: String,
    expires_in: u64,
}

pub(crate) const DEFAULT_SERVER: &str = "https://antidex.ru/anon";

/// ANON_SERVER overrides the production server in debug and admin builds.
pub fn base() -> String {
    crate::dev_env("ANON_SERVER").unwrap_or_else(|| DEFAULT_SERVER.to_string())
}

// Keep the raw assignment in Rust. All three optional IPC fields use the same
// per-process exit tag as Geo and ProfileView, and a missing IP stays null.
fn serialize_exit_ip<S: serde::Serializer>(ip: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    match ip {
        Some(ip) => crate::geo::serialize_exit_ip(ip, serializer),
        None => serializer.serialize_none(),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Me {
    pub tg_id: i64,
    pub active: bool,
    pub until: i64,
    pub country: Option<String>,
    #[serde(serialize_with = "serialize_exit_ip")]
    pub exit_ip: Option<String>,
    pub countries: Vec<Country>,
    pub traffic_30d_gb: f64,
    pub traffic_limit_gb: f64,
    pub subscribe_url: String,
    /// Telegram name and @username, from the bot at login
    pub name: String,
    pub username: String,
    /// version of the Telegram photo on the server (0: none); the sidebar fetches it again only when it changes
    pub avatar: i64,
    pub plan: Option<CurrentPlan>,
    pub proxy: Option<AssignedProxy>,
    #[serde(default)]
    pub app_proxies: Vec<AppProxyGrant>,
    pub team: Option<Team>,
    #[serde(default)]
    pub team_proxies: Option<u64>,
    pub devices: Option<u64>,
    pub waitlist: Option<Waitlist>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppProxyGrant {
    pub app_key: String,
    #[serde(default)]
    pub app_label: String,
    #[serde(default)]
    pub proxy_id: i64,
    pub country: String,
    #[serde(default, serialize_with = "serialize_exit_ip")]
    pub exit_ip: Option<String>,
}

pub fn is_valid_app_key(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase() | bytes[0].is_ascii_digit()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        && !s.contains("..")
}

fn norm_app_token(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for suf in [".exe", ".app"] {
        if let Some(stripped) = s.strip_suffix(suf) {
            s = stripped.to_string();
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches(|c| c == '-' || c == '.' || c == '_').to_string()
}

impl Me {
    /// The two-letter country the subscription's proxy is in (the assigned proxy's, else the chosen one), if known.
    pub fn subscription_country(&self) -> Option<String> {
        self.proxy.as_ref().and_then(|p| p.country.clone()).or_else(|| self.country.clone())
            .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
            .map(|c| c.to_ascii_uppercase())
    }

    /// Find an admin-assigned per-app proxy grant matching a tool id, app name, or executable/bundle path.
    pub fn match_app_proxy(
        &self,
        tool_id: &str,
        app_name: &str,
        exe_path: Option<&std::path::Path>,
    ) -> Option<&AppProxyGrant> {
        if self.app_proxies.is_empty() {
            return None;
        }
        let mut candidates: Vec<String> = Vec::new();
        let mut push = |raw: &str| {
            let t = norm_app_token(raw);
            if !t.is_empty() && !candidates.contains(&t) {
                candidates.push(t);
            }
        };
        if let Some(rest) = tool_id.strip_prefix("app:") {
            push(rest);
        } else {
            push(tool_id);
        }
        if let Some(path) = exe_path {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                push(name);
            }
            if let Some(stem) = path.file_stem().and_then(|n| n.to_str()) {
                push(stem);
            }
            for anc in path.ancestors() {
                if let Some(name) = anc.file_name().and_then(|n| n.to_str()) {
                    if name.to_ascii_lowercase().ends_with(".app") {
                        push(name);
                        break;
                    }
                }
            }
        }
        push(app_name);
        if let Some(first_word) = app_name.split_whitespace().next() {
            push(first_word);
        }
        candidates.iter().find_map(|cand| {
            self.app_proxies.iter().find(|g| norm_app_token(&g.app_key) == *cand)
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Country {
    pub country: String,
    pub free: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Waitlist {
    country: String,
    since: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CurrentPlan {
    id: Option<String>,
    name: Option<String>,
    active: Option<bool>,
    until: Option<i64>,
    grace: Option<bool>,
    trial_available: Option<bool>,
    price_rub: Option<u64>,
    days: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssignedProxy {
    country: Option<String>,
    #[serde(serialize_with = "serialize_exit_ip")]
    exit_ip: Option<String>,
    kind: Option<String>,
    max_people: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Team {
    Owner { proxies: Option<Vec<TeamProxy>> },
    Member { owner: Option<TeamOwner> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeamOwner {
    name: Option<String>,
    username: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeamProxy {
    id: Option<i64>,
    country: Option<String>,
    #[serde(serialize_with = "serialize_exit_ip")]
    exit_ip: Option<String>,
    capacity: Option<u64>,
    seats: Option<Vec<Option<TeamSeat>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TeamSeat {
    tg_id: Option<i64>,
    name: Option<String>,
    username: Option<String>,
    you: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub struct PlanOffer {
    id: String,
    name: String,
    price_rub: u64,
    days: u64,
    once: Option<bool>,
    available: Option<bool>,
    desc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    countries: Option<Vec<SaleCountry>>,
}

#[derive(Serialize, Deserialize)]
struct SaleCountry {
    country: String,
    free: u64,
    instant: bool,
}

#[derive(Serialize)]
struct PayRequest<'a> {
    plan: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxies: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<&'a str>,
}

#[derive(Serialize)]
struct InviteRequest {
    proxy_id: i64,
}

#[derive(Serialize)]
struct RevokeRequest {
    tg_id: i64,
}

/// Name of the device token's entry in the OS credential store: the app's identifier, the same as its data dir.
/// The release is `app.anonclient.prototype`; a test build with its own identifier (`.rc`, `.dev`) gets its own entry,
/// so signing in there never replaces the sign-in of the installed app.
pub const TOKEN_SERVICE: &str = "app.anonclient.prototype";
const TOKEN_USER: &str = "device-token";
/// Windows Credential Manager / macOS Keychain. Elsewhere `keyring` falls back to an in-memory mock that
/// forgets everything on restart, so there the token stays in the file until Linux gets a real store (#16).
const OS_STORE: bool = cfg!(any(windows, target_os = "macos"));

/// Where the device's refresh token lives: the OS credential store, so it cannot be copied to another
/// computer as a file. `legacy` is the prototype's `device.token`: moved into the store, then deleted.
struct TokenStore {
    service: String,
    legacy: PathBuf,
}

impl TokenStore {
    /// A failed keychain/file deletion must not sign the device back in on restart.
    fn logout_marker(&self) -> PathBuf {
        self.legacy.with_extension("signed-out")
    }

    fn read_legacy(&self) -> Option<String> {
        std::fs::read_to_string(&self.legacy).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }

    /// The saved token, if any. Moves an old `device.token` into the store.
    fn load(&self) -> Option<String> {
        match self.logout_marker().try_exists() {
            Ok(false) => {}
            Ok(true) => {
                self.clear_and_report();
                return None;
            }
            Err(_) => {
                eprintln!("Не удалось проверить сохранённое состояние выхода из аккаунта.");
                return None;
            }
        }
        if !OS_STORE {
            return self.read_legacy();
        }
        self.load_from_store(crate::secrets::get(&self.service, TOKEN_USER))
    }

    fn load_from_store(&self, saved: Result<Option<String>, String>) -> Option<String> {
        match saved {
            Ok(Some(t)) if !t.trim().is_empty() => {
                std::fs::remove_file(&self.legacy).ok(); // left over from a move that could not delete it
                return Some(t);
            }
            Ok(None) => {} // Only a confirmed missing entry permits migration.
            Ok(Some(_)) | Err(_) => {
                report_storage_error("Не удалось прочитать токен устройства из системного хранилища. Проверь доступ к нему и перезапусти Antidex.");
                return None;
            }
        }
        let old = self.read_legacy()?;
        // delete the file only when the store really holds the token: a broken store must not log the user out
        if crate::secrets::set(&self.service, TOKEN_USER, &old).is_ok()
            && crate::secrets::get(&self.service, TOKEN_USER).ok().flatten().as_deref() == Some(old.as_str())
        {
            std::fs::remove_file(&self.legacy).ok();
        }
        Some(old)
    }

    fn save(&self, token: &str) -> Result<(), String> {
        if OS_STORE {
            crate::secrets::set(&self.service, TOKEN_USER, token).map_err(|e| format!("не удалось сохранить вход: {e}"))?;
        } else {
            write_private(&self.legacy, token)?;
        }
        remove_if_present(&self.logout_marker()).map_err(|_| "не удалось сохранить состояние входа".into())
    }

    fn clear(&self) -> Result<(), &'static str> {
        // Always attempt both removals. Never log opaque backend errors or the credential.
        let key = !OS_STORE || crate::secrets::delete(&self.service, TOKEN_USER).is_ok();
        let file = remove_if_present(&self.legacy).is_ok();
        match (key, file) {
            (true, true) => Ok(()),
            (false, true) => Err("из системного хранилища"),
            (true, false) => Err("из файла входа"),
            (false, false) => Err("из системного хранилища и файла входа"),
        }
    }

    fn clear_or_mark(&self) -> Result<(), &'static str> {
        if let Err(source) = self.clear() {
            eprintln!("Не удалось удалить токен устройства {source}.");
            write_private(&self.logout_marker(), "signed-out").map_err(|_| {
                "Сеанс завершён, но сохранить выход не удалось. При перезапуске возможен повторный вход. Проверь доступ к папке приложения и повтори выход."
            })?;
        } else if remove_if_present(&self.logout_marker()).is_err() {
            eprintln!("Не удалось убрать отметку о выходе из аккаунта.");
        }
        Ok(())
    }

    fn clear_and_report(&self) {
        if let Err(message) = self.clear_or_mark() {
            eprintln!("{message}");
        }
    }
}

/// Startup and logout have infallible callers. Show a fixed, secret-free warning without
/// blocking the event loop or delaying shutdown of the relay connections.
pub(crate) fn report_storage_error(message: &'static str) {
    eprintln!("{message}");
    #[cfg(not(test))]
    tauri::async_runtime::spawn(async move {
        rfd::AsyncMessageDialog::new()
            .set_title("Antidex")
            .set_description(message)
            .show().await;
    });
}

fn remove_if_present(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// A secret in a file (systems without a credential store): readable by its owner only.
fn write_private(path: &std::path::Path, text: &str) -> Result<(), String> {
    let dir = path.parent().ok_or("нет папки для файла входа")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // NamedTempFile is created 0600 on Unix and replaces the old file in one rename
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut file, text.as_bytes()).map_err(|e| e.to_string())?;
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    file.persist(path).map_err(|e| e.error.to_string())?;
    Ok(())
}

// A single worker handles both the wall-clock timer and asynchronous denials.
#[derive(Default)]
struct Subscription {
    state: Mutex<Expiry>,
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct Expiry {
    // None means no known deadline. Zero means confirmed inactive.
    until: Option<u64>,
    handled: bool,
    cleaning: bool,
    rev: u64,
}

impl Subscription {
    fn revision(&self) -> u64 {
        self.state.lock().unwrap().rev
    }

    fn update(&self, until: Option<u64>) {
        let mut state = self.state.lock().unwrap();
        if state.until != until {
            state.until = until;
            state.handled = false;
            state.rev = state.rev.wrapping_add(1);
            self.changed.notify_one();
        }
    }

    fn payment_required_at(&self, expected_rev: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.rev != expected_rev {
            return false;
        }
        if state.until != Some(0) {
            state.until = Some(0);
            state.handled = false;
            state.rev = state.rev.wrapping_add(1);
            self.changed.notify_one();
        }
        true
    }

    fn claim(&self, now: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.handled || state.cleaning || !state.until.is_some_and(|end| end <= now) {
            return false;
        }
        state.until = Some(0);
        state.handled = true;
        state.cleaning = true;
        true
    }

    async fn wait(&self) {
        loop {
            let deadline = {
                let state = self.state.lock().unwrap();
                state.until.filter(|_| !state.handled)
            };
            if let Some(end) = deadline {
                let remaining = end.saturating_sub(crate::now());
                if remaining == 0 { return; }
                // Recheck wall time after suspend and clock adjustments.
                tokio::select! {
                    _ = self.changed.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(remaining.min(30))) => {}
                }
            } else {
                self.changed.notified().await;
            }
        }
    }
}

pub struct Account {
    subscription: Subscription,
    me_lock: tokio::sync::Mutex<()>,
    store: TokenStore,
    session: Mutex<Session>,
    pending_login: Mutex<Option<(String, String)>>,
    http: reqwest::Client,
    shop_http: reqwest::Client,
    pub(crate) server: ServerConnection,
}

enum Session {
    SignedOut,
    Rejected,
    SignedIn {
        refresh: String,
        // Both monotonic Instant and wall-clock unix timestamp must be valid:
        // macOS mach_absolute_time and Windows Hibernate pause Instant during sleep.
        access: Option<(String, Instant, u64)>,
        // All callers missing a usable bearer share the same result, including errors.
        flight: Arc<tokio::sync::OnceCell<Result<String, NetworkIssue>>>,
        end: CancellationToken,
    },
}

impl Drop for Session {
    fn drop(&mut self) {
        // Also invalidate connections on device revocation and replacement login.
        if let Self::SignedIn { end, .. } = self {
            end.cancel();
        }
    }
}

struct ApiReply {
    status: StatusCode,
    body: Vec<u8>,
}

const API_ATTEMPT: Duration = Duration::from_secs(6);
const AUTH_BUDGET: Duration = Duration::from_secs(20);
const MAX_API_BYTES: usize = 8 << 20;
const MAX_AVATAR_BYTES: usize = 64 << 10;

fn account_issue(error: ResponseError) -> NetworkIssue {
    match error {
        ResponseError::Network(error) => NetworkIssue::from_account_request(error),
        ResponseError::TooLarge => NetworkIssue::AccountCheckFailed,
    }
}

// A cold catalog can spend 12 s on suppliers, followed by up to 20 s for an invoice.
// The regular API's 5 s idle read timeout would interrupt both, even with a longer
// RequestBuilder timeout. Keep the same transport restrictions on both clients.
const SHOP_CHECKOUT_TIMEOUT: Duration = Duration::from_secs(40);

fn account_http(timeout: Duration, read_timeout: Duration) -> reqwest::Client {
    // Disable idle keep-alive pooling so laptop sleep/wake or Wi-Fi changes never reuse a half-open socket.
    reqwest::Client::builder().timeout(timeout).connect_timeout(Duration::from_secs(5))
        .read_timeout(read_timeout).retry(reqwest::retry::never())
        .pool_max_idle_per_host(0).tcp_keepalive(Duration::from_secs(15))
        .no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("http client")
}

fn read_json(response: ApiReply) -> Result<serde_json::Value, NetworkIssue> {
    let status = response.status;
    if !status.is_success() {
        return Err(NetworkIssue::from_account_status(status));
    }
    let value: serde_json::Value = serde_json::from_slice(&response.body).map_err(|_| NetworkIssue::AccountCheckFailed)?;
    if value.get("ok") == Some(&serde_json::Value::Bool(false)) {
        return Err(NetworkIssue::AccountCheckFailed);
    }
    Ok(value)
}

fn action_json(response: ApiReply) -> Result<serde_json::Value, String> {
    let status = response.status;
    let value: serde_json::Value = serde_json::from_slice(&response.body).unwrap_or(serde_json::Value::Null);
    if !status.is_success() || value["ok"].as_bool() == Some(false) {
        return Err(value["error"].as_str().map_or_else(|| format!("сервер ответил {}", status.as_u16()), str::to_owned));
    }
    Ok(value)
}

fn response_link(value: &serde_json::Value) -> Result<String, String> {
    let url = value["url"].as_str().and_then(|url| reqwest::Url::parse(url).ok())
        .filter(|url| url.scheme() == "https" && url.host_str().is_some() && url.username().is_empty() && url.password().is_none())
        .ok_or("сервер не дал ссылку HTTPS")?;
    Ok(url.to_string())
}

enum ShopRequest {
    Catalog,
    Orders,
    Checkout(serde_json::Value),
}

impl ShopRequest {
    fn no_reply(&self, timeout: bool) -> String {
        match self {
            Self::Checkout(_) => "Не удалось получить ответ об оплате. Перед повтором проверь «Мои покупки».".into(),
            _ if timeout => "Магазин не ответил вовремя. Попробуй позже.".into(),
            _ => "Не удалось подключиться к магазину. Проверь соединение.".into(),
        }
    }

    fn decode(&self, response: ApiReply) -> Result<serde_json::Value, String> {
        let status = response.status;
        // Older servers have no shop routes. They can still show the offline partner list.
        if status == StatusCode::NOT_FOUND && matches!(self, Self::Catalog) {
            return Ok(serde_json::json!({"configured": false, "categories": [], "products": [], "methods": []}));
        }
        let mut value: serde_json::Value = serde_json::from_slice(&response.body).unwrap_or_default();
        if !status.is_success() || value["ok"].as_bool() == Some(false) {
            // Never forward arbitrary provider errors, HTML or request URLs to the webview.
            let reason = value["error"].as_str().unwrap_or_default();
            let message = match (status.as_u16(), reason) {
                (401, _) => "Сессия устарела. Войди через Telegram заново.",
                (403, "consent_required") => "Перед оплатой нужно принять условия сервиса в Telegram-боте.",
                (403, _) => "Для этого аккаунта доступ к магазину закрыт.",
                (404, _) => "Эта версия сервера не поддерживает магазин (404).",
                (400, "bad product") => "Товар не найден. Обнови каталог.",
                (400, "bad qty") => "Проверь количество товара.",
                (409, _) => "Товара не хватает в наличии. Обнови каталог.",
                (429, _) => "Слишком много запросов. Попробуй позже.",
                (503, "payments unavailable") => "Оплата временно недоступна (503). Попробуй позже.",
                (503, _) => "Магазин временно недоступен (503). Попробуй позже.",
                (502 | 504, _) if matches!(self, Self::Checkout(_)) => return Err(self.no_reply(false)),
                (502 | 504, _) => "Магазин временно недоступен. Попробуй позже.",
                _ if status.is_success() => "Магазин не подтвердил операцию.",
                _ => return Err(format!("Ошибка магазина ({}). Попробуй позже.", status.as_u16())),
            };
            return Err(message.into());
        }
        match self {
            Self::Catalog => {
                if !value["configured"].is_boolean() || !value["products"].is_array() || !value["categories"].is_array() {
                    return Err("Не удалось прочитать каталог магазина.".into());
                }
            }
            Self::Orders => {
                let orders = value.get_mut("orders").and_then(serde_json::Value::as_array_mut)
                    .ok_or("Не удалось прочитать список покупок.")?;
                for order in orders {
                    if !order.is_object() {
                        return Err("Не удалось прочитать заказ.".into());
                    }
                    // A broken payment link must not hide an already delivered order.
                    if order.get("url").is_some_and(|url| !url.is_null()) {
                        let url = if order["status"] == "PENDING" { response_link(order).unwrap_or_default() } else { String::new() };
                        order["url"] = url.into();
                    }
                }
            }
            Self::Checkout(_) => {
                // lib.rs opens this URL immediately via the system opener.
                let url = response_link(&value).map_err(|_| "Магазин не вернул безопасную ссылку на оплату. Проверь «Мои покупки».")?;
                if !value["price_rub"].as_u64().is_some_and(|price| price > 0) {
                    return Err("В счёте нет суммы. Проверь «Мои покупки».".into());
                }
                value["url"] = url.into();
            }
        }
        Ok(value)
    }
}

fn require_ok(value: &serde_json::Value) -> Result<(), String> {
    if value["ok"].as_bool() == Some(true) {
        Ok(())
    } else {
        Err("сервер не подтвердил операцию".into())
    }
}

impl Account {
    pub fn new(root: &std::path::Path, identifier: &str) -> Self {
        let service = if identifier.is_empty() { TOKEN_SERVICE } else { identifier };
        let store = TokenStore { service: service.to_string(), legacy: root.join("device.token") };
        let session = store.load().map_or(Session::SignedOut, |refresh| Session::SignedIn {
            refresh, access: None, flight: Default::default(), end: CancellationToken::new(),
        });
        let http = account_http(API_ATTEMPT, Duration::from_secs(5));
        let shop_http = account_http(SHOP_CHECKOUT_TIMEOUT, SHOP_CHECKOUT_TIMEOUT);
        let server = ServerConnection::new(root, &base());
        Account { subscription: Default::default(), me_lock: Default::default(), store, session: Mutex::new(session), pending_login: Mutex::new(None), http, shop_http, server }
    }

    pub(crate) fn subscription_revision(&self) -> u64 {
        self.subscription.revision()
    }

    #[cfg(test)]
    pub(crate) fn payment_required(&self, session: Option<&CancellationToken>) {
        let _login = self.session.lock().unwrap();
        if session.is_some_and(|end| !end.is_cancelled()) {
            self.subscription.update(Some(0));
        }
    }

    /// Apply HTTP 402 only when no newer subscription update (e.g. a renewal `/me`)
    /// superseded `start_rev` while this request was in flight (#212).
    pub(crate) fn payment_required_at(&self, session: Option<&CancellationToken>, start_rev: u64) -> bool {
        let _login = self.session.lock().unwrap();
        if session.is_some_and(|end| !end.is_cancelled()) {
            return self.subscription.payment_required_at(start_rev);
        }
        false
    }

    pub(crate) fn subscription_blocked(&self) -> bool {
        let state = self.subscription.state.lock().unwrap();
        state.cleaning || state.until.is_some_and(|end| end <= crate::now())
    }

    pub(crate) async fn watch_subscription(&self, app: &crate::App, handle: &tauri::AppHandle) {
        loop {
            self.subscription.wait().await;
            app.expire_subscription(Some(handle)).await;
        }
    }

    pub(crate) fn begin_expiry(&self) -> bool {
        self.subscription.claim(crate::now())
    }

    pub(crate) fn finish_expiry(&self) {
        self.subscription.state.lock().unwrap().cleaning = false;
    }

    pub fn logged_in(&self) -> bool {
        matches!(*self.session.lock().unwrap(), Session::SignedIn { .. })
    }

    pub(crate) fn session_end(&self) -> Option<CancellationToken> {
        match &*self.session.lock().unwrap() {
            Session::SignedIn { end, .. } => Some(end.child_token()),
            _ => None,
        }
    }

    pub fn logout(&self) {
        if let Err(message) = self.try_logout() {
            report_storage_error(message);
        }
    }

    fn try_logout(&self) -> Result<(), &'static str> {
        *self.pending_login.lock().unwrap() = None;
        let mut session = self.session.lock().unwrap();
        *session = Session::SignedOut;
        self.subscription.update(None);
        self.store.clear_or_mark()
    }

    async fn send_retry(
        &self, kind: RequestKind, method: Method, path: &str,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<ApiReply, ResponseError> {
        let session = self.session_end();
        let order = self.server.order();
        let shop = path.starts_with("shop/");
        // Mirrors may be upgraded at different times. Only look elsewhere for a
        // missing shop read when another base exists. A checkout is always a write.
        let try_newer_mirror = shop && matches!(kind, RequestKind::Read) && order.len() > 1;
        let classify = |result: &Result<ApiReply, ResponseError>| match result {
            Err(ResponseError::Network(error)) => Some(http_failure(error)),
            Err(ResponseError::TooLarge) => Some(Failure::Permanent),
            Ok(r) if try_newer_mirror && r.status == StatusCode::NOT_FOUND => Some(Failure::Unavailable),
            Ok(r) if matches!(r.status.as_u16(), 502..=504) => Some(Failure::Unavailable),
            Ok(r) if !r.status.is_success() => Some(Failure::Permanent),
            Ok(_) => None,
        };
        let client = if shop { &self.shop_http } else { &self.http };
        let limit = if path == "avatar" { MAX_AVATAR_BYTES } else { MAX_API_BYTES };
        let run_once = |base: String| {
            let session = session.clone();
            let sub_rev = self.subscription.revision();
            let request = configure(client.request(method.clone(), format!("{base}/api/{path}")));
            async move {
                let response = request.send().await?;
                let status = response.status();
                if status == StatusCode::PAYMENT_REQUIRED && matches!(path, "me" | "assign" | "token" | "team/invite" | "team/revoke") {
                    self.payment_required_at(session.as_ref(), sub_rev);
                }
                // Include body reads in the attempt: a connection can drop after the response headers.
                let body = bounded_body(response, limit).await?;
                Ok(ApiReply { status, body })
            }
        };
        self.server.retry(order, if shop { 2 } else { 3 }, kind, run_once, classify).await
    }

    // These POSTs are safe to retry. Bound the full exchange, including backoff and body reads.
    async fn auth_request(&self, path: &str, body: serde_json::Value) -> Result<ApiReply, NetworkIssue> {
        let request = self.send_retry(RequestKind::Read, Method::POST, path, |r| r.json(&body));
        tokio::time::timeout(AUTH_BUDGET, request).await.map_err(|_| {
            self.server.protection.invalidate();
            NetworkIssue::GatewayUnavailable
        })?.map_err(account_issue)
    }

    async fn json(
        &self, method: Method, path: &str, configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<serde_json::Value, String> {
        let r = self.send_retry(RequestKind::Write, method, path, configure).await
            .map_err(|e| format!("сервер недоступен: {e}"))?;
        action_json(r)
    }

    /// Start login: returns (code, bot link). The user confirms in Telegram, then `poll` gets the token.
    pub async fn login_start(&self, device: &str) -> Result<(String, String), String> {
        let r = self.auth_request("login/start", serde_json::json!({"device": device, "secret_poll": true}))
            .await.map_err(|issue| issue.to_string())?;
        let v = action_json(r)?;
        let code = v["code"].as_str().filter(|s| !s.is_empty()).ok_or("нет кода входа в ответе")?;
        let secret = v["secret"].as_str().filter(|s| !s.is_empty()).ok_or("сервер не подготовил вход")?;
        *self.pending_login.lock().unwrap() = Some((code.to_string(), secret.to_string()));
        Ok((code.to_string(), v["bot_url"].as_str().unwrap_or("").to_string()))
    }

    /// true when logged in, false while still waiting for the bot.
    pub async fn login_poll(&self, code: &str) -> Result<bool, String> {
        let secret = self.pending_login.lock().unwrap().as_ref()
            .filter(|(pending, _)| pending == code).map(|(_, secret)| secret.clone()).ok_or("вход устарел")?;
        let reply = self.auth_request("login/poll", serde_json::json!({"code": code, "secret": secret}))
            .await.map_err(|issue| issue.to_string())?;
        let v = action_json(reply)?;
        if v.get("pending").and_then(|p| p.as_bool()) == Some(true) {
            return Ok(false);
        }
        let refresh = v["refresh"].as_str().ok_or("нет токена в ответе")?.to_string();
        let mut pending = self.pending_login.lock().unwrap();
        if !matches!(pending.as_ref(), Some((current, _)) if current == code) {
            return Ok(false);
        }
        let mut session = self.session.lock().unwrap();
        self.store.save(&refresh)?;
        self.subscription.update(None);
        *session = Session::SignedIn { refresh, access: None, flight: Default::default(), end: CancellationToken::new() };
        *pending = None;
        Ok(true)
    }

    /// Clear a cached access token rejected with HTTP 401 (e.g. after laptop sleep/wake).
    pub fn invalidate_access(&self, rejected: &str) {
        let mut session = self.session.lock().unwrap();
        if let Session::SignedIn { access, .. } = &mut *session {
            if access.as_ref().is_some_and(|(tok, _, _)| tok == rejected) {
                *access = None;
            }
        }
    }

    /// A valid access token (renewed a minute before it expires).
    pub async fn access(&self) -> Result<String, String> {
        self.access_checked(None).await.map_err(|issue| issue.to_string())
    }

    async fn access_checked(&self, expected_refresh: Option<&str>) -> Result<String, NetworkIssue> {
        let (refresh, flight, end) = {
            let mut session = self.session.lock().unwrap();
            match &mut *session {
                Session::SignedOut => return Err(NetworkIssue::NotSignedIn),
                Session::Rejected => return Err(NetworkIssue::SessionRejected),
                Session::SignedIn { refresh, access, flight, end } => {
                    if expected_refresh.is_some_and(|expected| expected != refresh) {
                        return Err(NetworkIssue::SessionRejected);
                    }
                    if let Some((token, expires, expires_unix)) = access {
                        if Instant::now() + Duration::from_secs(60) < *expires
                            && crate::now().saturating_add(60) < *expires_unix
                        {
                            return Ok(token.clone());
                        }
                    }
                    // A completed flight is stale here (expiry, rejected bearer or failed refresh).
                    if flight.initialized() {
                        *flight = Default::default();
                    }
                    (refresh.clone(), flight.clone(), end.clone())
                }
            }
        };
        tokio::select! {
            biased;
            _ = end.cancelled() => Err(NetworkIssue::SessionRejected),
            result = flight.get_or_init(|| self.mint_access(&refresh, &end)) => {
                if end.is_cancelled() { Err(NetworkIssue::SessionRejected) } else { result.clone() }
            }
        }
    }

    async fn mint_access(&self, refresh: &str, end: &CancellationToken) -> Result<String, NetworkIssue> {
        let r = self.auth_request("token", serde_json::json!({"refresh": refresh})).await?;
        if r.status == StatusCode::UNAUTHORIZED {
            let mut session = self.session.lock().unwrap();
            // Keep the reason for diagnostics after clearing a revoked device token.
            if !end.is_cancelled() {
                *session = Session::Rejected;
                self.subscription.update(None);
                self.store.clear_and_report();
            }
            return Err(NetworkIssue::SessionRejected);
        }
        let v = read_json(r)?;
        let t = v["access"].as_str().filter(|t| !t.is_empty()).ok_or(NetworkIssue::AccountCheckFailed)?.to_string();
        let ttl = v["expires_in"].as_u64().unwrap_or(900);
        let mut session = self.session.lock().unwrap();
        let Session::SignedIn { refresh: current, access, .. } = &mut *session else {
            return Err(NetworkIssue::SessionRejected);
        };
        if end.is_cancelled() || current != refresh {
            return Err(NetworkIssue::SessionRejected);
        }
        let expiry = Instant::now().checked_add(Duration::from_secs(ttl)).ok_or(NetworkIssue::AccountCheckFailed)?;
        let expiry_unix = crate::now().saturating_add(ttl);
        *access = Some((t.clone(), expiry, expiry_unix));
        Ok(t)
    }

    pub async fn me(&self) -> Result<Me, NetworkIssue> {
        tokio::time::timeout(Duration::from_secs(24), self.fetch_me()).await.map_err(|_| {
            self.server.protection.invalidate();
            NetworkIssue::GatewayUnavailable
        })?
    }

    async fn fetch_me(&self) -> Result<Me, NetworkIssue> {
        let _request = self.me_lock.lock().await;
        for attempt in 0..2 {
            let session = self.session_end();
            let start_rev = self.subscription.revision();
            let a = self.access_checked(None).await?;
            let mut r = self.send_retry(RequestKind::Read, Method::GET, "me", |r| r.bearer_auth(&a)).await
                .map_err(account_issue)?;
            if r.status == StatusCode::UNAUTHORIZED {
                // Token may have expired during sleep/clock skew: mint a fresh one and retry once.
                self.invalidate_access(&a);
                let fresh = self.access_checked(None).await?;
                r = self.send_retry(RequestKind::Read, Method::GET, "me", |r| r.bearer_auth(&fresh)).await
                    .map_err(account_issue)?;
            }
            let value = read_json(r)?;
            let mut me = parse_me(&value)?;
            let conflicted = {
                let _login = self.session.lock().unwrap();
                if !session.is_some_and(|end| !end.is_cancelled()) {
                    return Err(NetworkIssue::SessionRejected);
                }
                // If HTTP 402 or another state change happened while this /me was in flight,
                // refetch once before applying so a stale active /me cannot unblock (#212).
                if self.subscription.revision() != start_rev && attempt == 0 {
                    true
                } else {
                    if me.until > 0 && me.until as u64 <= crate::now() { me.active = false; }
                    self.subscription.update(if me.active {
                        (me.until > 0).then_some(me.until as u64)
                    } else { Some(0) });
                    false
                }
            };
            if conflicted {
                continue;
            }
            if let Some(mirrors) = value["mirrors"].as_array() {
                self.server.learn_mirrors(mirrors.iter().filter_map(serde_json::Value::as_str));
            }
            return Ok(me);
        }
        Err(NetworkIssue::AccountCheckFailed)
    }

    pub async fn plans(&self) -> Result<Option<Vec<PlanOffer>>, String> {
        let access = self.access().await?;
        let response = self.send_retry(RequestKind::Read, Method::GET, "plans", |r| r.bearer_auth(&access)).await
            .map_err(|e| format!("сервер недоступен: {e}"))?;
        if response.status == StatusCode::NOT_FOUND {
            return Ok(None); // Older servers only offer payment in the bot.
        }
        serde_json::from_value(action_json(response)?).map(Some)
            .map_err(|_| "не удалось прочитать список тарифов".into())
    }

    async fn post(
        &self, path: &str, configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<serde_json::Value, String> {
        let access = self.access().await?;
        self.json(Method::POST, path, |r| configure(r.bearer_auth(&access))).await
    }

    pub async fn pay(&self, plan: &str, proxies: Option<u64>, country: Option<&str>) -> Result<String, String> {
        response_link(&self.post("pay", |r| r.json(&PayRequest { plan, proxies, country })).await?)
    }

    async fn shop_request(&self, request: ShopRequest) -> Result<serde_json::Value, String> {
        let (path, kind, method, attempt_timeout, budget) = match &request {
            ShopRequest::Catalog => ("shop/catalog", RequestKind::Read, Method::GET, Duration::from_secs(18), 45),
            ShopRequest::Orders => ("shop/orders", RequestKind::Read, Method::GET, Duration::from_secs(8), 25),
            ShopRequest::Checkout(_) => ("shop/checkout", RequestKind::Write, Method::POST, SHOP_CHECKOUT_TIMEOUT, 60),
        };
        // Pin both the retry and the returned purchases to the initiating login. An
        // account switch while a request is in flight must never redirect an invoice.
        let refresh = match &*self.session.lock().unwrap() {
            Session::SignedIn { refresh, .. } => refresh.clone(),
            Session::SignedOut => return Err(NetworkIssue::NotSignedIn.to_string()),
            Session::Rejected => return Err(NetworkIssue::SessionRejected.to_string()),
        };
        let run = async {
            let mut retried = false;
            loop {
                let bearer = self.access_checked(Some(&refresh)).await.map_err(|issue| issue.to_string())?;
                let reply = self.send_retry(kind, method.clone(), path, |r| {
                    let r = r.bearer_auth(&bearer).timeout(attempt_timeout);
                    match &request {
                        ShopRequest::Checkout(body) => r.json(body),
                        _ => r,
                    }
                }).await.map_err(|err| request.no_reply(matches!(err, ResponseError::Network(e) if e.is_timeout())))?;
                let unauthorized = reply.status == StatusCode::UNAUTHORIZED;
                {
                    let mut session = self.session.lock().unwrap();
                    match &mut *session {
                        Session::SignedIn { refresh: current, access, .. } if *current == refresh => {
                            // A concurrent request may already have renewed this token.
                            if unauthorized && access.as_ref().is_some_and(|(token, _, _)| token == &bearer) {
                                *access = None;
                            }
                        }
                        _ => return Err(NetworkIssue::SessionRejected.to_string()),
                    }
                }
                // /shop/checkout checks auth before creating the invoice. Only an
                // explicit 401 can trigger a second POST after a completed request.
                if !unauthorized || retried {
                    return request.decode(reply);
                }
                retried = true;
            }
        };
        tokio::time::timeout(Duration::from_secs(budget), run).await.map_err(|_| request.no_reply(true))?
    }

    pub async fn shop_catalog(&self) -> Result<serde_json::Value, String> {
        self.shop_request(ShopRequest::Catalog).await
    }

    pub async fn shop_checkout(&self, uid: &str, qty: u64, method: Option<u64>) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({ "uid": uid, "qty": qty, "method": method });
        self.shop_request(ShopRequest::Checkout(body)).await
    }

    pub async fn shop_orders(&self) -> Result<serde_json::Value, String> {
        self.shop_request(ShopRequest::Orders).await
    }

    pub async fn team_invite(&self, proxy_id: i64) -> Result<String, String> {
        response_link(&self.post("team/invite", |r| r.json(&InviteRequest { proxy_id })).await?)
    }

    pub async fn team_revoke(&self, tg_id: i64) -> Result<(), String> {
        require_ok(&self.post("team/revoke", |r| r.json(&RevokeRequest { tg_id })).await?)
    }

    pub async fn mobile_qr_create(&self) -> Result<MobileQr, String> {
        // Never retry a completed write except on an explicit bearer rejection.
        // Keep both the retry and the one-time pairing secret bound to this login.
        let (refresh, session) = match &*self.session.lock().unwrap() {
            Session::SignedIn { refresh, end, .. } => (refresh.clone(), end.clone()),
            Session::SignedOut => return Err(NetworkIssue::NotSignedIn.to_string()),
            Session::Rejected => return Err(NetworkIssue::SessionRejected.to_string()),
        };
        let request = || async {
            let bearer = self.access_checked(Some(&refresh)).await.map_err(|issue| issue.to_string())?;
            let reply = self.send_retry(RequestKind::Write, Method::POST, "mobile/qr", |r| r.bearer_auth(&bearer))
                .await.map_err(|_| "Не удалось запросить QR-код у сервера Antidex.")?;
            if session.is_cancelled() {
                return Err(NetworkIssue::SessionRejected.to_string());
            }
            Ok((bearer, reply))
        };
        let (bearer, mut reply) = request().await?;
        if reply.status == StatusCode::UNAUTHORIZED {
            self.invalidate_access(&bearer);
            reply = request().await?.1;
        }
        if reply.status == StatusCode::NOT_FOUND {
            return Err("Сервер ещё не обновлён для входа по QR.".into());
        }
        let value = action_json(reply)?;
        require_ok(&value)?;
        const INVALID: &str = "Сервер вернул некорректный QR-код.";
        let mut qr: MobileQr = serde_json::from_value(value).map_err(|_| INVALID)?;
        if qr.code.is_empty() || qr.expires_in == 0 || !qr.uri.starts_with(&format!("antidex://pair?code={}&host=", qr.code)) {
            return Err(INVALID.into());
        }
        qr.qr_svg = qrcode::QrCode::new(qr.uri.as_bytes()).map_err(|_| INVALID)?
            .render::<qrcode::render::svg::Color>().build();
        Ok(qr)
    }

    pub async fn logout_others(&self) -> Result<(), String> {
        require_ok(&self.post("devices/logout_others", |r| r).await?)
    }

    /// The Telegram photo: (content type, bytes), only a small JPEG or PNG; None when the server has none.
    pub async fn avatar(&self) -> Result<Option<(&'static str, Vec<u8>)>, String> {
        let a = self.access().await?;
        let r = self.send_retry(RequestKind::Read, Method::GET, "avatar", |r| r.bearer_auth(&a)).await
            .map_err(|e| format!("сервер недоступен: {e}"))?;
        if r.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !r.status.is_success() {
            return Err(format!("сервер ответил {}", r.status.as_u16()));
        }
        Ok(avatar_kind(&r.body).map(|kind| (kind, r.body)))
    }

    pub async fn assign(&self, country: &str) -> Result<(), String> {
        self.post("assign", |r| r.json(&serde_json::json!({"country": country}))).await?;
        Ok(())
    }
}

fn parse_me(v: &serde_json::Value) -> Result<Me, NetworkIssue> {
    let active = v["subscription"]["active"].as_bool().ok_or(NetworkIssue::AccountCheckFailed)?;
    let countries = v["countries"].as_array().map(|l| {
        l.iter().map(|c| Country { country: c["country"].as_str().unwrap_or("").into(), free: c["free"].as_i64().unwrap_or(0) }).collect()
    }).unwrap_or_default();
    let proxy: Option<AssignedProxy> = serde_json::from_value(v["proxy"].clone()).ok();
    Ok(Me {
        tg_id: v["tg_id"].as_i64().unwrap_or(0),
        active,
        until: v["subscription"]["until"].as_i64().unwrap_or(0),
        country: v["assignment"]["country"].as_str().map(str::to_owned)
            .or_else(|| proxy.as_ref()?.country.clone()),
        exit_ip: v["assignment"]["exit_ip"].as_str().map(str::to_owned)
            .or_else(|| proxy.as_ref()?.exit_ip.clone()),
        countries,
        traffic_30d_gb: v["traffic_30d_gb"].as_f64().unwrap_or(0.0),
        traffic_limit_gb: v["traffic_limit_gb"].as_f64().unwrap_or(0.0),
        subscribe_url: v["subscribe_url"].as_str().unwrap_or("").to_string(),
        name: v["name"].as_str().unwrap_or("").chars().take(64).collect(),
        username: v["username"].as_str().unwrap_or("").chars().take(64).collect(),
        avatar: v["avatar"].as_i64().unwrap_or(0),
        plan: serde_json::from_value(v["plan"].clone()).ok(),
        proxy,
        app_proxies: serde_json::from_value::<Vec<AppProxyGrant>>(v["app_proxies"].clone())
            .unwrap_or_default()
            .into_iter()
            .filter(|g| is_valid_app_key(&g.app_key))
            .collect(),
        team: serde_json::from_value(v["team"].clone()).ok(),
        team_proxies: v["team_proxies"].as_u64().filter(|&n| n > 0),
        devices: v["devices"].as_u64(),
        waitlist: serde_json::from_value(v["waitlist"].clone()).ok(),
    })
}

/// JPEG or PNG by their first bytes; anything else is not shown.
fn avatar_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::{json, to_value};

    #[test]
    fn legacy_me_still_maps_the_subscription_and_assignment() {
        let me = parse_me(&json!({
            "subscription": {"active": true, "until": 1_798_700_000},
            "assignment": {"country": "DE", "exit_ip": "203.0.113.24"}
        })).unwrap();
        assert!(me.active);
        assert_eq!(me.until, 1_798_700_000);
        assert_eq!(me.country.as_deref(), Some("DE"));
        assert_eq!(me.exit_ip.as_deref(), Some("203.0.113.24"));
        assert!(me.plan.is_none() && me.proxy.is_none() && me.team.is_none() && me.devices.is_none());
        assert!(parse_me(&json!({"subscription": {"active": false}})).unwrap().country.is_none());
        assert!(parse_me(&json!({})).is_err());
    }

    #[test]
    fn account_status_serializes_every_exit_for_the_current_edition() {
        let ips = ["203.0.113.1", "2001:db8::2", "203.0.113.3", "2001:db8::4"];
        let me = parse_me(&json!({
            "subscription": {"active": true},
            "assignment": {"exit_ip": ips[0]},
            "proxy": {"exit_ip": ips[1]},
            "team": {"role": "owner", "proxies": [{"exit_ip": ips[2]}, {"exit_ip": ips[3]}, {}]}
        })).unwrap();
        let status = crate::AccountState { logged_in: true, me: Some(me), error: None, server: String::new() };
        let wire = to_value(&status).unwrap();
        let ui = &wire["me"];
        let team = &ui["team"]["proxies"];
        for (ip, actual) in ips.into_iter().zip([&ui["exit_ip"], &ui["proxy"]["exit_ip"], &team[0]["exit_ip"], &team[1]["exit_ip"]]) {
            if crate::is_admin() {
                assert_eq!(actual, ip);
            } else {
                assert_eq!(actual, &crate::geo::masked_ip(ip));
                assert!(!wire.to_string().contains(ip));
            }
        }
        assert_eq!(team[2].get("exit_ip"), Some(&serde_json::Value::Null));
        assert_eq!(status.me.unwrap().exit_ip.as_deref(), Some(ips[0]));
    }

    #[test]
    fn me_maps_optional_plan_proxy_team_and_devices_to_ipc() {
        let plan = json!({"id": "team", "name": "Team", "active": true, "until": 1_798_700_000,
            "grace": false, "trial_available": false, "price_rub": 1990, "days": 30});
        let mut proxy = json!({"country": "UA", "exit_ip": "203.0.113.24", "kind": "team", "max_people": 4});
        let mut team = json!({"role": "owner", "proxies": [{"id": 7, "country": "UA", "exit_ip": "203.0.113.24",
            "capacity": 4, "seats": [{"tg_id": 1, "name": "Ivan", "username": "ivan", "you": true},
                                     {"tg_id": 2, "name": "Oleg", "username": null, "you": null}, null, null]}]});
        let waitlist = json!({"country": "UA", "since": 1_798_000_000});
        let mut wire = json!({"subscription": {"active": true}, "plan": plan, "proxy": proxy, "team": team,
                              "devices": 2, "waitlist": waitlist});
        wire["proxy"]["host"] = json!("internal.example");
        wire["team"]["proxies"][0]["host"] = json!("internal.example");
        let ui = to_value(parse_me(&wire).unwrap()).unwrap();
        if !crate::is_admin() {
            proxy["exit_ip"] = json!(crate::geo::masked_ip("203.0.113.24"));
            team["proxies"][0]["exit_ip"] = proxy["exit_ip"].clone();
        }
        assert_eq!(ui["plan"], plan);
        assert_eq!(ui["proxy"], proxy);
        assert_eq!(ui["team"], team);
        assert_eq!(ui["devices"], 2);
        assert_eq!(ui["waitlist"], waitlist);
        assert_eq!(ui["country"], "UA");
        assert_eq!(ui["exit_ip"], proxy["exit_ip"]);

        wire["plan"] = json!(null);
        wire["team"] = json!({"role": "member", "owner": {"name": "Ivan", "username": "ivan"}});
        let ui = to_value(parse_me(&wire).unwrap()).unwrap();
        assert!(ui["plan"].is_null());
        assert_eq!(ui["team"], wire["team"]);
    }

    #[test]
    fn match_app_proxy_handles_known_ids_exe_and_mac_bundles() {
        let wire = json!({
            "subscription": {"active": true},
            "app_proxies": [
                {"app_key": "chatgpt", "app_label": "ChatGPT", "proxy_id": 42, "country": "US", "exit_ip": "198.51.100.20"},
                {"app_key": "steam", "app_label": "Steam", "proxy_id": 51, "country": "AM", "exit_ip": "198.51.100.30"},
                {"app_key": "../../evil", "app_label": "Evil", "proxy_id": 99, "country": "US", "exit_ip": "198.51.100.99"}
            ]
        });
        let me = parse_me(&wire).unwrap();
        assert_eq!(me.app_proxies.len(), 2);
        assert!(!is_valid_app_key("../../evil"));
        assert!(is_valid_app_key("chatgpt"));
        assert_eq!(me.match_app_proxy("chatgpt", "ChatGPT для Windows", None).unwrap().country, "US");
        assert_eq!(
            me.match_app_proxy("app:1", "Steam", Some(std::path::Path::new(r"C:\Program Files (x86)\Steam\steam.exe"))).unwrap().country,
            "AM"
        );
        assert_eq!(
            me.match_app_proxy("gui-chatgpt", "ChatGPT", Some(std::path::Path::new("/Applications/ChatGPT.app"))).unwrap().country,
            "US"
        );
        assert!(me.match_app_proxy("cursor", "Cursor", Some(std::path::Path::new(r"C:\Cursor\Cursor.exe"))).is_none());
    }

    #[test]
    fn plan_offers_and_account_actions_use_the_contract_fields() {
        let offers = json!([
            {"id": "start", "name": "Start", "price_rub": 249, "days": 14,
             "once": true, "available": false, "desc": "Trial"},
            {"id": "team", "name": "Team", "price_rub": 1990, "days": 30,
             "once": false, "available": true, "desc": "Team",
             "countries": [{"country": "DE", "free": 1, "instant": true}]}
        ]);
        let parsed: Vec<PlanOffer> = serde_json::from_value(offers.clone()).unwrap();
        assert_eq!(to_value(parsed).unwrap(), offers);
        assert_eq!(to_value(PayRequest { plan: "team", proxies: Some(2), country: Some("DE") }).unwrap(),
                   json!({"plan": "team", "proxies": 2, "country": "DE"}));
        assert_eq!(to_value(PayRequest { plan: "team", proxies: None, country: None }).unwrap(),
                   json!({"plan": "team"}));
        assert_eq!(to_value(InviteRequest { proxy_id: 7 }).unwrap(), json!({"proxy_id": 7}));
        assert_eq!(to_value(RevokeRequest { tg_id: 2 }).unwrap(), json!({"tg_id": 2}));
        let link = "https://t.me/test_bot?start=team_demo";
        assert_eq!(response_link(&json!({"url": link})).unwrap(), link);
        assert!(response_link(&json!({"url": "file:///temp/demo"})).is_err());
        assert!(response_link(&json!({})).is_err());
        assert!(require_ok(&json!({"ok": true})).is_ok());
        assert!(require_ok(&json!({"ok": false})).is_err());
        assert!(require_ok(&json!({})).is_err());
    }

    #[test]
    fn avatar_only_jpeg_or_png() {
        assert_eq!(super::avatar_kind(b"\xff\xd8\xff\xe0rest"), Some("image/jpeg"));
        assert_eq!(super::avatar_kind(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(super::avatar_kind(b"<svg onload=x>"), None);
        assert_eq!(super::avatar_kind(b""), None);
    }

    #[derive(Debug, PartialEq)]
    struct Received {
        request: String,
        auth: String,
        body: serde_json::Value,
    }

    type Requests = std::sync::Arc<Mutex<Vec<Received>>>;

    fn serve_replies(replies: Vec<(u16, &'static [u8])>, drop_first: bool) -> (std::net::SocketAddr, Requests) {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Requests::default();
        let received = seen.clone();
        std::thread::spawn(move || {
            for (n, (status, body)) in replies.into_iter().enumerate() {
                let (mut s, _) = l.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&s);
                let mut length = 0;
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut auth = String::new();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap();
                        } else if name.eq_ignore_ascii_case("authorization") {
                            auth = value.trim().to_string();
                        }
                    }
                    line.clear();
                }
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes).unwrap();
                received.lock().unwrap().push(Received {
                    request: request.trim().to_string(), auth, body: serde_json::from_slice(&bytes).unwrap_or_default(),
                });
                let _ = write!(s, "HTTP/1.1 {status} Test\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                let _ = s.write_all(if drop_first && n == 0 { b"{" } else { body });
            }
        });
        (addr, seen)
    }

    fn drop_first_then_answer(body: &'static [u8]) -> (std::net::SocketAddr, Requests) {
        serve_replies(vec![(200, body); 2], true)
    }

    fn test_http(addr: std::net::SocketAddr) -> Account {
        Account {
            subscription: Default::default(), me_lock: Default::default(),
            http: account_http(API_ATTEMPT, Duration::from_secs(5)),
            shop_http: account_http(SHOP_CHECKOUT_TIMEOUT, SHOP_CHECKOUT_TIMEOUT),
            server: ServerConnection::new(std::path::Path::new(""), &format!("http://{addr}")),
            session: Mutex::new(Session::SignedOut),
            pending_login: Mutex::new(None),
            store: TokenStore { service: String::new(), legacy: PathBuf::new() },
        }
    }

    pub(crate) fn signed_in(addr: std::net::SocketAddr) -> Account {
        let account = test_http(addr);
        *account.session.lock().unwrap() = Session::SignedIn {
            refresh: "device".into(), access: Some(("old".into(), Instant::now() + Duration::from_secs(900), crate::now() + 900)),
            flight: Default::default(), end: CancellationToken::new(),
        };
        account
    }

    #[tokio::test]
    async fn inactive_and_payment_required_cut_off_once_without_logging_out() {
        let (addr, _) = serve_replies(vec![
            (200, br#"{"subscription":{"active":false}}"#),
            (402, br#"{"error":"inactive"}"#),
            (200, br#"{"subscription":{"active":true,"until":4102444800},"plan":{"active":false}}"#),
        ], false);
        let account = signed_in(addr);
        let login = account.session_end().unwrap();
        assert!(!account.me().await.unwrap().active);
        assert!(account.begin_expiry());
        account.finish_expiry();
        assert!(account.assign("DE").await.is_err());
        assert!(!account.begin_expiry());
        assert!(account.subscription_blocked());
        assert!(account.logged_in() && !login.is_cancelled());
        assert_eq!(account.access_checked(Some("device")).await.unwrap(), "old");
        assert!(account.me().await.unwrap().active);
        assert!(!account.subscription_blocked());
    }

    #[tokio::test]
    async fn renewal_replaces_a_pending_timer_and_invalidates_a_queued_cutoff() {
        let subscription = Subscription::default();
        let now = crate::now();
        subscription.update(Some(now + 60));
        let mut timer = std::pin::pin!(subscription.wait());
        assert!(futures_util::poll!(&mut timer).is_pending());
        subscription.update(Some(now + 3600));
        assert!(futures_util::poll!(&mut timer).is_pending());
        assert!(!subscription.claim(now + 60));
        subscription.update(Some(now - 1));
        timer.await;
        subscription.update(Some(now + 7200));
        assert!(!subscription.claim(now));
        assert!(subscription.claim(now + 7200));
    }

    #[tokio::test]
    async fn assign_402_alone_triggers_cutoff() {
        let (addr, _) = serve_replies(vec![(402, b"{}")], false);
        let account = signed_in(addr);
        assert!(account.assign("DE").await.is_err());
        assert!(account.begin_expiry());
        assert!(account.logged_in());
    }

    #[tokio::test]
    async fn mobile_pairing_refreshes_once_and_renders_the_server_uri() {
        let body = br#"{"ok":true,"code":"test-code","expires_in":300,"uri":"antidex://pair?code=test-code&host=https://api.example/anon"}"#;
        let (addr, seen) = serve_replies(vec![(401, b"{}"), (200, br#"{"access":"new","expires_in":900}"#), (200, body)], false);
        let account = signed_in(addr);
        let result = account.mobile_qr_create().await.unwrap();
        assert_eq!(result.code, "test-code");
        assert_eq!(result.expires_in, 300);
        assert!(result.qr_svg.contains("<svg") && result.qr_svg.contains("<path"));
        assert_eq!(result.qr_svg, qrcode::QrCode::new(&result.uri).unwrap().render::<qrcode::render::svg::Color>().build());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].request, "POST /api/mobile/qr HTTP/1.1");
        assert_eq!(seen[0].auth, "Bearer old");
        assert_eq!(seen[1].request, "POST /api/token HTTP/1.1");
        assert_eq!(seen[2].request, seen[0].request);
        assert_eq!(seen[2].auth, "Bearer new");
    }

    #[tokio::test]
    async fn mobile_pairing_reports_legacy_server_without_retrying() {
        let (addr, seen) = serve_replies(vec![(404, b"Not found")], false);
        assert_eq!(signed_in(addr).mobile_qr_create().await.err().unwrap(), "Сервер ещё не обновлён для входа по QR.");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn revoked_device_cancels_the_gateway_session() {
        let (addr, _) = serve_replies(vec![(401, b"{}")], false);
        let account = signed_in(addr);
        if let Session::SignedIn { access, .. } = &mut *account.session.lock().unwrap() {
            *access = None;
        }
        let first = account.session_end().unwrap();
        let second = account.session_end().unwrap();
        assert!(account.access().await.is_err());
        assert!(first.is_cancelled() && second.is_cancelled() && !account.logged_in());
    }

    #[tokio::test]
    async fn shop_renews_a_rejected_bearer_once_and_preserves_the_request() {
        const MINT: &[u8] = br#"{"access":"new","expires_in":900}"#;
        const INVOICE: &[u8] = br#"{"id":"demo","url":"https://pay.example.org/1","price_rub":12}"#;
        const CATALOG: &[u8] = br#"{"configured":true,"categories":[],"products":[]}"#;
        for (request, response) in [
            ("GET /api/shop/catalog HTTP/1.1", CATALOG),
            ("GET /api/shop/orders HTTP/1.1", br#"{"orders":[]}"#.as_slice()),
            ("POST /api/shop/checkout HTTP/1.1", INVOICE),
        ] {
            let (addr, seen) = serve_replies(vec![(401, b"{}"), (200, MINT), (200, response)], false);
            let account = signed_in(addr);
            if request.contains("catalog") {
                assert_eq!(account.shop_catalog().await.unwrap()["configured"], true);
            } else if request.contains("orders") {
                assert_eq!(account.shop_orders().await.unwrap()["orders"], json!([]));
            } else {
                assert_eq!(account.shop_checkout("example:item", 2, Some(3)).await.unwrap()["price_rub"], 12);
            }
            assert_eq!(account.access().await.unwrap(), "new");
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 3);
            assert_eq!(seen[0].request, request);
            assert_eq!(seen[0].auth, "Bearer old");
            assert_eq!(seen[1], Received {
                request: "POST /api/token HTTP/1.1".into(), auth: String::new(), body: json!({"refresh":"device"}),
            });
            assert_eq!(seen[2].request, request);
            assert_eq!(seen[2].auth, "Bearer new");
            assert_eq!(seen[0].body, seen[2].body);
            if request.starts_with("POST") {
                assert_eq!(seen[2].body, json!({"uid":"example:item","qty":2,"method":3}));
            }
        }
    }

    #[tokio::test]
    async fn shop_repeated_401_does_not_loop_or_clear_the_device_login() {
        let (addr, seen) = serve_replies(vec![(401, b"{}"), (200, br#"{"access":"new"}"#), (401, b"{}")], false);
        let account = signed_in(addr);
        assert!(account.shop_orders().await.unwrap_err().contains("Telegram"));
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert!(matches!(&*account.session.lock().unwrap(), Session::SignedIn { access: None, .. }));
        assert_eq!(account.access_checked(Some("other-device")).await, Err(NetworkIssue::SessionRejected));
    }

    #[tokio::test]
    async fn shop_reads_recover_but_an_uncertain_invoice_is_never_replayed() {
        let (addr, seen) = serve_replies(vec![(503, b"{}"), (200, br#"{"orders":[]}"#)], false);
        assert!(signed_in(addr).shop_orders().await.is_ok());
        assert_eq!(seen.lock().unwrap().len(), 2);
        let (addr, seen) = serve_replies(vec![(503, br#"{"error":"payments unavailable"}"#), (200, b"{}")], false);
        assert!(signed_in(addr).shop_checkout("test:a", 1, None).await.unwrap_err().contains("503"));
        assert_eq!(seen.lock().unwrap().len(), 1);
        let (addr, seen) = drop_first_then_answer(br#"{"url":"https://pay.example.org/1","price_rub":12}"#);
        assert!(signed_in(addr).shop_checkout("test:a", 1, None).await.unwrap_err().contains("Мои покупки"));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn shop_distinguishes_an_old_server_from_bad_payloads_and_filters_payment_links() {
        let reply = |status, body: &str| ApiReply { status, body: body.as_bytes().to_vec() };
        let catalog = ShopRequest::Catalog.decode(reply(StatusCode::NOT_FOUND, "missing")).unwrap();
        assert_eq!(catalog, json!({"configured":false,"categories":[],"products":[],"methods":[]}));
        let checkout = ShopRequest::Checkout(json!({}));
        for action in [&ShopRequest::Orders, &checkout] {
            assert!(action.decode(reply(StatusCode::NOT_FOUND, "")).unwrap_err().contains("404"));
        }
        for action in [&ShopRequest::Catalog, &ShopRequest::Orders, &checkout] {
            for body in ["<html>error</html>", "null", "[]", "{}", r#"{"ok":false,"error":"private"}"#] {
                assert!(!action.decode(reply(StatusCode::OK, body)).unwrap_err().contains("private"));
            }
        }
        for url in ["file:///tmp/bad", "http://example.org", "https://u:p@example.org/"] {
            assert!(checkout.decode(reply(StatusCode::OK, &json!({"url":url,"price_rub":12}).to_string())).is_err());
        }
        let orders = json!({"orders":[
            {"status":"PENDING","url":"file:///tmp/bad"},
            {"status":"PENDING","url":"https://pay.example.org/1"},
            {"status":"FULFILLED","url":"https://pay.example.org/2","delivery_text":"demo"}
        ]});
        let safe = ShopRequest::Orders.decode(reply(StatusCode::OK, &orders.to_string())).unwrap();
        assert_eq!(safe["orders"][0]["url"], "");
        assert_eq!(safe["orders"][1]["url"], "https://pay.example.org/1");
        assert_eq!(safe["orders"][2]["url"], "");
        assert_eq!(safe["orders"][2]["delivery_text"], "demo");
    }

    #[tokio::test]
    async fn read_requests_survive_a_dropped_connection_writes_do_not_repeat() {
        let (addr, seen) = drop_first_then_answer(b"{\"ok\":true}");
        let r = test_http(addr).send_retry(RequestKind::Read, Method::GET, "me", |r| r).await.expect("read retried");
        assert_eq!(r.body.as_slice(), b"{\"ok\":true}");
        assert_eq!(seen.lock().unwrap().len(), 2);
        // a POST that may have reached the server is not sent twice
        let (addr, seen) = drop_first_then_answer(b"{\"ok\":true}");
        assert!(test_http(addr).send_retry(RequestKind::Write, Method::POST, "login/start", |r| r.body("{}")).await.is_err());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    pub(crate) fn needs_refresh(addr: std::net::SocketAddr) -> Account {
        let account = signed_in(addr);
        if let Session::SignedIn { access, .. } = &mut *account.session.lock().unwrap() {
            *access = None;
        }
        account
    }

    #[tokio::test]
    async fn concurrent_access_shares_both_failure_and_success_then_uses_cache() {
        let (addr, seen) = serve_replies(vec![
            (400, b"{}"), (200, br#"{"access":"new","expires_in":900}"#),
        ], false);
        let account = needs_refresh(addr);
        let burst = || futures_util::future::join_all((0..24).map(|_| account.access_checked(None)));
        let failed = burst().await;
        assert!(failed.iter().all(|r| *r == Err(NetworkIssue::AccountCheckFailed)));
        assert_eq!(seen.lock().unwrap().len(), 1);
        let refreshed = burst().await;
        assert!(refreshed.iter().all(|r| r.as_deref() == Ok("new")));
        assert_eq!(account.access().await.unwrap(), "new");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|r| r.request == "POST /api/token HTTP/1.1"));
    }

    #[tokio::test]
    async fn replacement_login_cancels_waiters_for_the_old_refresh() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = needs_refresh(listener.local_addr().unwrap());
        let mut first = std::pin::pin!(account.access_checked(None));
        let mut second = std::pin::pin!(account.access_checked(None));
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut second).is_pending());
        *account.session.lock().unwrap() = Session::SignedIn {
            refresh: "replacement".into(), access: Some(("replacement-token".into(), Instant::now() + Duration::from_secs(900), crate::now() + 900)),
            flight: Default::default(), end: CancellationToken::new(),
        };
        assert_eq!(first.await, Err(NetworkIssue::SessionRejected));
        assert_eq!(second.await, Err(NetworkIssue::SessionRejected));
        assert_eq!(account.access().await.unwrap(), "replacement-token");
    }

    #[tokio::test(start_paused = true)]
    async fn me_timeout_during_retry_invalidates_protection() {
        use crate::protection::{Status, Verdict};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = signed_in(listener.local_addr().unwrap());
        let protection = &account.server.protection;
        let revision = protection.revision();
        protection.set_verdict(Verdict::Protected, Some(revision));

        let mut request = std::pin::pin!(account.me());
        assert!(futures_util::poll!(&mut request).is_pending());
        // Let the first attempt time out, then cross the overall deadline during backoff.
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(futures_util::poll!(&mut request).is_pending());
        assert!(protection.status() == Status::Reconnecting);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(request.await, Err(NetworkIssue::GatewayUnavailable)));
        assert!(protection.status() == Status::Disconnected);
        protection.set_verdict(Verdict::Protected, Some(revision));
        assert!(protection.status() == Status::Disconnected);
    }

    #[tokio::test(start_paused = true)]
    async fn login_and_token_share_a_bounded_retry_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = needs_refresh(listener.local_addr().unwrap());
        let started = tokio::time::Instant::now();
        let (login, token) = tokio::join!(account.login_start("test"), account.access_checked(None));
        assert!(login.is_err());
        assert_eq!(token, Err(NetworkIssue::GatewayUnavailable));
        assert!(started.elapsed() <= AUTH_BUDGET + Duration::from_millis(10));
        assert!(account.logged_in());
    }

    #[tokio::test]
    async fn minting_an_access_token_survives_a_dropped_response() {
        let (addr, seen) = drop_first_then_answer(br#"{"access":"test-access","expires_in":900}"#);
        let mut account = test_http(addr);
        account.session = Mutex::new(Session::SignedIn {
            refresh: "test-refresh".into(), access: None, flight: Default::default(), end: CancellationToken::new(),
        });
        assert_eq!(account.access().await.unwrap(), "test-access");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn login_start_survives_a_dropped_connection() {
        let (addr, seen) = drop_first_then_answer(br#"{"code":"ABC123","secret":"sec-1","bot_url":"https://t.me/test"}"#);
        let (code, url) = test_http(addr).login_start("test-pc").await.expect("login_start retried");
        assert_eq!(code, "ABC123");
        assert_eq!(url, "https://t.me/test");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refused_connections_are_retried_then_reported() {
        // Nothing listens on port 1 (a just-freed random port could be taken by a parallel test).
        let account = test_http(([127, 0, 0, 1], 1).into());
        let t = std::time::Instant::now();
        let e = account.send_retry(RequestKind::Write, Method::POST, "login/start", |r| r.body("{}")).await.err().unwrap();
        assert!(matches!(e, ResponseError::Network(error) if error.is_connect()));
        assert!(t.elapsed() >= Duration::from_millis(1500), "two pauses before giving up: {:?}", t.elapsed());
    }

    use super::*;

    /// A store with its own entry name and scratch folder (the test build's credential store is in memory, see
    /// secrets.rs): tests never touch the real login. Dropping it clears both, also when an assertion fails.
    struct Scratch {
        store: TokenStore,
        dir: PathBuf,
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = self.store.clear();
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn scratch() -> Scratch {
        let id = uuid::Uuid::new_v4();
        let dir = std::env::temp_dir().join(format!("anon-client-test-{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch { store: TokenStore { service: format!("app.anonclient.test.{id}"), legacy: dir.join("device.token") }, dir }
    }

    #[test]
    fn failed_logout_cleanup_is_reported_and_blocks_stale_tokens_on_restart() {
        let scratch = scratch();
        let store = &scratch.store;
        let mut account = signed_in(([127, 0, 0, 1], 1).into());
        account.store = TokenStore { service: store.service.clone(), legacy: store.legacy.clone() };
        let end = account.session_end().unwrap();
        std::fs::create_dir(&store.legacy).unwrap(); // remove_file must fail, even as administrator.
        assert!(store.clear().is_err());
        account.try_logout().unwrap();
        assert!(end.is_cancelled() && !account.logged_in());
        assert!(store.logout_marker().is_file());
        std::fs::remove_dir(&store.legacy).unwrap();
        std::fs::write(&store.legacy, b"stale").unwrap();
        assert_eq!(store.load(), None);
        assert!(!store.legacy.exists());
        store.clear().unwrap(); // an already absent token is fine
        store.save("fresh").unwrap();
        assert_eq!(store.load().as_deref(), Some("fresh"));
    }

    #[test]
    fn logout_reports_double_failure_and_still_cancels_the_session() {
        let scratch = scratch();
        let store = &scratch.store;
        let mut account = signed_in(([127, 0, 0, 1], 1).into());
        account.store = TokenStore { service: store.service.clone(), legacy: store.legacy.clone() };
        *account.pending_login.lock().unwrap() = Some(("code".into(), "fixture".into()));
        let end = account.session_end().unwrap();
        // Directories force both remove_file and the atomic marker replacement to fail.
        std::fs::create_dir(&store.legacy).unwrap();
        std::fs::create_dir(store.logout_marker()).unwrap();
        let message = account.try_logout().unwrap_err();
        assert!(message.contains("повторный вход"));
        assert!(end.is_cancelled() && !account.logged_in());
        assert!(account.pending_login.lock().unwrap().is_none());
        std::fs::remove_dir(store.logout_marker()).unwrap();
        account.try_logout().unwrap();
        assert!(store.logout_marker().is_file());
        std::fs::remove_dir(&store.legacy).unwrap();
        account.try_logout().unwrap();
        assert!(!store.logout_marker().exists() && store.load().is_none());
        store.save("fresh").unwrap();
        assert_eq!(store.load().as_deref(), Some("fresh"));
    }

    #[tokio::test]
    async fn oversized_chunked_avatar_fails_without_retrying() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = signed_in(listener.local_addr().unwrap());
        let server = async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            socket.read(&mut request).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n").await.unwrap();
            socket.write_all(&vec![0; MAX_AVATAR_BYTES]).await.unwrap();
            socket.write_all(b"\r\n1\r\nx\r\n0\r\n\r\n").await.unwrap();
        };
        let (reply, ()) = tokio::join!(account.avatar(), server);
        assert!(reply.unwrap_err().contains("слишком большой"));
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn token_write_read_delete() {
        let scratch = scratch();
        let s = &scratch.store;
        assert_eq!(s.load(), None);
        s.save("tok-1").unwrap();
        // a new store with the same name sees it: the token is in the credential store, not in this object
        let again = TokenStore { service: s.service.clone(), legacy: s.legacy.clone() };
        assert_eq!(again.load().as_deref(), Some("tok-1"));
        assert!(!s.legacy.exists(), "no token file on disk");
        s.save("tok-2").unwrap(); // a new login replaces the old token
        assert_eq!(again.load().as_deref(), Some("tok-2"));
        s.clear().unwrap();
        assert_eq!(again.load(), None, "logout removes it from the store");
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn failed_store_read_never_restores_a_stale_token() {
        let scratch = scratch();
        let s = &scratch.store;
        s.save("current").unwrap();
        std::fs::write(&s.legacy, "stale").unwrap();

        assert_eq!(s.load_from_store(Err("temporarily unavailable".into())), None);
        assert_eq!(s.load_from_store(Ok(Some(" ".into()))), None);
        assert_eq!(s.read_legacy().as_deref(), Some("stale"));
        assert_eq!(s.load().as_deref(), Some("current"));
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn old_file_moves_into_store() {
        let scratch = scratch();
        let s = &scratch.store;
        std::fs::write(&s.legacy, "old-token\n").unwrap();
        assert_eq!(s.load().as_deref(), Some("old-token"), "the login survives the update");
        assert!(!s.legacy.exists(), "the old file is deleted after the move");
        assert_eq!(crate::secrets::get(&s.service, TOKEN_USER).unwrap().as_deref(), Some("old-token"));
    }

    #[test]
    fn stale_402_cannot_clobber_newer_subscription_revision() {
        let account = signed_in(([127, 0, 0, 1], 1).into());
        let session = account.session_end();
        let future = crate::now().saturating_add(3600);
        let stale_rev = account.subscription_revision();
        // Renewal arrives first and advances the revision.
        account.subscription.update(Some(future));
        assert!(!account.subscription_blocked());
        // Late HTTP 402 captured at stale_rev must NOT lock out the renewed subscription (#212).
        assert!(!account.payment_required_at(session.as_ref(), stale_rev));
        assert!(!account.subscription_blocked());
        // A fresh HTTP 402 at the current revision DOES lock out immediately.
        let current_rev = account.subscription_revision();
        assert!(account.payment_required_at(session.as_ref(), current_rev));
        assert!(account.subscription_blocked());
    }
}

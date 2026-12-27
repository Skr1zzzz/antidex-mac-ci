//! Interactive Cockpit OAuth. Only Cockpit's current request can be opened. The
//! browser owns the sign-in form and consent. BiDi returns status names only.

use crate::{browser, geo::Geo, loopback, loopback::peer_pid, process, R};
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager as _};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout, timeout_at, Instant};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

const EVENT_STATUS: &str = "cockpit-login:status";
const MAX_WAIT: Duration = Duration::from_secs(30 * 60);
// The webview recovers a lost terminal event after 35 s. Leave room for browser cleanup.
const CONFIRM_WAIT: Duration = Duration::from_secs(30);
const UNCONFIRMED: &str = "За 30 секунд Cockpit Tools не подтвердил вход. Проверь результат в Cockpit Tools.";
const CANCELLED: &str = "Вход отменён.";
const TIMED_OUT: &str = "Время входа истекло. Создайте новый запрос в Cockpit Tools.";
const INVALID: &str = "Нужна действующая ссылка входа в Codex из Cockpit Tools.";
const PENDING_READ_ERROR: &str = "Не удалось прочитать файл запроса входа Cockpit Tools.";
const PENDING_PARSE_ERROR: &str = "Не удалось разобрать файл запроса входа Cockpit Tools.";
const REPLACED: &str = "Запрос входа изменился. Откройте новый запрос в Cockpit Tools.";
const CONSUMED: &str = "Этот запрос уже использован. Создайте новый запрос в Cockpit Tools.";
const DESKTOP: &str = "Запустите Cockpit Tools через Antidex с выбранным профилем прокси.";
const CALLBACK_ERROR: &str = "Не удалось подтвердить ответ OpenAI для этого запроса Cockpit Tools.";
const CLI_ERROR: &str = "Не удалось проверить список аккаунтов Cockpit Tools.";
const CLOSED: &str = "Соединение с браузером потеряно.";
const PROTOCOL: &str = "Браузер вернул неожиданный ответ.";
const UNTRUSTED: &str = "Вкладка входа закрыта или перешла на неподтверждённый адрес.";
const NO_TAB: &str = "Camoufox не смог открыть изолированную вкладку для входа.";
const SESSIONS: &str = "cockpit-login-sessions";
const CLIPBOARD_TTL: Duration = Duration::from_secs(30);
const SHUTDOWN_CLIPBOARD_ATTEMPTS: usize = 35;
const SHUTDOWN_CLIPBOARD_BACKOFF: Duration = Duration::from_millis(10);
const SHUTDOWN_CLIPBOARD_MAX_STEP: Duration = Duration::from_millis(100);
const CANCEL_CLIPBOARD_RETRY: Duration = Duration::from_millis(50);

#[derive(Default, Serialize)]
pub(crate) struct PendingOAuth {
    available: bool,
    login_id: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Clone, Serialize)]
struct LoginStatusEvent<'a> {
    session_id: u64,
    email: &'a str,
    stage: &'a str,
    message: &'a str,
}

struct Status<'a> {
    handle: &'a AppHandle,
    session_id: u64,
    email: &'a str,
}

impl Status<'_> {
    fn emit(&self, stage: &str, message: &str) {
        let _ = self.handle.emit_to(
            "main",
            EVENT_STATUS,
            LoginStatusEvent {
                session_id: self.session_id,
                email: self.email,
                stage,
                message,
            },
        );
    }
}

// Never put these in a status event, the browser script or the session directory.
#[derive(Default)]
pub(crate) struct Credentials {
    password: Zeroizing<Option<String>>,
    totp_secret: Zeroizing<Option<String>>,
}

impl Credentials {
    pub(crate) fn new(password: Option<String>, totp_secret: Option<String>) -> Self {
        Self {
            password: Zeroizing::new(password),
            totp_secret: Zeroizing::new(totp_secret),
        }
    }

    fn offer(
        &self,
        stage: Stage,
        email: &str,
        generate: impl FnOnce(&str) -> Option<(String, u64)>,
        copy: impl FnOnce(&str) -> bool,
    ) -> Assistance {
        let code;
        let (value, hint) = match stage {
            Stage::Email => (email, "Логин скопирован — нажми Ctrl+V в браузере."),
            Stage::Password => {
                let Some(password) = self.password.as_deref().filter(|s| !s.is_empty()) else {
                    return Assistance::Manual;
                };
                (password, "Пароль скопирован — нажми Ctrl+V в браузере.")
            }
            Stage::Totp => {
                let Some((digits, remaining)) = self.totp_secret.as_deref().and_then(generate) else {
                    return Assistance::Manual;
                };
                code = Zeroizing::new(digits);
                if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                    return Assistance::Manual;
                }
                if remaining < 5 {
                    return Assistance::WaitUntil(Instant::now() + Duration::from_secs(remaining));
                }
                (code.as_str(), "Код 2FA скопирован — нажми Ctrl+V в браузере.")
            }
            _ => return Assistance::Manual,
        };
        if copy(value) {
            Assistance::Copied(hint)
        } else {
            Assistance::Manual
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Assistance {
    Manual,
    Copied(&'static str),
    WaitUntil(Instant),
}

// Each pending prompt owns a distinct generation, even on a return to the same stage.
// The main-thread callback must never keep that generation alive.
fn copy_if_current(generation: &Weak<()>, copy: impl FnOnce() -> bool) -> bool {
    generation.upgrade().is_some() && copy()
}

// One reservation covers the network check, process startup, browser and cleanup.
// Cancelling signals the owner. It never frees a slot or kills a possibly reused PID.
#[derive(Default)]
pub(crate) struct Manager {
    active: Mutex<Option<Active>>,
    clipboard: Arc<Clipboard>,
}

static GLOBAL_MANAGER: OnceLock<Mutex<Option<Weak<Manager>>>> = OnceLock::new();

fn global_manager() -> &'static Mutex<Option<Weak<Manager>>> {
    GLOBAL_MANAGER.get_or_init(|| Mutex::new(None))
}

pub(crate) fn register_global(manager: &Arc<Manager>) {
    *global_manager().lock().unwrap() = Some(Arc::downgrade(manager));
}

pub(crate) fn shutdown_global() {
    let manager = global_manager().lock().unwrap().as_ref().and_then(Weak::upgrade);
    if let Some(manager) = manager {
        manager.shutdown();
    }
}

struct Active {
    id: u64,
    profile: String,
    cancel: watch::Sender<bool>,
    cancellable: bool,
    delivering: bool,
    credentials: Credentials,
}

pub(crate) struct Reservation {
    manager: Arc<Manager>,
    id: u64,
    cancel: watch::Receiver<bool>,
    deadline: Instant,
}

impl Manager {
    #[cfg(test)]
    pub(crate) fn reserve(self: &Arc<Self>, profile: &str) -> R<Reservation> {
        self.reserve_with_credentials(profile, Credentials::default())
    }

    pub(crate) fn reserve_with_credentials(
        self: &Arc<Self>,
        profile: &str,
        credentials: Credentials,
    ) -> R<Reservation> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut active = self.active.lock().unwrap();
        if active.is_some() {
            return Err("Вход в Cockpit Tools уже выполняется.".into());
        }
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let (tx, cancel) = watch::channel(false);
        *active = Some(Active {
            id,
            profile: profile.to_owned(),
            cancel: tx,
            cancellable: true,
            delivering: false,
            credentials,
        });
        Ok(Reservation {
            manager: self.clone(),
            id,
            cancel,
            deadline: Instant::now() + MAX_WAIT,
        })
    }

    pub(crate) fn cancel(&self, session_id: Option<u64>, profile: Option<&str>) -> bool {
        let mut active = self.active.lock().unwrap();
        let Some(job) = active.as_mut() else { return false };
        if !job.cancellable || session_id.is_some_and(|id| id != job.id) || profile.is_some_and(|id| id != job.profile)
        {
            return false;
        }
        let first = !job.cancel.send_replace(true);
        job.credentials = Credentials::default();
        let id = job.id;
        drop(active);
        self.clipboard.clear_soon(Some(id), None);
        first
    }

    pub(crate) fn shutdown(&self) {
        // The browser may still hold the clipboard during shutdown.
        // Keep the process alive for a short bounded retry window.
        let mut active = self.active.lock().unwrap();
        if let Some(job) = active.as_mut() {
            job.cancel.send_replace(true);
            job.credentials = Credentials::default();
        }
        drop(active);
        self.clipboard.clear_with_backoff(None, None);
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active.lock().unwrap().is_some() || self.clipboard.owned.lock().unwrap().is_some()
    }

    fn assist_if_active(
        &self,
        id: u64,
        deadline: Instant,
        stage: Stage,
        email: &str,
        copy: impl FnOnce(&str) -> bool,
    ) -> R<Assistance> {
        let active = self.active.lock().unwrap();
        let job = active
            .as_ref()
            .filter(|job| job.id == id && job.cancellable && !job.delivering)
            .ok_or(CANCELLED)?;
        if *job.cancel.borrow() {
            return Err(CANCELLED.into());
        }
        if Instant::now() >= deadline {
            return Err(TIMED_OUT.into());
        }
        Ok(job
            .credentials
            .offer(stage, email, crate::shop_accounts::totp_now, copy))
    }
}

impl Reservation {
    // Publish and return the reserved ID before any preflight await. The worker
    // owns the reservation until it has cleaned up, including on early errors.
    pub(crate) fn start(
        self,
        handle: AppHandle,
        profile_id: String,
        email: String,
        manual: Option<String>,
        expected: Option<String>,
    ) -> u64 {
        let id = self.id;
        Status {
            handle: &handle,
            session_id: id,
            email: &email,
        }
        .emit("opening", "Проверяем подключение к Cockpit Tools…");
        tauri::async_runtime::spawn(async move {
            let status = Status {
                handle: &handle,
                session_id: id,
                email: &email,
            };
            let startup = self
                .during(async {
                    let app = handle.state::<crate::App>();
                    let _work = app.start_work()?;
                    let exe = browser::exe(&app.root).ok_or("Браузер Antidex ещё не установлен.")?;
                    let profile = crate::get(&app, &profile_id)?;
                    let (login, geo) =
                        Login::prepare(&app, &profile, &email, manual.as_deref(), expected.as_deref()).await?;
                    let list = app.list.lock().unwrap();
                    if !list.iter().any(|entry| entry.id == profile_id) {
                        return Err("Профиль удалён.".into());
                    }
                    let browser = login.launch(&self, &exe, &geo)?;
                    Ok((login, browser))
                })
                .await;
            let mut add = None;
            let terminal = match startup {
                Err(error) => self.settle(Err(error)),
                Ok((login, mut browser)) => {
                    let result = self.during(login.run(&self, &mut browser, &status)).await;
                    let terminal = self.settle(result.map(|member| {
                        add = member.map(|id| move || login.desktop.add_pool_member(id));
                    }));
                    let _ = tokio::task::spawn_blocking(move || drop(browser)).await;
                    terminal
                }
            };
            self.release();
            publish_login(terminal, add, |stage, message| status.emit(stage, message)).await;
        });
        id
    }

    fn check(&self) -> R<()> {
        if *self.cancel.borrow() {
            Err(CANCELLED.into())
        } else if Instant::now() >= self.deadline {
            Err(TIMED_OUT.into())
        } else {
            Ok(())
        }
    }

    async fn during<T>(&self, work: impl std::future::Future<Output = R<T>>) -> R<T> {
        let mut signal = self.cancel.clone();
        self.check()?;
        tokio::select! {
            biased;
            _ = signal.changed() => Err(CANCELLED.into()),
            result = timeout_at(self.deadline, work) => result.map_err(|_| TIMED_OUT)?,
        }
    }

    async fn assist(&self, status: &Status<'_>, stage: Stage) -> R<Assistance> {
        self.check()?;
        // EmptyClipboard may notify the owning HWND synchronously. Run the
        // write on its thread, serialized with cancellation and session release.
        let (send, receive) = tokio::sync::oneshot::channel();
        let current = Arc::new(());
        let generation = Arc::downgrade(&current);
        let manager = self.manager.clone();
        let (id, deadline) = (self.id, self.deadline);
        let handle = status.handle.clone();
        let email = status.email.to_owned();
        let dispatch = status.handle.run_on_main_thread(move || {
            if send.is_closed() {
                return;
            }
            let result = manager.assist_if_active(id, deadline, stage, &email, |text| {
                copy_if_current(&generation, || {
                    let Some(entry) = native_clipboard::write(&handle, id, text) else {
                        return false;
                    };
                    tauri::async_runtime::spawn(manager.clipboard.remember(entry));
                    true
                })
            });
            let _ = send.send(result);
        });
        if dispatch.is_err() {
            return Ok(Assistance::Manual);
        }
        let result = receive.await;
        drop(current);
        self.check()?;
        result.unwrap_or(Ok(Assistance::Manual))
    }

    // Serialize the last stop check with handing the GET to the verified
    // socket. Cancellation stops waiting but cannot undo a sent GET.
    fn begin_delivery(&self) -> R<()> {
        let mut slot = self.manager.active.lock().unwrap();
        let job = slot.as_mut().filter(|job| job.id == self.id).ok_or(CANCELLED)?;
        self.check()?;
        job.delivering = true;
        job.credentials = Credentials::default();
        drop(slot);
        self.manager.clipboard.clear_soon(Some(self.id), None);
        Ok(())
    }

    // Early failures also hold their slot through browser cleanup.
    fn settle(&self, outcome: R<()>) -> (&'static str, String) {
        let mut slot = self.manager.active.lock().unwrap();
        if let Some(job) = slot.as_mut().filter(|job| job.id == self.id) {
            job.cancellable = false;
            job.credentials = Credentials::default();
        }
        drop(slot);
        self.manager.clipboard.clear_soon(Some(self.id), None);
        match outcome {
            Ok(()) => ("done", "Вход в Cockpit подтверждён. Обновляем пул Native API…".into()),
            Err(_) if *self.cancel.borrow() => ("cancelled", CANCELLED.into()),
            Err(error) => ("error", error),
        }
    }

    // Serialize the last cancellation check and the synchronous spawn with stop().
    fn while_active<T>(&self, f: impl FnOnce() -> R<T>) -> R<T> {
        let slot = self.manager.active.lock().unwrap();
        if !slot.as_ref().is_some_and(|job| job.id == self.id) {
            return Err(CANCELLED.into());
        }
        self.check()?;
        f()
    }

    fn release(&self) -> bool {
        let mut slot = self.manager.active.lock().unwrap();
        if slot.as_ref().is_some_and(|job| job.id == self.id) {
            *slot = None;
        }
        drop(slot);
        self.manager.clipboard.clear_soon(Some(self.id), None);
        *self.cancel.borrow()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ClipboardEntry {
    session_id: u64,
    sequence: u32,
    window: usize,
}

// Timers retain only ownership metadata. An old timer must never clear a later
// copy, even when both were made during the same login.
struct Clipboard {
    owned: Mutex<Option<ClipboardEntry>>,
    clear_entry: fn(ClipboardEntry) -> bool,
}

impl Default for Clipboard {
    fn default() -> Self {
        Self {
            owned: Mutex::default(),
            clear_entry: native_clipboard::clear,
        }
    }
}

impl Clipboard {
    // Record synchronously under the session lock, before a stop can be accepted.
    fn remember(self: &Arc<Self>, entry: ClipboardEntry) -> impl std::future::Future<Output = ()> + Send + 'static {
        *self.owned.lock().unwrap() = Some(entry);
        let clipboard = Arc::downgrade(self);
        let expires = Instant::now() + CLIPBOARD_TTL;
        async move {
            tokio::time::sleep_until(expires).await;
            // A paste or clipboard reader can outlast the short native retries.
            // Stop retrying as soon as the session's entry has been superseded.
            while let Some(clipboard) = clipboard.upgrade() {
                if clipboard.clear(Some(entry.session_id), Some(entry.sequence)) {
                    break;
                }
                sleep(Duration::from_secs(1)).await;
            }
        }
    }

    // False means the clipboard was busy or its sequence could not be verified.
    fn clear(&self, session_id: Option<u64>, sequence: Option<u32>) -> bool {
        let Some(entry) = *self.owned.lock().unwrap() else {
            return true;
        };
        if session_id.is_some_and(|id| id != entry.session_id) || sequence.is_some_and(|seq| seq != entry.sequence) {
            return true;
        }
        // Do not hold an application lock while EmptyClipboard notifies the old owner.
        // Retain the record on a busy clipboard for another cleanup attempt.
        if !(self.clear_entry)(entry) {
            return false;
        }
        let mut owned = self.owned.lock().unwrap();
        if *owned == Some(entry) {
            *owned = None;
        }
        true
    }

    fn clear_soon(self: &Arc<Self>, session_id: Option<u64>, sequence: Option<u32>) -> bool {
        if self.clear(session_id, sequence) {
            return true;
        }
        // Retry promptly in the background when a concurrent paste or reader holds
        // the clipboard instead of waiting for the 30 s TTL timer (#112).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let clipboard = Arc::downgrade(self);
            handle.spawn(async move {
                while let Some(clipboard) = clipboard.upgrade() {
                    sleep(CANCEL_CLIPBOARD_RETRY).await;
                    if clipboard.clear(session_id, sequence) {
                        break;
                    }
                }
            });
        }
        false
    }

    fn clear_with_backoff(&self, session_id: Option<u64>, sequence: Option<u32>) -> bool {
        for attempt in 0..SHUTDOWN_CLIPBOARD_ATTEMPTS {
            if self.clear(session_id, sequence) {
                return true;
            }
            if attempt + 1 < SHUTDOWN_CLIPBOARD_ATTEMPTS {
                let multiplier = 1u32.checked_shl(attempt.min(4) as u32).unwrap_or(16);
                let step = SHUTDOWN_CLIPBOARD_BACKOFF
                    .saturating_mul(multiplier)
                    .min(SHUTDOWN_CLIPBOARD_MAX_STEP);
                std::thread::sleep(step);
            }
        }
        false
    }
}

// Both operations require an exclusive clipboard lock. A zero sequence is
// unavailable, never evidence of ownership.
#[cfg(any(windows, test))]
trait LockedClipboard {
    fn sequence(&self) -> u32;
    fn empty(&self) -> bool;
    fn protect(&self) -> bool;
    fn set_text(&self, text: &str) -> bool;

    fn write(&self, text: &str) -> Option<u32> {
        if text.is_empty() || text.contains('\0') || !self.empty() {
            return None;
        }
        if self.protect() && self.set_text(text) {
            let sequence = self.sequence();
            if sequence != 0 {
                return Some(sequence);
            }
        }
        // Roll back our partial write before releasing the same exclusive lock.
        self.empty();
        None
    }

    fn clear_if_current(&self, expected: u32) -> bool {
        let current = self.sequence();
        current != 0 && (current != expected || self.empty())
    }
}

#[cfg(windows)]
mod native_clipboard {
    use super::{ClipboardEntry, LockedClipboard};
    use std::ptr::{null, null_mut};
    use tauri::Manager as _;
    use windows_sys::w;
    use windows_sys::Win32::{
        Foundation::{GlobalFree, HWND},
        System::{
            DataExchange::{
                CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW,
                SetClipboardData,
            },
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
        UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, GetWindowThreadProcessId, HWND_MESSAGE},
    };
    use zeroize::{Zeroize, Zeroizing};

    fn is_app_window(hwnd: HWND) -> bool {
        let mut pid = 0;
        !hwnd.is_null() && unsafe { GetWindowThreadProcessId(hwnd, &mut pid) } != 0 && pid == std::process::id()
    }

    // On a last-window exit the main HWND can already be gone. A message-only
    // window gives cleanup a valid process-owned HWND on the calling thread.
    struct CleanupWindow(HWND);

    impl Drop for CleanupWindow {
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    struct Open;

    impl Open {
        fn acquire(hwnd: HWND) -> Option<Self> {
            // A saved HWND may have been destroyed and reused since the copy.
            (is_app_window(hwnd) && unsafe { OpenClipboard(hwnd) } != 0).then(|| Self)
        }

        fn set<T: Copy>(&self, format: u32, data: &[T]) -> bool {
            let size = std::mem::size_of_val(data);
            unsafe {
                let memory = GlobalAlloc(GMEM_MOVEABLE, size);
                if memory.is_null() {
                    return false;
                }
                let target = GlobalLock(memory).cast::<u8>();
                if !target.is_null() {
                    std::ptr::copy_nonoverlapping(data.as_ptr().cast::<u8>(), target, size);
                    GlobalUnlock(memory);
                    if !SetClipboardData(format, memory).is_null() {
                        // Win32 now owns the allocation.
                        return true;
                    }
                    let target = GlobalLock(memory).cast::<u8>();
                    if !target.is_null() {
                        std::slice::from_raw_parts_mut(target, size).zeroize();
                        GlobalUnlock(memory);
                    }
                }
                GlobalFree(memory);
                false
            }
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            unsafe { CloseClipboard() };
        }
    }

    impl LockedClipboard for Open {
        fn sequence(&self) -> u32 {
            unsafe { GetClipboardSequenceNumber() }
        }

        fn empty(&self) -> bool {
            unsafe { EmptyClipboard() != 0 }
        }

        fn protect(&self) -> bool {
            [
                (w!("ExcludeClipboardContentFromMonitorProcessing"), 1u32),
                (w!("CanIncludeInClipboardHistory"), 0),
                (w!("CanUploadToCloudClipboard"), 0),
            ]
            .into_iter()
            .all(|(name, value)| {
                let format = unsafe { RegisterClipboardFormatW(name) };
                format != 0 && self.set(format, &[value])
            })
        }

        fn set_text(&self, text: &str) -> bool {
            const CF_UNICODETEXT: u32 = 13;
            // UTF-8 byte count bounds the UTF-16 length, so no secret-bearing
            // allocation is ever left behind by a Vec reallocation.
            let mut wide = Zeroizing::new(Vec::with_capacity(text.len() + 1));
            wide.extend(text.encode_utf16());
            wide.push(0);
            self.set(CF_UNICODETEXT, &wide)
        }
    }

    pub(super) fn write(handle: &tauri::AppHandle, session_id: u64, text: &str) -> Option<ClipboardEntry> {
        let window = handle.get_webview_window("main")?.hwnd().ok()?.0 as usize;
        let sequence = Open::acquire(window as HWND)?.write(text)?;
        Some(ClipboardEntry {
            session_id,
            sequence,
            window,
        })
    }

    pub(super) fn clear(entry: ClipboardEntry) -> bool {
        let mut hwnd = entry.window as HWND;
        let _fallback;
        if !is_app_window(hwnd) {
            hwnd = unsafe {
                CreateWindowExW(
                    0,
                    w!("STATIC"),
                    null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    null_mut(),
                    null_mut(),
                    null(),
                )
            };
            if hwnd.is_null() {
                return false;
            }
            _fallback = CleanupWindow(hwnd);
        }
        // Clipboard readers transiently hold the lock, including during paste.
        for attempt in 0..5 {
            if attempt != 0 {
                let delay_ms = 5u64.saturating_mul(1u64 << (attempt - 1));
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            if let Some(lock) = Open::acquire(hwnd) {
                if lock.clear_if_current(entry.sequence) {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(not(windows))]
mod native_clipboard {
    use super::ClipboardEntry;

    pub(super) fn write(_: &tauri::AppHandle, _: u64, _: &str) -> Option<ClipboardEntry> {
        None
    }

    pub(super) fn clear(_: ClipboardEntry) -> bool {
        false
    }
}

#[derive(Deserialize)]
struct PendingFile {
    login_id: String,
    auth_url: String,
    port: u16,
    state: Option<String>,
    expires_at: Option<u64>,
    code: Option<String>,
    error: Option<Value>,
}

#[derive(PartialEq, Eq)]
struct Request {
    login_id: String,
    // Navigate only to Cockpit's validated entry point, even when the user
    // pasted the equivalent unwrapped authorization URL.
    url: String,
    authorize_url: Url,
    callback: Callback,
    expires_at: Option<u64>,
}

#[derive(PartialEq, Eq)]
struct Callback {
    address: String,
    port: u16,
    state: String,
}

// The public client identifier of the Codex desktop OAuth flow.
const CODEX_CLIENT: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

fn one(url: &Url, key: &str) -> Option<String> {
    let mut values = url.query_pairs().filter(|(k, _)| k == key);
    let value = values.next()?.1;
    (!value.trim().is_empty() && values.next().is_none()).then(|| value.into_owned())
}

fn clean_url(raw: &str) -> Option<Url> {
    if raw.len() > 16384 || !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    // Check the raw authority and path too. URL normalization discards empty
    // userinfo, dot segments, alternate IPv4 spellings and some delimiters.
    let prefix = raw.split('?').next()?;
    (url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && prefix == url.as_str().split('?').next()?)
    .then_some(url)
}

fn validate_oauth_url(raw: &str, port: u16) -> Option<(Url, Callback)> {
    let url = clean_url(raw)?;
    let authorize = if url.as_str().split('?').next()? == "https://chatgpt.com/codex/desktop-auth" {
        if url.query_pairs().any(|(k, v)| match k.as_ref() {
            "authorize_url" => false,
            "codex_streamlined_login" | "no_universal_links" => !matches!(v.as_ref(), "true" | "false" | "1" | "0"),
            _ => true,
        }) {
            return None;
        }
        clean_url(&one(&url, "authorize_url")?)?
    } else {
        url
    };
    if authorize.scheme() != "https"
        || authorize.port().is_some()
        || !matches!(
            (authorize.host_str()?, authorize.path()),
            ("auth.openai.com", "/oauth/authorize") | ("auth0.openai.com", "/authorize" | "/oauth/authorize")
        )
        || one(&authorize, "client_id")? != CODEX_CLIENT
        || one(&authorize, "response_type")? != "code"
        || one(&authorize, "code_challenge_method")? != "S256"
        || authorize
            .query_pairs()
            .any(|(k, _)| matches!(k.as_ref(), "error" | "code" | "request" | "request_uri"))
    {
        return None;
    }
    let challenge = one(&authorize, "code_challenge")?;
    if challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let state = one(&authorize, "state")?;
    let address = one(&authorize, "redirect_uri")?;
    if port == 0
        || !["localhost", "127.0.0.1"]
            .iter()
            .any(|host| address == format!("http://{host}:{port}/auth/callback"))
    {
        return None;
    }
    Some((authorize, Callback { address, port, state }))
}

impl Callback {
    fn code(&self, raw: &str) -> Option<String> {
        let url = clean_url(raw)?;
        if raw.split('?').next()? != self.address
            || url.port() != Some(self.port)
            || url.query_pairs().any(|(key, _)| key.eq_ignore_ascii_case("error"))
            || one(&url, "state")? != self.state
        {
            return None;
        }
        one(&url, "code")
    }

    fn accepts(&self, raw: &str) -> bool {
        self.code(raw).is_some()
    }
}

fn cockpit_dir() -> R<PathBuf> {
    Ok(crate::claude_cli::home_dir()
        .filter(|p| p.is_absolute())
        .ok_or(INVALID)?
        .join(".cockpit_tools"))
}

fn pending_path() -> R<PathBuf> {
    Ok(cockpit_dir()?.join("oauth_pending/codex_oauth_pending.json"))
}

fn read_small(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    Read::take(fs::File::open(path)?, 65537).read_to_string(&mut text)?;
    if text.len() > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

// The code is compared only in memory. A missing file, a nonempty code or an
// unrelated new account cannot individually serve as proof of this exchange.
fn snapshot(path: &Path) -> R<Option<(Request, Option<String>)>> {
    snapshot_with_backoff(path, std::thread::sleep)
}

fn snapshot_with_backoff(
    path: &Path,
    mut pause: impl FnMut(Duration),
) -> R<Option<(Request, Option<String>)>> {
    // Cockpit rewrites this small file in place. Retry a sharing violation or
    // incomplete JSON only, never a different transaction or invalid OAuth data.
    let mut retries = [15, 30, 60].into_iter();
    let file: PendingFile = loop {
        let error = match read_small(path) {
            Ok(text) => match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
                Ok(file) => break file,
                Err(e) if e.is_eof() => PENDING_PARSE_ERROR,
                Err(_) => return Err(PENDING_PARSE_ERROR.into()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(PENDING_READ_ERROR.into()),
            Err(_) => PENDING_READ_ERROR,
        };
        let Some(delay) = retries.next() else { return Err(error.into()) };
        pause(Duration::from_millis(delay));
    };
    let (authorize_url, callback) = validate_oauth_url(&file.auth_url, file.port).ok_or(INVALID)?;
    if file.login_id.is_empty()
        || file.login_id.len() > 256
        || !file
            .login_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        || file.state.as_ref().is_some_and(|s| s != &callback.state)
        || file.error.is_some()
    {
        return Err(INVALID.into());
    }
    let request = Request {
        login_id: file.login_id,
        url: file.auth_url,
        authorize_url,
        callback,
        expires_at: file.expires_at,
    };
    Ok(Some((request, file.code.filter(|code| !code.trim().is_empty()))))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Exchange {
    Pending,
    Matched,
    Cleared,
}

impl Request {
    fn open(path: &Path, now: u64) -> R<Option<Self>> {
        let Some((request, None)) = snapshot(path)? else {
            return Ok(None);
        };
        Ok(request.expires_at.is_none_or(|t| t > now).then_some(request))
    }

    fn pending(path: &Path, now: u64, manual: Option<&str>, expected: Option<&str>) -> R<Self> {
        let request = Self::open(path, now)?.ok_or(INVALID)?;
        if expected.is_some_and(|id| id != request.login_id)
            || manual.map(str::trim).filter(|s| !s.is_empty()).is_some_and(|s| {
                validate_oauth_url(s, request.callback.port).is_none_or(|(url, _)| url != request.authorize_url)
            })
        {
            return Err(REPLACED.into());
        }
        Ok(request)
    }

    fn check_pending(&self, path: &Path) -> R<()> {
        if Self::pending(path, crate::now(), None, None)? != *self {
            return Err(REPLACED.into());
        }
        Ok(())
    }

    fn exchange(&self, path: &Path, expected_code: &str) -> R<Exchange> {
        if self.expires_at.is_some_and(|t| t <= crate::now()) {
            return Err(TIMED_OUT.into());
        }
        match snapshot(path)? {
            None => Ok(Exchange::Cleared),
            Some((current, _)) if &current != self => Err(REPLACED.into()),
            Some((_, None)) => Ok(Exchange::Pending),
            Some((_, Some(code))) if code == expected_code => Ok(Exchange::Matched),
            Some(_) => Err(CALLBACK_ERROR.into()),
        }
    }

    // Cockpit may write and remove the code between two reads. Any code we
    // do observe must match, and a matched request must never revert to pending.
    async fn wait_for_clear(&self, path: &Path, expected_code: &str) -> R<()> {
        let mut matched = false;
        loop {
            match self.exchange(path, expected_code)? {
                Exchange::Pending if matched => return Err(REPLACED.into()),
                Exchange::Pending => {}
                Exchange::Matched => matched = true,
                Exchange::Cleared => return Ok(()),
            }
            sleep(Duration::from_millis(25)).await;
        }
    }

    async fn confirm<F>(
        &self,
        path: &Path,
        expected_code: &str,
        browser_exit: impl std::future::Future<Output = ()>,
        delivery: impl std::future::Future<Output = R<()>>,
        mut account_updated: impl FnMut() -> F,
    ) -> R<Option<String>>
    where
        F: std::future::Future<Output = R<Vec<String>>>,
    {
        timeout(CONFIRM_WAIT, async {
            self.check_pending(path)?;
            // Deletion alone is never sufficient. Require a successful HTTP
            // response from the verified desktop before checking the account.
            // After a verified HTTP 2xx, closing the browser must not interrupt
            // the pending-file and CLI checks, even for a slow exchange.
            tokio::try_join!(until_browser_exit(browser_exit, delivery), self.wait_for_clear(path, expected_code))?;
            loop {
                let confirmed = account_updated().await?;
                if self.exchange(path, expected_code)? != Exchange::Cleared {
                    return Err(REPLACED.into());
                }
                if !confirmed.is_empty() {
                    // Several workspaces can share an email. Never guess which one to enroll.
                    return Ok(match confirmed.as_slice() {
                        [id] => Some(id.clone()),
                        _ => None,
                    });
                }
                sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .map_err(|_| UNCONFIRMED)?
    }

    // Both the Cockpit ID and the OAuth transaction are one-shot, including
    // across restarts. A renamed pending request must not revive the same state.
    fn markers(&self, root: &Path) -> [PathBuf; 2] {
        let dir = root.join("cockpit-login-used");
        let digest = |s: &str| hex::encode(Sha256::digest(s.as_bytes()));
        [
            dir.join(digest(&self.login_id)),
            dir.join(format!("state-{}", digest(&self.callback.state))),
        ]
    }

    fn is_used(&self, root: &Path) -> R<bool> {
        for marker in self.markers(root) {
            if marker.try_exists().map_err(|_| PENDING_READ_ERROR)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn consume(&self, root: &Path) -> R<()> {
        let dir = root.join("cockpit-login-used");
        fs::create_dir_all(&dir).map_err(|_| INVALID)?;
        if !real_directory(&dir) {
            return Err(INVALID.into());
        }
        // A failed navigation can still have sent the URL. Never roll back
        // a marker, even if reserving the second marker or navigating fails.
        for path in self.markers(root) {
            fs::File::create_new(path).map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => CONSUMED,
                _ => INVALID,
            })?;
        }
        Ok(())
    }

    fn summary(&self, now: u64) -> PendingOAuth {
        PendingOAuth {
            available: true,
            login_id: Some(self.login_id.clone()),
            expires_in: self.expires_at.map(|t| t.saturating_sub(now)),
        }
    }
}

fn pending_summary(root: &Path, path: &Path, now: u64) -> R<PendingOAuth> {
    if let Some(request) = Request::open(path, now)? {
        if !request.is_used(root)? {
            return Ok(request.summary(now));
        }
    }
    Ok(PendingOAuth::default())
}

pub(crate) fn read_pending_oauth(root: &Path) -> R<PendingOAuth> {
    if !cfg!(windows) {
        return Ok(PendingOAuth::default());
    }
    pending_summary(root, &pending_path()?, crate::now())
}

pub(crate) fn checked_email(input: &str) -> R<String> {
    let email = input.trim();
    if email.len() > 320
        || email.contains(char::is_whitespace)
        || email.contains(char::is_control)
        || !email
            .split_once('@')
            .is_some_and(|(local, host)| !local.is_empty() && !host.is_empty() && !host.contains('@'))
    {
        return Err("Проверьте адрес почты.".into());
    }
    Ok(email.to_owned())
}

// Cockpit's accounts module is private. Apply its launch checks to the exact
// desktop PID, then derive the bundled helper only from that verified image.
#[derive(Clone, PartialEq, Eq)]
struct Desktop {
    pid: u32,
    relay: u16,
    profile: String,
    cli: PathBuf,
}

#[cfg(windows)]
fn desktop(relay: u16) -> R<Desktop> {
    use crate::connect::{exe_key, sys};
    let (pid, verified, profile) = {
        let launched = crate::LAUNCHED.lock().unwrap();
        let launch = launched.get("cockpit").filter(|p| p.port == relay).ok_or(DESKTOP)?;
        (launch.root, launch.verified.clone(), launch.profile.clone())
    };
    let exe = sys::exe_path(pid).ok_or(DESKTOP)?;
    if !exe.is_absolute()
        || !exe
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("cockpit-tools.exe"))
        || !verified.contains(&exe_key(&exe))
        || !sys::processes().contains(&(pid, std::process::id()))
        || !crate::server_connection::own_ports().contains(&relay)
        || !loopback::loopback_allowed(relay, &|p| p == std::process::id())
    {
        return Err(DESKTOP.into());
    }
    let cli = exe.with_file_name("cockpit-cli-bundled.exe");
    if !cli.is_file() || exe_key(&dunce::canonicalize(&cli).map_err(|_| CLI_ERROR)?) != exe_key(&cli) {
        return Err(CLI_ERROR.into());
    }
    Ok(Desktop { pid, relay, profile, cli })
}

#[cfg(not(windows))]
fn desktop(_: u16) -> R<Desktop> {
    Err(DESKTOP.into())
}

#[derive(Deserialize)]
struct AccountRow {
    id: String,
    email: Option<String>,
}

fn account_ids(bytes: &[u8], email: &str) -> R<Vec<String>> {
    let accounts: Vec<AccountRow> = serde_json::from_slice(bytes).map_err(|_| CLI_ERROR)?;
    Ok(accounts
        .into_iter()
        .filter(|row| {
            row.id.starts_with("codex_")
                && row.id.len() > 6
                && row.id.len() <= 160
                && row
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                && row.email.as_ref().is_some_and(|s| s.eq_ignore_ascii_case(email))
        })
        .map(|row| row.id)
        .collect())
}

// Only credential-bearing fields (never metadata like last_checked/last_error/quota)
// prove that an OAuth code exchange actually succeeded (#113).
const METADATA_ONLY_KEYS: &[&str] = &[
    "last_checked",
    "checked_at",
    "synced_at",
    "updated_at",
    "last_used",
    "last_error",
    "error",
    "auth_error",
    "quota",
    "quota_error",
    "quota_updated_at",
    "metadata",
];

const CREDENTIAL_KEYS: &[&str] = &[
    "tokens",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "oauth",
    "credentials",
];

fn account_has_error(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    for key in ["error", "last_error", "auth_error"] {
        match obj.get(key) {
            Some(serde_json::Value::Null) | None => {}
            Some(serde_json::Value::String(s)) if s.trim().is_empty() => {}
            Some(serde_json::Value::Bool(false)) => {}
            Some(_) => return true,
        }
    }
    false
}

fn hash_canonical_json(value: &serde_json::Value, digest: &mut Sha256) {
    match value {
        serde_json::Value::Null => digest.update(b"N"),
        serde_json::Value::Bool(b) => digest.update(if *b { b"T" } else { b"F" }),
        serde_json::Value::Number(n) => {
            digest.update(b"D");
            digest.update(n.to_string().as_bytes());
            digest.update(b";");
        }
        serde_json::Value::String(s) => {
            digest.update(b"S");
            digest.update((s.len() as u64).to_le_bytes());
            digest.update(s.as_bytes());
        }
        serde_json::Value::Array(items) => {
            digest.update(b"A");
            digest.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_canonical_json(item, digest);
            }
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            digest.update(b"O");
            digest.update((keys.len() as u64).to_le_bytes());
            for k in keys {
                digest.update((k.len() as u64).to_le_bytes());
                digest.update(k.as_bytes());
                hash_canonical_json(&map[k], digest);
            }
        }
    }
}

fn account_credential_digest(bytes: &[u8]) -> Option<[u8; 32]> {
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(clean) else {
        return Some(Sha256::digest(bytes).into());
    };
    let Some(obj) = value.as_object() else {
        return Some(Sha256::digest(bytes).into());
    };
    if account_has_error(obj) {
        return None;
    }
    let has_cred_keys = CREDENTIAL_KEYS.iter().any(|k| obj.contains_key(*k));
    let mut filtered = serde_json::Map::new();
    for (k, v) in obj {
        if has_cred_keys {
            if CREDENTIAL_KEYS.contains(&k.as_str()) || matches!(k.as_str(), "id" | "email" | "account_id") {
                filtered.insert(k.clone(), v.clone());
            }
        } else if !METADATA_ONLY_KEYS.contains(&k.as_str()) {
            filtered.insert(k.clone(), v.clone());
        }
    }
    if filtered.is_empty() {
        return None;
    }
    let mut digest = Sha256::new();
    hash_canonical_json(&serde_json::Value::Object(filtered), &mut digest);
    Some(digest.finalize().into())
}

// The CLI can list multiple workspaces for one email. Compare each original ID
// separately so reordering, deleting or adding a different row cannot prove renewal.
// Only opaque credential digests survive the read. Never decrypt or export account data.
struct AccountSnapshot {
    versions: HashMap<String, Option<[u8; 32]>>,
}

impl AccountSnapshot {
    fn capture(dir: &Path, ids: Vec<String>) -> R<Self> {
        if !ids.is_empty() && !real_directory(dir) {
            return Err(CLI_ERROR.into());
        }
        let mut versions = HashMap::new();
        for id in ids {
            let path = dir.join(format!("{id}.json"));
            let meta = path.symlink_metadata().map_err(|_| CLI_ERROR)?;
            if !meta.is_file() || meta.len() == 0 || meta.len() > 2 * 1024 * 1024 {
                return Err(CLI_ERROR.into());
            }
            let file = fs::File::open(path).map_err(|_| CLI_ERROR)?;
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            let size = Read::take(file, meta.len() + 1).read_to_end(&mut bytes).map_err(|_| CLI_ERROR)?;
            if size as u64 != meta.len() {
                return Err(CLI_ERROR.into());
            }
            versions.insert(id, account_credential_digest(&bytes));
        }
        Ok(Self { versions })
    }

    fn changed_ids(&self, before: &Self, at_delivery: &Self) -> Vec<String> {
        let first_login = before.versions.is_empty() && at_delivery.versions.is_empty();
        self.versions
            .iter()
            .filter_map(|(id, now)| {
                let now_hash = now.as_ref()?;
                let changed = |snapshot: &Self| {
                    snapshot.versions.get(id).is_some_and(|old| old.as_ref() != Some(now_hash))
                };
                (first_login || changed(at_delivery) && (before.versions.is_empty() || changed(before)))
                    .then(|| id.clone())
            })
            .collect()
    }
}

impl Desktop {
    fn verify(&self, port: u16) -> R<()> {
        if &desktop(self.relay)? != self || !loopback::loopback_allowed(port, &|pid| pid == self.pid) {
            return Err(DESKTOP.into());
        }
        Ok(())
    }

    async fn accounts<T: Send + 'static>(
        &self,
        email: &str,
        inspect: impl FnOnce(&Path, Vec<String>) -> R<T> + Send + 'static,
    ) -> R<T> {
        let (expected, email) = (self.clone(), email.to_owned());
        tokio::task::spawn_blocking(move || {
            if desktop(expected.relay)? != expected {
                return Err(DESKTOP.into());
            }
            let mut cmd = std::process::Command::new(&expected.cli);
            cmd.args(["account", "list", "codex", "--json"]);
            crate::apps::relay_proxy_env(&mut cmd, expected.relay);
            let out = process::output_within(&mut cmd, Duration::from_secs(6)).map_err(|_| CLI_ERROR)?;
            if !out.status.success() {
                return Err(CLI_ERROR.into());
            }
            let ids = account_ids(&out.stdout, &email)?;
            inspect(&cockpit_dir()?.join("codex_accounts"), ids)
        })
        .await
        .map_err(|_| CLI_ERROR)?
    }

    async fn account_updated(
        &self,
        email: &str,
        before: &AccountSnapshot,
        at_delivery: &AccountSnapshot,
    ) -> R<Vec<String>> {
        let after = self.accounts(email, AccountSnapshot::capture).await?;
        Ok(after.changed_ids(before, at_delivery))
    }

    fn add_pool_member(&self, id: String) -> R<()> {
        // The helper may start after the profile or desktop process has changed.
        if &desktop(self.relay)? != self {
            return Err(DESKTOP.into());
        }
        #[cfg(windows)]
        return crate::cockpit::add_pool_member(&self.cli, &id);
        #[cfg(not(windows))]
        {
            let _ = id;
            Err(DESKTOP.into())
        }
    }
}

// Enrollment runs outside both OAuth deadlines, after the terminal event.
async fn publish_login(
    (stage, message): (&str, String),
    add: Option<impl FnOnce() -> R<()> + Send + 'static>,
    mut emit: impl FnMut(&str, &str),
) {
    emit(stage, &message);
    if stage != "done" {
        return;
    }
    let updated = match add {
        Some(add) => matches!(tokio::task::spawn_blocking(add).await, Ok(Ok(()))),
        None => false,
    };
    if updated {
        emit("pool_updated", "Аккаунт добавлен в Cockpit и включён в пул Native API.");
    } else {
        // Never forward CLI errors or process output to the webview.
        emit(
            "pool_warning",
            "Аккаунт добавлен в Cockpit, но не удалось автоматически добавить его в пул Native API. Включи его в Cockpit Tools.",
        );
    }
}

struct SessionDir(PathBuf);

fn real_directory(path: &Path) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        } // FILE_ATTRIBUTE_REPARSE_POINT
    }
    meta.is_dir()
}

impl SessionDir {
    fn create(root: &Path, id: u64) -> R<Self> {
        const ERROR: &str = "Не удалось создать временный профиль входа.";
        let base = root.join(SESSIONS);
        fs::create_dir_all(&base).map_err(|_| ERROR)?;
        if !real_directory(&base) {
            return Err(ERROR.into());
        }
        let dir = base.join(format!("s-{id}-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&dir).map_err(|_| ERROR)?;
        Ok(Self(dir))
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        for delay in [0, 40, 100, 250, 500] {
            std::thread::sleep(Duration::from_millis(delay));
            match fs::remove_dir_all(&self.0) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                Err(_) => {}
            }
        }
        eprintln!("Antidex: temporary Cockpit profile cleanup deferred");
    }
}

/// Snapshot old names before the UI can start a session. Never follow links or
/// remove unrelated entries. The old format used eight random hex characters.
pub(crate) fn cleanup_stale_sessions(root: &Path) {
    let base = root.join(SESSIONS);
    if !real_directory(&base) {
        return;
    }
    let Ok(entries) = fs::read_dir(base) else { return };
    let mut stale = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((id, suffix)) = name
            .to_str()
            .and_then(|s| s.strip_prefix("s-"))
            .and_then(|s| s.split_once('-'))
        else {
            continue;
        };
        if id.parse::<u64>().is_ok()
            && matches!(suffix.len(), 8 | 32)
            && suffix.bytes().all(|c| c.is_ascii_hexdigit())
            && real_directory(&entry.path())
        {
            stale.push(SessionDir(entry.path()));
        }
    }
    if !stale.is_empty() {
        std::thread::spawn(move || drop(stale));
    }
}

struct Browser {
    child: std::process::Child,
    tree: Option<process::Tied>,
    session: SessionDir,
}

async fn until_browser_exit<T>(
    exited: impl std::future::Future<Output = ()>,
    work: impl std::future::Future<Output = R<T>>,
) -> R<T> {
    tokio::select! {
        biased;
        _ = exited => Err(CLOSED.into()),
        result = work => result,
    }
}

impl Browser {
    // Reservation::during watches cancellation and the session deadline.
    // Check the child even when a socket or CLI future never wakes.
    async fn exited(&mut self) {
        while matches!(self.child.try_wait(), Ok(None)) {
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn while_running<T>(&mut self, work: impl std::future::Future<Output = R<T>>) -> R<T> {
        until_browser_exit(self.exited(), work).await
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // Closing the job kills the whole tree once. Reap the original handle
        // before SessionDir's destructor retries removing the profile.
        drop(self.tree.take());
        if self.child.wait().is_err() {
            eprintln!("Antidex: could not wait for the Cockpit browser");
        }
    }
}

fn browser_owner(owner: u32, root: u32) -> bool {
    if owner == root {
        return true;
    }
    // Firefox / Camoufox on Windows uses a launcher process and child socket processes.
    #[cfg(windows)]
    return loopback::in_live_launch(owner, root, std::process::id(), crate::connect::sys::processes);
    #[cfg(not(windows))]
    false
}

fn browser_peer(socket: &TcpStream, root: u32) -> bool {
    peer_pid(socket).is_some_and(|pid| browser_owner(pid, root))
}

// HTTP has exactly one local route. Never copy headers, cookies or a second
// pipelined browser request.
async fn read_get(socket: &mut TcpStream) -> Option<String> {
    let mut input = BufReader::new(socket.take(32768));
    let mut line = String::new();
    input.read_line(&mut line).await.ok()?;
    let request = line.strip_suffix("\r\n")?.strip_prefix("GET ")?;
    let (url, version) = request.split_once(' ')?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let url = url.to_owned();
    loop {
        line.clear();
        if input.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        if line == "\r\n" {
            return Some(url);
        }
    }
}

// Same loopback policy as relay::via_local, restricted to the verified desktop
// PID. A disappearing listener must never send a code upstream. Check the
// connected socket as well, so even a rebind cannot receive the request.
async fn relay_callback(
    target: &Callback,
    bound: &BoundCallback,
    pid: u32,
    before_send: impl FnOnce() -> R<()>,
) -> R<()> {
    let url = &bound.url;
    if target.code(url).as_ref() != Some(&bound.code) || !loopback::loopback_allowed(target.port, &|owner| owner == pid)
    {
        return Err(CALLBACK_ERROR.into());
    }
    let host = target
        .address
        .strip_prefix("http://")
        .and_then(|s| s.split('/').next())
        .ok_or(INVALID)?;
    let path = url
        .strip_prefix("http://")
        .and_then(|s| s.strip_prefix(host))
        .ok_or(INVALID)?;
    let mut destinations = vec![std::net::SocketAddr::from(([127, 0, 0, 1], target.port))];
    if host.starts_with("localhost:") {
        destinations.push(std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, target.port)));
    }
    let mut local = TcpStream::connect(destinations.as_slice())
        .await
        .map_err(|_| CALLBACK_ERROR)?;
    if peer_pid(&local) != Some(pid) {
        return Err(DESKTOP.into());
    }
    let head = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    before_send()?;
    local.write_all(head.as_bytes()).await.map_err(|_| CALLBACK_ERROR)?;
    let mut status = String::new();
    BufReader::new(local.take(1024))
        .read_line(&mut status)
        .await
        .map_err(|_| CALLBACK_ERROR)?;
    let mut fields = status.split_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || !matches!(fields.next().and_then(|s| s.parse::<u16>().ok()), Some(200..=299))
    {
        return Err(CALLBACK_ERROR.into());
    }
    Ok(())
}

// A GET from the right browser PID can still originate in another tab. Serve
// an inert, unique receipt first, without contacting the desktop. Only the
// original top-level context can supply the other half of the proof.
async fn send_receipt(client: &mut TcpStream, nonce: &str) -> R<()> {
    let response = format!(
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n\
         <!doctype html><meta name=\"antidex-receipt\" content=\"{nonce}\">\
         <p>Ожидаем подтверждения входа. Вернитесь в Antidex.</p>"
    );
    client
        .write_all(response.as_bytes())
        .await
        .map_err(|_| CALLBACK_ERROR.into())
}

fn callback_id(url: &str) -> [u8; 32] {
    Sha256::digest(url.as_bytes()).into()
}

// Keep listening until the pinned document reports its receipt. A popup
// racing the real redirect must neither consume the request nor block it.
// Connections are read concurrently with a bounded semaphore so one stalled
// socket, duplicate retry, or aborted receipt cannot break OAuth (#147).
async fn callback_filter(
    listener: &TcpListener,
    browser_pid: u32,
    target: &Callback,
    nonce: &str,
    verify: impl Fn() -> R<()>,
    observed: impl std::future::Future<Output = R<()>>,
) -> R<Vec<[u8; 32]>> {
    const MAX_CONCURRENT_CONNS: usize = 8;
    const READ_TIMEOUT: Duration = Duration::from_secs(5);
    const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    let receipts = Arc::new(Mutex::new(HashSet::<[u8; 32]>::new()));
    let receipts_ref = receipts.clone();
    let serve = async {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNS));
        let (valid_tx, mut valid_rx) = tokio::sync::mpsc::channel::<(TcpStream, [u8; 32])>(16);
        let mut readers = tokio::task::JoinSet::new();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let target_address = target.address.clone();
        let target_port = target.port;
        let target_state = target.state.clone();
        loop {
            while readers.try_join_next().is_some() {}
            tokio::select! {
                _ = tick.tick() => {
                    verify()?;
                }
                accepted = listener.accept() => {
                    let (mut client, _) = accepted.map_err(|_| CALLBACK_ERROR)?;
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let tx = valid_tx.clone();
                    let cb = Callback {
                        address: target_address.clone(),
                        port: target_port,
                        state: target_state.clone(),
                    };
                    readers.spawn(async move {
                        let _permit = permit;
                        if !browser_peer(&client, browser_pid) {
                            return;
                        }
                        let Ok(Some(url)) = timeout(READ_TIMEOUT, read_get(&mut client)).await else {
                            return;
                        };
                        if !cb.accepts(&url) {
                            let _ = timeout(
                                WRITE_TIMEOUT,
                                client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
                            )
                            .await;
                            return;
                        }
                        let _ = tx.send((client, callback_id(&url))).await;
                    });
                }
                Some((mut client, id)) = valid_rx.recv() => {
                    verify()?;
                    let fits = {
                        let set = receipts_ref.lock().unwrap();
                        set.contains(&id) || set.len() < 16
                    };
                    if !fits {
                        return Err(CALLBACK_ERROR.into());
                    }
                    if matches!(timeout(WRITE_TIMEOUT, send_receipt(&mut client, nonce)).await, Ok(Ok(()))) {
                        receipts_ref.lock().unwrap().insert(id);
                    }
                }
            }
        }
    };
    tokio::select! {
        result = observed => result?,
        error = serve => return error,
    }
    let out = receipts.lock().unwrap().iter().copied().collect();
    Ok(out)
}

// The URL, free-form browser errors and script exception objects stay out of IPC.
#[derive(Deserialize)]
struct Endpoint {
    ws_host: String,
    ws_port: u16,
}

fn endpoint_addrs(text: &str) -> R<(Vec<std::net::SocketAddr>, u16)> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let details: Endpoint = serde_json::from_str(text).map_err(|_| PROTOCOL)?;
    if details.ws_port == 0 {
        return Err(PROTOCOL.into());
    }
    let port = details.ws_port;
    let addrs = match details.ws_host.as_str() {
        "127.0.0.1" => vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))],
        "::1" | "[::1]" => vec![SocketAddr::from((Ipv6Addr::LOCALHOST, port))],
        "localhost" => vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ],
        _ => return Err(PROTOCOL.into()),
    };
    Ok((addrs, port))
}

#[cfg(test)]
fn endpoint(text: &str) -> R<u16> {
    Ok(endpoint_addrs(text)?.1)
}

fn bidi_ws_url(peer: std::net::SocketAddr) -> String {
    match peer {
        std::net::SocketAddr::V4(v4) => format!("ws://{}:{}/session", v4.ip(), v4.port()),
        std::net::SocketAddr::V6(v6) => format!("ws://[{}]:{}/session", v6.ip(), v6.port()),
    }
}

struct Bidi {
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    next_id: u64,
}

// Neither navigation nor observation accepts a caller-selected tab.
struct LoginTab {
    bidi: Bidi,
    context: String,
}

fn initial_context(result: &Value) -> R<String> {
    let contexts = result["contexts"].as_array().ok_or(UNTRUSTED)?;
    if contexts.is_empty() {
        return Err(NO_TAB.into());
    }
    let [tab] = contexts.as_slice() else {
        return Err(UNTRUSTED.into());
    };
    let url = tab["url"].as_str().unwrap_or_default();
    if !matches!(url, "" | "about:blank" | "about:privatebrowsing")
        || tab.get("parent") != Some(&Value::Null)
        || !tab["originalOpener"].is_null()
    {
        return Err(UNTRUSTED.into());
    }
    tab["context"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| NO_TAB.into())
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Loading,
    Email,
    Password,
    Totp,
    Consent,
    PhoneRequired,
    SmsCodeRequired,
    CaptchaRequired,
    EmailCodeRequired,
    TotpManual,
    GoogleManual,
    Callback,
    Untrusted,
    WrongPassword,
    WrongCode,
    AuthError,
}

impl Stage {
    fn prompt(self) -> R<Option<(&'static str, &'static str)>> {
        Ok(Some(match self {
            Self::Loading | Self::Callback => return Ok(None),
            Self::Email => ("email", "Введите адрес почты на странице OpenAI."),
            Self::Password => ("password", "Введите пароль на странице OpenAI."),
            Self::Totp => ("totp_required", "Введите код из приложения для аутентификации."),
            Self::TotpManual => ("totp_manual", "Завершите двухфакторную проверку в окне входа."),
            Self::Consent => (
                "consent",
                "Проверьте запрошенные разрешения и подтвердите вход в браузере.",
            ),
            Self::PhoneRequired => ("phone_required", "Укажите номер телефона в окне входа."),
            Self::SmsCodeRequired => ("sms_code_required", "Введите код из СМС в окне входа."),
            Self::CaptchaRequired => ("captcha_required", "Пройдите проверку безопасности в браузере."),
            Self::EmailCodeRequired => ("email_code_required", "Введите код из письма на странице OpenAI."),
            Self::GoogleManual => ("google_manual", "Завершите вход в Google в окне браузера…"),
            Self::WrongPassword => ("wrong_password", "Неверный пароль — исправьте и продолжите."),
            Self::WrongCode => ("wrong_code", "Неверный код — введите свежий код."),
            Self::Untrusted => return Err(UNTRUSTED.into()),
            Self::AuthError => return Err("OpenAI отклонил запрос входа или время авторизации истекло.".into()),
        }))
    }
}

fn script_result(value: &Value) -> R<Stage> {
    if value["type"] != "success" || value["result"]["type"] != "string" {
        return Err("Не удалось проверить страницу входа.".into());
    }
    serde_json::from_value(value["result"]["value"].clone()).map_err(|_| PROTOCOL.into())
}

impl Bidi {
    async fn connect(browser: &mut Browser) -> R<Self> {
        let path = browser.session.0.join("WebDriverBiDiServer.json");
        let pid = browser.child.id();
        let (addrs, port) = loop {
            if browser.child.try_wait().map_err(|_| CLOSED)?.is_some() {
                return Err(CLOSED.into());
            }
            match read_small(&path) {
                Ok(text) if !text.trim().is_empty() => break endpoint_addrs(&text)?,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(PROTOCOL.into()),
            }
            sleep(Duration::from_millis(100)).await;
        };
        // Check before the WebSocket handshake, then check the established
        // four-tuple too. A rebind between lookup and connect cannot receive data.
        if !loopback::loopback_allowed(port, &|owner| browser_owner(owner, pid)) {
            return Err(UNTRUSTED.into());
        }
        let tcp = browser
            .while_running(async { TcpStream::connect(addrs.as_slice()).await.map_err(|_| CLOSED.into()) })
            .await?;
        if !browser_peer(&tcp, pid) || browser.child.try_wait().map_err(|_| CLOSED)?.is_some() {
            return Err(UNTRUSTED.into());
        }
        browser.while_running(Self::handshake(tcp)).await
    }

    async fn handshake(tcp: TcpStream) -> R<Self> {
        let peer = tcp.peer_addr().map_err(|_| CLOSED)?;
        let (ws, _) = tokio_tungstenite::client_async(bidi_ws_url(peer), tcp)
            .await
            .map_err(|_| CLOSED)?;
        let mut bidi = Self { ws, next_id: 1 };
        bidi.call("session.new", json!({"capabilities":{}})).await?;
        Ok(bidi)
    }

    async fn call(&mut self, method: &str, params: Value) -> R<Value> {
        // A redirect can retire both the realm and the frame in Camoufox 159.
        // Retry only reads, with identical parameters and a fresh command ID.
        // Never reselect a tab or repeat a navigation.
        for attempt in 0..=10 {
            if let Some(result) = self.request(method, &params).await? {
                return Ok(result);
            }
            if attempt < 10 {
                sleep(Duration::from_millis(250)).await;
            }
        }
        Err(UNTRUSTED.into())
    }

    async fn request(&mut self, method: &str, params: &Value) -> R<Option<Value>> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({"id":id, "method":method, "params":params});
        self.ws
            .send(Message::Text(payload.to_string().into()))
            .await
            .map_err(|_| CLOSED)?;
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Text(text))) => {
                    let response: Value = serde_json::from_str(&text).map_err(|_| PROTOCOL)?;
                    if response["id"].as_u64() != Some(id) {
                        continue;
                    }
                    return match response["type"].as_str() {
                        Some("success") => response.get("result").cloned().map(Some).ok_or_else(|| PROTOCOL.into()),
                        Some("error")
                            if matches!(method, "script.evaluate" | "browsingContext.getTree")
                                && matches!(
                                    response["error"].as_str(),
                                    Some("no such realm" | "no such frame")
                                ) =>
                        {
                            Ok(None)
                        }
                        Some("error") if response["error"] == "no such frame" => Err(UNTRUSTED.into()),
                        _ => Err(PROTOCOL.into()),
                    };
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return Err(CLOSED.into()),
            }
        }
    }

    async fn pin(mut self) -> R<LoginTab> {
        // Gecko can publish the lone blank tab before its content process has
        // assigned a BiDi ID. Only that specific startup state may be retried.
        loop {
            let tree = self.call("browsingContext.getTree", json!({"maxDepth":0})).await?;
            match initial_context(&tree) {
                Ok(context) => return Ok(LoginTab { bidi: self, context }),
                Err(error) if error == NO_TAB => {
                    sleep(Duration::from_millis(200)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl LoginTab {
    async fn navigate(&mut self, request: &Request) -> R<()> {
        self.bidi
            .call(
                "browsingContext.navigate",
                json!({"context":self.context, "url":request.url.as_str(), "wait":"none"}),
            )
            .await?;
        Ok(())
    }

    async fn observe<F: std::future::Future<Output = R<Assistance>>>(
        &mut self,
        callback: &Callback,
        nonce: &str,
        mut assist: impl FnMut(Stage) -> F,
        mut emit: impl FnMut(&str, &str),
    ) -> R<()> {
        let expression = probe_expression(callback, nonce);
        let mut previous = Stage::Loading;
        let mut retry_totp_after = None;
        let mut pending = None;
        loop {
            let probe_started = Instant::now();
            let result = self
                .bidi
                .call(
                    "script.evaluate",
                    json!({
                        "expression":expression, "target":{"context":self.context, "sandbox":"antidex-status"},
                        "awaitPromise":false, "resultOwnership":"none"
                    }),
                )
                .await?;
            let stage = script_result(&result)?;
            // Dropping the future retires its queued write before the next prompt.
            if stage != previous {
                pending = None;
            }
            if stage == Stage::Callback {
                return Ok(());
            }
            // No detached TOTP writer. Only a fresh probe of this pinned tab
            // started after rollover can retry. Any stage change forgets the wait.
            if stage != previous || retry_totp_after.is_some_and(|at| probe_started >= at) {
                retry_totp_after = None;
                if let Some((name, manual)) = stage.prompt()? {
                    match stage {
                        Stage::Email | Stage::Password | Stage::Totp => {
                            pending = Some((name, manual, Box::pin(assist(stage))));
                        }
                        _ => emit(name, manual),
                    }
                }
                previous = stage;
            }
            // Keep probing while the UI thread is busy, without queuing duplicates.
            let next_probe = Instant::now() + Duration::from_millis(450);
            if let Some((name, manual, mut task)) = pending.take() {
                let Ok(result) = timeout_at(next_probe, &mut task).await else {
                    pending = Some((name, manual, task));
                    continue;
                };
                let message = match result? {
                    Assistance::Manual => manual,
                    Assistance::Copied(hint) => hint,
                    Assistance::WaitUntil(at) => {
                        retry_totp_after = Some(at);
                        "Ждём свежий код из приложения для аутентификации…"
                    }
                };
                emit(name, message);
            }
            tokio::time::sleep_until(next_probe).await;
        }
    }

    async fn bind_callback(&mut self, target: &Callback, receipts: &[[u8; 32]]) -> R<BoundCallback> {
        let tree = self
            .bidi
            .call("browsingContext.getTree", json!({"root":self.context, "maxDepth":0}))
            .await?;
        bound_callback(&tree, &self.context, target, receipts)
    }
}

struct BoundCallback {
    url: String,
    code: String,
}

fn bound_callback(tree: &Value, pinned: &str, target: &Callback, receipts: &[[u8; 32]]) -> R<BoundCallback> {
    let [tab] = tree["contexts"].as_array().ok_or(UNTRUSTED)?.as_slice() else {
        return Err(UNTRUSTED.into());
    };
    let url = tab["url"].as_str().ok_or(UNTRUSTED)?;
    if tab["context"] != pinned
        || tab.get("parent") != Some(&Value::Null)
        || !tab["originalOpener"].is_null()
        || !receipts.contains(&callback_id(url))
    {
        return Err(UNTRUSTED.into());
    }
    let code = target.code(url).ok_or(CALLBACK_ERROR)?;
    Ok(BoundCallback {
        url: url.to_owned(),
        code,
    })
}

fn probe_expression(callback: &Callback, nonce: &str) -> String {
    let expected = json!({"address":callback.address, "state":callback.state, "receipt":nonce});
    PROBE_JS.replace("__CALLBACK__", &expected.to_string())
}

// Read-only, in an isolated realm of the original top-level context. Never read
// user input or click a button. The filter independently checks the OAuth state.
const PROBE_JS: &str = r#"(() => {
  if (window.top !== window) return 'untrusted';
  if (location.href === 'about:blank' || location.href === 'about:privatebrowsing') return 'loading';
  if (location.protocol === 'http:' && ['localhost','127.0.0.1'].includes(location.hostname)) {
    const expected = __CALLBACK__, params = new URLSearchParams(location.search);
    let hasError = false;
    params.forEach((_, k) => { if (String(k).toLowerCase() === 'error') hasError = true; });
    if (location.origin + location.pathname !== expected.address ||
        location.username || location.password || location.hash ||
        hasError ||
        params.getAll('code').length !== 1 || !params.get('code').trim() ||
        params.getAll('state').length !== 1 || params.get('state') !== expected.state) return 'auth_error';
    if (document.readyState === 'loading') return 'loading';
    return document.querySelector('meta[name="antidex-receipt"]')?.content === expected.receipt ?
      'callback' : 'auth_error';
  }
  if (location.protocol !== 'https:' || location.username || location.password) return 'untrusted';
  // The external provider owns the entire interaction. Do not inspect its DOM.
  if (location.origin === 'https://accounts.google.com') return 'google_manual';
  if (!['https://auth.openai.com','https://auth0.openai.com','https://chatgpt.com'].includes(location.origin)) {
    return 'untrusted';
  }
  const visible = el => {
    if (!el || el.hidden || el.getAttribute('aria-hidden') === 'true') return false;
    if (el.checkVisibility && !el.checkVisibility({checkOpacity:true, checkVisibilityCSS:true})) return false;
    const style = getComputedStyle(el), rect = el.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0' &&
      rect.width > 4 && rect.height > 4;
  };
  const all = selector => Array.from(document.querySelectorAll(selector)).filter(visible);
  const fields = all('input').filter(el => el.type !== 'hidden');
  const normalize = text => text.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/ı/g, 'i').replace(/ł/g, 'l').replace(/[’ʼ]/g, "'").replace(/[‐‑–]/g, '-').replace(/\s+/g, ' ');
  const label = el => normalize([el.name,el.id,el.autocomplete,el.placeholder,el.getAttribute('aria-label'),
    ...Array.from(el.labels || [], l => l.innerText)].join(' '));
  const codeField = el => /\b(code|otp|totp|mfa|token|codigo|codice|kod|dogrulama)\b|код|otp|verification.?code|sms.?code|6-digit|sicherheitscode|verifizierungscode|bestatigungscode|verificatiecode/.test(label(el));
  const body = normalize(document.body?.innerText || '');
  const alerts = normalize(all('[role="alert"], [aria-live="assertive"], [data-error], .error-message')
    .map(el => el.innerText || '').join(' ')).trim();
  const futureExpiry = /\b(?:expires?|expiring)\s+in\b|истека\w*|через\s+\d+\s*(?:сек|мин|s\b|sec\b)|caduca\s+en|expira\s+en|lauft\s+in|expire\s+dans|scade\s+tra|verloopt\s+over|wygasa\s+za|icinde\s+sona\s+erer/;
  const wrong = /\b(?:incorrect|wrong|invalid|expired)\b|неверн|неправил|невірн|істек(?!а)|истек(?!а)|простроч|errone|caducad|falsch|ungultig|abgelaufen|\bexpire[es]?\b|incorret|expirad|errat|non valid|scadut|onjuist|verkeerd|ongeldig|verlopen|nieprawidlow|bledn|wygasl|yanlis|hatali|gecersiz|suresi dol/;
  if (alerts && !futureExpiry.test(alerts) && wrong.test(alerts)) {
    if (/password|парол|contrasena|passwort|mot de passe|senha|wachtwoord|haslo|sifre|parola/.test(alerts)) return 'wrong_password';
    if (/code|код|codigo|codice|kod/.test(alerts)) return 'wrong_code';
  }
  const inputs = fields.filter(el => !el.disabled && !el.readOnly);
  const terminalAlert = /\b(?:denied|blocked|deactivated)\b|заблокиров|session (?:has )?expired|срок действия сессии истек(?!а)/;
  const generalAlert = /\b(?:error|denied|blocked|invalid|expired|incorrect|failed|too many|try again)\b|ошиб|не удалось|заблокиров|истек(?!а)/;
  if ((alerts && !futureExpiry.test(alerts) && (terminalAlert.test(alerts) || (!inputs.length && generalAlert.test(alerts)))) ||
      /account (has been |is )?(blocked|deactivated)|session (has )?expired|срок действия сессии истек(?!а)/.test(body)) return 'auth_error';
  if (all('iframe[src*="challenges.cloudflare.com"],iframe[src*="recaptcha"],iframe[src*="hcaptcha"],#challenge-stage,.cf-turnstile,[name="cf-turnstile-response"]').length ||
      /verify you are human|checking your browser|подтвердите, что вы человек/.test(body)) return 'captcha_required';
  // Phone forms often mention the next SMS step. Code fields can also use
  // type=tel solely to request the numeric keyboard.
  const phoneInput = el => el.autocomplete !== 'one-time-code' && el.maxLength !== 1 && !codeField(el) &&
    (el.type === 'tel' || /\btel(?:-national|-local)?\b/i.test(el.autocomplete || '') || /phone|mobile|телефон|telefon|telefoon/.test(label(el)));
  if (inputs.some(phoneInput)) return 'phone_required';
  const boxes = inputs.filter(el => el.maxLength === 1 && /^(text|number|tel)$/.test(el.type));
  const six = boxes.length === 6 && boxes.every(el => el.form === boxes[0].form);
  const otp = inputs.some(el => el.maxLength !== 1 && codeField(el));
  const recipient = body.match(/(?:\bcode (?:sent )?to|код (?:отправлен )?на)\s+([^\n]{1,80})/)?.[1] || '';
  const emailAddress = /^[^\s@]+@[^\s@]+/.test(recipient);
  const phoneNumber = !emailAddress && /^(?:\+\s*\d|[\d(*•●x][\d()*•●x .-]{2,}\d)/.test(recipient);
  if (otp || boxes.length) {
    const channel = [body, ...inputs.filter(el => codeField(el) || el.maxLength === 1).map(label)].join(' ');
    const sms = phoneNumber || /sms|text message|mensaje de texto|смс|сообщени|повідомлен|textnachricht|nachricht an|message texte|mensagem de texto|messaggio di testo|kisa mesaj|code (sent )?to your phone|код на телефон/.test(channel);
    const mail = emailAddress || /e-?mail|inbox|correo|почт|письм|пошт|лист|courriel|e-posta/.test(channel);
    const authenticator = /authenticator|authentication app|one[- ]time password app|2fa app|(?:aplicacion|app) de autenticacion|приложени.{0,40}аутентификац|аутентификатор|додат.{0,40}автентифікац|автентифікатор|authentifizierungs[- ]?app|appli.{0,40}authentification|(?:aplicativo|aplicacao|app) de autenticacao|app di autenticazione|authenticatie[- ]?app|aplikacj.{0,40}uwierzytelniaj|kimlik dogrulama uygulamas/.test(channel);
    if ((sms && mail) || (authenticator && (sms || mail))) return 'totp_manual';
    if (sms && (otp || six)) return 'sms_code_required';
    if (mail) return 'email_code_required';
    if (authenticator && (six || (otp && !boxes.length))) return 'totp';
    return 'totp_manual';
  }
  if (inputs.some(el => el.type === 'password')) return 'password';
  if (inputs.some(el => el.type === 'email' || /email|e-mail|username|identifier|почт/i.test(label(el)))) return 'email';
  const oauth = (location.origin === 'https://auth.openai.com' &&
    ['/oauth/authorize','/authorize','/oauth/consent','/sign-in-with-chatgpt/codex/consent'].includes(location.pathname)) ||
    (location.origin === 'https://chatgpt.com' && location.pathname === '/codex/desktop-auth');
  const caption = el => el.tagName === 'INPUT' && el.type === 'submit' ? el.value : el.innerText;
  if (oauth && all('button, input[type="submit"]').some(submit => !submit.disabled &&
      submit.getAttribute('aria-disabled') !== 'true' &&
      /^(continue|allow|authorize|accept|продолжить|разрешить|принять|авторизовать|continuar|permitir|autorizar|aceptar|weiter|fortfahren|zulassen|autorisieren|akzeptieren|continuer|autoriser|accepter|continua|consenti|autorizza|accetta|doorgaan|toestaan|autoriseren|accepteren|kontynuuj|zezwol|autoryzuj|akceptuj|devam et|izin ver|yetkilendir|kabul et)$/.test(normalize(caption(submit) || '').trim()))) return 'consent';
  return 'loading';
})()"#;

struct Login {
    root: PathBuf,
    path: PathBuf,
    request: Request,
    desktop: Desktop,
    before: AccountSnapshot,
    listener: TcpListener,
    // Keep the private relay alive until the browser has actually exited.
    _https: crate::relay::Relays,
    https_port: u16,
}

// Never install the application's with_launched check on an OAuth relay.
fn isolated_https(protection: crate::protection::Protection) -> crate::relay::Relays {
    crate::relay::Relays::new(protection)
}

impl Login {
    fn verify(&self) -> R<()> {
        self.request.check_pending(&self.path)?;
        self.desktop.verify(self.request.callback.port)
    }

    async fn prepare(
        app: &crate::App,
        profile: &crate::Profile,
        email: &str,
        manual: Option<&str>,
        expected: Option<&str>,
    ) -> R<(Self, Geo)> {
        let path = pending_path()?;
        let request = Request::pending(&path, crate::now(), manual, expected)?;
        if request.is_used(&app.root)? {
            return Err(CONSUMED.into());
        }
        // The default loopback policy denies all local CONNECT routes, even
        // when Antidex launched another application on the requested port.
        let https = isolated_https(app.account.server.protection.clone());
        let (relay, https_port, geo) = crate::relay_and_geo_for_cockpit(app, profile, &https)
            .await
            .map_err(|err| format!("Прокси профиля недоступен. {}", err.reason().1))?;
        let desktop = desktop(relay)?;
        if desktop.profile != profile.id {
            return Err(DESKTOP.into());
        }
        desktop.verify(request.callback.port)?;
        let before = desktop.accounts(email, AccountSnapshot::capture).await?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|_| CALLBACK_ERROR)?;
        Ok((
            Self {
                root: app.root.clone(),
                path,
                request,
                desktop,
                before,
                listener,
                _https: https,
                https_port,
            },
            geo,
        ))
    }

    fn launch(&self, ticket: &Reservation, exe: &Path, geo: &Geo) -> R<Browser> {
        let session = SessionDir::create(&self.root, ticket.id)?;
        let filter = self.listener.local_addr().map_err(|_| CALLBACK_ERROR)?.port();
        self.verify()?;
        ticket.while_active(|| {
            let (child, tree) = browser::launch_cockpit_session(exe, &session.0, self.https_port, geo, filter)
                .map_err(|_| "Не удалось открыть окно входа.")?;
            Ok(Browser {
                child,
                tree: Some(tree),
                session,
            })
        })
    }

    async fn run(&self, ticket: &Reservation, browser: &mut Browser, status: &Status<'_>) -> R<Option<String>> {
        let bidi = Bidi::connect(browser).await?;
        let pid = browser.child.id();
        let (bound, at_delivery) = browser.while_running(self.run_connected(ticket, pid, status, bidi)).await?;
        let target = &self.request.callback;
        self.desktop.verify(target.port)?;
        ticket.check()?;
        let deliver = relay_callback(target, &bound, self.desktop.pid, || {
            // The file could have disappeared or changed during connect.
            self.request.check_pending(&self.path)?;
            ticket.begin_delivery()?;
            status.emit("waiting_cockpit", "Проверяем вход в Cockpit Tools…");
            Ok(())
        });
        self.request
            .confirm(
                &self.path,
                &bound.code,
                browser.exited(),
                deliver,
                || self.desktop.account_updated(status.email, &self.before, &at_delivery),
            )
            .await
    }

    async fn run_connected(
        &self,
        ticket: &Reservation,
        pid: u32,
        status: &Status<'_>,
        bidi: Bidi,
    ) -> R<(BoundCallback, AccountSnapshot)> {
        let mut tab = bidi.pin().await?;
        self.verify()?;
        ticket.while_active(|| self.request.consume(&self.root))?;
        status.emit("navigating", "Открываем страницу входа…");
        ticket.check()?;
        tab.navigate(&self.request).await?;

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let target = &self.request.callback;
        let observe = tab.observe(
            target,
            &nonce,
            |stage| async move {
                self.verify()?;
                ticket.assist(status, stage).await
            },
            |stage, message| status.emit(stage, message),
        );
        let receipts = callback_filter(
            &self.listener,
            pid,
            target,
            &nonce,
            || self.verify(),
            observe,
        )
        .await?;
        // An import or update while the form was open cannot confirm this
        // transaction. Recheck the pinned URL after the CLI wait.
        let email = status.email;
        let at_delivery = self.desktop.accounts(email, AccountSnapshot::capture).await?;
        let bound = tab.bind_callback(target, &receipts).await?;
        Ok((bound, at_delivery))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::future::pending as browser_open;
    use std::sync::Barrier;

    const AUTH: &str = "https://auth.openai.com/oauth/authorize";
    const LOCAL: &str = "http://localhost:1455/auth/callback";

    #[test]
    fn only_explicit_credentials_have_copy_hints_and_only_on_success() {
        let credentials = Credentials::new(Some("fixture".into()), Some("seed".into()));
        for (stage, name, value, hint) in [
            (
                Stage::Email,
                "email",
                "a@example.invalid",
                "Логин скопирован — нажми Ctrl+V в браузере.",
            ),
            (
                Stage::Password,
                "password",
                "fixture",
                "Пароль скопирован — нажми Ctrl+V в браузере.",
            ),
            (
                Stage::Totp,
                "totp_required",
                "012345",
                "Код 2FA скопирован — нажми Ctrl+V в браузере.",
            ),
        ] {
            let (event, manual) = stage.prompt().unwrap().unwrap();
            assert_eq!(event, name);
            assert!(!manual.contains("скопирован"));
            for success in [true, false] {
                let result = credentials.offer(
                    stage,
                    "a@example.invalid",
                    |_| Some(("012345".into(), 5)),
                    |text| {
                        assert!(text == value);
                        success
                    },
                );
                assert_eq!(
                    result,
                    if success {
                        Assistance::Copied(hint)
                    } else {
                        Assistance::Manual
                    }
                );
            }
        }
        for (stage, name) in [
            (Stage::TotpManual, "totp_manual"),
            (Stage::WrongCode, "wrong_code"),
            (Stage::WrongPassword, "wrong_password"),
            (Stage::PhoneRequired, "phone_required"),
            (Stage::SmsCodeRequired, "sms_code_required"),
            (Stage::EmailCodeRequired, "email_code_required"),
            (Stage::CaptchaRequired, "captcha_required"),
            (Stage::GoogleManual, "google_manual"),
            (Stage::Consent, "consent"),
        ] {
            assert_eq!(stage.prompt().unwrap().unwrap().0, name);
            assert_eq!(
                credentials.offer(stage, "", |_| panic!("unexpected TOTP"), |_| panic!("unexpected copy")),
                Assistance::Manual
            );
        }
        for stage in [Stage::Password, Stage::Totp] {
            assert_eq!(
                Credentials::default().offer(stage, "", |_| panic!(), |_| panic!()),
                Assistance::Manual
            );
        }
        assert_eq!(
            credentials.offer(Stage::Totp, "", |_| None, |_| panic!()),
            Assistance::Manual
        );
    }

    #[tokio::test(start_paused = true)]
    async fn expiring_code_is_discarded_and_cancelled_or_stale_session_cannot_copy() {
        let manager = Arc::new(Manager::default());
        let credentials = Credentials::new(None, Some("JBSWY3DPEHPK3PXP".into()));
        let start = Instant::now();
        let wait = credentials.offer(
            Stage::Totp,
            "",
            |secret| crate::shop_accounts::totp_at(secret, 26),
            |_| panic!("expiring code"),
        );
        assert_eq!(wait, Assistance::WaitUntil(start + Duration::from_secs(4)));
        let ticket = manager.reserve_with_credentials("profile", credentials).unwrap();
        let copy = |id, deadline| manager.assist_if_active(id, deadline, Stage::Totp, "", |_| panic!("late copy"));
        assert_eq!(copy(ticket.id, start).unwrap_err(), TIMED_OUT);
        assert!(manager.cancel(Some(ticket.id), None));
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(copy(ticket.id, ticket.deadline).unwrap_err(), CANCELLED);
        ticket.release();
        let _next = manager.reserve("next").unwrap();
        assert_eq!(copy(ticket.id, ticket.deadline).unwrap_err(), CANCELLED);
    }

    #[test]
    fn queued_copy_expires_even_if_the_same_stage_returns() {
        let current = Arc::new(());
        let queued = Arc::downgrade(&current);
        assert!(copy_if_current(&queued, || true));
        drop(current);
        let next = Arc::new(());
        assert!(!copy_if_current(&queued, || panic!("stale clipboard write")));
        assert!(copy_if_current(&Arc::downgrade(&next), || true));
    }

    struct FakeLock {
        sequence: u32,
        fail: &'static str,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeLock {
        fn new(sequence: u32, fail: &'static str) -> Self {
            Self {
                sequence,
                fail,
                calls: RefCell::default(),
            }
        }

        fn record(&self, action: &'static str) -> bool {
            self.calls.borrow_mut().push(action);
            self.fail != action
        }
    }

    impl LockedClipboard for FakeLock {
        fn sequence(&self) -> u32 {
            self.record("sequence");
            self.sequence
        }
        fn empty(&self) -> bool {
            self.record("empty")
        }
        fn protect(&self) -> bool {
            self.record("protect")
        }
        fn set_text(&self, _: &str) -> bool {
            self.record("text")
        }
    }

    #[test]
    fn clipboard_protection_precedes_text_and_errors_never_report_success() {
        let lock = FakeLock::new(8, "");
        assert_eq!(lock.write("fixture"), Some(8));
        assert_eq!(lock.calls.take(), ["empty", "protect", "text", "sequence"]);
        for (sequence, fail) in [(8, "empty"), (8, "protect"), (8, "text"), (0, "")] {
            let lock = FakeLock::new(sequence, fail);
            assert_eq!(lock.write("fixture"), None);
            let calls = lock.calls.take();
            if matches!(fail, "empty" | "protect") {
                assert!(!calls.contains(&"text"));
            }
            assert_eq!(calls.last(), Some(&"empty"));
        }
    }

    #[test]
    fn safe_clear_checks_the_sequence_inside_the_lock_and_preserves_a_users_copy() {
        let lock = FakeLock::new(18, "");
        assert!(lock.clear_if_current(17));
        assert_eq!(lock.calls.take(), ["sequence"]);
        assert!(lock.clear_if_current(18));
        assert_eq!(lock.calls.take(), ["sequence", "empty"]);
        let unavailable = FakeLock::new(0, "");
        assert!(!unavailable.clear_if_current(0));
        assert_eq!(unavailable.calls.take(), ["sequence"]);
        assert!(!FakeLock::new(18, "empty").clear_if_current(18));
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_current_sessions_latest_copy_expires_after_thirty_seconds() {
        let clipboard = Arc::new(Clipboard {
            owned: Mutex::default(),
            clear_entry: |entry| {
                assert_eq!((entry.session_id, entry.sequence), (1, 21));
                true
            },
        });
        let entry = ClipboardEntry {
            session_id: 1,
            sequence: 20,
            window: 0,
        };
        let start = Instant::now();
        let first = tokio::spawn(clipboard.remember(entry));
        tokio::time::advance(Duration::from_secs(10)).await;
        let next = tokio::spawn(clipboard.remember(ClipboardEntry { sequence: 21, ..entry }));
        clipboard.clear(Some(2), None);
        first.await.unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(clipboard.owned.lock().unwrap().is_some());
        next.await.unwrap();
        assert!(clipboard.owned.lock().unwrap().is_none());
        assert!((Duration::from_secs(40)..Duration::from_secs(41)).contains(&start.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn busy_clipboard_is_rechecked_after_expiry_without_forgetting_ownership() {
        static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
        let clipboard = Arc::new(Clipboard {
            owned: Mutex::default(),
            clear_entry: |_| ATTEMPTS.fetch_add(1, Ordering::Relaxed) != 0,
        });
        let start = Instant::now();
        clipboard
            .remember(ClipboardEntry {
                session_id: 1,
                sequence: 10,
                window: 0,
            })
            .await;
        assert_eq!(ATTEMPTS.load(Ordering::Relaxed), 2);
        assert!(start.elapsed() >= Duration::from_secs(31));
        assert!(clipboard.owned.lock().unwrap().is_none());
    }

    #[test]
    fn is_active_stays_true_after_slot_release_until_clipboard_cleanup() {
        static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
        let manager = Arc::new(Manager {
            active: Mutex::default(),
            clipboard: Arc::new(Clipboard {
                owned: Mutex::default(),
                clear_entry: |_| ATTEMPTS.fetch_add(1, Ordering::Relaxed) != 0,
            }),
        });
        let ticket = manager.reserve("profile").unwrap();
        assert!(manager.is_active());
        *manager.clipboard.owned.lock().unwrap() = Some(ClipboardEntry {
            session_id: ticket.id,
            sequence: 9,
            window: 0,
        });

        drop(ticket);
        assert!(manager.active.lock().unwrap().is_none());
        assert!(manager.clipboard.owned.lock().unwrap().is_some());
        assert!(manager.is_active());

        assert!(manager.clipboard.clear(None, None));
        assert!(!manager.is_active());
    }

    #[test]
    fn terminal_paths_retire_credentials_and_the_owned_clipboard_before_releasing_the_slot() {
        for path in [
            "waiting_cockpit",
            "done",
            "cancelled",
            "timeout",
            "error",
            "shutdown",
            "drop",
        ] {
            let manager = Arc::new(Manager {
                active: Mutex::default(),
                clipboard: Arc::new(Clipboard {
                    owned: Mutex::default(),
                    clear_entry: |_| true,
                }),
            });
            let credentials = Credentials::new(Some("fixture".into()), Some("seed".into()));
            let ticket = manager.reserve_with_credentials("profile", credentials).unwrap();
            *manager.clipboard.owned.lock().unwrap() = Some(ClipboardEntry {
                session_id: ticket.id,
                sequence: 9,
                window: 0,
            });
            match path {
                "waiting_cockpit" => ticket.begin_delivery().unwrap(),
                "done" => assert_eq!(ticket.settle(Ok(())).0, "done"),
                "cancelled" => assert!(manager.cancel(Some(ticket.id), None)),
                "timeout" => assert_eq!(ticket.settle(Err(TIMED_OUT.into())).0, "error"),
                "error" => assert_eq!(ticket.settle(Err(CLOSED.into())).0, "error"),
                "shutdown" => manager.shutdown(),
                _ => drop(ticket),
            }
            assert!(manager.clipboard.owned.lock().unwrap().is_none(), "{path}");
            let slot = manager.active.lock().unwrap();
            if let Some(job) = slot.as_ref() {
                assert!(
                    job.credentials.password.is_none() && job.credentials.totp_secret.is_none(),
                    "{path}"
                );
            } else {
                assert_eq!(path, "drop");
            }
        }
    }

    #[test]
    fn shutdown_retries_a_busy_clipboard_and_retires_credentials() {
        static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
        ATTEMPTS.store(0, Ordering::Relaxed);
        let manager = Arc::new(Manager {
            active: Mutex::default(),
            clipboard: Arc::new(Clipboard {
                owned: Mutex::default(),
                clear_entry: |_| ATTEMPTS.fetch_add(1, Ordering::Relaxed) >= 2,
            }),
        });
        let ticket = manager
            .reserve_with_credentials(
                "profile",
                Credentials::new(Some("fixture".into()), Some("seed".into())),
            )
            .unwrap();
        *manager.clipboard.owned.lock().unwrap() = Some(ClipboardEntry {
            session_id: ticket.id,
            sequence: 9,
            window: 0,
        });

        manager.shutdown();

        assert_eq!(ATTEMPTS.load(Ordering::Relaxed), 3);
        assert!(manager.clipboard.owned.lock().unwrap().is_none());
        let active = manager.active.lock().unwrap();
        let job = active.as_ref().unwrap();
        assert!(job.credentials.password.is_none() && job.credentials.totp_secret.is_none());
    }

    #[tokio::test]
    async fn cancel_retries_busy_clipboard_without_waiting_for_ttl() {
        static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
        ATTEMPTS.store(0, Ordering::Relaxed);
        let manager = Arc::new(Manager {
            active: Mutex::default(),
            clipboard: Arc::new(Clipboard {
                owned: Mutex::default(),
                clear_entry: |_| ATTEMPTS.fetch_add(1, Ordering::Relaxed) >= 2,
            }),
        });
        let ticket = manager
            .reserve_with_credentials("profile", Credentials::new(Some("secret".into()), None))
            .unwrap();
        *manager.clipboard.owned.lock().unwrap() = Some(ClipboardEntry {
            session_id: ticket.id,
            sequence: 42,
            window: 0,
        });
        assert!(manager.cancel(Some(ticket.id), None));
        timeout(Duration::from_secs(2), async {
            while manager.clipboard.owned.lock().unwrap().is_some() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("clipboard should clear shortly after release without waiting 30s");
        assert!(ATTEMPTS.load(Ordering::Relaxed) >= 3);
    }

    #[test]
    fn metadata_only_or_error_updates_do_not_confirm_account_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("codex_1.json");
        let capture = || AccountSnapshot::capture(dir.path(), vec!["codex_1".into()]).unwrap();
        write(&path, &json!({"id":"codex_1","email":"u@example.invalid","tokens":{"access_token":"old","refresh_token":"old"},"last_checked":1}));
        let before = capture();
        let at_delivery = capture();
        // Metadata touch without credential change must NOT confirm exchange
        write(&path, &json!({"id":"codex_1","email":"u@example.invalid","tokens":{"access_token":"old","refresh_token":"old"},"last_checked":2,"updated_at":999}));
        assert!(capture().changed_ids(&before, &at_delivery).is_empty());
        // Error recorded during exchange must NOT confirm even if file changed
        write(&path, &json!({"id":"codex_1","email":"u@example.invalid","tokens":{"access_token":"new","refresh_token":"new"},"last_error":"invalid_grant"}));
        assert!(capture().changed_ids(&before, &at_delivery).is_empty());
        // Real credential update with no error confirms exchange
        write(&path, &json!({"id":"codex_1","email":"u@example.invalid","tokens":{"access_token":"new","refresh_token":"new"},"last_checked":3}));
        assert_eq!(capture().changed_ids(&before, &at_delivery), ["codex_1"]);
    }

    fn authorization(endpoint: &str, redirect: &str) -> String {
        let mut url = Url::parse(endpoint).unwrap();
        url.query_pairs_mut().extend_pairs([
            ("client_id", CODEX_CLIENT),
            ("state", "test-token"),
            ("response_type", "code"),
            ("redirect_uri", redirect),
            ("code_challenge_method", "S256"),
            ("code_challenge", &"X".repeat(43)),
        ]);
        url.to_string()
    }

    fn wrapper(inner: &str) -> String {
        let mut url = Url::parse("https://chatgpt.com/codex/desktop-auth").unwrap();
        url.query_pairs_mut().append_pair("authorize_url", inner);
        url.to_string()
    }

    fn pending() -> Value {
        json!({
            "auth_url":authorization(AUTH, LOCAL), "login_id":"id-1", "port":1455,
            "state":"test-token", "expires_at":crate::now()+600, "code":null,
        })
    }

    fn write(path: &Path, file: &Value) {
        fs::write(path, format!("\u{feff}{file}")).unwrap();
    }

    #[test]
    fn only_explicit_oauth_endpoints_and_valid_wrappers() {
        let good = authorization(AUTH, LOCAL);
        for url in [
            good.clone(),
            wrapper(&good),
            authorization(
                "https://auth0.openai.com/authorize",
                "http://127.0.0.1:1455/auth/callback",
            ),
        ] {
            assert!(validate_oauth_url(&url, 1455).is_some());
        }
        for endpoint in [
            "http://auth.openai.com/oauth/authorize",
            "https://openai.com/oauth/authorize",
            "https://login.openai.com/oauth/authorize",
            "https://auth.openai.com.evil.invalid/oauth/authorize",
            "https://auth.openai.com:1443/oauth/authorize",
            "https://user@auth.openai.com/oauth/authorize",
            "https://@auth.openai.com/oauth/authorize",
            "https://auth.openai.com:443@evil.invalid/oauth/authorize",
            "https://auth.openai.com/other/../oauth/authorize",
            "https://auth.openai.com/oauth/authorize/",
            "https://chatgpt.com/auth",
            "https://auth.openai.com/login",
        ] {
            let raw = good.replacen(AUTH, endpoint, 1);
            assert!(validate_oauth_url(&raw, 1455).is_none(), "{endpoint}");
            assert!(validate_oauth_url(&wrapper(&raw), 1455).is_none());
        }
        for bad in [
            wrapper("abc"),
            wrapper(&wrapper(&good)),
            format!("{}&next=other", wrapper(&good)),
            format!("{good}#anything"),
            format!("{good}\n"),
        ] {
            assert!(validate_oauth_url(&bad, 1455).is_none());
        }
    }

    #[test]
    fn reject_missing_ambiguous_or_mismatched_oauth_parameters() {
        let raw = authorization(AUTH, LOCAL);
        for key in [
            "client_id",
            "state",
            "response_type",
            "code_challenge_method",
            "code_challenge",
            "redirect_uri",
        ] {
            assert!(validate_oauth_url(&raw.replace(&format!("{key}="), "missing="), 1455).is_none());
            assert!(validate_oauth_url(&format!("{raw}&{key}=other"), 1455).is_none());
        }
        for bad in [
            raw.replace(CODEX_CLIENT, "different"),
            raw.replace("test-token", ""),
            raw.replace("S256", "plain"),
            raw.replace(&"X".repeat(43), "bad"),
            format!("{raw}&%73tate=other"),
            format!("{raw}&error=denied"),
            raw.replace("response_type=code", "response_type=token"),
        ] {
            assert!(validate_oauth_url(&bad, 1455).is_none());
        }
        for redirect in [
            "http://evil.invalid:1455/auth/callback",
            "https://localhost:1455/auth/callback",
            "http://localhost:1456/auth/callback",
            "http://localhost:1455/unrelated",
            "http://127.0.0.2:1455/auth/callback",
            "http://127.1:1455/auth/callback",
            "http://name@localhost:1455/auth/callback",
            "http://localhost:1455/auth/callback?x=1",
        ] {
            assert!(
                validate_oauth_url(&authorization(AUTH, redirect), 1455).is_none(),
                "{redirect}"
            );
        }
    }

    #[test]
    fn exact_callback_requires_state_and_one_code_without_error() {
        let (_, target) = validate_oauth_url(&authorization(AUTH, LOCAL), 1455).unwrap();
        let ok = format!("{LOCAL}?code=sample&state=test-token");
        assert!(target.accepts(&ok));
        for bad in [
            ok.replace("localhost", "localhost.example"),
            ok.replace("localhost", "127.0.0.1"),
            ok.replace("localhost", "@localhost"),
            ok.replace("1455", "9000"),
            ok.replace("http:", "https:"),
            ok.replace("/auth/callback", "/other"),
            ok.replace("test-token", "different"),
            ok.replace("sample", ""),
            format!("{ok}&error=access_denied"),
            format!("{ok}&%65rror="),
            format!("{ok}#error=1"),
            format!("{ok}&code=again"),
            format!("{ok}&state=test-token"),
            format!("{LOCAL}?state=test-token"),
            format!("{LOCAL}?code=sample"),
        ] {
            assert!(!target.accepts(&bad), "{bad}");
        }
    }

    #[test]
    fn callback_requires_the_exact_pinned_top_level_document_before_delivery() {
        let (_, target) = validate_oauth_url(&authorization(AUTH, LOCAL), 1455).unwrap();
        let url = format!("{LOCAL}?code=sample&state=test-token");
        let tab = json!({"context":"original","parent":null,"url":url});
        let tree = json!({"contexts":[tab]});
        let received = [callback_id(&url)];
        assert_eq!(
            bound_callback(&tree, "original", &target, &received).unwrap().code,
            "sample"
        );
        assert!(bound_callback(&tree, "popup", &target, &received).is_err());
        assert!(bound_callback(&tree, "original", &target, &[]).is_err());
        assert!(bound_callback(
            &tree,
            "original",
            &target,
            &[callback_id(&url.replace("sample", "other"))]
        )
        .is_err());
        for bad in [
            json!({"contexts":[]}),
            json!({"contexts":[tab,{"context":"popup","parent":null,"url":url}]}),
            json!({"contexts":[{"context":"original","parent":"outer","url":url}]}),
            json!({"contexts":[{"context":"original","parent":null,"url":AUTH}]}),
            json!({"contexts":[{"context":"original","parent":null,"url":url,"originalOpener":"popup"}]}),
        ] {
            assert!(bound_callback(&bad, "original", &target, &received).is_err());
        }
        let other = url.replace("test-token", "other-state");
        let tree = json!({"contexts":[{"context":"original","parent":null,"url":other}]});
        assert!(bound_callback(&tree, "original", &target, &[callback_id(&other)]).is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_popup_cannot_forward_or_consume_the_pinned_tabs_callback() {
        let desktop = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let filter = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = desktop.local_addr().unwrap().port();
        let target = Callback {
            address: format!("http://127.0.0.1:{port}/auth/callback"),
            port,
            state: "transaction".into(),
        };
        let original = format!("{}?code=original&state=transaction", target.address);
        let popup = original.replace("original", "popup");
        let pid = std::process::id();
        let observe = async {
            for url in [&popup, &original] {
                let mut client = TcpStream::connect(filter.local_addr().unwrap()).await.unwrap();
                client
                    .write_all(format!("GET {url} HTTP/1.1\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut html = String::new();
                client.read_to_string(&mut html).await.unwrap();
                assert!(html.contains("content=\"receipt\"") && !html.contains("code="));
                assert!(timeout(Duration::from_millis(40), desktop.accept()).await.is_err());
            }
            Ok(())
        };
        let received = timeout(
            Duration::from_secs(3),
            callback_filter(&filter, pid, &target, "receipt", || Ok(()), observe),
        )
        .await
        .unwrap()
        .unwrap();
        let wrong = json!({"contexts":[{"context":"popup","url":popup,"parent":null}]});
        assert!(bound_callback(&wrong, "pinned", &target, &received).is_err());
        let tree = json!({"contexts":[{"context":"pinned","url":original,"parent":null}]});
        let bound = bound_callback(&tree, "pinned", &target, &received).unwrap();
        let respond = async {
            let (mut client, _) = desktop.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut client).read_line(&mut line).await.unwrap();
            assert_eq!(line, "GET /auth/callback?code=original&state=transaction HTTP/1.1\r\n");
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };
        let (result, _) = timeout(Duration::from_secs(3), async {
            tokio::join!(relay_callback(&target, &bound, pid, || Ok(())), respond)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn callback_relay_checks_the_socket_owner_and_sends_only_one_sanitized_get() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Callback {
            address: format!("http://localhost:{port}/auth/callback"),
            port,
            state: "fixture".into(),
        };
        let path = "/auth/callback?state=fixture&code=sample";
        let url = format!("http://localhost:{port}{path}");
        let pid = std::process::id();
        let bound = BoundCallback {
            url: url.clone(),
            code: "sample".into(),
        };
        let invalid = BoundCallback {
            url: format!("{url}&error="),
            code: "sample".into(),
        };
        assert!(relay_callback(&target, &bound, pid + 1, || panic!("wrong owner"))
            .await
            .is_err());
        assert!(relay_callback(&target, &invalid, pid, || panic!("invalid callback"))
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(50), listener.accept()).await.is_err());

        // A stop or a missing request at the final check must not leak a GET.
        let refused = relay_callback(&target, &bound, pid, || Err(CANCELLED.into())).await;
        assert_eq!(refused.unwrap_err(), CANCELLED);
        let (mut client, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);

        for (status, success) in [
            ("HTTP/1.1 200 OK", true),
            ("HTTP/1.1 403 Forbidden", false),
            ("invalid 200", false),
        ] {
            let server = async {
                let (mut client, _) = listener.accept().await.unwrap();
                let expected = format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n");
                let mut bytes = vec![0; expected.len()];
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, expected.as_bytes());
                client
                    .write_all(format!("{status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
            };
            let (result, _) = timeout(Duration::from_secs(3), async {
                tokio::join!(relay_callback(&target, &bound, pid, || Ok(())), server)
            })
            .await
            .unwrap();
            assert_eq!(result.is_ok(), success);
        }
    }

    #[tokio::test]
    async fn http_filter_ignores_headers_and_pipelining_and_rejects_non_get_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("{LOCAL}?state=fixture&code=sample");
        for (method, expected) in [("GET", Some(url.clone())), ("POST", None), ("CONNECT", None)] {
            let mut writer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut reader, _) = listener.accept().await.unwrap();
            let wire = format!("{method} {url} HTTP/1.1\r\nCookie: sample\r\n\r\nGET /admin HTTP/1.1\r\n\r\n");
            writer.write_all(wire.as_bytes()).await.unwrap();
            writer.shutdown().await.unwrap();
            assert_eq!(read_get(&mut reader).await, expected);
        }
    }

    #[test]
    fn only_status_metadata_crosses_ipc() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let mut file = pending();
        file["expires_at"] = json!(1120);
        write(&path, &file);
        let request = Request::pending(&path, 1000, None, Some("id-1")).unwrap();
        assert_eq!(
            json!(request.summary(1000)),
            json!({"available":true,"login_id":"id-1","expires_in":120})
        );
        assert_eq!(
            json!(PendingOAuth::default()),
            json!({"available":false,"login_id":null,"expires_in":null})
        );
        let event = LoginStatusEvent {
            session_id: 17,
            email: "u@example.invalid",
            stage: "opening",
            message: "test",
        };
        assert_eq!(
            json!(event),
            json!({"session_id":17,"email":"u@example.invalid","stage":"opening","message":"test"})
        );
        assert!(Request::pending(&path, 1120, None, None).is_err());
    }

    #[test]
    fn pending_poll_distinguishes_inactive_requests_from_read_and_parse_errors() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let poll = || pending_summary(root.path(), &path, 1000);
        assert!(!poll().unwrap().available);
        assert_eq!(
            pending_summary(root.path(), root.path(), 1000).err().unwrap(),
            PENDING_READ_ERROR
        );
        fs::write(&path, b"{\"code\":\"private\"").unwrap();
        assert_eq!(poll().err().unwrap(), PENDING_PARSE_ERROR);
        fs::write(&path, [0xff]).unwrap();
        assert_eq!(poll().err().unwrap(), PENDING_READ_ERROR);

        let mut file = pending();
        file["expires_at"] = json!(1000);
        write(&path, &file);
        assert!(!poll().unwrap().available);
        file["expires_at"] = json!(1120);
        file["code"] = json!("complete");
        write(&path, &file);
        assert!(!poll().unwrap().available);
        file["code"] = Value::Null;
        write(&path, &file);
        assert_eq!(
            json!(poll().unwrap()),
            json!({"available":true,"login_id":"id-1","expires_in":120})
        );
        Request::pending(&path, 1000, None, None)
            .unwrap()
            .consume(root.path())
            .unwrap();
        assert!(!poll().unwrap().available);
    }

    #[test]
    fn manual_link_matches_only_the_validated_inner_url_and_keeps_cockpits_entry_point() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let inner = authorization(AUTH, LOCAL);
        let wrapped = format!("{}&no_universal_links=1", wrapper(&inner));
        let mut file = pending();
        for (entry, pasted) in [(&wrapped, &inner), (&inner, &wrapped)] {
            file["auth_url"] = json!(entry);
            write(&path, &file);
            let request = Request::pending(&path, 0, Some(pasted), Some("id-1")).unwrap();
            assert_eq!(request.url.as_str(), entry);
            assert!(Request::pending(&path, 0, Some(pasted), Some("id-2")).is_err());
            for other in [
                inner.replace("test-token", "other"),
                inner.replace(&"X".repeat(43), &"Y".repeat(43)),
                inner.replace("localhost", "127.0.0.1"),
                format!("{inner}&state=duplicate"),
                format!("{wrapped}&next=other"),
            ] {
                assert!(Request::pending(&path, 0, Some(&other), None).is_err());
            }
        }
    }

    #[test]
    fn manual_link_cannot_borrow_a_different_pending_transaction() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let url = authorization(AUTH, LOCAL);
        assert!(Request::pending(&path, 0, Some(&url), None).is_err());
        write(&path, &pending());
        assert!(Request::pending(&path, 0, Some(&url), Some("id-1")).is_ok());
        assert!(Request::pending(&path, 0, Some(&url), Some("id-2")).is_err());
        assert!(Request::pending(&path, 0, Some(&url.replace("test-token", "other")), None).is_err());
        for (key, value) in [
            ("port", json!(1456)),
            ("state", json!("different")),
            ("login_id", json!("")),
            ("code", json!("already")),
            ("error", json!("denied")),
        ] {
            let mut file = pending();
            file[key] = value;
            write(&path, &file);
            assert!(Request::pending(&path, 0, None, None).is_err(), "{key}");
        }
    }

    #[test]
    fn replay_marker_is_exclusive_and_contains_no_request_or_account_data() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        write(&path, &pending());
        let request = Request::pending(&path, 0, None, None).unwrap();
        assert!(!request.is_used(root.path()).unwrap());
        request.consume(root.path()).unwrap();
        let second = Request::pending(&path, 0, None, None).unwrap();
        assert!(second.is_used(root.path()).unwrap());
        assert_eq!(second.consume(root.path()).unwrap_err(), CONSUMED);
        for marker in request.markers(root.path()) {
            assert_eq!(fs::metadata(marker).unwrap().len(), 0);
        }
        let mut file = pending();
        file["login_id"] = json!("id-2");
        write(&path, &file);
        assert!(Request::pending(&path, 0, None, None)
            .unwrap()
            .is_used(root.path())
            .unwrap());
        file["auth_url"] = json!(authorization(AUTH, LOCAL).replace("test-token", "new-token"));
        file["state"] = json!("new-token");
        write(&path, &file);
        Request::pending(&path, 0, None, None)
            .unwrap()
            .consume(root.path())
            .unwrap();
    }

    #[test]
    fn pending_replacement_corruption_and_io_errors_never_signal_an_exchange() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let mut file = pending();
        write(&path, &file);
        let request = Request::pending(&path, 0, None, None).unwrap();
        assert_eq!(request.exchange(&path, "fixture").unwrap(), Exchange::Pending);
        file["login_id"] = json!("id-2");
        write(&path, &file);
        assert_eq!(request.exchange(&path, "fixture").unwrap_err(), REPLACED);
        file["login_id"] = json!("id-1");
        file["auth_url"] = json!(authorization(AUTH, LOCAL).replace("test-token", "other"));
        file["state"] = json!("other");
        write(&path, &file);
        assert_eq!(request.exchange(&path, "fixture").unwrap_err(), REPLACED);
        fs::write(&path, b"broken").unwrap();
        assert!(request.exchange(&path, "fixture").is_err());
        assert!(request.exchange(root.path(), "fixture").is_err());
    }

    #[tokio::test]
    async fn only_a_confirmed_login_enrolls_the_changed_workspace_and_cli_failure_is_harmless() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let first = root.path().join("codex_a.json");
        let second = root.path().join("codex_b.json");
        for case in ["new", "renew", "cli_error", "replaced", "ambiguous"] {
            write(&path, &pending());
            let request = Request::pending(&path, 0, None, None).unwrap();
            let capture = |ids: &[&str]| {
                AccountSnapshot::capture(root.path(), ids.iter().map(|id| id.to_string()).collect()).unwrap()
            };
            write(&first, &json!({"tokens":{"access_token":"original-a"}}));
            write(&second, &json!({"tokens":{"access_token":"original-b"}}));
            let ids: &[&str] = if case == "new" { &[] } else { &["codex_a", "codex_b"] };
            let before = capture(ids);
            let at_delivery = capture(ids);
            let delivery = async {
                fs::remove_file(&path).unwrap();
                write(&second, &json!({"tokens":{"access_token":"renewed-b"}}));
                if case == "ambiguous" {
                    write(&first, &json!({"tokens":{"access_token":"renewed-a"}}));
                }
                Ok(())
            };
            let result = request.confirm(&path, "fixture", browser_open(), delivery, || async {
                let after = capture(if case == "new" { &["codex_b"] } else { &["codex_b", "codex_a"] });
                if case == "replaced" {
                    let mut replacement = pending();
                    replacement["login_id"] = json!("other");
                    write(&path, &replacement);
                }
                Ok(after.changed_ids(&before, &at_delivery))
            }).await;
            let ticket = Arc::new(Manager::default()).reserve("active").unwrap();
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut add = None;
            let terminal = ticket.settle(result.map(|member| {
                let events = events.clone();
                add = member.map(|id| move || {
                    events.lock().unwrap().push(id);
                    if case == "cli_error" { Err("private CLI output".into()) } else { Ok(()) }
                });
            }));
            ticket.release();
            publish_login(terminal, add, |stage, message| {
                events.lock().unwrap().push(stage.to_owned());
                if stage == "error" {
                    assert_eq!(message, REPLACED);
                } else {
                    assert!(message.contains("Native API") && !message.contains("private CLI output"));
                }
            }).await;
            let expected: &[&str] = match case {
                "replaced" => &["error"],
                "ambiguous" => &["done", "pool_warning"],
                "cli_error" => &["done", "codex_b", "pool_warning"],
                _ => &["done", "codex_b", "pool_updated"],
            };
            assert_eq!(events.lock().unwrap().as_slice(), expected, "{case}");
        }
    }

    #[tokio::test]
    async fn confirmation_requires_both_the_original_exchange_and_a_positive_cli_check() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let file = pending();
        write(&path, &file);
        let request = Request::pending(&path, 0, None, None).unwrap();
        let limit = Duration::from_millis(100);
        let positive = || async { Ok(vec!["codex_1".into()]) };
        assert!(
            timeout(limit, request.confirm(&path, "fixture", browser_open(), async { Ok(()) }, positive))
                .await
                .is_err()
        );
        fs::remove_file(&path).unwrap();
        let missing = request.confirm(
            &path,
            "fixture",
            browser_open(),
            async { panic!("delivered to a missing request") },
            positive,
        );
        assert_eq!(missing.await.unwrap_err(), INVALID);
        let deliver = |code| async {
            let mut coded = file.clone();
            coded["code"] = code;
            write(&path, &coded);
            Ok(())
        };
        write(&path, &file);
        assert_eq!(
            request
                .confirm(&path, "fixture", browser_open(), deliver(json!("different")), positive)
                .await
                .unwrap_err(),
            CALLBACK_ERROR
        );
        write(&path, &file);
        assert!(
            timeout(
                limit,
                request.confirm(&path, "fixture", browser_open(), deliver(json!("fixture")), positive)
            )
            .await
            .is_err(),
            "a pending code is not an exchange"
        );
        for (cli, replace) in [
            (Ok(true), false),
            (Err(CLI_ERROR.to_owned()), false),
            (Ok(true), true),
            (Ok(false), false),
        ] {
            write(&path, &file);
            let confirm = request.confirm(&path, "fixture", browser_open(), deliver(json!("fixture")), || {
                if replace {
                    let mut replacement = pending();
                    replacement["login_id"] = json!("other");
                    write(&path, &replacement);
                }
                std::future::ready(cli.clone().map(|ok| if ok { vec!["codex_1".into()] } else { vec![] }))
            });
            let clear = async { fs::remove_file(&path).unwrap() };
            // Poll the observer once before clearing, independent of timer resolution.
            let (result, _) = tokio::join!(biased; timeout(limit, confirm), clear);
            match (cli, replace) {
                (_, true) => assert_eq!(result.unwrap().unwrap_err(), REPLACED),
                (Ok(false), _) => assert!(result.is_err()),
                (Err(_), _) => assert_eq!(result.unwrap().unwrap_err(), CLI_ERROR),
                (Ok(true), _) => assert_eq!(result.unwrap().unwrap().as_deref(), Some("codex_1")),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closing_the_browser_only_interrupts_an_unfinished_delivery() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        for delivered_first in [false, true] {
            write(&path, &pending());
            let request = Request::pending(&path, 0, None, None).unwrap();
            let exited = sleep(Duration::from_millis(100));
            let delivery = async {
                sleep(Duration::from_millis(if delivered_first { 10 } else { 200 })).await;
                Ok(())
            };
            let confirm = request.confirm(&path, "fixture", exited, delivery, || async {
                assert!(delivered_first);
                Ok(vec!["codex_1".into()])
            });
            let clear = async {
                sleep(Duration::from_millis(300)).await;
                fs::remove_file(&path).unwrap();
            };
            let (result, _) = tokio::join!(confirm, clear);
            assert_eq!(result, if delivered_first { Ok(Some("codex_1".into())) } else { Err(CLOSED.into()) });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn confirmation_releases_the_reservation_before_the_ui_fallback_even_if_a_step_stalls() {
        let manager = Arc::new(Manager::default());
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        for stall in ["delivery", "clear", "account"] {
            write(&path, &pending());
            let request = Request::pending(&path, 0, None, None).unwrap();
            let ticket = manager.reserve("active").unwrap();
            let delivery = async {
                ticket.begin_delivery()?;
                match stall {
                    "delivery" => std::future::pending::<()>().await,
                    "account" => fs::remove_file(&path).unwrap(),
                    _ => {}
                }
                Ok(())
            };
            let start = Instant::now();
            let confirm = request.confirm(&path, "fixture", browser_open(), delivery, std::future::pending);
            let result = timeout(Duration::from_secs(34), ticket.during(confirm)).await
                .expect("confirmation still owns the slot when the UI is about to unlock");
            assert_eq!(ticket.settle(result.map(drop)).0, "error");
            assert!((30..34).contains(&start.elapsed().as_secs()));
            ticket.release();
            assert!(manager.reserve("next").is_ok());
        }
    }

    #[test]
    fn pending_poll_retries_a_partial_write_and_still_validates_the_new_contents() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        for valid in [true, false] {
            let mut file = pending();
            if !valid {
                file["state"] = json!("foreign");
            }
            fs::write(&path, b"{").unwrap();
            let mut attempts = 0;
            let result = snapshot_with_backoff(&path, |_| {
                attempts += 1;
                write(&path, &file);
            });
            assert_eq!(attempts, 1);
            if valid {
                assert_eq!(result.unwrap().unwrap().0.login_id, "id-1");
            } else {
                assert_eq!(result.err().unwrap(), INVALID);
            }
        }
        fs::write(&path, b"{").unwrap();
        let mut waited = Duration::ZERO;
        let result = snapshot_with_backoff(&path, |delay| waited += delay);
        assert_eq!(result.err().unwrap(), PENDING_PARSE_ERROR);
        assert!(waited > Duration::ZERO && waited < Duration::from_millis(150));
    }

    #[tokio::test]
    async fn fast_clear_requires_successful_delivery_and_the_new_email() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let file = pending();
        write(&path, &file);
        let request = Request::pending(&path, 0, None, None).unwrap();
        for (accepted, present) in [(false, true), (true, false), (true, true)] {
            write(&path, &file);
            let delivered = std::cell::Cell::new(false);
            let delivery = async {
                // Force the observer to miss the short-lived code entirely.
                tokio::task::yield_now().await;
                let mut coded = file.clone();
                coded["code"] = json!("fixture");
                write(&path, &coded);
                fs::remove_file(&path).unwrap();
                if !accepted {
                    return Err(CALLBACK_ERROR.to_owned());
                }
                delivered.set(true);
                Ok(())
            };
            let confirm = request.confirm(&path, "fixture", browser_open(), delivery, || {
                assert!(delivered.get());
                std::future::ready(Ok(if present { vec!["codex_1".into()] } else { vec![] }))
            });
            let result = timeout(Duration::from_millis(200), confirm).await;
            match (accepted, present) {
                (false, _) => assert_eq!(result.unwrap().unwrap_err(), CALLBACK_ERROR),
                (true, false) => assert!(result.is_err()),
                (true, true) => assert_eq!(result.unwrap().unwrap().as_deref(), Some("codex_1")),
            }
        }
    }

    #[test]
    fn cli_checks_only_exact_codex_account_email_fields() {
        let email = "u@example.invalid";
        let data = json!([
            {"id":"codex_1", "email":"not-u@example.invalid","note":email},
            {"id":"other_1","email":email},
            {"id":"codex_../../x","email":email},
            {"id":"codex_2","nested":{"email":email}}
        ]);
        assert!(account_ids(data.to_string().as_bytes(), email).unwrap().is_empty());
        assert_eq!(
            account_ids(br#"[{"id":"codex_1","email":"U@EXAMPLE.INVALID"}]"#, email).unwrap(),
            ["codex_1"]
        );
        for malformed in [
            r#"{"email":"u@example.invalid"}"#,
            "not json",
            r#"[{"email":"u@example.invalid"}]"#,
        ] {
            assert_eq!(account_ids(malformed.as_bytes(), email).unwrap_err(), CLI_ERROR);
        }
    }

    #[test]
    fn renewal_requires_a_change_to_the_same_account_after_delivery() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let account = dir.join("codex_a.json");
        let other = dir.join("codex_b.json");
        let capture =
            |ids: &[&str]| AccountSnapshot::capture(dir, ids.iter().map(|id| id.to_string()).collect()).unwrap();
        let absent = capture(&[]);
        assert!(AccountSnapshot::capture(dir, vec!["codex_a".into()]).is_err());
        write(&account, &json!({"revision":1}));
        write(&other, &json!({"revision":2}));
        let before = capture(&["codex_a", "codex_b"]);
        write(&account, &json!({"revision":3}));
        let at_delivery = capture(&["codex_a", "codex_b"]);
        // Even a new mtime, a changed row order or an independent import is insufficient.
        write(&account, &json!({"revision":3}));
        let unchanged = capture(&["codex_b", "codex_a"]);
        assert!(unchanged.changed_ids(&before, &at_delivery).is_empty());
        assert!(unchanged.changed_ids(&absent, &at_delivery).is_empty());
        assert!(capture(&["codex_b"]).changed_ids(&before, &at_delivery).is_empty());
        assert!(absent.changed_ids(&before, &at_delivery).is_empty());
        write(&dir.join("codex_c.json"), &json!({"revision":4}));
        assert!(capture(&["codex_c"]).changed_ids(&before, &at_delivery).is_empty());
        write(&account, &json!({"revision":1}));
        assert!(capture(&["codex_a"]).changed_ids(&before, &at_delivery).is_empty());
        write(&other, &json!({"revision":5}));
        assert_eq!(capture(&["codex_a", "codex_b"]).changed_ids(&before, &at_delivery), ["codex_b"]);
    }

    #[tokio::test]
    async fn cleared_request_and_existing_email_do_not_confirm_a_rejected_renewal() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        let account = root.path().join("codex_1.json");
        let capture = || {
            let ids = account_ids(
                br#"[{"id":"codex_1","email":"u@example.invalid"}]"#,
                "u@example.invalid",
            )?;
            AccountSnapshot::capture(root.path(), ids)
        };
        write(&account, &json!({"revision":1}));
        let before = capture().unwrap();
        for renewed in [false, true] {
            write(&path, &pending());
            let request = Request::pending(&path, 0, None, None).unwrap();
            let at_delivery = capture().unwrap();
            let delivery = async {
                fs::remove_file(&path).unwrap();
                if renewed {
                    write(&account, &json!({"revision":2}));
                }
                Ok(())
            };
            let confirm = request.confirm(&path, "fixture", browser_open(), delivery, || async {
                Ok(capture()?.changed_ids(&before, &at_delivery))
            });
            let result = timeout(Duration::from_millis(200), confirm).await;
            if renewed {
                assert_eq!(result.unwrap().unwrap().as_deref(), Some("codex_1"));
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn concurrent_starts_have_exactly_one_owner() {
        let manager = Arc::new(Manager::default());
        let start = Arc::new(Barrier::new(12));
        let threads: Vec<_> = (0..12)
            .map(|_| {
                let manager = manager.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    manager.reserve("profile")
                })
            })
            .collect();
        let tickets: Vec<_> = threads.into_iter().filter_map(|t| t.join().unwrap().ok()).collect();
        assert_eq!(tickets.len(), 1);
        assert!(manager.reserve("other").is_err());
        drop(tickets);
        assert!(manager.reserve("other").is_ok());
    }

    #[tokio::test]
    async fn cancellation_interrupts_preflight_and_keeps_slot_until_cleanup() {
        let manager = Arc::new(Manager::default());
        let ticket = manager.reserve("first").unwrap();
        assert!(!manager.cancel(Some(ticket.id + 1), None));
        assert!(!manager.cancel(None, Some("other")));
        let wait = ticket.during(std::future::pending::<R<()>>());
        let cancel = async {
            tokio::task::yield_now().await;
            assert!(manager.cancel(Some(ticket.id), None));
            assert!(!manager.cancel(Some(ticket.id), None));
        };
        let (result, _) = timeout(Duration::from_secs(2), async { tokio::join!(wait, cancel) })
            .await
            .unwrap();
        assert_eq!(result.unwrap_err(), CANCELLED);
        assert!(ticket.while_active::<()>(|| panic!("launched after stop")).is_err());
        assert!(manager.reserve("second").is_err());
        assert!(ticket.release());
        let second = manager.reserve("second").unwrap();
        assert!(!manager.cancel(Some(ticket.id), None));
        drop(ticket);
        assert!(manager.reserve("third").is_err());
        assert!(second.check().is_ok());
        assert!(manager.cancel(None, Some("second")));
        assert!(second.check().is_err());
    }

    #[tokio::test]
    async fn stop_before_the_first_preflight_poll_accepts_none_or_the_reserved_id() {
        let manager = Arc::new(Manager::default());
        for use_id in [false, true] {
            let ticket = manager.reserve("active").unwrap();
            assert!(!manager.cancel(Some(ticket.id + 1), None));
            assert!(manager.cancel(use_id.then_some(ticket.id), None));
            let result: R<()> = ticket.during(async { panic!("preflight ran after stop") }).await;
            assert_eq!(result.as_ref().unwrap_err(), CANCELLED);
            assert_eq!(ticket.settle(result).0, "cancelled");
            assert!(ticket.while_active::<()>(|| panic!("launched after stop")).is_err());
        }
    }

    #[tokio::test]
    async fn cancellation_stops_confirmation_and_delivery_retires_clipboard_access() {
        let manager = Arc::new(Manager::default());
        let cancelled = manager.reserve("active").unwrap();
        assert!(manager.cancel(Some(cancelled.id), None));
        assert_eq!(cancelled.begin_delivery().unwrap_err(), CANCELLED);
        drop(cancelled);

        let waiting = manager.reserve("active").unwrap();
        waiting.begin_delivery().unwrap();
        let (result, _) = tokio::join!(waiting.during(std::future::pending::<R<()>>()), async {
            assert!(manager.cancel(Some(waiting.id), None));
        });
        assert_eq!(result.unwrap_err(), CANCELLED);
        drop(waiting);

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pending.json");
        for success in [true, false] {
            let ticket = manager.reserve("active").unwrap();
            write(&path, &pending());
            let request = Request::pending(&path, 0, None, None).unwrap();
            let delivery = async {
                ticket.begin_delivery()?;
                fs::remove_file(&path).unwrap();
                Ok(())
            };
            let confirm = request.confirm(&path, "fixture", browser_open(), delivery, || async {
                assert_eq!(
                    manager.assist_if_active(ticket.id, ticket.deadline, Stage::Email, "", |_| panic!()).unwrap_err(),
                    CANCELLED
                );
                assert!(manager.reserve("other").is_err());
                tokio::task::yield_now().await;
                if success {
                    Ok(vec!["codex_1".into()])
                } else {
                    Err(CLI_ERROR.into())
                }
            });
            let result = ticket.during(confirm).await;
            let terminal = ticket.settle(result.map(drop));
            if success {
                assert_eq!(terminal.0, "done");
            } else {
                assert_eq!(terminal, ("error", CLI_ERROR.to_owned()));
            }
        }
    }

    #[tokio::test]
    async fn late_stop_cannot_override_done_during_cleanup() {
        let manager = Arc::new(Manager::default());
        let ticket = manager.reserve("active").unwrap();
        let confirmed = ticket.during(async { Ok(()) }).await;
        let terminal = ticket.settle(confirmed);
        tokio::task::yield_now().await;
        assert!(!manager.cancel(Some(ticket.id), None));
        assert!(!manager.cancel(None, None));
        assert!(manager.reserve("next").is_err());
        assert!(!ticket.release());
        assert_eq!(terminal.0, "done");
        assert!(manager.reserve("next").is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_start_is_allowed_until_the_session_deadline() {
        let ticket = Arc::new(Manager::default()).reserve("any").unwrap();
        ticket
            .during(async {
                sleep(Duration::from_secs(60)).await;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            ticket.during(std::future::pending::<R<()>>()).await.unwrap_err(),
            TIMED_OUT
        );
        assert_eq!(ticket.during(async { Ok(()) }).await.unwrap_err(), TIMED_OUT);
    }

    #[test]
    fn no_implicit_context_switch_or_untrusted_initial_document() {
        let tab = json!({"context":"original","url":"about:blank","parent":null});
        assert_eq!(initial_context(&json!({"contexts":[tab]})).unwrap(), "original");
        let private = json!({"context":"private","url":"about:privatebrowsing","parent":null});
        assert_eq!(initial_context(&json!({"contexts":[private]})).unwrap(), "private");
        for tree in [
            json!({"contexts":[]}),
            json!({"contexts":[tab,{"context":"popup","url":"https://example.invalid/"}]}),
            json!({"contexts":[{"context":"frame","url":"about:blank","parent":"outer"}]}),
            json!({"contexts":[{"context":"initial","url":"https://chatgpt.com/"}]}),
            json!({"contexts":[{"context":null,"url":"about:blank","parent":null}]}),
            json!({"contexts":[{"context":"x","url":"about:blank","parent":null,"originalOpener":"popup"}]}),
            json!({"contexts":[{"url":"about:blank"}]}),
        ] {
            assert!(initial_context(&tree).is_err());
        }
    }

    #[test]
    fn debug_metadata_has_to_be_local_and_have_a_port() {
        assert_eq!(endpoint(r#"{"ws_host":"localhost","ws_port":49212}"#).unwrap(), 49212);
        for bad in [
            r#"{"ws_host":"localhost","ws_port":0}"#,
            r#"{"ws_host":"127.1","ws_port":12}"#,
            r#"{"ws_host":"remote.invalid","ws_port":4000}"#,
            r#"{"ws_port":42}"#,
            "{}",
        ] {
            assert!(endpoint(bad).is_err());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn browser_exit_interrupts_stalled_work_and_releases_the_profile() {
        let root = tempfile::tempdir().unwrap();
        let session = SessionDir::create(root.path(), 42).unwrap();
        let path = session.0.clone();
        let mut cmd = std::process::Command::new("cmd.exe");
        cmd.args(["/D", "/C", "exit 0"]);
        let (child, tree) = process::spawn_tied(&mut cmd).unwrap();
        let mut browser = Browser {
            child,
            tree: Some(tree),
            session,
        };
        let stalled = browser.while_running(std::future::pending::<R<()>>());
        assert_eq!(timeout(Duration::from_secs(5), stalled).await.unwrap().unwrap_err(), CLOSED);
        drop(browser);
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn wrong_listener_cannot_receive_a_websocket_handshake() {
        let root = tempfile::tempdir().unwrap();
        let session = SessionDir::create(root.path(), 42).unwrap();
        let path = session.0.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        fs::write(
            path.join("WebDriverBiDiServer.json"),
            json!({"ws_host":"localhost","ws_port":port}).to_string(),
        )
        .unwrap();
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"]);
        let (child, tree) = process::spawn_tied(&mut cmd).unwrap();
        let mut browser = Browser {
            child,
            tree: Some(tree),
            session,
        };
        assert!(matches!(Bidi::connect(&mut browser).await, Err(s) if s == UNTRUSTED));
        assert!(timeout(Duration::from_millis(50), listener.accept()).await.is_err());
        drop(browser);
        assert!(!path.exists());
    }

    #[test]
    fn isolated_profile_has_no_proxy_exclusion_cache_or_oauth_arguments() {
        let root = tempfile::tempdir().unwrap();
        let session = SessionDir::create(root.path(), 123).unwrap();
        let exe = root.path().join("camoufox.exe");
        let cmd = browser::profile_command(&exe, &session.0, 8201, &Geo::default(), "about:blank", Some(8202)).unwrap();
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_string_lossy()).collect();
        assert!(args.windows(2).any(|w| w == ["--remote-debugging-port", "0"]));
        assert!(!args
            .iter()
            .any(|arg| arg.contains("https://") || arg.contains("client_id")));
        let prefs = fs::read_to_string(session.0.join("user.js")).unwrap();
        let mut values = std::collections::HashMap::new();
        for line in prefs.lines().filter_map(|s| s.strip_prefix("user_pref(")) {
            let (key, value) = line.strip_suffix(");").unwrap().split_once(", ").unwrap();
            values.insert(key.trim_matches('"'), serde_json::from_str::<Value>(value).unwrap());
        }
        assert_eq!(values["network.proxy.http_port"], 8202);
        assert_eq!(values["network.proxy.ssl_port"], 8201);
        assert_eq!(values["network.proxy.allow_hijacking_localhost"], true);
        assert_eq!(values["network.proxy.no_proxies_on"], "");
        assert_eq!(values["network.proxy.failover_direct"], false);
        assert_eq!(values["browser.cache.disk.enable"], false);
        assert_eq!(values["browser.privatebrowsing.autostart"], true);
        let path = session.0.clone();
        drop(session);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn cockpit_https_does_not_inherit_the_profile_localhost_exceptions() {
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local.local_addr().unwrap();
        let route = crate::relay::Upstream::Direct(crate::profiles::ProxyCfg {
            host: "127.0.0.1".into(),
            port: upstream.local_addr().unwrap().port(),
            kind: "http".into(),
            user: String::new(),
            pass: String::new(),
        });
        let shared = crate::relay::Relays::default().with_launched(Arc::new(move |port, _| port == target.port()));
        let private = isolated_https(Default::default());
        let usual = shared.ensure("same", route.clone(), None).await.unwrap();
        let isolated = private.ensure("same", route, None).await.unwrap();
        assert_ne!(isolated, usual);
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        timeout(Duration::from_secs(3), async {
            let mut first = TcpStream::connect(("127.0.0.1", usual)).await.unwrap();
            first.write_all(request.as_bytes()).await.unwrap();
            let (program, _) = local.accept().await.unwrap();
            drop((program, first));
            let mut second = TcpStream::connect(("127.0.0.1", isolated)).await.unwrap();
            second.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            tokio::select! {
                _ = local.accept() => panic!("a private CONNECT reached another local program"),
                _ = upstream.accept() => panic!("a denied loopback CONNECT leaked upstream"),
                res = second.read_to_string(&mut answer) => { res.unwrap(); }
            }
            assert!(answer.starts_with("HTTP/1.1 502"));
            assert!(timeout(Duration::from_millis(50), local.accept()).await.is_err());
            assert!(timeout(Duration::from_millis(50), upstream.accept()).await.is_err());
        })
        .await
        .unwrap();
    }

    #[test]
    fn startup_removes_only_old_session_directories() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join(SESSIONS);
        let stale = base.join("s-5-deadbeef");
        let keep = base.join("s-5-unrelated");
        fs::create_dir_all(&stale).unwrap();
        fs::create_dir_all(&keep).unwrap();
        fs::write(stale.join("cookies.sqlite"), b"fixture").unwrap();
        cleanup_stale_sessions(root.path());
        let new = SessionDir::create(root.path(), 5).unwrap();
        for _ in 0..100 {
            if !stale.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!stale.exists());
        assert!(keep.exists() && new.0.exists());
    }

    #[test]
    fn script_exceptions_unrecognized_results_and_alerts_are_not_loading() {
        for value in [
            json!({"type":"exception","exceptionDetails":{"text":"never echo this"}}),
            json!({"type":"success","result":{"type":"number","value":2}}),
            json!({"type":"success","result":{"type":"string","value":"unexpected"}}),
        ] {
            let error = script_result(&value).unwrap_err();
            assert!(!error.contains("never echo") && !error.contains("unexpected"));
        }
        for state in ["untrusted", "auth_error"] {
            let value = json!({"type":"success","result":{"type":"string","value":state}});
            assert!(script_result(&value).unwrap().prompt().is_err());
        }
    }

    #[test]
    fn typing_errors_and_google_sign_in_prompt_without_ending_the_session() {
        for (state, message) in [
            ("wrong_password", "Неверный пароль — исправьте и продолжите."),
            ("wrong_code", "Неверный код — введите свежий код."),
            ("google_manual", "Завершите вход в Google в окне браузера…"),
        ] {
            let value = json!({"type":"success","result":{"type":"string","value":state}});
            let stage = script_result(&value).unwrap();
            assert_eq!(stage.prompt().unwrap(), Some((state, message)));
        }
    }

    #[tokio::test]
    async fn bidi_correlates_responses_and_does_not_swallow_disconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let frame = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
            assert_eq!(request["id"], 1);
            for item in [
                json!({"type":"event","method":"unrelated"}),
                json!({"type":"success","id":9,"result":{}}),
                json!({"type":"success","id":1,"result":{"answer":"ok"}}),
            ] {
                socket.send(Message::Text(item.to_string().into())).await.unwrap();
            }
            socket.next().await.unwrap().unwrap();
            socket.close(None).await.unwrap();
        };
        let client = async {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            #[cfg(windows)]
            assert_eq!(peer_pid(&tcp), Some(std::process::id()));
            let (ws, _) = tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/session"), tcp)
                .await
                .unwrap();
            let mut bidi = Bidi { ws, next_id: 1 };
            assert_eq!(bidi.call("test", json!({})).await.unwrap()["answer"], "ok");
            assert_eq!(bidi.call("test", json!({})).await.unwrap_err(), CLOSED);
        };
        timeout(Duration::from_secs(5), async { tokio::join!(server, client) })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bidi_keeps_the_pinned_context_across_redirects_and_recoverable_prompts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            for (id, context) in [(1, Value::Null), (2, json!("pinned"))] {
                let frame = socket.next().await.unwrap().unwrap();
                let request: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                assert_eq!(request["id"], id);
                assert_eq!(request["method"], "browsingContext.getTree");
                let response = json!({"id":id,"type":"success","result":{
                    "contexts":[{"context":context,"parent":null,"url":"about:blank"}]
                }});
                socket.send(Message::Text(response.to_string().into())).await.unwrap();
            }
            for (id, result) in [
                (3, Err("no such frame")),
                (4, Err("no such realm")),
                (5, Ok("wrong_password")),
                (6, Ok("wrong_password")),
                (7, Ok("wrong_code")),
                (8, Ok("google_manual")),
                (9, Ok("totp")),
                (10, Ok("phone_required")),
                (11, Ok("sms_code_required")),
                (12, Ok("sms_code_required")),
                (13, Ok("totp")),
                (14, Ok("totp")),
                (15, Ok("totp")),
                (16, Ok("consent")),
                (17, Ok("email")),
                (18, Ok("email")),
                (19, Ok("callback")),
            ] {
                let frame = socket.next().await.unwrap().unwrap();
                let request: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                assert_eq!(request["id"], id);
                assert_eq!(request["method"], "script.evaluate");
                assert_eq!(request["params"]["target"]["context"], "pinned");
                let response = match result {
                    Err(error) => json!({"id":id,"type":"error","error":error}),
                    Ok(stage) => json!({"id":id,"type":"success","result":{
                        "type":"success","result":{"type":"string","value":stage}
                    }}),
                };
                socket.send(Message::Text(response.to_string().into())).await.unwrap();
            }
        };
        let client = async {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (ws, _) = tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/session"), tcp)
                .await
                .unwrap();
            let mut tab = Bidi { ws, next_id: 1 }.pin().await.unwrap();
            let (_, callback) = validate_oauth_url(&authorization(AUTH, LOCAL), 1455).unwrap();
            let mut prompts = Vec::new();
            let mut attempts = 0;
            let mut queued = None;
            tab.observe(
                &callback,
                "receipt",
                |stage| {
                    if stage == Stage::Email {
                        let current = Arc::new(());
                        assert!(queued.replace(Arc::downgrade(&current)).is_none());
                        return futures_util::future::Either::Left(async move {
                            std::future::pending::<()>().await;
                            drop(current);
                            panic!("blocked UI thread")
                        });
                    }
                    assert_eq!(stage, Stage::Totp);
                    attempts += 1;
                    let result = match attempts {
                        1 => Assistance::WaitUntil(Instant::now() + Duration::from_secs(1)),
                        2 => Assistance::WaitUntil(Instant::now() + Duration::from_millis(100)),
                        3 => Assistance::Copied("copied"),
                        _ => panic!("duplicate copy"),
                    };
                    futures_util::future::Either::Right(std::future::ready(Ok(result)))
                },
                |stage, message| {
                    prompts.push(if message == "copied" {
                        "copied".into()
                    } else {
                        stage.to_owned()
                    })
                },
            )
            .await
            .unwrap();
            assert!(!copy_if_current(&queued.unwrap(), || panic!("copy after callback")));
            assert_eq!(
                prompts,
                [
                    "wrong_password",
                    "wrong_code",
                    "google_manual",
                    "totp_required",
                    "phone_required",
                    "sms_code_required",
                    "totp_required",
                    "copied",
                    "consent"
                ]
            );
        };
        timeout(Duration::from_secs(15), async { tokio::join!(server, client) })
            .await
            .unwrap();
    }

    // Offline integration checks with Antidex's current browser. Never use an
    // installed profile, a real service or a port owned by a different program.
    #[cfg(windows)]
    async fn offline_browser(root: &Path) -> (Browser, Bidi, TcpListener) {
        let app_data = PathBuf::from(std::env::var_os("APPDATA").unwrap()).join("app.anonclient.prototype");
        let exe = if std::env::var_os("ANTIDEX_TEST_BUNDLE").is_some() {
            let archive = browser::bundled(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap();
            let dest = browser::bin_dir(root);
            zip::ZipArchive::new(fs::File::open(archive).unwrap())
                .unwrap()
                .extract(&dest)
                .unwrap();
            browser::exe(root).unwrap()
        } else {
            browser::exe(&app_data).expect("Antidex Camoufox")
        };
        let session = SessionDir::create(root, 42).unwrap();
        let filter = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let geo = Geo {
            country: "US".into(),
            ip: "192.0.2.1".into(),
            ..Geo::default()
        };
        let mut cmd = browser::profile_command(
            &exe,
            &session.0,
            relay.local_addr().unwrap().port(),
            &geo,
            "about:blank",
            Some(filter.local_addr().unwrap().port()),
        )
        .unwrap();
        cmd.env("MOZ_HEADLESS", "1")
            .env("APPDATA", root)
            .env("LOCALAPPDATA", root)
            .env("MOZ_CRASHREPORTER_DISABLE", "1");
        let (child, tree) = process::spawn_tied(&mut cmd).unwrap();
        let mut browser = Browser {
            child,
            tree: Some(tree),
            session,
        };
        let _reject_https = tokio::spawn(async move {
            while let Ok((mut stream, _)) = relay.accept().await {
                let _ = stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let bidi = timeout(Duration::from_secs(30), Bidi::connect(&mut browser))
            .await
            .unwrap()
            .unwrap();
        (browser, bidi, filter)
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires Camoufox installed by Antidex for Windows"]
    async fn installed_camoufox_owns_bidi_and_is_reaped_with_the_profile() {
        let root = tempfile::tempdir().unwrap();
        let (browser, mut bidi, _filter) = offline_browser(root.path()).await;
        let profile = browser.session.0.clone();
        let port = bidi.ws.get_ref().peer_addr().unwrap().port();
        assert!(browser_peer(bidi.ws.get_ref(), browser.child.id()));
        assert_eq!(
            bidi.call("browser.getClientWindows", json!({})).await.unwrap()["clientWindows"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        drop(browser);
        assert!(!profile.exists());
        assert!(loopback::listener_pids(port).is_empty());
        assert!(bidi.call("browser.getClientWindows", json!({})).await.is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires installed Camoufox and a Windows environment able to start sandboxed tabs"]
    async fn installed_camoufox_pins_blank_tab_and_proxies_the_callback() {
        let root = tempfile::tempdir().unwrap();
        let (browser, bidi, filter) = offline_browser(root.path()).await;
        let callback = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut tab = bidi.pin().await.expect("a single addressable blank tab");
        let address = format!(
            "http://127.0.0.1:{}/auth/callback",
            callback.local_addr().unwrap().port()
        );
        let url = format!("{address}?code=fixture&state=synthetic");
        let receive = async {
            loop {
                let (mut client, _) = filter.accept().await.unwrap();
                assert!(browser_peer(&client, browser.child.id()));
                if timeout(Duration::from_secs(1), read_get(&mut client))
                    .await
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&url)
                {
                    send_receipt(&mut client, "offline").await.unwrap();
                    break;
                }
            }
        };
        let navigate = tab.bidi.call(
            "browsingContext.navigate",
            json!({"context":tab.context,"url":url,"wait":"complete"}),
        );
        let (result, _) = timeout(Duration::from_secs(20), async { tokio::join!(navigate, receive) })
            .await
            .unwrap();
        result.unwrap();
        let target = Callback {
            address,
            port: callback.local_addr().unwrap().port(),
            state: "synthetic".into(),
        };
        timeout(
            Duration::from_secs(5),
            tab.observe(
                &target,
                "offline",
                |_| async { panic!("unexpected copy") },
                |_, _| panic!("Unexpected form on callback"),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            tab.bind_callback(&target, &[callback_id(&url)]).await.unwrap().code,
            "fixture"
        );
        assert!(timeout(Duration::from_millis(50), callback.accept()).await.is_err());
    }

    fn run_probe_fixture(cases: &str) -> Vec<u8> {
        // Run the actual isolated-realm expression, not a second Rust implementation.
        let fixture = r#"
          const assert = require('node:assert/strict');
          const window = {}; window.top = window;
          const getComputedStyle = () => ({display:'block', visibility:'visible', opacity:'1'});
          const field = args => ({
            type:'text', maxLength:-1, getAttribute:()=>null,
            getBoundingClientRect:()=>({width:100, height:20}),
            get value(){ throw Error('read a field'); }, set value(v){ throw Error('wrote a field'); },
            click(){ throw Error('automatic click'); }, ...args
          });
          function probe(url, {text='',inputs=[],captcha=[],buttons=[],alerts=[],denyDOM=false,receipt='fixture'}={}) {
            const location = new URL(url);
            const document = {
              get body(){ if(denyDOM) throw Error('read foreign body'); return {innerText:text}; },
              querySelector(selector){
                if(denyDOM) throw Error('read foreign DOM');
                assert.equal(selector,'meta[name="antidex-receipt"]');
                return receipt ? {content:receipt} : null;
              },
              querySelectorAll(selector){
                if(denyDOM) throw Error('read foreign DOM');
                return (selector==='input' ? inputs : selector.includes('role=') ? alerts :
                        selector.includes('iframe') ? captcha : buttons).map(field);
              }
            };
            return __PROBE__;
          }
          const origin = 'https://auth.openai.com', login=origin+'/log-in';
        "#;
        let (_, target) = validate_oauth_url(&authorization(AUTH, LOCAL), 1455).unwrap();
        let script = fixture.replace("__PROBE__", &probe_expression(&target, "fixture")) + cases;
        let mut node = std::process::Command::new("node");
        node.arg("-e").arg(script);
        let output =
            process::output_within(&mut node, Duration::from_secs(10)).expect("Node.js is required for DOM fixtures");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        output.stdout
    }

    #[test]
    fn localized_mfa_prompts_require_an_unambiguous_channel() {
        let output = run_probe_fixture(r#"
          const page = origin + '/mfa-challenge/fixture';
          const classify = (text, placeholder) => probe(page, {text, inputs:[{placeholder}]});
          const spanish = 'Consulta tu aplicación de autenticación\nIntroduce el código actual de 6 dígitos de tu cuenta que aparece en tu aplicación de autenticación.';
          const results = [classify(spanish, 'Código')];
          for (const [label, sms, mail] of [
            ['Código', 'Te enviamos un mensaje de texto', 'Consulta tu correo electrónico'],
            ['Sicherheitscode', 'Textnachricht an deine Nummer', 'Überprüfe deine E-Mail-Adresse'],
            ['Code de vérification', 'Message texte envoyé', 'Consultez votre courriel']
          ]) {
            results.push(classify(sms, label), classify(mail, label));
            for (const mixed of [sms + ' ' + mail, spanish + ' ' + sms, spanish + ' ' + mail]) {
              assert.equal(classify(mixed, label), 'totp_manual');
            }
          }
          console.log(JSON.stringify(results));
        "#);
        let stages: Vec<Stage> = serde_json::from_slice(&output).unwrap();
        assert_eq!(stages.len(), 7);
        assert_eq!(stages[0], Stage::Totp);
        assert_eq!(stages[0].prompt().unwrap().unwrap().0, "totp_required");
        for pair in stages[1..].chunks_exact(2) {
            assert_eq!(pair, [Stage::SmsCodeRequired, Stage::EmailCodeRequired]);
        }
    }

    #[test]
    fn read_only_probe_classifies_synthetic_documents_and_never_touches_foreign_dom() {
        run_probe_fixture(r#"
          for (const url of ['about:blank','about:privatebrowsing']) {
            assert.equal(probe(url,{denyDOM:true}), 'loading');
          }
          assert.equal(probe('https://accounts.google.com/v3/signin',{denyDOM:true}), 'google_manual');
          for (const url of ['about:privatebrowsing#other','about:config',
                              'https://foreign.invalid/auth','https://auth.openai.com.evil.invalid/',
                              'http://accounts.google.com/','https://accounts.google.com:444/',
                              'https://accounts.google.com.evil.invalid/','https://user@accounts.google.com/',
                              'http://auth.openai.com/','https://auth.openai.com:444/','https://other.openai.com/']) {
            assert.equal(probe(url,{denyDOM:true}), 'untrusted');
          }
          for (const url of [login,'https://chatgpt.com/','https://auth0.openai.com/login']) {
            assert.equal(probe(url,{inputs:[{type:'password'}]}), 'password');
          }
          window.top = {};
          assert.equal(probe(login,{denyDOM:true}), 'untrusted');
          assert.equal(probe('about:privatebrowsing',{denyDOM:true}), 'untrusted');
          window.top = window;
          const local = 'http://localhost:1455/auth/callback?code=x&state=test-token';
          assert.equal(probe(local), 'callback');
          assert.equal(probe(local,{receipt:'popup'}), 'auth_error');
          assert.equal(probe(local,{receipt:null}), 'auth_error');
          for (const url of [local+'&error=denied',local+'&Error=denied',local.replace('1455','9000'),
              local.replace('callback','other'),local.replace('test-token','different'),local+'&state=test-token',
              local+'&code=other',local.replace('code=x','code=%20')]) {
            assert.equal(probe(url,{denyDOM:true}),'auth_error');
          }
          const otp = (type,n=6) => Array.from({length:n},()=>({type,maxLength:1}));
          for (const type of ['number','text','tel']) {
            assert.equal(probe(login,{inputs:otp(type),text:'Authenticator app'}),'totp');
            assert.equal(probe(login,{inputs:otp(type),text:'SMS code'}),'sms_code_required');
            assert.equal(probe(login,{inputs:otp(type),text:'Check your email'}),'email_code_required');
            assert.equal(probe(login,{inputs:otp(type,5),text:'Authenticator app'}),'totp_manual');
            assert.equal(probe(login,{inputs:otp(type)}),'totp_manual');
          }
          assert.equal(probe(login,{inputs:[{type:'tel'}]}),'phone_required');
          for (const text of ['Введите номер телефона, чтобы получить код по СМС','Enter a phone number to receive an SMS code']) {
            for (const phone of [{type:'tel'},{name:'phone_number'},{autocomplete:'tel'},{placeholder:'Номер телефона'}]) {
              assert.equal(probe(login,{inputs:[phone],text}),'phone_required');
              assert.equal(probe(login,{inputs:[phone,{id:'otp'}],text}),'phone_required');
            }
            for (const locked of [{type:'tel',readOnly:true},{name:'mobile',disabled:true}]) {
              assert.equal(probe(login,{inputs:[locked,{id:'otp'}],text}),'sms_code_required');
            }
            assert.equal(probe(login,{inputs:otp('tel'),text}),'sms_code_required');
            assert.equal(probe(login,{inputs:[{type:'tel',hidden:true},{autocomplete:'one-time-code'}],text}),'sms_code_required');
            assert.equal(probe(login,{inputs:[{type:'email'}],text}),'email');
            assert.equal(probe(login,{inputs:[{type:'text'}],text}),'loading');
            assert.equal(probe(login,{inputs:[{id:'otp',hidden:true}],text}),'loading');
          }
          const telCode = {type:'tel',autocomplete:'one-time-code'};
          assert.equal(probe(login,{inputs:[telCode],text:'SMS code'}),'sms_code_required');
          for (const text of ['We sent a code to +1…', 'We sent a code to +1 (•••) •••-1234',
                              'We sent a code to ***-***-1234', 'We sent a code to •••• 42']) {
            assert.equal(probe(login,{inputs:[telCode],text}),'sms_code_required');
            assert.equal(probe(login,{inputs:otp('tel'),text}),'sms_code_required');
          }
          for (const text of ['We sent a code to a***@example.test', 'We sent a code to ***123@example.test']) {
            assert.equal(probe(login,{inputs:[telCode],text}),'email_code_required');
          }
          assert.equal(probe(login,{inputs:[telCode],text:'We sent a code to you'}),'totp_manual');
          assert.equal(probe(login,{inputs:[telCode],text:'Authenticator app'}),'totp');
          assert.equal(probe(login,{inputs:[telCode]}),'totp_manual');
          for (const phone of [{type:'tel'},telCode,{type:'tel',maxLength:1}]) {
            const inputs = [phone], text = 'SMS code';
            assert.equal(probe(login,{inputs,text,captcha:[{}]}),'captcha_required');
            assert.equal(probe(login,{inputs,text,alerts:[{innerText:'Invalid code'}]}),'wrong_code');
            assert.equal(probe(login,{inputs,text,alerts:[{innerText:'Account blocked'}]}),'auth_error');
          }
          assert.equal(probe(login,{inputs:[{id:'totp'}],text:'Authenticator app'}),'totp');
          assert.equal(probe(login,{inputs:[{inputMode:'numeric'}]}),'loading');
          const inputs=[{placeholder:'Email address'}];
          assert.equal(probe(login,{inputs,text:'Use phone number instead',captcha:[{hidden:true}]}),'email');
          assert.equal(probe(login,{inputs,captcha:[{}]}),'captcha_required');
          assert.equal(probe(login,{alerts:[{innerText:'Incorrect password'}]}),'wrong_password');
          assert.equal(probe(login,{alerts:[{innerText:'Invalid code'}]}),'wrong_code');
          const consent=origin+'/sign-in-with-chatgpt/codex/consent', buttons=[{innerText:'Allow'}];
          assert.equal(probe(consent,{buttons}),'consent');
          for (const value of ['Continue', 'Allow']) {
            const submit = {tagName:'INPUT',type:'submit',value};
            assert.equal(probe(consent,{inputs:[submit],buttons:[submit]}),'consent');
            assert.equal(probe(login,{buttons:[submit]}),'loading');
            assert.equal(probe(consent,{buttons:[{...submit,disabled:true}]}),'loading');
          }
          assert.equal(probe(consent,{buttons:[{tagName:'BUTTON',type:'submit',innerText:''}]}),'loading');
          assert.equal(probe('https://chatgpt.com/codex/desktop-auth',{buttons}),'consent');
          assert.equal(probe('https://chatgpt.com/codex/desktop-auth/other',{buttons}),'loading');
          assert.equal(probe(login,{buttons}),'loading');
          buttons[0].disabled=true;
          assert.equal(probe(consent,{buttons}),'loading');
          // #149: TOTP expiring countdown warning must not trigger wrong_code or auth_error.
          assert.equal(probe(login,{inputs:[{id:'totp'}],text:'Authenticator app',alerts:[{innerText:'Your code expires in 30 seconds'}]}),'totp');
          assert.equal(probe(login,{inputs:[{id:'totp'}],text:'Authenticator app',alerts:[{innerText:'Код истекает через 15 сек'}]}),'totp');
          assert.equal(probe(login,{inputs:[{id:'totp'}],text:'Authenticator app',alerts:[{innerText:'Your code has expired'}]}),'wrong_code');
          // Recoverable form alert keeps login browser alive while terminal alerts still abort.
          assert.equal(probe(login,{inputs:[{placeholder:'Email address'}],alerts:[{innerText:'Something went wrong, try again'}]}),'email');
          assert.equal(probe(login,{alerts:[{innerText:'Something went wrong, try again'}]}),'auth_error');
          // #151: localized OAuth consent buttons (Spanish, German, French, Russian, etc.).
          for (const caption of ['Continuar', 'Weiter', 'Autoriser', 'Continuer', 'Продолжить', 'Разрешить', 'Zezwól']) {
            assert.equal(probe(consent,{buttons:[{innerText:caption}]}),'consent', caption);
          }
          for (const unrelated of ['Cancelar', 'Abbrechen', 'Annuler', 'Sign out']) {
            assert.equal(probe(consent,{buttons:[{innerText:unrelated}]}),'loading', unrelated);
          }
        "#);
    }

    #[test]
    fn bidi_endpoint_and_ws_url_support_ipv6_loopback() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        let (addrs, port) = endpoint_addrs(r#"{"ws_host":"::1","ws_port":49212}"#).unwrap();
        assert_eq!(port, 49212);
        assert_eq!(addrs, vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 49212))]);
        let (addrs2, _) = endpoint_addrs(r#"{"ws_host":"[::1]","ws_port":49212}"#).unwrap();
        assert_eq!(addrs2, vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 49212))]);
        let (local_addrs, _) = endpoint_addrs(r#"{"ws_host":"localhost","ws_port":49212}"#).unwrap();
        assert_eq!(local_addrs.len(), 2);
        assert_eq!(bidi_ws_url(SocketAddr::from((Ipv4Addr::LOCALHOST, 49212))), "ws://127.0.0.1:49212/session");
        assert_eq!(bidi_ws_url(SocketAddr::from((Ipv6Addr::LOCALHOST, 49212))), "ws://[::1]:49212/session");
    }

    #[tokio::test]
    async fn callback_filter_handles_stalled_peer_duplicate_retries_and_dropped_receipt() {
        if !cfg!(any(windows, target_os = "macos")) {
            return;
        }
        let filter = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = filter.local_addr().unwrap();
        let pid = std::process::id();
        let target = Callback {
            address: LOCAL.into(),
            port: 1455,
            state: "st-1".into(),
        };
        let url = format!("{LOCAL}?code=abc&state=st-1");
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let client_task = tokio::spawn(async move {
            // 1. Open a stalled incomplete connection that never sends \r\n\r\n.
            let mut stalled = TcpStream::connect(addr).await.unwrap();
            stalled.write_all(b"GET /half").await.unwrap();
            // 2. Send a valid request and immediately close the socket so send_receipt fails.
            {
                let mut aborted = TcpStream::connect(addr).await.unwrap();
                aborted
                    .write_all(format!("GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            // 3. Send 20 retries of the same valid callback URL concurrently with the stalled socket.
            for _ in 0..20 {
                let mut ok = TcpStream::connect(addr).await.unwrap();
                ok.write_all(format!("GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut reply = Vec::new();
                ok.read_to_end(&mut reply).await.unwrap();
                let txt = String::from_utf8_lossy(&reply);
                assert!(txt.contains("200 OK") && txt.contains("antidex-receipt"), "{txt}");
            }
            let _ = done_tx.send(());
            drop(stalled);
        });
        let observe = async {
            let _ = done_rx.await;
            Ok(())
        };
        let receipts = timeout(
            Duration::from_secs(10),
            callback_filter(&filter, pid, &target, "nonce-1", || Ok(()), observe),
        )
        .await
        .unwrap()
        .unwrap();
        client_task.await.unwrap();
        assert_eq!(receipts.len(), 1, "duplicate retries must deduplicate into one receipt slot");
    }
}

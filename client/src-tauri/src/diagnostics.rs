//! Ordered profile checks and a support report built from fixed codes and versions.
use crate::{account::Me, browser, claude_cli, relay::Upstream, App, Profile};
use serde::Serialize;
use std::fmt::{self, Write};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const OS: &str = std::env::consts::OS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkIssue {
    NotSignedIn,
    GatewayUnavailable,
    GatewayTimeout,
    GatewayTls,
    GatewayWs,
    SessionRejected,
    AccountCheckFailed,
    InactiveSubscription,
    NoCountry,
    RelayFailed,
    ExitUnavailable,
}

impl NetworkIssue {
    pub(crate) fn from_account_request(error: reqwest::Error) -> Self {
        if error.is_timeout() || error.is_connect() {
            Self::GatewayUnavailable
        } else {
            Self::AccountCheckFailed
        }
    }

    pub(crate) fn from_account_status(status: reqwest::StatusCode) -> Self {
        match status.as_u16() {
            401 | 403 => Self::SessionRejected,
            402 => Self::InactiveSubscription,
            502..=504 => Self::GatewayUnavailable,
            _ => Self::AccountCheckFailed,
        }
    }

    pub(crate) fn check_subscription(me: &Me) -> Result<(), Self> {
        if !me.active {
            Err(Self::InactiveSubscription)
        } else if me.country.as_deref().is_none_or(str::is_empty) {
            Err(Self::NoCountry)
        } else {
            Ok(())
        }
    }

    pub(crate) fn reason(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::NotSignedIn => ("telegram_sign_in_required", "Ты не вошёл через Telegram.", "Войди через Telegram (аккаунт внизу левой панели) и повтори проверку."),
            Self::GatewayTimeout => ("gateway_connect_timeout", "Истекло время подключения к шлюзу.", "Проверь соединение и повтори запуск."),
            Self::GatewayTls => ("gateway_tls_failed", "Не удалось установить защищённое соединение со шлюзом.", "Проверь системное время и сертификаты."),
            Self::GatewayWs => ("gateway_ws_failed", "Не удалось открыть туннель к шлюзу.", "Повтори проверку подключения."),
            Self::GatewayUnavailable => ("gateway_unavailable", "Шлюз не отвечает.", "Проверь подключение к интернету и повтори проверку."),
            Self::SessionRejected => ("session_rejected", "Сессия устарела или сервер отклонил вход.", "Если аккаунт всё ещё открыт, выйди из него в настройках. Затем войди через Telegram заново."),
            Self::AccountCheckFailed => ("account_check_failed", "Не удалось проверить аккаунт на сервере.", "Повтори проверку. Если ошибка останется, отправь отчёт в поддержку."),
            Self::InactiveSubscription => ("subscription_inactive", "Нет активной подписки.", "Оформи или продли подписку в Telegram-боте, потом нажми «Проверить» на странице «Прокси»."),
            Self::NoCountry => ("country_required", "Страна прокси не выбрана.", "Выбери страну в Telegram-боте и повтори проверку."),
            Self::RelayFailed => ("relay_bind_failed", "Не удалось запустить локальный ретранслятор.", "Перезапусти приложение и повтори проверку."),
            Self::ExitUnavailable => ("exit_check_failed", "Выход через прокси не ответил.", "Повтори проверку. Если выход всё ещё не отвечает, отправь отчёт в поддержку."),
        }
    }
}

impl fmt::Display for NetworkIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason().1)
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum LaunchError {
    Other(String),
    /// `code` names the cause (`telegram_sign_in_required`, `gateway_unavailable`, …) so the UI can offer the fix
    Network { message: String, profile_id: String, code: &'static str },
}

impl From<String> for LaunchError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for LaunchError {
    fn from(message: &str) -> Self {
        Self::Other(message.into())
    }
}

impl LaunchError {
    pub(crate) fn network(issue: NetworkIssue, profile_id: &str, stopped: &str) -> Self {
        Self::Network { message: format!("{issue} {stopped}"), profile_id: profile_id.into(), code: issue.reason().0 }
    }
}

enum Key {
    App,
    Gateway,
    Relay,
    Exit,
    Claude,
    Camoufox,
}

impl Key {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::App => ("app", "Приложение"),
            Self::Gateway => ("gateway", "Аккаунт и шлюз"),
            Self::Relay => ("relay", "Локальный ретранслятор"),
            Self::Exit => ("exit", "Выход через прокси"),
            Self::Claude => ("claude", "Claude Code"),
            Self::Camoufox => ("camoufox", "Camoufox"),
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Ok,
    Fail,
    Skip,
    Info,
}

impl State {
    fn code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Fail => "fail",
            Self::Skip => "skip",
            Self::Info => "info",
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Step {
    key: &'static str,
    title: &'static str,
    state: State,
    detail: String,
    next: &'static str,
    #[serde(skip)]
    reason: &'static str,
    #[serde(skip)]
    version: Option<ComponentVersion>,
    /// fixed codes added to the support report line (the connection probe)
    #[serde(skip)]
    extra: String,
}

enum ComponentVersion {
    Claude(u32, u32, u32),
    Camoufox,
}

impl fmt::Display for ComponentVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Claude(major, minor, patch) => write!(f, "{major}.{minor}.{patch}"),
            Self::Camoufox => f.write_str(browser::VERSION),
        }
    }
}

impl Step {
    fn new(key: Key, state: State, detail: impl Into<String>, next: &'static str, reason: &'static str) -> Self {
        let (key, title) = key.labels();
        Self { key, title, state, detail: detail.into(), next, reason, version: None, extra: String::new() }
    }

    fn failed(key: Key, issue: NetworkIssue) -> Self {
        let (reason, detail, next) = issue.reason();
        Self::new(key, State::Fail, detail, next, reason)
    }

    /// The server did not answer: say where the connection stops (netprobe.rs).
    fn with_probe(mut self, probe: &crate::netprobe::Probe) -> Self {
        self.detail = format!("{} {}", self.detail, crate::netprobe::summary(probe));
        self.extra = crate::netprobe::codes(probe);
        if matches!(probe.verdict, "tcp" | "tls" | "sni") {
            self.next = "Сеть не пропускает подключение к серверу: попробуй другую сеть (например, мобильный интернет) или напиши в поддержку.";
        }
        self
    }

    fn with_version(mut self, version: Option<ComponentVersion>) -> Self {
        self.version = version;
        self
    }
}

#[derive(Serialize)]
pub(crate) struct Diagnosis {
    steps: Vec<Step>,
    pub(crate) report: String,
}

pub(crate) fn support_report(steps: &[Step]) -> String {
    let mut report = format!("Версия приложения {APP_VERSION}\nОС {OS}\n");
    for step in steps {
        let _ = write!(report, "{} {} {}", step.key, step.state.code(), step.reason);
        if let Some(version) = &step.version {
            let _ = write!(report, " {version}");
        }
        if !step.extra.is_empty() {
            let _ = write!(report, " {}", step.extra);
        }
        report.push('\n');
    }
    report
}

impl Diagnosis {
    fn finish(steps: Vec<Step>) -> Self {
        Self { report: support_report(&steps), steps }
    }

    fn stopped(steps: Vec<Step>, key: Key, issue: NetworkIssue, remaining: impl IntoIterator<Item = Key>) -> Self {
        Self::stopped_at(steps, Step::failed(key, issue), remaining)
    }

    fn stopped_at(mut steps: Vec<Step>, failed: Step, remaining: impl IntoIterator<Item = Key>) -> Self {
        steps.push(failed);
        steps.extend(remaining.into_iter().map(|key| Step::new(
            key, State::Skip, "Предыдущая проверка не прошла.", "", "blocked_by_previous_check",
        )));
        Self::finish(steps)
    }
}

// The external CLI version is the only version that doesn't come from build-time constants.
fn claude_version(version: &str) -> Option<ComponentVersion> {
    let mut parts = version.split('.');
    let mut number = || parts.next()?.parse().ok();
    let version = ComponentVersion::Claude(number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

fn claude_step(installed: bool, version: Option<String>, signed_in: Option<bool>) -> Step {
    let version = version.as_deref().and_then(claude_version);
    let (state, detail, next, reason) = match (installed, signed_in) {
        (false, _) => (State::Fail, "Claude Code не установлен.", "Включи кнопку на странице «Прокси»: Antidex поставит Claude Code официальным установщиком.", "not_installed"),
        (true, None) => (State::Fail, "Не удалось проверить вход в Claude Code.", "Открой Claude Code в «Программах» и проверь, что он запускается.", "auth_check_failed"),
        (true, Some(false)) => (State::Fail, "Claude Code установлен, вход не выполнен.", "Открой Claude Code в «Программах» и набери /login.", "sign_in_required"),
        (true, Some(true)) if version.is_none() => (State::Info, "Вход выполнен, версию определить не удалось.", "Проверь установку Claude Code.", "version_unavailable"),
        (true, Some(true)) => (State::Ok, "Вход выполнен.", "", "signed_in"),
    };
    let detail = version.as_ref().map_or_else(|| detail.into(), |v| format!("Версия {v}. {detail}"));
    Step::new(Key::Claude, state, detail, next, reason).with_version(version)
}

pub(crate) async fn check(app: &App, profile: &Profile) -> Diagnosis {
    let os = match OS {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        _ => OS,
    };
    let mut steps = vec![Step::new(Key::App, State::Info, format!("Версия {APP_VERSION} · {os}"), "", "environment")];
    let upstream = match crate::upstream(app, profile).await {
        Ok(upstream) => upstream,
        Err(issue) => {
            let mut failed = Step::failed(Key::Gateway, issue);
            if issue == NetworkIssue::GatewayUnavailable {
                failed = failed.with_probe(&crate::netprobe::server().await);
            }
            return Diagnosis::stopped_at(steps, failed, [Key::Relay, Key::Exit, Key::Claude, Key::Camoufox]);
        }
    };
    steps.push(match &upstream {
        Upstream::Direct(_) => Step::new(Key::Gateway, State::Skip, "Профиль использует свой прокси.", "", "own_proxy"),
        Upstream::Gateway(_) | Upstream::GatewayApp(_, _) => Step::new(Key::Gateway, State::Ok,
            "Сервер ответил. Подписка активна, страна выбрана.", "", "subscription_ready"),
    });
    let port = match crate::start_relay(app, profile, upstream).await {
        Ok(port) => port,
        Err(issue) => {
            app.account.server.protection.invalidate();
            return Diagnosis::stopped(steps, Key::Relay, issue, [Key::Exit, Key::Claude, Key::Camoufox]);
        }
    };
    steps.push(Step::new(Key::Relay, State::Ok, format!("Запущен на 127.0.0.1:{port}"), "", "listening"));
    let exit = match crate::lookup_exit(port).await {
        Ok(exit) => exit,
        Err(issue) => {
            app.account.server.protection.invalidate();
            return Diagnosis::stopped(steps, Key::Exit, issue, [Key::Claude, Key::Camoufox]);
        }
    };
    let country = if exit.country.is_empty() { "страна не определена" } else { &exit.country };
    let timezone = if exit.timezone.is_empty() { "часовой пояс не определён" } else { &exit.timezone };
    steps.push(Step::new(Key::Exit, State::Ok, format!("{country} · {timezone}"), "", "exit_responded"));

    let (installed, version, signed_in, timeout) = claude_cli::diagnostic_status(port).await;
    steps.push(if let Some(reason) = timeout {
        let detail = match reason {
            "version_timeout" => "Claude Code не ответил на запрос версии за 5 секунд.",
            "auth_timeout" => "Claude Code не ответил на запрос состояния входа за 5 секунд.",
            _ => "Claude Code не ответил на запросы версии и состояния входа за 5 секунд.",
        };
        Step::new(Key::Claude, State::Fail, detail, "Проверь Claude Code и повтори проверку.", reason)
            .with_version(version.as_deref().and_then(claude_version))
    } else {
        claude_step(installed, version, signed_in)
    });
    steps.push(if browser::exe(&app.root).is_some() {
        Step::new(Key::Camoufox, State::Ok, format!("Установлена версия {}.", browser::VERSION), "", "installed")
            .with_version(Some(ComponentVersion::Camoufox))
    } else {
        Step::new(Key::Camoufox, State::Fail, "Установленная версия браузера не найдена.", "Поставь браузер: «Программы» → «Браузер Antidex» → «Установить».", "not_installed")
    });
    Diagnosis::finish(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_uses_only_fixed_codes_and_versions() {
        const PRIVATE: &str = r"192.0.2.34 [2001:db8::1] person@example.test proxy.example.test proxy-user proxy-password C:\Users\Test\profile /home/test/profile";
        let report = support_report(&[
            Step { title: PRIVATE, ..Step::new(Key::Relay, State::Ok, PRIVATE, PRIVATE, "listening") },
            claude_step(true, Some(PRIVATE.into()), Some(true)),
            claude_step(true, Some("192.0.2.34".into()), Some(true)),
            claude_step(true, Some("2.1.332".into()), Some(true)),
        ]);
        assert_eq!(report, format!("Версия приложения {APP_VERSION}\nОС {OS}\nrelay ok listening\nclaude info version_unavailable\nclaude info version_unavailable\nclaude ok signed_in 2.1.332\n"));
    }

    #[test]
    fn subscription_failures_are_distinct() {
        let mut me = Me::default();
        assert_eq!(NetworkIssue::check_subscription(&me), Err(NetworkIssue::InactiveSubscription));
        me.active = true;
        assert_eq!(NetworkIssue::check_subscription(&me), Err(NetworkIssue::NoCountry));
        me.country = Some("DE".into());
        assert_eq!(NetworkIssue::check_subscription(&me), Ok(()));
    }

    #[tokio::test]
    async fn account_errors_map_without_using_error_text() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = |timeout| reqwest::Client::builder().timeout(timeout).no_proxy().build().unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let timeout = client(std::time::Duration::from_millis(200)).get(&url).send().await.unwrap_err();
        assert!(timeout.is_timeout());
        assert_eq!(NetworkIssue::from_account_request(timeout), NetworkIssue::GatewayUnavailable);
        drop(listener);
        let refused = client(std::time::Duration::from_secs(5)).get(&url).send().await.unwrap_err();
        assert!(refused.is_connect());
        assert_eq!(NetworkIssue::from_account_request(refused), NetworkIssue::GatewayUnavailable);
        for status in [401, 403, 402, 503] {
            let expected = match status {
                401 | 403 => NetworkIssue::SessionRejected,
                402 => NetworkIssue::InactiveSubscription,
                _ => NetworkIssue::GatewayUnavailable,
            };
            assert_eq!(NetworkIssue::from_account_status(reqwest::StatusCode::from_u16(status).unwrap()), expected);
        }
    }

    #[test]
    fn stopped_report_marks_every_later_check_skipped() {
        let diagnosis = Diagnosis::stopped(Vec::new(), Key::Exit, NetworkIssue::ExitUnavailable, [Key::Claude, Key::Camoufox]);
        assert!(diagnosis.report.ends_with("exit fail exit_check_failed\nclaude skip blocked_by_previous_check\ncamoufox skip blocked_by_previous_check\n"));
    }
}

// No free-form fields: errors, request data, process paths and arguments never enter the journal.
#[derive(Clone, Copy, Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Account, Relay, Gateway, Exit, Files, Spawn, Running,
    #[cfg(windows)]
    Traffic,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Direct,
    #[cfg(windows)]
    SystemProxy,
    Profile,
    Local,
}

#[derive(Clone, Serialize)]
pub struct Event {
    timestamp: u64,
    stage: Stage,
    duration_ms: u64,
    code: Option<&'static str>,
    transport: Transport,
}

const LIMIT: usize = 64;
static RECENT: std::sync::Mutex<std::collections::VecDeque<Event>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

pub fn record(stage: Stage, started: std::time::Instant, code: Option<&'static str>, transport: Transport) {
    let mut log = RECENT.lock().unwrap_or_else(|p| p.into_inner());
    if log.len() == LIMIT { log.pop_front(); }
    log.push_back(Event {
        timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        stage, duration_ms: started.elapsed().as_millis() as u64, code, transport,
    });
}

#[tauri::command]
pub fn launch_diagnostics() -> Vec<Event> {
    RECENT.lock().unwrap_or_else(|p| p.into_inner()).iter().cloned().collect()
}

pub fn file_code(message: &str, denied: bool) -> &'static str {
    if message.contains("os error 32)") || message.contains("os error 33)") || message.contains("файл занят") {
        "file_locked"
    } else if denied || message.contains("os error 5)") || message.contains("Permission denied") {
        "access_denied"
    } else { "file_check_failed" }
}

pub fn spawn_error(err: &std::io::Error, started: std::time::Instant) -> (&'static str, &'static str) {
    let (code, message) = match err.raw_os_error() {
        Some(32 | 33) if cfg!(windows) => ("file_locked", "Файл занят. Закрой программу и повтори запуск."),
        _ if err.kind() == std::io::ErrorKind::PermissionDenied => ("access_denied", "Недостаточно прав для запуска программы."),
        _ => ("spawn_failed", "Система не смогла запустить программу."),
    };
    record(Stage::Spawn, started, Some(code), Transport::Local);
    (code, message)
}

#[test]
fn diagnostics_are_bounded_and_do_not_serialize_error_text() {
    for _ in 0..LIMIT + 3 {
        let err = std::io::Error::other("private username https://secret.invalid 192.0.2.1");
        spawn_error(&err, std::time::Instant::now());
    }
    let log = launch_diagnostics();
    assert_eq!(log.len(), LIMIT);
    let json = serde_json::to_string(&log).unwrap();
    assert!(json.contains("spawn_failed"));
    assert!(!json.contains("secret") && !json.contains("192.0.2.1") && !json.contains("username"));
    assert_eq!(file_code("Sharing violation (os error 32)", false), "file_locked");
    assert_eq!(file_code("private file", true), "access_denied");
}

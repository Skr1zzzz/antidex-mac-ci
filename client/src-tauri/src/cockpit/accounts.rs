//! Cockpit CLI boundary. Only explicitly typed public fields ever reach the webview.
use super::{agy, native, R};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const COOLDOWN: Duration = Duration::from_secs(120);
const CACHE: Duration = Duration::from_secs(60);
const CLI_ERROR: &str = "Cockpit CLI не ответил. Запусти Cockpit Tools и проверь его версию.";
const NO_QUOTA: &str = "Нет аккаунтов с доступной квотой. Обнови квоты или дождись сброса.";
const NOT_MEMBER: &str = "Аккаунт не входит в пул Native API. Проверь настройки Cockpit Tools.";
const UNKNOWN: &str = "Не удалось подтвердить доступную квоту. Проверь прокси и обнови квоты.";
const WAIT: &str = "Недавно уже меняли аккаунт. Повтори через две минуты или выбери его вручную.";
const LIMIT: &str = "Достигнут лимит запросов (429).";
const NO_GOOGLE: &str = "В Cockpit Tools нет активного аккаунта Google. Добавь аккаунт и выбери его в настройках Antidex в разделе «Gemini · Antigravity», затем повтори запуск.";
const GOOGLE_CHANGED: &str = "Активный аккаунт Google изменился. Проверь выбор в Cockpit Tools и повтори запуск.";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Platform {
    Codex,
    Antigravity,
}
use Platform::*;

impl Platform {
    fn name(self) -> &'static str {
        match self {
            Codex => "codex",
            Antigravity => "antigravity",
        }
    }
}

pub(super) fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && !s.starts_with('-')
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub(super) struct Window {
    pub remaining: u8,
    pub reset: Option<i64>,
}

#[derive(Serialize, Default, Clone, Debug)]
pub(super) struct Quota {
    hourly: Option<Window>,
    weekly: Option<Window>,
    gemini: Option<Window>,
    updated: Option<i64>,
    stale: bool,
    auth_error: bool,
}

impl Quota {
    fn parse(value: &Value) -> Self {
        let q = &value["quota"];
        let d = &q["data"];
        let window = |name: &str| -> Option<Window> {
            let item = &d[name];
            let percent = item["remainingPercent"].as_u64().filter(|n| *n <= 100)?;
            Some(Window { remaining: percent as u8, reset: item["resetAt"].as_i64() })
        };
        // Cockpit now reports shared Gemini quota windows (gemini-5h, gemini-weekly) where
        // hitting 0% on either window blocks requests; legacy per-model entries still use max.
        let mut window_entries = Vec::new();
        let mut model_entries = Vec::new();
        for m in d["models"].as_array().into_iter().flatten() {
            let Some(name) = m["name"].as_str() else { continue };
            if !name.starts_with("gemini-") || name.contains("image") {
                continue;
            }
            let Some(remaining) = m["percentage"].as_f64().filter(|n| (0.0..=100.0).contains(n)).map(|n| n.ceil() as u8) else {
                continue;
            };
            let reset = m["reset_time"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.timestamp());
            let entry = Window { remaining, reset };
            if matches!(name, "gemini-5h" | "gemini-weekly") {
                window_entries.push(entry);
            } else {
                model_entries.push(entry);
            }
        }
        let gemini = if !window_entries.is_empty() {
            window_entries.into_iter().min_by_key(|w| (w.remaining, w.reset.unwrap_or(i64::MAX)))
        } else {
            model_entries
                .into_iter()
                .max_by_key(|w| (w.remaining, std::cmp::Reverse(w.reset.unwrap_or(i64::MAX))))
        };
        let status = q["status"].as_str().unwrap_or_default();
        Self {
            hourly: window("hourly"),
            weekly: window("weekly"),
            gemini,
            updated: q["updatedAt"].as_i64(),
            stale: status != "available",
            auth_error: matches!(status, "failed" | "forbidden" | "unauthorized"),
        }
    }

    fn remaining(&self, platform: Platform) -> Option<u8> {
        if self.stale {
            return None;
        }
        match platform {
            Codex => [self.hourly.as_ref(), self.weekly.as_ref()].into_iter().flatten().map(|w| w.remaining).min(),
            Antigravity => self.gemini.as_ref().map(|w| w.remaining),
        }
    }
}

#[derive(Deserialize, Serialize, Default, Clone)]
pub(super) struct Account {
    id: String,
    #[serde(default)]
    email: Option<String>,
    plan: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(skip_deserializing)]
    active: bool,
    #[serde(skip_deserializing)]
    member: bool,
    #[serde(skip_deserializing)]
    quota: Option<Quota>,
}

#[derive(Serialize, Default)]
pub(crate) struct Group {
    pub(super) accounts: Vec<Account>,
    pub(super) notice: String,
    pub(super) error: Option<String>,
}

fn run(exe: &Path, args: &[&str], relay: Option<u16>) -> R<Vec<u8>> {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    // Cached reads need no network. Never let the helper inherit a direct route.
    crate::apps::relay_proxy_env(&mut cmd, relay.unwrap_or(0));
    let out = crate::process::output_within(&mut cmd, Duration::from_secs(if relay.is_some() { 25 } else { 6 }))
        .map_err(|_| CLI_ERROR)?;
    if !out.status.success() {
        // Classify known errors locally. Never surface process output (it may contain credentials).
        let limited = [&out.stdout, &out.stderr].iter().any(|b| {
            let text = String::from_utf8_lossy(b).to_ascii_lowercase();
            [
                "http 429",
                "status 429",
                "too many requests",
                "rate_limit_exceeded",
                "usage_limit_reached",
                "resource_exhausted",
                "quota exceeded",
            ]
            .iter()
            .any(|s| text.contains(s))
        });
        return Err(if limited { LIMIT } else { CLI_ERROR }.into());
    }
    Ok(out.stdout)
}

pub(crate) fn add_pool_member(exe: &Path, id: &str) -> R<()> {
    if !valid_id(id) {
        return Err("Недопустимый ID аккаунта Cockpit Tools.".into());
    }
    run(exe, &["api-service", "add", id, "--json"], None).map(drop)
}

fn cli(exe: &Path, args: &[&str], relay: Option<u16>) -> R<Value> {
    let mut argv = vec!["account"];
    argv.extend_from_slice(args);
    argv.push("--json");
    let bytes = run(exe, &argv, relay)?;
    serde_json::from_slice(&bytes).map_err(|_| CLI_ERROR.into())
}

pub(super) fn executable() -> R<PathBuf> {
    // Use the same install as the program card, even when a second copy exists in LOCALAPPDATA.
    let gui = crate::connect::resolve_exe("cockpit", None).map_err(|_| "Установи Cockpit Tools для Windows.")?;
    let exe = gui.with_file_name("cockpit-cli-bundled.exe");
    if !exe.is_file()
        || !dunce::canonicalize(&exe).is_ok_and(|p| crate::connect::exe_key(&p) == crate::connect::exe_key(&exe))
    {
        return Err("Не найден встроенный CLI. Обнови Cockpit Tools.".into());
    }
    Ok(exe)
}

pub(super) fn version(exe: &Path) -> Option<String> {
    let bytes = run(exe, &["--version"], None).ok()?;
    let version = std::str::from_utf8(&bytes).ok()?.trim().strip_prefix("cockpit-cli ")?;
    (version.len() <= 32 && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')).then(|| version.into())
}

pub(super) fn active_id(exe: &Path) -> R<Option<String>> {
    Ok(cli(exe, &["codex-status"], None)?["boundAccountId"].as_str().map(str::to_owned))
}

fn quota(exe: &Path, p: Platform, id: &str, refresh: Option<u16>) -> R<Quota> {
    let mut args = vec!["quota", p.name(), id];
    if refresh.is_some() {
        args.push("--refresh");
    }
    let raw = cli(exe, &args, refresh)?;
    if raw["accountId"] != id || raw["platform"] != p.name() {
        return Err(CLI_ERROR.into());
    }
    Ok(Quota::parse(&raw))
}

#[derive(Default)]
pub(super) struct Accounts {
    cache: HashMap<(Platform, String), (Instant, Quota)>,
    notices: HashMap<Platform, String>,
    errors: HashMap<Platform, String>,
    switched: HashMap<Platform, Instant>,
    blocked: HashMap<String, Instant>,
}

pub(super) type Shared = Arc<Mutex<Accounts>>;

pub(super) enum Trigger<'a> {
    Check,
    NativeLimit(&'a str),
    AgyLimit(&'a str),
}

pub(super) async fn locked<T: Send + 'static>(
    shared: &Shared,
    f: impl FnOnce(&mut Accounts) -> R<T> + Send + 'static,
) -> R<T> {
    let shared = shared.clone();
    tokio::task::spawn_blocking(move || f(&mut *shared.lock().unwrap_or_else(|e| e.into_inner())))
        .await
        .map_err(|_| CLI_ERROR)?
}

fn has_email(row: &Account) -> bool {
    row.email.as_deref().is_some_and(|e| !e.trim().is_empty())
}

fn candidates(rows: &mut Vec<Account>, at: usize, p: Platform, blocked: &HashMap<String, Instant>) {
    rows.rotate_left(at + 1);
    rows.pop(); // The current account must never be its own fallback.
    rows.retain(|r| {
        r.member
            && !r.active
            && (p != Antigravity || has_email(r))
            && !blocked.get(&r.id).is_some_and(|t| t.elapsed() < COOLDOWN)
    });
}

fn next(rows: &[Account], p: Platform) -> Option<&Account> {
    rows.iter().find(|r| {
        (p != Antigravity || has_email(r))
            && r.quota.as_ref().and_then(|q| q.remaining(p)).is_some_and(|n| n > 0)
    })
}

impl Accounts {
    fn list(&self, home: &Path, exe: &Path, p: Platform) -> R<Vec<Account>> {
        let mut rows: Vec<Account> =
            serde_json::from_value(cli(exe, &["list", p.name()], None)?).map_err(|_| CLI_ERROR)?;
        rows.retain(|a| valid_id(&a.id) && a.id.starts_with(&format!("{}_", p.name())));
        let bound = if p == Codex { active_id(exe)? } else { agy::email(home) };
        let pool = if p == Codex { native(home).ok().map(|n| n.account_ids) } else { None };
        for a in &mut rows {
            a.member = p == Antigravity || pool.as_ref().is_some_and(|ids| ids.contains(&a.id));
            a.active = bound.as_ref().is_some_and(|id| match p {
                Codex => &a.id == id,
                Antigravity => a.email.as_ref().is_some_and(|s| s.eq_ignore_ascii_case(id)),
            });
        }
        Ok(rows)
    }

    fn fill(&mut self, exe: &Path, p: Platform, rows: &mut [Account], refresh: Option<u16>) -> usize {
        self.fill_with(p, rows, refresh, Duration::from_secs(30), |id| quota(exe, p, id, refresh))
    }

    fn fill_with(
        &mut self,
        p: Platform,
        rows: &mut [Account],
        refresh: Option<u16>,
        deadline: Duration,
        fetch: impl Fn(&str) -> R<Quota> + Sync,
    ) -> usize {
        let mut failures = 0;
        self.cache.retain(|_, (time, _)| time.elapsed() < CACHE);
        let started = Instant::now();
        for batch in rows.chunks_mut(3) {
            let pending: Vec<String> = batch
                .iter()
                .filter(|row| refresh.is_some() || !self.cache.contains_key(&(p, row.id.clone())))
                .map(|row| row.id.clone())
                .collect();
            // Do not spawn extra worker threads once the batch budget has elapsed (#425).
            if started.elapsed() > deadline {
                for id in pending {
                    failures += 1;
                    if let Some((_, q)) = self.cache.get_mut(&(p, id)) {
                        q.stale = true;
                    }
                }
                for row in batch {
                    row.quota = self.cache.get(&(p, row.id.clone())).map(|(_, q)| q.clone());
                }
                continue;
            }
            let fetch = &fetch;
            let results = std::thread::scope(|scope| {
                let mut jobs = Vec::with_capacity(pending.len());
                let mut immediate = Vec::new();
                for id in pending {
                    let key_id = id.clone();
                    match std::thread::Builder::new().spawn_scoped(scope, move || {
                        let result = if started.elapsed() > deadline { Err(CLI_ERROR.into()) } else { fetch(&id) };
                        ((p, id), result)
                    }) {
                        Ok(handle) => jobs.push((key_id, handle)),
                        Err(_) => immediate.push(((p, key_id), Err(CLI_ERROR.into()))),
                    }
                }
                for (id, handle) in jobs {
                    match handle.join() {
                        Ok(outcome) => immediate.push(outcome),
                        Err(_) => immediate.push(((p, id), Err(CLI_ERROR.into()))),
                    }
                }
                immediate
            });
            for (key, result) in results {
                match result {
                    Ok(q) => {
                        self.cache.insert(key.clone(), (Instant::now(), q));
                    }
                    Err(_) => {
                        failures += 1;
                        if let Some((_, q)) = self.cache.get_mut(&key) {
                            q.stale = true;
                        }
                    }
                }
            }
            for row in batch {
                row.quota = self.cache.get(&(p, row.id.clone())).map(|(_, q)| q.clone());
            }
        }
        failures
    }

    pub(super) fn group(&mut self, home: &Path, exe: &Path, p: Platform, refresh: Option<u16>) -> Group {
        let notice = self.notices.get(&p).cloned().unwrap_or_default();
        match self.list(home, exe, p) {
            Ok(mut accounts) => {
                let failures = self.fill(exe, p, &mut accounts, refresh);
                let error = (failures > 0)
                    .then(|| format!("Не удалось получить квоты для {failures} аккаунтов."))
                    .or_else(|| self.errors.get(&p).cloned());
                Group { accounts, notice, error }
            }
            Err(e) => Group { notice, error: Some(e), ..Default::default() },
        }
    }

    fn select(&mut self, home: &Path, exe: &Path, p: Platform, row: &Account, relay: u16, reason: &str) -> R<()> {
        let switch = || cli(exe, &["switch", p.name(), &row.id], Some(relay)).map(drop);
        let email = row.email.as_deref().unwrap_or_default();
        match p {
            Codex => {
                switch()?;
                if active_id(exe)?.as_deref() != Some(&row.id) {
                    return Err("Cockpit не подтвердил выбор аккаунта Codex. Обнови список.".into());
                }
            }
            Antigravity => {
                if email.is_empty() {
                    return Err("В Cockpit нет почты этого аккаунта.".into());
                }
                agy::switch(home, &row.id, email, switch)?;
            }
        }
        self.switched.insert(p, Instant::now());
        self.errors.remove(&p);
        self.notices.insert(
            p,
            format!(
                "{reason} Выбран {}.{}",
                if email.is_empty() { &row.id } else { email },
                if p == Antigravity {
                    " Уже открытый agy может потребовать перезапуска."
                } else {
                    ""
                }
            ),
        );
        Ok(())
    }

    pub(super) fn manual(&mut self, home: &Path, exe: &Path, p: Platform, id: &str, relay: u16) -> R<()> {
        let rows = self.list(home, exe, p)?;
        let row = rows.iter().find(|r| r.id == id).ok_or("Аккаунта уже нет в Cockpit Tools.")?;
        if !row.member {
            return Err(NOT_MEMBER.into());
        }
        self.select(home, exe, p, row, relay, "Вручную.")?;
        self.blocked.remove(id);
        Ok(())
    }

    /// Probe only the current account on a timer. An actual API limit overrides cached percentages.
    /// The observed binding prevents a late 429 from undoing a manual or Cockpit-initiated switch.
    pub(super) fn auto(&mut self, home: &Path, exe: &Path, p: Platform, relay: u16, trigger: Trigger<'_>) -> R<bool> {
        let result = self.rotate(home, exe, p, relay, trigger);
        if let Err(e) = &result {
            self.errors.insert(p, e.clone());
        } else {
            self.errors.remove(&p);
        }
        result
    }

    fn rotate(&mut self, home: &Path, exe: &Path, p: Platform, relay: u16, trigger: Trigger<'_>) -> R<bool> {
        let mut rows = self.list(home, exe, p)?;
        let mut limit = !matches!(trigger, Trigger::Check);
        let Some(at) = rows.iter().position(|a| a.active) else {
            // A local agy sign-in alone is insufficient: it must match an account in Cockpit.
            return if p == Antigravity && !limit {
                Err(NO_GOOGLE.into())
            } else if limit {
                Err("Нет активного аккаунта. Выбери его вручную.".into())
            } else {
                Ok(false)
            };
        };
        let id = rows[at].id.clone();
        if matches!(trigger, Trigger::NativeLimit(before) if before != id) {
            self.notices.insert(p, "Аккаунт уже изменился в Cockpit. Повторное переключение не требуется.".into());
            return Ok(true);
        }
        let current_email = rows[at].email.clone();
        let google_changed = || {
            p == Antigravity && !agy::email(home).zip(current_email.as_ref()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        };
        if matches!(trigger, Trigger::AgyLimit(before) if !current_email.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(before)))
        {
            return Ok(false);
        }
        if !limit {
            match quota(exe, p, &id, Some(relay)) {
                Ok(q) => {
                    let remaining = q.remaining(p);
                    self.cache.insert((p, id.clone()), (Instant::now(), q));
                    if remaining.ok_or(UNKNOWN)? > 0 {
                        // The grant may have changed while Cockpit refreshed the old account.
                        if google_changed() {
                            return Err(GOOGLE_CHANGED.into());
                        }
                        return Ok(false);
                    }
                }
                Err(e) if e == LIMIT => limit = true,
                Err(e) => return Err(e),
            }
        }
        if self.switched.get(&p).is_some_and(|last| last.elapsed() < COOLDOWN) {
            return Err(WAIT.into());
        }
        self.blocked.retain(|_, last| last.elapsed() < COOLDOWN);
        if self.blocked.contains_key(&id) {
            return Err(self.errors.get(&p).cloned().unwrap_or_else(|| WAIT.into()));
        }
        candidates(&mut rows, at, p, &self.blocked);
        // Cockpit's cached percentages may predate a quota reset. Verify only eligible accounts,
        // in order, and stop at the first batch with a usable grant.
        let started = Instant::now();
        let mut unknown = false;
        for batch in rows.chunks_mut(3) {
            if started.elapsed() > Duration::from_secs(30) {
                return Err(UNKNOWN.into());
            }
            self.fill(exe, p, batch, Some(relay));
            if next(batch, p).is_some() {
                break;
            }
            unknown |= batch.iter().any(|a| a.quota.as_ref().and_then(|q| q.remaining(p)).is_none());
        }
        let row = next(&rows, p).ok_or(if unknown { UNKNOWN } else { NO_QUOTA })?;
        // Reading the pool can take a moment. A switch in Cockpit itself always wins the race,
        // but a vanished binding (`None`) is not a successful rotation (#156).
        if p == Codex {
            match active_id(exe)? {
                Some(current) if current != id => return Ok(true),
                None => return Err("Нет активного аккаунта. Выбери его вручную.".into()),
                _ => {}
            }
        }
        if google_changed() {
            return if matches!(trigger, Trigger::Check) {
                Err(GOOGLE_CHANGED.into())
            } else {
                Ok(false)
            };
        }
        let reason = if limit {
            "Автоматически из-за лимита запросов."
        } else {
            "Автоматически из-за исчерпанной квоты."
        };
        // The Native API pool may have changed during quota refresh.
        if p == Codex && !native(home)?.account_ids.contains(&row.id) {
            return Err(NOT_MEMBER.into());
        }
        self.select(home, exe, p, row, relay, reason)?;
        self.blocked.insert(id, Instant::now());
        Ok(true)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;
    pub(in crate::cockpit) fn fake_cli(home: &Path) -> PathBuf {
        let exe = home.join("fixture.cmd");
        std::fs::create_dir_all(home.join(".cockpit_tools")).unwrap();
        std::fs::write(
            home.join(".cockpit_tools/codex_local_access.json"),
            r#"{"enabled":true,"port":51001,"accountIds":["codex_a","codex_b"]}"#,
        )
        .unwrap();
        std::fs::write(&exe, r#"@echo off
if not "%HTTPS_PROXY%"=="http://127.0.0.1:0" if not "%HTTPS_PROXY%"=="http://127.0.0.1:51002" exit /b 3
if "%2"=="list" echo [{"id":"codex_a"},{"id":"codex_b"}]
if "%2"=="codex-status" if not exist "%~dp0changed" echo {"boundAccountId":"codex_a"}
if "%2"=="codex-status" if exist "%~dp0changed" echo {"boundAccountId":"codex_b"}
if "%2"=="quota" if "%4"=="codex_b" if exist "%~dp0fail-quota" exit /b 4
if "%2"=="quota" if "%4"=="codex_b" if "%5"=="--refresh" if exist "%~dp0remove-b" echo {"accountIds":["codex_a"]}>"%~dp0.cockpit_tools\codex_local_access.json"
if "%2"=="switch" if exist "%~dp0fail-switch" exit /b 5
if "%2"=="quota" set remaining=0
if "%4"=="codex_b" if "%5"=="--refresh" set remaining=60
if "%2"=="quota" echo {"accountId":"%4","platform":"codex","quota":{"status":"available","data":{"weekly":{"remainingPercent":%remaining%}}}}
if "%2"=="switch" if "%4"=="codex_b" echo chosen>>"%~dp0changed"
if "%2"=="switch" echo {"ok":true}
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        exe
    }

    #[test]
    fn add_pool_member_validates_before_spawn_and_uses_the_offline_cli() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("pool.cmd");
        let calls = dir.path().join("calls");
        std::fs::write(&exe, r#"@echo off
echo %1 %2 %3 %4>>"%~dp0calls"
if not "%HTTPS_PROXY%"=="http://127.0.0.1:0" exit /b 3
if not "%HTTP_PROXY%"=="http://127.0.0.1:0" exit /b 3
if not "%ALL_PROXY%"=="http://127.0.0.1:0" exit /b 3
if not "%5"=="" exit /b 4
echo private-stdout
echo private-stderr 1>&2
if "%3"=="codex_fail" exit /b 5
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        for id in ["", "-flag", "codex_../x", "codex_a b", "codex_a&b", &"a".repeat(161)] {
            assert!(add_pool_member(&exe, id).is_err());
        }
        assert!(!calls.exists());
        add_pool_member(&exe, "codex_a-1").unwrap();
        assert_eq!(std::fs::read_to_string(&calls).unwrap().trim(), "api-service add codex_a-1 --json");
        assert_eq!(add_pool_member(&exe, "codex_fail").unwrap_err(), CLI_ERROR);
    }

    #[test]
    fn manual_codex_selection_requires_a_confirmed_pool_member() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let exe = fake_cli(home);
        let config = home.join(".cockpit_tools/codex_local_access.json");
        let mut accounts = Accounts::default();
        for data in [r#"{"accountIds":["codex_a"]}"#, "{"] {
            std::fs::write(&config, data).unwrap();
            let error = accounts.manual(home, &exe, Codex, "codex_b", 51002).unwrap_err();
            assert!(error.contains("Native API"));
            assert!(!home.join("changed").exists());
            assert!(accounts.switched.is_empty());
        }
        std::fs::write(config, r#"{"accountIds":["codex_b"]}"#).unwrap();
        accounts.manual(home, &exe, Codex, "codex_b", 51002).unwrap();
        assert_eq!(active_id(&exe).unwrap().as_deref(), Some("codex_b"));
    }

    #[test]
    fn rotation_rejects_codex_member_removed_during_quota_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let exe = fake_cli(home);
        std::fs::write(home.join("remove-b"), "").unwrap();
        let mut accounts = Accounts::default();
        let error = accounts.auto(home, &exe, Codex, 51002, Trigger::Check).unwrap_err();
        assert_eq!(error, NOT_MEMBER);
        assert_eq!(native(home).unwrap().account_ids, ["codex_a"]);
        assert!(!home.join("changed").exists());
        assert!(accounts.switched.is_empty() && accounts.blocked.is_empty());
    }

    #[test]
    fn rotation_can_retry_after_a_failed_refresh_or_switch() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let exe = fake_cli(home);
        let mut accounts = Accounts::default();
        for (marker, expected) in [("fail-quota", UNKNOWN), ("fail-switch", CLI_ERROR)] {
            std::fs::write(home.join(marker), "").unwrap();
            assert_eq!(accounts.auto(home, &exe, Codex, 51002, Trigger::Check).unwrap_err(), expected);
            assert!(!home.join("changed").exists());
            assert!(accounts.switched.is_empty() && accounts.blocked.is_empty());
            std::fs::remove_file(home.join(marker)).unwrap();
        }
        assert!(accounts.auto(home, &exe, Codex, 51002, Trigger::Check).unwrap());
        assert_eq!(active_id(&exe).unwrap().as_deref(), Some("codex_b"));
        assert!(accounts.blocked.contains_key("codex_a"));
        assert_eq!(accounts.auto(home, &exe, Codex, 51002, Trigger::NativeLimit("codex_b")).unwrap_err(), WAIT);
    }

    #[test]
    fn cli_rotation_is_serialized_bounded_and_respects_cockpits_choice() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let exe = fake_cli(home);
        let mut a = Accounts::default();
        let cached = a.group(home, &exe, Codex, None);
        assert_eq!(cached.accounts[1].quota.as_ref().unwrap().remaining(Codex), Some(0));
        assert!(a.auto(home, &exe, Codex, 51002, Trigger::Check).unwrap());
        assert_eq!(active_id(&exe).unwrap().as_deref(), Some("codex_b"));
        assert!(a.auto(home, &exe, Codex, 51002, Trigger::NativeLimit("codex_a")).unwrap());
        assert_eq!(a.auto(home, &exe, Codex, 51002, Trigger::NativeLimit("codex_b")).unwrap_err(), WAIT);
        assert_eq!(std::fs::read_to_string(home.join("changed")).unwrap().lines().count(), 1);
        a.switched.clear();
        assert_eq!(a.auto(home, &exe, Codex, 51002, Trigger::NativeLimit("codex_b")).unwrap_err(), NO_QUOTA);
        assert!(a.manual(home, &exe, Codex, "codex_ignored", 51002).is_err());
    }

    #[test]
    fn google_check_requires_a_matching_cockpit_account_but_not_a_switch() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = home.join("fixture.cmd");
        std::fs::write(&exe, r#"@echo off
if "%2"=="list" echo [{"id":"antigravity_a","email":"a@example.org"}]
if "%2"=="quota" echo {"accountId":"%4","platform":"antigravity","quota":{"status":"available","data":{"models":[{"name":"gemini-flash","percentage":50}]}}}
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        let mut a = Accounts::default();
        let mut check = || a.auto(home, &exe, Antigravity, 51002, Trigger::Check);
        assert_eq!(check().unwrap_err(), NO_GOOGLE);
        for email in ["unknown@example.org", "A@example.org"] {
            let metadata = json!({"auth_method":"test","writer_id":"test","id_token_email":email,"token":{}});
            std::fs::write(dir.join("antigravity-oauth-token"), metadata.to_string()).unwrap();
            if email.starts_with("unknown") {
                assert_eq!(check().unwrap_err(), NO_GOOGLE);
            } else {
                assert!(!check().unwrap(), "the active account has quota and needs no switch");
            }
        }
    }

    #[test]
    fn google_check_rejects_a_switch_or_logout_during_a_positive_quota_refresh() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = home.join("fixture.cmd");
        std::fs::write(&exe, r#"@echo off
if "%2"=="list" echo [{"id":"antigravity_a","email":"a@example.org"},{"id":"antigravity_b","email":"b@example.org"}]
if "%2"=="quota" if "%5"=="--refresh" copy /y "%~dp0next.json" "%~dp0.gemini\antigravity-cli\antigravity-oauth-token" >nul
if "%2"=="quota" echo {"accountId":"%4","platform":"antigravity","quota":{"status":"available","data":{"models":[{"name":"gemini-flash","percentage":50}]}}}
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        let metadata = |email| json!({"auth_method":"test","writer_id":"test","id_token_email":email,"token":{}}).to_string();
        for next in ["b@example.org", ""] {
            std::fs::write(dir.join("antigravity-oauth-token"), metadata("a@example.org")).unwrap();
            std::fs::write(home.join("next.json"), metadata(next)).unwrap();
            let mut accounts = Accounts::default();
            let error = accounts.auto(home, &exe, Antigravity, 51002, Trigger::Check).unwrap_err();
            assert!(error.contains("Активный аккаунт Google изменился"), "{error}");
            assert!(accounts.switched.is_empty() && accounts.blocked.is_empty());
        }
    }

    #[test]
    fn agy_limit_switches_only_the_observed_account_and_manual_selection_is_immediate() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir).unwrap();
        let grant = |name| {
            json!({"auth_method":"consumer","writer_id":"test",
            "id_token_email":format!("{name}@example.org"),"token":{"access_token":"sample","refresh_token":"sample"}
        }).to_string()
        };
        let file = dir.join("antigravity-oauth-token");
        std::fs::write(&file, grant("a")).unwrap();
        for id in ["a", "b"] {
            std::fs::write(home.join(format!("antigravity_{id}.json")), grant(id)).unwrap();
        }
        let exe = home.join("fixture.cmd");
        std::fs::write(&exe, r#"@echo off
if "%2"=="list" echo [{"id":"antigravity_a","email":"a@example.org"},{"id":"antigravity_b","email":"b@example.org"}]
if "%2"=="quota" if "%5"=="--refresh" echo {"accountId":"%4","platform":"antigravity","quota":{"status":"available","data":{"models":[{"name":"gemini-flash","percentage":50}]}}}
if "%2"=="switch" if not "%HTTPS_PROXY%"=="http://127.0.0.1:51002" exit /b 3
if "%2"=="switch" copy /y "%~dp0%4.json" "%~dp0.gemini\antigravity-cli\antigravity-oauth-token" >nul
if "%2"=="switch" echo {"ok":true}
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        let mut a = Accounts::default();
        let limit = Trigger::AgyLimit("A@example.org");
        assert!(a.auto(home, &exe, Antigravity, 51002, limit).unwrap());
        assert_eq!(agy::email(home).as_deref(), Some("b@example.org"));
        assert!(a.notices[&Antigravity].contains("лимита"));
        assert!(!a.auto(home, &exe, Antigravity, 51002, Trigger::AgyLimit("a@example.org")).unwrap());
        assert_eq!(a.auto(home, &exe, Antigravity, 51002, Trigger::AgyLimit("b@example.org")).unwrap_err(), WAIT);
        a.manual(home, &exe, Antigravity, "antigravity_a", 51002).unwrap();
        assert_eq!(agy::email(home).as_deref(), Some("a@example.org"));
        assert_eq!(std::fs::read_to_string(file.with_extension("antidex.bak")).unwrap(), grant("b"));
        assert!(a.notices[&Antigravity].contains("Вручную"));
    }
    #[test]
    fn both_windows_and_cockpits_pool_constrain_rotation() {
        let row = |id: &str, h, w, member| Account {
            id: id.into(),
            member,
            quota: Some(Quota::parse(&json!({"quota":{"status":"available","data":{
                "hourly":{"remainingPercent":h,"resetAt":1800000000},"weekly":{"remainingPercent":w}
            }}}))),
            ..Default::default()
        };
        let rows = vec![row("a", 80, 0, true), row("b", 0, 80, true), row("c", 50, 50, false), row("d", 50, 1, true)];
        let choose = |mut rows: Vec<Account>, at, blocked| {
            candidates(&mut rows, at, Codex, &blocked);
            next(&rows, Codex).map(|a| a.id.clone())
        };
        assert_eq!(choose(rows.clone(), 0, HashMap::new()).as_deref(), Some("d"));
        assert!(choose(rows.clone(), 0, HashMap::from([("d".into(), Instant::now())])).is_none());
        assert!(choose(rows.clone(), 3, HashMap::new()).is_none());
        assert_eq!(rows[0].quota.as_ref().unwrap().hourly.as_ref().unwrap().reset, Some(1800000000));
        assert!(choose(rows[3..].to_vec(), 0, HashMap::new()).is_none());
    }
    #[test]
    fn gemini_uses_text_models_only_and_stale_quota_is_unknown() {
        let mut raw = json!({"quota":{"status":"available","data":{"models":[
            {"name":"gemini-strong","percentage":0},{"name":"gemini-flash","percentage":12,"reset_time":"2030-01-01T00:00:00Z"},
            {"name":"gemini-image","percentage":100},{"name":"other","percentage":100}
        ]}}});
        let q = Quota::parse(&raw);
        assert_eq!(q.remaining(Antigravity), Some(12));
        assert_eq!(q.gemini.unwrap().reset, Some(1893456000));
        raw["quota"]["status"] = json!("stale");
        assert_eq!(Quota::parse(&raw).remaining(Antigravity), None);
        assert_eq!(Quota::default().remaining(Codex), None);
    }

    #[test]
    fn antigravity_rotation_skips_accounts_without_email() {
        let make = |id: &str, email: Option<&str>, pct: u64| Account {
            id: id.into(),
            email: email.map(str::to_owned),
            member: true,
            quota: Some(Quota::parse(&json!({"quota":{"status":"available","data":{
                "models":[{"name":"gemini-flash","percentage":pct}]
            }}}))),
            ..Default::default()
        };
        let mut rows = vec![
            make("antigravity_a", Some("a@example.org"), 0),
            make("antigravity_no_email", None, 100),
            make("antigravity_blank", Some("   "), 90),
            make("antigravity_b", Some("b@example.org"), 40),
        ];
        candidates(&mut rows, 0, Antigravity, &HashMap::new());
        assert_eq!(next(&rows, Antigravity).map(|a| a.id.as_str()), Some("antigravity_b"));

        let mut none_valid = vec![
            make("antigravity_a", Some("a@example.org"), 0),
            make("antigravity_no_email", None, 100),
        ];
        candidates(&mut none_valid, 0, Antigravity, &HashMap::new());
        assert!(next(&none_valid, Antigravity).is_none());
    }

    #[test]
    fn vanished_codex_binding_during_refresh_is_not_treated_as_success() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let exe = home.join("fixture.cmd");
        std::fs::create_dir_all(home.join(".cockpit_tools")).unwrap();
        std::fs::write(
            home.join(".cockpit_tools/codex_local_access.json"),
            r#"{"enabled":true,"port":51001,"accountIds":["codex_a","codex_b"]}"#,
        )
        .unwrap();
        std::fs::write(&exe, r#"@echo off
if "%2"=="list" echo [{"id":"codex_a"},{"id":"codex_b"}]
if "%2"=="codex-status" if not exist "%~dp0gone" echo {"boundAccountId":"codex_a"}
if "%2"=="codex-status" if exist "%~dp0gone" echo {"boundAccountId":null}
if "%2"=="quota" if "%4"=="codex_a" echo {"accountId":"codex_a","platform":"codex","quota":{"status":"available","data":{"weekly":{"remainingPercent":0}}}}
if "%2"=="quota" if "%4"=="codex_b" echo gone>"%~dp0gone" & echo {"accountId":"codex_b","platform":"codex","quota":{"status":"available","data":{"weekly":{"remainingPercent":80}}}}
if "%2"=="switch" echo switched>"%~dp0switched" & echo {"ok":true}
exit /b 0
"#.replace('\n', "\r\n")).unwrap();
        let mut accounts = Accounts::default();
        let err = accounts.auto(home, &exe, Codex, 51002, Trigger::Check).unwrap_err();
        assert!(err.contains("Нет активного аккаунта"), "{err}");
        assert!(!home.join("switched").exists());
    }

    #[tokio::test]
    async fn quota_worker_panic_and_deadline_do_not_poison_accounts_mutex() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let shared = Shared::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let failures = locked(&shared, move |a| {
            let mut rows = vec![
                Account { id: "codex_1".into(), ..Default::default() },
                Account { id: "codex_2".into(), ..Default::default() },
            ];
            let f = a.fill_with(Codex, &mut rows, Some(51002), Duration::from_secs(30), |id| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                if id == "codex_1" {
                    panic!("simulated worker failure");
                }
                Ok(Quota::parse(&json!({"quota":{"status":"available","data":{"weekly":{"remainingPercent":75}}}})))
            });
            assert_eq!(rows[0].quota.as_ref().and_then(|q| q.remaining(Codex)), None);
            assert_eq!(rows[1].quota.as_ref().and_then(|q| q.remaining(Codex)), Some(75));
            Ok(f)
        })
        .await
        .unwrap();
        assert_eq!(failures, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Expired deadline must not spawn workers for remaining batches.
        let spawned = Arc::new(AtomicUsize::new(0));
        let spawned_ref = spawned.clone();
        let late_failures = locked(&shared, move |a| {
            let mut rows: Vec<_> = (0..6)
                .map(|i| Account { id: format!("codex_late_{i}"), ..Default::default() })
                .collect();
            let f = a.fill_with(Codex, &mut rows, Some(51002), Duration::ZERO, |_| {
                spawned_ref.fetch_add(1, Ordering::SeqCst);
                Ok(Quota::default())
            });
            Ok(f)
        })
        .await
        .unwrap();
        assert_eq!(late_failures, 6);
        assert_eq!(spawned.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn gemini_window_quota_uses_minimum_of_5h_and_weekly() {
        let exhausted_5h = Quota::parse(&json!({
            "quota": {
                "status": "available",
                "data": {
                    "models": [
                        {"name": "gemini-weekly", "percentage": 74, "reset_time": "2026-12-26T14:02:02Z"},
                        {"name": "gemini-5h", "percentage": 0, "reset_time": "2026-12-25T20:45:44Z"},
                        {"name": "3p-weekly", "percentage": 50, "reset_time": "2026-12-29T14:54:07Z"}
                    ]
                }
            }
        }));
        assert_eq!(exhausted_5h.remaining(Antigravity), Some(0));

        let healthy = Quota::parse(&json!({
            "quota": {
                "status": "available",
                "data": {
                    "models": [
                        {"name": "gemini-weekly", "percentage": 80, "reset_time": "2026-12-26T14:02:02Z"},
                        {"name": "gemini-5h", "percentage": 100, "reset_time": "2026-12-25T21:53:21Z"}
                    ]
                }
            }
        }));
        assert_eq!(healthy.remaining(Antigravity), Some(80));
    }
}

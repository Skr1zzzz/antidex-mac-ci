//! Google account readiness. Sign-in happens in a fresh, visible Camoufox window.
//! The browser owns authentication. Only page text and the account label are
//! inspected, after confirmation, on the four Google account pages below.
//! Local browser and Cockpit metadata are separate hints, never proof of sign-in.

use crate::{browser, geo::Geo, loopback, process, R};
use futures_util::{SinkExt, StreamExt};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

#[derive(Clone, Debug, Serialize)]
pub struct HubStatus {
    pub email: Option<String>,
    pub user_tier: Option<String>,
    pub user_tier_name: Option<String>,
    pub models: usize,
}

impl HubStatus {
    fn has_tier(&self) -> bool {
        self.user_tier.is_some() || self.user_tier_name.is_some()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveredAccount {
    pub email: String,
    pub source: String,
    pub in_cockpit: bool,
    pub cockpit_plan: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GoogleAccountReport {
    pub authuser: u8,
    pub email: String,
    pub age_status: String,
    pub limited18: bool,
    pub plan: Option<String>,
    pub trial: bool,
    pub subscription: Option<String>,
    pub verdict: String,
    pub issues: Vec<String>,
    pub verify_url: Option<String>,
    pub in_cockpit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cockpit_plan: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub accounts: Vec<GoogleAccountReport>,
    pub discovered: Vec<DiscoveredAccount>,
    pub hub: Option<HubStatus>,
    pub note: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub local_only: bool,
}

impl Report {
    fn local_only(
        reason: &str,
        hub: Option<HubStatus>,
        discovered: Vec<DiscoveredAccount>,
    ) -> Self {
        let mut note = format!("{reason} Возраст и подписки Google не проверены.");
        if !hub.as_ref().is_some_and(HubStatus::has_tier) {
            note.push(' ');
            note.push_str(HUB_UNAVAILABLE);
        }
        Self {
            accounts: vec![],
            discovered,
            hub,
            note: Some(note),
            local_only: true,
        }
    }
}

const NO_LOGIN: &str =
    "Вход в Google не подтверждён. Войди в аккаунт в окне проверки и повтори попытку.";
const HUB_UNAVAILABLE: &str = "Не удалось проверить тариф в локальном Antigravity Hub.";
const HUB_TIMEOUT: Duration = Duration::from_secs(3);
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const TIMED_OUT: &str = "Время проверки Google истекло. Запусти проверку ещё раз.";
const CANCELLED: &str = "Проверка Google отменена.";
const CLOSED: &str = "Окно проверки Google закрыто или недоступно.";
const INVALID: &str = "Не удалось проверить страницу Google в браузере Antidex.";
const NO_TAB: &str = "Camoufox не смог открыть вкладку для проверки Google.";
const DISCOVERY_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const DISCOVERY_MAX_ENTRIES: usize = 512;
// Bound directory work separately from the number of eligible metadata files.
const DISCOVERY_MAX_SCANNED: usize = 4096;

#[derive(Default)]
struct CollectedAccount {
    sources: Vec<String>,
    in_cockpit: bool,
    plan: Option<String>,
}

#[derive(Default)]
struct DiscoveryCollector(BTreeMap<String, CollectedAccount>);

// These are complete addresses from metadata, never substrings of arbitrary text.
fn local_email(raw: &str) -> Option<String> {
    let email = raw.trim();
    let (local, domain) = email.split_once('@')?;
    if email.len() > 254
        || local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._%+-".contains(&c))
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    let (_, tld) = domain.rsplit_once('.')?;
    (tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_alphabetic()))
        .then(|| email.to_ascii_lowercase())
}

fn display_label(text: &str) -> Option<&str> {
    let text = text.trim();
    (!text.is_empty()
        && text.len() <= 128
        && !text.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }))
    .then_some(text)
}

impl DiscoveryCollector {
    fn add(&mut self, email: &str, source: &str) -> Option<&mut CollectedAccount> {
        let key = local_email(email)?;
        if self.0.len() >= DISCOVERY_MAX_ENTRIES && !self.0.contains_key(&key) {
            return None;
        }
        let account = self.0.entry(key).or_default();
        if !account.sources.iter().any(|s| s == source) {
            account.sources.push(source.to_owned());
        }
        Some(account)
    }

    fn cockpit(&mut self, email: &str, plan: Option<&str>) {
        if let Some(account) = self.add(email, "Cockpit Tools") {
            account.in_cockpit = true;
            if account.plan.is_none() {
                account.plan = plan.and_then(display_label).map(str::to_owned);
            }
        }
    }

    fn finish(self) -> Vec<DiscoveredAccount> {
        self.0
            .into_iter()
            .map(|(email, account)| DiscoveredAccount {
                email,
                source: account.sources.join(", "),
                in_cockpit: account.in_cockpit,
                cockpit_plan: account.plan,
            })
            .collect()
    }
}

// Exclude links (including directory junctions) and non-regular files, e.g. pipes.
fn plain_metadata(path: &Path) -> Option<std::fs::Metadata> {
    let meta = path.symlink_metadata().ok()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return None;
        }
    }
    (!meta.is_symlink()).then_some(meta)
}

fn plain_dir(path: &Path) -> bool {
    plain_metadata(path).is_some_and(|meta| meta.is_dir())
}

fn discovery_file(path: &Path) -> Option<std::fs::Metadata> {
    plain_metadata(path).filter(|m| m.is_file() && m.len() <= DISCOVERY_MAX_FILE_BYTES)
}

// Project only allowlisted fields. Serde skips unrelated values (including the
// rest of signedInUser and Cockpit records) without building a JSON document.
fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let len = discovery_file(path)?.len();
    let file = std::fs::File::open(path).ok()?;
    let reader = std::io::BufReader::new((&file).take(len));
    let value = serde_json::from_reader(reader).ok()?;
    (file.metadata().ok()?.len() == len).then_some(value)
}

fn children(root: &Path, eligible: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    if !plain_dir(root) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries
        .take(DISCOVERY_MAX_SCANNED)
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| eligible(path))
        .take(DISCOVERY_MAX_ENTRIES)
        .collect();
    paths.sort_unstable();
    paths
}

#[derive(Deserialize)]
struct LocalState {
    profile: ChromiumProfiles,
}

#[derive(Deserialize)]
struct ChromiumProfiles {
    info_cache: BTreeMap<String, ChromiumProfile>,
}

#[derive(Deserialize)]
struct ChromiumProfile {
    user_name: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct EmailField {
    email: Option<String>,
}

#[derive(Deserialize)]
struct Preferences {
    account_info: Vec<PreferenceAccount>,
}

// A malformed entry must not invalidate the other accounts in this profile.
#[derive(Deserialize)]
#[serde(untagged)]
enum PreferenceAccount {
    Address { email: String },
    Other(serde::de::IgnoredAny),
}

fn browser_source(browser: &str, name: &str) -> String {
    match display_label(name) {
        Some(label) => format!("{browser} · {label}"),
        None => browser.to_owned(),
    }
}

fn discover_chromium(root: &Path, browser: &str, collector: &mut DiscoveryCollector) {
    if !plain_dir(root) {
        return;
    }
    let state = read_json_file::<LocalState>(&root.join("Local State"));
    let mut labels = BTreeMap::new();
    if let Some(state) = state {
        for (dir, profile) in state
            .profile
            .info_cache
            .into_iter()
            .take(DISCOVERY_MAX_ENTRIES)
        {
            // Cache keys are labels only. Never resolve a path supplied by Local State.
            if dir.is_empty()
                || matches!(dir.as_str(), "." | "..")
                || dir.contains(['/', '\\', ':'])
                || display_label(&dir).is_none()
            {
                continue;
            }
            let name = profile
                .name
                .as_deref()
                .and_then(display_label)
                .unwrap_or(&dir);
            let source = browser_source(browser, name);
            if let Some(email) = profile.user_name.as_deref() {
                collector.add(email, &source);
            }
            labels.insert(dir, source);
        }
    }
    // Opera also has installations with Preferences directly under the browser root.
    let preferences = std::iter::once(root.to_owned()).chain(children(root, |dir| {
        plain_dir(dir) && discovery_file(&dir.join("Preferences")).is_some()
    }));
    for dir in preferences {
        let Some(prefs) = read_json_file::<Preferences>(&dir.join("Preferences")) else {
            continue;
        };
        let key = if dir == root {
            "Default"
        } else {
            dir.file_name().and_then(|s| s.to_str()).unwrap_or_default()
        };
        let source = labels
            .get(key)
            .cloned()
            .unwrap_or_else(|| browser_source(browser, key));
        for email in prefs
            .account_info
            .into_iter()
            .filter_map(|account| match account {
                PreferenceAccount::Address { email } => Some(email),
                PreferenceAccount::Other(_) => None,
            })
            .take(DISCOVERY_MAX_ENTRIES)
        {
            collector.add(&email, &source);
        }
    }
}

#[derive(Deserialize)]
struct SignedInUser {
    #[serde(rename = "accountData")]
    account_data: EmailField,
}

fn discover_gecko_profiles(root: &Path, browser: &str, collector: &mut DiscoveryCollector) {
    if !plain_dir(root) {
        return;
    }
    // Check only the browser's profile locations, never descend into site storage.
    let is_profile = |dir: &Path| {
        // This is a presence check only. Never open the cookie database.
        plain_dir(dir)
            && plain_metadata(&dir.join("cookies.sqlite")).is_some_and(|m| m.is_file())
            && discovery_file(&dir.join("signedInUser.json")).is_some()
    };
    for dir in children(&root.join("Profiles"), is_profile)
        .into_iter()
        .chain(children(root, is_profile))
    {
        let Some(email) = read_json_file::<SignedInUser>(&dir.join("signedInUser.json"))
            .and_then(|user| user.account_data.email)
        else {
            continue;
        };
        let label = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        collector.add(&email, &browser_source(browser, label));
    }
}

#[derive(Deserialize)]
struct CockpitMetadata {
    email: Option<String>,
    plan_type: Option<String>,
    kind: Option<String>,
    platform: Option<String>,
    provider: Option<String>,
}

fn discover_cockpit(root: &Path, collector: &mut DiscoveryCollector) {
    if !plain_dir(root) {
        return;
    }
    #[cfg(any(windows, target_os = "macos"))]
    cockpit_index::read(&root.join("antigravity_accounts.sqlite"), collector);
    for path in children(&root.join("accounts"), |path| {
        // Some installations store additional providers alongside Google accounts.
        let Some(stem) = path.file_stem().and_then(|name| name.to_str()) else {
            return false;
        };
        if let Some((provider, _)) = stem.split_once('_') {
            if !matches!(provider, "antigravity" | "google" | "gemini" | "account") {
                return false;
            }
        }
        path.extension().is_some_and(|ext| ext == "json") && discovery_file(path).is_some()
    }) {
        let Some(record) = read_json_file::<CockpitMetadata>(&path) else {
            continue;
        };
        if [record.kind, record.platform, record.provider]
            .iter()
            .flatten()
            .any(|s| {
                !matches!(
                    s.to_ascii_lowercase().as_str(),
                    "antigravity" | "google" | "gemini"
                )
            })
        {
            continue;
        }
        if let Some(email) = record.email {
            collector.cockpit(&email, record.plan_type.as_deref());
        }
    }
}

// Current Cockpit versions encrypt the per-account records. The separate
// summaries table is a public index. Never open a storage key or select payload.
#[cfg(any(windows, target_os = "macos"))]
mod cockpit_index {
    use super::*;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::ptr::{null, null_mut};

    // Both supported systems supply SQLite. Keep the system ABI confined here.
    #[cfg_attr(windows, link(name = "winsqlite3"))]
    #[cfg_attr(target_os = "macos", link(name = "sqlite3"))]
    unsafe extern "system" {
        fn sqlite3_open_v2(
            name: *const c_char,
            db: *mut *mut c_void,
            flags: c_int,
            vfs: *const c_char,
        ) -> c_int;
        fn sqlite3_close(db: *mut c_void) -> c_int;
        fn sqlite3_prepare_v2(
            db: *mut c_void,
            sql: *const c_char,
            len: c_int,
            stmt: *mut *mut c_void,
            tail: *mut *const c_char,
        ) -> c_int;
        fn sqlite3_step(stmt: *mut c_void) -> c_int;
        fn sqlite3_column_text(stmt: *mut c_void, col: c_int) -> *const u8;
        fn sqlite3_column_bytes(stmt: *mut c_void, col: c_int) -> c_int;
        fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    }

    const SQLITE_ROW: c_int = 100;
    const SQLITE_DONE: c_int = 101;
    const SQLITE_OPEN_READONLY: c_int = 1;
    const SQLITE_OPEN_URI: c_int = 0x40;

    struct Database(*mut c_void);
    impl Drop for Database {
        fn drop(&mut self) {
            // SQLite permits closing a null or partially opened handle.
            unsafe {
                sqlite3_close(self.0);
            }
        }
    }

    impl Database {
        fn open(name: &CStr, flags: c_int) -> Option<Self> {
            let mut db = Self(null_mut());
            // The NUL-terminated name and the output pointer live through open.
            let rc = unsafe { sqlite3_open_v2(name.as_ptr(), &mut db.0, flags, null()) };
            (rc == 0 && !db.0.is_null()).then_some(db)
        }

        fn query(&self, sql: &CStr) -> Option<Statement<'_>> {
            let mut stmt = Statement {
                raw: null_mut(),
                _db: self,
            };
            // Only fixed statements are prepared. The borrow keeps the connection alive.
            let rc =
                unsafe { sqlite3_prepare_v2(self.0, sql.as_ptr(), -1, &mut stmt.raw, null_mut()) };
            (rc == 0 && !stmt.raw.is_null()).then_some(stmt)
        }
    }

    struct Statement<'a> {
        raw: *mut c_void,
        _db: &'a Database,
    }
    impl Drop for Statement<'_> {
        fn drop(&mut self) {
            // Finalize accepts null and releases a prepared statement exactly once.
            unsafe {
                sqlite3_finalize(self.raw);
            }
        }
    }

    impl Statement<'_> {
        fn step(&mut self) -> c_int {
            // The statement is live and exclusively borrowed.
            unsafe { sqlite3_step(self.raw) }
        }

        fn text(&self, col: c_int, max: usize) -> Option<&str> {
            // Called on a row of the two-column SELECT. Borrow the UTF-8 bytes
            // only until the next step. NULL and failed conversions are ignored.
            unsafe {
                let ptr = sqlite3_column_text(self.raw, col);
                if ptr.is_null() {
                    return None;
                }
                let len = usize::try_from(sqlite3_column_bytes(self.raw, col)).ok()?;
                if len > max {
                    return None;
                }
                std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).ok()
            }
        }
    }

    pub(super) fn read(path: &Path, collector: &mut DiscoveryCollector) {
        let Some(before) = discovery_file(path) else {
            return;
        };
        let Ok(mut url) = reqwest::Url::from_file_path(path) else {
            return;
        };
        // SQLite must never create a database, journal or shared-memory file.
        url.set_query(Some("mode=ro&immutable=1"));
        let Ok(name) = CString::new(url.as_str()) else {
            return;
        };
        let Some(db) = Database::open(&name, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI) else {
            return;
        };
        // Reject views and virtual tables. A stale or damaged index is optional.
        let Some(mut table) = db.query(
            c"SELECT 1 FROM sqlite_master WHERE type='table' AND name='summaries' AND rootpage>0",
        ) else {
            return;
        };
        if table.step() != SQLITE_ROW {
            return;
        }
        let Some(mut rows) =
            db.query(c"SELECT email, plan_type FROM main.summaries NOT INDEXED LIMIT 512")
        else {
            return;
        };
        let mut found = Vec::new();
        loop {
            match rows.step() {
                SQLITE_ROW => {
                    if let Some(email) = rows.text(0, 254).and_then(local_email) {
                        let plan = rows.text(1, 128).and_then(display_label).map(str::to_owned);
                        found.push((email, plan));
                    }
                }
                SQLITE_DONE => break,
                _ => return,
            }
        }
        let Some(after) = discovery_file(path) else {
            return;
        };
        if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
            return;
        }
        for (email, plan) in found {
            collector.cockpit(&email, plan.as_deref());
        }
    }

    #[test]
    fn encrypted_records_use_only_the_read_only_summary_index() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Cockpit #1");
        let file = root.join("antigravity_accounts.sqlite");
        std::fs::create_dir_all(root.join("accounts")).unwrap();
        std::fs::write(
            root.join("accounts/antigravity_demo.json"),
            br#"{"kind":"antigravity","ciphertext":"unavailable"}"#,
        )
        .unwrap();
        let path = CString::new(file.to_str().unwrap()).unwrap();
        {
            let db = Database::open(&path, 2 | 4).unwrap(); // READWRITE | CREATE on the scratch fixture only.
            for sql in [
                c"CREATE TABLE summaries(email TEXT, plan_type TEXT, payload TEXT)",
                c"INSERT INTO summaries VALUES ('DEMO@example.com', 'Pro', 'ignored'), ('new@example.com', NULL, 'ignored'), ('invalid', 'bad', 'ignored')",
            ] {
                assert_eq!(db.query(sql).unwrap().step(), SQLITE_DONE);
            }
        }
        let original = std::fs::read(&file).unwrap();
        let chrome = temp.path().join("Chrome");
        std::fs::create_dir_all(&chrome).unwrap();
        std::fs::write(
            chrome.join("Local State"),
            br#"{"profile":{"info_cache":{"Default":{"user_name":"demo@example.com"}}}}"#,
        )
        .unwrap();
        let rows = discover_from_roots(&[("Chrome", chrome)], &[], Some(&root));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.in_cockpit));
        assert_eq!(rows[0].email, "demo@example.com");
        assert_eq!(rows[0].source, "Chrome · Default, Cockpit Tools");
        assert_eq!(rows[0].cockpit_plan.as_deref(), Some("Pro"));
        assert_eq!(rows[1].cockpit_plan, None);
        assert_eq!(std::fs::read(&file).unwrap(), original);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(DISCOVERY_MAX_FILE_BYTES + 1)
            .unwrap();
        assert!(discover_from_roots(&[], &[], Some(&root)).is_empty());
        std::fs::write(&file, b"not a database").unwrap();
        assert!(discover_from_roots(&[], &[], Some(&root)).is_empty());
    }
}

fn discover_from_roots(
    chromium: &[(&str, PathBuf)],
    gecko: &[(&str, PathBuf)],
    cockpit: Option<&Path>,
) -> Vec<DiscoveredAccount> {
    let mut collector = DiscoveryCollector::default();
    for (browser, root) in chromium {
        discover_chromium(root, browser, &mut collector);
    }
    for (browser, root) in gecko {
        discover_gecko_profiles(root, browser, &mut collector);
    }
    if let Some(root) = cockpit {
        discover_cockpit(root, &mut collector);
    }
    collector.finish()
}

pub fn discover_local_accounts() -> Vec<DiscoveredAccount> {
    let mut chromium = Vec::new();
    let mut gecko = Vec::new();
    let home = crate::claude_cli::home_dir().filter(|path| path.is_absolute());

    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            for (browser, relative) in [
                ("Chrome", r"Google\Chrome\User Data"),
                ("Edge", r"Microsoft\Edge\User Data"),
                ("Brave", r"BraveSoftware\Brave-Browser\User Data"),
                ("Vivaldi", r"Vivaldi\User Data"),
                ("Opera", r"Opera Software\Opera Stable"),
                ("Yandex", r"Yandex\YandexBrowser\User Data"),
            ] {
                chromium.push((browser, base.join(relative)));
            }
        }
        if let Some(base) = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            chromium.push(("Opera", base.join(r"Opera Software\Opera Stable")));
            for (browser, relative) in [
                ("Firefox", r"Mozilla\Firefox"),
                ("Zen", "zen"),
                ("Waterfox", "Waterfox"),
                ("LibreWolf", "LibreWolf"),
            ] {
                gecko.push((browser, base.join(relative)));
            }
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(home) = home.as_ref() {
        let app_support = home.join("Library/Application Support");
        for (browser, relative) in [
            ("Chrome", "Google/Chrome"),
            ("Edge", "Microsoft Edge"),
            ("Brave", "BraveSoftware/Brave-Browser"),
            ("Vivaldi", "Vivaldi"),
            ("Opera", "com.operasoftware.Opera"),
            ("Yandex", "Yandex/YandexBrowser"),
        ] {
            chromium.push((browser, app_support.join(relative)));
        }
        for browser in ["Firefox", "Zen", "Waterfox", "LibreWolf"] {
            gecko.push((browser, app_support.join(browser)));
        }
        // Zen also uses a lowercase directory on case-sensitive APFS volumes.
        if !plain_dir(&app_support.join("Zen")) {
            gecko.push(("Zen", app_support.join("zen")));
        }
    }

    let cockpit = home.as_ref().map(|home| home.join(".cockpit_tools"));
    discover_from_roots(&chromium, &gecko, cockpit.as_deref())
}

fn mark_cockpit_accounts(accounts: &mut [GoogleAccountReport], discovered: &[DiscoveredAccount]) {
    for account in accounts {
        let matched = discovered
            .iter()
            .find(|local| local.in_cockpit && local.email.eq_ignore_ascii_case(&account.email));
        account.in_cockpit = matched.is_some();
        account.cockpit_plan = matched.and_then(|local| local.cockpit_plan.clone());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Account,
    Age,
    Ai,
    Subscriptions,
}

impl Page {
    fn url(self, index: u8) -> String {
        let (host, path) = match self {
            Self::Account => ("myaccount", ""),
            Self::Age => ("myaccount", "age-verification"),
            Self::Ai => ("one", "ai"),
            Self::Subscriptions => ("myaccount", "subscriptions"),
        };
        format!("https://{host}.google.com/u/{index}/{path}")
    }
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn account_email(label: &str) -> Option<String> {
    // Even a Gmail address in the page body may belong to another account.
    static LABEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i-u)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").unwrap());
    LABEL.find(label).map(|m| m.as_str().to_owned())
}

fn age_status(text: &str) -> &'static str {
    static NOT_REQUIRED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\b(?:no\s+age\s+verification(?:\s+(?:is\s+)?(?:required|needed|necessary))?|age\s+verification\s+(?:is\s+not|isn['’]t|not|is\s+no\s+longer|no\s+longer)\s+(?:required|needed|necessary))\b",
        )
        .unwrap()
    });
    let lower = text.to_ascii_lowercase();
    if lower.contains("age is verified") {
        "verified"
    } else if lower.contains("choose how to verify your age") {
        "required"
    } else if NOT_REQUIRED.is_match(text) {
        "unknown"
    } else if lower.contains("age verification") {
        "required"
    } else {
        "unknown"
    }
}

static AI_PLAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bGoogle AI (?:Pro|Ultra)\b").unwrap());

fn trial_offer(terms: &str) -> bool {
    // Whitespace has been flattened. Stop at the next plan heading, not at a
    // period (a decimal point or punctuation after the plan name is common).
    static NEXT_PLAN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:Current Plan|Google AI (?:Pro|Ultra|Plus)|Basic|Standard|Premium|Lite|Google One Free)\b").unwrap()
    });
    static PRICE: LazyLock<Regex> = LazyLock::new(|| {
        let currency = r"(?:\p{Sc}|\b(?:USD|EUR|GBP|INR|JPY|CAD|AUD|BRL|RUB|CHF|PLN|TRY)\b)";
        let amount = r"[0-9]+(?:[.,][0-9]+)*";
        Regex::new(&format!(r"(?i){currency}\s*({amount})|({amount})\s*{currency}")).unwrap()
    });
    static MONTHLY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^\s*(?:/\s*(?:mo|month)|per\s+month)\b").unwrap()
    });
    static OFFER_PERIOD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bfor 3 months with offer\b").unwrap());

    let terms = NEXT_PLAN.find(terms).map_or(terms, |next| &terms[..next.start()]);
    let mut priced = false;
    for price in PRICE.captures_iter(terms) {
        priced = true;
        // Compare the entire amount so that neither 0.99 nor 9.00 € matches zero.
        let amount = price.get(1).or_else(|| price.get(2)).unwrap().as_str();
        if matches!(amount, "0" | "0.00" | "0,00")
            && MONTHLY.is_match(&terms[price.get(0).unwrap().end()..])
        {
            return true;
        }
    }
    !priced && OFFER_PERIOD.is_match(terms)
}

fn subscription_status(text: &str, current: Option<&str>) -> (Option<String>, bool) {
    static SUB: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([^.]{1,80}?)(\bRenews\b|\bLinked\b|\bInactive\b|\bActive\b|$)").unwrap()
    });
    let mut selected = None;
    let mut active = false;
    // Split first so a missing status cannot borrow “Active” from the next row.
    for row in text.split("Google One ").skip(1) {
        let Some(sub) = SUB.captures(row) else {
            continue;
        };
        let name = sub.get(1).unwrap().as_str().trim();
        selected.get_or_insert(name);
        if !matches!(&sub[2], "Renews" | "Active") {
            continue;
        }
        let Some(tier) = AI_PLAN.find(name) else {
            continue;
        };
        let matches_current = current.is_some_and(|p| p.eq_ignore_ascii_case(tier.as_str()));
        if !active || matches_current {
            selected = Some(name);
            active = true;
        }
        if current.is_none() || matches_current {
            break;
        }
    }
    (selected.map(|name| format!("Google One {name}")), active)
}

fn classify(
    authuser: u8,
    email: String,
    age: &str,
    ai: &str,
    subscriptions: &str,
    hub: Option<&HubStatus>,
) -> GoogleAccountReport {
    static CURRENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bCurrent Plan\s+").unwrap());
    let age_status = age_status(age);
    let limited18 = ai.contains("until you are over 18") || ai.contains("limited AI benefits");
    let current = CURRENT.find(ai).map(|m| &ai[m.end()..]);
    let section = current.unwrap_or(ai);
    let offer = AI_PLAN.find(section).filter(|m| current.is_none() || m.start() == 0);
    let plan = offer.map(|m| m.as_str().to_owned()).or_else(|| {
        current.map(|text| text.chars().take(80).collect())
    });
    let trial = offer.is_some_and(|m| trial_offer(&section[m.end()..]));
    let (subscription, active) = subscription_status(subscriptions, current.and(plan.as_deref()));
    let free = hub.is_some_and(|h| {
        h.email
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(&email))
            && h.user_tier.as_deref() == Some("free-tier")
    });
    let blocked = age_status == "required" || limited18;
    let mut issues = Vec::new();
    if age_status == "required" {
        issues.push("Google просит подтвердить возраст.".into());
    }
    if limited18 {
        issues.push("Google One ограничивает функции ИИ до 18 лет.".into());
    }
    if trial {
        issues.push("Google One показывает пробное предложение. Проверь условия подписки.".into());
    }
    if free {
        issues.push("В Antigravity действует бесплатный тариф (Starter Quota).".into());
    }
    // A marketing offer by itself does not establish a paid subscription.
    let paid = (current.is_some() && offer.is_some()) || active;
    let verdict = if blocked {
        "blocked_age"
    } else if trial {
        "trial"
    } else if free {
        "free_tier"
    } else if age_status == "verified" && paid {
        "ready"
    } else {
        issues.push(if age_status == "unknown" {
            "Не удалось определить, подтверждён ли возраст.".into()
        } else {
            "Не удалось подтвердить активную подписку Google AI Pro или Ultra.".into()
        });
        "unknown"
    };
    GoogleAccountReport {
        authuser,
        email,
        age_status: age_status.into(),
        limited18,
        plan,
        trial,
        subscription,
        verdict: verdict.into(),
        issues,
        // The persistent browser can have a different account order.
        verify_url: blocked.then(|| "https://myaccount.google.com/age-verification".into()),
        in_cockpit: false,
        cockpit_plan: None,
    }
}

// Antigravity advertises its local status service in a per-user descriptor.
// The only allowed recipient is the local service. Never follow a redirect.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HubEndpoint {
    http_port: u16,
    csrf_token: String,
}

fn hub_descriptors(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<_> = std::fs::read_dir(dir)?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            if !name.starts_with("hub_")
                || !name.ends_with(".json")
                || !entry.file_type().ok()?.is_file()
            {
                return None;
            }
            Some((entry.metadata().ok()?.modified().ok()?, entry.path()))
        })
        .collect();
    files.sort_unstable_by(|a, b| b.cmp(a));
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

fn hub_endpoint(path: &Path) -> Option<HubEndpoint> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(65537)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    let endpoint: HubEndpoint = serde_json::from_slice(&bytes).ok()?;
    (endpoint.http_port != 0 && !endpoint.csrf_token.trim().is_empty()).then_some(endpoint)
}

fn hub_summary(response: &Value) -> Option<HubStatus> {
    let status = response.get("userStatus")?.as_object()?;
    let tier = status.get("userTier");
    let text = |v: Option<&Value>| {
        v?.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    Some(HubStatus {
        email: text(status.get("email")),
        user_tier: text(tier.and_then(|t| t.get("id"))),
        user_tier_name: text(tier.and_then(|t| t.get("name"))),
        models: status
            .get("cascadeModelConfigData")
            .and_then(|v| v.get("clientModelConfigs"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
    })
}

#[cfg(windows)]
fn hub_image(exe: &Path, install: &Path) -> bool {
    let Ok(relative) = exe.strip_prefix(install) else {
        return false;
    };
    let relative = crate::connect::exe_key(relative);
    if matches!(relative.as_str(), "antigravity.exe" | "antigravity ide.exe") {
        return true;
    }
    let Some((dir, name)) = relative.rsplit_once('\\') else {
        return false;
    };
    matches!(
        dir,
        r"resources\bin" | r"resources\app\extensions\antigravity\bin"
    ) && matches!(
        name,
        "language_server.exe"
            | "language_server_windows_x64.exe"
            | "language_server_windows_arm64.exe"
    )
}

#[cfg(windows)]
fn hub_process(pid: u32) -> bool {
    let Some(exe) = crate::connect::sys::exe_path(pid).and_then(|p| dunce::canonicalize(p).ok())
    else {
        return false;
    };
    crate::ag::targets::installs()
        .iter()
        .any(|root| hub_image(&exe, root))
}

#[cfg(target_os = "macos")]
fn hub_process(pid: u32) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // proc_pidpath writes at most the supplied buffer size and returns the path length.
    let n = unsafe { libc::proc_pidpath(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 || n as usize >= buf.len() {
        return false;
    }
    let exe = Path::new(std::ffi::OsStr::from_bytes(&buf[..n as usize]));
    let Some(home) = crate::claude_cli::home_dir() else {
        return false;
    };
    let roots = crate::ag::status::mac_status_locations(
        Path::new("/Applications"),
        Some(&home),
        crate::claude_route::antigravity_locations(&home),
    );
    roots.iter().any(|root| {
        let Ok(relative) = exe.strip_prefix(root) else {
            return false;
        };
        if matches!(
            relative.to_str(),
            Some("Contents/MacOS/Antigravity" | "Contents/MacOS/Antigravity IDE")
        ) {
            return true;
        }
        matches!(
            relative.parent().and_then(Path::to_str),
            Some("Contents/Resources/bin" | "Contents/Resources/app/extensions/antigravity/bin")
        ) && matches!(
            relative.file_name().and_then(|s| s.to_str()),
            Some("language_server" | "language_server_darwin_arm64" | "language_server_darwin_x64")
        )
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn hub_process(_: u32) -> bool {
    false
}

fn loopback_addrs(host: &str, port: u16) -> Option<Vec<std::net::SocketAddr>> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    if port == 0 {
        return None;
    }
    match host {
        "127.0.0.1" => Some(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
        "::1" | "[::1]" => Some(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, port))]),
        "localhost" => Some(vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ]),
        _ => None,
    }
}

fn ws_session_url(peer: std::net::SocketAddr) -> String {
    match peer {
        std::net::SocketAddr::V4(v4) => format!("ws://{}:{}/session", v4.ip(), v4.port()),
        std::net::SocketAddr::V6(v6) => format!("ws://[{}]:{}/session", v6.ip(), v6.port()),
    }
}

// Keep OS process lookups off the async runtime so browser exit and the
// session deadline can interrupt a pending connection.
async fn verified_socket_addrs(
    addrs: &[std::net::SocketAddr],
    port: u16,
    allowed: impl Fn(u32) -> bool + Copy + Send + 'static,
) -> Option<TcpStream> {
    let trusted = tokio::task::spawn_blocking(move || loopback::loopback_allowed(port, &allowed))
        .await
        .ok()?;
    if !trusted {
        return None;
    }
    let socket = TcpStream::connect(addrs).await.ok()?;
    // Re-check the actual peer before writing anything. An HTTP client opening
    // another socket after this check would reintroduce the port-reuse race.
    tokio::task::spawn_blocking(move || allowed(loopback::peer_pid(&socket)?).then_some(socket))
        .await
        .ok()?
}

async fn verified_socket(
    port: u16,
    allowed: impl Fn(u32) -> bool + Copy + Send + 'static,
) -> Option<TcpStream> {
    let addrs = loopback_addrs("localhost", port)?;
    verified_socket_addrs(&addrs, port, allowed).await
}

async fn hub_request(endpoint: HubEndpoint, is_hub: fn(u32) -> bool) -> Option<HubStatus> {
    let socket = verified_socket(endpoint.http_port, is_hub).await?;
    hub_exchange(socket, &endpoint.csrf_token).await
}

async fn hub_exchange(socket: TcpStream, token: &str) -> Option<HubStatus> {
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::{body::Bytes, client::conn::http1, header, Request};
    use hyper_util::rt::TokioIo;

    let mut csrf = header::HeaderValue::from_str(token).ok()?;
    csrf.set_sensitive(true);
    let request = Request::post("/exa.language_server_pb.LanguageServerService/GetUserStatus")
        .header(header::HOST, socket.peer_addr().ok()?.to_string())
        .header(header::CONNECTION, "close")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-codeium-csrf-token", csrf)
        .body(Full::new(Bytes::from_static(b"{}")))
        .ok()?;
    let (mut client, connection) = http1::handshake(TokioIo::new(socket)).await.ok()?;
    let (_, summary) = tokio::join!(connection, async move {
        let response = client.send_request(request).await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let body = Limited::new(response.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .ok()?
            .to_bytes();
        hub_summary(&serde_json::from_slice(&body).ok()?)
    });
    summary
}

async fn search_hub(
    dir: PathBuf,
    is_hub: fn(u32) -> bool,
    partial: &mut Option<HubStatus>,
) -> Option<HubStatus> {
    let paths = tokio::task::spawn_blocking(move || hub_descriptors(&dir))
        .await
        .ok()?
        .ok()?;
    let mut paths = paths.into_iter().peekable();
    while let Some(path) = paths.next() {
        let Ok(Some(endpoint)) = tokio::task::spawn_blocking(move || hub_endpoint(&path)).await
        else {
            continue;
        };
        // Leave time for an older descriptor if a stale service accepts but never replies.
        let limit = if paths.peek().is_some() {
            HUB_TIMEOUT / 2
        } else {
            HUB_TIMEOUT
        };
        if let Ok(Some(status)) = timeout(limit, hub_request(endpoint, is_hub)).await {
            if status.has_tier() {
                return Some(status);
            }
            partial.get_or_insert(status);
        }
    }
    None
}

async fn hub_status_in(dir: PathBuf, is_hub: fn(u32) -> bool) -> Option<HubStatus> {
    // Keep the first summary outside the deadline that covers both disk and network work.
    let mut partial = None;
    timeout(HUB_TIMEOUT, search_hub(dir, is_hub, &mut partial))
        .await
        .ok()
        .flatten()
        .or(partial)
}

async fn read_hub_status() -> Option<HubStatus> {
    let dir = crate::claude_cli::home_dir()?.join(".gemini/antigravity/daemon");
    hub_status_in(dir, hub_process).await
}

#[derive(Default)]
struct PageText {
    label: String,
    text: String,
}

impl PageText {
    fn for_account(self, email: &str) -> String {
        if account_email(&self.label).is_some_and(|e| e.eq_ignore_ascii_case(email)) {
            self.text
        } else {
            String::new()
        }
    }
}

trait Pages: Send {
    fn get(
        &mut self,
        page: Page,
        index: u8,
    ) -> impl std::future::Future<Output = R<PageText>> + Send;
}

impl Pages for Tab {
    async fn get(&mut self, page: Page, index: u8) -> R<PageText> {
        self.read(page, index).await
    }
}

enum PageError {
    TimedOut,
    Browser(String),
}

impl Page {
    async fn load(self, pages: &mut impl Pages, index: u8) -> Result<PageText, PageError> {
        timeout(CHECK_TIMEOUT, pages.get(self, index))
            .await
            .map_err(|_| PageError::TimedOut)?
            .map_err(PageError::Browser)
    }
}

async fn inspect_account(
    pages: &mut impl Pages,
    i: u8,
    checked: &[GoogleAccountReport],
    hub: Option<&HubStatus>,
) -> Result<Option<GoogleAccountReport>, PageError> {
    let home = Page::Account.load(pages, i).await?;
    let Some(email) = account_email(&home.label) else {
        return Ok(None);
    };
    // Google sometimes serves u/0 again for the first out-of-range index.
    if checked.iter().any(|a| a.email.eq_ignore_ascii_case(&email)) {
        return Ok(None);
    }
    let age = Page::Age.load(pages, i).await?.for_account(&email);
    let ai = Page::Ai.load(pages, i).await?.for_account(&email);
    let subs = Page::Subscriptions
        .load(pages, i)
        .await?
        .for_account(&email);
    Ok(Some(classify(i, email, &age, &ai, &subs, hub)))
}

async fn inspect_with_discovered(
    mut pages: impl Pages,
    hub: Option<HubStatus>,
    discovered: Vec<DiscoveredAccount>,
) -> R<Report> {
    let mut accounts = Vec::new();
    let mut notes = Vec::new();
    for i in 0..=5 {
        match inspect_account(&mut pages, i, &accounts, hub.as_ref()).await {
            Ok(Some(account)) => accounts.push(account),
            Ok(None) => {
                if accounts.is_empty() {
                    notes.push(NO_LOGIN.to_owned());
                }
                break;
            }
            Err(PageError::TimedOut) => {
                notes.push(format!(
                    "Страница Google не загрузилась за {} секунд. Проверка прервана. Проверено аккаунтов — {}.",
                    CHECK_TIMEOUT.as_secs(),
                    accounts.len()
                ));
                break;
            }
            Err(PageError::Browser(error)) => return Err(error),
        }
    }
    mark_cockpit_accounts(&mut accounts, &discovered);
    if !hub.as_ref().is_some_and(HubStatus::has_tier) {
        notes.push(HUB_UNAVAILABLE.to_owned());
    }
    Ok(Report {
        accounts,
        discovered,
        hub,
        note: (!notes.is_empty()).then(|| notes.join(" ")),
        local_only: false,
    })
}

#[cfg(test)]
async fn inspect(pages: impl Pages, hub: Option<HubStatus>) -> R<Report> {
    inspect_with_discovered(pages, hub, Vec::new()).await
}

// Keep the job and temporary profile alive until the last page has been read.
// The normal browser can stay open. Never attach to a pre-existing window.
struct Window {
    child: std::process::Child,
    tree: Option<process::Tied>,
    profile: tempfile::TempDir,
}

impl Drop for Window {
    fn drop(&mut self) {
        drop(self.tree.take());
        let _ = self.child.wait();
        // On Windows a child process can hold a profile file briefly after
        // the parent exits. Retry before TempDir's final cleanup attempt.
        #[cfg(windows)]
        for delay in [30, 70, 150, 300] {
            match std::fs::remove_dir_all(self.profile.path()) {
                Ok(()) => {
                    self.profile.disable_cleanup(true);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => std::thread::sleep(Duration::from_millis(delay)),
            }
        }
    }
}

impl Window {
    async fn while_open<T>(&mut self, work: impl Future<Output = R<T>>) -> R<T> {
        let closed = async {
            while let Ok(None) = self.child.try_wait() {
                sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::select! {
            biased;
            _ = closed => Err(CLOSED.into()),
            result = work => result,
        }
    }

    fn launch(exe: &Path, port: u16, geo: &Geo) -> R<Self> {
        let profile = tempfile::tempdir().map_err(|_| "Не удалось создать временный профиль.")?;
        // Private browsing disables disk cache, saved logins and form history.
        // Both HTTP and HTTPS use the checked profile relay, with no exceptions.
        let mut cmd =
            browser::profile_command(exe, profile.path(), port, geo, "about:blank", Some(port))
                .map_err(|_| "Не удалось настроить браузер для проверки Google.")?;
        #[cfg(test)]
        cmd.env("MOZ_HEADLESS", "1")
            .env("MOZ_CRASHREPORTER_DISABLE", "1")
            .env("APPDATA", profile.path())
            .env("LOCALAPPDATA", profile.path());
        let (child, tree) = process::spawn_tied(&mut cmd).map_err(|_| CLOSED)?;
        Ok(Self {
            child,
            tree: Some(tree),
            profile,
        })
    }

    async fn connect(&mut self) -> R<Tab> {
        #[derive(Deserialize)]
        struct Endpoint {
            ws_host: String,
            ws_port: u16,
        }
        let file = self.profile.path().join("WebDriverBiDiServer.json");
        let pid = self.child.id();
        let (addrs, port) = loop {
            if self.child.try_wait().map_err(|_| CLOSED)?.is_some() {
                return Err(CLOSED.into());
            }
            if let Ok(data) = tokio::fs::read(&file).await {
                if let Ok(endpoint) = serde_json::from_slice::<Endpoint>(&data) {
                    let Some(addrs) = loopback_addrs(&endpoint.ws_host, endpoint.ws_port) else {
                        return Err(INVALID.into());
                    };
                    break (addrs, endpoint.ws_port);
                }
            }
            sleep(Duration::from_millis(100)).await;
        };
        let tcp = self
            .while_open(async {
                verified_socket_addrs(&addrs, port, move |owner| {
                    if owner == pid {
                        return true;
                    }
                    #[cfg(windows)]
                    return loopback::in_live_launch(
                        owner,
                        pid,
                        std::process::id(),
                        crate::connect::sys::processes,
                    );
                    #[cfg(not(windows))]
                    false
                })
                .await
                .ok_or_else(|| INVALID.into())
            })
            .await?;
        if self.child.try_wait().map_err(|_| CLOSED)?.is_some() {
            return Err(CLOSED.into());
        }
        self.while_open(Tab::open(tcp)).await
    }
}

struct Tab {
    socket: WebSocketStream<TcpStream>,
    seq: u64,
    context: String,
}

impl Tab {
    async fn open(tcp: TcpStream) -> R<Self> {
        let peer = tcp.peer_addr().map_err(|_| CLOSED)?;
        let (socket, _) = tokio_tungstenite::client_async(ws_session_url(peer), tcp)
            .await
            .map_err(|_| CLOSED)?;
        let mut tab = Tab {
            socket,
            seq: 0,
            context: String::new(),
        };
        tab.call("session.new", json!({"capabilities":{}})).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let tree = tab
                .call("browsingContext.getTree", json!({"maxDepth":0}))
                .await?;
            let contexts = tree["contexts"].as_array().ok_or(INVALID)?;
            if contexts.is_empty() {
                if tokio::time::Instant::now() >= deadline {
                    return Err(NO_TAB.into());
                }
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            let [initial] = contexts.as_slice() else {
                return Err(INVALID.into());
            };
            let initial_url = initial["url"].as_str().unwrap_or_default();
            if !matches!(initial_url, "" | "about:blank" | "about:privatebrowsing")
                || !initial["parent"].is_null()
                || !initial["originalOpener"].is_null()
            {
                return Err(INVALID.into());
            }
            if let Some(id) = initial["context"].as_str().filter(|id| !id.is_empty()) {
                tab.context = id.to_owned();
                return Ok(tab);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(NO_TAB.into());
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> R<Value> {
        self.seq += 1;
        let request = json!({"id":self.seq, "method":method, "params":params});
        self.socket
            .send(Message::Text(request.to_string().into()))
            .await
            .map_err(|_| CLOSED)?;
        while let Some(message) = self.socket.next().await {
            let text = match message.map_err(|_| CLOSED)? {
                Message::Text(text) => text,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => return Err(CLOSED.into()),
            };
            let mut answer: Value = serde_json::from_str(&text).map_err(|_| INVALID)?;
            if answer["id"].as_u64() == Some(self.seq) {
                if answer["type"] != "success" {
                    return Err(INVALID.into());
                }
                return Ok(answer["result"].take());
            }
        }
        Err(CLOSED.into())
    }

    async fn navigate(&mut self, page: Page, index: u8, wait: &str) -> R<Value> {
        let url = format!("{}?hl=en", page.url(index));
        self.call(
            "browsingContext.navigate",
            json!({
                "context": self.context, "url": url, "wait": wait,
            }),
        )
        .await
    }

    async fn read(&mut self, page: Page, index: u8) -> R<PageText> {
        self.navigate(page, index, "complete").await?;
        // The navigation result can contain the original URL after a redirect.
        let tree = self
            .call(
                "browsingContext.getTree",
                json!({"root":self.context,"maxDepth":0}),
            )
            .await?;
        let current = &tree["contexts"][0];
        if current["context"] != self.context || !current["parent"].is_null() {
            return Err(INVALID.into());
        }
        let Some(address) = page.accepted_address(index, current["url"].as_str().unwrap_or(""))
        else {
            // Sign-in, consent and unrelated redirects are never inspected.
            return Ok(PageText::default());
        };
        self.visible_text(&address).await
    }

    fn text_expression(address: &str) -> String {
        // Check the location again inside the pinned document in case another
        // navigation won the race. Never request form data or page source.
        format!(
            r#"(() => {{
            if (window !== top || location.origin + location.pathname !== {address} || !document.body) return null;
            const label = document.querySelector('[aria-label^="Google Account" i]')?.getAttribute('aria-label') || '';
            // A UTF-16 cut can leave the high half of a surrogate pair.
            const clip = (s, limit) => s.slice(0, limit).replace(/[\uD800-\uDBFF]$/, '');
            return JSON.stringify([clip(label, 512), clip(document.body.innerText, 131072)]);
        }})()"#,
            address = json!(address)
        )
    }

    async fn visible_text(&mut self, address: &str) -> R<PageText> {
        let expression = Self::text_expression(address);
        let result = self
            .call(
                "script.evaluate",
                json!({
                    "expression":expression, "target":{"context":self.context,"sandbox":"antidex-google-status"},
                    "awaitPromise":false, "resultOwnership":"none"
                }),
            )
            .await?;
        if result["type"] != "success" {
            return Err(INVALID.into());
        }
        if result["result"]["type"] == "null" {
            return Ok(PageText::default());
        }
        let encoded = result["result"]["value"].as_str().ok_or(INVALID)?;
        let [label, text]: [String; 2] = serde_json::from_str(encoded).map_err(|_| INVALID)?;
        Ok(PageText {
            label,
            text: normalized(&text),
        })
    }
}

impl Page {
    fn accepted_address(self, index: u8, final_url: &str) -> Option<String> {
        let mut url = reqwest::Url::parse(final_url).ok()?;
        url.set_query(None);
        url.set_fragment(None);
        let expected = self.url(index);
        let actual = url.as_str().trim_end_matches('/');
        let matches = actual == expected.trim_end_matches('/')
            || (index == 0 && actual == expected.replace("/u/0/", "/").trim_end_matches('/'));
        matches.then(|| url.to_string())
    }
}

#[derive(Debug, Serialize)]
pub struct GoogleCheckSession {
    session_id: u64,
    browser_opened: bool,
    note: Option<String>,
}

const EXPIRED: &str = "Сессия проверки истекла или закрыта. Запусти проверку ещё раз.";
const NO_BROWSER: &str = "Браузер Antidex ещё не скачан. Можно посмотреть локальные данные без проверки 18+.";

enum Inspection {
    Local(&'static str),
    Browser(Window, Tab),
}

impl Inspection {
    fn info(&self, session_id: u64) -> GoogleCheckSession {
        GoogleCheckSession {
            session_id,
            browser_opened: matches!(self, Self::Browser(..)),
            note: match self {
                Self::Local(reason) => Some((*reason).into()),
                Self::Browser(..) => None,
            },
        }
    }

    async fn inspect(
        self,
        local: impl Future<Output = (Option<HubStatus>, Vec<DiscoveredAccount>)>,
    ) -> R<Report> {
        match self {
            Self::Local(reason) => {
                let (hub, discovered) = local.await;
                Ok(Report::local_only(reason, hub, discovered))
            }
            Self::Browser(mut window, tab) => window.while_open(async {
                let (hub, discovered) = local.await;
                inspect_with_discovered(tab, hub, discovered).await
            }).await,
        }
    }
}

struct Session {
    id: u64,
    stop: tokio_util::sync::CancellationToken,
    // Empty while the browser is starting or an inspection has taken ownership.
    inspection: Option<Inspection>,
    deadline: tokio::time::Instant,
}

#[derive(Default)]
struct Sessions {
    active: tokio::sync::Mutex<Option<Session>>,
    // Never start the next window until the previous job and profile have gone.
    operation: tokio::sync::Mutex<()>,
    next: std::sync::atomic::AtomicU64,
}

static SESSIONS: LazyLock<Sessions> = LazyLock::new(Sessions::default);

impl Sessions {
    async fn remove(&self, id: Option<u64>) -> bool {
        let mut active = self.active.lock().await;
        if active.as_ref().is_some_and(|s| id.is_none_or(|id| id == s.id)) {
            let session = active.take().unwrap();
            session.stop.cancel();
            drop(session);
            return true;
        }
        false
    }

    async fn open(&self, prepare: impl Future<Output = R<Inspection>>) -> R<GoogleCheckSession> {
        let id = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let stop = tokio_util::sync::CancellationToken::new();
        let entry = Session {
            id,
            stop: stop.clone(),
            inspection: None,
            deadline: tokio::time::Instant::now() + SESSION_TIMEOUT,
        };
        if let Some(previous) = self.active.lock().await.replace(entry) {
            previous.stop.cancel();
            drop(previous);
        }
        let _operation = self.operation.lock().await;
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(CANCELLED.into()),
            result = timeout(SESSION_TIMEOUT, prepare) => result.unwrap_or_else(|_| Err(TIMED_OUT.into())),
        };
        let mut active = self.active.lock().await;
        let current = active.as_mut().filter(|s| s.id == id).ok_or(CANCELLED)?;
        match result {
            Ok(inspection) => {
                let info = inspection.info(id);
                current.deadline = tokio::time::Instant::now() + SESSION_TIMEOUT;
                current.inspection = Some(inspection);
                Ok(info)
            }
            Err(error) => {
                *active = None;
                Err(error)
            }
        }
    }

    async fn watch(&self, id: u64, closed: impl FnOnce()) {
        loop {
            let mut active = self.active.lock().await;
            let Some(s) = active.as_mut().filter(|s| s.id == id) else { return };
            let manually_closed = match &mut s.inspection {
                Some(Inspection::Browser(window, _)) => !matches!(window.child.try_wait(), Ok(None)),
                Some(Inspection::Local(_)) => false,
                None => return,
            };
            if manually_closed || tokio::time::Instant::now() >= s.deadline {
                *active = None;
                drop(active);
                if manually_closed { closed(); }
                return;
            }
            drop(active);
            sleep(Duration::from_millis(250)).await;
        }
    }

    async fn run(
        &self,
        id: u64,
        local: impl Future<Output = (Option<HubStatus>, Vec<DiscoveredAccount>)>,
    ) -> R<Report> {
        let _operation = self.operation.lock().await;
        let (stop, inspection) = {
            let mut active = self.active.lock().await;
            let s = active.as_mut().filter(|s| s.id == id).ok_or(EXPIRED)?;
            if tokio::time::Instant::now() >= s.deadline {
                *active = None;
                return Err(EXPIRED.into());
            }
            (s.stop.clone(), s.inspection.take().ok_or(EXPIRED)?)
        };
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(CANCELLED.into()),
            result = timeout(SESSION_TIMEOUT, inspection.inspect(local)) => result.unwrap_or_else(|_| Err(TIMED_OUT.into())),
        };
        self.remove(Some(id)).await;
        result.map_err(|reason| if reason == CLOSED { EXPIRED.into() } else { reason })
    }

    async fn cancel(&self, id: Option<u64>) {
        if self.remove(id).await {
            // A running inspection owns the window until it observes cancellation.
            drop(self.operation.lock().await);
        }
    }
}

pub async fn open_session(app: &crate::App, handle: tauri::AppHandle, id: &str) -> R<GoogleCheckSession> {
    use tauri::Emitter;
    let info = SESSIONS.open(async {
        let profile = crate::get(app, id)?;
        let _work = app.start_work()?;
        prepare_browser(&app.root, crate::relay_and_geo(app, &profile)).await
    }).await?;
    let session_id = info.session_id;
    tokio::spawn(async move {
        SESSIONS.watch(session_id, || {
            let _ = handle.emit("google-check:closed", json!({ "session_id": session_id }));
        }).await;
    });
    Ok(info)
}

pub async fn run_session(session_id: u64) -> R<Report> {
    SESSIONS.run(session_id, local_data()).await
}

pub async fn cancel_session(session_id: u64) {
    SESSIONS.cancel(Some(session_id)).await;
}

pub(crate) async fn cancel_all() {
    SESSIONS.cancel(None).await;
}

pub(crate) fn is_active() -> bool {
    SESSIONS.active.try_lock().map_or(true, |s| s.is_some())
}

fn profile_error(issue: crate::NetworkIssue) -> String {
    use crate::NetworkIssue::*;
    match issue {
        ExitUnavailable => {
            "Не удалось определить геолокацию выхода через прокси. Повтори проверку.".into()
        }
        RelayFailed
        | GatewayUnavailable
        | GatewayTimeout
        | GatewayTls
        | GatewayWs => {
            format!("Прокси профиля недоступен. {issue}")
        }
        _ => issue.to_string(),
    }
}

async fn prepare_browser(
    root: &Path,
    route: impl Future<Output = Result<(u16, Geo), crate::NetworkIssue>>,
) -> R<Inspection> {
    let Some(exe) = browser::exe(root) else {
        return Ok(Inspection::Local(NO_BROWSER));
    };
    // Only poll the route for a live check. Never launch before verifying the exit.
    let (port, geo) = route.await.map_err(profile_error)?;
    let mut window = Window::launch(&exe, port, &geo)?;
    let tab = timeout(CHECK_TIMEOUT, async {
        let mut tab = window.connect().await?;
        window.while_open(tab.navigate(Page::Account, 0, "none")).await?;
        Ok::<_, String>(tab)
    }).await;
    match tab {
        Ok(Ok(tab)) => Ok(Inspection::Browser(window, tab)),
        Ok(Err(reason)) if reason == CLOSED => Err(EXPIRED.into()),
        _ => Ok(Inspection::Local(NO_TAB)),
    }
}

async fn local_data() -> (Option<HubStatus>, Vec<DiscoveredAccount>) {
    let (hub, discovered) = tokio::join!(
        read_hub_status(),
        tokio::task::spawn_blocking(discover_local_accounts)
    );
    (hub, discovered.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_window(exit: bool) -> Window {
        let profile = tempfile::tempdir().unwrap();
        std::fs::write(profile.path().join("fixture"), b"temporary").unwrap();
        #[cfg(windows)]
        let (exe, args) = if exit {
            ("cmd.exe", vec!["/D", "/C", "exit 0"])
        } else {
            (
                "powershell.exe",
                vec![
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Start-Sleep -Seconds 30",
                ],
            )
        };
        #[cfg(unix)]
        let (exe, args) = (
            "/bin/sh",
            vec!["-c", if exit { "exit 0" } else { "sleep 30" }],
        );
        let (child, tree) =
            process::spawn_tied(std::process::Command::new(exe).args(args)).unwrap();
        Window {
            child,
            tree: Some(tree),
            profile,
        }
    }

    #[tokio::test]
    async fn closing_the_browser_emits_once_and_releases_the_profile() {
        let sessions = Sessions::default();
        let window = test_window(true);
        let path = window.profile.path().to_owned();
        let tab = test_tab().await;
        let info = sessions.open(async { Ok(Inspection::Browser(window, tab)) }).await.unwrap();
        assert!(info.browser_opened && info.note.is_none());
        let mut closed = false;
        timeout(Duration::from_secs(5), sessions.watch(info.session_id, || closed = true)).await.unwrap();
        assert!(closed && !path.exists());
        assert_eq!(sessions.run(info.session_id, std::future::pending()).await.unwrap_err(), EXPIRED);
    }

    async fn test_tab() -> Tab {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let socket = WebSocketStream::from_raw_socket(tcp, tokio_tungstenite::tungstenite::protocol::Role::Client, None).await;
        Tab { socket, seq: 0, context: "test".into() }
    }

    #[tokio::test]
    async fn browser_exit_interrupts_a_stalled_websocket_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (_silent_peer, _) = listener.accept().await.unwrap();
        let mut window = test_window(true);
        let result = timeout(
            Duration::from_secs(5),
            window.while_open(Tab::open(tcp)),
        )
        .await
        .expect("a silent socket must not keep the check alive after exit");
        assert!(matches!(result, Err(error) if error == CLOSED));
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_window_expires_without_a_manual_close_event() {
        let sessions = Sessions::default();
        let window = test_window(false);
        let path = window.profile.path().to_owned();
        let info = sessions.open(async { Ok(Inspection::Browser(window, test_tab().await)) }).await.unwrap();
        tokio::time::advance(SESSION_TIMEOUT).await;
        sessions.watch(info.session_id, || panic!("not a manual close")).await;
        assert!(!path.exists());
        assert_eq!(sessions.run(info.session_id, std::future::pending()).await.unwrap_err(), EXPIRED);
    }

    #[tokio::test]
    async fn replacement_and_cancel_release_only_the_matching_session() {
        let sessions = Sessions::default();
        let window = test_window(false);
        let path = window.profile.path().to_owned();
        let first = sessions.open(async { Ok(Inspection::Browser(window, test_tab().await)) }).await.unwrap();
        let second = sessions.open(async { Ok(Inspection::Local(NO_TAB)) }).await.unwrap();
        assert!(!path.exists());
        sessions.cancel(Some(first.session_id)).await;
        assert_eq!(sessions.run(first.session_id, std::future::pending()).await.unwrap_err(), EXPIRED);
        assert!(sessions.run(second.session_id, async { (None, vec![]) }).await.unwrap().local_only);
        assert_eq!(sessions.run(second.session_id, std::future::pending()).await.unwrap_err(), EXPIRED);

        let third = sessions.open(async { Ok(Inspection::Local(NO_TAB)) }).await.unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let run = sessions.run(third.session_id, async {
            started.send(()).unwrap();
            std::future::pending().await
        });
        let cancel = async {
            ready.await.unwrap();
            sessions.cancel(Some(third.session_id)).await;
        };
        let (result, ()) = tokio::join!(run, cancel);
        assert_eq!(result.unwrap_err(), CANCELLED);
    }

    impl<F: FnMut(Page, u8) -> R<PageText> + Send> Pages for F {
        async fn get(&mut self, page: Page, index: u8) -> R<PageText> {
            self(page, index)
        }
    }

    // Camoufox renders the live pages. Use local HTML fixtures to exercise
    // entity decoding, layout whitespace and hidden scripts without a login.
    fn html(markup: &str) -> PageText {
        let doc = dom_query::Document::from(markup);
        doc.select("script, style, [hidden]").remove();
        PageText {
            label: doc
                .select("[aria-label]")
                .attr("aria-label")
                .unwrap_or_default()
                .to_string(),
            text: normalized(&doc.select("body").formatted_text()),
        }
    }

    fn account(age: &str, ai: &str, subs: &str, hub: Option<&HubStatus>) -> GoogleAccountReport {
        classify(
            2,
            "demo@gmail.com".into(),
            &html(age).text,
            &html(ai).text,
            &html(subs).text,
            hub,
        )
    }

    fn free_hub(email: &str) -> HubStatus {
        HubStatus {
            email: Some(email.into()),
            user_tier: Some("free-tier".into()),
            user_tier_name: Some("Starter Quota".into()),
            models: 2,
        }
    }

    #[test]
    fn profile_errors_distinguish_geo_proxy_and_account_failures() {
        use crate::NetworkIssue::*;
        let geo = profile_error(ExitUnavailable);
        assert!(geo.contains("геолокацию"));
        assert!(!geo.contains("Прокси профиля недоступен"));
        for issue in [RelayFailed, GatewayTimeout, GatewayTls] {
            let error = profile_error(issue);
            assert!(error.contains("Прокси профиля недоступен"));
            assert!(error.contains(issue.reason().1));
            assert!(!error.contains("геолокацию"));
        }
        assert_eq!(
            profile_error(InactiveSubscription),
            InactiveSubscription.reason().1
        );
    }

    fn write_json(path: &Path, value: Value) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    #[test]
    fn unrelated_entries_do_not_use_up_the_profile_or_cockpit_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mixed = root.join("accounts");
        std::fs::create_dir(&mixed).unwrap();
        for i in 0..DISCOVERY_MAX_ENTRIES {
            std::fs::write(mixed.join(format!("000-{i}.tmp")), b"").unwrap();
        }
        write_json(
            &mixed.join("Profile 1/Preferences"),
            json!({"account_info":[{"email":"browser@example.com"}]}),
        );
        write_json(
            &mixed.join("google_1.json"),
            json!({"email":"cockpit@example.com"}),
        );
        let rows = discover_from_roots(&[("Chrome", mixed)], &[], Some(root));
        assert_eq!(
            rows.iter().map(|row| row.email.as_str()).collect::<Vec<_>>(),
            ["browser@example.com", "cockpit@example.com"]
        );
    }

    #[test]
    fn malformed_preference_entries_do_not_hide_other_accounts() {
        let temp = tempfile::tempdir().unwrap();
        write_json(
            &temp.path().join("Default/Preferences"),
            json!({"account_info":[
                {"email":"one@example.com"}, {"email":42}, null, false,
                {"email":"two@example.com"}
            ]}),
        );
        let rows = discover_from_roots(&[("Chrome", temp.path().to_owned())], &[], None);
        assert_eq!(
            rows.iter().map(|row| row.email.as_str()).collect::<Vec<_>>(),
            ["one@example.com", "two@example.com"]
        );
    }

    #[test]
    fn discovers_chromium_profiles_preferences_and_cockpit_without_secrets() {
        let temp = tempfile::tempdir().unwrap();
        let chrome = temp.path().join("chrome");
        write_json(
            &chrome.join("Local State"),
            json!({
                "profile": {"info_cache": {
                    "Default": {"user_name":"Alice@Example.com", "name":"Osnova"},
                    "Profile 1": {"user_name":"not-an-email", "name":"Work"},
                    "../outside": {"user_name":"escape@example.com", "name":"Bad"}
                }}
            }),
        );
        write_json(
            &chrome.join("Default/Preferences"),
            json!({"account_info":[{"email":"alice@example.com"},{"email":"second@example.com"}]}),
        );
        write_json(
            &chrome.join("Profile 1/Preferences"),
            json!({"account_info":[{"email":"work@example.com"}]}),
        );
        let edge = temp.path().join("edge");
        write_json(
            &edge.join("Local State"),
            json!({"profile":{"info_cache":{"Default":{"name":"Main"}}}}),
        );
        write_json(
            &edge.join("Default/Preferences"),
            json!({"account_info":[{"email":"ALICE@example.com"}]}),
        );
        let cockpit = temp.path().join(".cockpit_tools");
        write_json(
            &cockpit.join("accounts/antigravity_a.json"),
            json!({"email":"alice@example.com","plan_type":"pro","access_token":"must-never-return"}),
        );

        let rows = discover_from_roots(&[("Chrome", chrome), ("Edge", edge)], &[], Some(&cockpit));
        assert_eq!(rows.len(), 3);
        let alice = rows
            .iter()
            .find(|row| row.email.eq_ignore_ascii_case("alice@example.com"))
            .unwrap();
        assert!(alice.in_cockpit);
        assert_eq!(alice.cockpit_plan.as_deref(), Some("pro"));
        assert_eq!(alice.source, "Chrome · Osnova, Edge · Main, Cockpit Tools");
        assert_eq!(rows[2].source, "Chrome · Work");
        assert!(!rows[2].in_cockpit);
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("must-never-return"));
        assert!(rows.iter().all(|row| !row.email.contains("escape")));
    }

    #[test]
    fn gecko_discovery_requires_a_cookie_database_but_reads_only_signed_in_email() {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("Firefox/Profiles/a.default-release");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(
            profile.join("cookies.sqlite"),
            b"cookie-value-must-not-be-read",
        )
        .unwrap();
        write_json(
            &profile.join("signedInUser.json"),
            json!({"accountData":{"email":"gecko@example.com","token":"secret"}}),
        );
        let no_cookie = temp.path().join("Firefox/Profiles/no-cookie");
        write_json(
            &no_cookie.join("signedInUser.json"),
            json!({"accountData":{"email":"ignored@example.com"}}),
        );

        let zen = temp.path().join("Zen/other");
        write_json(
            &zen.join("signedInUser.json"),
            json!({"accountData":{"email":"GECKO@EXAMPLE.COM","sessionToken":"ignored"}}),
        );
        std::fs::write(zen.join("cookies.sqlite"), b"").unwrap();
        let cockpit = temp.path().join(".cockpit_tools");
        write_json(
            &cockpit.join("accounts/google_demo.json"),
            json!({"email":"gecko@example.com"}),
        );
        let rows = discover_from_roots(
            &[],
            &[
                ("Firefox", temp.path().join("Firefox")),
                ("Zen", temp.path().join("Zen")),
            ],
            Some(&cockpit),
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "gecko@example.com");
        assert_eq!(
            rows[0].source,
            "Firefox · a.default-release, Zen · other, Cockpit Tools"
        );
        assert!(rows[0].in_cockpit && rows[0].cockpit_plan.is_none());
        assert!(!serde_json::to_string(&rows).unwrap().contains("secret"));
    }

    #[test]
    fn only_explicit_metadata_and_complete_addresses_are_discovered() {
        let temp = tempfile::tempdir().unwrap();
        let opera = temp.path().join("Opera");
        write_json(
            &opera.join("Preferences"),
            json!({"account_info":[
                null, {"email":"   PERSON+tag@Example.COM  "}, {"email":"name@work"},
                {"email":"name@bad..com"}, {"email":"@example.com"}, {"email":"a..b@example.org"},
                {"email":"a@-example.org"}, {"email":"address: hidden@example.com"},
                {"email":"user@example.com extra"}, {"email":"x@example.com@example.com"},
                {"token":{"email":"nested@example.com"}}
            ],"autofill":{"email":"unrelated@example.com"}}),
        );
        std::fs::write(opera.join("Local State"), b"{").unwrap();
        let cockpit = temp.path().join(".cockpit_tools");
        for (name, value) in [
            ("codex_fake.json", json!({"email":"foreign@example.com"})),
            (
                "unrelated.json",
                json!({"platform":"github","email":"other@example.com"}),
            ),
            (
                "antigravity_token.json",
                json!({"token":{"email":"ignored@example.com"}}),
            ),
            (
                "antigravity_1.json",
                json!({"email":"only@example.com","plan_type":null}),
            ),
            (
                "google_2.json",
                json!({"email":"ONLY@example.com","plan_type":"  Ultra "}),
            ),
        ] {
            write_json(&cockpit.join("accounts").join(name), value);
        }
        let rows = discover_from_roots(&[("Opera", opera)], &[], Some(&cockpit));
        assert_eq!(
            serde_json::to_value(rows).unwrap(),
            json!([
                {"email":"only@example.com","source":"Cockpit Tools","in_cockpit":true,"cockpit_plan":"Ultra"},
                {"email":"person+tag@example.com","source":"Opera · Default","in_cockpit":false,"cockpit_plan":null}
            ])
        );
    }

    #[test]
    fn file_limit_includes_exactly_four_mebibytes_of_valid_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let file = root.join("Preferences");
        let mut bytes = br#"{"account_info":[{"email":"bounded@example.com"}]}"#.to_vec();
        bytes.resize(DISCOVERY_MAX_FILE_BYTES as usize, b' ');
        std::fs::write(&file, &bytes).unwrap();
        let roots = [("Opera", root.to_owned())];
        assert_eq!(discover_from_roots(&roots, &[], None).len(), 1);
        bytes.push(b' ');
        std::fs::write(&file, &bytes).unwrap();
        assert!(discover_from_roots(&roots, &[], None).is_empty());
    }

    #[test]
    fn oversized_local_state_gecko_and_cockpit_files_are_skipped_independently() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for (path, data) in [
            (
                "Chrome/Local State",
                json!({"profile":{"info_cache":{"Default":{"user_name":"too@large.com"}}}}),
            ),
            (
                "Firefox/Profiles/one/signedInUser.json",
                json!({"accountData":{"email":"too@large.com"}}),
            ),
            (
                "Cockpit/accounts/simple.json",
                json!({"email":"too@large.com","plan_type":"Pro"}),
            ),
        ] {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            let mut bytes = serde_json::to_vec(&data).unwrap();
            bytes.resize(DISCOVERY_MAX_FILE_BYTES as usize + 1, b' ');
            std::fs::write(file, bytes).unwrap();
        }
        std::fs::write(root.join("Firefox/Profiles/one/cookies.sqlite"), b"").unwrap();
        write_json(
            &root.join("Chrome/Profile 2/Preferences"),
            json!({"account_info":[{"email":"ok@example.com"}]}),
        );
        let rows = discover_from_roots(
            &[("Chrome", root.join("Chrome"))],
            &[("Firefox", root.join("Firefox"))],
            Some(&root.join("Cockpit")),
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "ok@example.com");
        assert_eq!(rows[0].source, "Chrome · Profile 2");
    }

    #[test]
    fn unavailable_tab_does_not_imply_a_live_google_verdict() {
        let mut collector = DiscoveryCollector::default();
        collector.cockpit("test@example.com", Some("Pro"));
        let report = Report::local_only(
            NO_TAB,
            Some(free_hub("test@example.com")),
            collector.finish(),
        );
        assert!(report.local_only && report.accounts.is_empty());
        assert!(report.discovered[0].in_cockpit && report.hub.is_some());
        let note = report.note.unwrap();
        assert!(note.contains(NO_TAB) && !note.contains(HUB_UNAVAILABLE));
    }

    #[tokio::test]
    async fn missing_browser_offers_local_data_before_route_and_only_with_consent() {
        let root = tempfile::tempdir().unwrap();
        let sessions = Sessions::default();
        for consent in [false, true] {
            let info = sessions.open(prepare_browser(root.path(), async {
                panic!("a missing browser must not trigger the route check")
            })).await.unwrap();
            assert!(!info.browser_opened);
            assert_eq!(info.note.as_deref(), Some(NO_BROWSER));
            if !consent {
                sessions.cancel(Some(info.session_id)).await;
                assert_eq!(sessions.run(info.session_id, std::future::pending()).await.unwrap_err(), EXPIRED);
                continue;
            }
            let report = sessions.run(info.session_id, async {
                let mut collector = DiscoveryCollector::default();
                collector.cockpit("local@example.com", None);
                (Some(free_hub("local@example.com")), collector.finish())
            }).await.unwrap();
            assert!(report.local_only && report.accounts.is_empty());
            assert!(report.hub.is_some() && report.discovered.len() == 1);
        }

        let mut bin = browser::bin_dir(root.path());
        if cfg!(target_os = "macos") {
            bin = bin.join("Camoufox.app/Contents/MacOS");
        }
        std::fs::create_dir_all(&bin).unwrap();
        let exe = if cfg!(windows) { "camoufox.exe" } else { "camoufox" };
        std::fs::write(bin.join(exe), b"").unwrap();
        let route = async { Err(crate::NetworkIssue::ExitUnavailable) };
        let error = sessions.open(prepare_browser(root.path(), route)).await.unwrap_err();
        assert_eq!(error, profile_error(crate::NetworkIssue::ExitUnavailable));
    }

    #[tokio::test]
    async fn discovery_preserves_live_verdict_and_hub_even_without_browser_sign_in() {
        let local = vec![
            DiscoveredAccount {
                email: "live@example.com".into(),
                source: "Cockpit Tools".into(),
                in_cockpit: true,
                cockpit_plan: Some("Ultra".into()),
            },
            DiscoveredAccount {
                email: "local@example.com".into(),
                source: "Brave · Default".into(),
                in_cockpit: false,
                cockpit_plan: None,
            },
        ];
        let report = inspect_with_discovered(
            |_, i| {
                Ok(PageText {
                    label: match i {
                        0 => "LIVE@example.com",
                        1 => "local@example.com",
                        _ => "",
                    }
                    .into(),
                    text: "Your age is verified. Current Plan Google AI Pro".into(),
                })
            },
            Some(free_hub("live@example.com")),
            local.clone(),
        )
        .await
        .unwrap();
        assert_eq!(report.accounts.len(), 2);
        let checked = &report.accounts[0];
        assert!(checked.in_cockpit);
        assert_eq!(checked.cockpit_plan.as_deref(), Some("Ultra"));
        assert_eq!(checked.plan.as_deref(), Some("Google AI Pro"));
        assert_eq!(checked.verdict, "free_tier");
        assert!(!report.accounts[1].in_cockpit);
        assert!(report.accounts[1].cockpit_plan.is_none());
        assert_eq!(report.accounts[1].verdict, "ready");
        let signed_out = inspect_with_discovered(|_, _| Ok(PageText::default()), report.hub, local)
            .await
            .unwrap();
        assert!(signed_out.accounts.is_empty());
        assert_eq!(signed_out.discovered.len(), 2);
        assert!(signed_out.hub.is_some());
        assert_eq!(signed_out.note.as_deref(), Some(NO_LOGIN));
    }

    #[test]
    fn age_markers_prioritize_verified_and_ignore_scripts() {
        let age = html("<h1>Age Verification</h1><p>Your age&nbsp;is <b>verified</b></p>");
        assert_eq!(age_status(&age.text), "verified");
        for required in [
            "<h2>Age Verification</h2>",
            "<p>Choose how to verify your age</p>",
        ] {
            let a = account(required, "", "", None);
            assert_eq!(a.age_status, "required");
            assert_eq!(a.verdict, "blocked_age");
            assert_eq!(
                a.verify_url.as_deref(),
                Some("https://myaccount.google.com/age-verification")
            );
        }
        let a = account(
            "<script>Your age is verified</script><style>Age Verification</style>",
            "Current Plan Google AI Pro",
            "",
            None,
        );
        assert_eq!(a.age_status, "unknown");
        assert_eq!(a.verdict, "unknown");
        assert!(a.verify_url.is_none());
    }

    #[test]
    fn age_verification_not_required_is_not_a_verification_or_a_block() {
        for text in [
            "Age verification is not required",
            "Age verification isn't needed",
            "No age verification required",
            "Age verification is no longer necessary",
        ] {
            let a = account(text, "Current Plan Google AI Pro", "", None);
            assert_eq!(a.age_status, "unknown", "{text}");
            assert_eq!(a.verdict, "unknown", "{text}");
            assert!(a.verify_url.is_none());
        }
    }

    #[test]
    fn age_limit_takes_precedence_without_hiding_other_issues() {
        for marker in ["limited AI benefits", "until you are over 18"] {
            let a = account(
                "Your age is verified",
                &format!("<p>{marker}</p><p>Google AI Pro for 3 months with offer</p>"),
                "",
                Some(&free_hub("DEMO@gmail.com")),
            );
            assert!(a.limited18 && a.trial && a.verify_url.is_some());
            assert_eq!(a.verdict, "blocked_age");
            assert_eq!(a.issues.len(), 3);
        }
    }

    #[test]
    fn both_trial_markers_and_plan_fallback() {
        for trial in [
            "for 3 months with offer",
            "&#x20AC;0 <span>per month</span>",
            "$ 0.00/month",
            "€0,00 per month",
            "$0 / month",
        ] {
            let a = account(
                "AGE IS VERIFIED",
                &format!("<div>Google AI Pro.</div><p>{trial}</p>"),
                "",
                None,
            );
            assert!(a.trial);
            assert_eq!(a.verdict, "trial");
            assert_eq!(a.plan.as_deref(), Some("Google AI Pro"));
            assert!(a.verify_url.is_none());
        }
    }

    #[test]
    fn trial_prices_and_periods_belong_to_the_selected_plan() {
        for (ai, trial, verdict) in [
            ("Google AI Pro £9.99 per month for 3 months with offer", false, "unknown"),
            ("Google AI Pro 9,00 € per month for 3 months with offer", false, "unknown"),
            ("Google AI Pro 199 ₹/month for 3 months with offer", false, "unknown"),
            ("Google AI Pro 9.99 GBP/month for 3 months with offer", false, "unknown"),
            ("Google AI Pro 0,00 € per month", true, "trial"),
            ("Google AI Pro ₹0/month", true, "trial"),
            ("Basic $0/month Current Plan Google AI Pro", false, "ready"),
            ("Current Plan Google AI Pro. Basic $0/month", false, "ready"),
            ("Current Plan Google AI Pro Google AI Ultra for 3 months with offer", false, "ready"),
            ("Google AI Pro for 3 months with offer Basic £9/month", true, "trial"),
            ("Google AI Pro £9/month Basic $0/month", false, "unknown"),
            ("Current Plan Google AI Pro $0/month", true, "trial"),
        ] {
            let a = account("Your age is verified", ai, "", None);
            assert_eq!(a.trial, trial, "{ai}");
            assert_eq!(a.verdict, verdict, "{ai}");
            assert_eq!(a.plan.as_deref(), Some("Google AI Pro"), "{ai}");
        }
    }

    #[test]
    fn a_discount_is_not_a_free_trial() {
        for price in [
            "€0.99 per month",
            "€0,99 per month",
            "€0.99 per month for 3 months with offer",
            "$0.99/month for 3 months with offer",
            "$0.01/month",
            "$0.001 per month",
            "€0.000/month",
            "€00 per month",
            "€0 today, €9 per month",
            "€0 per monthly installment",
        ] {
            let a = account(
                "Your age is verified",
                &format!("Google AI Pro. {price}"),
                "",
                None,
            );
            assert!(!a.trial, "{price}");
            assert_eq!(a.verdict, "unknown", "{price}");
        }
    }

    #[test]
    fn subscription_summary_prefers_an_active_ai_plan_after_other_entries() {
        for (ai, subscriptions, selected) in [
            (
                "",
                "Google One Basic Active. Google One Google AI Pro Renews tomorrow",
                "Google One Google AI Pro",
            ),
            (
                "",
                "Google One Google AI Pro Inactive Google One Google AI Ultra Active",
                "Google One Google AI Ultra",
            ),
            (
                "Current Plan Google AI Pro",
                "Google One Google AI Ultra Active Google One Google AI Pro Renews",
                "Google One Google AI Pro",
            ),
        ] {
            let a = account("Your age is verified", ai, subscriptions, None);
            assert_eq!(a.subscription.as_deref(), Some(selected), "{subscriptions}");
            assert_eq!(a.verdict, "ready", "{subscriptions}");
        }
    }

    #[test]
    fn paid_plan_and_subscription_are_distinct_from_an_offer() {
        let a = account(
            "Your age is verified",
            "<h2>Current Plan</h2><p>Google AI Pro</p>",
            "Google One Google AI Pro Renews tomorrow",
            None,
        );
        assert_eq!(a.verdict, "ready");
        assert!(!a.limited18 && !a.trial && a.issues.is_empty());
        assert_eq!(a.plan.as_deref(), Some("Google AI Pro"));
        assert_eq!(a.subscription.as_deref(), Some("Google One Google AI Pro"));
        for (marker, verdict) in [
            ("Active", "ready"),
            ("Inactive", "unknown"),
            ("Linked", "unknown"),
            ("", "unknown"),
        ] {
            let a = account(
                "Your age is verified",
                "Get Google AI Ultra.",
                &format!("Google One Google AI Ultra {marker}"),
                None,
            );
            assert_eq!(
                a.subscription.as_deref(),
                Some("Google One Google AI Ultra")
            );
            assert_eq!(a.verdict, verdict);
        }
    }

    #[test]
    fn free_tier_must_match_the_active_account() {
        for (email, verdict) in [
            ("other@gmail.com", "ready"),
            ("Demo@gmail.com", "free_tier"),
        ] {
            let a = account(
                "Your age is verified",
                "Current Plan Google AI Ultra",
                "",
                Some(&free_hub(email)),
            );
            assert_eq!(a.verdict, verdict);
        }
    }

    #[tokio::test]
    async fn deduplicate_before_checking_details_and_ignore_cross_account_pages() {
        let mut calls = Vec::new();
        let report = inspect(|page, i| {
            calls.push((page, i));
            Ok(match (page, i) {
                (Page::Account, 0) => html(r#"<a aria-label="Google Account: demo@gmail.com"></a>"#),
                (Page::Account, 1) => html(r#"<a aria-label="Google Account: A (a@example.com)">other@gmail.com</a>"#),
                (Page::Account, 2) => html(r#"<a aria-label="Google Account: DEMO@gmail.com"></a>"#),
                (Page::Account, _) => panic!("read past fallback"),
                (Page::Age, _) => html(r#"<p aria-label="Google Account: DEMO@gmail.com">Your age is verified</p>"#),
                (Page::Ai, _) => html(r#"<p aria-label="Google Account: demo@gmail.com">Current Plan Google AI Pro</p>"#),
                (Page::Subscriptions, _) => PageText::default(),
            })
        }, None).await.unwrap();
        assert_eq!(calls.len(), 9);
        assert_eq!(calls.last(), Some(&(Page::Account, 2)));
        assert_eq!(report.accounts.len(), 2);
        assert_eq!(report.note.as_deref(), Some(HUB_UNAVAILABLE));
        assert_eq!(report.accounts[0].verdict, "ready");
        assert_eq!(report.accounts[1].authuser, 1);
        assert_eq!(report.accounts[1].email, "a@example.com");
        assert_eq!(report.accounts[1].verdict, "unknown");
        assert!(report.accounts[1].plan.is_none());
    }

    #[tokio::test]
    async fn a_successful_hub_check_needs_no_warning_and_page_errors_still_fail() {
        let report = inspect(
            |_, _| {
                Ok(PageText {
                    label: "demo@gmail.com".into(),
                    ..Default::default()
                })
            },
            Some(free_hub("demo@gmail.com")),
        )
        .await
        .unwrap();
        assert!(report.note.is_none());
        assert_eq!(report.accounts[0].verdict, "free_tier");
        let error = inspect(
            |_, i| {
                if i == 0 {
                    Ok(PageText {
                        label: "demo@gmail.com".into(),
                        ..Default::default()
                    })
                } else {
                    Err(CLOSED.into())
                }
            },
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error, CLOSED);
    }

    #[tokio::test]
    async fn a_hub_reply_without_a_tier_keeps_its_summary_and_warns() {
        let hub = hub_summary(&json!({"userStatus":{
            "email":"demo@gmail.com", "userTier":{"id":"  ", "name":false}
        }}));
        let report = inspect(|_, _| Ok(PageText::default()), hub).await.unwrap();
        assert_eq!(report.hub.unwrap().email.as_deref(), Some("demo@gmail.com"));
        assert!(report.note.unwrap().contains(HUB_UNAVAILABLE));
    }

    struct StalledPage(Page, u8);

    impl Pages for StalledPage {
        async fn get(&mut self, page: Page, index: u8) -> R<PageText> {
            if (page, index) == (self.0, self.1) {
                return std::future::pending().await;
            }
            assert!(index <= self.1);
            Ok(PageText {
                label: format!("demo{index}@gmail.com"),
                text: "Your age is verified. Current Plan Google AI Pro".into(),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_page_timeout_keeps_only_complete_accounts_and_preserves_both_notes() {
        for page in [Page::Account, Page::Age, Page::Ai, Page::Subscriptions] {
            let report = inspect(StalledPage(page, 2), None).await.unwrap();
            assert_eq!(report.accounts.len(), 2);
            assert_eq!(report.accounts[0].email, "demo0@gmail.com");
            assert_eq!(report.accounts[1].verdict, "ready");
            let note = report.note.unwrap();
            assert!(note.contains("за 20 секунд") && note.contains(HUB_UNAVAILABLE));
        }
        let hub = free_hub("demo0@gmail.com");
        let report = inspect(StalledPage(Page::Account, 0), Some(hub))
            .await
            .unwrap();
        assert!(report.accounts.is_empty());
        assert!(report.hub.is_some());
        let note = report.note.unwrap();
        assert!(note.contains("за 20 секунд"));
        assert!(!note.contains(NO_LOGIN) && !note.contains(HUB_UNAVAILABLE));
    }

    #[tokio::test]
    async fn only_an_active_account_label_can_confirm_page_data() {
        let report = inspect(
            |page, i| {
                Ok(match (page, i) {
                    (Page::Account, 0) => {
                        html(r#"<a aria-label="Google Account: demo@gmail.com"></a>"#)
                    }
                    (Page::Account, _) => html("Contact support@gmail.com"),
                    (Page::Age, _) => html("demo@gmail.com Your age is verified"),
                    (Page::Ai, _) => {
                        html("limited AI benefits Current Plan Google AI Pro €0 per month")
                    }
                    (Page::Subscriptions, _) => html("Google One Google AI Pro Active"),
                })
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.accounts.len(), 1);
        let a = &report.accounts[0];
        assert_eq!(a.age_status, "unknown");
        assert_eq!(a.verdict, "unknown");
        assert!(!a.trial && !a.limited18);
        assert!(a.plan.is_none() && a.subscription.is_none() && a.verify_url.is_none());
    }

    #[tokio::test]
    async fn signed_out_and_six_account_limit() {
        let report = inspect(
            |page, i| {
                assert_eq!((page, i), (Page::Account, 0));
                Ok(PageText::default())
            },
            None,
        )
        .await
        .unwrap();
        assert!(report.accounts.is_empty());
        assert_eq!(
            report.note.unwrap(),
            format!("{NO_LOGIN} {HUB_UNAVAILABLE}")
        );
        let report = inspect(
            |page, i| {
                assert!(i <= 5);
                Ok(if page == Page::Account {
                    html(&format!(
                        r#"<a aria-label="Google Account: demo{i}@gmail.com"></a>"#
                    ))
                } else {
                    PageText::default()
                })
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.accounts.len(), 6);
    }

    #[test]
    fn visible_text_limits_preserve_complete_emoji_and_parse_in_rust() {
        // Run the same JS as BiDi, with a minimal document and no network.
        let script = format!(
            r#"
            const window = {{}}, top = window, location = {{origin:'https://myaccount.google.com', pathname:'/'}};
            for (const remaining of [1, 2]) {{
                const field = limit => 'a'.repeat(limit - remaining) + '😀tail';
                const document = {{
                    querySelector: () => ({{getAttribute: () => field(512)}}),
                    body: {{innerText: field(131072)}}
                }};
                console.log({});
            }}"#,
            Tab::text_expression("https://myaccount.google.com/")
        );
        let output = std::process::Command::new("node")
            .args(["-e", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let encoded = String::from_utf8(output.stdout).unwrap();
        let mut lines = encoded.lines();
        for remaining in [1, 2] {
            let [label, body]: [String; 2] = serde_json::from_str(lines.next().unwrap()).unwrap();
            for (field, limit) in [(label, 512), (body, 131072)] {
                let suffix = field.strip_prefix(&"a".repeat(limit - remaining)).unwrap();
                assert_eq!(suffix, if remaining == 1 { "" } else { "😀" });
            }
        }
    }

    #[test]
    fn only_expected_google_pages_are_read() {
        assert_eq!(Page::Account.url(3), "https://myaccount.google.com/u/3/");
        assert_eq!(Page::Ai.url(3), "https://one.google.com/u/3/ai");
        assert_eq!(
            Page::Subscriptions.url(3),
            "https://myaccount.google.com/u/3/subscriptions"
        );
        assert_eq!(
            Page::Age
                .accepted_address(0, "https://myaccount.google.com/age-verification?hl=en#ok")
                .as_deref(),
            Some("https://myaccount.google.com/age-verification")
        );
        for url in [
            "https://accounts.google.com/signin",
            "http://myaccount.google.com/u/3/",
            "https://myaccount.google.com.invalid/u/3/",
            "https://myaccount.google.com:444/u/3/",
            "https://myaccount.google.com/u/0/",
            "https://myaccount.google.com/u/3/security",
        ] {
            assert_eq!(Page::Account.accepted_address(3, url), None);
        }
    }

    #[test]
    fn hub_descriptors_skip_corrupt_files_in_newest_first_order() {
        let dir = tempfile::tempdir().unwrap();
        let first = || {
            hub_descriptors(dir.path())
                .unwrap()
                .iter()
                .find_map(|p| hub_endpoint(p))
        };
        assert!(first().is_none());
        let old = dir.path().join("hub_z.json");
        std::fs::write(&old, r#"{"httpPort":1111,"csrfToken":"old"}"#).unwrap();
        std::fs::File::options()
            .write(true)
            .open(old)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(86400))
            .unwrap();
        let latest = dir.path().join("hub_a.json");
        std::fs::write(&latest, r#"{"httpPort":2222,"csrfToken":"fixture"}"#).unwrap();
        std::fs::write(
            dir.path().join("other.json"),
            r#"{"httpPort":3333,"csrfToken":"other"}"#,
        )
        .unwrap();
        assert_eq!(first().unwrap().http_port, 2222);
        for invalid in [
            "{",
            "{}",
            r#"{"httpPort":0,"csrfToken":"fixture"}"#,
            r#"{"httpPort":1234,"csrfToken":""}"#,
        ] {
            std::fs::write(&latest, invalid).unwrap();
            assert_eq!(first().unwrap().http_port, 1111);
        }
        let padded = format!(
            r#"{{"httpPort":2222,"csrfToken":"fixture"}}{}"#,
            " ".repeat(65536)
        );
        std::fs::write(&latest, padded).unwrap();
        assert_eq!(first().unwrap().http_port, 1111);
    }

    #[cfg(windows)]
    #[test]
    fn hub_images_are_exact_and_scoped_to_the_installation() {
        let root = Path::new(r"C:\Apps\Antigravity");
        for allowed in [
            r"Antigravity.exe",
            r"resources\bin\language_server.exe",
            r"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
        ] {
            assert!(hub_image(&root.join(allowed), root), "{allowed}");
        }
        for rejected in [
            r"C:\Temp\Antigravity.exe",
            r"C:\Apps\Antigravity-other\resources\bin\language_server.exe",
            r"language_server.exe",
            r"resources\bin\language_server_fake.exe",
            r"resources\bin\language_server.exe.bak",
            r"resources\bin\agy-desktop-helper.exe",
            r"Antigravity.exe.cmd",
        ] {
            assert!(!hub_image(&root.join(rejected), root), "{rejected}");
        }
    }

    #[tokio::test]
    async fn stale_hub_descriptor_never_connects_to_an_unrelated_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = HubEndpoint {
            http_port: listener.local_addr().unwrap().port(),
            csrf_token: "fixture".into(),
        };
        assert!(
            timeout(Duration::from_secs(4), hub_request(endpoint, hub_process))
                .await
                .unwrap()
                .is_none()
        );
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_changed_hub_owner_after_connect_receives_no_bytes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static FIRST: AtomicBool = AtomicBool::new(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = HubEndpoint {
            http_port: listener.local_addr().unwrap().port(),
            csrf_token: "fixture".into(),
        };
        let request = hub_request(endpoint, |pid| {
            pid == std::process::id() && FIRST.swap(false, Ordering::SeqCst)
        });
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(socket.read(&mut [0u8; 1]).await.unwrap(), 0);
        };
        let (hub, ()) = timeout(Duration::from_secs(4), async {
            tokio::join!(request, serve)
        })
        .await
        .unwrap();
        assert!(hub.is_none());
    }

    async fn serve_hub(listener: TcpListener, status: &str, body: &str) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n{}") {
            assert!(data.len() < 8192);
            data.push(socket.read_u8().await.unwrap());
        }
        let request = String::from_utf8(data).unwrap();
        assert!(request.starts_with(
            "POST /exa.language_server_pb.LanguageServerService/GetUserStatus HTTP/1.1\r\n"
        ));
        assert!(request
            .to_ascii_lowercase()
            .contains("\r\nx-codeium-csrf-token: fixture\r\n"));
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    }

    async fn mock_hub(status: &str, body: &str) -> Option<HubStatus> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = serve_hub(listener, status, body);
        #[cfg(windows)]
        let request = async {
            let dir = tempfile::tempdir().unwrap();
            let endpoint = json!({"httpPort": port, "csrfToken": "fixture"});
            std::fs::write(dir.path().join("hub_a.json"), endpoint.to_string()).unwrap();
            // A newer incomplete descriptor must not hide a verified service.
            std::fs::write(dir.path().join("hub_b.json"), "{").unwrap();
            hub_status_in(dir.path().to_owned(), |pid| pid == std::process::id()).await
        };
        #[cfg(not(windows))]
        let request = async {
            let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            hub_exchange(socket, "fixture").await
        };
        let (hub, ()) = timeout(Duration::from_secs(4), async {
            tokio::join!(request, serve)
        })
        .await
        .unwrap();
        hub
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn hub_deadline_keeps_a_partial_reply_but_prefers_a_tier_in_time() {
        for replies in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (name, listener) in [("hub_a.json", &second), ("hub_b.json", &first)] {
                write_json(
                    &dir.path().join(name),
                    json!({"httpPort": listener.local_addr().unwrap().port(), "csrfToken": "fixture"}),
                );
            }
            let serve = async {
                serve_hub(first, "200 OK", r#"{"userStatus":{"email":"local@example.com"}}"#).await;
                if replies {
                    serve_hub(second, "200 OK", r#"{"userStatus":{"userTier":{"id":"pro"}}}"#).await;
                } else {
                    // The client must close this stalled connection at the shared deadline.
                    let (mut socket, _) = second.accept().await.unwrap();
                    assert!(socket.read_to_end(&mut Vec::new()).await.unwrap() > 0);
                }
            };
            let request = hub_status_in(dir.path().to_owned(), |pid| pid == std::process::id());
            let (summary, ()) = timeout(HUB_TIMEOUT + Duration::from_secs(1), async {
                tokio::join!(request, serve)
            })
            .await
            .unwrap();
            let summary = summary.unwrap();
            if replies {
                assert_eq!(summary.user_tier.as_deref(), Some("pro"));
            } else {
                assert_eq!(summary.email.as_deref(), Some("local@example.com"));
                assert!(!summary.has_tier());
            }
        }
    }

    #[tokio::test]
    async fn hub_maps_only_public_status_fields_and_never_follows_redirects() {
        let raw = json!({"userStatus":{
            "email":"demo@gmail.com",
            "userTier":{"id":"free-tier","name":"Starter Quota","other":"private"},
            "cascadeModelConfigData":{"clientModelConfigs":[{},{}]}
        }});
        let hub = mock_hub("200 OK", &raw.to_string()).await.unwrap();
        assert_eq!(
            serde_json::to_value(&hub).unwrap(),
            json!({
                "email":"demo@gmail.com","user_tier":"free-tier","user_tier_name":"Starter Quota","models":2
            })
        );
        assert!(mock_hub("200 OK", "invalid").await.is_none());
        assert!(mock_hub("500 Error", &raw.to_string()).await.is_none());
        assert!(mock_hub(
            "307 Temporary Redirect\r\nLocation: /other",
            &raw.to_string()
        )
        .await
        .is_none());
    }

    #[tokio::test]
    async fn local_browser_protocol_reads_one_account_and_stops_before_signin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut index = 0;
            let mut initial_polls = 0;
            let mut url = String::new();
            let mut navigations = Vec::new();
            while let Some(Ok(Message::Text(frame))) = socket.next().await {
                let request: Value = serde_json::from_str(&frame).unwrap();
                let params = &request["params"];
                let result = match request["method"].as_str().unwrap() {
                    "session.new" => json!({}),
                    "browsingContext.getTree" if url.is_empty() => {
                        // Camoufox can advertise the blank tab before assigning its BiDi ID.
                        initial_polls += 1;
                        match initial_polls {
                            1 => json!({"contexts":[]}),
                            2 => {
                                json!({"contexts":[{"context":null,"parent":null,"url":"about:blank"}]})
                            }
                            _ => {
                                json!({"contexts":[{"context":"pinned","parent":null,"url":"about:blank"}]})
                            }
                        }
                    }
                    "browsingContext.navigate" => {
                        assert_eq!(params["context"], "pinned");
                        assert_eq!(params["wait"], "complete");
                        url = params["url"].as_str().unwrap().to_owned();
                        navigations.push(url.clone());
                        json!({"url":url})
                    }
                    "browsingContext.getTree" => {
                        assert_eq!(params["root"], "pinned");
                        let final_url = if index == 4 {
                            "https://accounts.google.com/signin"
                        } else {
                            &url
                        };
                        json!({"contexts":[{"context":"pinned","parent":null,"url":final_url}]})
                    }
                    "script.evaluate" => {
                        assert_eq!(params["target"]["context"], "pinned");
                        let body = [
                            "",
                            "Your age is verified",
                            "Current Plan Google AI Pro",
                            "Google One Google AI Pro Renews",
                        ][index];
                        index += 1;
                        let value = json!(["Google Account: A (demo@gmail.com)", body]).to_string();
                        json!({"type":"success","result":{"type":"string","value":value}})
                    }
                    _ => panic!("unexpected browser command"),
                };
                let reply = json!({"type":"success","id":request["id"],"result":result});
                socket
                    .send(Message::Text(reply.to_string().into()))
                    .await
                    .unwrap();
            }
            assert_eq!(initial_polls, 3);
            assert_eq!(index, 4);
            assert_eq!(
                navigations,
                [
                    "https://myaccount.google.com/u/0/?hl=en",
                    "https://myaccount.google.com/u/0/age-verification?hl=en",
                    "https://one.google.com/u/0/ai?hl=en",
                    "https://myaccount.google.com/u/0/subscriptions?hl=en",
                    "https://myaccount.google.com/u/1/?hl=en",
                ]
            );
        };
        let client = async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let tab = Tab::open(tcp).await.unwrap();
            let report = inspect(tab, None).await.unwrap();
            assert_eq!(report.accounts.len(), 1);
            let ipc = serde_json::to_value(report).unwrap();
            assert_eq!(
                ipc,
                json!({
                    "hub":null,"note":HUB_UNAVAILABLE,"discovered":[],
                    "accounts":[{"authuser":0,"email":"demo@gmail.com","age_status":"verified",
                        "limited18":false,"trial":false,"plan":"Google AI Pro","subscription":"Google One Google AI Pro",
                        "verdict":"ready","issues":[],"verify_url":null,"in_cockpit":false}]
                })
            );
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires Camoufox installed by Antidex on Windows"]
    async fn offline_camoufox_uses_relay_and_only_reads_the_expected_document() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let root = std::path::PathBuf::from(std::env::var_os("APPDATA").unwrap())
            .join("app.anonclient.prototype");
        let exe = browser::exe(&root).expect("Antidex Camoufox");
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let (seen, mut received) = tokio::sync::mpsc::unbounded_channel();
        let proxy = tokio::spawn(async move {
            while let Ok((mut stream, _)) = relay.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut line = String::new();
                    let mut reader = BufReader::new(&mut stream);
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    let fixture = line.starts_with("GET http://127.0.0.1:18083/fixture ");
                    if line.starts_with("CONNECT doctor.invalid:443 ") {
                        let _ = seen.send(());
                    }
                    let (status, body) = if fixture {
                        (
                            "200 OK",
                            r#"<html><body><a aria-label="Google Account: A (demo@gmail.com)">A</a>
                            <p>Your age&nbsp;is <b>verified</b></p>
                            <script>const text = 'limited AI benefits'</script></body></html>"#,
                        )
                    } else {
                        ("403 Forbidden", "")
                    };
                    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",body.len());
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let geo = Geo {
            country: "US".into(),
            ip: "192.0.2.1".into(),
            ..Geo::default()
        };
        let mut window = Window::launch(&exe, port, &geo).unwrap();
        let profile = window.profile.path().to_owned();
        timeout(Duration::from_secs(40), async {
            let mut tab = window.connect().await.unwrap();
            let url = "http://127.0.0.1:18083/fixture";
            tab.call(
                "browsingContext.navigate",
                json!({"context":tab.context,"url":url,"wait":"complete"}),
            )
            .await
            .unwrap();
            let text = tab.visible_text(url).await.unwrap();
            assert_eq!(
                account_email(&text.label).as_deref(),
                Some("demo@gmail.com")
            );
            assert_eq!(age_status(&text.text), "verified");
            assert!(!text.text.contains("limited AI benefits"));
            assert!(tab
                .visible_text(&Page::Account.url(0))
                .await
                .unwrap()
                .text
                .is_empty());
            let _ = tab
                .call(
                    "browsingContext.navigate",
                    json!({"context":tab.context,"url":"https://doctor.invalid/","wait":"none"}),
                )
                .await;
            received.recv().await.unwrap();
        })
        .await
        .unwrap();
        drop(window);
        assert!(!profile.exists());
        proxy.abort();
    }

    #[tokio::test]
    async fn webdriver_loopback_supports_ipv6_only_listener() {
        use std::net::{Ipv6Addr, SocketAddr};
        assert_eq!(loopback_addrs("::1", 9222), Some(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 9222))]));
        assert_eq!(loopback_addrs("[::1]", 9222), Some(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 9222))]));
        assert!(loopback_addrs("example.com", 9222).is_none());
        assert!(loopback_addrs("::1", 0).is_none());
        assert_eq!(ws_session_url(SocketAddr::from((Ipv6Addr::LOCALHOST, 9222))), "ws://[::1]:9222/session");

        let Ok(listener) = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let me = std::process::id();
        let addrs = loopback_addrs("::1", port).unwrap();
        let socket = verified_socket_addrs(&addrs, port, move |pid| pid == me).await;
        if cfg!(any(windows, target_os = "macos")) {
            let s = socket.expect("IPv6-only loopback listener must connect and verify");
            assert!(s.peer_addr().unwrap().is_ipv6());
        }
        let _ = accept.await;
    }
}

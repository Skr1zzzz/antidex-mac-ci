//! Browser profiles: name, proxy and a folder of their own (cookies, history, cache).
//! Prototype note: proxy credentials are stored locally. In the product they come from the
//! server gateway and never reach the client machine.
use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyCfg {
    pub kind: String, // "http" (socks5 later)
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub pass: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// None = the subscription's proxy through our gateway (the product); Some = own proxy (development)
    #[serde(default)]
    pub proxy: Option<ProxyCfg>,
    pub created: u64,
    /// last known exit geo (filled by a check), shown in the list
    #[serde(default)]
    pub country: String,
    #[serde(default, skip_serializing_if = "omit_saved_exit")]
    pub exit_ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<crate::apps::Program>,
}

fn omit_saved_exit(ip: &str) -> bool {
    !crate::is_admin() || ip.is_empty()
}

/// What the UI sees: never the password.
#[derive(Clone, Debug, Serialize)]
pub struct ProfileView {
    pub id: String,
    pub name: String,
    /// "subscription" or "own"
    pub mode: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub has_auth: bool,
    pub country: String,
    #[serde(serialize_with = "crate::geo::serialize_exit_ip")]
    pub exit_ip: String,
}

impl ProfileView {
    pub fn masked(mut self) -> Self {
        self.mode = "subscription".into();
        self.proxy_host.clear();
        self.proxy_port = 0;
        self.has_auth = false;
        self.exit_ip = crate::geo::masked_ip(&self.exit_ip);
        self
    }
}

impl Profile {
    pub fn view(&self) -> ProfileView {
        let own = self.proxy.as_ref();
        let view = ProfileView {
            id: self.id.clone(),
            name: self.name.clone(),
            mode: if own.is_some() { "own".into() } else { "subscription".into() },
            proxy_host: own.map(|p| p.host.clone()).unwrap_or_default(),
            proxy_port: own.map(|p| p.port).unwrap_or(0),
            has_auth: own.map(|p| !p.user.is_empty()).unwrap_or(false),
            country: self.country.clone(),
            exit_ip: self.exit_ip.clone(),
        };
        if crate::is_admin() { view } else { view.masked() }
    }
}

pub struct Store {
    file: PathBuf,
    pub root: PathBuf,
    // The startup API returns a Vec. Never let a failed read's empty fallback become the new list.
    load_failed: AtomicBool,
    // Both stores are constructed before the UI starts. The background sweep must never
    // pick up a directory being retired by a new deletion.
    startup_retired: Vec<RetiredDir>,
}

struct RetiredDir {
    path: PathBuf,
    orphaned_at_start: bool,
}

const READ_FAILED: &str = "Не удалось прочитать profiles.json. Проверь доступ к файлу и перезапусти приложение.";
const INVALID_LIST: &str = "Файл profiles.json повреждён. Восстанови его из резервной копии и перезапусти приложение.";
const MIGRATION_FAILED: &str = "Не удалось удалить старые сетевые адреса из profiles.json. Проверь права на запись и перезапусти приложение.";
const RESTORE_FAILED: &str = "Не удалось восстановить папку профиля. Сохранённые копии оставлены на диске. Обратись в поддержку.";

/// Keep the original JSON for migrations. Parsing errors can contain private field values.
fn read_saved(file: &Path) -> Result<Option<(Vec<Profile>, Vec<u8>)>, &'static str> {
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(READ_FAILED),
    };
    let list: Vec<Profile> = serde_json::from_slice(&bytes).map_err(|_| INVALID_LIST)?;
    if list.iter().any(|profile| !safe_profile_id(&profile.id)) {
        return Err(INVALID_LIST);
    }
    Ok(Some((list, bytes)))
}

impl Store {
    pub fn new(root: &Path) -> Self {
        std::fs::create_dir_all(root).ok();
        Store {
            file: root.join("profiles.json"),
            root: root.to_path_buf(),
            load_failed: AtomicBool::new(false),
            startup_retired: retired_dirs(root),
        }
    }

    pub fn load(&self) -> Vec<Profile> {
        self.load_for_edition(crate::is_admin(), crate::account::report_storage_error)
    }

    fn load_for_edition(&self, admin: bool, mut report: impl FnMut(&'static str)) -> Vec<Profile> {
        let saved = read_saved(&self.file);
        self.load_failed.store(saved.is_err(), Ordering::Relaxed);
        let (mut list, bytes) = match saved {
            Ok(Some(saved)) => saved,
            Ok(None) => return Vec::new(),
            Err(message) => {
                report(message);
                return Vec::new();
            }
        };
        // Recover before a browser can create a fresh folder in the missing one's place.
        if !self.restore_live_dirs(&list) {
            report(RESTORE_FAILED);
        }
        if !admin && list.iter().any(|p| !p.exit_ip.is_empty()) {
            for profile in &mut list {
                profile.exit_ip.clear();
            }
            if self.clear_saved_exits(&bytes).is_err() {
                report(MIGRATION_FAILED);
            }
        }
        list
    }

    fn clear_saved_exits(&self, bytes: &[u8]) -> anyhow::Result<()> {
        // Preserve unrecognised fields from newer versions.
        let mut rows: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
        for row in &mut rows {
            let fields = row.as_object_mut().ok_or_else(|| anyhow::anyhow!(INVALID_LIST))?;
            fields.remove("exit_ip");
        }
        self.write_json(&rows)
    }

    pub fn save(&self, list: &[Profile]) -> anyhow::Result<()> {
        anyhow::ensure!(!self.load_failed.load(Ordering::Relaxed), "Сохранение отключено до успешной загрузки профилей.");
        // Also guard stores used without load() and files damaged since startup.
        read_saved(&self.file).map_err(anyhow::Error::msg)?;
        self.write_json(list)
    }

    fn write_json(&self, list: &(impl Serialize + ?Sized)) -> anyhow::Result<()> {
        #[cfg(unix)]
        let parent = std::fs::File::open(&self.root)?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        tmp.write_all(&serde_json::to_vec_pretty(list)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.file).map_err(|e| e.error)?;
        // The rename has already committed. Returning a save error here would roll back
        // the in-memory list and folder but leave the new JSON in place.
        #[cfg(unix)]
        if parent.sync_all().is_err() {
            crate::account::report_storage_error("Профили записаны, но не удалось подтвердить сохранение на диск. Проверь файловую систему.");
        }
        Ok(())
    }

    pub fn profile_dir(&self, id: &str) -> PathBuf {
        self.root.join("profiles").join(id)
    }

    #[cfg(test)]
    pub fn remove_profile_dir(&self, id: &str) -> anyhow::Result<()> {
        if let Some(retired) = self.retire_profile_dir(id)? {
            purge(&retired);
        }
        Ok(())
    }

    /// Step one of deleting a profile's folder, quick enough to do under the profile list's lock: the folder is
    /// renamed out of the way (`profiles/.deleted-<id>-<random>`). A folder an open browser still holds refuses the
    /// rename, so the profile stays whole. `None` when there was no folder. Step two is `purge`.
    pub fn retire_profile_dir(&self, id: &str) -> anyhow::Result<Option<PathBuf>> {
        anyhow::ensure!(safe_profile_id(id), "Недопустимый идентификатор профиля");
        let profiles = dunce::canonicalize(&self.root)?.join("profiles");
        let dir = profiles.join(id);
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) => anyhow::ensure!(metadata.is_dir(), "Папка профиля недоступна"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        anyhow::ensure!(dunce::canonicalize(&dir)? == dir, "Папка профиля находится за пределами своего каталога");
        let retired = profiles.join(format!("{RETIRED}{id}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::rename(&dir, &retired).map_err(|_| anyhow::anyhow!("Папка профиля занята: закрой его браузер и повтори."))?;
        Ok(Some(retired))
    }

    /// Undo `retire_profile_dir` (the profile list could not be saved).
    pub fn restore_profile_dir(&self, id: &str, retired: &Path) -> std::io::Result<()> {
        let result = self.try_restore(id, retired);
        if result.is_err() {
            // The existing command returns the original save error.
            crate::account::report_storage_error(RESTORE_FAILED);
        }
        result
    }

    fn try_restore(&self, id: &str, retired: &Path) -> std::io::Result<()> {
        let parent = dunce::canonicalize(&self.root)?.join("profiles");
        if retired_id(retired) != Some(id) || retired.parent() != Some(parent.as_path())
            || dunce::canonicalize(retired)? != retired
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let dest = parent.join(id);
        // A Unix rename can replace even an existing empty directory. Keep both copies.
        match std::fs::symlink_metadata(&dest) {
            Err(e) if e.kind() == ErrorKind::NotFound => std::fs::rename(retired, dest),
            Err(e) => Err(e),
            Ok(_) => Err(ErrorKind::AlreadyExists.into()),
        }
    }

    fn restore_live_dirs(&self, list: &[Profile]) -> bool {
        if self.startup_retired.is_empty() {
            return true;
        }
        let mut ok = true;
        for profile in list {
            let mut candidates = self.startup_retired.iter().map(|dir| &dir.path).filter(|path| {
                retired_id(path).is_some_and(|id| id.eq_ignore_ascii_case(&profile.id)) && path.is_dir()
            });
            let Some(path) = candidates.next() else { continue };
            if candidates.next().is_some()
                || list.iter().filter(|p| p.id.eq_ignore_ascii_case(&profile.id)).count() != 1
                || self.try_restore(&profile.id, path).is_err()
            {
                ok = false;
            }
        }
        ok
    }

    /// Folders of deleted profiles a previous run could not remove (a crash, a file still open then).
    pub fn purge_retired(&self) {
        if self.load_failed.load(Ordering::Relaxed) {
            return;
        }
        for dir in &self.startup_retired {
            if dir.orphaned_at_start {
                purge(&dir.path);
            }
        }
    }
}

const RETIRED: &str = ".deleted-";

fn retired_id(path: &Path) -> Option<&str> {
    let (id, nonce) = path.file_name()?.to_str()?.strip_prefix(RETIRED)?.rsplit_once('-')?;
    (safe_profile_id(id) && nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

fn retired_dirs(root: &Path) -> Vec<RetiredDir> {
    let Ok(root) = dunce::canonicalize(root) else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(root.join("profiles")) else { return Vec::new() };
    // Read once, only if a candidate exists. A list created after a missing or
    // unreadable one cannot authorize a purge in this sweep.
    let saved = std::cell::LazyCell::new(|| read_saved(&root.join("profiles.json")).ok().flatten());
    entries.flatten().filter_map(|entry| {
        let path = entry.path();
        let id = retired_id(&path)?;
        if !entry.file_type().ok()?.is_dir() || dunce::canonicalize(&path).ok()? != path {
            return None;
        }
        let orphaned_at_start = saved.as_ref().is_some_and(|(list, _)| !list.iter().any(|p| p.id.eq_ignore_ascii_case(id)));
        Some(RetiredDir { path, orphaned_at_start })
    }).collect()
}

/// A crash can leave a renamed folder before the list change commits. Check the saved
/// list after finding the candidate, including when the startup sweep races a deletion.
pub fn purge(retired: &Path) {
    let Some(id) = retired_id(retired) else { return };
    let Some(profiles) = retired.parent().filter(|p| p.ends_with("profiles")) else { return };
    let Some(root) = profiles.parent() else { return };
    let Ok(Some((list, _))) = read_saved(&root.join("profiles.json")) else { return };
    if list.iter().any(|p| p.id.eq_ignore_ascii_case(id)) || !dunce::canonicalize(retired).is_ok_and(|path| path == retired) {
        return;
    }
    // Do not discard the only copy if the saved list could still roll back on a power loss.
    #[cfg(unix)]
    if std::fs::File::open(root).and_then(|dir| dir.sync_all()).is_err() { return; }
    std::fs::remove_dir_all(retired).ok();
}

fn safe_profile_id(id: &str) -> bool {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return false;
    }
    let upper = id.to_ascii_uppercase();
    !matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(upper.len() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit())
}

/// "host:port", "host:port:user:pass", "user:pass@host:port", "http://user:pass@host:port"
pub fn parse_proxy(line: &str) -> Option<ProxyCfg> {
    let mut s = line.trim().to_string();
    let mut kind = "http".to_string();
    if let Some(i) = s.find("://") {
        kind = s[..i].to_lowercase();
        s = s[i + 3..].to_string();
    }
    if kind != "http" {
        return None; // the development proxy path only speaks plaintext HTTP
    }
    let s = s.trim_end_matches('/');
    let (auth, hostport) = match s.rfind('@') {
        Some(i) => (Some(&s[..i]), &s[i + 1..]),
        None => (None, s),
    };
    let parts: Vec<&str> = hostport.split(':').collect();
    let (host, port, mut user, mut pass) = match parts.len() {
        2 => (parts[0], parts[1], "", ""),
        4 if auth.is_none() => (parts[0], parts[1], parts[2], parts[3]),
        _ => return None,
    };
    if let Some(a) = auth {
        let mut it = a.splitn(2, ':');
        user = it.next().unwrap_or("");
        pass = it.next().unwrap_or("");
    }
    let port: u16 = port.parse().ok()?;
    if host.is_empty() || host.contains(' ') {
        return None;
    }
    Some(ProxyCfg { kind: "http".into(), host: host.into(), port, user: user.into(), pass: pass.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_list_is_an_empty_writable_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert!(store.load_for_edition(false, |_| panic!("unexpected warning")).is_empty());
        store.save(&[]).unwrap();
        assert_eq!(std::fs::read(&store.file).unwrap(), b"[]");

        let broken = br#"[{"id":"a","name":"First","created":"private-value"}]"#;
        std::fs::write(&store.file, broken).unwrap();
        assert!(store.save(&[]).is_err(), "corruption after startup must also block writes");
        let mut warning = None;
        let list = store.load_for_edition(false, |message| warning = Some(message));
        assert_eq!(warning, Some(INVALID_LIST));
        assert!(store.save(&list).is_err());
        assert_eq!(std::fs::read(&store.file).unwrap(), broken);
        std::fs::write(&store.file, r#"[{"id":"a","name":"First","created":0}]"#).unwrap();
        assert!(store.save(&list).is_err(), "an old fallback must not overwrite a repaired file");
        let restored = store.load();
        assert_eq!(restored.len(), 1);
        store.save(&restored).unwrap();
    }

    #[test]
    fn an_io_error_does_not_authorize_overwriting_the_list_after_access_returns() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        std::fs::create_dir(&store.file).unwrap();
        let mut warning = None;
        let list = store.load_for_edition(false, |message| warning = Some(message));
        assert_eq!(warning, Some(READ_FAILED));
        std::fs::remove_dir(&store.file).unwrap();
        assert!(store.save(&list).is_err());
        assert!(!store.file.exists());
    }

    #[test]
    fn failed_user_migration_warns_and_does_not_expose_the_exit_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::new(dir.path());
        let legacy = r#"[{"id":"a","name":"First","created":0,"exit_ip":"2001:db8::1","extra":42}]"#;
        std::fs::write(&store.file, legacy).unwrap();
        // Keep the source readable but force temporary file creation to fail on every platform.
        store.root = store.file.clone();
        let mut warning = None;
        let list = store.load_for_edition(false, |message| warning = Some(message));
        assert_eq!(warning, Some(MIGRATION_FAILED));
        assert!(list[0].exit_ip.is_empty());
        assert_eq!(std::fs::read_to_string(&store.file).unwrap(), legacy);
        store.root = dir.path().to_path_buf();
        let list = store.load_for_edition(false, |_| panic!("migration retry failed"));
        assert!(list[0].exit_ip.is_empty());
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&store.file).unwrap()).unwrap();
        assert!(saved[0].get("exit_ip").is_none());
        assert_eq!(saved[0]["extra"], 42);
    }

    #[test]
    fn profile_views_and_storage_follow_the_edition() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let legacy = r#"[{"id":"a","name":"First","created":0,"exit_ip":"2001:db8::1","extra":42}]"#;
        std::fs::write(&store.file, legacy).unwrap();
        let mut list = store.load();
        let migrated = std::fs::read_to_string(&store.file).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&migrated).unwrap()[0]["extra"], 42);
        assert_eq!(migrated.contains("2001:db8::1"), crate::is_admin());
        assert_eq!(!list[0].exit_ip.is_empty(), crate::is_admin());
        list[0].exit_ip = "203.0.113.12".into();
        list[0].proxy = parse_proxy("proxy.invalid:8080:u:p");
        let view = list[0].view();
        let masked = view.clone().masked();
        assert_eq!(masked.mode, "subscription");
        assert!(masked.proxy_host.is_empty() && masked.proxy_port == 0 && !masked.has_auth);
        assert_eq!(masked.exit_ip, crate::geo::masked_ip(&list[0].exit_ip));
        assert_eq!(view.has_auth, crate::is_admin());
        assert_eq!(serde_json::to_string(&view).unwrap().contains(&list[0].exit_ip), crate::is_admin());
        store.save(&list).unwrap();
        let saved = std::fs::read_to_string(&store.file).unwrap();
        assert_eq!(saved.contains(&list[0].exit_ip), crate::is_admin());
        assert!(!saved.contains(&masked.exit_ip));
    }

    #[test]
    fn profile_ids_are_single_safe_components() {
        for id in ["3fa7810042af", "old-profile_1"] {
            assert!(safe_profile_id(id), "{id}");
        }
        for id in ["", ".", "..", "../a", "a/b", r"a\b", "C:a", "a.", "a ", "nUl", "COM1", "LPT9"] {
            assert!(!safe_profile_id(id), "{id}");
        }
    }

    #[test]
    fn one_unsafe_saved_id_blocks_recovery_and_purge_of_the_entire_list() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path());
        let retire = |id| {
            std::fs::create_dir_all(store.profile_dir(id)).unwrap();
            store.retire_profile_dir(id).unwrap().unwrap()
        };
        let live = retire("live");
        let orphan = retire("orphan");
        let saved = r#"[{"id":"live","name":"First","created":0},{"id":"../escape","name":"Bad","created":0}]"#;
        std::fs::write(&store.file, saved).unwrap();
        let restarted = Store::new(root.path());
        let mut warning = None;
        let list = restarted.load_for_edition(false, |message| warning = Some(message));
        assert!(list.is_empty());
        assert_eq!(warning, Some(INVALID_LIST));
        assert!(live.is_dir() && !store.profile_dir("live").exists());
        restarted.purge_retired();
        purge(&orphan);
        assert!(orphan.is_dir());
        assert!(restarted.save(&list).is_err());
        assert_eq!(std::fs::read_to_string(&store.file).unwrap(), saved);
    }

    #[test]
    fn removes_only_the_requested_profile_folder() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path());
        store.save(&[]).unwrap();
        let first = store.profile_dir("first");
        let second = store.profile_dir("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        assert!(store.remove_profile_dir("../profiles").is_err());
        store.remove_profile_dir("first").unwrap();
        store.remove_profile_dir("first").unwrap();
        assert!(!first.exists() && second.is_dir());
    }

    #[test]
    fn a_retired_folder_is_out_of_the_way_at_once_and_gone_later() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path());
        let dir = store.profile_dir("p1");
        std::fs::create_dir_all(dir.join("browser")).unwrap();
        std::fs::write(dir.join("browser").join("cookies.sqlite"), b"x").unwrap();
        let retired = store.retire_profile_dir("p1").unwrap().unwrap();
        assert!(!dir.exists() && retired.join("browser").is_dir());
        store.restore_profile_dir("p1", &retired).unwrap();
        assert!(dir.join("browser").is_dir(), "undone when the list could not be saved");
        let retired = store.retire_profile_dir("p1").unwrap().unwrap();
        assert_eq!(store.retire_profile_dir("p1").unwrap(), None, "nothing left to retire");
        // A sweep scheduled before this deletion cannot touch the new retirement.
        store.save(&[]).unwrap();
        store.purge_retired();
        assert!(retired.is_dir());
        Store::new(root.path()).purge_retired();
        assert!(!retired.exists());
        assert!(store.retire_profile_dir("../x").is_err());
    }

    #[test]
    fn restart_before_the_list_commit_restores_the_live_browser_folder() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::new(root.path());
        let original = r#"[{"id":"live-profile","name":"First","created":0}]"#;
        std::fs::write(&store.file, original).unwrap();
        let dir = store.profile_dir("live-profile");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cookies.sqlite"), b"fixture").unwrap();
        let retired = store.retire_profile_dir("live-profile").unwrap().unwrap();
        store.root = store.file.clone(); // fail before the list can be replaced
        assert!(store.save(&[]).is_err());
        assert_eq!(std::fs::read_to_string(&store.file).unwrap(), original);

        let restarted = Store::new(root.path());
        let list = restarted.load_for_edition(false, |_| panic!("unexpected warning"));
        assert_eq!(list[0].id, "live-profile");
        assert!(!retired.exists());
        Store::new(root.path()).purge_retired();
        assert_eq!(std::fs::read(dir.join("cookies.sqlite")).unwrap(), b"fixture");
    }

    #[test]
    fn rollback_and_restart_preserve_both_folders_on_conflict() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path());
        std::fs::write(&store.file, r#"[{"id":"a","name":"First","created":0}]"#).unwrap();
        let dir = store.profile_dir("a");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cookies"), b"old").unwrap();
        let retired = store.retire_profile_dir("a").unwrap().unwrap();
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(store.restore_profile_dir("a", &retired).unwrap_err().kind(), ErrorKind::AlreadyExists);
        std::fs::write(dir.join("cookies"), b"new").unwrap();
        let restarted = Store::new(root.path());
        let mut warning = None;
        restarted.load_for_edition(false, |message| warning = Some(message));
        assert_eq!(warning, Some(RESTORE_FAILED));
        restarted.purge_retired();
        assert_eq!(std::fs::read(retired.join("cookies")).unwrap(), b"old");
        assert_eq!(std::fs::read(dir.join("cookies")).unwrap(), b"new");

        // Even with the original name vacant, do not guess which retired copy to use.
        let other = restarted.retire_profile_dir("a").unwrap().unwrap();
        let again = Store::new(root.path());
        warning = None;
        again.load_for_edition(false, |message| warning = Some(message));
        assert_eq!(warning, Some(RESTORE_FAILED));
        again.purge_retired();
        assert!(!dir.exists() && retired.is_dir() && other.is_dir());
    }

    #[test]
    fn cleanup_requires_a_committed_deletion_and_preserves_live_profile_data() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path());
        let id = "old-profile_1";
        let dir = store.profile_dir(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cookies.sqlite"), b"fixture").unwrap();
        std::fs::write(&store.file, r#"[{"id":"old-profile_1","name":"First","created":0}]"#).unwrap();
        let retired = store.retire_profile_dir(id).unwrap().unwrap();
        let cookies = retired.join("cookies.sqlite");
        let restarted = Store::new(root.path());
        restarted.purge_retired();
        assert_eq!(std::fs::read(&cookies).unwrap(), b"fixture");
        std::fs::write(&store.file, r#"[{"id":"OLD-PROFILE_1","name":"First","created":0}]"#).unwrap();
        purge(&retired);
        assert!(cookies.is_file());
        store.save(&[]).unwrap();
        let scheduled = Store::new(root.path());
        std::fs::write(&store.file, b"[{").unwrap();
        scheduled.purge_retired();
        assert!(cookies.is_file());
        std::fs::remove_file(&store.file).unwrap();
        let without_list = Store::new(root.path());
        scheduled.purge_retired();
        assert!(cookies.is_file());
        let unrelated = retired.with_file_name(".deleted-unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        store.save(&[]).unwrap();
        restarted.purge_retired();
        without_list.purge_retired();
        assert!(cookies.is_file(), "only pre-approved orphans are eligible for startup cleanup");
        Store::new(root.path()).purge_retired();
        assert!(!retired.exists());
        assert!(unrelated.is_dir());
    }

    #[test]
    fn programs_roundtrip_with_their_own_profile() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let legacy = r#"{"id":"a","name":"First","created":0}"#;
        let mut first: Profile = serde_json::from_str(legacy).unwrap();
        assert!(first.programs.is_empty());
        let mut second = first.clone();
        second.id = "b".into();
        first.programs.push(crate::apps::Program {
            id: "curl".into(), path: PathBuf::from("curl.exe"), chromium: false, java: false,
        });
        store.save(&[first, second]).unwrap();
        let profiles = store.load();
        assert_eq!(profiles[0].programs[0].path, PathBuf::from("curl.exe"));
        assert!(profiles[1].programs.is_empty());
    }

    #[test]
    fn parses_formats() {
        let a = parse_proxy("1.2.3.4:8080").unwrap();
        assert_eq!((a.host.as_str(), a.port, a.user.as_str()), ("1.2.3.4", 8080, ""));
        let b = parse_proxy("1.2.3.4:8080:u:p").unwrap();
        assert_eq!((b.user.as_str(), b.pass.as_str()), ("u", "p"));
        let c = parse_proxy("http://u:p:x@h.example:3128").unwrap();
        assert_eq!((c.host.as_str(), c.port, c.user.as_str(), c.pass.as_str()), ("h.example", 3128, "u", "p:x"));
        assert!(parse_proxy("socks5://1.2.3.4:1080").is_none());
        assert!(parse_proxy("https://u:p@proxy.invalid:443").is_none());
        assert!(parse_proxy("nonsense").is_none());
    }
}

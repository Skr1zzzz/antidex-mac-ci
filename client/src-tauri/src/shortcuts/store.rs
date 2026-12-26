use super::shell::{self, Apartment, Folders, Link};
use crate::{e, R, EDITION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, os::windows::fs::OpenOptionsExt, path::{Path, PathBuf}};
use uuid::Uuid;

const CHANGED: &str = "Ярлык изменён или удалён. Оставили его без изменений.";
const CORRUPT: &str = "Не удалось проверить резервную копию. Ярлык оставлен без изменений.";
const SHARED: &str = "Общий ярлык Windows — оставили без изменений.";
const OWNED: &str = "Ярлык уже подключён в другом издании Antidex.";

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
enum State { Prepared, Managed, Reconnect, Restored, Duplicate, Created }

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    id: String,
    original_path: PathBuf,
    original_sha256: String,
    managed_sha256: String,
    original_target: PathBuf,
    card_id: String,
    profile_id: String,
    edition: String,
    icon_path: PathBuf,
    icon_index: i32,
    state: State,
    created_at: u64,
}

#[derive(Default, Serialize)]
pub struct Status {
    managed: bool,
    original: bool,
    shared: bool,
    duplicate: bool,
    reconnect: bool,
    changed: bool,
    other_edition: bool,
    created: bool,
    #[serde(skip)]
    missing: Vec<Entry>,
}

const MAX_LINK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "unexpected file type"));
    }
    if meta.len() > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds size limit"));
    }
    let file = fs::File::open(path)?;
    let mut out = Vec::with_capacity(meta.len().min(max) as usize);
    file.take(max.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds size limit"));
    }
    Ok(out)
}

fn sha(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn hash(path: &Path) -> R<String> { read_bounded(path, MAX_LINK_BYTES).map(|b| sha(&b)).map_err(e) }
fn hash_if_present(path: &Path) -> R<Option<String>> {
    match read_bounded(path, MAX_LINK_BYTES) {
        Ok(bytes) => Ok(Some(sha(&bytes))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(e(err)),
    }
}

// A failed ReplaceFileW can leave the old file under the backup name. Never
// overwrite a link recreated by another writer, even during recovery.
fn rollback(path: &Path, displaced: &Path, before: &[u8], expected: &str) -> R<()> {
    match (hash_if_present(path)?, hash_if_present(displaced)?) {
        (Some(now), None) if now == expected => return Ok(()),
        (None, Some(old)) if old == expected => shell::move_noclobber(displaced, path).map_err(e)?,
        (None, None) => {
            // Neither name survived. Recreate only the verified pre-swap bytes.
            let mut copy = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(e)?;
            copy.write_all(before).map_err(e)?;
            copy.as_file().sync_all().map_err(e)?;
            if hash(copy.path())? != expected { return Err(CORRUPT.into()); }
            copy.persist_noclobber(path).map_err(e)?;
        }
        _ => return Err(CHANGED.into()),
    }
    if hash(path)? != expected { return Err(CHANGED.into()); }
    Ok(())
}

fn replace_checked(
    path: &Path, mut temp: tempfile::TempPath, expected: &str, replacement: &str,
    replace: impl FnOnce(&Path, &Path, &Path) -> std::io::Result<()>,
) -> R<()> {
    use windows_sys::Win32::Foundation::{ERROR_UNABLE_TO_MOVE_REPLACEMENT, ERROR_UNABLE_TO_MOVE_REPLACEMENT_2};
    let displaced = path.with_file_name(format!(".antidex-{}.bak", Uuid::new_v4()));
    if hash(&temp)? != replacement { return Err(CHANGED.into()); }
    let before = read_bounded(path, MAX_LINK_BYTES).map_err(e)?;
    if sha(&before) != expected { return Err(CHANGED.into()); }
    if let Err(err) = replace(path, &temp, &displaced) {
        if matches!(err.raw_os_error().map(|n| n as u32),
            Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT | ERROR_UNABLE_TO_MOVE_REPLACEMENT_2))
            && (!hash(&temp).is_ok_and(|h| h == replacement)
                || rollback(path, &displaced, &before, expected).is_err())
        {
            temp.disable_cleanup(true);
            return Err(format!("Не удалось безопасно вернуть ярлык ({err}). Проверь файлы «{}» и «{}».",
                displaced.display(), temp.display()));
        }
        return Err(e(err));
    }
    // The temp name is no longer ours. Only the file displaced by Windows can prove
    // that no external writer changed the link between the last check and the swap.
    temp.disable_cleanup(true);
    if !hash(&displaced).is_ok_and(|h| h == expected) || !hash(path).is_ok_and(|h| h == replacement) {
        return Err(format!("Конфликт при замене ярлыка. Проверь резервную копию «{}».", displaced.display()));
    }
    fs::remove_file(displaced).map_err(e)
}

fn same(a: &Path, b: &Path) -> bool {
    match (dunce::canonicalize(a), dunce::canonicalize(b)) {
        (Ok(a), Ok(b)) => crate::connect::exe_key(&a) == crate::connect::exe_key(&b),
        _ => false,
    }
}

fn save(path: &Path, bytes: &[u8]) -> R<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(e)?;
    tmp.write_all(bytes).map_err(e)?;
    tmp.as_file().sync_all().map_err(e)?;
    tmp.persist(path).map_err(e)?;
    Ok(())
}

fn entries(root: &Path) -> R<Vec<Entry>> {
    match read_bounded(&root.join("manifest.json"), MAX_MANIFEST_BYTES) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(e(err)),
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| CORRUPT.into()),
    }
}

// A restored generation still shadows all its predecessors. A duplicate never owns a path.
fn owners(list: &[Entry]) -> impl Iterator<Item = &Entry> {
    let mut seen = std::collections::HashSet::new();
    list.iter().rev().filter(move |m| m.state != State::Duplicate
        && seen.insert(&m.original_path) && m.state != State::Restored)
}

pub fn catalog() -> std::collections::HashMap<PathBuf, PathBuf> {
    let Ok(folders) = Folders::get() else { return Default::default() };
    let list = entries(&folders.root).unwrap_or_default();
    owners(&list)
        .filter(|m| matches!(m.state, State::Managed | State::Prepared | State::Created)
            && m.original_path.starts_with(&folders.programs)
            && hash(&m.original_path).is_ok_and(|h| h == m.managed_sha256))
        .map(|m| (m.original_path.clone(), m.original_target.clone())).collect()
}

/// Card IDs whose Windows shortcuts are currently actively managed by this edition of Antidex.
pub fn managed_cards() -> std::collections::HashSet<String> {
    let Ok(folders) = Folders::get() else { return Default::default() };
    managed_cards_in(&folders.root, EDITION)
}

fn managed_cards_in(root: &Path, edition: &str) -> std::collections::HashSet<String> {
    let list = entries(root).unwrap_or_default();
    owners(&list)
        .filter(|m| m.edition == edition
            && matches!(m.state, State::Managed | State::Prepared | State::Created)
            && hash(&m.original_path).is_ok_and(|h| h == m.managed_sha256))
        .map(|m| m.card_id.clone())
        .collect()
}

pub fn menus() -> impl Iterator<Item = PathBuf> { shell::menus() }

struct Store {
    dirs: Folders,
    list: Vec<Entry>,
    edition: String,
    launcher: PathBuf,
    _lock: fs::File,
    _com: Apartment,
}

impl Store {
    fn open(dirs: Folders, edition: &str, launcher: PathBuf) -> R<Self> {
        let com = Apartment::enter()?;
        fs::create_dir_all(dirs.root.join("entries")).map_err(e)?;
        // Both editions serialize read-modify-write cycles on the same manifest.
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).share_mode(0)
            .open(dirs.root.join("store.lock")).map_err(|_| "Ярлыки сейчас обновляются. Повтори через несколько секунд.")?;
        let list = entries(&dirs.root)?;
        Ok(Self { dirs, list, edition: edition.into(), launcher, _lock: lock, _com: com })
    }

    fn current() -> R<Self> { Self::open(Folders::get()?, EDITION, std::env::current_exe().map_err(e)?) }

    fn dir(&self, m: &Entry) -> R<PathBuf> {
        let id = Uuid::parse_str(&m.id).map_err(|_| CORRUPT)?;
        Ok(self.dirs.root.join("entries").join(id.to_string()))
    }

    fn commit(&mut self, entry: Entry) -> R<()> {
        let dir = self.dir(&entry)?;
        let metadata = serde_json::to_vec(&entry).map_err(e)?;
        let mut next: Vec<_> = self.list.iter().filter(|m| m.id != entry.id).cloned().collect();
        next.push(entry);
        let mut bytes = serde_json::to_vec(&next).map_err(e)?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            // Each generation already has its own archive in entries/<uuid>/.
            next = owners(&next).cloned().collect();
            next.reverse();
            bytes = serde_json::to_vec(&next).map_err(e)?;
            if bytes.len() as u64 > MAX_MANIFEST_BYTES {
                return Err("Хранилище ярлыков заполнено. Изменения не сохранены.".into());
            }
        }
        save(&dir.join("metadata.json"), &metadata)?;
        save(&self.dirs.root.join("manifest.json"), &bytes)?;
        self.list = next;
        Ok(())
    }

    fn active(&self, path: &Path) -> Option<&Entry> {
        self.list.iter().rev().find(|m| m.original_path == path && m.state != State::Duplicate)
            .filter(|m| m.state != State::Restored)
    }

    fn guard(&self, path: &Path) -> R<()> {
        if !self.dirs.writable(path) { return Err(SHARED.into()); }
        if self.active(path).is_some_and(|m| m.edition != self.edition) { return Err(OWNED.into()); }
        Ok(())
    }

    fn backup(&mut self, m: &mut Entry, state: State, expected: &str) -> R<()> {
        self.guard(&m.original_path)?;
        m.id = Uuid::new_v4().to_string();
        m.created_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        m.state = state;
        let dir = self.dir(m)?;
        let contents = if state == State::Created {
            None
        } else {
            let bytes = read_bounded(&m.original_path, MAX_LINK_BYTES).map_err(e)?;
            if sha(&bytes) != expected { return Err(CHANGED.into()); }
            Some(bytes)
        };
        fs::create_dir(&dir).map_err(e)?;
        if let Some(bytes) = contents {
            let copy = dir.join("original.lnk");
            let mut file = fs::File::create_new(&copy).map_err(e)?;
            file.write_all(&bytes).map_err(e)?;
            file.sync_all().map_err(e)?;
            m.original_sha256 = hash(&copy)?;
            if m.original_sha256 != expected { return Err(CORRUPT.into()); }
        }
        self.commit(m.clone())
    }

    fn managed(&self, path: &Path, spec: &Link, expected: Option<&str>, m: &Entry) -> R<()> {
        self.guard(path)?;
        if let Some(before) = expected {
            if hash(&self.dir(m)?.join("original.lnk"))? != before { return Err(CORRUPT.into()); }
        }
        if hash(path)? != m.managed_sha256 { return Err(CHANGED.into()); }
        let actual = shell::inspect(path).map_err(e)?;
        if !same(&actual.target, &spec.target) || actual.args != spec.args || actual.icon != spec.icon || actual.index != spec.index {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    fn install(&mut self, path: &Path, original: &Link, card: &str, profile: &str, before: Option<&str>) -> R<()> {
        self.guard(path)?;
        let spec = Link { target: self.launcher.clone(), args: super::arguments(card, profile)?,
            icon: original.icon.clone(), index: original.index };
        let temp = tempfile::Builder::new().suffix(".lnk").tempfile_in(path.parent().unwrap()).map_err(e)?.into_temp_path();
        shell::write(&temp, &spec).map_err(e)?;
        let actual = shell::inspect(&temp).map_err(e)?;
        if !same(&actual.target, &spec.target) || actual.args != spec.args || actual.icon != spec.icon || actual.index != spec.index {
            return Err("Не удалось проверить новый ярлык.".into());
        }
        let mut m = Entry {
            id: String::new(), original_path: path.into(), original_sha256: String::new(), managed_sha256: hash(&temp)?,
            original_target: original.target.clone(), card_id: card.into(), profile_id: profile.into(), edition: self.edition.clone(),
            icon_path: original.icon.clone(), icon_index: original.index, state: State::Prepared, created_at: 0,
        };
        if let Some(before) = before {
            self.backup(&mut m, State::Prepared, before)?;
            replace_checked(path, temp, before, &m.managed_sha256, shell::replace)?;
            m.state = State::Managed;
        } else {
            self.backup(&mut m, State::Created, "")?;
            temp.persist_noclobber(path).map_err(e)?;
        }
        self.managed(path, &spec, before, &m)?;
        self.commit(m)
    }

    fn restore(&mut self, mut m: Entry) -> R<()> {
        let path = &m.original_path;
        self.guard(path)?;
        if m.edition != self.edition { return Err(OWNED.into()); }
        if hash(path).ok().as_ref() != Some(&m.managed_sha256) { return Err(CHANGED.into()); }
        if m.state == State::Created {
            fs::remove_file(path).map_err(e)?;
        } else {
            let bytes = read_bounded(&self.dir(&m)?.join("original.lnk"), MAX_LINK_BYTES).map_err(|_| CORRUPT)?;
            if sha(&bytes) != m.original_sha256 { return Err(CORRUPT.into()); }
            let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(e)?;
            temp.write_all(&bytes).map_err(e)?;
            temp.as_file().sync_all().map_err(e)?;
            let temp = temp.into_temp_path();
            replace_checked(path, temp, &m.managed_sha256, &m.original_sha256, shell::replace)?;
            if hash(path)? != m.original_sha256 { return Err(CORRUPT.into()); }
        }
        m.state = State::Restored;
        self.commit(m)
    }

    fn tracked(&self, card: Option<&str>) -> Vec<Entry> {
        owners(&self.list).filter(|m| m.edition == self.edition && card.is_none_or(|c| m.card_id == c))
            .cloned().collect()
    }

    // Only an ordinary link back to the same executable qualifies for a new generation.
    fn reconcile(&mut self, card: Option<&str>) -> R<Status> {
        let mut status = Status::default();
        for mut m in self.tracked(card) {
            let path = &m.original_path;
            if !self.dirs.writable(path) { status.changed = true; continue; }
            let now = match hash_if_present(path) {
                Ok(Some(now)) => now,
                Ok(None) => { status.missing.push(m); continue; }
                Err(_) => { status.changed = true; continue; }
            };
            if now == m.managed_sha256 {
                if m.state == State::Prepared { m.state = State::Managed; self.commit(m.clone())?; }
                status.managed = true;
                status.created |= m.state == State::Created;
            } else if let Some(link) = original(path, &m.original_target) {
                if m.state != State::Reconnect || now != m.original_sha256 {
                    m.icon_path = link.icon;
                    m.icon_index = link.index;
                    m.managed_sha256.clear();
                    self.backup(&mut m, State::Reconnect, &now)?;
                }
                status.reconnect = true;
            } else { status.changed = true; }
        }
        Ok(status)
    }

    // Inspection alone must not give up a path. Recheck on an explicit action.
    fn release(&mut self, mut m: Entry, observed: Option<&str>) -> R<()> {
        self.guard(&m.original_path)?;
        if m.edition != self.edition { return Err(OWNED.into()); }
        if let Some(now) = observed {
            if m.state != State::Reconnect || now != m.original_sha256
                || original(&m.original_path, &m.original_target).is_none() {
                return Err(CHANGED.into());
            }
        }
        if m.state != State::Created && hash(&self.dir(&m)?.join("original.lnk"))? != m.original_sha256 {
            return Err(CORRUPT.into());
        }
        if hash_if_present(&m.original_path)?.as_deref() != observed { return Err(CHANGED.into()); }
        m.state = State::Restored;
        self.commit(m)
    }

    fn revert(&mut self, card: Option<&str>) -> R<()> {
        let mut failure = None;
        for m in self.tracked(card) {
            let result = match hash_if_present(&m.original_path) {
                Err(err) => Err(err),
                Ok(None) => self.release(m, None),
                Ok(Some(now)) if m.state == State::Reconnect => self.release(m, Some(&now)),
                Ok(Some(now)) if now == m.managed_sha256 => self.restore(m),
                Ok(Some(_)) if card.is_some() => Err(CHANGED.into()),
                Ok(Some(_)) => continue,
            };
            if let Err(err) = result { failure = Some(err); }
        }
        failure.map_or(Ok(()), Err)
    }

    fn duplicate(&self, path: &Path, args: &str) -> Option<(PathBuf, String)> {
        let old = path.with_file_name(super::file_name(path.file_stem()?.to_str()?));
        if !old.is_file() || self.guard(&old).is_err() || self.active(&old).is_some() { return None; }
        let digest = hash(&old).ok()?;
        let link = shell::inspect(&old).ok()?;
        (same(&link.target, &self.launcher) && link.args == args).then_some((old, digest))
    }

    fn scan(&mut self, exe: &Path, card: &str, profile: &str, name: &str, action: Action) -> R<Status> {
        if !exe.is_file() || same(exe, &self.launcher) || !exe.extension().is_some_and(|s| s.eq_ignore_ascii_case("exe")) {
            return Err("Не удалось подтвердить программу.".into());
        }
        let args = super::arguments(card, profile)?;
        let mut status = self.reconcile(Some(card))?;
        let mut found = Vec::new();
        for path in self.dirs.links() {
            if let Some(m) = self.active(&path) {
                if same(&m.original_target, exe) && m.edition != self.edition { status.other_edition = true; }
                if m.state != State::Reconnect || m.edition != self.edition || m.card_id != card { continue; }
            }
            // Require a local LinkInfo target as well as a matching shell path. Skip advertised and project links.
            let Some(target) = crate::installed::link_target(&path) else { continue };
            if !same(&target, exe) { continue; }
            if !self.dirs.writable(&path) { status.shared = true; continue; }
            let digest = hash(&path)?;
            let Some(link) = original(&path, exe) else { continue };
            let duplicate = self.duplicate(&path, &args);
            status.duplicate |= duplicate.is_some();
            status.original = true;
            found.push((path, link, digest, duplicate));
        }
        if action == Action::Inspect { return Ok(status); }
        if status.other_edition { return Err(OWNED.into()); }
        if status.changed { return Err(CHANGED.into()); }
        if action == Action::Create {
            if status.original || status.managed { return Err("Список ярлыков изменился. Открой карточку заново.".into()); }
            let path = self.dirs.desktop.join(super::file_name(name));
            if path.try_exists().map_err(e)? { return Err("На рабочем столе уже есть такой ярлык.".into()); }
            self.guard(&path)?;
            for m in status.missing.drain(..) { self.release(m, None)?; }
            let link = Link { target: exe.into(), args: String::new(), icon: exe.into(), index: 0 };
            self.install(&path, &link, card, profile, None)?;
            status.created = true;
            status.managed = true;
            return Ok(status);
        }
        if found.is_empty() || status.duplicate != (action == Action::Migrate) {
            return Err("Список ярлыков изменился. Проверь его ещё раз.".into());
        }
        for m in status.missing.drain(..) { self.release(m, None)?; }
        for (path, link, digest, duplicate) in found {
            if let Some((old, expected)) = &duplicate {
                let mut m = Entry { id: String::new(), original_path: old.clone(), original_sha256: String::new(),
                    managed_sha256: String::new(), original_target: self.launcher.clone(), card_id: card.into(),
                    profile_id: profile.into(), edition: self.edition.clone(), icon_path: link.icon.clone(),
                    icon_index: link.index, state: State::Duplicate, created_at: 0 };
                self.backup(&mut m, State::Duplicate, expected)?;
            }
            self.install(&path, &link, card, profile, Some(&digest))?;
            if let Some((old, expected)) = duplicate {
                if hash(&old)? != expected { return Err(CHANGED.into()); }
                fs::remove_file(old).map_err(e)?;
            }
        }
        status.managed = true;
        status.duplicate = false;
        status.reconnect = false;
        Ok(status)
    }
}

fn original(path: &Path, exe: &Path) -> Option<Link> {
    let link = shell::inspect(path).ok()?;
    (link.args.is_empty() && same(&link.target, exe)).then_some(link)
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action { Inspect, Replace, Migrate, Create }

pub fn manage(exe: &Path, card: &str, profile: &str, name: &str, action: Action) -> R<Status> {
    Store::current()?.scan(exe, card, profile, name, action)
}

pub fn revert(card: Option<&str>) -> R<()> { Store::current()?.revert(card) }

pub fn startup() -> R<bool> {
    let mut store = Store::current()?;
    Ok(store.reconcile(None)?.reconnect)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, Store, Link, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let dirs = Folders { desktop: base.join("OneDrive/Desktop"), programs: base.join("Programs"),
            shared: vec![base.join("Public")], root: base.join("Antidex/shortcut-backups/v1") };
        for dir in [&dirs.desktop, &dirs.programs, &dirs.shared[0]] { fs::create_dir_all(dir).unwrap(); }
        let path = dirs.desktop.join("Editor.lnk");
        let target = base.join("Editor.exe");
        let launcher = base.join("Launcher.exe");
        for exe in [&target, &launcher] { fs::write(exe, b"fixture").unwrap(); }
        let store = Store::open(dirs, "user", launcher).unwrap();
        let link = Link { icon: target.clone(), target, args: String::new(), index: 3 };
        shell::write(&path, &link).unwrap();
        (temp, store, link, path)
    }

    fn scan(store: &mut Store, link: &Link, action: Action) -> R<Status> {
        store.scan(&link.target, "editor", "p1", "Editor", action)
    }

    fn reopen(store: Store, edition: &str) -> Store {
        let Store { dirs, launcher, _lock, _com, .. } = store;
        drop((_lock, _com));
        Store::open(dirs, edition, launcher).unwrap()
    }

    fn created_fixture() -> (tempfile::TempDir, Store, Link, PathBuf) {
        let (temp, mut store, link, path) = fixture();
        fs::remove_file(path).unwrap();
        scan(&mut store, &link, Action::Create).unwrap();
        let path = store.dirs.desktop.join(super::super::file_name("Editor"));
        (temp, store, link, path)
    }

    fn swap_fixture() -> (tempfile::TempDir, PathBuf, tempfile::TempPath) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Editor.lnk");
        fs::write(&path, b"before").unwrap();
        let temp = tempfile::NamedTempFile::new_in(dir.path()).unwrap().into_temp_path();
        fs::write(&temp, b"after").unwrap();
        (dir, path, temp)
    }

    #[test]
    fn verified_swap_cleans_up_only_the_displaced_file() {
        let (_dir, path, temp) = swap_fixture();
        let candidate = temp.to_path_buf();
        let mut saved = PathBuf::new();
        replace_checked(&path, temp, &sha(b"before"), &sha(b"after"), |path, temp, backup| {
            saved = backup.to_owned();
            shell::move_noclobber(path, backup)?;
            shell::move_noclobber(temp, path)?;
            fs::write(temp, b"another writer")
        }).unwrap();
        assert_eq!(fs::read(path).unwrap(), b"after");
        assert!(!saved.exists());
        assert_eq!(fs::read(candidate).unwrap(), b"another writer");
    }

    #[test]
    fn replacement_detects_and_preserves_a_last_moment_edit() {
        let (_dir, path, temp) = swap_fixture();
        let mut saved = PathBuf::new();
        let result = replace_checked(&path, temp, &sha(b"before"), &sha(b"after"), |path, temp, backup| {
            assert!(!backup.exists());
            saved = backup.to_owned();
            fs::write(path, b"user edit")?;
            fs::rename(path, backup)?;
            fs::rename(temp, path)
        });
        let err = result.unwrap_err();
        assert!(err.contains(&*saved.to_string_lossy()), "{err}");
        assert_eq!(fs::read(saved).unwrap(), b"user edit");
    }

    #[test]
    fn partial_replacement_restores_only_verified_bytes_without_clobbering() {
        for code in [1176, 1177] {
            let (dir, path, temp) = swap_fixture();
            let result = replace_checked(&path, temp, &sha(b"before"), &sha(b"after"), |path, _, backup| {
                if code == 1176 { fs::remove_file(path)?; } else { fs::rename(path, backup)?; }
                Err(std::io::Error::from_raw_os_error(code))
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&path).unwrap(), b"before");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn ambiguous_failure_keeps_the_live_edit_displaced_file_and_temp() {
        for code in [1176, 1177] {
            let (_dir, path, temp) = swap_fixture();
            let candidate = temp.to_path_buf();
            let mut saved = PathBuf::new();
            let result = replace_checked(&path, temp, &sha(b"before"), &sha(b"after"), |path, _, backup| {
                saved = backup.to_owned();
                fs::rename(path, backup)?;
                if code == 1176 { fs::write(path, b"new live edit")?; }
                else { fs::write(backup, b"last displaced edit")?; }
                Err(std::io::Error::from_raw_os_error(code))
            });
            assert!(result.is_err());
            if code == 1176 {
                assert_eq!(fs::read(&path).unwrap(), b"new live edit");
                assert_eq!(fs::read(saved).unwrap(), b"before");
            } else {
                assert!(!path.exists());
                assert_eq!(fs::read(saved).unwrap(), b"last displaced edit");
            }
            assert_eq!(fs::read(candidate).unwrap(), b"after");
        }
    }

    #[test]
    fn deleted_link_can_be_recreated_or_explicitly_released() {
        let (_temp, mut store, link, path) = created_fixture();
        let id = store.active(&path).unwrap().id.clone();
        fs::remove_file(&path).unwrap();
        let status = scan(&mut store, &link, Action::Inspect).unwrap();
        assert!(!status.changed && !status.managed);
        assert!(store.active(&path).is_some(), "inspection must not release ownership");
        assert!(scan(&mut store, &link, Action::Create).unwrap().created);
        assert!(store.list.iter().any(|m| m.id == id && m.state == State::Restored));
        assert_ne!(store.active(&path).unwrap().id, id);
        fs::remove_file(&path).unwrap();
        store.revert(Some("editor")).unwrap();
        assert!(reopen(store, "admin").guard(&path).is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn reconnect_is_released_only_while_the_updated_link_is_verified() {
        let (_temp, mut store, mut link, path) = created_fixture();
        shell::write(&path, &link).unwrap();
        assert!(store.reconcile(None).unwrap().reconnect);
        let updated = fs::read(&path).unwrap();
        let mut next = store.active(&path).unwrap().clone();
        link.args = "--custom".into();
        shell::write(&path, &link).unwrap();
        let edited = fs::read(&path).unwrap();
        assert!(store.revert(Some("editor")).is_err());
        assert!(store.active(&path).is_some());
        assert_eq!(fs::read(&path).unwrap(), edited);

        fs::write(&path, &updated).unwrap();
        store.revert(None).unwrap();
        assert!(store.active(&path).is_none());
        let mut admin = reopen(store, "admin");
        next.edition = admin.edition.clone();
        admin.backup(&mut next, State::Prepared, &sha(&updated)).unwrap();
        assert_eq!(admin.active(&path).unwrap().edition, "admin");
        assert_eq!(fs::read(path).unwrap(), updated);
    }

    #[test]
    fn unreadable_link_is_not_released_or_recreated() {
        let (_temp, mut store, link, path) = created_fixture();
        let _locked = fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert!(scan(&mut store, &link, Action::Inspect).unwrap().changed);
        assert!(scan(&mut store, &link, Action::Create).is_err());
        assert!(store.revert(Some("editor")).is_err());
        assert!(store.revert(None).is_err());
        assert_eq!(reopen(store, "admin").guard(&path).unwrap_err(), OWNED);
    }

    #[test]
    fn full_manifest_archives_superseded_generations_and_reopens_with_one_owner() {
        let (_temp, mut store, _link, path) = created_fixture();
        let mut current = store.list[0].clone();
        let archive = store.dir(&current).unwrap().join("metadata.json");
        let size = serde_json::to_vec(&current).unwrap().len() + 1;
        let released = path.with_file_name("Old.lnk");
        let other = path.with_file_name("Other.lnk");
        for (name, state) in [(&released, State::Managed), (&released, State::Restored),
            (&other, State::Managed), (&other, State::Duplicate)] {
            let mut record = current.clone();
            record.id = Uuid::new_v4().to_string();
            record.original_path = name.clone();
            record.edition = "admin".into();
            record.state = state;
            store.list.push(record);
        }
        let remaining = MAX_MANIFEST_BYTES as usize - serde_json::to_vec(&store.list).unwrap().len();
        for _ in 0..remaining / size {
            let mut older = current.clone();
            older.id = Uuid::new_v4().to_string();
            store.list.push(older);
        }
        store.commit(current.clone()).unwrap();
        let manifest = store.dirs.root.join("manifest.json");
        let len = fs::metadata(&manifest).unwrap().len();
        assert!(len <= MAX_MANIFEST_BYTES && len + size as u64 > MAX_MANIFEST_BYTES);

        let mut store = reopen(store, "user");
        store.backup(&mut current, State::Created, "").unwrap();
        let store = reopen(store, "admin");
        assert_eq!(store.list.len(), 2);
        assert!(store.active(&released).is_none());
        assert_eq!(store.active(&other).unwrap().edition, "admin");
        assert_eq!(store.active(&path).unwrap().id, current.id);
        assert_eq!(store.guard(&path).unwrap_err(), OWNED);
        assert!(archive.is_file());
    }

    #[test]
    fn oversized_active_set_leaves_the_last_manifest_and_owner_intact() {
        let (_temp, mut store, _link, path) = created_fixture();
        let manifest = store.dirs.root.join("manifest.json");
        let previous = fs::read(&manifest).unwrap();
        let mut current = store.active(&path).unwrap().clone();
        current.card_id = "x".repeat(MAX_MANIFEST_BYTES as usize);
        assert!(store.commit(current).is_err());
        assert_eq!(store.active(&path).unwrap().card_id, "editor");
        assert_eq!(fs::read(manifest).unwrap(), previous);
        assert_eq!(reopen(store, "user").active(&path).unwrap().card_id, "editor");
    }

    #[test]
    fn backup_rejects_growth_before_comparing_the_digest() {
        let (_temp, mut store, _link, path) = created_fixture();
        let mut entry = store.active(&path).unwrap().clone();
        let expected = hash(&path).unwrap();
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(MAX_LINK_BYTES + 1).unwrap();

        let err = store.backup(&mut entry, State::Reconnect, &expected).unwrap_err();
        assert!(err.contains("file exceeds size limit"), "{err}");
        assert!(!store.dir(&entry).unwrap().exists(), "failed backup left a generation directory");
        assert_eq!(entries(&store.dirs.root).unwrap().len(), 1);
    }

    #[test]
    fn exact_roundtrip_and_public_links_are_read_only() {
        let (_temp, mut store, link, path) = fixture();
        let original = fs::read(&path).unwrap();
        let public = store.dirs.shared[0].join("Editor.lnk");
        fs::copy(&path, &public).unwrap();
        let menu = store.dirs.programs.join("Nested/Editor.lnk");
        fs::create_dir(menu.parent().unwrap()).unwrap();
        fs::copy(&path, &menu).unwrap();
        assert!(scan(&mut store, &link, Action::Replace).unwrap().shared);
        assert!(store.guard(&public).is_err());
        assert_eq!(fs::read(public).unwrap(), original);
        for p in [&path, &menu] {
            let actual = shell::inspect(p).unwrap();
            assert!(same(&actual.target, &store.launcher));
            assert_eq!(actual.index, 3);
            assert_eq!(actual.args, super::super::arguments("editor", "p1").unwrap());
        }
        store.revert(None).unwrap();
        for p in [path, menu] { assert_eq!(fs::read(p).unwrap(), original); }
    }

    #[test]
    fn corruption_custom_edits_deletion_and_edition_isolation() {
        let (_temp, mut store, link, path) = fixture();
        scan(&mut store, &link, Action::Replace).unwrap();
        let entry = store.active(&path).unwrap().clone();
        let bytes = fs::read(&path).unwrap();
        store.edition = "admin".into();
        assert!(store.restore(entry.clone()).is_err());
        assert!(scan(&mut store, &link, Action::Inspect).unwrap().other_edition);
        store.revert(None).unwrap();
        store.edition = "user".into();
        fs::write(store.dir(&entry).unwrap().join("original.lnk"), b"broken").unwrap();
        assert!(store.revert(Some("editor")).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::write(&path, b"edited").unwrap();
        assert!(store.revert(Some("editor")).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"edited");
        fs::remove_file(&path).unwrap();
        assert!(store.revert(Some("editor")).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn duplicate_migration_checks_arguments_and_preserves_both_files() {
        let (_temp, mut store, link, path) = fixture();
        let old = path.with_file_name("Editor (Antidex).lnk");
        let mut dup = Link { target: store.launcher.clone(), args: "--other".into(), ..link.clone() };
        shell::write(&old, &dup).unwrap();
        assert!(!scan(&mut store, &link, Action::Inspect).unwrap().duplicate);
        assert!(scan(&mut store, &link, Action::Migrate).is_err());
        dup.args = super::super::arguments("editor", "p1").unwrap();
        shell::write(&old, &dup).unwrap();
        let both = [hash(&old).unwrap(), hash(&path).unwrap()];
        assert!(scan(&mut store, &link, Action::Inspect).unwrap().duplicate);
        scan(&mut store, &link, Action::Migrate).unwrap();
        assert!(!old.exists());
        assert_eq!(store.list.len(), 2);
        for (m, digest) in store.list.iter().zip(both) {
            assert_eq!(hash(&store.dir(m).unwrap().join("original.lnk")).unwrap(), digest);
        }
    }

    #[test]
    fn updater_creates_one_new_generation_and_waits_for_confirmation() {
        let (_temp, mut store, mut link, path) = fixture();
        scan(&mut store, &link, Action::Replace).unwrap();
        link.index = 7;
        shell::write(&path, &link).unwrap();
        let updated = fs::read(&path).unwrap();
        for _ in 0..2 {
            assert!(store.reconcile(None).unwrap().reconnect);
            assert_eq!(store.list.len(), 2);
            assert_eq!(fs::read(&path).unwrap(), updated);
        }
        scan(&mut store, &link, Action::Replace).unwrap();
        store.revert(Some("editor")).unwrap();
        assert_eq!(fs::read(path).unwrap(), updated);
    }

    #[test]
    fn managed_cards_tracks_active_and_reverted_shortcuts_and_allows_create_with_shared() {
        let (_temp, mut store, link, path) = fixture();
        // Move the only shortcut to Public/shared, leaving no per-user shortcut.
        let public = store.dirs.shared[0].join("Editor.lnk");
        fs::rename(&path, &public).unwrap();
        let original = fs::read(&public).unwrap();
        assert!(managed_cards_in(&store.dirs.root, "user").is_empty());

        // Creating a personal Antidex shortcut succeeds while keeping the shared shortcut untouched.
        let st = scan(&mut store, &link, Action::Create).unwrap();
        assert!(st.managed && st.created && st.shared);
        assert_eq!(fs::read(&public).unwrap(), original);
        assert!(managed_cards_in(&store.dirs.root, "user").contains("editor"));
        assert!(managed_cards_in(&store.dirs.root, "admin").is_empty());

        // Reverting removes the created shortcut and clears managed_cards.
        store.revert(Some("editor")).unwrap();
        assert!(!managed_cards_in(&store.dirs.root, "user").contains("editor"));
        assert_eq!(fs::read(&public).unwrap(), original);
    }
}

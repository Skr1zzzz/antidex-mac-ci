//! macOS catalogue discovery and one-click proxied installers (apps into `~/Applications`, CLI & autonomous agents
//! into `~/.antidex/tools` / `~/.gemini/bin` / `~/.hermes`). Every byte travels through the profile's relay (fail
//! closed), verified with SHA-256 / SHA-512 and/or Apple `codesign`.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use crate::installs::{MAC_TOOLS, MAC_VENDORS};
use std::path::{Path, PathBuf};

/// Require an exact leaf identity and one consistent Apple Team ID. The
/// resulting requirement is evaluated against the actual signing certificate,
/// so a crafted filename in codesign diagnostics cannot act as a certificate.
pub(crate) fn verify_codesign_authority(stderr: &str, publishers: &[&str]) -> Result<String, String> {
    if publishers.is_empty() {
        return Err("Для приложения не задан доверенный издатель.".into());
    }
    let invalid = "Не удалось подтвердить издателя приложения.";
    let mut authorities = stderr.lines().filter_map(|line| line.strip_prefix("Authority="));
    let identity = authorities.next()
        .and_then(|leaf| leaf.strip_prefix("Developer ID Application: "))
        .ok_or(invalid)?;
    let (name, team) = identity.strip_suffix(')').and_then(|s| s.rsplit_once(" (")).ok_or(invalid)?;
    let mut teams = stderr.lines().filter_map(|line| line.strip_prefix("TeamIdentifier="));
    if name.is_empty() || name.contains(['"', '\\', '(', ')']) || name.chars().any(char::is_control)
        || team.len() != 10 || !team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        || teams.next() != Some(team) || teams.next().is_some()
        || authorities.any(|a| a.starts_with("Developer ID Application:"))
        || !publishers.iter().any(|&expected| expected == name || expected == identity)
    {
        return Err(invalid.into());
    }
    // Require Apple's Developer ID CA and the Developer ID Application leaf OID.
    Ok(format!(
        r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "{team}" and certificate leaf[subject.CN] = "Developer ID Application: {identity}""#
    ))
}

/// Installation destinations and signed identities are a pair. A publisher
/// can sign many unrelated applications, and a bundle can be renamed.
fn app_identities(product: &str) -> &'static [(&'static str, &'static str)] {
    match product {
        "antigravity" => &[("Antigravity.app", "com.google.antigravity")],
        "claude-desktop" => &[("Claude.app", "com.anthropic.claudefordesktop")],
        "vscode" => &[("Visual Studio Code.app", "com.microsoft.VSCode")],
        "cursor" => &[("Cursor.app", "com.todesktop.230313mzl4w4u92")],
        "windsurf" => &[
            ("Windsurf.app", "com.exafunction.windsurf"),
            ("Devin.app", "com.exafunction.windsurf"),
        ],
        "kiro" => &[("Kiro.app", "dev.kiro.desktop")],
        "zed" => &[("Zed.app", "dev.zed.Zed")],
        "t3code" => &[("T3 Code (Beta).app", "com.t3tools.t3code")],
        _ => &[],
    }
}

fn expected_app(product: &str, path: &Path) -> Option<(&'static str, &'static str)> {
    let name = path.file_name()?.to_str()?;
    app_identities(product).iter().copied().find(|&(expected, _)| name == expected)
}

#[cfg(any(target_os = "macos", test))]
fn verify_bundle_id(app: &Path, expected: &str) -> Result<(), String> {
    let invalid = "Идентификатор приложения не соответствует выбранной программе.";
    let contents = app.join("Contents");
    let info = contents.join("Info.plist");
    if ![app, &contents].iter().all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
        || !std::fs::symlink_metadata(&info).is_ok_and(|m| m.is_file() && m.len() <= 4 << 20)
    {
        return Err(invalid.into());
    }
    let plist = plist::Value::from_file(info).map_err(|_| invalid)?;
    let actual = plist.as_dictionary().and_then(|d| d.get("CFBundleIdentifier")).and_then(plist::Value::as_string);
    if actual != Some(expected) {
        return Err(invalid.into());
    }
    Ok(())
}

/// Find only the requested product, at the root or one folder deep.
fn find_app_bundle(dir: &Path, product: &str) -> Option<PathBuf> {
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let is_app = |p: &Path| expected_app(product, p).is_some() && is_dir(p);
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in &entries {
        if is_app(p) {
            return Some(p.clone());
        }
    }
    for p in entries {
        if is_dir(&p) && p.file_name().and_then(|n| n.to_str()) != Some("__MACOSX")
            && !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")) {
            let mut sub: Vec<PathBuf> = std::fs::read_dir(&p).ok().into_iter().flatten().flatten().map(|e| e.path()).collect();
            sub.sort();
            if let Some(found) = sub.into_iter().find(|c| is_app(c)) {
                return Some(found);
            }
        }
    }
    None
}

/// Recursively finds an extracted CLI binary inside an archive staging folder (depth <= 4).
pub(crate) fn find_extracted_binary(dir: &Path, bin: &str) -> Option<PathBuf> {
    fn walk(dir: &Path, bin: &str, depth: usize, prefix_match: bool) -> Option<PathBuf> {
        if depth > 4 || !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            return None;
        }
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).collect();
        entries.sort();
        let mut dirs = Vec::new();
        for p in entries {
            let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if meta.is_dir() && name != "__MACOSX" {
                dirs.push(p);
            } else if meta.is_file() {
                let matches = if prefix_match {
                    name == bin || name.starts_with(&format!("{bin}-"))
                } else {
                    name.eq_ignore_ascii_case(bin)
                };
                if matches {
                    return Some(p);
                }
            }
        }
        dirs.into_iter().find_map(|p| walk(&p, bin, depth + 1, prefix_match))
    }
    walk(dir, bin, 0, false).or_else(|| walk(dir, bin, 0, true))
}

/// One budget per archive, including directories, links and zero-length files.
#[derive(Clone, Copy)]
struct ArchiveBudget {
    entries: usize,
    bytes: u64,
}

const INSTALL_BUDGET: ArchiveBudget = ArchiveBudget { entries: 100_000, bytes: 4 << 30 };

impl ArchiveBudget {
    fn charge(&mut self, size: u64) -> crate::R<()> {
        self.entries = self.entries.checked_sub(1).ok_or("Слишком много файлов в архиве.")?;
        self.bytes = self.bytes.checked_sub(size).ok_or("Слишком большой объём распакованных файлов.")?;
        Ok(())
    }

    fn file(&mut self, mut reader: impl std::io::Read, path: &Path, size: u64) -> crate::R<()> {
        use std::io::Read;
        self.charge(size)?;
        let mut file = std::fs::File::create_new(path).map_err(crate::e)?;
        // Bound the actual write even if the compressed stream lies about its size.
        let written = std::io::copy(&mut reader.by_ref().take(size), &mut file).map_err(crate::e)?;
        if written != size || reader.read(&mut [0]).map_err(crate::e)? != 0 {
            return Err("Размер файла в архиве не совпал с заявленным.".into());
        }
        Ok(())
    }
}

fn member_path(path: &Path, strip_root: bool) -> crate::R<PathBuf> {
    use std::path::Component;
    let mut relative = PathBuf::new();
    let mut strip = strip_root;
    for part in path.components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(_) if strip => strip = false,
            Component::Normal(name) => relative.push(name),
            _ => return Err("Недопустимый путь в архиве.".into()),
        }
    }
    Ok(relative)
}

/// npm and signed Apple frameworks use relative links. Only leading `..`
/// components can safely be resolved before traversing other archive links.
fn internal_link(path: &Path, target: &Path) -> bool {
    use std::path::Component;
    let Some(mut parent) = path.parent() else { return false };
    let mut descending = false;
    for part in target.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(_) => descending = true,
            Component::ParentDir if !descending && parent.extension().is_none_or(|e| !e.eq_ignore_ascii_case("app")) => {
                let Some(next) = parent.parent() else { return false };
                parent = next;
            }
            _ => return false,
        }
    }
    !target.as_os_str().is_empty()
}

/// Read ZIP and gzip-compressed TAR with macOS's system libarchive. Letting
/// ditto/tar unpack first would only detect a full disk after the damage.
#[cfg(target_os = "macos")]
mod archive {
    use super::{internal_link, member_path, ArchiveBudget};
    use crate::{e, R};
    use std::ffi::{c_char, c_int, c_void, CStr, OsStr};
    use std::io::{self, Read};
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt, io::AsRawFd};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    #[link(name = "archive")]
    extern "C" {
        fn archive_read_new() -> *mut c_void;
        fn archive_read_free(reader: *mut c_void) -> c_int;
        fn archive_read_support_filter_gzip(reader: *mut c_void) -> c_int;
        fn archive_read_support_format_tar(reader: *mut c_void) -> c_int;
        fn archive_read_support_format_zip_seekable(reader: *mut c_void) -> c_int;
        fn archive_read_open_fd(reader: *mut c_void, fd: c_int, block_size: usize) -> c_int;
        fn archive_read_next_header(reader: *mut c_void, entry: *mut *mut c_void) -> c_int;
        fn archive_read_data(reader: *mut c_void, buf: *mut c_void, len: usize) -> isize;
        fn archive_entry_pathname(entry: *mut c_void) -> *const c_char;
        fn archive_entry_hardlink(entry: *mut c_void) -> *const c_char;
        fn archive_entry_symlink(entry: *mut c_void) -> *const c_char;
        fn archive_entry_mode(entry: *mut c_void) -> libc::mode_t;
        fn archive_entry_size(entry: *mut c_void) -> i64;
    }

    const INVALID: &str = "Не удалось безопасно распаковать архив.";

    struct Reader {
        raw: *mut c_void,
        deadline: Instant,
    }

    impl Drop for Reader {
        fn drop(&mut self) {
            // SAFETY: this is the unique owner returned by archive_read_new.
            unsafe { archive_read_free(self.raw); }
        }
    }

    impl Read for Reader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "Распаковка заняла слишком много времени."));
            }
            // SAFETY: the reader is open, and libarchive writes at most buf.len() bytes.
            let n = unsafe { archive_read_data(self.raw, buf.as_mut_ptr().cast(), buf.len()) };
            usize::try_from(n).map_err(|_| io::Error::other(INVALID))
        }
    }

    // SAFETY: the caller passes a string from the current libarchive header.
    unsafe fn path_of(ptr: *const c_char) -> R<PathBuf> {
        if ptr.is_null() { return Err(INVALID.into()); }
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        if bytes.is_empty() || bytes.len() >= libc::PATH_MAX as usize { return Err(INVALID.into()); }
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }

    /// Also charge implicit directories, e.g. thousands of deep, unrelated paths.
    fn parents(root: &Path, relative: &Path, budget: &mut ArchiveBudget) -> R<()> {
        let mut dir = root.to_path_buf();
        for part in relative.components() {
            dir.push(part);
            match std::fs::symlink_metadata(&dir) {
                Ok(m) if m.is_dir() => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    budget.charge(0)?;
                    std::fs::create_dir(&dir).map_err(e)?;
                }
                _ => return Err(INVALID.into()),
            }
        }
        Ok(())
    }

    #[derive(PartialEq, Eq, Clone, Copy)]
    pub(super) enum Payload { App, Node, Cli }

    pub(super) fn extract(archive: &Path, root: &Path, kind: Payload, mut budget: ArchiveBudget) -> R<()> {
        let file = std::fs::File::open(archive).map_err(e)?;
        let timeout = match kind { Payload::App => 300, Payload::Node => 180, Payload::Cli => 120 };
        // SAFETY: the file outlives the reader. Each borrowed header and its
        // strings are consumed before reading data or advancing to the next one.
        let raw = unsafe { archive_read_new() };
        if raw.is_null() { return Err(INVALID.into()); }
        let mut reader = Reader { raw, deadline: Instant::now() + Duration::from_secs(timeout) };
        let opened = unsafe {
            archive_read_support_filter_gzip(raw) == 0 && archive_read_support_format_tar(raw) == 0
                && archive_read_support_format_zip_seekable(raw) == 0
                && archive_read_open_fd(raw, file.as_raw_fd(), 64 << 10) == 0
        };
        if !opened { return Err(INVALID.into()); }
        let mut links = Vec::new();
        loop {
            if Instant::now() >= reader.deadline { return Err("Распаковка заняла слишком много времени.".into()); }
            let mut entry = std::ptr::null_mut();
            let (name, mode, size, link) = unsafe {
                match archive_read_next_header(raw, &mut entry) {
                    1 => break, // ARCHIVE_EOF
                    0 if !entry.is_null() && archive_entry_hardlink(entry).is_null() => {}
                    _ => return Err(INVALID.into()),
                }
                let link = archive_entry_symlink(entry);
                (path_of(archive_entry_pathname(entry))?, archive_entry_mode(entry),
                 u64::try_from(archive_entry_size(entry)).map_err(|_| INVALID)?,
                 if link.is_null() { None } else { Some(path_of(link)?) })
            };
            let relative = member_path(&name, kind == Payload::Node)?;
            if relative.as_os_str().is_empty() {
                if mode & libc::S_IFMT != libc::S_IFDIR { return Err(INVALID.into()); }
                budget.charge(0)?;
                continue;
            }
            parents(root, relative.parent().ok_or(INVALID)?, &mut budget)?;
            let dest = root.join(&relative);
            match (mode & libc::S_IFMT, link) {
                (libc::S_IFDIR, None) => {
                    budget.charge(0)?;
                    std::fs::create_dir_all(dest).map_err(e)?;
                }
                (libc::S_IFREG, None) => {
                    budget.file(&mut reader, &dest, size)?;
                    let permissions = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
                    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(permissions)).map_err(e)?;
                }
                (libc::S_IFLNK, Some(target)) if kind != Payload::Cli && internal_link(&relative, &target) => {
                    budget.charge(target.as_os_str().len() as u64)?;
                    links.push((target, dest));
                }
                _ => return Err(INVALID.into()),
            }
        }
        // No subsequent archive member can ever write through a link.
        for (target, dest) in links {
            std::os::unix::fs::symlink(target, dest).map_err(e)?;
        }
        Ok(())
    }
}

const BACKUP_OWNER_MARKER: &str = ".antidex-backup-owner";
const BACKUP_PAYLOAD: &str = "payload";

/// Staging root for macOS `.app` bundles being extracted and verified before publishing into
/// `~/Applications`. Kept outside `~/Applications` so app discovery never sees unverified copies.
pub(crate) fn app_staging_root(home: &Path) -> PathBuf {
    home.join(".antidex").join("staging")
}

fn backup_marker_body(target_name: &str) -> String {
    format!("antidex-bundle-backup-v1\ntarget={target_name}\n")
}

fn backup_container_prefix(target_name: &str) -> String {
    format!(".antidex-bak-{target_name}-")
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
}

fn is_owned_backup(container: &Path, target_name: &str) -> bool {
    if !is_real_dir(container) {
        return false;
    }
    let marker = container.join(BACKUP_OWNER_MARKER);
    let marker_ok = std::fs::symlink_metadata(&marker)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
        && std::fs::read_to_string(&marker).ok().as_deref() == Some(backup_marker_body(target_name).as_str());
    marker_ok && std::fs::symlink_metadata(container.join(BACKUP_PAYLOAD)).is_ok()
}

/// Atomically swaps `fresh` into `target` using a unique Antidex-owned backup container with an
/// ownership marker. Refuses the operation without deleting anything if an unverified/foreign
/// backup directory exists at `old` or under Antidex's backup prefix.
pub(crate) fn swap_app_bundle(fresh: &Path, target: &Path, old: &Path) -> Result<(), String> {
    let parent = target.parent().ok_or("Не найден родительский каталог для приложения.")?;
    let target_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or("Некорректное имя целевого каталога приложения.")?;

    // Collect any existing backup candidates: legacy `old` path plus unique `.antidex-bak-<name>-*`.
    let mut existing_backups = Vec::new();
    if std::fs::symlink_metadata(old).is_ok() {
        existing_backups.push(old.to_path_buf());
    }
    let prefix = backup_container_prefix(target_name);
    if let Ok(entries) = std::fs::read_dir(parent) {
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p != old
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(&prefix))
            })
            .collect();
        found.sort();
        existing_backups.extend(found);
    }

    // Refuse immediately if any pre-existing backup lacks a valid Antidex ownership marker.
    for candidate in &existing_backups {
        if !is_owned_backup(candidate, target_name) {
            return Err(format!(
                "Найден непроверенный резервный каталог {} — замена отменена, чтобы не удалить чужие данные.",
                candidate.display()
            ));
        }
    }

    // Recover the first verified Antidex backup if a previous interrupted swap left `target` missing,
    // and clean up verified stale Antidex backup containers.
    for candidate in existing_backups {
        if !target.exists() {
            std::fs::rename(candidate.join(BACKUP_PAYLOAD), target)
                .map_err(|err| format!("Не удалось восстановить предыдущую копию приложения: {err}"))?;
        }
        std::fs::remove_dir_all(&candidate)
            .map_err(|err| format!("Не удалось очистить старую резервную копию: {err}"))?;
    }

    let had = target.exists();
    let backup_container = if had {
        let container = tempfile::Builder::new()
            .prefix(&prefix)
            .tempdir_in(parent)
            .map_err(|err| format!("Не удалось создать резервный каталог: {err}"))?
            .keep();
        let marker = container.join(BACKUP_OWNER_MARKER);
        if let Err(err) = std::fs::write(&marker, backup_marker_body(target_name)) {
            let _ = std::fs::remove_dir_all(&container);
            let _ = std::fs::remove_dir_all(fresh);
            return Err(format!("Не удалось записать маркер резервной копии: {err}"));
        }
        let payload = container.join(BACKUP_PAYLOAD);
        if let Err(err) = std::fs::rename(target, &payload) {
            let _ = std::fs::remove_dir_all(&container);
            let _ = std::fs::remove_dir_all(fresh);
            return Err(format!("Старая версия занята, закрой приложение и повтори: {err}"));
        }
        Some(container)
    } else {
        None
    };

    if let Err(err) = std::fs::rename(fresh, target) {
        let _ = std::fs::remove_dir_all(fresh);
        if let Some(container) = backup_container {
            if let Err(restore_err) = std::fs::rename(container.join(BACKUP_PAYLOAD), target) {
                return Err(format!(
                    "Не удалось заменить приложение ({err}); предыдущая версия сохранена в {}: {restore_err}",
                    container.display()
                ));
            }
            let _ = std::fs::remove_dir_all(&container);
        }
        return Err(format!("Не удалось перенести приложение: {err}"));
    }

    if let Some(container) = backup_container {
        let _ = std::fs::remove_dir_all(&container);
    }
    Ok(())
}

/// All catalogue entries not yet installed on this Mac, grouped into `app`, `autonomous`, and `agent`.
pub(crate) fn mac_catalog_entries(installed_ids: &[String]) -> Vec<serde_json::Value> {
    let has_any = |ids: &[&str]| ids.iter().any(|want| installed_ids.iter().any(|got| got == want));
    let mut out = Vec::new();
    if !has_any(&["code-antigravity"]) {
        out.push(serde_json::json!({ "id": "antigravity", "name": "Antigravity", "kind": "app" }));
    }
    if !has_any(&["code-claude"]) {
        out.push(serde_json::json!({ "id": "claude-desktop", "name": "Claude Desktop", "kind": "app" }));
    }
    for v in MAC_VENDORS {
        if !has_any(v.installed_ids) {
            out.push(serde_json::json!({ "id": v.id, "name": v.name, "kind": "app" }));
        }
    }
    // Autonomous agents: OpenCode, Hermes, OpenClaw
    if !has_any(&["agent-opencode", "code-opencode"]) {
        out.push(serde_json::json!({ "id": "opencode-cli", "name": "OpenCode", "kind": "autonomous" }));
    }
    if !has_any(&["agent-hermes"]) {
        out.push(serde_json::json!({ "id": "hermes", "name": "Hermes Agent", "kind": "autonomous" }));
    }
    if !has_any(&["agent-openclaw", "code-openclaw"]) {
        out.push(serde_json::json!({ "id": "openclaw", "name": "OpenClaw", "kind": "autonomous" }));
    }
    // Console CLI agents
    if !has_any(&["agent-codex"]) {
        out.push(serde_json::json!({ "id": "codex", "name": "Codex CLI", "kind": "agent" }));
    }
    if !has_any(&["agent-agy"]) {
        out.push(serde_json::json!({ "id": "agy", "name": "Antigravity CLI", "kind": "agent" }));
    }
    for t in MAC_TOOLS {
        if matches!(t.id, "opencode-cli" | "openclaw") {
            continue;
        }
        if !has_any(&[t.agent_id]) {
            out.push(serde_json::json!({ "id": t.id, "name": t.name, "kind": "agent" }));
        }
    }
    out
}

#[cfg(target_os = "macos")]
mod imp {
    use super::archive::{extract, Payload};
    use super::{app_staging_root, expected_app, find_app_bundle, find_extracted_binary, swap_app_bundle,
                verify_bundle_id, verify_codesign_authority, INSTALL_BUDGET};
    use crate::installs::{
        self, MacArchive, MacSource, MacTool, MacToolKind, Progress, Step,
    };
    use crate::{downloads, e, get, process, program_exit, App, R};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;
    use tauri::Emitter;

    /// Serializes shared portable Node.js provisioning and global npm package installs across concurrent requests.
    static NODE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn unique_archive(root: &Path, program: &str, ext: &str) -> R<PathBuf> {
        let dir = root.join("installs");
        std::fs::create_dir_all(&dir).map_err(e)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok(dir.join(format!("{program}-{}-{nanos}.{ext}", std::process::id())))
    }

    fn home_dir() -> R<PathBuf> {
        crate::claude_cli::home_dir()
            .filter(|h| h.is_absolute())
            .ok_or_else(|| "не нашёл домашнюю папку".to_string())
    }

    fn fmt_bytes(done: u64, total: u64) -> String {
        if total > 0 {
            format!("{} из {} МБ", done >> 20, total >> 20)
        } else {
            format!("{} МБ", done >> 20)
        }
    }

    fn run_ok(cmd: &mut Command, timeout_secs: u64, what: &str) -> R<std::process::Output> {
        let out = process::output_within(cmd, Duration::from_secs(timeout_secs)).map_err(e)?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let msg = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("ошибка");
            return Err(format!("{what}: {msg}"));
        }
        Ok(out)
    }

    fn install_app_bundle(archive: &Path, kind: MacArchive, product: &str, publishers: &[&str], home: &Path) -> R<String> {
        let stage = tempfile::Builder::new().prefix("antidex-mac-app-").tempdir().map_err(e)?;
        let extracted = stage.path().join("extracted");
        std::fs::create_dir_all(&extracted).map_err(e)?;

        let src_app = match kind {
            MacArchive::Zip => {
                extract(archive, &extracted, Payload::App, INSTALL_BUDGET)?;
                find_app_bundle(&extracted, product).ok_or("В архиве нет выбранного приложения.")?
            }
            MacArchive::Dmg => {
                let mnt = stage.path().join("mnt");
                std::fs::create_dir_all(&mnt).map_err(e)?;
                let mut attach = Command::new("/usr/bin/hdiutil");
                attach.args(["attach", "-nobrowse", "-readonly", "-mountpoint"]).arg(&mnt).arg(archive);
                run_ok(&mut attach, 180, "Не удалось смонтировать DMG")?;
                struct Detach(PathBuf);
                impl Drop for Detach {
                    fn drop(&mut self) {
                        let _ = Command::new("/usr/bin/hdiutil").args(["detach", "-force"]).arg(&self.0).output();
                    }
                }
                let _detach = Detach(mnt.clone());
                let mounted_app = find_app_bundle(&mnt, product).ok_or("В образе DMG нет выбранного приложения.")?;
                let (app_name, bundle_id) = expected_app(product, &mounted_app).ok_or("Неизвестное приложение.")?;
                verify_bundle_id(&mounted_app, bundle_id)?;
                let copied = extracted.join(app_name);
                let mut cp = Command::new("/usr/bin/ditto");
                cp.arg(&mounted_app).arg(&copied);
                run_ok(&mut cp, 300, "Не удалось скопировать приложение из DMG")?;
                copied
            }
        };

        let apps_dir = home.join("Applications");
        std::fs::create_dir_all(&apps_dir).map_err(e)?;
        let staging_root = app_staging_root(home);
        std::fs::create_dir_all(&staging_root).map_err(e)?;
        let (app_name, bundle_id) = expected_app(product, &src_app).ok_or("Неизвестное приложение.")?;
        let target = apps_dir.join(app_name);
        // Keep the staging copy outside ~/Applications until every codesign verification succeeds.
        let fresh_stage = tempfile::Builder::new().prefix("app-new-").tempdir_in(&staging_root).map_err(e)?;
        let fresh = fresh_stage.path().join(app_name);
        let old = apps_dir.join(format!(".{app_name}.old"));
        let mut copy_final = Command::new("/usr/bin/ditto");
        copy_final.arg(&src_app).arg(&fresh);
        run_ok(&mut copy_final, 300, "Не удалось подготовить копию приложения для проверки")?;

        // Check the exact copy we will publish, including nested code. Apply
        // the publisher requirement to the outer bundle on every architecture.
        verify_bundle_id(&fresh, bundle_id)?;
        let mut verify = Command::new("/usr/bin/codesign");
        verify.args(["--verify", "--deep", "--strict", "--all-architectures"]).arg(&fresh);
        run_ok(&mut verify, 180, "Подпись приложения не прошла проверку")?;
        let mut info = Command::new("/usr/bin/codesign");
        info.args(["--display", "--verbose=4"]).arg(&fresh);
        let out = run_ok(&mut info, 60, "Не удалось прочитать подпись приложения")?;
        let requirement = verify_codesign_authority(&String::from_utf8_lossy(&out.stderr), publishers)?;
        let mut identity = Command::new("/usr/bin/codesign");
        identity.args(["--verify", "--strict", "--all-architectures"])
            .arg(format!(r#"-R={requirement} and identifier "{bundle_id}""#)).arg(&fresh);
        run_ok(&mut identity, 180, "Не удалось подтвердить сертификат издателя")?;
        let _ = Command::new("/usr/bin/xattr").args(["-dr", "com.apple.quarantine"]).arg(&fresh).output();
        swap_app_bundle(&fresh, &target, &old)?;
        Ok(app_name.trim_end_matches(".app").to_string())
    }

    fn install_cli_archive(archive: &Path, bin: &str, dest: &Path) -> R<()> {
        let stage = tempfile::Builder::new().prefix("antidex-cli-").tempdir().map_err(e)?;
        extract(archive, stage.path(), Payload::Cli, INSTALL_BUDGET)?;
        let src = find_extracted_binary(stage.path(), bin).ok_or("В архиве нет бинарника программы.")?;
        let dir = dest.parent().ok_or("нет папки для бинарника")?;
        std::fs::create_dir_all(dir).map_err(e)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(e)?;
        let mut source = std::fs::File::open(src).map_err(e)?;
        std::io::copy(&mut source, &mut tmp).map_err(e)?;
        tmp.as_file().set_permissions(std::fs::Permissions::from_mode(0o755)).map_err(e)?;
        tmp.persist(dest).map_err(e)?;
        Ok(())
    }

    async fn install_mac_desktop(
        app: &App, handle: &tauri::AppHandle, relay: u16,
        program: &'static str, name: &'static str,
        url: String, digest: downloads::Digest, archive_kind: MacArchive, publishers: &'static [&'static str],
    ) -> R<String> {
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let home = home_dir()?;
        let ext = match archive_kind { MacArchive::Zip => "zip", MacArchive::Dmg => "dmg" };
        let file = unique_archive(&app.root, program, ext)?;
        downloads::fetch(relay, &url, &file, &digest, |done, total| {
            emit(Progress { done, total, ..Progress::new(program, Step::Download, fmt_bytes(done, total)) });
        }).await.map_err(e)?;

        emit(Progress::new(program, Step::Verify, "Проверяю подпись Apple Developer ID"));
        emit(Progress::new(program, Step::Install, "Копирую в ~/Applications"));
        let installed = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || install_app_bundle(&file, archive_kind, program, publishers, &home))
                .await.map_err(e)?
        };
        let _ = std::fs::remove_file(&file);
        let bundle_name = installed?;
        let (setup_text, done_text) = if program == "zed" {
            (
                "Готов · Claude Code в терминале Zed идёт через прокси",
                format!("{bundle_name} установлен в ~/Applications. Claude Code в его встроенном терминале идёт через прокси профиля."),
            )
        } else {
            (
                "Готов к запуску через прокси",
                format!("{bundle_name} ({name}) установлен в ~/Applications. Запускай его из списка программ через прокси."),
            )
        };
        emit(Progress::new(program, Step::Setup, setup_text));
        Ok(done_text)
    }

    /// Caller must hold `NODE_LOCK`.
    async fn ensure_mac_node_locked(app: &App, handle: &tauri::AppHandle, relay: u16, home: &Path, me: &'static str) -> R<PathBuf> {
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let node = installs::mac_node_dir(home);
        if node.join("bin/node").is_file() && node.join("bin/npm").is_file() {
            return Ok(node);
        }
        let index = downloads::text(relay, "https://nodejs.org/dist/index.json", 8 << 20).await.map_err(e)?;
        let (version, tar_name) = installs::node_lts_mac(&index, cfg!(target_arch = "aarch64"))?;
        let sums = downloads::text(relay, &format!("https://nodejs.org/dist/{version}/SHASUMS256.txt"), 1 << 20).await.map_err(e)?;
        let sha = downloads::sum_for(&sums, &tar_name).ok_or("у Node нет контрольной суммы для macOS")?;
        let archive = unique_archive(&app.root, "node-mac", "tar.gz")?;
        emit(Progress::new(me, Step::Download, format!("Сначала Node.js {version} для агентов")));
        downloads::fetch(
            relay, &format!("https://nodejs.org/dist/{version}/{tar_name}"), &archive,
            &downloads::Digest::Sha256(sha),
            |d, t| emit(Progress { done: d, total: t, ..Progress::new(me, Step::Download, format!("Node.js: {}", fmt_bytes(d, t))) }),
        ).await.map_err(e)?;
        emit(Progress::new(me, Step::Verify, format!("Node.js {version}: контрольная сумма совпала")));
        let placed = {
            let (archive, node) = (archive.clone(), node.clone());
            tokio::task::spawn_blocking(move || -> R<()> {
                let parent = node.parent().ok_or("нет папки для Node.js")?;
                std::fs::create_dir_all(parent).map_err(e)?;
                let stage = tempfile::Builder::new().prefix(".node-new-").tempdir_in(parent).map_err(e)?;
                let fresh = stage.path().join("node");
                std::fs::create_dir_all(&fresh).map_err(e)?;
                extract(&archive, &fresh, Payload::Node, INSTALL_BUDGET)?;
                if !fresh.join("bin/node").is_file() || !fresh.join("bin/npm").is_file() {
                    return Err("В архиве Node.js нет node или npm.".into());
                }
                let old = parent.join(".node.old");
                swap_app_bundle(&fresh, &node, &old)
            }).await.map_err(e)?
        };
        let _ = std::fs::remove_file(&archive);
        placed?;
        Ok(node)
    }

    async fn install_mac_tool(app: &App, handle: &tauri::AppHandle, id: &str, tool: &'static MacTool) -> R<String> {
        let me = tool.id;
        let _work = app.start_work()?;
        let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
        let profile = get(app, id)?;
        let home = home_dir()?;
        emit(Progress::new(me, Step::Download, "Ищу последнюю версию"));
        let (relay, _) = program_exit(app, &profile).await?;
        let arm64 = cfg!(target_arch = "aarch64");
        match tool.kind {
            MacToolKind::GithubZip { repo, arm64_prefix, x64_prefix, suffix, bin } => {
                let body = downloads::text(relay, &format!("https://api.github.com/repos/{repo}/releases/latest"), 8 << 20).await.map_err(e)?;
                let prefix = if arm64 { arm64_prefix } else { x64_prefix };
                let (tag, url, sha) = installs::github_asset(&body, repo, prefix, suffix)?;
                let archive = unique_archive(&app.root, me, "zip")?;
                downloads::fetch(relay, &url, &archive, &downloads::Digest::Sha256(sha), |d, t| {
                    emit(Progress { done: d, total: t, ..Progress::new(me, Step::Download, fmt_bytes(d, t)) });
                }).await.map_err(e)?;
                emit(Progress::new(me, Step::Verify, format!("{tag}: контрольная сумма SHA-256 совпала")));
                emit(Progress::new(me, Step::Install, "Распаковываю в ~/.antidex/tools/bin"));
                let dest = installs::mac_tool_path(&home, tool);
                let placed = {
                    let archive = archive.clone();
                    tokio::task::spawn_blocking(move || install_cli_archive(&archive, bin, &dest)).await.map_err(e)?
                };
                let _ = std::fs::remove_file(&archive);
                placed?;
            }
            MacToolKind::GithubTarGz { repo, prefix, arm64_suffix, x64_suffix, bin } => {
                let body = downloads::text(relay, &format!("https://api.github.com/repos/{repo}/releases/latest"), 8 << 20).await.map_err(e)?;
                let suffix = if arm64 { arm64_suffix } else { x64_suffix };
                let (tag, url, sha) = installs::github_asset(&body, repo, prefix, suffix)?;
                let archive = unique_archive(&app.root, me, "tar.gz")?;
                downloads::fetch(relay, &url, &archive, &downloads::Digest::Sha256(sha), |d, t| {
                    emit(Progress { done: d, total: t, ..Progress::new(me, Step::Download, fmt_bytes(d, t)) });
                }).await.map_err(e)?;
                emit(Progress::new(me, Step::Verify, format!("{tag}: контрольная сумма SHA-256 совпала")));
                emit(Progress::new(me, Step::Install, "Распаковываю в ~/.antidex/tools/bin"));
                let dest = installs::mac_tool_path(&home, tool);
                let placed = {
                    let archive = archive.clone();
                    tokio::task::spawn_blocking(move || install_cli_archive(&archive, bin, &dest)).await.map_err(e)?
                };
                let _ = std::fs::remove_file(&archive);
                placed?;
            }
            MacToolKind::Npm { package, bin } => {
                let _guard = NODE_LOCK.lock().await;
                let node = ensure_mac_node_locked(app, handle, relay, &home, me).await?;
                emit(Progress::new(me, Step::Install, format!("npm ставит {package} через прокси")));
                let installed = {
                    let (node, home) = (node.clone(), home.clone());
                    let proxy = format!("http://127.0.0.1:{relay}");
                    tokio::task::spawn_blocking(move || -> R<()> {
                        let mut npm = Command::new(node.join("bin/npm"));
                        npm.args(["install", "--global", "--no-fund", "--no-audit", package])
                            .current_dir(&home)
                            .env("HOME", &home)
                            .env("npm_config_prefix", &node)
                            .env("npm_config_proxy", &proxy)
                            .env("npm_config_https_proxy", &proxy)
                            .envs([("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy), ("ALL_PROXY", &proxy)])
                            .env("NO_PROXY", "localhost,127.0.0.1,::1")
                            .env("PATH", format!("{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", node.join("bin").display()));
                        let mut boxed = crate::macos::relay_only(npm, relay);
                        run_ok(&mut boxed, 900, &format!("npm не поставил {package}"))?;
                        Ok(())
                    }).await.map_err(e)?
                };
                installed?;
                let shim = node.join("bin").join(bin);
                if !shim.exists() {
                    return Err(format!("После установки нет команды {bin}"));
                }
            }
        }
        emit(Progress::new(me, Step::Setup, "Готов к запуску в Терминале через прокси"));
        Ok(format!("{} установлен: запускай его из списка программ, он откроется в Терминале через прокси.", tool.name))
    }

    pub(crate) async fn install(app: &App, handle: &tauri::AppHandle, id: &str, program: &str) -> R<String> {
        let arm64 = cfg!(target_arch = "aarch64");
        if program == "antigravity" {
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            emit(Progress::new("antigravity", Step::Download, "Ищу последнюю версию"));
            let (relay, _) = program_exit(app, &profile).await?;
            let page = downloads::text(relay, installs::ANTIGRAVITY_PAGE, 4 << 20).await.map_err(e)?;
            let url = installs::antigravity_mac_installer(&page, arm64)
                .ok_or("На странице Antigravity не нашёл установщик для macOS")?;
            return install_mac_desktop(
                app, handle, relay, "antigravity", "Antigravity", url,
                downloads::Digest::Signed, MacArchive::Dmg, &["Google LLC (EQHXZ8M8AV)"],
            ).await;
        }
        if program == "claude-desktop" {
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            emit(Progress::new("claude-desktop", Step::Download, "Ищу последнюю версию Claude"));
            let (relay, _) = program_exit(app, &profile).await?;
            let body = downloads::text(relay, installs::CLAUDE_MAC_RELEASES, 1 << 20).await.map_err(e)?;
            let url = installs::json_link(&body, "/releases/0/updateTo/url", installs::CLAUDE_MAC_ALLOW)?;
            return install_mac_desktop(
                app, handle, relay, "claude-desktop", "Claude Desktop", url,
                downloads::Digest::Signed, MacArchive::Zip, &[installs::ANTHROPIC],
            ).await;
        }
        if let Some(vendor) = installs::mac_vendor(program) {
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            emit(Progress::new(vendor.id, Step::Download, format!("Запрашиваю {} через прокси", vendor.name)));
            let (relay, _) = program_exit(app, &profile).await?;
            let (url, digest) = match vendor.source {
                MacSource::Direct { arm64: a, x64: x } => {
                    ((if arm64 { a } else { x }).to_string(), downloads::Digest::Signed)
                }
                MacSource::Json { arm64: a, x64: x, pointer, allow } => {
                    let body = downloads::text(relay, if arm64 { a } else { x }, 1 << 20).await.map_err(e)?;
                    (installs::json_link(&body, pointer, allow)?, downloads::Digest::Signed)
                }
                MacSource::Github { repo, prefix, arm64_suffix, x64_suffix } => {
                    let body = downloads::text(relay, &format!("https://api.github.com/repos/{repo}/releases/latest"), 8 << 20).await.map_err(e)?;
                    let (_, link, sha) = installs::github_asset(&body, repo, prefix, if arm64 { arm64_suffix } else { x64_suffix })?;
                    (link, downloads::Digest::Sha256(sha))
                }
            };
            return install_mac_desktop(
                app, handle, relay, vendor.id, vendor.name, url, digest, vendor.archive, vendor.publishers,
            ).await;
        }
        if program == "agy" {
            const ME: &str = "agy";
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            let home = home_dir()?;
            emit(Progress::new(ME, Step::Download, "Ищу последнюю версию"));
            let (relay, _) = program_exit(app, &profile).await?;
            let manifest_url = if arm64 { installs::AGY_MANIFEST_MAC_ARM64 } else { installs::AGY_MANIFEST_MAC_X64 };
            let manifest = downloads::text(relay, manifest_url, 64 << 10).await.map_err(e)?;
            let (version, url, sha) = installs::agy_release(&manifest)?;
            let archive = unique_archive(&app.root, "agy-mac", "tar.gz")?;
            downloads::fetch_from_hosts(relay, &url, &archive, &downloads::Digest::Sha512(sha), installs::AGY_ALLOWED_HOSTS, |d, t| {
                emit(Progress { done: d, total: t, ..Progress::new(ME, Step::Download, fmt_bytes(d, t)) });
            }).await.map_err(e)?;
            emit(Progress::new(ME, Step::Verify, format!("Версия {version}: контрольная сумма SHA-512 совпала")));
            emit(Progress::new(ME, Step::Install, "Кладу agy в ~/.gemini/bin"));
            let dest = home.join(".gemini/bin/agy");
            let placed = {
                let archive = archive.clone();
                tokio::task::spawn_blocking(move || install_cli_archive(&archive, "agy", &dest)).await.map_err(e)?
            };
            let _ = std::fs::remove_file(&archive);
            placed?;
            emit(Progress::new(ME, Step::Setup, "Готов к запуску в Терминале через прокси"));
            return Ok("Antigravity CLI (agy) установлен: запускай его из списка программ, он откроется в Терминале через прокси.".into());
        }
        if program == "codex" {
            const ME: &str = "codex";
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            let home = home_dir()?;
            emit(Progress::new(ME, Step::Download, "Ищу последний выпуск OpenAI"));
            let (relay, _) = program_exit(app, &profile).await?;
            let releases = downloads::text(relay, installs::CODEX_RELEASES, 8 << 20).await.map_err(e)?;
            let (tag, url, sha) = installs::codex_mac_release(&releases, arm64)?;
            let archive = unique_archive(&app.root, "codex-mac", "tar.gz")?;
            downloads::fetch(relay, &url, &archive, &downloads::Digest::Sha256(sha), |d, t| {
                emit(Progress { done: d, total: t, ..Progress::new(ME, Step::Download, fmt_bytes(d, t)) });
            }).await.map_err(e)?;
            emit(Progress::new(ME, Step::Verify, format!("{tag}: контрольная сумма SHA-256 совпала")));
            emit(Progress::new(ME, Step::Install, "Кладу codex в ~/.antidex/tools/bin"));
            let dest = installs::mac_tools_dir(&home).join("bin/codex");
            let placed = {
                let archive = archive.clone();
                tokio::task::spawn_blocking(move || install_cli_archive(&archive, "codex", &dest)).await.map_err(e)?
            };
            let _ = std::fs::remove_file(&archive);
            placed?;
            emit(Progress::new(ME, Step::Setup, "Готов к запуску в Терминале через прокси"));
            return Ok("Codex CLI установлен: запускай его из списка программ, он откроется в Терминале через прокси.".into());
        }
        if program == "hermes" {
            const ME: &str = "hermes";
            let _work = app.start_work()?;
            let emit = |p: Progress| { let _ = handle.emit("install-step", &p); };
            let profile = get(app, id)?;
            let home = home_dir()?;
            emit(Progress::new(ME, Step::Download, "Скачиваю установщик Hermes Agent через прокси"));
            let (relay, exit) = program_exit(app, &profile).await?;
            let script_path = unique_archive(&app.root, "hermes-install", "sh")?;
            downloads::fetch(
                relay,
                installs::HERMES_INSTALL_SH,
                &script_path,
                &downloads::Digest::Sha256(installs::HERMES_INSTALL_SH_SHA256.to_string()),
                |d, t| emit(Progress { done: d, total: t, ..Progress::new(ME, Step::Download, fmt_bytes(d, t)) }),
            ).await.map_err(e)?;
            emit(Progress::new(ME, Step::Verify, "Контрольная сумма SHA-256 скрипта Hermes совпала"));
            emit(Progress::new(ME, Step::Install, "Устанавливаю Hermes Agent (может занять пару минут)"));
            let installed = {
                let (script_path, home) = (script_path.clone(), home.clone());
                let proxy = format!("http://127.0.0.1:{relay}");
                let (lang, region) = crate::geo::locale_of(&exit.country);
                let locale = format!("{lang}_{region}.UTF-8");
                let tz = exit.timezone.clone();
                tokio::task::spawn_blocking(move || -> R<()> {
                    let mut cmd = Command::new("/bin/bash");
                    cmd.arg(&script_path)
                        .args(["--non-interactive", "--skip-browser", "--skip-computer-use", "--no-gateway-service"])
                        .current_dir(&home)
                        .env("HOME", &home)
                        .env("HERMES_HOME", home.join(".hermes"))
                        .env("TZ", &tz)
                        .env("LANG", &locale)
                        .envs([
                            ("HTTPS_PROXY", &proxy), ("HTTP_PROXY", &proxy), ("ALL_PROXY", &proxy),
                            ("https_proxy", &proxy), ("http_proxy", &proxy), ("all_proxy", &proxy),
                        ])
                        .env("NO_PROXY", "localhost,127.0.0.1,::1")
                        .env("PATH", format!("{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", home.join(".local/bin").display()));
                    let mut boxed = crate::macos::relay_only(cmd, relay);
                    run_ok(&mut boxed, 900, "Установка Hermes Agent не завершилась")?;
                    let exists = [
                        home.join(".local/bin/hermes"),
                        home.join(".hermes/bin/hermes"),
                        home.join(".hermes/hermes-agent/.hermes/bin/hermes"),
                    ].iter().any(|p| p.is_file());
                    if !exists {
                        return Err("Установщик завершился, но команда hermes не появилась".into());
                    }
                    Ok(())
                }).await.map_err(e)?
            };
            let _ = std::fs::remove_file(&script_path);
            installed?;
            emit(Progress::new(ME, Step::Setup, "Готов к запуску в Терминале через прокси"));
            return Ok("Hermes Agent установлен: запускай его из списка программ, он откроется в Терминале через прокси.".into());
        }
        if let Some(tool) = installs::mac_tool(program) {
            return install_mac_tool(app, handle, id, tool).await;
        }
        Err(format!("Для «{program}» пока нет автоустановки на macOS"))
    }
}

#[cfg(target_os = "macos")]
pub(crate) use imp::install;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codesign_authority_requires_developer_id_matching_publisher() {
        let ok = "Executable=/Applications/Antigravity.app/Contents/MacOS/Antigravity\n\
                  Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)\n\
                  Authority=Developer ID Certification Authority\n\
                  TeamIdentifier=EQHXZ8M8AV\n";
        let requirement = verify_codesign_authority(ok, &["Google LLC (EQHXZ8M8AV)"]).unwrap();
        assert!(requirement.contains("anchor apple generic"));
        assert!(requirement.contains(r#"certificate leaf[subject.OU] = "EQHXZ8M8AV""#));
        assert!(verify_codesign_authority(ok, &["Google LLC"]).is_ok());
        assert!(verify_codesign_authority(ok, &["Anthropic, PBC"]).is_err());
        assert!(verify_codesign_authority(ok, &["Google"]).is_err());
        assert!(verify_codesign_authority(ok, &["Google LLC (XXXXXXXXXX)"]).is_err());
        assert!(verify_codesign_authority(ok, &[]).is_err());
        for invalid in [
            ok.replace("Google LLC", "Unrelated Google LLC"),
            ok.replace("Google LLC", "Google LLC Subsidiary"),
            ok.replace("TeamIdentifier=EQHXZ8M8AV", "TeamIdentifier=XXXXXXXXXX"),
            ok.replace("TeamIdentifier=EQHXZ8M8AV", ""),
            ok.replace("EQHXZ8M8AV", "not-a-team"),
            ok.replace("Application:", "Installer:"),
            format!("Authority=Developer ID Application: Other (EQHXZ8M8AV)\n{ok}"),
            format!("{ok}TeamIdentifier=EQHXZ8M8AV\n"),
        ] {
            assert!(verify_codesign_authority(&invalid, &["Google LLC"]).is_err());
        }
        assert!(verify_codesign_authority("Signature=adhoc\n", &["Google LLC"]).is_err());
        assert!(verify_codesign_authority("Signature=adhoc\n", &[]).is_err());
        assert!(MAC_VENDORS.iter().all(|v| !v.publishers.is_empty() && v.publishers.iter().all(|p| !p.is_empty())));
        let t3 = crate::installs::mac_vendor("t3code").unwrap();
        assert!(verify_codesign_authority(ok, t3.publishers).is_err());
        assert!(verify_codesign_authority(&ok.replace("Google LLC", "T3 Tools Inc"), t3.publishers).is_ok());
    }

    #[test]
    fn archive_limits_are_cumulative_and_bound_the_actual_write() {
        let stage = tempfile::tempdir().unwrap();
        let file = |name| stage.path().join(name);
        let mut budget = ArchiveBudget { entries: 3, bytes: 5 };
        budget.file(&b"abc"[..], &file("one"), 3).unwrap();
        assert!(budget.file(&b"xyz"[..], &file("two"), 3).is_err());
        assert!(!file("two").exists());
        let mut budget = ArchiveBudget { entries: 2, bytes: 5 };
        budget.charge(0).unwrap();
        budget.file(&b"12345"[..], &file("full"), 5).unwrap();
        assert!(budget.file(std::io::empty(), &file("empty"), 0).is_err());
        assert!(!file("empty").exists());
        let mut budget = ArchiveBudget { entries: 3, bytes: 4 };
        assert!(budget.file(&b"overflow"[..], &file("too-long"), 2).is_err());
        assert_eq!(std::fs::read(file("too-long")).unwrap(), b"ov");
        assert!(budget.file(&b"x"[..], &file("too-short"), 2).is_err());
        assert!(budget.charge(u64::MAX).is_err());
    }

    #[test]
    fn archive_paths_and_relative_links_stay_inside_the_install() {
        assert_eq!(member_path(Path::new("./node-v1/bin/node"), true).unwrap(), Path::new("bin/node"));
        for path in ["../outside", "root/../../outside", "/absolute", "root/../bin/node"] {
            assert!(member_path(Path::new(path), true).is_err(), "{path}");
        }
        let link = |name: &str, target: &str| internal_link(Path::new(name), Path::new(target));
        assert!(link("bin/npm", "../lib/node_modules/npm/bin/npm-cli.js"));
        assert!(link("A.app/Contents/Frameworks/F.framework/Versions/Current", "A"));
        assert!(!link("A.app/Contents/link", "../../unrelated"));
        assert!(!link("bin/npm", "../../outside"));
        assert!(!link("bin/npm", "/tmp/tool"));
        assert!(!link("bin/npm", "alias/../../outside"));
    }

    #[cfg(unix)]
    #[test]
    fn cli_discovery_never_follows_a_symlink_including_the_search_root() {
        use std::os::unix::fs::symlink;
        let stage = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let binary = outside.path().join("codex");
        std::fs::write(&binary, b"x").unwrap();
        symlink(&binary, stage.path().join("codex")).unwrap();
        symlink(&binary, stage.path().join("codex-arm64")).unwrap();
        let nested = stage.path().join("nested");
        symlink(outside.path(), &nested).unwrap();
        assert!(find_extracted_binary(&nested, "codex").is_none());
        assert!(find_extracted_binary(stage.path(), "codex").is_none());
        let real = stage.path().join("codex-macos");
        std::fs::write(&real, b"real").unwrap();
        assert_eq!(find_extracted_binary(stage.path(), "codex"), Some(real));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn real_zip_and_tar_stop_before_exceeding_either_budget() {
        use super::archive::{extract, Payload};
        let source = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            std::fs::write(source.path().join(name), b"123").unwrap();
        }
        for (format, args) in [("zip", &["--format=zip", "-cf"][..]), ("tar.gz", &["-czf"][..])] {
            let archive = source.path().join(format);
            assert!(std::process::Command::new("/usr/bin/tar").current_dir(source.path())
                .args(args).arg(&archive).args(["a", "b"]).env("COPYFILE_DISABLE", "1").status().unwrap().success());
            for (entries, bytes, ok) in [(2, 6, true), (2, 5, false), (1, 6, false)] {
                let stage = tempfile::tempdir().unwrap();
                let result = extract(&archive, stage.path(), Payload::Cli, ArchiveBudget { entries, bytes });
                assert_eq!(result.is_ok(), ok, "{format} {result:?}");
                assert_eq!(std::fs::read(stage.path().join("a")).unwrap(), b"123");
                assert_eq!(stage.path().join("b").exists(), ok);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn archive_symlinks_are_refused_for_cli_and_confined_for_node() {
        use super::archive::{extract, Payload};
        use std::os::unix::fs::symlink;
        let source = tempfile::tempdir().unwrap();
        let root = source.path().join("node-v1");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::fs::write(root.join("lib/npm.js"), b"npm").unwrap();
        let link = root.join("bin/npm");
        let archive = source.path().join("node.tar.gz");
        for (target, ok) in [("../lib/npm.js", true), ("../../outside", false)] {
            symlink(target, &link).unwrap();
            assert!(std::process::Command::new("/usr/bin/tar").current_dir(source.path())
                .arg("-czf").arg(&archive).arg("node-v1").env("COPYFILE_DISABLE", "1").status().unwrap().success());
            let cli = tempfile::tempdir().unwrap();
            assert!(extract(&archive, cli.path(), Payload::Cli, INSTALL_BUDGET).is_err());
            let node = tempfile::tempdir().unwrap();
            let result = extract(&archive, node.path(), Payload::Node, INSTALL_BUDGET);
            assert_eq!(result.is_ok(), ok, "{target} {result:?}");
            if ok {
                assert_eq!(std::fs::read(node.path().join("bin/npm")).unwrap(), b"npm");
            } else {
                assert!(std::fs::symlink_metadata(node.path().join("bin/npm")).is_err());
            }
            std::fs::remove_file(&link).unwrap();
        }
    }

    #[test]
    fn bundle_name_and_identifier_are_pinned_to_the_requested_product() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("A Different Product.app")).unwrap();
        assert!(find_app_bundle(root, "cursor").is_none());
        assert!(find_app_bundle(root, "unknown").is_none());
        let bundle = root.join("Install/Visual Studio Code.app");
        std::fs::create_dir_all(bundle.join("Contents")).unwrap();
        assert_eq!(find_app_bundle(root, "vscode"), Some(bundle.clone()));
        assert!(find_app_bundle(root, "cursor").is_none());
        let (name, id) = expected_app("vscode", &bundle).unwrap();
        assert_eq!((name, id), ("Visual Studio Code.app", "com.microsoft.VSCode"));
        let info = bundle.join("Contents/Info.plist");
        assert!(verify_bundle_id(&bundle, id).is_err());
        for (actual, ok) in [("com.microsoft.Word", false), ("com.microsoft.VSCode.foo", false), (id, true)] {
            let mut plist = plist::Dictionary::new();
            plist.insert("CFBundleIdentifier".into(), plist::Value::String(actual.into()));
            plist::Value::Dictionary(plist).to_file_binary(&info).unwrap();
            assert_eq!(verify_bundle_id(&bundle, id).is_ok(), ok);
        }
        for product in MAC_VENDORS.iter().map(|vendor| vendor.id).chain(["antigravity", "claude-desktop"]) {
            let pins = app_identities(product);
            assert!(!pins.is_empty(), "{product}");
            for (name, id) in pins {
                assert!(name.ends_with(".app") && Path::new(name).components().count() == 1);
                assert!(!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)));
            }
        }
    }

    #[test]
    fn app_bundle_and_binary_extract_finders_work() {
        let dir = tempfile::tempdir().unwrap();
        let macosx = dir.path().join("__MACOSX/Fake.app");
        std::fs::create_dir_all(&macosx).unwrap();
        let app = dir.path().join("Cursor.app");
        std::fs::create_dir_all(&app).unwrap();
        assert_eq!(find_app_bundle(dir.path(), "cursor"), Some(app));

        let cli_dir = tempfile::tempdir().unwrap();
        let nested = cli_dir.path().join("crush_1.0.0_Darwin_arm64");
        std::fs::create_dir_all(&nested).unwrap();
        let bin = nested.join("crush");
        std::fs::write(&bin, b"elf").unwrap();
        assert_eq!(find_extracted_binary(cli_dir.path(), "crush"), Some(bin));

        let codex_dir = tempfile::tempdir().unwrap();
        let cbin = codex_dir.path().join("codex-aarch64-apple-darwin");
        std::fs::write(&cbin, b"macho").unwrap();
        assert_eq!(find_extracted_binary(codex_dir.path(), "codex"), Some(cbin));
    }

    #[test]
    fn mac_catalog_hides_installed_and_groups_autonomous_agents() {
        let full = mac_catalog_entries(&[]);
        let ids: Vec<_> = full.iter().map(|v| (v["id"].as_str().unwrap(), v["kind"].as_str().unwrap())).collect();
        assert!(ids.contains(&("antigravity", "app")));
        assert!(ids.contains(&("claude-desktop", "app")));
        assert!(ids.contains(&("vscode", "app")));
        assert!(ids.contains(&("opencode-cli", "autonomous")));
        assert!(ids.contains(&("hermes", "autonomous")));
        assert!(ids.contains(&("openclaw", "autonomous")));
        assert!(ids.contains(&("codex", "agent")));
        assert!(ids.contains(&("agy", "agent")));

        let partial = mac_catalog_entries(&["code-antigravity".into(), "agent-opencode".into(), "agent-hermes".into()]);
        let pids: Vec<_> = partial.iter().map(|v| v["id"].as_str().unwrap()).collect();
        assert!(!pids.contains(&"antigravity"));
        assert!(!pids.contains(&"opencode-cli"));
        assert!(!pids.contains(&"hermes"));
        assert!(pids.contains(&"openclaw"));
        assert!(pids.contains(&"vscode"));
    }

    #[test]
    fn app_staging_root_lives_outside_applications_discovery_dir() {
        let home = Path::new("/Users/tester");
        let staging = app_staging_root(home);
        let apps = home.join("Applications");
        assert!(!staging.starts_with(&apps));
        assert!(staging.starts_with(home.join(".antidex")));
    }

    #[test]
    fn swap_app_bundle_refuses_foreign_old_and_recovers_owned_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("Cursor.app");
        let old = dir.path().join(".Cursor.app.old");
        let fresh = dir.path().join(".fresh-Cursor.app");

        // Case 1: foreign unowned `.app.old` (missing target) must NEVER be promoted or deleted!
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("foreign"), b"user-data").unwrap();
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join("ver"), b"v2").unwrap();
        assert!(swap_app_bundle(&fresh, &target, &old).is_err());
        assert_eq!(std::fs::read(old.join("foreign")).unwrap(), b"user-data");
        assert!(!target.exists());

        // Case 2: foreign unowned `.app.old` (existing target) must also be refused and preserved!
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("ver"), b"v1").unwrap();
        assert!(swap_app_bundle(&fresh, &target, &old).is_err());
        assert_eq!(std::fs::read(old.join("foreign")).unwrap(), b"user-data");
        assert_eq!(std::fs::read(target.join("ver")).unwrap(), b"v1");
        std::fs::remove_dir_all(&old).unwrap();
        std::fs::remove_dir_all(&target).unwrap();
        std::fs::remove_dir_all(&fresh).unwrap();

        // Case 3: unverified directory matching `.antidex-bak-Cursor.app-*` without marker is also refused!
        let unverified = dir.path().join(".antidex-bak-Cursor.app-foreign");
        std::fs::create_dir_all(&unverified).unwrap();
        std::fs::write(unverified.join("keep"), b"safe").unwrap();
        assert!(swap_app_bundle(&fresh, &target, &old).is_err());
        assert_eq!(std::fs::read(unverified.join("keep")).unwrap(), b"safe");
        std::fs::remove_dir_all(&unverified).unwrap();

        // Case 4: prior interrupted Antidex swap left an OWNED backup container and no `target`;
        // `fresh` missing -> owned backup is recovered into `target` first!
        let owned = dir.path().join(".antidex-bak-Cursor.app-prev");
        std::fs::create_dir_all(owned.join(BACKUP_PAYLOAD)).unwrap();
        std::fs::write(owned.join(BACKUP_OWNER_MARKER), backup_marker_body("Cursor.app")).unwrap();
        std::fs::write(owned.join(BACKUP_PAYLOAD).join("ver"), b"v1").unwrap();
        assert!(swap_app_bundle(&fresh, &target, &old).is_err());
        assert_eq!(std::fs::read(target.join("ver")).unwrap(), b"v1");
        assert!(!owned.exists());

        // Case 5: fresh succeeds -> target gets v2 and unique backup container is cleaned up.
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join("ver"), b"v2").unwrap();
        swap_app_bundle(&fresh, &target, &old).unwrap();
        assert_eq!(std::fs::read(target.join("ver")).unwrap(), b"v2");
        assert!(!old.exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".antidex-bak-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}

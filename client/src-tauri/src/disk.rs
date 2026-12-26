//! What Antidex keeps on disk, and the clean-up of what nothing uses any more: the data of removed features (the
//! built-in chat, Codex, the Git panel, voice input, the editor's project list, the Claude sign-in window), the old
//! wallpapers, other browser versions and what the full admin installer packed besides the team's profiles.
//!
//! Nothing here follows a link: a symbolic link or junction counts as nothing and is removed as itself, never what
//! it points to. Every folder is listed and its entries are removed one by one before the folder itself.

use serde::Serialize;
use std::path::{Path, PathBuf};

/// Internal data of removed features under the app data root, removed by themselves once per version (`startup`).
const OLD_FILES: &[&str] = &["chats.json", "chats.json.tmp", "workspace.path", "trusted-folders.json", "codex-key.json", "codex.key"];
const OLD_DIRS: &[&str] = &["key-chats", "voice"];
/// In every profile folder: the browser profile of the Claude Code sign-in window.
const OLD_PROFILE_DIRS: &[&str] = &["claude-login-browser"];
/// The removed chat's rewind copies: empty ones go by themselves, the others only with `cleanup` (they hold copies
/// of the person's files).
const REVIEW_PREFIX: &str = "chat-review-";
/// Only with `cleanup`: folders that may hold the person's own files (imported wallpapers, the Git panel's undo copies).
const USER_DIRS: &[&str] = &["wallpapers", "git-undo"];
/// The one file of the installer's `admin-extras` folder the app still reads (admin_extras.rs).
const EXTRAS_KEPT: &str = "profiles.json";
/// The version whose start-up clean-up is done.
const DONE: &str = "cleanup.version";

/// Where Antidex lives: the app data root, Tauri's resource folder (the install folder on Windows) and the exe.
pub struct Places<'a> {
    pub root: &'a Path,
    pub resources: Option<&'a Path>,
    pub exe: Option<&'a Path>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Usage {
    /// everything below together
    pub total_mb: u64,
    /// the program and its small files (the exe, settings, the terminal's PowerShell copy, an installer archive that
    /// could not be removed yet)
    pub app_mb: u64,
    /// the current browser version
    pub browser_mb: u64,
    /// the profiles' browser data
    pub profiles_mb: u64,
    /// what `cleanup` removes
    pub leftovers_mb: u64,
}

pub fn mb(bytes: u64) -> u64 {
    (bytes + 512 * 1024) / (1024 * 1024)
}

/// Bytes under `path`; a link is not followed and counts as nothing.
fn size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    std::fs::read_dir(path).map(|entries| entries.flatten().map(|entry| size(&entry.path())).sum()).unwrap_or(0)
}

/// Removes `path`, best effort: a file, a folder (listed, its entries removed one by one, then the folder itself)
/// or a link (only the link). Returns the bytes freed.
fn remove(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    let kind = meta.file_type();
    if kind.is_symlink() {
        remove_link(path, &kind);
        return 0;
    }
    if meta.is_file() {
        return if remove_file(path, &meta) { meta.len() } else { 0 };
    }
    if !meta.is_dir() {
        return 0;
    }
    let entries: Vec<PathBuf> = std::fs::read_dir(path)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    let freed = entries.iter().map(|entry| remove(entry)).sum();
    std::fs::remove_dir(path).ok();
    freed
}

/// A symbolic link or junction: the link itself (a directory link is removed as a directory on Windows).
fn remove_link(path: &Path, kind: &std::fs::FileType) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if kind.is_symlink_dir() {
            std::fs::remove_dir(path).ok();
            return;
        }
    }
    let _ = kind;
    std::fs::remove_file(path).ok();
}

fn remove_file(path: &Path, meta: &std::fs::Metadata) -> bool {
    if std::fs::remove_file(path).is_ok() {
        return true;
    }
    // Windows refuses to delete a read-only file
    #[cfg(windows)]
    if meta.permissions().readonly() {
        let mut writable = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)] // Windows only: clears the read-only attribute
        writable.set_readonly(false);
        return std::fs::set_permissions(path, writable).is_ok() && std::fs::remove_file(path).is_ok();
    }
    let _ = meta;
    false
}

fn plain_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
}

fn is_dir(entry: &std::fs::DirEntry) -> bool {
    entry.file_type().is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
}

fn empty_dir(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// The data of removed features (`all_reviews`: also the rewind copies that are not empty).
fn internal(root: &Path, all_reviews: bool) -> Vec<PathBuf> {
    if !plain_dir(root) {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = OLD_FILES.iter().chain(OLD_DIRS).map(|name| root.join(name)).collect();
    let profiles_dir = root.join("profiles");
    if plain_dir(&profiles_dir) {
        if let Ok(profiles) = std::fs::read_dir(&profiles_dir) {
            for profile in profiles.flatten().filter(is_dir) {
                out.extend(OLD_PROFILE_DIRS.iter().map(|name| profile.path().join(name)));
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten().filter(is_dir) {
            if entry.file_name().to_string_lossy().starts_with(REVIEW_PREFIX) && (all_reviews || empty_dir(&entry.path())) {
                out.push(entry.path());
            }
        }
    }
    out
}

/// Browser versions other than the current one (never the current one's unpack folder or the download folder).
fn old_browsers(root: &Path) -> Vec<PathBuf> {
    let browser = root.join("browser");
    if !plain_dir(&browser) {
        return Vec::new();
    }
    let keep = [browser.join(crate::browser::VERSION), crate::browser::bin_dir(root).with_extension("tmp"), browser.join("download")];
    std::fs::read_dir(&browser)
        .map(|entries| entries.flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir() || kind.is_symlink()))
            .map(|entry| entry.path())
            .filter(|path| !keep.contains(path))
            .collect())
        .unwrap_or_default()
}

/// Everything `cleanup` removes.
fn leftovers(places: &Places) -> Vec<PathBuf> {
    let root = places.root;
    if !plain_dir(root) {
        return Vec::new();
    }
    let mut out = internal(root, true);
    out.extend(USER_DIRS.iter().map(|name| root.join(name)));
    out.extend(old_browsers(root));
    // never inside the signed macOS app (its resource folder): a changed bundle no longer passes its signature check
    if let Some(resources) = places.resources.filter(|_| !cfg!(target_os = "macos")) {
        let extras = resources.join("admin-extras");
        if plain_dir(&extras) {
            if let Ok(entries) = std::fs::read_dir(&extras) {
                out.extend(entries.flatten().filter(|entry| entry.file_name() != EXTRAS_KEPT).map(|entry| entry.path()));
            }
        }
        if crate::browser::exe(root).is_some() {
            out.extend(crate::browser::bundled(resources));
        }
    }
    out.retain(|path| std::fs::symlink_metadata(path).is_ok());
    out
}

/// Once per version, in the background: the internal data of removed features, never the person's files.
/// Returns the bytes freed.
pub fn startup(root: &Path) -> u64 {
    use std::io::Write;

    if !plain_dir(root) {
        return 0;
    }
    let version = env!("CARGO_PKG_VERSION");
    let marker = root.join(DONE);
    if std::fs::symlink_metadata(&marker).is_ok_and(|meta| meta.is_file())
        && std::fs::read_to_string(&marker).is_ok_and(|done| done.trim() == version)
    {
        return 0;
    }
    let freed = internal(root, false).iter().map(|path| remove(path)).sum();
    // Replace the directory entry atomically: even a regular file can be a hard link.
    if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(root) {
        if tmp.write_all(version.as_bytes()).is_ok() {
            tmp.persist(&marker).ok();
        }
    }
    freed
}

pub fn usage(places: &Places) -> Usage {
    let root = places.root;
    let (profiles, browser) = (root.join("profiles"), root.join("browser"));
    let (mut spare, mut in_profiles, mut in_browser) = (0, 0, 0);
    for path in leftovers(places) {
        let bytes = size(&path);
        spare += bytes;
        if path.starts_with(&profiles) {
            in_profiles += bytes;
        } else if path.starts_with(&browser) {
            in_browser += bytes;
        }
    }
    let mut total = size(root);
    let outside = |path: &Path| !path.starts_with(root);
    if let Some(exe) = places.exe.filter(|exe| outside(exe)) {
        total += size(exe);
    }
    if let Some(resources) = places.resources.filter(|resources| outside(resources)) {
        total += size(&resources.join("browser-bundle")) + size(&resources.join("admin-extras"));
    }
    let browser = size(&browser).saturating_sub(in_browser);
    let profiles = size(&profiles).saturating_sub(in_profiles);
    let app = total.saturating_sub(browser + profiles + spare);
    Usage { total_mb: mb(total), app_mb: mb(app), browser_mb: mb(browser), profiles_mb: mb(profiles), leftovers_mb: mb(spare) }
}

/// Removes the leftovers (`usage`), best effort. Returns the bytes freed.
pub fn cleanup(places: &Places) -> u64 {
    if !plain_dir(places.root) {
        return 0;
    }
    let freed = leftovers(places).iter().map(|path| remove(path)).sum();
    if let Some(resources) = places.resources.filter(|_| !cfg!(target_os = "macos")) {
        // the folder held only the removed archive: an empty one goes too
        std::fs::remove_dir(resources.join("browser-bundle")).ok();
    }
    freed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, bytes: usize) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![7u8; bytes]).unwrap();
    }

    const MB: usize = 1024 * 1024;

    /// A browser that `browser::exe` finds in the current version folder.
    fn install_browser(root: &Path, bytes: usize) {
        let exe = if cfg!(windows) { "camoufox.exe" } else if cfg!(target_os = "macos") { "Camoufox.app/Contents/MacOS/camoufox" } else { "camoufox-bin" };
        write(&crate::browser::bin_dir(root).join(exe), bytes);
        assert!(crate::browser::exe(root).is_some());
    }

    #[test]
    fn startup_replaces_a_hard_link_without_overwriting_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let outside = dir.path().join("keep.txt");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(&outside, "keep").unwrap();
        std::fs::hard_link(&outside, root.join(DONE)).unwrap();

        startup(&root);
        assert_eq!(std::fs::read_to_string(outside).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(root.join(DONE)).unwrap(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn startup_does_not_trust_a_symlink_to_the_current_version() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let outside = dir.path().join("keep.txt");
        write(&root.join("chats.json"), 10);
        std::fs::write(&outside, env!("CARGO_PKG_VERSION")).unwrap();
        let marker = root.join(DONE);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &marker).unwrap();
        #[cfg(windows)]
        if let Err(err) = std::os::windows::fs::symlink_file(&outside, &marker) {
            if err.raw_os_error() == Some(1314) {
                return; // Windows requires symlink privileges or Developer Mode.
            }
            panic!("{err}");
        }

        assert_eq!(startup(&root), 10);
        assert!(std::fs::symlink_metadata(marker).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(outside).unwrap(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn startup_removes_the_removed_features_data_once_and_keeps_everything_else() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let kept = ["profiles.json", "ai-binding.json", "gateway.json", "admin-extras.json", "relay-ports.json",
            "profiles/p1/browser/cookies.sqlite", "profiles/p1/relay.port", "terminal/powershell.exe", "duo/duo.ps1",
            "wallpapers/a.jpg", "git-undo/1/meta.json", "chat-review-full/a.txt"];
        let removed = ["chats.json", "chats.json.tmp", "workspace.path", "trusted-folders.json", "codex-key.json", "codex.key",
            "key-chats/chats.json", "voice/models/m.bin", "profiles/p1/claude-login-browser/cookies.sqlite"];
        for path in kept.iter().chain(&removed) {
            write(&root.join(path), 10);
        }
        install_browser(root, 10);
        std::fs::create_dir_all(root.join("chat-review-empty")).unwrap();
        assert_eq!(startup(root), 10 * removed.len() as u64);
        for path in removed {
            assert!(!root.join(path).exists(), "{path}");
        }
        assert!(!root.join("profiles/p1/claude-login-browser").exists() && !root.join("voice").exists());
        assert!(!root.join("chat-review-empty").exists(), "an empty rewind folder goes");
        for path in kept {
            assert!(root.join(path).is_file(), "{path}");
        }
        assert!(crate::browser::exe(root).is_some());
        // once per version: a later start leaves things alone
        write(&root.join("chats.json"), 10);
        assert_eq!(startup(root), 0);
        assert!(root.join("chats.json").exists());
    }

    #[test]
    fn usage_counts_each_part_and_cleanup_frees_only_the_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let (root, resources) = (dir.path().join("data"), dir.path().join("install"));
        install_browser(&root, 3 * MB);
        write(&root.join("browser/100.0-old/camoufox.exe"), 2 * MB);
        write(&root.join("browser/download/part.zip.part"), 0);
        write(&root.join("profiles/p1/browser/cache.bin"), 4 * MB);
        write(&root.join("profiles/p1/claude-login-browser/cache.bin"), MB);
        write(&root.join("wallpapers/a.jpg"), 2 * MB);
        write(&root.join("profiles.json"), 100);
        write(&resources.join("admin-extras/profiles.json"), 100);
        write(&resources.join("admin-extras/wallpapers/b.jpg"), 2 * MB);
        let exe = resources.join("anon-client.exe");
        write(&exe, MB);
        if crate::browser::bundle_archive_name().is_empty() {
            return; // no browser build for this system
        }
        // the installer's archive is a leftover once the browser is installed; on macOS nothing in the signed app is
        // (the archive, 1 MB, and the admin extras, 2 MB, count as the app there)
        let bundle = resources.join("browser-bundle").join(crate::browser::bundle_archive_name());
        write(&bundle, MB);
        let sealed = if cfg!(target_os = "macos") { 3 } else { 0 };
        let places = Places { root: &root, resources: Some(&resources), exe: Some(&exe) };
        assert_eq!(usage(&places), Usage { total_mb: 16, app_mb: 1 + sealed, browser_mb: 3, profiles_mb: 4, leftovers_mb: 8 - sealed });
        assert_eq!(mb(cleanup(&places)), 8 - sealed);
        assert!(crate::browser::exe(&root).is_some(), "the current browser stays");
        assert!(root.join("browser/download").is_dir() && root.join("profiles/p1/browser/cache.bin").is_file());
        assert!(resources.join("admin-extras/profiles.json").is_file() && exe.is_file() && root.join("profiles.json").is_file());
        for gone in ["browser/100.0-old", "profiles/p1/claude-login-browser", "wallpapers"] {
            assert!(!root.join(gone).exists(), "{gone}");
        }
        assert_eq!(resources.join("admin-extras/wallpapers").exists(), cfg!(target_os = "macos"));
        assert_eq!(bundle.exists(), cfg!(target_os = "macos"));
        assert_eq!(resources.join("browser-bundle").exists(), cfg!(target_os = "macos"));
        assert_eq!(usage(&places).leftovers_mb, 0);
    }

    /// A link inside a leftover folder is removed as itself: what it points to stays, and is never counted.
    #[test]
    fn links_are_removed_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (root, outside) = (dir.path().join("data"), dir.path().join("outside"));
        write(&outside.join("keep.txt"), MB);
        write(&root.join("wallpapers/a.jpg"), MB);
        let link = root.join("wallpapers").join("link");
        #[cfg(windows)]
        let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&link).arg(&outside)
            .output().is_ok_and(|out| out.status.success());
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&outside, &link).is_ok();
        if !made {
            return println!("could not make a link here: skipped");
        }
        let places = Places { root: &root, resources: None, exe: None };
        assert_eq!(usage(&places).leftovers_mb, 1, "the link's target is not counted");
        assert_eq!(mb(cleanup(&places)), 1);
        assert!(std::fs::symlink_metadata(&link).is_err() && !root.join("wallpapers").exists());
        assert!(outside.join("keep.txt").is_file(), "the target of the link is untouched");
    }
}

//! Read-only bypass status reporting for the Antidex UI card.
//!
//! Invariants I5, I8, I10: never writes to disk, never leaks absolute paths, labels each
//! install distinctly, and excludes desktop sidecars (`none`) from failure counts.

use std::fs;
use std::path::{Path, PathBuf};

use super::signatures::inspect;
use super::targets::{binary_stem, installs, is_sidecar, same_path};

/// Serialized status snapshot returned to the Antidex UI.
#[derive(serde::Serialize)]
pub struct AgPatchStatus {
    pub(crate) installed: bool,
    pub(crate) state: &'static str,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) items: Vec<AgPatchItem>,
    /// The machine-wide route the app will actually use. A dead one is the failure that reads
    /// as "обход перестал работать": the patched server dials it first and never falls back.
    pub(crate) env: crate::ag_env::EnvState,
}

/// One row in the bypass status card.
#[derive(serde::Serialize)]
pub(crate) struct AgPatchItem {
    pub(crate) name: String,
    /// Which install this file belongs to. Without it two installs made the same file names
    /// appear twice with nothing saying why, which reads as a rendering bug and as a miscount.
    pub(crate) place: String,
    pub(crate) ok: bool,
    /// `ok`, `partial`, `missing`, `none` (a sidecar that never carries the literal) or `unreadable`.
    pub(crate) state: &'static str,
    pub(crate) detail: &'static str,
}

/// A short, stable label for the install a target belongs to: the folder name on Windows, the
/// bundle name on macOS, `CLI` for a tool outside any install.
fn place_label(file: &Path, roots: &[PathBuf]) -> String {
    for root in roots {
        if file.starts_with(root) {
            return root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Antigravity".to_string());
        }
    }
    if file
        .file_name()
        .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().starts_with("agy"))
    {
        return "CLI".to_string();
    }
    "Antigravity".to_string()
}

/// A stale copy must not make an updated original look ready for launch.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_status_locations(system: &Path, home: Option<&Path>, mut found: Vec<PathBuf>) -> Vec<PathBuf> {
    if !found.iter().any(|p| p.is_dir()) {
        let name = "Antigravity.app";
        found.extend(
            std::iter::once(system.join(name))
                .chain(home.map(|h| h.join("Applications").join(name)))
                .chain(home.and_then(|h| crate::gui_apps::staged_bundle_path(h, Path::new(name))))
                .find(|app| app.is_dir()),
        );
    }
    if let Some(home) = home {
        for path in found.iter_mut().filter(|p| p.is_dir()) {
            if let Some(copy) = crate::gui_apps::current_staged_clone(home, path) {
                *path = copy;
            }
        }
    }
    found
}

fn status_locations() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let home = crate::claude_cli::home_dir().filter(|h| h.is_absolute());
    #[cfg(target_os = "macos")]
    {
        let found = home.as_deref().map(crate::claude_route::antigravity_locations).unwrap_or_default();
        paths.extend(mac_status_locations(Path::new("/Applications"), home.as_deref(), found));
    }
    #[cfg(windows)]
    {
        // Every install, not only the located one: the person has one the installer made and one
        // an older setup made, and both have to answer honestly.
        paths.extend(installs());
        let (installed, hints) = crate::connect::installs();
        if let Some((exe, _)) = crate::connect::KNOWN
            .iter()
            .find(|k| k.id == "antigravity")
            .and_then(|k| crate::connect::locate(k, &installed, &hints))
        {
            let exe = PathBuf::from(exe);
            if let Some(dir) = exe.parent() {
                paths.push(dir.to_path_buf());
            }
        }
        paths.extend(crate::apps_catalogue::agy_path());
    }
    paths.extend(crate::connect::cli_on_path("agy"));
    if let Some(home) = home {
        for dir in [".gemini/bin", ".gemini/antigravity-cli/bin", ".local/bin"] {
            paths.push(home.join(dir).join(if cfg!(windows) { "agy.exe" } else { "agy" }));
        }
    }
    paths
}

// Platform suffixes are allowed, backup, temporary and debug files are not.
fn status_binary(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    let Some(stem) = binary_stem(name) else { return false };
    ["language_server", "agy"].into_iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.is_empty()
                || (suffix.starts_with(['_', '-'])
                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        })
    })
}

/// An explicit location is scoped to that install. Never take a path from the webview
/// as an arbitrary file to read, or include local directory names in the reply.
fn status_targets(path: &Path, files: &mut Vec<PathBuf>) -> bool {
    if !path.is_absolute() {
        return false;
    }
    #[cfg(windows)]
    if !matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(p))
            if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
    ) {
        return false;
    }
    let Ok(path) = dunce::canonicalize(path) else { return false };
    if path.is_file() && status_binary(&path) {
        files.push(path);
        return true;
    }
    let root = if path.is_dir() {
        path.as_path()
    } else if path.is_file() && crate::apps::is_antigravity(&path.to_string_lossy()) {
        let Some(parent) = path.parent() else { return false };
        parent
            .ancestors()
            .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
            .unwrap_or(parent)
    } else {
        return false;
    };
    let resources = crate::ag_ide_patch::resources_dir(root);
    let before = files.len();
    for dir in [
        root.to_path_buf(),
        resources.join("bin"),
        resources.join("app/extensions/antigravity/bin"),
    ] {
        let Ok(dir) = dunce::canonicalize(dir) else { continue };
        if !dir.starts_with(root) {
            continue;
        }
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            if status_binary(&entry.path()) && entry.file_type().is_ok_and(|t| t.is_file()) {
                files.push(entry.path());
            }
        }
    }
    files.len() > before
        || path.is_file()
        || root.join("Antigravity.exe").is_file()
        || root.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Antigravity.app"))
}

/// Inspect one install (when `path` is `Some`) or all discovered installs (when `None`) read-only.
pub fn patch_status(path: Option<&Path>) -> AgPatchStatus {
    let locations = path.map(|p| vec![p.to_path_buf()]).unwrap_or_else(status_locations);
    let mut files = Vec::new();
    let mut installed = false;
    for location in &locations {
        installed |= status_targets(location, &mut files);
    }
    files.sort();
    files.dedup();
    // Labels come from the root each file was found under: the scanned location itself, plus every
    // other known install (the call may also be about one explicit file or folder).
    let mut roots: Vec<PathBuf> = installs();
    for location in &locations {
        let path = dunce::canonicalize(location).unwrap_or_else(|_| location.clone());
        let root = if path.is_dir() {
            path
        } else {
            path.parent().map(Path::to_path_buf).unwrap_or(path)
        };
        if !roots.iter().any(|known| same_path(known, &root)) {
            roots.push(root);
        }
    }
    let mut incomplete_file = false;
    let mut items: Vec<AgPatchItem> = files
        .iter()
        .map(|file| {
            let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let (state, detail) = match inspect(file) {
                Ok((true, true)) => ("ok", "Оба изменения найдены"),
                Ok(_) if is_sidecar(&name) => ("none", "Проверки внутри нет"),
                Ok((false, false)) => ("missing", "Изменения не найдены"),
                Ok(_) => {
                    incomplete_file = true;
                    ("partial", "Найдено одно из двух изменений")
                }
                Err(_) => ("unreadable", "Не удалось прочитать файл"),
            };
            AgPatchItem {
                name,
                place: place_label(file, &roots),
                ok: state == "ok",
                state,
                detail,
            }
        })
        .collect();
    // Group by install in the order they were found, then by name: two installs of the same build
    // read as two blocks instead of one shuffled list of repeated names.
    let rank = |place: &str| {
        roots
            .iter()
            .position(|r| r.file_name().is_some_and(|n| n == place))
            .unwrap_or(usize::MAX)
    };
    items.sort_by(|a, b| {
        rank(&a.place)
            .cmp(&rank(&b.place))
            .then_with(|| a.place.cmp(&b.place))
            .then_with(|| a.name.cmp(&b.name))
    });
    // Sidecars are accounted for but cannot carry the patch, so they never make a run look partial.
    let checked: Vec<&AgPatchItem> = items.iter().filter(|item| item.state != "none").collect();
    let total = checked.len();
    let sidecars = items.len() - total;
    let ok = checked.iter().filter(|item| item.ok).count();
    let env = crate::ag_env::check();
    let env_dead = env.state == "dead";
    let places = {
        let mut distinct: Vec<&str> = items.iter().map(|item| item.place.as_str()).collect();
        distinct.sort_unstable();
        distinct.dedup();
        distinct.len()
    };
    let (state, title, detail) = if !installed {
        (
            "not_installed",
            "Antigravity не найден",
            "Установи Antigravity или Antigravity CLI.".to_string(),
        )
    } else if total == 0 {
        (
            "not_applied",
            "Обход не применён",
            "В установке нет файлов для проверки.".to_string(),
        )
    } else if ok == total {
        let detail = if env_dead {
            "Файлы изменены, но маршрут мёртв: Antigravity останется без сети. Запусти её из Antidex.".to_string()
        } else {
            // Say what the number covers: installs and sidecars are named, so "1 file" beside three
            // rows stops looking like a miscount.
            let installs_note = if places > 1 {
                format!(" Установок — {places}.")
            } else {
                String::new()
            };
            let sidecars_note = if sidecars > 0 {
                format!(" Служебных файлов без проверки — {sidecars}.")
            } else {
                String::new()
            };
            format!("Файлов с проверкой — {total}, все изменения на месте.{installs_note}{sidecars_note}")
        };
        (
            if env_dead { "partial" } else { "applied" },
            if env_dead { "Маршрут сломан" } else { "Обход применён" },
            detail,
        )
    } else if ok > 0 || incomplete_file {
        (
            "partial",
            "Применён частично",
            format!("Файлов со всеми изменениями — {ok} из {total}."),
        )
    } else {
        (
            "not_applied",
            "Обход не применён",
            "Не удалось подтвердить изменения в файлах.".to_string(),
        )
    };
    AgPatchStatus {
        installed,
        state,
        title: title.into(),
        detail,
        items,
        env,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ag_env::{classify, ProcessRoute};

    #[test]
    fn status_never_serializes_registry_or_process_proxy_secrets() {
        for raw in [
            "http://login:password@proxy.invalid:8080",
            "socks5://login:p%40ss@word@[::1]:1080/?token=secret",
            "login:password@proxy.invalid:3128",
        ] {
            let ag = ProcessRoute { ag_ls_proxy: Some(raw.into()), https_proxy: None };
            let https = ProcessRoute { ag_ls_proxy: None, https_proxy: Some(raw.into()) };
            for live in [true, false] {
                let probe = |value: &str| {
                    assert_eq!(value, raw);
                    live
                };
                for env in [
                    classify(Some(raw), &[], &probe),
                    classify(None, std::slice::from_ref(&ag), &probe),
                    classify(None, std::slice::from_ref(&https), &probe),
                ] {
                    assert_eq!(env.state == "dead", !live);
                    let status = AgPatchStatus {
                        installed: true, state: "applied", title: String::new(),
                        detail: String::new(), items: vec![], env,
                    };
                    let wire = serde_json::to_string(&status).unwrap();
                    for part in ["login", "password", "p%40ss", "@", "secret", "proxy.invalid"] {
                        assert!(!wire.contains(part));
                    }
                }
            }
        }
    }
}

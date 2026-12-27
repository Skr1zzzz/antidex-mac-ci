//! Discovery of Antigravity installations, patchable binary targets, sidecars, and updater state.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/patch_binary.rs`.
//! Invariants I5 and I8: discovery order, sidecar classification, and multi-install deduplication
//! are preserved verbatim.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Case-insensitive path equality (`Path` has no such comparison, and Windows paths are case-blind).
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

fn canonical_target_key(path: &Path) -> PathBuf {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        PathBuf::from(canon.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        canon
    }
}

fn dedup_targets(targets: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    targets.retain(|p| seen.insert(canonical_target_key(p)));
}

/// The plain stem of a target file name, or `None` when it carries a second extension.
///
/// `language_server.exe` → `Some("language_server")`; a leftover `language_server.exe.rv` or
/// `language_server.exe.bak` → `None`, so a copy made by hand or by an older revert tool never
/// shows up as one more target and never doubles the counts.
pub(crate) fn binary_stem(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower).to_string();
    (!stem.contains('.') && !stem.contains(' ')).then_some(stem)
}

/// True for desktop sidecars (`agy-desktop-helper.exe`, `agy-desktop-rtc.exe`) that ship
/// alongside the language server but never carry the eligibility literal.
pub(crate) fn is_sidecar(name: &str) -> bool {
    binary_stem(name).is_some_and(|stem| stem.starts_with("agy-desktop-"))
}

/// Every file in `dir` that looks like a patch target (never a temp, never a `.rv` copy).
fn push_matching(dir: &Path, targets: &mut Vec<PathBuf>, want: impl Fn(&str) -> bool) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let matches = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(binary_stem)
            .is_some_and(|stem| want(&stem));
        if matches && path.is_file() && !targets.iter().any(|existing| same_path(existing, &path)) {
            targets.push(path);
        }
    }
}

fn push_sidecars(dir: &Path, targets: &mut Vec<PathBuf>) {
    push_matching(dir, targets, is_sidecar);
}

/// Platform-appropriate resources directory inside an Antigravity install root.
fn install_resources_dir(inst: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        inst.join("Contents").join("Resources")
    }
    #[cfg(not(target_os = "macos"))]
    {
        inst.join("resources")
    }
}

/// Binary targets strictly inside `inst` (without external `~/.gemini/bin/agy` or symlink escapes).
pub fn bundle_binary_targets(inst: &Path) -> Vec<PathBuf> {
    let Ok(inst_canon) = fs::canonicalize(inst) else { return Vec::new() };
    let resources = install_resources_dir(inst);
    let resources_bin = resources.join("bin");
    let ext_bin = resources.join("app").join("extensions").join("antigravity").join("bin");

    let mut targets = Vec::new();
    targets.push(inst.join(if cfg!(windows) { "agy.exe" } else { "agy" }));
    targets.push(resources_bin.join(if cfg!(windows) { "language_server.exe" } else { "language_server" }));
    targets.push(ext_bin.join(if cfg!(windows) {
        "language_server_windows_x64.exe"
    } else {
        "language_server"
    }));
    for dir in [&ext_bin, &resources_bin] {
        push_matching(dir, &mut targets, |stem| stem.starts_with("language_server"));
    }
    push_sidecars(&resources_bin, &mut targets);
    targets.retain(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            && fs::canonicalize(p).is_ok_and(|c| c.starts_with(&inst_canon))
    });
    dedup_targets(&mut targets);
    targets
}

/// Deterministic fingerprint of an install bundle's Info.plist hash + language_server binaries
/// (size & nanosecond mtime), used to detect when an upstream Antigravity update invalidates
/// a staged APFS clone.
#[cfg(any(target_os = "macos", test))]
pub fn bundle_fingerprint(inst: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    let mut parts = Vec::new();
    let plist = inst.join("Contents").join("Info.plist");
    if let Ok(bytes) = fs::read(&plist) {
        let hash = hex::encode(Sha256::digest(&bytes));
        parts.push(format!("plist:{}:{hash}", bytes.len()));
    }
    let mut targets = bundle_binary_targets(inst);
    targets.sort();
    for path in targets {
        let rel = path.strip_prefix(inst).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if let Ok(meta) = fs::metadata(&path) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            parts.push(format!("{rel}:{}:{mtime}", meta.len()));
        }
    }
    parts.join("|")
}

/// Find Antigravity binary targets in one install (Desktop, IDE, or CLI-only).
///
/// The install root (`inst`) is the directory containing `resources/` and optionally
/// `agy.exe`. This returns the paths to patch; the caller reads/writes them.
///
/// Targets (same order as AI Unlocker 2.39.0.2):
/// - CLI: `<inst>/agy.exe` (Windows) or `<inst>/agy` (Linux/macOS)
/// - Desktop language server: `<inst>/resources/bin/language_server.exe` (and
///   platform-suffixed names on Linux/macOS)
/// - IDE's bundled language server:
///   `<inst>/resources/app/extensions/antigravity/bin/language_server_windows_x64.exe` (or platform-suffixed)
/// - The `agy` extension's downloaded backend (IDE 2.6+): `~/.gemini/bin/agy`
pub fn binary_targets(inst: &Path) -> Vec<PathBuf> {
    let resources = install_resources_dir(inst);
    let resources_bin = resources.join("bin");
    let ext_bin = resources.join("app").join("extensions").join("antigravity").join("bin");

    let mut targets = Vec::new();

    // CLI that ships inside this install. Machine/user-wide CLI folders are listed by
    // `cli_targets()` instead: putting them here made every install patch the same shared
    // `agy.exe` (counted twice in the summary) and leaked the real user's CLI into any
    // isolated folder `binary_targets()` was asked about, unit-test fixtures included.
    targets.push(inst.join(if cfg!(windows) { "agy.exe" } else { "agy" }));

    // Desktop
    targets.push(resources_bin.join(if cfg!(windows) { "language_server.exe" } else { "language_server" }));

    // IDE
    targets.push(ext_bin.join(if cfg!(windows) {
        "language_server_windows_x64.exe"
    } else {
        "language_server"
    }));

    // Any other `language_server*` in the two bin dirs — the Linux/macOS platform-suffixed
    // names (`language_server_linux_x64`, `language_server_darwin_arm64`, …) without pinning
    // the exact spelling. Never a patch temp.
    for dir in [&ext_bin, &resources_bin] {
        push_matching(dir, &mut targets, |stem| stem.starts_with("language_server"));
    }

    // The desktop sidecars: listed so the card accounts for them, judged softly (no literal).
    push_sidecars(&resources_bin, &mut targets);

    targets.retain(|p| p.exists());
    dedup_targets(&mut targets);
    targets
}

/// Antigravity CLIs that live outside any install: the official standalone installer's folder
/// (`%LOCALAPPDATA%\agy\bin` on Windows, `~/.local/bin` elsewhere) and the IDE extension's
/// downloaded backend (`~/.gemini/...`). Shared by every install, so listed exactly once.
pub fn cli_targets() -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            targets.push(PathBuf::from(local).join("agy").join("bin").join("agy.exe"));
        }
    }
    for home_var in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(home_var) {
            let home = PathBuf::from(home);
            for dir in [".gemini/bin", ".gemini/antigravity-cli/bin", ".local/bin"] {
                let p = home.join(dir).join(if cfg!(windows) { "agy.exe" } else { "agy" });
                if !targets.contains(&p) {
                    targets.push(p);
                }
            }
        }
    }
    targets.retain(|p| p.is_file());
    dedup_targets(&mut targets);
    targets
}

/// Every Antigravity install on this machine, not just the one a shortcut happens to point at.
///
/// The person ends up with two: the official installer writes `%LOCALAPPDATA%\Programs\antigravity`,
/// while an older launcher-setup copy can live beside it under another name (e.g.
/// `Antigravity-Google`, which is the one the desktop shortcut starts). Patching only the
/// located copy left the shortcut's copy untouched — the bypass looked applied and the app
/// still answered `ineligible`.
pub fn installs() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(var) {
            let base = PathBuf::from(base);
            roots.push(base.clone());
            if var != "LOCALAPPDATA" {
                // `%ProgramFiles%\Antigravity`: the installer's own folder name, whatever its case.
                if let Ok(entries) = fs::read_dir(&base) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir()
                            && path
                                .file_name()
                                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("antigravity"))
                        {
                            roots.push(path);
                        }
                    }
                }
                continue;
            }
            // `%LOCALAPPDATA%\Programs`: every folder holding an Antigravity.exe.
            let programs = base.join("Programs");
            if let Ok(entries) = fs::read_dir(&programs) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() && path.join("Antigravity.exe").is_file() {
                        roots.push(path);
                    }
                }
            }
        }
    }
    let mut found: Vec<PathBuf> = Vec::new();
    for root in roots {
        let exe = root.join("Antigravity.exe");
        if !exe.is_file() {
            continue;
        }
        let Some(dir) = exe.parent().map(dunce::canonicalize).and_then(Result::ok) else { continue };
        if found.iter().any(|p| same_path(p, &dir)) {
            continue;
        }
        found.push(dir);
    }
    found
}

/// A human-readable fingerprint of an install's patch targets for a support report: kind, size,
/// where a symlink points.
pub fn describe_targets(inst: &Path) -> String {
    let mut parts = Vec::new();
    for bin in binary_targets(inst) {
        let Ok(meta) = fs::symlink_metadata(&bin) else { continue };
        let mut head = [0u8; 4];
        let n = fs::File::open(&bin)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
            .unwrap_or(0);
        let kind = match &head[..n] {
            [0x7f, b'E', b'L', b'F'] => "ELF",
            [b'#', b'!', ..] => "скрипт",
            [b'M', b'Z', ..] => "PE",
            [0xcf | 0xca, 0xfa | 0xfe, ..] => "Mach-O",
            _ => "другое",
        };
        let name = bin.file_name().unwrap_or_default().to_string_lossy();
        let link = if meta.file_type().is_symlink() {
            match fs::canonicalize(&bin) {
                Ok(target) => format!(", ссылка → {}", target.display()),
                Err(_) => ", битая ссылка".to_string(),
            }
        } else {
            String::new()
        };
        let size = fs::metadata(&bin).map(|m| m.len()).unwrap_or(0);
        parts.push(format!("{name}: {kind}, {} КБ{link}", size / 1024));
    }
    parts.join("; ")
}

/// Is the Antigravity updater running right now?
///
/// Writing the language server while the NSIS/electron-updater image is mid-run loses the
/// race: the installer puts its own copy back moments later, and the person is left with an
/// unpatched app and a green card. The pending installer is the signal, and the process image
/// path proves it is actually running.
pub fn updater_running() -> bool {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else { return false };
    let pending = PathBuf::from(local)
        .join("antigravity-updater")
        .join("pending")
        .join("installer.exe");
    if !pending.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        let want = dunce::canonicalize(&pending).unwrap_or(pending);
        crate::connect::sys::exes().iter().any(|(_, path)| {
            Path::new(path)
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("installer.exe"))
                && dunce::canonicalize(path).is_ok_and(|p| same_path(&p, &want))
        })
    }
    #[cfg(not(windows))]
    {
        true
    }
}

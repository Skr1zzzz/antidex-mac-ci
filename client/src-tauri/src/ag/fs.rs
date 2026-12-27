//! File I/O, per-file transaction locking, atomic replacement, and platform signing helpers.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/patch_binary.rs`.
//! Invariant I6: every binary write goes through `PatchLock` and atomic temp+rename;
//! a locked file on Windows closes its holder and retries once.

use std::fs;
use std::path::Path;
#[cfg(any(windows, target_os = "macos"))]
use std::process::Command;
#[cfg(windows)]
use std::thread;
use std::time::Duration;

#[cfg(target_os = "macos")]
use super::orchestrate::PatchSummary;

/// One transaction per binary, machine-wide.
///
/// Three writers exist: the launch path, the guard thread and the `Проверить обход` path.
/// Without this, the slower of two readers commits a copy taken before the faster one
/// patched, and the good write is undone — or, mid-update, a half-written file is renamed
/// over a whole one. The mutex name is a hash of the absolute path, so two Antigravity
/// copies (e.g. `Programs\antigravity` and `Antigravity-Google`) never block each other.
///
/// On Unix targets this acquires an exclusive `flock` on a per-canonical-path lock file in
/// `std::env::temp_dir()` (with the same 15 s timeout) so concurrent `--ag-patch` or guard
/// processes serialize cleanly on macOS/Linux as well as Windows.
#[cfg(windows)]
pub(crate) struct PatchLock(windows_sys::Win32::Foundation::HANDLE);

#[cfg(unix)]
pub(crate) struct PatchLock(std::fs::File);

#[cfg(not(any(windows, unix)))]
pub(crate) struct PatchLock;

impl PatchLock {
    /// Acquire the per-file inter-process lock (15 s timeout on Windows and Unix).
    #[cfg(windows)]
    pub(crate) fn acquire(path: &Path) -> Result<Self, String> {
        use sha2::{Digest, Sha256};
        use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
        let absolute = fs::canonicalize(path).map_err(|e| e.to_string())?;
        let id = hex::encode(Sha256::digest(absolute.to_string_lossy().to_lowercase().as_bytes()));
        let mut handle = std::ptr::null_mut();
        for scope in ["Global", "Local"] {
            let name: Vec<u16> = format!("{scope}\\Antidex.AgPatch.{id}")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
            if !handle.is_null() {
                break;
            }
            let err = std::io::Error::last_os_error();
            if scope == "Global" && err.raw_os_error() == Some(5) {
                continue;
            }
            return Err(err.to_string());
        }
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let waited = unsafe { WaitForSingleObject(handle, 15_000) };
        // 0 = WAIT_OBJECT_0, 0x80 = WAIT_ABANDONED (a writer died holding it): both are ours now.
        if waited == 0 || waited == 0x80 {
            return Ok(Self(handle));
        }
        let error = if waited == 258 {
            "другой патчер ещё пишет этот файл".into()
        } else {
            std::io::Error::last_os_error().to_string()
        };
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(handle);
        }
        Err(error)
    }

    #[cfg(unix)]
    pub(crate) fn acquire(path: &Path) -> Result<Self, String> {
        use sha2::{Digest, Sha256};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        let absolute = fs::canonicalize(path).map_err(|e| e.to_string())?;
        let id = hex::encode(Sha256::digest(absolute.as_os_str().as_bytes()));
        let lock_path = std::env::temp_dir().join(format!("antidex-agpatch-{id}.lock"));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self(file));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN) {
                if std::time::Instant::now() >= deadline {
                    return Err("другой патчер ещё пишет этот файл".into());
                }
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            return Err(err.to_string());
        }
    }

    #[cfg(not(any(windows, unix)))]
    pub(crate) fn acquire(_path: &Path) -> Result<Self, String> {
        Ok(Self)
    }
}

#[cfg(windows)]
impl Drop for PatchLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(unix)]
impl Drop for PatchLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Prepare a `Command` that does not flash a console window on Windows.
#[cfg(windows)]
pub(crate) fn hidden_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

/// Windows reports a file someone holds open as access denied / sharing violation / lock violation.
pub(crate) fn is_locked_write_error(e: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(e.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        let _ = e;
        false
    }
}

/// Intersect the actual write targets with the binaries discovered in trusted locations.
/// A link, a redirected parent directory or an unresolvable path cannot authorize a kill.
#[cfg(any(windows, test))]
fn verified_images(
    targets: &[std::path::PathBuf],
    known: impl IntoIterator<Item = std::path::PathBuf>,
) -> Vec<String> {
    let requested: Vec<_> = targets.iter().filter(|p| p.is_absolute())
        .map(|p| crate::connect::exe_key(p)).collect();
    known.into_iter().filter_map(|path| {
        let name = path.file_name()?.to_str()?;
        if !["language_server.exe", "language_server_windows_x64.exe", "language_server_windows_arm64.exe",
              "agy.exe", "agy-desktop-helper.exe", "agy-desktop-rtc.exe"]
            .iter().any(|allowed| name.eq_ignore_ascii_case(allowed)) {
            return None;
        }
        let key = crate::connect::exe_key(&path);
        if !requested.contains(&key) || !fs::symlink_metadata(&path).ok()?.is_file() {
            return None;
        }
        let resolved = fs::canonicalize(&path).ok()?;
        (crate::connect::exe_key(&resolved) == key).then_some(key)
    }).collect()
}

/// Close only holders of these exact files. `sys::kill` checks the image on the
/// same process handle it terminates, so a recycled PID cannot widen the set.
pub fn kill_affected_processes(targets: &[std::path::PathBuf]) {
    #[cfg(windows)]
    {
        use super::targets::{bundle_binary_targets, cli_targets, installs};
        use crate::connect::sys;
        let known = installs().into_iter()
            .flat_map(|root| bundle_binary_targets(&root))
            .chain(cli_targets());
        let verified = verified_images(targets, known);
        if verified.is_empty() {
            return;
        }
        let pids = sys::matching_pids(&sys::exes(), &verified);
        if !pids.is_empty() {
            sys::kill(&pids, &verified);
            thread::sleep(Duration::from_millis(500));
        }
    }
    #[cfg(not(windows))]
    let _ = targets;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_requested_installed_binary_can_select_a_pid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let first = root.join("first/language_server.exe");
        let second = root.join("second/language_server.exe");
        let unrelated = root.join("other/language_server.exe");
        let editor = root.join("first/Antigravity.exe");
        let missing = root.join("first/agy.exe");
        for path in [&first, &second, &unrelated, &editor] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"fixture").unwrap();
        }
        let requested = [first.clone(), unrelated.clone(), editor.clone(), missing.clone()];
        let images = verified_images(&requested, [first.clone(), second.clone(), editor, missing]);
        assert_eq!(images, [crate::connect::exe_key(&first)]);
        #[cfg(windows)]
        {
            let processes = [(1, crate::connect::exe_key(&first)), (2, crate::connect::exe_key(&second)),
                             (3, crate::connect::exe_key(&unrelated))];
            assert_eq!(crate::connect::sys::matching_pids(&processes, &images), [1].into());
        }
    }
}

/// Typed failure for checked binary replacement so callers can defer on updater/content
/// races (never overwriting an updated version B with a stale patched version A).
#[derive(Debug)]
pub(crate) enum WriteError {
    Conflict(String),
    Locked(std::io::Error),
    Io(std::io::Error),
}

impl WriteError {
    pub(crate) fn is_permission_denied(&self) -> bool {
        match self {
            Self::Locked(e) | Self::Io(e) => is_permission_error(e),
            Self::Conflict(_) => false,
        }
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(msg) => f.write_str(msg),
            Self::Locked(e) | Self::Io(e) => write!(f, "{e}"),
        }
    }
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn classify_io(e: std::io::Error) -> WriteError {
    if is_locked_write_error(&e) {
        WriteError::Locked(e)
    } else {
        WriteError::Io(e)
    }
}

/// Verified 3-way swap: stages `data` into a unique temp file, verifies target content and
/// updater inactivity, displaces `bin_path` to a sibling temp, verifies the ACTUALLY displaced
/// file still matches `expected_orig_sha256` (restoring it if an updater swapped in version B
/// right between the last check and rename!), then moves `tmp` into `bin_path`.
pub(crate) fn write_atomic_checked_with_hooks(
    bin_path: &Path,
    data: &[u8],
    expected_orig_sha256: &[u8; 32],
    updater_active: &dyn Fn() -> bool,
    before_displace: &dyn Fn(&Path),
) -> Result<(), WriteError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    sweep_stale_temps(bin_path);
    if updater_active() {
        return Err(WriteError::Conflict("обновлятор Antigravity активен".into()));
    }
    match sha256_file(bin_path) {
        Ok(current) if &current == expected_orig_sha256 => {}
        Ok(_) => return Err(WriteError::Conflict("файл изменился после чтения".into())),
        Err(e) => return Err(classify_io(e)),
    }
    let stem = bin_path.file_stem().and_then(|s| s.to_str()).unwrap_or("patch");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = bin_path.with_file_name(format!(".{stem}.{pid}.{seq}.agnetmp"));
    let displaced = bin_path.with_file_name(format!(".{stem}.{pid}.{seq}.agdisplaced"));
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(classify_io(e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(bin_path).map(|m| m.permissions().mode()).unwrap_or(0o755);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    #[cfg(target_os = "macos")]
    if is_macho(data) {
        if let Err(e) = resign(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(WriteError::Io(std::io::Error::other(e)));
        }
        strip_quarantine(&tmp);
    }
    if updater_active() {
        let _ = fs::remove_file(&tmp);
        return Err(WriteError::Conflict("обновлятор Antigravity активен".into()));
    }
    match sha256_file(bin_path) {
        Ok(current) if &current == expected_orig_sha256 => {}
        Ok(_) => {
            let _ = fs::remove_file(&tmp);
            return Err(WriteError::Conflict("файл изменился перед заменой".into()));
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(classify_io(e));
        }
    }
    before_displace(bin_path);
    if let Err(e) = fs::rename(bin_path, &displaced) {
        let _ = fs::remove_file(&tmp);
        return Err(classify_io(e));
    }
    // Verify the exact bytes that were displaced: if version B arrived in the gap between our last
    // hash check and rename, restore B immediately instead of overwriting it with stale patched A.
    let displaced_matches = !updater_active()
        && sha256_file(&displaced).ok().as_ref() == Some(expected_orig_sha256);
    if !displaced_matches {
        let _ = fs::remove_file(&tmp);
        if !bin_path.exists() {
            let _ = fs::rename(&displaced, bin_path);
        }
        return Err(WriteError::Conflict(
            "файл обновился во время замены — новая версия сохранена".into(),
        ));
    }
    if let Err(e) = fs::rename(&tmp, bin_path) {
        let _ = fs::remove_file(&tmp);
        if !bin_path.exists() {
            let _ = fs::rename(&displaced, bin_path);
        }
        return Err(classify_io(e));
    }
    let _ = fs::remove_file(&displaced);
    Ok(())
}

/// Writes the binary back using checked replacement, answering a locked file by closing the
/// holder and retrying once while re-verifying that the target still matches `expected_orig_sha256`.
pub(crate) fn write_binary_checked_with_hooks(
    bin_path: &Path,
    data: &[u8],
    expected_orig_sha256: &[u8; 32],
    updater_active: &dyn Fn() -> bool,
    before_displace: &dyn Fn(&Path),
    on_locked: &dyn Fn(&Path),
) -> Result<(), WriteError> {
    match write_atomic_checked_with_hooks(
        bin_path,
        data,
        expected_orig_sha256,
        updater_active,
        before_displace,
    ) {
        Ok(()) => Ok(()),
        Err(WriteError::Locked(_)) => {
            if updater_active() {
                return Err(WriteError::Conflict("обновлятор Antigravity активен".into()));
            }
            on_locked(bin_path);
            write_atomic_checked_with_hooks(
                bin_path,
                data,
                expected_orig_sha256,
                updater_active,
                before_displace,
            )
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn write_binary_checked(
    bin_path: &Path,
    data: &[u8],
    expected_orig_sha256: &[u8; 32],
    updater_active: &dyn Fn() -> bool,
) -> Result<(), WriteError> {
    write_binary_checked_with_hooks(
        bin_path,
        data,
        expected_orig_sha256,
        updater_active,
        &|_| {},
        &|p| kill_affected_processes(&[p.to_path_buf()]),
    )
}

/// True when an I/O failure is a permission/TCC rejection (`EPERM` = 1 on macOS App Management,
/// `EACCES` = 13 on Unix, or `ErrorKind::PermissionDenied` on any OS).
pub(crate) fn is_permission_error(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(1) | Some(13)) {
        return true;
    }
    false
}

/// Detects macOS TCC / POSIX permission failures from `codesign` or `xattr` stderr so the caller
/// can fall back to a user-owned staged clone in `~/.antidex/apps/`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn is_permission_err_text(stderr: &str) -> bool {
    let lower = stderr.to_lowercase();
    lower.contains("operation not permitted") || lower.contains("permission denied")
}

/// Remove stale `.agnetmp` and `.agdisplaced` files older than 10 minutes left behind by a killed writer.
/// A temp younger than that may belong to another live writer, so leave it alone.
fn sweep_stale_temps(target: &Path) {
    const STALE: Duration = Duration::from_secs(10 * 60);
    let Some(dir) = target.parent() else { return };
    let stem = target.file_stem().and_then(|n| n.to_str()).unwrap_or("patch");
    let target_exists = target.exists();
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let file = entry.path();
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else { continue };
        let is_tmp = name.ends_with(".agnetmp") || (target_exists && name.ends_with(".agdisplaced"));
        if !is_tmp || !name.starts_with(&format!(".{stem}.")) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .is_some_and(|age| age.elapsed().is_ok_and(|e| e > STALE));
        if stale {
            let _ = fs::remove_file(&file);
        }
    }
}

/// True for a Mach-O image (thin or fat), the shape macOS executes.
#[cfg(target_os = "macos")]
fn is_macho(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xce, 0xfa, 0xed, 0xfe])
            | Some([0xfe, 0xed, 0xfa, 0xcf])
            | Some([0xfe, 0xed, 0xfa, 0xce])
            | Some([0xca, 0xfe, 0xba, 0xbe])
            | Some([0xca, 0xfe, 0xba, 0xbf])
    )
}

/// Ad-hoc signature (`codesign --force --sign -`), the only signing an unsigned patched
/// binary can get without the owner's certificate. Without it Apple Silicon kills the
/// process at exec.
#[cfg(target_os = "macos")]
fn resign(path: &Path) -> Result<(), String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// A changed bundle under a quarantine flag reads as "damaged" to Gatekeeper on its next
/// launch, so the flag goes with the patch.
#[cfg(target_os = "macos")]
fn strip_quarantine(path: &Path) {
    let _ = Command::new("/usr/bin/xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(path)
        .status();
}

/// Re-signs a patched macOS `.app` bundle as a whole (`xattr -cr` + `codesign --force --deep --sign -` + `--verify`).
/// Patching `Contents/Resources/bin/language_server` invalidates Google's outer `CodeResources` seal, causing macOS
/// Gatekeeper to reject the bundle as "damaged" unless the entire `.app` is ad-hoc re-signed.
#[cfg(target_os = "macos")]
pub(crate) fn resign_app_bundle_if_needed(inst: &Path, summary: &mut PatchSummary, force_resign: bool) {
    if summary.failed > 0 || summary.ok == 0 {
        return;
    }
    let is_app_bundle = inst.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")) && inst.is_dir();
    if !is_app_bundle {
        return;
    }
    if !force_resign {
        let verified = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(inst)
            .status()
            .is_ok_and(|s| s.success());
        if verified {
            return;
        }
    }
    if let Ok(out) = Command::new("/usr/bin/xattr").args(["-cr"]).arg(inst).output() {
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if is_permission_err_text(&err) {
                summary.bundle_permission_denied = true;
                summary.failed += 1;
                summary.last_error = Some(format!("xattr: {err}"));
                return;
            }
        }
    }
    match Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(inst)
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if is_permission_err_text(&err) {
                summary.bundle_permission_denied = true;
            }
            summary.failed += 1;
            summary.last_error = Some(format!("codesign: {err}"));
            return;
        }
        Err(e) => {
            if is_permission_error(&e) {
                summary.bundle_permission_denied = true;
            }
            summary.failed += 1;
            summary.last_error = Some(format!("codesign: {e}"));
            return;
        }
    }
    match Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(inst)
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            summary.failed += 1;
            summary.last_error = Some(format!("codesign verify: {err}"));
        }
        Err(e) => {
            summary.failed += 1;
            summary.last_error = Some(format!("codesign verify: {e}"));
        }
    }
}

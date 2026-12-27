//! Patching, unpatching, and re-patching orchestration across binaries and installs.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/patch_binary.rs`.
//! Invariants I1–I8: outcome variants (`PatchResult`, `RepatchOutcome`) and single-pass
//! transaction/retry/deferral semantics are preserved verbatim.

use std::fs;
use std::path::{Path, PathBuf};

use super::fs::{
    is_permission_error, sha256_bytes, write_atomic_checked_with_hooks, write_binary_checked,
    write_binary_checked_with_hooks, PatchLock, WriteError,
};
#[cfg(target_os = "macos")]
use super::fs::resign_app_bundle_if_needed;
use super::signatures::{
    count_occurrences, eligibility_field_signatures, proxy_var_original, proxy_var_rename,
    replace_all,
};
use super::targets::{
    binary_targets, bundle_binary_targets, cli_targets, installs, is_sidecar, same_path,
    updater_running,
};

/// Typed internal error for single-pass binary patching so callers can distinguish
/// a missing signature (unknown build) or permission denial (TCC/ACL) from transient I/O errors.
struct PatchError {
    message: String,
    permission_denied: bool,
    /// The literal is not in this build at all — a new Antigravity this patcher does not
    /// understand, not a transient problem. The file is left alone so the app still runs.
    absent: bool,
}

impl PatchError {
    fn io(e: std::io::Error) -> Self {
        Self {
            permission_denied: is_permission_error(&e),
            message: e.to_string(),
            absent: false,
        }
    }

    fn absent(message: impl Into<String>) -> Self {
        Self {
            permission_denied: false,
            message: message.into(),
            absent: true,
        }
    }

    fn write_err(e: WriteError) -> Self {
        Self {
            permission_denied: e.is_permission_denied(),
            message: e.to_string(),
            absent: false,
        }
    }

    fn msg(message: impl Into<String>) -> Self {
        Self {
            permission_denied: false,
            message: message.into(),
            absent: false,
        }
    }
}

/// One binary's patch result. `AlreadyPatched` → nothing to do. `Patched(n)` → n
/// occurrences replaced. `Err` → the signature was not found (the build is unknown to
/// this patcher; the file is left alone so Antigravity still launches and shows its
/// own error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchResult {
    AlreadyPatched,
    Patched(usize),
}

/// What one install's patch run produced.
///
/// `not_applicable` is the sidecar class: files that ship with the install and are restarted
/// with it but carry no literal at all. They are neither success nor failure, and counting
/// them as failures is what made a full bypass look half-applied.
pub struct PatchSummary {
    pub ok: usize,
    pub failed: usize,
    pub not_applicable: usize,
    /// Binaries that now read the private proxy variable.
    pub proxy_var: usize,
    /// A proxy rename failed for a reason other than "the literal is not in this build".
    pub proxy_var_retryable: bool,
    pub last_error: Option<String>,
    /// True if any target strictly inside the app bundle hit `EPERM`/`EACCES` (e.g. macOS TCC App Management).
    pub bundle_permission_denied: bool,
}

impl PatchSummary {
    /// Create a zeroed summary with no errors.
    pub fn empty() -> Self {
        Self {
            ok: 0,
            failed: 0,
            not_applicable: 0,
            proxy_var: 0,
            proxy_var_retryable: false,
            last_error: None,
            bundle_permission_denied: false,
        }
    }

    /// A one-line, user-facing note: what happened and, on a miss, what to do.
    pub fn note(&self) -> String {
        if self.bundle_permission_denied && self.failed > 0 {
            let hint = if cfg!(target_os = "macos") {
                "macOS заблокировал изменение Antigravity: дай Antidex доступ в «Системные настройки → Конфиденциальность и безопасность → Управление приложениями»"
            } else {
                "нет прав на изменение файлов Antigravity (закрой программу или проверь права на папку)"
            };
            return if self.ok == 0 {
                format!("обход не применён: {hint}")
            } else {
                format!("обход применён частично: {hint}")
            };
        }
        if self.ok == 0 {
            let why = self.last_error.clone().unwrap_or_else(|| "сигнатура не найдена".into());
            format!("обход не применён: {why}")
        } else if let Some(e) = &self.last_error {
            format!("обход применён частично: {e}")
        } else if self.proxy_var_retryable {
            "обход применён, но локальный маршрут не встал — запусти ещё раз".to_string()
        } else if self.proxy_var == 0 {
            "обход применён; в этой сборке нет отдельной переменной маршрута".to_string()
        } else {
            "обход применён".to_string()
        }
    }

    /// True if at least one target binary was confirmed patched.
    #[allow(dead_code)] // Retained for the maintenance API.
    pub fn applied(&self) -> bool {
        self.ok > 0
    }
}

/// What re-patching one binary found.
///
/// `SignatureMissing` is deliberately distinct from `Failed`: a signature that is simply gone
/// means a new build this patcher does not understand, and the right thing is to leave the file
/// alone so Antigravity launches and shows its own error. A `Failed` is transient (the file was
/// locked mid-update) and is worth retrying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepatchOutcome {
    /// Already patched; nothing was done.
    AlreadyPatched,
    /// Was reverted (typically by an auto-update) and is patched again.
    Repatched(usize),
    /// The signature is absent — do not touch it.
    SignatureMissing,
    /// The build never carried the unlock in this file (the desktop sidecars).
    NotApplicable,
    /// A transient failure, usually a file locked mid-update. Retry later.
    Failed(String),
    /// An additive edit is locked; retry without ever killing a working language server.
    Deferred(String),
}

/// Patch the eligibility field in one binary. Renames `ineligible` → `inexigible`.
#[cfg(test)]
pub fn patch_eligibility(bin_path: &Path) -> Result<PatchResult, String> {
    let _transaction = PatchLock::acquire(bin_path)?;
    let (old, new) = eligibility_field_signatures();
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let orig_hash = sha256_bytes(&data);
    let replaced = replace_all(&mut data, &old, &new);
    if replaced == 0 {
        return if count_occurrences(&data, &new) > 0 {
            Ok(PatchResult::AlreadyPatched)
        } else {
            Err("Сигнатура не найдена".to_string())
        };
    }
    write_binary_checked(bin_path, &data, &orig_hash, &updater_running).map_err(|e| e.to_string())?;
    Ok(PatchResult::Patched(replaced))
}

/// Unpatch the eligibility field: `inexigible` → `ineligible`.
pub fn unpatch_eligibility(bin_path: &Path) -> Result<PatchResult, String> {
    let _transaction = PatchLock::acquire(bin_path)?;
    let (old, new) = eligibility_field_signatures();
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let orig_hash = sha256_bytes(&data);
    let replaced = replace_all(&mut data, &new, &old);
    if replaced == 0 {
        return if count_occurrences(&data, &old) > 0 {
            Ok(PatchResult::AlreadyPatched)
        } else {
            Err("Сигнатура не найдена".to_string())
        };
    }
    write_binary_checked(bin_path, &data, &orig_hash, &updater_running).map_err(|e| e.to_string())?;
    Ok(PatchResult::Patched(replaced))
}

/// Patch the proxy variable in one binary. Renames `https_proxy` → `AG_LS_PROXY`.
#[cfg(test)]
pub fn patch_proxy_var(bin_path: &Path) -> Result<PatchResult, String> {
    let _transaction = PatchLock::acquire(bin_path)?;
    let old = proxy_var_original();
    let (new_name, new_bytes) = proxy_var_rename();
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let orig_hash = sha256_bytes(&data);
    let replaced = replace_all(&mut data, &old, &new_bytes);
    if replaced == 0 {
        return if count_occurrences(&data, &new_bytes) > 0 {
            Ok(PatchResult::AlreadyPatched)
        } else {
            Err(format!("Сигнатура не найдена (ожидалось «https_proxy», заменяем на «{new_name}»"))
        };
    }
    write_binary_checked(bin_path, &data, &orig_hash, &updater_running).map_err(|e| e.to_string())?;
    Ok(PatchResult::Patched(replaced))
}

/// Unpatch the proxy variable: `AG_LS_PROXY` → `https_proxy`.
///
/// Same transaction and same locked-file handling as every other write (invariant I6): the client
/// can be running while the person turns the bypass off.
pub fn unpatch_proxy_var(bin_path: &Path) -> Result<PatchResult, String> {
    let _transaction = PatchLock::acquire(bin_path)?;
    let old = proxy_var_original();
    let (_, new_bytes) = proxy_var_rename();
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let orig_hash = sha256_bytes(&data);
    let replaced = replace_all(&mut data, &new_bytes, &old);
    if replaced == 0 {
        return if count_occurrences(&data, &old) > 0 {
            Ok(PatchResult::AlreadyPatched)
        } else {
            Err("Сигнатура не найдена".to_string())
        };
    }
    write_binary_checked(bin_path, &data, &orig_hash, &updater_running).map_err(|e| e.to_string())?;
    Ok(PatchResult::Patched(replaced))
}

/// Single-pass binary patch: applies both `ineligible -> inexigible` and `https_proxy -> AG_LS_PROXY`
/// in memory so a 150 MB language server is read, written, and re-signed at most once (and zero
/// times when already patched).
///
/// The eligibility rename is the patch: absent means a build this patcher does not know, and it
/// is reported as such (`absent`), never as a lock problem. The proxy rename is additive: absent
/// alone is not fatal, the file just has no private route.
/// What one pass found, including the additive half the summary reports separately.
///
/// The eligibility count is the unlock; the proxy count is the private route. They are separate
/// because a build can carry one and not the other, and the note has to say which — a summary that
/// only knows "success" cannot.
struct Passed {
    elig: usize,
    proxy: usize,
    /// The private name is in the file, now or from an earlier run.
    proxy_present: bool,
}

fn patch_binary_detailed(bin_path: &Path) -> Result<Passed, PatchError> {
    let _transaction = PatchLock::acquire(bin_path).map_err(PatchError::msg)?;
    let (old_elig, new_elig) = eligibility_field_signatures();
    let old_proxy = proxy_var_original();
    let (_, new_proxy) = proxy_var_rename();

    let mut data = fs::read(bin_path).map_err(PatchError::io)?;
    let orig_hash = sha256_bytes(&data);
    let elig_replaced = replace_all(&mut data, &old_elig, &new_elig);
    if elig_replaced == 0 && count_occurrences(&data, &new_elig) == 0 {
        return Err(PatchError::absent("Сигнатура не найдена"));
    }
    let proxy_replaced = replace_all(&mut data, &old_proxy, &new_proxy);
    let proxy_present = proxy_replaced > 0 || count_occurrences(&data, &new_proxy) > 0;
    if elig_replaced + proxy_replaced == 0 {
        // Nothing left to rewrite: the file already carries both names (or at least the unlock,
        // with no route literal in this build). Reported as patched either way.
        return Ok(Passed { elig: 0, proxy: 0, proxy_present });
    }
    write_binary_checked(bin_path, &data, &orig_hash, &updater_running).map_err(PatchError::write_err)?;
    Ok(Passed { elig: elig_replaced, proxy: proxy_replaced, proxy_present })
}

/// The legacy JS writer also touches sibling temporary and backup files. Check
/// the full path from the install root even for trees unpacked by older releases.
fn safe_js_target(inst: &Path, path: &Path) -> bool {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".ag_backup");
    crate::ag_asar::plain_path(inst, path)
        && path.is_file()
        && crate::ag_asar::plain_path(inst, &path.with_extension("agnetmp"))
        && crate::ag_asar::plain_path(inst, Path::new(&backup))
}

/// Clean legacy JS hooks or patch IDE extension JS when the install uses an older layout.
pub(crate) fn patch_js_for_install(inst: &Path) {
    let resources = crate::ag_ide_patch::resources_dir(inst);
    let app_asar = resources.join("app.asar");
    let app_dir = resources.join("app");
    let desktop_js = app_dir.join("dist").join("main.js");
    if !crate::ag_asar::plain_path(inst, &app_asar) || !crate::ag_asar::plain_path(inst, &app_dir) {
        return;
    }
    if app_asar.exists() {
        // A missing/unreadable entry and generic auth strings are not evidence of
        // a legacy build. Never unpack a pristine archive just to inspect it.
        let needs_cleanup = crate::ag_asar::read_asar_entry(&app_asar, "dist/main.js")
            .and_then(|b| String::from_utf8(b).ok())
            .is_some_and(|src| crate::ag_ide_patch::desktop_body_without_hook(&src).is_some());
        if needs_cleanup && !app_dir.exists() && crate::ag_asar::extract_asar(&app_asar, &app_dir)
            && safe_js_target(inst, &desktop_js)
        {
            let _ = crate::ag_ide_patch::patch_desktop(&desktop_js);
        }
    } else if safe_js_target(inst, &desktop_js)
        && crate::ag_asar::plain_path(inst, &resources.join("app.asar.bak"))
        && resources.join("app.asar.bak").is_file()
    {
        // Previous releases renamed the archive after extraction.
        let _ = crate::ag_ide_patch::patch_desktop(&desktop_js);
    } else {
        let ide_js = app_dir.join("out").join("main.js");
        if safe_js_target(inst, &ide_js) {
            let _ = crate::ag_ide_patch::patch_ide(inst, &ide_js);
            if safe_js_target(inst, &app_dir.join("extensions/antigravity/dist/extension.js")) {
                let _ = crate::ag_ide_patch::patch_extension_js(inst);
            }
        }
    }
}

fn patch_targets_with_changed(inst: &Path, targets: Vec<PathBuf>) -> (PatchSummary, bool) {
    let mut ok = 0;
    let mut failed = 0;
    let mut not_applicable = 0;
    let mut proxy_var = 0;
    let mut proxy_var_retryable = false;
    let mut last_error = None;
    let mut bundle_permission_denied = false;
    let mut changed_in_inst = false;
    let inst_canon = fs::canonicalize(inst).unwrap_or_else(|_| inst.to_path_buf());
    for bin in targets {
        let in_inst = bin.starts_with(inst) || bin.starts_with(&inst_canon);
        let soft = bin.file_name().and_then(|n| n.to_str()).is_some_and(is_sidecar);
        match patch_binary_detailed(&bin) {
            Ok(passed) => {
                ok += 1;
                if passed.proxy_present {
                    proxy_var += 1;
                }
                if (passed.elig + passed.proxy) > 0 && in_inst {
                    changed_in_inst = true;
                }
            }
            Err(e) if e.absent && soft => not_applicable += 1,
            Err(e) => {
                failed += 1;
                // A locked or denied write is worth a retry; an absent literal is a new build and
                // is not — the note tells the person which of the two they have.
                proxy_var_retryable |= !e.absent;
                if e.permission_denied && in_inst {
                    bundle_permission_denied = true;
                }
                last_error = Some(format!(
                    "{}: {}",
                    bin.file_name().unwrap_or_default().to_string_lossy(),
                    e.message
                ));
            }
        }
    }
    (
        PatchSummary {
            ok,
            failed,
            not_applicable,
            proxy_var,
            proxy_var_retryable,
            last_error,
            bundle_permission_denied,
        },
        changed_in_inst,
    )
}

/// Patch one Antigravity install the way the launch needs it: the language server and
/// CLI binaries, plus the Desktop/IDE JS where the layout calls for it.
///
/// Mirrors AI Unlocker's `process_install`: on a v2.4+ Desktop (modular Electron shell)
/// the auth lives in the language server binary and no JS is unpacked; an older shell or
/// the IDE has a `main.js` to rewrite.
pub fn patch_install(inst: &Path) -> PatchSummary {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let (mut summary, changed) = patch_targets_with_changed(inst, binary_targets(inst));
    patch_js_for_install(inst);
    #[cfg(target_os = "macos")]
    resign_app_bundle_if_needed(inst, &mut summary, changed);
    #[cfg(not(target_os = "macos"))]
    let _ = changed;
    summary
}

/// Patch strictly the binaries and JS inside `inst` (used for staged APFS clones without re-patching global CLI tools).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn patch_install_bundle(inst: &Path) -> PatchSummary {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let (mut summary, changed) = patch_targets_with_changed(inst, bundle_binary_targets(inst));
    patch_js_for_install(inst);
    #[cfg(target_os = "macos")]
    resign_app_bundle_if_needed(inst, &mut summary, changed);
    #[cfg(not(target_os = "macos"))]
    let _ = changed;
    summary
}

fn in_app_bundle(path: &Path) -> bool {
    let has_app_ancestor = |p: &Path| {
        p.ancestors()
            .skip(1)
            .any(|a| a.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("app")))
    };
    has_app_ancestor(path)
        || fs::canonicalize(path).is_ok_and(|canon| has_app_ancestor(&canon))
}

fn summarize_cli_result(bin_path: &Path, result: Result<Passed, PatchError>) -> PatchSummary {
    match result {
        Ok(passed) => PatchSummary {
            ok: 1,
            failed: 0,
            not_applicable: 0,
            // `proxy_present`, not "renamed in this run": an already patched CLI still carries
            // the private variable, and a CLI-only machine must not read "нет отдельной переменной".
            proxy_var: usize::from(passed.proxy_present),
            proxy_var_retryable: false,
            last_error: None,
            bundle_permission_denied: false,
        },
        Err(e) => {
            let bundle_permission_denied = e.permission_denied && in_app_bundle(bin_path);
            let last_error = if e.permission_denied && !bundle_permission_denied {
                let name = bin_path.file_name().unwrap_or_default().to_string_lossy();
                Some(format!("нет прав на изменение файла CLI ({name}): {}", e.message))
            } else {
                Some(e.message)
            };
            PatchSummary {
                ok: 0,
                failed: 1,
                not_applicable: 0,
                proxy_var: 0,
                proxy_var_retryable: !e.absent && !e.permission_denied,
                last_error,
                bundle_permission_denied,
            }
        }
    }
}

/// Patch one Antigravity CLI binary (the `agy` the console card starts from its own folder).
/// Same patch as in any install: `ineligible` → `inexigible` and `https_proxy` → `AG_LS_PROXY`.
pub fn patch_cli(bin_path: &Path) -> PatchSummary {
    summarize_cli_result(bin_path, patch_binary_detailed(bin_path))
}

/// Patch all binary targets of one install (without JS cleanup or bundle resigning).
#[allow(dead_code)] // Retained for the maintenance API.
pub fn patch_all(inst: &Path) -> PatchSummary {
    patch_targets_with_changed(inst, binary_targets(inst)).0
}

/// Patches every install found. The launch paths call this so a copy the person did not just
/// start is not left unpatched behind them.
pub fn patch_all_installs() -> PatchSummary {
    let mut summary = PatchSummary::empty();
    let mut merge = |one: PatchSummary| {
        summary.ok += one.ok;
        summary.failed += one.failed;
        summary.not_applicable += one.not_applicable;
        summary.proxy_var += one.proxy_var;
        summary.proxy_var_retryable |= one.proxy_var_retryable;
        summary.bundle_permission_denied |= one.bundle_permission_denied;
        if one.last_error.is_some() {
            summary.last_error = one.last_error;
        }
    };
    for inst in installs() {
        merge(patch_install(&inst));
    }
    // The standalone CLI is shared by every install and lives outside all of them: patch it
    // once, not once per install.
    for bin in cli_targets() {
        merge(patch_cli(&bin));
    }
    summary
}

/// Targets the background guard has to watch, in a stable order: every install's own
/// patchable binaries plus the shared CLIs, without desktop sidecars (they never carry the
/// literal, so re-reading them on every tick is pure I/O) and without the same path twice.
pub(crate) fn watch_targets(targets: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for target in targets {
        let soft = target.file_name().and_then(|n| n.to_str()).is_some_and(is_sidecar);
        if soft || out.iter().any(|known| same_path(known, &target)) {
            continue;
        }
        out.push(target);
    }
    out
}

/// Every native target the guard watches: install binaries and the shared CLIs.
pub fn repatch_targets() -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = Vec::new();
    for inst in installs() {
        all.extend(binary_targets(&inst));
    }
    all.extend(cli_targets());
    watch_targets(all)
}

/// Re-applies the rename to a binary that may have been reverted by an update.
///
/// A running-but-unpatched language server is replaced in the same step (`write_binary` closes
/// the holder), which is what keeps an update from leaving an unpatched server running. The
/// editor shell itself is never touched.
pub fn repatch_if_needed(bin_path: &Path) -> RepatchOutcome {
    repatch_with(bin_path, true)
}

fn repatch_with(bin_path: &Path, kill_locked: bool) -> RepatchOutcome {
    repatch_with_hooks(
        bin_path,
        kill_locked,
        &updater_running,
        &|_| {},
        &|_| {},
        &|p| super::fs::kill_affected_processes(&[p.to_path_buf()]),
    )
}

pub(crate) fn repatch_with_hooks(
    bin_path: &Path,
    kill_locked: bool,
    updater_active: &dyn Fn() -> bool,
    after_read: &dyn Fn(&Path),
    before_displace: &dyn Fn(&Path),
    on_locked: &dyn Fn(&Path),
) -> RepatchOutcome {
    let _transaction = match PatchLock::acquire(bin_path) {
        Ok(lock) => lock,
        Err(e) => return RepatchOutcome::Failed(e),
    };
    if updater_active() {
        return RepatchOutcome::Deferred("обновлятор Antigravity активен".into());
    }
    let (from, to) = eligibility_field_signatures();
    let proxy_from = proxy_var_original();
    let (_, proxy_to) = proxy_var_rename();
    let mut data = match fs::read(bin_path) {
        Ok(d) => d,
        Err(e) => return RepatchOutcome::Failed(e.to_string()),
    };
    let orig_hash = sha256_bytes(&data);
    after_read(bin_path);
    let replaced = replace_all(&mut data, &from, &to);
    if replaced == 0 && count_occurrences(&data, &to) == 0 {
        // Never carried it, or a new build: both are "leave it alone", told apart for the caller.
        return if bin_path.file_name().and_then(|n| n.to_str()).is_some_and(is_sidecar) {
            RepatchOutcome::NotApplicable
        } else {
            RepatchOutcome::SignatureMissing
        };
    }
    // Both renames ride in one read and one write. The inverse of the rename is what an update
    // restores, and a machine upgrading from a build that only knew the first one gets the
    // second here without a second pass over 150 MB.
    let proxy = replace_all(&mut data, &proxy_from, &proxy_to);
    if replaced == 0 {
        // The unlock is in place; only the proxy channel was missing. Never kill the server for
        // an additive edit — a deferred write is retried by the guard.
        if proxy == 0 {
            return RepatchOutcome::AlreadyPatched;
        }
        return match write_atomic_checked_with_hooks(
            bin_path,
            &data,
            &orig_hash,
            updater_active,
            before_displace,
        ) {
            Ok(()) => RepatchOutcome::AlreadyPatched,
            Err(e) => RepatchOutcome::Deferred(e.to_string()),
        };
    }
    let written = if kill_locked {
        write_binary_checked_with_hooks(
            bin_path,
            &data,
            &orig_hash,
            updater_active,
            before_displace,
            on_locked,
        )
    } else {
        write_atomic_checked_with_hooks(
            bin_path,
            &data,
            &orig_hash,
            updater_active,
            before_displace,
        )
    };
    match written {
        Ok(()) => RepatchOutcome::Repatched(replaced),
        Err(WriteError::Conflict(msg)) => RepatchOutcome::Deferred(msg),
        Err(WriteError::Locked(e)) if !kill_locked => RepatchOutcome::Deferred(e.to_string()),
        Err(e) => RepatchOutcome::Failed(e.to_string()),
    }
}

/// Re-patches every install that needs it, deferring while the Antigravity updater runs.
/// Returns how many occurrences were re-applied.
#[allow(dead_code)] // Retained for the maintenance API.
pub fn repatch_all_installs() -> usize {
    if updater_running() {
        return 0;
    }
    let mut done = 0;
    for bin in repatch_targets() {
        if let RepatchOutcome::Repatched(n) = repatch_if_needed(&bin) {
            done += n;
        }
    }
    done
}

/// Unpatch all binaries in one install.
#[allow(dead_code)] // Retained for the maintenance API.
pub fn unpatch_all(inst: &Path) -> Vec<(String, Result<PatchResult, String>)> {
    binary_targets(inst)
        .into_iter()
        .map(|bin| {
            let name = bin.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let res = unpatch_eligibility(&bin).and(unpatch_proxy_var(&bin));
            (name, res)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_cli_permission_error_is_not_attributed_to_app_bundle() {
        let standalone = Path::new("/Users/demo/.local/bin/agy");
        let err = PatchError {
            message: "Permission denied (os error 13)".into(),
            permission_denied: true,
            absent: false,
        };
        let summary = summarize_cli_result(standalone, Err(err));
        assert_eq!(summary.ok, 0);
        assert_eq!(summary.failed, 1);
        assert!(!summary.bundle_permission_denied);
        assert!(!summary.proxy_var_retryable);
        let note = summary.note();
        assert!(note.contains("нет прав на изменение файла CLI (agy)"), "{note}");
        assert!(!note.contains("Управление приложениями"), "{note}");
        assert_eq!(
            crate::diagnostics::file_code(
                summary.last_error.as_deref().unwrap_or_default(),
                summary.bundle_permission_denied,
            ),
            "access_denied"
        );

        let inside_bundle = Path::new("/Applications/Antigravity.app/Contents/Resources/bin/agy");
        let bundle_err = PatchError {
            message: "Permission denied (os error 13)".into(),
            permission_denied: true,
            absent: false,
        };
        let bundle_summary = summarize_cli_result(inside_bundle, Err(bundle_err));
        assert!(bundle_summary.bundle_permission_denied);
        let bundle_note = bundle_summary.note();
        assert!(bundle_note.contains("обход не применён:"), "{bundle_note}");
        assert!(!bundle_note.contains("нет прав на изменение файла CLI"), "{bundle_note}");
    }

    #[test]
    fn mixed_case_language_server_binary_is_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path();
        let bin_dir = crate::ag_ide_patch::resources_dir(inst).join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let mixed = bin_dir.join(if cfg!(windows) {
            "Language_Server.exe"
        } else {
            "language_server"
        });
        fs::write(&mixed, b"prefix ineligible middle https_proxy suffix").unwrap();

        let all = binary_targets(inst);
        assert_eq!(all.len(), 1, "binary_targets duplicated mixed-case binary: {all:?}");
        let bundle = bundle_binary_targets(inst);
        assert_eq!(bundle.len(), 1, "bundle_binary_targets duplicated mixed-case binary: {bundle:?}");

        let summary = patch_install_bundle(inst);
        assert_eq!((summary.ok, summary.failed, summary.proxy_var), (1, 0, 1));
    }
}

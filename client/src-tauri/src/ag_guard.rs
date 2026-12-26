//! Keeps the Antigravity bypass in place while Antidex runs.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/watchdog.rs` (`repatch_if_needed` loop) and `src/stale_env.rs`.
//!
//! Three things undo a bypass, and none of them happens at the moment the person clicks
//! «Запустить»:
//! 1. Antigravity's own auto-update replaces `language_server.exe` and silently reverts the
//!    rename while the app is already running;
//! 2. the update's installer holds the file, so a patch written during it loses the race;
//! 3. the relay goes away and leaves `AG_LS_PROXY` pointing at a closed port, which the patched
//!    server dials first and never falls back from.
//!
//! The first was the reason the bypass "stopped working" on a machine with updates on and kept
//! working on one with updates off. This thread answers all three: it re-applies what an update
//! reverted, defers while the installer runs, and drops a dead route variable.
//!
//! Cost is one `stat` per target every `TICK`; a real 230–300 MB read happens only when a file's
//! size or mtime actually moved (the upstream watchdog's rule). Before this gate every tick read
//! every target in full — over a gigabyte of binaries every 20 seconds, more than the patch itself.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How often to look. Long enough to stay invisible, short enough that a reverted server is
/// caught before the person types a request into it.
const TICK: Duration = Duration::from_secs(20);

/// `(size, mtime)` of a file: the cheap shape that tells "replaced by an update" from "same file".
type Shape = (u64, Option<SystemTime>);

fn shape(path: &Path) -> Option<Shape> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

/// Starts the loop. Never returns.
pub fn start(root: std::path::PathBuf) {
    crate::ag_env::restore(&root);
    let mut seen: HashMap<PathBuf, Shape> = HashMap::new();
    loop {
        std::thread::sleep(TICK);
        tick(&root, &mut seen);
    }
}

/// Re-patch only targets whose shape changed since the last successful check.
///
/// Returns the count and only the paths successfully rewritten. `Failed` and `Deferred` are deliberately not
/// remembered: the next tick must retry them, and only a settled result may skip the file.
fn check_targets(
    targets: &[PathBuf],
    seen: &mut HashMap<PathBuf, Shape>,
    mut repatch: impl FnMut(&Path) -> crate::ag_patch::RepatchOutcome,
) -> (usize, Vec<PathBuf>) {
    use crate::ag_patch::RepatchOutcome;
    let mut reverted = 0;
    let mut changed = Vec::new();
    for target in targets {
        let before = shape(target);
        if let (Some(before), Some(known)) = (before.as_ref(), seen.get(target)) {
            if before == known {
                continue;
            }
        }
        match repatch(target) {
            RepatchOutcome::Repatched(n) => {
                reverted += n;
                if n > 0 {
                    changed.push(target.clone());
                }
            }
            // The file is settled in a state the guard accepts: remember its shape so the next
            // tick costs one `stat`, not a full read of hundreds of megabytes.
            RepatchOutcome::AlreadyPatched
            | RepatchOutcome::NotApplicable
            | RepatchOutcome::SignatureMissing => {}
            // Mid-update lock or a lost race with the installer: try again next tick.
            RepatchOutcome::Failed(_) | RepatchOutcome::Deferred(_) => continue,
        }
        // The rename is same-length, so our own write keeps the size and moves only the mtime;
        // re-stat after the write so it is not mistaken for a new update on the next tick.
        if let Some(after) = shape(target).or(before) {
            seen.insert(target.clone(), after);
        }
    }
    (reverted, changed)
}

fn tick(root: &Path, seen: &mut HashMap<PathBuf, Shape>) {
    // A running installer owns the files: writing now is a lost race, not a patch.
    if crate::ag_patch::updater_running() {
        return;
    }
    let targets = crate::ag_patch::repatch_targets();
    let (reverted, changed) = check_targets(&targets, seen, crate::ag_patch::repatch_if_needed);
    // Forget paths that disappeared (an uninstalled copy) so the map never grows forever.
    seen.retain(|path, _| targets.iter().any(|target| target == path));
    if reverted > 0 {
        // Comes after a successful pass, never before: silence while the bypass is fine, one line
        // when it had to be put back.
        eprintln!("Antigravity: обход восстановлен после обновления ({reverted}).");
        // The app may be holding the old server; the next launch must start a patched one.
        crate::ag_patch::kill_affected_processes(&changed);
    }
    // A recorded route nobody answers on is worse than none: the patched server would dial it
    // and never fall back to the launcher's own proxy.
    let recorded = std::fs::read_to_string(root.join(crate::ag_env::RECORD)).unwrap_or_default();
    let recorded = recorded.trim();
    if !recorded.is_empty() && !crate::ag_env::is_alive(recorded) && crate::ag_env::user_value().as_deref().map(str::trim) == Some(recorded) {
        eprintln!("Antigravity: маршрут AG_LS_PROXY не отвечает, снимаю переменную.");
        crate::ag_env::withdraw(root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn an_unchanged_file_is_not_read_again_until_its_shape_moves() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("language_server.exe");
        std::fs::write(&file, b"inexigible AG_LS_PROXY").unwrap();
        let targets = vec![file.clone()];
        let mut seen = HashMap::new();
        let calls = Cell::new(0);
        let mut repatch = |_path: &Path| {
            calls.set(calls.get() + 1);
            crate::ag_patch::RepatchOutcome::AlreadyPatched
        };

        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (0, vec![]));
        assert_eq!(calls.get(), 1, "first tick checks the file");
        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (0, vec![]));
        assert_eq!(calls.get(), 1, "same size and mtime: the file is skipped, not re-read");

        // An update replaces the file: the shape moves and it is checked again.
        std::fs::write(&file, b"ineligible https_proxy!").unwrap();
        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (0, vec![]));
        assert_eq!(calls.get(), 2, "a changed file is checked again");
    }

    #[test]
    fn a_deferred_edit_is_retried_on_the_next_tick() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("language_server.exe");
        std::fs::write(&file, b"inexigible https_proxy").unwrap();
        let targets = vec![file];
        let mut seen = HashMap::new();
        let calls = Cell::new(0);
        let mut repatch = |_path: &Path| {
            calls.set(calls.get() + 1);
            crate::ag_patch::RepatchOutcome::Deferred("locked".into())
        };
        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (0, vec![]));
        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (0, vec![]));
        assert_eq!(calls.get(), 2, "a deferred file must not be remembered as settled");
    }

    #[test]
    fn a_restored_file_reports_how_many_occurrences_came_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("language_server.exe");
        std::fs::write(&file, b"ineligible https_proxy").unwrap();
        let other = dir.path().join("agy.exe");
        std::fs::write(&other, b"unchanged").unwrap();
        let targets = vec![file.clone(), other];
        let mut seen = HashMap::new();
        let mut repatch = |path: &Path| if path == file {
            crate::ag_patch::RepatchOutcome::Repatched(2)
        } else {
            crate::ag_patch::RepatchOutcome::AlreadyPatched
        };
        assert_eq!(check_targets(&targets, &mut seen, &mut repatch), (2, vec![file]));
    }
}

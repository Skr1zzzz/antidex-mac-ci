//! Antigravity eligibility patch for Antidex.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/patch_binary.rs` (C:/Users/Admin/Desktop/Antigravity-2.41.1,
//! synced by `scripts/ai_unlocker_sync.py`; 2.39.0.2 was the base of the first port).
//!
//! The core patch renames the protobuf field `ineligible` → `inexigible` in Google's
//! binaries (`language_server.exe`, `agy.exe`) and `https_proxy` → `AG_LS_PROXY` so
//! Antidex's private proxy channel wins over the system environment.
//!
//! Implementation is split into focused submodules under `crate::ag`:
//! - `ag::signatures` — byte literals, in-memory replace/count, streaming read-only inspection
//! - `ag::fs` — per-file `PatchLock`, atomic temp+rename, locked-file retry, macOS signing
//! - `ag::targets` — install discovery, target enumeration, sidecars, bundle fingerprinting, updater check
//! - `ag::orchestrate` — single-pass patching, unpatching, repatching, and summary reporting
//! - `ag::status` — read-only UI status snapshot (`AgPatchStatus`)
//!
//! This module re-exports the stable `ag_patch` public API and hosts the contract test suite.

pub use crate::ag::fs::kill_affected_processes;
#[allow(unused_imports)] // Keep the existing re-export surface for internal tooling.
pub use crate::ag::orchestrate::{
    patch_all, patch_all_installs, patch_cli, patch_install,
    patch_install_bundle, repatch_all_installs, repatch_if_needed,
    repatch_targets, unpatch_all, unpatch_eligibility, unpatch_proxy_var, PatchResult,
    PatchSummary, RepatchOutcome,
};
#[allow(unused_imports)] // Keep the existing re-export surface for internal tooling.
pub use crate::ag::signatures::{
    eligibility_field_signatures, inspect, proxy_var_original, proxy_var_rename,
};
pub use crate::ag::status::{patch_status, AgPatchStatus};
#[allow(unused_imports)] // Keep the existing re-export surface for internal tooling.
pub use crate::ag::targets::{
    binary_targets, bundle_binary_targets, cli_targets, describe_targets,
    installs, updater_running,
};

#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use crate::ag::fs::is_permission_err_text;
#[cfg(test)]
use crate::ag::orchestrate::{patch_eligibility, patch_js_for_install, patch_proxy_var};
#[cfg(any(target_os = "macos", test))]
pub use crate::ag::targets::bundle_fingerprint;
#[cfg(test)]
use crate::ag::signatures::{count_occurrences, replace_all};
#[cfg(test)]
use crate::ag::status::mac_status_locations;
#[cfg(test)]
use crate::ag::targets::same_path;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn status_is_scoped_to_the_requested_install_and_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let exe = root.join("Antigravity.exe");
        let missing = patch_status(Some(&exe));
        assert!(!missing.installed && missing.items.is_empty());
        assert_eq!(missing.state, "not_installed");
        fs::write(&exe, b"shell").unwrap();
        let empty = patch_status(Some(&exe));
        assert!(empty.installed && empty.items.is_empty());
        assert_eq!(empty.state, "not_applied");

        let bin = crate::ag_ide_patch::resources_dir(root).join("bin");
        fs::create_dir_all(&bin).unwrap();
        let ls = bin.join("language_server_windows_x64.exe");
        let original = b"ineligible https_proxy";
        fs::write(&ls, original).unwrap();
        for ignored in ["language_server.exe.agnetmp", "agy.exe.bak", "other.exe"] {
            fs::write(bin.join(ignored), b"inexigible AG_LS_PROXY").unwrap();
        }
        assert!(!patch_status(Some(&bin.join("other.exe"))).installed);
        let status = patch_status(Some(&exe));
        assert_eq!(status.state, "not_applied");
        assert_eq!(status.items.len(), 1);
        assert!(!status.items[0].ok);
        assert_eq!(fs::read(&ls).unwrap(), original);

        let cli = root.join("agy.exe");
        fs::write(&cli, b"inexigible AG_LS_PROXY").unwrap();
        let mixed = patch_status(Some(root));
        assert_eq!(mixed.state, "partial");
        assert_eq!(mixed.items.len(), 2);
        assert_eq!(mixed.items.iter().filter(|i| i.ok).count(), 1);
        let single = serde_json::to_value(patch_status(Some(&cli))).unwrap();
        // The machine-wide route lives outside the fixture, so the overall verdict may also be
        // "partial" (a dead AG_LS_PROXY) while every file here is fine. The file verdict is the point.
        assert!(matches!(single["state"].as_str(), Some("applied" | "partial")));
        assert_eq!(single["items"][0]["name"], "agy.exe");
        assert_eq!(single["items"][0]["ok"], true);
        // The install folder is named so two copies stay distinguishable, the full local path is not.
        assert_eq!(single["items"][0]["place"], root.file_name().unwrap().to_string_lossy().to_string());
        assert!(!single.to_string().contains(&root.display().to_string()));
    }

    #[test]
    fn status_handles_split_markers_and_partial_files_in_a_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("Antigravity.app");
        let bin = bundle.join("Contents/Resources/app/extensions/antigravity/bin");
        fs::create_dir_all(&bin).unwrap();
        let path = bin.join("language_server_darwin_arm64");
        let mut bytes = vec![0; 128 * 1024 - 4];
        bytes.extend_from_slice(b"inexigible");
        fs::write(&path, &bytes).unwrap();
        let half = patch_status(Some(&bundle));
        assert_eq!(half.state, "partial");
        assert!(!half.items[0].ok);
        bytes.extend_from_slice(b" AG_LS_PROXY");
        fs::write(&path, &bytes).unwrap();
        fs::write(bin.join("agy-arm64"), b"AG_LS_PROXY inexigible").unwrap();
        let applied = patch_status(Some(&bundle));
        assert!(applied.items.iter().all(|item| item.ok));
        assert!(matches!(applied.state, "applied" | "partial")); // "partial" only for a dead route env
        assert_eq!(applied.items.len(), 2);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn status_prefers_a_current_staged_copy_and_ignores_a_stale_one() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let system = home.join("System Applications");
        let app = home.join("Applications/Antigravity.app");
        let copy = home.join(".antidex/apps/Antigravity.app");
        fs::create_dir_all(&copy).unwrap();
        let locations = || mac_status_locations(&system, Some(home), vec![]);
        assert_eq!(locations(), [copy.clone()]);
        fs::create_dir_all(app.join("Contents")).unwrap();
        let plist = app.join("Contents/Info.plist");
        fs::write(&plist, b"1").unwrap();
        assert_eq!(locations(), [app.clone()]);
        fs::write(copy.with_file_name(".Antigravity.app.stamp"), bundle_fingerprint(&app)).unwrap();
        assert_eq!(locations(), [copy.clone()]);
        fs::write(plist, b"2").unwrap();
        assert_eq!(locations(), [app.clone()]);
        let other = system.join("Antigravity 2.app");
        fs::create_dir_all(&other).unwrap();
        let cli = home.join(".antidex/tools/bin/agy");
        assert_eq!(mac_status_locations(&system, Some(home), vec![other.clone(), cli.clone()]), [other, cli]);
    }

    #[test]
    fn desktop_extraction_requires_a_recognized_legacy_hook() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path().join("Sample.app");
        let resources = inst.join("Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        let asar = resources.join("app.asar");
        let body = "const event = 'SET_INELIGIBLE';";
        let legacy = format!("// [AG_PROXY_HOOK]\nredirect();\n// [/AG_PROXY_HOOK]\n{body}");
        for (source, cleanup) in [
            ("getUserStatus();", false),
            (body, false),
            ("// [AG_PROXY_HOOK]\n// [/AG_PROXY_HOOK]\ngetUserStatus();", false),
            (legacy.as_str(), true),
        ] {
            let header = serde_json::json!({
                "files": {"dist": {"files": {"main.js": {"size": source.len(), "offset": "0"}}}}
            }).to_string();
            let len = header.len() as u32;
            let padded = (len + 3) & !3;
            let mut raw = Vec::new();
            for value in [4, 8 + padded, 4 + padded, len] {
                raw.extend_from_slice(&value.to_le_bytes());
            }
            raw.extend_from_slice(header.as_bytes());
            raw.resize(16 + padded as usize, 0);
            raw.extend_from_slice(source.as_bytes());
            fs::write(&asar, &raw).unwrap();
            assert_eq!(crate::ag_asar::read_asar_entry(&asar, "dist/main.js").unwrap(), source.as_bytes());
            patch_js_for_install(&inst);
            if cleanup {
                assert_eq!(fs::read(resources.join("app.asar.bak")).unwrap(), raw);
                assert_eq!(fs::read_to_string(resources.join("app/dist/main.js")).unwrap(), body);
            } else {
                assert_eq!(fs::read(&asar).unwrap(), raw);
                assert!(!resources.join("app").exists());
                assert!(!resources.join("app.asar.bak").exists());
            }
        }
    }

    #[test]
    fn previously_unpacked_desktop_is_cleaned_once() {
        let dir = tempfile::tempdir().unwrap();
        let resources = crate::ag_ide_patch::resources_dir(dir.path());
        let js = resources.join("app/dist/main.js");
        fs::create_dir_all(js.parent().unwrap()).unwrap();
        fs::write(resources.join("app.asar.bak"), "archive").unwrap();
        let body = "const event = 'SET_INELIGIBLE';";
        fs::write(&js, format!("// [AG_PROXY_HOOK]\nredirect();\n// [/AG_PROXY_HOOK]\n{body}")).unwrap();
        patch_js_for_install(dir.path());
        assert_eq!(fs::read_to_string(&js).unwrap(), body);
        patch_js_for_install(dir.path());
        assert_eq!(fs::read_to_string(&js).unwrap(), body);
    }

    #[test]
    fn eligibility_field_signatures_are_same_length() {
        let (from, to) = eligibility_field_signatures();
        assert_eq!(from.len(), to.len());
        assert_eq!(&from, b"ineligible");
        assert_eq!(&to, b"inexigible");
    }

    #[test]
    fn proxy_var_rename_is_same_length() {
        let (name, bytes) = proxy_var_rename();
        assert_eq!(name.len(), bytes.len());
        let orig = proxy_var_original();
        assert_eq!(orig.len(), bytes.len());
        assert_eq!(&orig, b"https_proxy");
    }

    #[test]
    fn replace_all_counts_every_occurrence() {
        let mut data = b"foo ineligible bar ineligible baz".to_vec();
        let count = replace_all(&mut data, b"ineligible", b"inexigible");
        assert_eq!(count, 2);
        assert!(std::str::from_utf8(&data).unwrap().contains("inexigible"));
        assert!(!std::str::from_utf8(&data).unwrap().contains("ineligible"));
    }

    #[test]
    fn count_occurrences_finds_all() {
        let data = b"abc abc abc";
        assert_eq!(count_occurrences(data, b"abc"), 3);
        assert_eq!(count_occurrences(data, b"xyz"), 0);
    }

    #[test]
    fn patch_eligibility_renames_the_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language_server.exe");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"ineligible").unwrap();
        drop(f);
        let res = patch_eligibility(&path).unwrap();
        assert_eq!(res, PatchResult::Patched(1));
        let data = fs::read(&path).unwrap();
        assert_eq!(&data, b"inexigible");
    }

    #[test]
    fn patch_eligibility_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy.exe");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"ineligible").unwrap();
        drop(f);
        patch_eligibility(&path).unwrap();
        let res = patch_eligibility(&path).unwrap();
        assert_eq!(res, PatchResult::AlreadyPatched);
    }

    #[test]
    fn patch_eligibility_errors_when_signature_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unknown.exe");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"nothing here").unwrap();
        drop(f);
        let err = patch_eligibility(&path).unwrap_err();
        assert!(err.contains("Сигнатура"));
    }

    #[test]
    fn unpatch_eligibility_reverts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language_server.exe");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"ineligible").unwrap();
        drop(f);
        patch_eligibility(&path).unwrap();
        unpatch_eligibility(&path).unwrap();
        let data = fs::read(&path).unwrap();
        assert_eq!(&data, b"ineligible");
    }

    #[test]
    fn patch_proxy_var_renames_the_variable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language_server.exe");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"https_proxy").unwrap();
        drop(f);
        let res = patch_proxy_var(&path).unwrap();
        assert_eq!(res, PatchResult::Patched(1));
        let data = fs::read(&path).unwrap();
        assert_eq!(&data, b"AG_LS_PROXY");
    }

    #[test]
    fn binary_targets_finds_cli_and_desktop_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        #[cfg(target_os = "macos")]
        let resources = root.join("Contents").join("Resources");
        #[cfg(not(target_os = "macos"))]
        let resources = root.join("resources");
        std::fs::create_dir_all(resources.join("bin")).unwrap();
        std::fs::create_dir_all(resources.join("app").join("extensions").join("antigravity").join("bin")).unwrap();
        std::fs::write(root.join(if cfg!(windows) { "agy.exe" } else { "agy" }), b"").unwrap();
        std::fs::write(resources.join("bin").join(if cfg!(windows) { "language_server.exe" } else { "language_server" }), b"").unwrap();
        std::fs::write(resources.join("app").join("extensions").join("antigravity").join("bin").join(
            if cfg!(windows) { "language_server_windows_x64.exe" } else { "language_server" }
        ), b"").unwrap();
        let targets = binary_targets(root);
        assert!(targets.iter().any(|p| p.file_name().unwrap().to_string_lossy().starts_with("agy")));
        assert!(targets.iter().any(|p| p.file_name().unwrap().to_string_lossy().starts_with("language_server")));
    }

    #[test]
    fn single_pass_patch_and_fingerprint_work_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        let bin_dir = dir.path().join("Contents/Resources/bin");
        #[cfg(not(target_os = "macos"))]
        let bin_dir = dir.path().join("resources/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join(if cfg!(windows) { "language_server.exe" } else { "language_server" });
        std::fs::write(&bin, b"abc ineligible def https_proxy ghi").unwrap();

        let fp1 = bundle_fingerprint(dir.path());
        assert!(!fp1.is_empty());

        let s1 = patch_install_bundle(dir.path());
        assert_eq!((s1.ok, s1.failed, s1.bundle_permission_denied), (1, 0, false));
        assert_eq!(std::fs::read(&bin).unwrap(), b"abc inexigible def AG_LS_PROXY ghi");

        // Second pass is idempotent (AlreadyPatched, zero failures)
        let s2 = patch_install_bundle(dir.path());
        assert_eq!((s2.ok, s2.failed), (1, 0));

        // Changing binary size changes fingerprint (triggers APFS clone refresh on upstream update)
        std::fs::write(&bin, b"abc inexigible def AG_LS_PROXY ghi EXTRA").unwrap();
        assert_ne!(fp1, bundle_fingerprint(dir.path()));

        // Permission-denied note gives actionable Russian guidance
        let perm = PatchSummary { ok: 0, failed: 1, last_error: Some("os error 1".into()), bundle_permission_denied: true, ..PatchSummary::empty() };
        assert!(perm.note().contains("обход не применён:"));
        assert!(!perm.note().contains("os error 1"));

        // stderr permission detector catches macOS TCC / POSIX errors from codesign & xattr
        assert!(is_permission_err_text("xattr: [Errno 1] Operation not permitted: '/Applications/Antigravity.app'"));
        assert!(is_permission_err_text("/Applications/Antigravity.app: Permission denied"));
        assert!(!is_permission_err_text("a sealed resource is missing or invalid"));
    }

    /// The desktop sidecars ship with the install and carry no literal at all. Counting them as
    /// failures is what made a complete bypass read as "1 of 3" (measured on Antigravity 44.9.1:
    /// zero ASCII and zero UTF-16 occurrences of `ineligible` in either file).
    #[test]
    fn sidecars_are_listed_but_never_count_as_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Antigravity.exe"), b"shell").unwrap();
        let bin = crate::ag_ide_patch::resources_dir(root).join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("language_server.exe"), b"ineligible https_proxy").unwrap();
        fs::write(bin.join("agy-desktop-helper.exe"), b"MZ sidecar without literals").unwrap();
        fs::write(bin.join("agy-desktop-rtc.exe"), b"MZ go sidecar without literals").unwrap();

        let summary = patch_install(root);
        assert_eq!((summary.ok, summary.failed, summary.not_applicable), (1, 0, 2));
        assert_eq!(summary.note(), "обход применён");

        let status = patch_status(Some(root));
        let sidecars: Vec<_> = status.items.iter().filter(|i| i.state == "none").collect();
        assert_eq!(sidecars.len(), 2);
        assert!(status.items.iter().any(|i| i.state == "ok"));
        // Two sidecars out of three files must not make the card read as half-applied.
        assert!(matches!(status.state, "applied" | "partial"));
        assert!(!status.detail.contains("из 3"));
    }

    #[test]
    fn repatch_tells_a_new_build_apart_from_a_sidecar_and_an_update() {
        let dir = tempfile::tempdir().unwrap();
        let unknown = dir.path().join("language_server.exe");
        fs::write(&unknown, b"nothing familiar").unwrap();
        assert_eq!(repatch_if_needed(&unknown), RepatchOutcome::SignatureMissing);

        let sidecar = dir.path().join("agy-desktop-helper.exe");
        fs::write(&sidecar, b"nothing familiar").unwrap();
        assert_eq!(repatch_if_needed(&sidecar), RepatchOutcome::NotApplicable);

        // An update puts Google's literals back: the rename must be re-applied.
        let updated = dir.path().join("language_server_windows_x64.exe");
        fs::write(&updated, b"a ineligible b https_proxy c").unwrap();
        // One occurrence of the field: that is what "repatched" counts.
        assert_eq!(repatch_if_needed(&updated), RepatchOutcome::Repatched(1));
        assert_eq!(fs::read(&updated).unwrap(), b"a inexigible b AG_LS_PROXY c");
        assert_eq!(repatch_if_needed(&updated), RepatchOutcome::AlreadyPatched);
    }

    /// A build whose proxy literal moved still unlocks: the note must not claim a failure, and must
    /// not stay silent about the missing route either. The summary has to know the difference: it
    /// used to report every success as "the route is there", so this note was unreachable (I4).
    #[test]
    fn a_missing_proxy_literal_is_reported_softly() {
        let dir = tempfile::tempdir().unwrap();
        let bin = crate::ag_ide_patch::resources_dir(dir.path()).join("bin");
        fs::create_dir_all(&bin).unwrap();
        let bin = bin.join("language_server.exe");
        fs::write(&bin, b"only ineligible here").unwrap();
        let summary = patch_install(dir.path());
        assert_eq!((summary.ok, summary.failed), (1, 0));
        assert_eq!(summary.proxy_var, 0);
        assert_eq!(summary.note(), "обход применён; в этой сборке нет отдельной переменной маршрута");
        assert_eq!(fs::read(&bin).unwrap(), b"only inexigible here");
    }

    /// The other half of I4: with the literal present the plain note stays plain.
    #[test]
    fn a_present_proxy_literal_keeps_the_note_and_counts_the_route() {
        let dir = tempfile::tempdir().unwrap();
        let bin = crate::ag_ide_patch::resources_dir(dir.path()).join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("language_server.exe"), b"ineligible https_proxy").unwrap();
        let summary = patch_install(dir.path());
        assert_eq!((summary.ok, summary.failed, summary.proxy_var), (1, 0, 1));
        assert_eq!(summary.note(), "обход применён");
    }

    /// I6 applies to the way back too: the client may be running when the bypass is turned off.
    #[test]
    fn unpatch_proxy_var_round_trips_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("language_server.exe");
        fs::write(&bin, b"a AG_LS_PROXY b").unwrap();
        assert_eq!(unpatch_proxy_var(&bin), Ok(PatchResult::Patched(1)));
        assert_eq!(fs::read(&bin).unwrap(), b"a https_proxy b");
        assert_eq!(unpatch_proxy_var(&bin), Ok(PatchResult::AlreadyPatched));
    }

    /// Two installs carry the same file names. Without a label the card showed six rows for two
    /// files, and "Проверено файлов — 2" beside them read as a miscount.
    #[test]
    fn two_installs_are_labelled_and_grouped_apart() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["antigravity", "Antigravity-Google"] {
            let root = dir.path().join(name);
            let bin = crate::ag_ide_patch::resources_dir(&root).join("bin");
            fs::create_dir_all(&bin).unwrap();
            fs::write(root.join("Antigravity.exe"), b"shell").unwrap();
            fs::write(bin.join("language_server.exe"), b"inexigible AG_LS_PROXY").unwrap();
            fs::write(bin.join("agy-desktop-rtc.exe"), b"MZ no literals").unwrap();

            let status = patch_status(Some(&root));
            assert_eq!(status.items.len(), 2, "one real file and one sidecar");
            assert!(status.items.iter().all(|item| item.place == name), "{:?}", status.items.first().map(|i| &i.place));
            // The count names what it covers instead of leaving a bare number beside three rows.
            // A dead machine-wide route replaces the sentence, and that lives outside the fixture.
            if status.env.state != "dead" {
                assert!(status.detail.contains("Файлов с проверкой — 1"), "{}", status.detail);
                assert!(status.detail.contains("Служебных файлов без проверки — 1"), "{}", status.detail);
            }
        }
    }

    /// A copy someone made by hand (`…exe.rv`, `…exe.bak`) is not a second target: it doubled the
    /// rows and the counts on a real machine after a manual revert.
    #[test]
    fn hand_made_copies_do_not_double_the_targets() {
        let dir = tempfile::tempdir().unwrap();
        let bin = crate::ag_ide_patch::resources_dir(dir.path()).join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("language_server.exe"), b"ineligible https_proxy").unwrap();
        fs::write(bin.join("agy-desktop-rtc.exe"), b"MZ no literals").unwrap();
        for copy in ["language_server.exe.rv", "language_server.exe.bak", "agy-desktop-rtc.exe.rv"] {
            fs::write(bin.join(copy), b"ineligible https_proxy").unwrap();
        }

        let names: Vec<String> =
            binary_targets(dir.path()).iter().filter_map(|p| p.file_name()?.to_str().map(str::to_owned)).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.iter().all(|n| n.ends_with(".exe")), "{names:?}");
        assert_eq!(patch_status(Some(dir.path())).items.len(), 2);
    }

    /// The guard's watch list: no sidecars (they never carry the literal), and the shared CLI
    /// appears once even though both installs would otherwise name it.
    #[test]
    fn the_watch_list_skips_sidecars_and_lists_a_shared_path_once() {
        use crate::ag::orchestrate::watch_targets;
        let dir = tempfile::tempdir().unwrap();
        let ls = dir.path().join("language_server.exe");
        let cli = dir.path().join("agy.exe");
        let helper = dir.path().join("agy-desktop-helper.exe");
        let targets = watch_targets(vec![ls.clone(), helper, cli.clone(), ls.clone(), cli]);
        assert_eq!(targets, vec![ls, dir.path().join("agy.exe")]);
    }

    #[test]
    fn installs_are_deduplicated_and_need_an_exe() {
        // The fixture cannot change the real environment; this only guards the filter shape.
        for inst in installs() {
            assert!(inst.join("Antigravity.exe").is_file(), "{}", inst.display());
        }
        let mut seen: Vec<&PathBuf> = Vec::new();
        for inst in installs().iter() {
            assert!(!seen.iter().any(|other| same_path(other, inst)));
            seen.push(inst);
        }
    }

    #[test]
    fn repatch_defers_and_preserves_version_b_across_every_race_window() {
        use crate::ag::orchestrate::repatch_with_hooks;

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("language_server.exe");
        // Same byte length for version A and version B so size-only checks would miss the update!
        let ver_a = b"VER_A__ ineligible https_proxy __END_A";
        let ver_b = b"VER_B__ ineligible https_proxy __END_B";
        let ver_b_patched = b"VER_B__ inexigible AG_LS_PROXY __END_B";
        assert_eq!(ver_a.len(), ver_b.len());

        // 1. A replaced by B immediately after read.
        fs::write(&bin, ver_a).unwrap();
        let outcome = repatch_with_hooks(
            &bin,
            true,
            &|| false,
            &|p| { fs::write(p, ver_b).unwrap(); },
            &|_| {},
            &|_| {},
        );
        assert!(matches!(outcome, RepatchOutcome::Deferred(_)), "{outcome:?}");
        assert_eq!(fs::read(&bin).unwrap(), ver_b, "version B must survive after-read swap");
        // No leftover temp files.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        // Next attempt re-reads and patches version B.
        assert_eq!(repatch_if_needed(&bin), RepatchOutcome::Repatched(1));
        assert_eq!(fs::read(&bin).unwrap(), ver_b_patched);

        // 2. A replaced by same-size B right AFTER the last pre-rename check (displaced & restored!).
        fs::write(&bin, ver_a).unwrap();
        let outcome = repatch_with_hooks(
            &bin,
            true,
            &|| false,
            &|_| {},
            &|p| { fs::write(p, ver_b).unwrap(); },
            &|_| {},
        );
        assert!(matches!(outcome, RepatchOutcome::Deferred(_)), "{outcome:?}");
        assert_eq!(fs::read(&bin).unwrap(), ver_b, "version B must be restored if swapped before rename");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(repatch_if_needed(&bin), RepatchOutcome::Repatched(1));
        assert_eq!(fs::read(&bin).unwrap(), ver_b_patched);

        // 3. Updater becomes active between read and write.
        let active = std::cell::Cell::new(false);
        fs::write(&bin, ver_a).unwrap();
        let outcome = repatch_with_hooks(
            &bin,
            true,
            &|| active.get(),
            &|_| active.set(true),
            &|_| {},
            &|_| {},
        );
        assert!(matches!(outcome, RepatchOutcome::Deferred(_)), "{outcome:?}");
        assert_eq!(fs::read(&bin).unwrap(), ver_a);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        // 4. Before retry after a lock error, version B replaces version A: retry must NOT write stale A!
        fs::write(&bin, ver_a).unwrap();
        #[cfg(windows)]
        {
            use crate::ag::fs::{sha256_bytes, write_binary_checked_with_hooks, WriteError};
            use std::os::windows::fs::OpenOptionsExt;
            let orig_hash = sha256_bytes(ver_a);
            let patched_a = b"VER_A__ inexigible AG_LS_PROXY __END_A";
            let holder = std::cell::RefCell::new(Some(
                fs::OpenOptions::new().read(true).share_mode(0).open(&bin).unwrap(),
            ));
            let err = write_binary_checked_with_hooks(
                &bin,
                patched_a,
                &orig_hash,
                &|| false,
                &|_| {},
                &|p| {
                    // Closing holder releases the lock, then the updater writes version B before retry.
                    holder.borrow_mut().take();
                    fs::write(p, ver_b).unwrap();
                },
            )
            .unwrap_err();
            assert!(matches!(err, WriteError::Conflict(_)), "{err:?}");
            assert_eq!(fs::read(&bin).unwrap(), ver_b, "retry after lock must preserve version B");
        }
        // Next attempt re-reads and patches B cleanly.
        fs::write(&bin, ver_b).unwrap();
        assert_eq!(repatch_if_needed(&bin), RepatchOutcome::Repatched(1));
        assert_eq!(fs::read(&bin).unwrap(), ver_b_patched);
    }
}

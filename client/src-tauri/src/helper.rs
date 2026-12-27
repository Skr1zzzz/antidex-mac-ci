//! The only privileged operations exposed to the desktop are typed firewall changes.
//! The service rebuilds all scripts and policy data from its own installed binary.
use serde::Serialize;

pub const HELPER_VERSION: u32 = 1;
pub const SERVICE_NAME: &str = "AntidexHelper";
pub const PIPE_NAME: &str = r"\\.\pipe\AntidexHelper";
pub const INSTALL_DIR: &str = r"C:\Program Files\Antidex";

#[derive(Default, Debug, Serialize)]
pub struct HelperStatus {
    pub supported: bool,
    pub installed: bool,
    pub running: bool,
    pub up_to_date: bool,
    pub version: u32,
}

#[cfg(not(windows))]
pub fn status() -> HelperStatus {
    HelperStatus::default()
}

#[cfg(not(windows))]
pub fn install() -> Result<HelperStatus, String> {
    Ok(status())
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    cleanup_current_user_strict, install, install_elevated, run_service, status, uninstall_elevated,
};
#[cfg(windows)]
pub(crate) use windows::{set_strict_rules, sync_cage_rule};

#[cfg(any(windows, test))]
mod protocol {
    use crate::{cage, connect};
    use serde::{Deserialize, Serialize};
    use serde_json::{json, Value};
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    pub const MAX_REQUEST: usize = 512 * 1024;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Change {
        name: String,
        legacy_name: String,
        paths: Vec<PathBuf>,
        generation: String,
    }

    #[derive(Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Request {
        Ping {},
        SetStrictRules {
            changes: Vec<Change>,
            user_profile: PathBuf,
            users_root: PathBuf,
        },
        SyncCageRule {
            exe: PathBuf,
            relay: Option<cage::Relay>,
            saved_port: u16,
        },
        CleanupUserRules {
            owner_tag: String,
            user_profile: PathBuf,
        },
    }

    pub enum Action {
        Ping,
        Strict(Value),
        Cage {
            exe: String,
            relay: Option<cage::Relay>,
            saved_port: u16,
        },
        Cleanup(Value),
    }

    // These values come from the connected Windows identity, never from JSON.
    pub struct Caller {
        pub profile: PathBuf,
        pub tag: String,
        pub windows: PathBuf,
    }

    fn valid_tag(tag: &str) -> bool {
        tag.len() == 8
            && tag
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn safe_id(s: &str) -> bool {
        !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }

    fn same(a: &Path, b: &Path) -> bool {
        connect::exe_key(a) == connect::exe_key(b)
    }

    fn local(path: &Path) -> bool {
        #[cfg(windows)]
        {
            use std::path::{Component, Prefix};
            // Exclude UNC, device namespaces and alternate data streams before opening anything.
            if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
                || path.to_string_lossy().chars().skip(2).any(|c| c == ':')
            {
                return false;
            }
        }
        path.is_absolute()
    }

    fn executable(path: &Path, system: &Path, cage: bool) -> Option<PathBuf> {
        if !local(path) || !path.extension()?.eq_ignore_ascii_case("exe") {
            return None;
        }
        let real = dunce::canonicalize(path).ok()?;
        if !local(&real) || !real.is_file() || !real.extension()?.eq_ignore_ascii_case("exe") {
            return None;
        }
        let name = real.file_name()?;
        if name.eq_ignore_ascii_case("antidex-helper.exe")
            || name.eq_ignore_ascii_case("anon-client.exe") != cage
            || path.file_name()?.eq_ignore_ascii_case("anon-client.exe") != cage
            || path.file_name()?.eq_ignore_ascii_case("antidex-helper.exe")
        {
            return None;
        }
        let key = connect::exe_key(&real);
        if key.starts_with(r"c:\windows\")
            || key.starts_with(&format!("{}\\", connect::exe_key(system)))
        {
            return None;
        }
        Some(real)
    }

    pub fn parse(bytes: &[u8]) -> Option<Request> {
        if bytes.len() > MAX_REQUEST {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }

    impl Request {
        pub fn validate(self, caller: &Caller) -> Option<Action> {
            let profile = &caller.profile;
            let root = profile.parent()?;
            if !local(profile) || root.parent().is_none() || !valid_tag(&caller.tag) {
                return None;
            }
            match self {
                Self::Ping {} => Some(Action::Ping),
                Self::SetStrictRules {
                    mut changes,
                    user_profile,
                    users_root,
                } => {
                    if changes.is_empty()
                        || !same(&user_profile, profile)
                        || !same(&users_root, root)
                    {
                        return None;
                    }
                    let mut names = HashSet::new();
                    for change in &mut changes {
                        let (tag, id) = change
                            .name
                            .strip_prefix(connect::RULE_PREFIX)?
                            .split_once('-')?;
                        if !valid_tag(tag)
                            || tag != caller.tag
                            || !safe_id(id)
                            || !names.insert(change.name.to_ascii_lowercase())
                            || !safe_id(&change.generation)
                        {
                            return None;
                        }
                        // A legacy alias cannot designate a different card or an owner-scoped set.
                        if !change.legacy_name.is_empty()
                            && (connect::legacy_name_of(&change.name)? != change.legacy_name
                                || id.split_once('-').is_some_and(|(prefix, _)| {
                                    valid_tag(&prefix.to_ascii_lowercase())
                                }))
                        {
                            return None;
                        }
                        for path in &mut change.paths {
                            *path = executable(path, &caller.windows, false)?;
                            if connect::path_belongs_to_other_user(path.to_str()?, Some(profile)) {
                                return None;
                            }
                            // Preserve the launcher's exclusions for Defender, WindowsApps
                            // and the helper's own installation folder across the privilege boundary.
                            #[cfg(windows)]
                            connect::strict_allowed(path, &std::env::current_exe().ok()?).ok()?;
                        }
                    }
                    Some(Action::Strict(json!({
                        "changes": changes, "user_profile": profile, "users_root": root,
                        "remote": connect::REMOTE_NOT_LOOPBACK,
                    })))
                }
                Self::SyncCageRule {
                    exe,
                    relay,
                    saved_port,
                } => {
                    if relay.is_some_and(|r| !r.host.is_private() || r.port < 1024) {
                        return None;
                    }
                    let path = executable(&exe, &caller.windows, true)?;
                    Some(Action::Cage {
                        exe: path.to_str()?.into(),
                        relay,
                        saved_port,
                    })
                }
                Self::CleanupUserRules {
                    owner_tag,
                    user_profile,
                } => {
                    if !valid_tag(&owner_tag)
                        || owner_tag != caller.tag
                        || !same(&user_profile, profile)
                    {
                        return None;
                    }
                    Some(Action::Cleanup(
                        json!({ "owner_tag": owner_tag, "user_profile": profile }),
                    ))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::protocol::*;
    use serde_json::{json, Value};

    fn fixture() -> (tempfile::TempDir, Caller, Value) {
        let temp = tempfile::tempdir().unwrap();
        let profile = dunce::canonicalize(temp.path()).unwrap().join("Alice");
        std::fs::create_dir(&profile).unwrap();
        let exe = profile.join("editor.exe");
        std::fs::write(&exe, b"fixture").unwrap();
        let caller = Caller {
            windows: profile.join("Windows"),
            profile,
            tag: "0123abcd".into(),
        };
        let request = json!({
            "op": "set_strict_rules", "user_profile": caller.profile, "users_root": caller.profile.parent(),
            "changes": [{"name": "Antidex strict 0123abcd-editor", "legacy_name": "Antidex strict editor",
                "paths": [exe], "generation": "group-42"}]
        });
        (temp, caller, request)
    }

    fn validate(v: &Value, caller: &Caller) -> Option<Action> {
        parse(&serde_json::to_vec(v).unwrap())?.validate(caller)
    }

    #[test]
    fn only_typed_requests_and_server_owned_remote_policy() {
        let (_temp, caller, mut data) = fixture();
        assert!(matches!(
            validate(&json!({"op":"ping"}), &caller),
            Some(Action::Ping)
        ));
        let Some(Action::Strict(value)) = validate(&data, &caller) else {
            panic!()
        };
        assert_eq!(value["remote"], crate::connect::REMOTE_NOT_LOOPBACK);
        assert_eq!(value["changes"], data["changes"]);
        data["remote"] = json!("*");
        assert!(validate(&data, &caller).is_none());
        assert!(parse(br#"{"op":"run","script":"anything"}"#).is_none());
        assert!(parse(&vec![b' '; MAX_REQUEST + 1]).is_none());
    }

    #[test]
    fn reject_other_owners_invalid_rule_names_legacy_aliases_and_generations() {
        let (_temp, caller, data) = fixture();
        for (key, bad) in [
            ("name", "Antidex strict editor"),
            ("name", "Antidex strict 0123ABCD-editor"),
            ("name", "Antidex strict 0123abcz-editor"),
            ("name", "Antidex strict deadbeef-editor"),
            ("name", "Antidex strict 0123abcd-*"),
            ("legacy_name", "Windows"),
            ("legacy_name", "Antidex strict deadbeef-editor"),
            ("generation", "bad;exit"),
            ("generation", &"a".repeat(65)),
        ] {
            let mut request = data.clone();
            request["changes"][0][key] = json!(bad);
            assert!(validate(&request, &caller).is_none(), "{key}: {bad}");
        }
    }

    #[test]
    fn every_path_must_be_an_existing_non_system_executable() {
        let (_temp, caller, data) = fixture();
        std::fs::create_dir(&caller.windows).unwrap();
        for file in [
            "Windows/cmd.exe",
            "ANON-client.exe",
            "antidex-helper.exe",
            "editor.cmd",
            "missing.exe",
        ] {
            let path = caller.profile.join(file);
            if file != "missing.exe" {
                std::fs::write(&path, []).unwrap();
            }
            let mut request = data.clone();
            request["changes"][0]["paths"]
                .as_array_mut()
                .unwrap()
                .push(json!(path));
            assert!(validate(&request, &caller).is_none(), "{file}");
        }
        let other_profile = caller.profile.parent().unwrap().join("Bob");
        std::fs::create_dir(&other_profile).unwrap();
        let other_exe = other_profile.join("editor.exe");
        std::fs::write(&other_exe, []).unwrap();
        let mut request = data;
        request["changes"][0]["paths"] = json!([other_exe]);
        assert!(validate(&request, &caller).is_none());
        request["changes"][0]["paths"] = json!([r"C:\Windows\System32\cmd.exe"]);
        assert!(validate(&request, &caller).is_none());
        request["changes"][0]["paths"] = json!([]);
        assert!(validate(&request, &caller).is_some());
    }

    #[test]
    fn cleanup_requires_the_callers_tag_and_profile() {
        let (_temp, caller, _) = fixture();
        let mut v =
            json!({"op":"cleanup_user_rules","owner_tag":caller.tag,"user_profile":caller.profile});
        let Some(Action::Cleanup(payload)) = validate(&v, &caller) else {
            panic!()
        };
        assert_eq!(payload["owner_tag"], caller.tag);
        for bad in ["01234xyz", "deadbeef", "0000000", "0123ABCD"] {
            v["owner_tag"] = json!(bad);
            assert!(validate(&v, &caller).is_none());
        }
        v["owner_tag"] = json!(caller.tag);
        v["user_profile"] = json!(caller.profile.parent());
        assert!(validate(&v, &caller).is_none());
    }

    #[test]
    fn cage_allows_only_the_client_and_a_private_high_port_or_removal() {
        let (_temp, caller, _) = fixture();
        let exe = caller.profile.join("Anon-Client.exe");
        std::fs::write(&exe, []).unwrap();
        let mut v = json!({"op":"sync_cage_rule","exe":exe,"saved_port":5000,"relay":null});
        let Some(Action::Cage {
            exe: actual,
            relay: None,
            saved_port: 5000,
        }) = validate(&v, &caller)
        else {
            panic!()
        };
        assert_eq!(std::path::Path::new(&actual), exe);
        for (host, port, ok) in [
            ("192.168.1.1", 1024, true),
            ("172.31.0.1", 5000, true),
            ("10.1.2.3", 65535, true),
            ("172.32.0.1", 5000, false),
            ("127.0.0.1", 5000, false),
            ("192.168.1.1", 80, false),
            ("8.8.8.8", 5000, false),
        ] {
            v["relay"] = json!({"host":host,"port":port});
            assert_eq!(validate(&v, &caller).is_some(), ok);
        }
        v["relay"] = Value::Null;
        v["exe"] = json!(caller.profile.join("editor.exe"));
        assert!(validate(&v, &caller).is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_helper_has_the_same_ipc_shape() {
        assert_eq!(
            serde_json::to_value(super::status()).unwrap(),
            json!({
                "supported":false,"installed":false,"running":false,"up_to_date":false,"version":0
            })
        );
    }
}

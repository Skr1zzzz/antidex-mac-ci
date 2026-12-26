//! The team's build only: own-proxy profiles packed into the FULL admin installer
//! (`<resources>/admin-extras/`, put there by `scripts/release.py --admin-extras`). They are never in the repo,
//! the user build or the public update channel. On start the admin app adds what is new, once: the names already
//! added are remembered in `admin-extras.json`, so something the person deleted does not come back.
use crate::profiles::{Profile, Store};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Deserialize)]
struct PackedProfile {
    name: String,
    /// host:port:login:password (or any form parse_proxy reads)
    proxy: String,
}

const DONE: &str = "admin-extras.json";

/// What was added before. No file = nothing yet; a file that cannot be read = None, and then nothing is added,
/// so a damaged record never brings back what the person deleted.
fn done(root: &Path) -> Option<BTreeSet<String>> {
    match std::fs::read(root.join(DONE)) {
        Ok(bytes) => serde_json::from_slice(&bytes).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(BTreeSet::new()),
        Err(_) => None,
    }
}

/// Written next to the final name and renamed over it: a crash mid-write leaves the old record whole.
fn save_done(root: &Path, seen: &BTreeSet<String>) {
    let Ok(json) = serde_json::to_vec(seen) else { return };
    let tmp = root.join(format!("{DONE}.tmp"));
    if std::fs::write(&tmp, json).is_ok() {
        std::fs::rename(&tmp, root.join(DONE)).ok();
    }
}

/// Adds the packed profiles to `list` (saved through `store`). Returns how many were added.
pub fn apply(extras: &Path, root: &Path, store: &Store, list: &std::sync::Mutex<Vec<Profile>>) -> usize {
    if !extras.is_dir() {
        return 0;
    }
    let Some(mut seen) = done(root) else { return 0 };
    let mut added = 0;
    if let Some(packed) = std::fs::read(extras.join("profiles.json")).ok().and_then(|b| serde_json::from_slice::<Vec<PackedProfile>>(&b).ok()) {
        let mut l = list.lock().unwrap();
        for p in packed {
            let key = format!("profile:{}", p.name);
            if seen.contains(&key) || l.iter().any(|x| x.name == p.name) {
                seen.insert(key);
                continue;
            }
            let Some(proxy) = crate::profiles::parse_proxy(&p.proxy) else { continue };
            l.push(Profile {
                id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
                name: crate::profile_name(&p.name),
                proxy: Some(proxy),
                created: crate::now(),
                country: String::new(),
                exit_ip: String::new(),
                programs: Vec::new(),
            });
            seen.insert(key);
            added += 1;
        }
        if added > 0 {
            store.save(&l).ok();
        }
    }
    save_done(root, &seen);
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_packed_items_once_and_never_brings_back_a_deleted_one() {
        let root = std::env::temp_dir().join(format!("extras-{}", uuid::Uuid::new_v4().simple()));
        let extras = root.join("res");
        std::fs::create_dir_all(&extras).unwrap();
        std::fs::write(extras.join("profiles.json"), r#"[{"name":"Мой прокси (UA)","proxy":"203.0.113.9:8080:u:p"},{"name":"Битый","proxy":"nope"}]"#).unwrap();
        let store = Store::new(&root);
        let list = std::sync::Mutex::new(store.load());
        assert_eq!(apply(&extras, &root, &store, &list), 1);
        {
            let l = list.lock().unwrap();
            assert_eq!(l.len(), 1);
            assert_eq!(l[0].name, "Мой прокси (UA)");
            assert_eq!(l[0].proxy.as_ref().unwrap().port, 8080);
        }
        assert_eq!(store.load().len(), 1, "saved to disk");
        // started again: nothing new; the person deletes the profile: it stays deleted
        assert_eq!(apply(&extras, &root, &store, &list), 0);
        list.lock().unwrap().clear();
        assert_eq!(apply(&extras, &root, &store, &list), 0);
        assert!(list.lock().unwrap().is_empty());
        // a damaged record: nothing is re-added
        std::fs::write(root.join(DONE), b"{not json").unwrap();
        assert_eq!(apply(&extras, &root, &store, &list), 0);
        assert!(list.lock().unwrap().is_empty());
        // no extras folder (the user build, an update installer): nothing happens
        assert_eq!(apply(&root.join("missing"), &root, &store, &list), 0);
        std::fs::remove_dir_all(root).ok();
    }
}

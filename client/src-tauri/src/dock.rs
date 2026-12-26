//! Change only the selected app in a fresh Dock export. The first export remains an emergency backup.
#![cfg(any(target_os = "macos", test))]
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use std::path::{Path, PathBuf};
use plist::{Dictionary, Value};
use crate::{e, R};

const DEFAULTS: &str = "/usr/bin/defaults";
const DOCK_DOMAIN: &str = "com.apple.dock";
const INVALID: &str = "Не удалось прочитать значки Dock. Панель оставлена без изменений.";

/// `file://` URL of an app bundle as the Dock stores it: the path with every byte outside the unreserved set and `/`
/// escaped, and a trailing slash for the bundle folder.
pub fn file_url(path: &Path) -> String {
    let mut url = String::from("file://");
    for byte in path.to_string_lossy().bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            url.push(byte as char);
        } else {
            url.push_str(&format!("%{byte:02X}"));
        }
    }
    if !url.ends_with('/') {
        url.push('/');
    }
    url
}

/// The path behind a `file://` URL: percent-decoded, without the trailing slash. None for anything else.
pub fn url_path(url: &str) -> Option<String> {
    let rest = url.strip_prefix("file://")?;
    let bytes = rest.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = rest.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let path = String::from_utf8(out).ok()?;
    Some(path.trim_end_matches('/').to_string())
}

/// Whether a Dock tile's URL is the app bundle at `app`.
pub fn is_app_tile(url: &str, app: &Path) -> bool {
    url_path(url).is_some_and(|path| path == app.to_string_lossy().trim_end_matches('/'))
}


fn backup_path(home: &Path) -> PathBuf { home.join(".antidex/dock-backup.plist") }
fn state_path(home: &Path) -> PathBuf { home.join(".antidex/dock-slots.plist") }

fn tiles(domain: &mut Value) -> R<&mut Vec<Value>> {
    domain.as_dictionary_mut().and_then(|d| d.get_mut("persistent-apps"))
        .and_then(Value::as_array_mut).ok_or_else(|| INVALID.into())
}

fn tile_url(tile: &Value) -> Option<&str> {
    let mut field = tile;
    for key in ["tile-data", "file-data", "_CFURLString"] { field = field.as_dictionary()?.get(key)?; }
    field.as_string()
}

fn tile(path: &Path, label: &str) -> Value {
    let mut file = Dictionary::new();
    file.insert("_CFURLString".into(), file_url(path).into());
    file.insert("_CFURLStringType".into(), 15_i64.into());
    let mut data = Dictionary::new();
    data.insert("file-data".into(), Value::Dictionary(file));
    data.insert("file-label".into(), label.into());
    data.insert("file-type".into(), 41_i64.into());
    let mut tile = Dictionary::new();
    tile.insert("tile-type".into(), "file-tile".into());
    tile.insert("tile-data".into(), Value::Dictionary(data));
    Value::Dictionary(tile)
}

fn find(items: &[Value], path: &Path) -> Option<usize> {
    items.iter().position(|v| tile_url(v).is_some_and(|url| is_app_tile(url, path)))
}

// Store the entire original tile, including opaque bookmarks, as a plist. Empty = added by us.
fn replace(items: &mut Vec<Value>, slots: &mut Dictionary, app: &Path, launcher: &Path, label: &str) -> R<()> {
    let key = file_url(launcher);
    if find(items, launcher).is_some() {
        return if slots.contains_key(&key) { Ok(()) } else { Err("Значок уже есть в Dock.".into()) };
    }
    let new = tile(launcher, label);
    let original = if let Some(i) = find(items, app) {
        vec![std::mem::replace(&mut items[i], new)]
    } else {
        items.push(new);
        Vec::new()
    };
    slots.insert(key, Value::Array(original));
    Ok(())
}

fn undo(items: &mut Vec<Value>, slots: &mut Dictionary, launcher: &Path) -> R<()> {
    let key = file_url(launcher);
    let original = slots.get(&key).and_then(Value::as_array).ok_or(INVALID)?;
    // Follow a moved launcher, never overwrite a different tile at its former position.
    if let Some(i) = find(items, launcher) {
        if let Some(old) = original.first().filter(|v| !items.iter().any(|t| tile_url(t) == tile_url(v))) {
            items[i] = old.clone();
        } else {
            items.remove(i);
        }
    }
    slots.remove(&key);
    Ok(())
}

fn load(home: &Path) -> R<Dictionary> {
    if state_path(home).exists() {
        return Value::from_file(state_path(home)).map_err(e)?.into_dictionary().ok_or_else(|| INVALID.into());
    }
    let mut slots = Dictionary::new();
    // Import the previous single-app state without rolling back unrelated Dock preferences.
    let legacy = home.join(".antidex/dock-state.json");
    if legacy.exists() {
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(legacy).map_err(e)?).map_err(e)?;
        let app = Path::new(saved["program"].as_str().ok_or(INVALID)?);
        let launcher = Path::new(saved["launcher"].as_str().ok_or(INVALID)?);
        let mut backup = Value::from_file(backup_path(home)).map_err(e)?;
        let old = tiles(&mut backup)?;
        slots.insert(file_url(launcher), Value::Array(find(old, app).map(|i| old[i].clone()).into_iter().collect()));
    }
    Ok(slots)
}

pub fn swapped_for(home: &Path, launcher: &Path) -> bool {
    load(home).is_ok_and(|slots| slots.contains_key(&file_url(launcher)))
}

fn run(program: &str, args: &[&str]) -> R<()> {
    let out = std::process::Command::new(program).args(args).output().map_err(e)?;
    if out.status.success() { Ok(()) } else { Err("Не удалось обновить Dock.".into()) }
}

fn save(home: &Path, slots: &Dictionary) -> R<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(home.join(".antidex")).map_err(e)?;
    Value::Dictionary(slots.clone()).to_writer_binary(&mut tmp).map_err(e)?;
    tmp.persist(state_path(home)).map_err(e)?;
    Ok(())
}

fn edit(home: &Path, restoring: bool, change: impl FnOnce(&mut Vec<Value>, &mut Dictionary) -> R<()>) -> R<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().map_err(|_| INVALID)?;
    let dir = home.join(".antidex");
    std::fs::create_dir_all(&dir).map_err(e)?;
    let work = tempfile::tempdir_in(dir).map_err(e)?;
    let file = work.path().join("dock.plist");
    let path = file.to_str().ok_or(INVALID)?;
    run(DEFAULTS, &["export", DOCK_DOMAIN, path])?;
    let mut domain = Value::from_file(&file).map_err(e)?;
    if !backup_path(home).exists() { std::fs::copy(&file, backup_path(home)).map_err(e)?; }
    let previous = load(home)?;
    let mut slots = previous.clone();
    change(tiles(&mut domain)?, &mut slots)?;
    domain.to_file_binary(&file).map_err(e)?;
    // Keep recovery information across a failed import or interrupted restart.
    if !restoring { save(home, &slots)?; }
    if let Err(err) = run(DEFAULTS, &["import", DOCK_DOMAIN, path]) {
        if !restoring { save(home, &previous)?; }
        return Err(err);
    }
    if restoring { save(home, &slots)?; }
    run("/usr/bin/killall", &["Dock"])
}

pub fn swap(home: &Path, program: &Path, launcher: &Path, label: &str) -> R<()> {
    edit(home, false, |items, slots| replace(items, slots, program, launcher, label))
}

pub fn restore(home: &Path, launcher: &Path) -> R<()> {
    edit(home, true, |items, slots| undo(items, slots, launcher))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restores_one_slot_in_the_current_order_and_keeps_bookmarks() {
        let (a,b,x,y) = (Path::new("/A.app"),Path::new("/B.app"),Path::new("/X.app"),Path::new("/Y.app"));
        let mut first = tile(a,"A");
        first.as_dictionary_mut().unwrap().insert("opaque".into(), Value::Data(vec![0,255]));
        let mut items = vec![first.clone(), "spacer".into(), tile(b,"B")];
        let mut slots = Dictionary::new();
        replace(&mut items,&mut slots,a,x,"X").unwrap();
        replace(&mut items,&mut slots,b,y,"Y").unwrap();
        assert_eq!((find(&items,x),find(&items,y)),(Some(0),Some(2)));
        items.insert(0,"user edit".into());
        items.swap(1,2);
        undo(&mut items,&mut slots,x).unwrap();
        assert_eq!(items, vec!["user edit".into(), "spacer".into(), first, tile(y,"Y")]);
        assert_eq!(slots.len(),1);
        undo(&mut items,&mut slots,y).unwrap();
        assert_eq!(items[3],tile(b,"B"));
    }

    #[test]
    fn newly_added_or_removed_tile_never_replaces_a_neighbour() {
        let mut items = vec!["spacer".into()];
        let mut slots = Dictionary::new();
        let launch = Path::new("/Launcher.app");
        replace(&mut items,&mut slots,Path::new("/A.app"),launch,"X").unwrap();
        undo(&mut items,&mut slots,launch).unwrap();
        assert_eq!(items,vec![Value::from("spacer")]);
        replace(&mut items,&mut slots,Path::new("/A.app"),launch,"X").unwrap();
        items.pop();
        undo(&mut items,&mut slots,launch).unwrap();
        assert_eq!(items.len(),1);
    }
    #[test]
    fn file_urls_escape_spaces_and_keep_the_folder_slash() {
        let app = Path::new("/Applications/Antigravity.app");
        assert_eq!(file_url(app), "file:///Applications/Antigravity.app/");
        let launcher = Path::new("/Users/Ivan Petrov/Applications/Antigravity (Antidex).app");
        assert_eq!(file_url(launcher), "file:///Users/Ivan%20Petrov/Applications/Antigravity%20%28Antidex%29.app/");
        assert_eq!(file_url(Path::new("/Applications/Яндекс.app")), "file:///Applications/%D0%AF%D0%BD%D0%B4%D0%B5%D0%BA%D1%81.app/");
    }

    #[test]
    fn a_dock_url_decodes_back_to_the_path() {
        assert_eq!(url_path("file:///Users/Ivan%20Petrov/Applications/Antigravity%20%28Antidex%29.app/").as_deref(),
            Some("/Users/Ivan Petrov/Applications/Antigravity (Antidex).app"));
        assert_eq!(url_path("https://example.com/"), None);
        assert_eq!(url_path("file:///bad%zz"), None, "a broken escape is not a path");
        let launcher = Path::new("/Users/Ivan Petrov/Applications/Antigravity (Antidex).app");
        assert!(is_app_tile("file:///Users/Ivan%20Petrov/Applications/Antigravity%20%28Antidex%29.app/", launcher));
        assert!(!is_app_tile("file:///Applications/Antigravity.app/", launcher));
        assert!(!is_app_tile("file:///Applications/Antigravity.app/", Path::new("/Applications/Antigravity")), "a prefix is not the app");
    }

}

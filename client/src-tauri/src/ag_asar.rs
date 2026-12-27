//! ASAR archive read/rewrite for Antidex's Antigravity patch.
//!
//! ADAPTED FROM: C:/Users/Admin/Desktop/Antigravity-2.39.0.2/src/asar.rs
//!
//! Antigravity Desktop ships as an Electron app; its JS lives inside `app.asar`.
//! This module reads and rewrites a single packed file without unpacking the whole
//! archive, so `patch_ide` can tweak `dist/main.js` inside the archive.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(test)]
use std::io::Write;
use std::path::{Component, Path};

const MAX_HEADER_BYTES: u64 = 16 << 20;
const MAX_BUFFERED_ENTRY: u64 = 64 << 20;
const MAX_PAYLOAD_BYTES: u64 = 2 << 30;

struct AsarHeader {
    tree: serde_json::Value,
    base_offset: u64,
    file_len: u64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or unsafe ASAR entry")
}

fn read_header(file: &mut File) -> Option<AsarHeader> {
    let file_len = file.metadata().ok()?.len();
    let mut raw = [0u8; 16];
    file.read_exact(&mut raw).ok()?;
    let field = |i: usize| u64::from(u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()));
    let (header_size, json_len) = (field(4), field(12));
    let padded = (json_len + 3) & !3;
    let base_offset = 8 + header_size;
    // The two Chromium Pickle lengths include their respective four-byte fields.
    // Validate the entire envelope and the physical file before allocating.
    if field(0) != 4 || json_len == 0 || json_len > MAX_HEADER_BYTES
        || header_size != 8 + padded || field(8) != 4 + padded
        || file_len.checked_sub(base_offset)? > MAX_PAYLOAD_BYTES
    {
        return None;
    }
    let mut bytes = vec![0; usize::try_from(json_len).ok()?];
    file.read_exact(&mut bytes).ok()?;
    let tree: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    tree.get("files")?.as_object()?;
    if tree.get("link").is_some() {
        return None;
    }
    Some(AsarHeader { tree, base_offset, file_len })
}

/// Every key is exactly one portable file name. Reject Windows aliases, device
/// names and alternate streams even when inspecting an archive on Unix.
fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.encode_utf16().count() > 255 || name.ends_with(['.', ' '])
        || name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
        || !matches!(Path::new(name).components().next(), Some(Component::Normal(_)))
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        && !["COM", "LPT"].iter().any(|&prefix| {
            stem.strip_prefix(prefix).is_some_and(|s| matches!(s,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
        })
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Junctions and other reparse points can redirect traversal too.
        if meta.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn plain_metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_link(&meta) || !(meta.is_dir() || meta.is_file()) => Err(invalid()),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Check existing components, including dangling links, before touching a
/// previously unpacked install. Missing leaves may be created by the caller.
pub(crate) fn plain_path(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else { return false };
    if !matches!(plain_metadata(root), Ok(Some(m)) if m.is_dir()) {
        return false;
    }
    let mut at = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else { return false };
        if !name.to_str().is_some_and(valid_name) {
            return false;
        }
        at.push(name);
        if plain_metadata(&at).is_err() {
            return false;
        }
    }
    true
}

fn open_regular(path: &Path) -> io::Result<File> {
    if !plain_metadata(path)?.is_some_and(|meta| meta.is_file()) {
        return Err(invalid());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if is_link(&meta) || !meta.is_file() {
        return Err(invalid());
    }
    Ok(file)
}

fn packed_range(node: &serde_json::Value, base: u64, file_len: u64) -> Option<(u64, u64)> {
    if node.get("link").is_some() || node.get("files").is_some()
        || node.get("unpacked").is_some_and(|v| v.as_bool() != Some(false))
    {
        return None;
    }
    let size = node.get("size")?.as_u64()?;
    let offset = node.get("offset")?.as_str()?.parse::<u64>().ok()?;
    let start = base.checked_add(offset)?;
    (start.checked_add(size)? <= file_len).then_some((start, size))
}

/// Reads a single packed file without unpacking the archive.
pub fn read_asar_entry(app_asar: &Path, rel_path: &str) -> Option<Vec<u8>> {
    let mut file = open_regular(app_asar).ok()?;
    let header = read_header(&mut file)?;
    read_entry(&mut file, &header, rel_path)
}

fn read_entry(file: &mut File, header: &AsarHeader, rel_path: &str) -> Option<Vec<u8>> {
    let mut node = &header.tree;
    for part in rel_path.split('/') {
        if !valid_name(part) || node.get("link").is_some() {
            return None;
        }
        node = node.get("files")?.get(part)?;
    }
    let (start, size) = packed_range(node, header.base_offset, header.file_len)?;
    if size > MAX_BUFFERED_ENTRY {
        return None;
    }
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0; usize::try_from(size).ok()?];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn copy_exact(src: &mut File, dest: &mut File, size: u64) -> io::Result<()> {
    if io::copy(&mut src.take(size), dest)? != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn entry_is_executable(entry: &serde_json::Value) -> bool {
    entry.get("executable").and_then(|v| v.as_bool()) == Some(true)
}

#[cfg(unix)]
fn apply_executable_permission(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(perms.mode() | 0o111);
    file.set_permissions(perms)
}

#[cfg(not(unix))]
fn apply_executable_permission(_file: &File) -> io::Result<()> {
    Ok(())
}

fn extract_entry(
    file: &mut File,
    header: &AsarHeader,
    entry: &serde_json::Value,
    path: &Path,
    remaining: &mut u64,
    required_unpacked: &mut Vec<(std::path::PathBuf, u64)>,
) -> io::Result<()> {
    if entry.get("link").is_some() {
        return Err(invalid());
    }
    if let Some(files) = entry.get("files") {
        fs::create_dir(path)?;
        for (name, child) in files.as_object().ok_or_else(invalid)? {
            if !valid_name(name) {
                return Err(invalid());
            }
            extract_entry(file, header, child, &path.join(name), remaining, required_unpacked)?;
        }
    } else if entry.get("unpacked").and_then(|u| u.as_bool()) == Some(true) {
        let size = entry.get("size").and_then(|s| s.as_u64()).ok_or_else(invalid)?;
        required_unpacked.push((path.to_path_buf(), size));
    } else {
        let (start, size) = packed_range(entry, header.base_offset, header.file_len).ok_or_else(invalid)?;
        *remaining = remaining.checked_sub(size).ok_or_else(invalid)?;
        file.seek(SeekFrom::Start(start))?;
        let mut output = File::create_new(path)?;
        copy_exact(file, &mut output, size)?;
        if entry_is_executable(entry) {
            apply_executable_permission(&output)?;
        }
    }
    Ok(())
}

/// Merge only ordinary files and directories into the private staging tree.
/// Never follow a source link or overwrite a packed entry through an alias.
fn copy_dir_all(src: &Path, dst: &Path, remaining: &mut u64, depth: usize) -> io::Result<()> {
    if depth > 64 || !plain_metadata(src)?.is_some_and(|m| m.is_dir()) {
        return Err(invalid());
    }
    match plain_metadata(dst)? {
        None => fs::create_dir(dst)?,
        Some(meta) if meta.is_dir() => {}
        _ => return Err(invalid()),
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(valid_name) {
            return Err(invalid());
        }
        let source = entry.path();
        let target = dst.join(name);
        if plain_metadata(&source)?.ok_or_else(invalid)?.is_dir() {
            copy_dir_all(&source, &target, remaining, depth + 1)?;
        } else {
            let mut input = open_regular(&source)?;
            let meta = input.metadata()?;
            *remaining = remaining.checked_sub(meta.len()).ok_or_else(invalid)?;
            let mut output = File::create_new(&target)?;
            copy_exact(&mut input, &mut output, meta.len())?;
            output.set_permissions(meta.permissions())?;
        }
    }
    Ok(())
}

/// Publish only a complete tree. On validation failure the private staging
/// directory is discarded, leaving the original archive and installation intact.
pub fn extract_asar(app_asar: &Path, app_dir: &Path) -> bool {
    extract_checked(app_asar, app_dir).is_ok()
}

fn extract_checked(app_asar: &Path, app_dir: &Path) -> io::Result<()> {
    let parent = app_asar.parent().ok_or_else(invalid)?;
    let bak = app_asar.with_extension("asar.bak");
    if app_dir.parent() != Some(parent) || !plain_path(parent, app_asar)
        || !plain_path(parent, app_dir) || plain_metadata(app_dir)?.is_some()
        || plain_metadata(&bak)?.is_some()
    {
        return Err(invalid());
    }
    let mut file = open_regular(app_asar)?;
    let header = read_header(&mut file).ok_or_else(invalid)?;
    let stage = tempfile::Builder::new().prefix(".asar-").tempdir_in(parent)?;
    let fresh = stage.path().join("app");
    let mut remaining = MAX_PAYLOAD_BYTES;
    let mut required_unpacked = Vec::new();
    extract_entry(&mut file, &header, &header.tree, &fresh, &mut remaining, &mut required_unpacked)?;
    drop(file);
    let unpacked = app_asar.with_extension("asar.unpacked");
    if plain_metadata(&unpacked)?.is_some() {
        copy_dir_all(&unpacked, &fresh, &mut remaining, 0)?;
    }
    for (target_path, expected_size) in &required_unpacked {
        let Some(meta) = plain_metadata(target_path)? else {
            return Err(invalid());
        };
        if !meta.is_file() || meta.len() != *expected_size {
            return Err(invalid());
        }
    }
    if plain_metadata(app_dir)?.is_some() || plain_metadata(&bak)?.is_some() {
        return Err(invalid());
    }
    fs::rename(&fresh, app_dir)?;
    if let Err(e) = fs::rename(app_asar, bak) {
        let _ = fs::rename(app_dir, &fresh);
        return Err(e);
    }
    Ok(())
}

/// Keep ranges, not copies of every packed sibling. A malicious header may
/// reference the same large byte range many times.
#[cfg(test)]
enum Blob {
    Original { start: u64, size: u64 },
    Updated,
}

#[cfg(test)]
struct Rebuild<'a> {
    base_offset: u64,
    file_len: u64,
    target: &'a str,
    updated_len: u64,
    offset: u64,
    blobs: Vec<Blob>,
}

#[cfg(test)]
impl Rebuild<'_> {
    fn visit(&mut self, node: &mut serde_json::Value, prefix: &str) -> io::Result<()> {
        if node.get("link").is_some() {
            return Err(invalid());
        }
        if let Some(files) = node.get_mut("files") {
            for (name, child) in files.as_object_mut().ok_or_else(invalid)? {
                if !valid_name(name) {
                    return Err(invalid());
                }
                let next = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                self.visit(child, &next)?;
            }
            return Ok(());
        }
        if node.get("unpacked").and_then(|u| u.as_bool()) == Some(true) {
            return Ok(());
        }
        let (start, size) = packed_range(node, self.base_offset, self.file_len).ok_or_else(invalid)?;
        let len = if prefix == self.target {
            node.as_object_mut().ok_or_else(invalid)?.remove("integrity");
            self.blobs.push(Blob::Updated);
            self.updated_len
        } else {
            self.blobs.push(Blob::Original { start, size });
            size
        };
        node["offset"] = self.offset.to_string().into();
        node["size"] = len.into();
        self.offset = self.offset.checked_add(len).filter(|&n| n <= MAX_PAYLOAD_BYTES).ok_or_else(invalid)?;
        Ok(())
    }
}

/// Rewrites a single packed file atomically, streaming unchanged siblings.
#[cfg(test)]
pub fn rewrite_asar_entry(
    app_asar: &Path,
    rel_path: &str,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<bool, String> {
    let mut file = open_regular(app_asar).map_err(|e| e.to_string())?;
    let mut header = read_header(&mut file).ok_or("ASAR: invalid header")?;
    let original = read_entry(&mut file, &header, rel_path)
        .ok_or_else(|| format!("ASAR: entry not found: {rel_path}"))?;
    let updated = transform(&original)?;
    if updated == original {
        return Ok(false);
    }
    drop(original);
    if updated.len() as u64 > MAX_BUFFERED_ENTRY {
        return Err("ASAR: entry too large".into());
    }
    let mut rebuild = Rebuild {
        base_offset: header.base_offset, file_len: header.file_len, target: rel_path,
        updated_len: updated.len() as u64, offset: 0, blobs: Vec::new(),
    };
    rebuild.visit(&mut header.tree, "").map_err(|e| e.to_string())?;
    let mut json = serde_json::to_vec(&header.tree).map_err(|e| e.to_string())?;
    if json.len() as u64 > MAX_HEADER_BYTES {
        return Err("ASAR: header too large".into());
    }
    let len = json.len() as u32;
    let padded = (len + 3) & !3;
    json.resize(padded as usize, 0);
    let write_archive = || -> io::Result<()> {
        let mut out = tempfile::NamedTempFile::new_in(app_asar.parent().ok_or_else(invalid)?)?;
        for field in [4, 8 + padded, 4 + padded, len] {
            out.write_all(&field.to_le_bytes())?;
        }
        out.write_all(&json)?;
        for blob in rebuild.blobs {
            match blob {
                Blob::Updated => out.write_all(&updated)?,
                Blob::Original { start, size } => {
                    file.seek(SeekFrom::Start(start))?;
                    copy_exact(&mut file, out.as_file_mut(), size)?;
                }
            }
        }
        drop(file);
        out.persist(app_asar).map_err(|e| e.error)?;
        Ok(())
    };
    write_archive().map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn archive(meta: &serde_json::Value, payload: &[u8]) -> Vec<u8> {
        let json = serde_json::to_vec(meta).unwrap();
        let len = json.len() as u32;
        let padded = (len + 3) & !3;
        let mut raw = Vec::new();
        for field in [4, 8 + padded, 4 + padded, len] {
            raw.extend_from_slice(&field.to_le_bytes());
        }
        raw.extend(json);
        raw.resize(16 + padded as usize, 0);
        raw.extend_from_slice(payload);
        raw
    }

    #[test]
    fn rejects_unsafe_components_and_links_without_publishing_a_partial_tree() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let outside = dir.path().join("outside");
        fs::write(&outside, b"untouched").unwrap();
        let data = json!({"size": 1, "offset": "0"});
        for name in [
            "", ".", "..", ".. ", "../outside", r"..\outside", "a/b", r"a\b",
            "/absolute", "C:outside", r"C:\outside", r"\\server\share", "file:stream",
            "NUL.txt", "com1", "tail.", "bad\0name", "a?b", &"x".repeat(256), outside.to_str().unwrap(),
        ] {
            let tree = json!({"files": {"a": data, "nested": {"files": {(name): data}}}});
            let raw = archive(&tree, b"x");
            fs::write(&asar, &raw).unwrap();
            assert!(!extract_asar(&asar, &app), "accepted {name:?}");
            assert_eq!(fs::read(&asar).unwrap(), raw);
            assert_eq!(fs::read(&outside).unwrap(), b"untouched");
            assert!(!app.exists() && !dir.path().join("app.asar.bak").exists());
        }
        let link = json!({"files": {"nested": {"link": "../outside", "unpacked": true}}});
        fs::write(&asar, archive(&link, b"")).unwrap();
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn unpacked_tree_cannot_redirect_through_a_symlink_or_junction() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let unpacked = dir.path().join("app.asar.unpacked");
        let outside = dir.path().join("outside");
        fs::create_dir(&unpacked).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), b"private").unwrap();
        fs::write(&asar, archive(&json!({"files": {}}), b"")).unwrap();
        let link = unpacked.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J", "link", r"..\outside"])
            .current_dir(&unpacked).output().unwrap().status.success());
        assert!(!plain_path(dir.path(), &link.join("file")));
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists() && asar.is_file());
        assert_eq!(fs::read(outside.join("file")).unwrap(), b"private");
        fs::rename(&link, &app).unwrap();
        assert!(!extract_asar(&asar, &app));
        assert!(asar.is_file());

        // A previous installation can already contain an unpacked, redirected subtree.
        let resources = crate::ag_ide_patch::resources_dir(dir.path());
        fs::create_dir_all(resources.join("app")).unwrap();
        fs::rename(&app, resources.join("app/dist")).unwrap();
        fs::write(resources.join("app.asar.bak"), b"archive").unwrap();
        let legacy = "// [AG_PROXY_HOOK]\nredirect();\n// [/AG_PROXY_HOOK]\nconst event = 'SET_INELIGIBLE';";
        fs::write(outside.join("main.js"), legacy).unwrap();
        assert!(resources.join("app/dist/main.js").is_file());
        crate::ag::orchestrate::patch_js_for_install(dir.path());
        assert_eq!(fs::read_to_string(outside.join("main.js")).unwrap(), legacy);
        assert!(!outside.join("main.js.ag_backup").exists());
    }

    #[test]
    fn extraction_merges_ordinary_unpacked_files_without_replacing_packed_ones() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let unpacked = dir.path().join("app.asar.unpacked/dist");
        fs::create_dir_all(&unpacked).unwrap();
        fs::write(unpacked.join("addon"), b"extra").unwrap();
        let tree = json!({"files": {"dist": {"files": {
            "main.js": {"size": 3, "offset": "0"},
            "addon": {"size": 5, "unpacked": true}
        }}}});
        let raw = archive(&tree, b"abc");
        fs::write(&asar, &raw).unwrap();
        fs::write(unpacked.join("main.js"), b"duplicate").unwrap();
        assert!(!extract_asar(&asar, &app));
        fs::remove_file(unpacked.join("main.js")).unwrap();
        assert!(extract_asar(&asar, &app));
        assert_eq!(fs::read(app.join("dist/main.js")).unwrap(), b"abc");
        assert_eq!(fs::read(app.join("dist/addon")).unwrap(), b"extra");
        assert_eq!(fs::read(asar.with_extension("asar.bak")).unwrap(), raw);
    }

    #[test]
    fn rejects_missing_or_truncated_unpacked_files_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let bak = dir.path().join("app.asar.bak");
        let unpacked_dist = dir.path().join("app.asar.unpacked/dist");
        let tree = json!({"files": {"dist": {"files": {
            "main.js": {"size": 3, "offset": "0"},
            "addon": {"size": 5, "unpacked": true}
        }}}});
        let raw = archive(&tree, b"abc");
        fs::write(&asar, &raw).unwrap();

        // 1. Missing app.asar.unpacked directory entirely.
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists() && !bak.exists() && fs::read(&asar).unwrap() == raw);

        // 2. Unpacked directory present, but required file missing.
        fs::create_dir_all(&unpacked_dist).unwrap();
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists() && !bak.exists() && fs::read(&asar).unwrap() == raw);

        // 3. Required unpacked file truncated (3 bytes instead of 5).
        fs::write(unpacked_dist.join("addon"), b"ext").unwrap();
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists() && !bak.exists() && fs::read(&asar).unwrap() == raw);

        // 4. Required unpacked file oversized (6 bytes instead of 5).
        fs::write(unpacked_dist.join("addon"), b"extras").unwrap();
        assert!(!extract_asar(&asar, &app));
        assert!(!app.exists() && !bak.exists() && fs::read(&asar).unwrap() == raw);

        // 5. Complete matching unpacked file succeeds.
        fs::write(unpacked_dist.join("addon"), b"extra").unwrap();
        assert!(extract_asar(&asar, &app));
        assert_eq!(fs::read(app.join("dist/addon")).unwrap(), b"extra");
        assert_eq!(fs::read(&bak).unwrap(), raw);
    }

    #[test]
    fn malformed_lengths_and_overflowing_ranges_fail_before_allocation_or_writes() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let valid = archive(&json!({"files": {"js": {"size": 1, "offset": "0"}}}), b"x");
        for field in [0, 4, 8, 12] {
            let mut raw = valid.clone();
            raw[field..field + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            fs::write(&asar, raw).unwrap();
            assert!(read_asar_entry(&asar, "js").is_none());
            assert!(!extract_asar(&asar, &app));
        }
        for (size, offset) in [(u64::MAX, "0"), (1, "18446744073709551615"), (2, "0"), (1, "-1")] {
            let tree = json!({"files": {"js": {"size": size, "offset": offset}}});
            fs::write(&asar, archive(&tree, b"x")).unwrap();
            assert!(read_asar_entry(&asar, "js").is_none());
            assert!(!extract_asar(&asar, &app));
            assert!(!app.exists());
        }
    }

    #[test]
    fn reads_a_file_out_of_the_archive_without_unpacking() {
        let dir = tempfile::tempdir().unwrap();
        let asar_path = dir.path().join("app.asar");
        let pkg = br#"{"name":"demo"}"#;
        let main_js = b"console.log('orig');";
        let meta = serde_json::json!({
            "files": {
                "package.json": { "size": pkg.len(), "offset": "0" },
                "dist": {
                    "files": {
                        "main.js": { "size": main_js.len(), "offset": pkg.len().to_string() }
                    }
                }
            }
        });
        let json_bytes = serde_json::to_vec(&meta).unwrap();
        let pad = (4 - (json_bytes.len() % 4)) % 4;
        let padded_len = json_bytes.len() + pad;
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&((8 + padded_len) as u32).to_le_bytes());
        raw.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
        raw.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&json_bytes);
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(pkg);
        raw.extend_from_slice(main_js);
        fs::write(&asar_path, raw).unwrap();

        let got = read_asar_entry(&asar_path, "package.json").expect("package.json");
        assert_eq!(got, pkg);
        let main = read_asar_entry(&asar_path, "dist/main.js").expect("dist/main.js");
        assert_eq!(main, main_js);
    }

    #[test]
    fn rewrite_asar_entry_updates_target_and_preserves_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let asar_path = dir.path().join("app.asar");
        let pkg = br#"{"name":"demo"}"#;
        let main_js = b"console.log('orig');";
        let meta = serde_json::json!({
            "files": {
                "package.json": { "size": pkg.len(), "offset": "0" },
                "src": {
                    "files": {
                        "main.js": {
                            "size": main_js.len(),
                            "offset": pkg.len().to_string()
                        }
                    }
                }
            }
        });
        let json_bytes = serde_json::to_vec(&meta).unwrap();
        let pad = (4 - (json_bytes.len() % 4)) % 4;
        let padded_len = json_bytes.len() + pad;
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&((8 + padded_len) as u32).to_le_bytes());
        raw.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
        raw.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&json_bytes);
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(pkg);
        raw.extend_from_slice(main_js);
        fs::write(&asar_path, raw).unwrap();

        let changed = rewrite_asar_entry(&asar_path, "src/main.js", |orig| {
            let mut out = b"/* hdr */\n".to_vec();
            out.extend_from_slice(orig);
            Ok(out)
        })
        .unwrap();
        assert!(changed);
        assert_eq!(read_asar_entry(&asar_path, "package.json").unwrap(), pkg);
        assert_eq!(
            read_asar_entry(&asar_path, "src/main.js").unwrap(),
            b"/* hdr */\nconsole.log('orig');"
        );

        let unchanged = rewrite_asar_entry(&asar_path, "src/main.js", |orig| Ok(orig.to_vec())).unwrap();
        assert!(!unchanged);
    }

    #[test]
    fn extraction_restores_executable_flag_for_packed_files() {
        let dir = tempfile::tempdir().unwrap();
        let asar = dir.path().join("app.asar");
        let app = dir.path().join("app");
        let exec_meta = json!({"size": 4, "offset": "0", "executable": true});
        let plain_meta = json!({"size": 4, "offset": "4"});
        assert!(entry_is_executable(&exec_meta));
        assert!(!entry_is_executable(&plain_meta));
        assert!(!entry_is_executable(&json!({"size": 4, "offset": "4", "executable": false})));

        let tree = json!({"files": {"bin": {"files": {
            "tool": exec_meta,
            "data": plain_meta
        }}}});
        fs::write(&asar, archive(&tree, b"TOOLdata")).unwrap();
        assert!(extract_asar(&asar, &app));
        assert_eq!(fs::read(app.join("bin/tool")).unwrap(), b"TOOL");
        assert_eq!(fs::read(app.join("bin/data")).unwrap(), b"data");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tool_mode = fs::metadata(app.join("bin/tool")).unwrap().permissions().mode();
            let data_mode = fs::metadata(app.join("bin/data")).unwrap().permissions().mode();
            assert_ne!(tool_mode & 0o111, 0, "expected executable bits on bin/tool: {tool_mode:o}");
            assert_eq!(data_mode & 0o111, 0, "expected no executable bits on bin/data: {data_mode:o}");
        }
    }
}

//! agy uses its own OAuth document, separate from the desktop instance.
//! Keep decrypted data inside this module. The only public identity is the email.
use super::config;
use crate::R;
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const INVALID: &str = "Не удалось проверить запись Antigravity. Обнови вход в Cockpit Tools.";
const LOGIN: &str = "Сначала войди в agy через терминал Antidex и повтори переключение.";

fn path(home: &Path) -> PathBuf {
    home.join(".gemini/antigravity-cli/antigravity-oauth-token")
}

fn document(s: &str) -> R<Value> {
    let v: Value = serde_json::from_str(s.trim_start_matches('\u{feff}')).map_err(|_| LOGIN)?;
    if !v["token"].is_object() || !v["auth_method"].is_string() {
        return Err(LOGIN.into());
    }
    Ok(v)
}

#[cfg(all(windows, not(test)))]
fn unified_read() -> Option<String> {
    use windows_sys::Win32::Security::Credentials::{CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC};
    let target: Vec<u16> = "gemini:antigravity-unified\0".encode_utf16().collect();
    let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return None;
    }
    let text = unsafe {
        let cred = &*ptr;
        if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            None
        } else {
            let bytes = std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
    };
    unsafe { CredFree(ptr as *const _) };
    text
}

#[cfg(not(all(windows, not(test))))]
fn unified_read() -> Option<String> {
    None
}

#[cfg(all(windows, not(test)))]
fn unified_write(json_text: &str) -> R<()> {
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    let mut target: Vec<u16> = "gemini:antigravity-unified\0".encode_utf16().collect();
    let mut user: Vec<u16> = "antigravity-unified\0".encode_utf16().collect();
    let mut bytes = json_text.as_bytes().to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: unsafe { std::mem::zeroed() },
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: user.as_mut_ptr(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err("Не удалось обновить токен agy в хранилище Windows.".into());
    }
    Ok(())
}

#[cfg(not(all(windows, not(test))))]
fn unified_write(_json_text: &str) -> R<()> {
    Ok(())
}

pub(super) fn email(home: &Path) -> Option<String> {
    if let Some(raw) = unified_read() {
        if let Ok(data) = document(&raw) {
            if let Some(e) = data["id_token_email"].as_str().filter(|s| !s.is_empty()) {
                return Some(e.to_owned());
            }
        }
    }
    let data = document(&config::read(&path(home)).ok()?).ok()?;
    data["id_token_email"].as_str().filter(|s| !s.is_empty()).map(str::to_owned)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    #[cfg(windows)]
    volume: u32,
    #[cfg(windows)]
    index_high: u32,
    #[cfg(windows)]
    index_low: u32,
    #[cfg(windows)]
    created_low: u32,
    #[cfg(windows)]
    created_high: u32,
    #[cfg(not(windows))]
    dev: u64,
    #[cfg(not(windows))]
    ino: u64,
}

fn file_id(file: &std::fs::File) -> Option<FileId> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        (ok != 0).then_some(FileId {
            volume: info.dwVolumeSerialNumber,
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
            created_low: info.ftCreationTime.dwLowDateTime,
            created_high: info.ftCreationTime.dwHighDateTime,
        })
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().ok()?;
        Some(FileId { dev: meta.dev(), ino: meta.ino() })
    }
}

/// agy does not expose a Responses endpoint. Observe only new warning/error lines in its own
/// diagnostic log while automatic switching is enabled. Never retain or forward their contents.
#[derive(Clone, Copy, Default)]
pub(super) struct Limits {
    offset: Option<u64>,
    file_id: Option<FileId>,
}

impl Limits {
    /// Record history once, before the CLI can append its first warning.
    pub fn prime(&mut self, home: &Path) {
        if self.offset.is_some() {
            return;
        }
        let log = path(home).with_file_name("cli.log");
        match std::fs::File::open(&log) {
            Ok(file) => {
                if let Ok(meta) = file.metadata() {
                    if meta.is_file() {
                        self.offset = Some(meta.len());
                        self.file_id = file_id(&file);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.offset = Some(0);
                self.file_id = None;
            }
            _ => {}
        }
    }

    pub fn poll(&mut self, home: &Path) -> bool {
        use std::io::{Read, Seek, SeekFrom};
        const CHUNK: u64 = 65536;
        const MAX_SCAN: u64 = 4 * 1024 * 1024;
        const MAX_LINE: usize = 65536;
        static ERROR: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
            regex::bytes::Regex::new(r"^[WE]\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ [\w.-]+\.go:\d+\] (?i:.*\b(?:resource_?exhausted|quota[ _](?:exceeded|exhausted)|rate_limit_exceeded|too many requests|(?:http|status|code)[ :=]+429)\b)").unwrap()
        });

        let Some(old) = self.offset else {
            self.prime(home);
            return false;
        };
        let Ok(mut f) = std::fs::File::open(path(home).with_file_name("cli.log")) else {
            return false;
        };
        let Ok(meta) = f.metadata() else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let current_id = file_id(&f);
        let replaced = self.file_id.is_some() && current_id.is_some() && self.file_id != current_id;
        let end = meta.len();
        let mut cursor = if replaced || old > end {
            0
        } else if old == end {
            if self.file_id.is_none() {
                self.file_id = current_id;
            }
            return false;
        } else {
            old
        };
        self.file_id = current_id;
        // Scan sequentially in bounded chunks so bursts > 64 KiB or replaced logs never skip 429s (#426).
        let target_end = end.min(cursor.saturating_add(MAX_SCAN));
        if f.seek(SeekFrom::Start(cursor)).is_err() {
            return false;
        }
        let mut carry = Vec::new();
        let mut carry_start = cursor;
        let mut matched = false;
        while cursor < target_end {
            let want = (target_end - cursor).min(CHUNK) as usize;
            let mut buf = vec![0u8; want];
            let Ok(n) = f.read(&mut buf) else {
                break;
            };
            if n == 0 {
                break;
            }
            cursor += n as u64;
            let mut start = 0usize;
            for (idx, &b) in buf[..n].iter().enumerate() {
                if b == b'\n' {
                    let piece = &buf[start..idx];
                    let line_matched = if carry.is_empty() {
                        ERROR.is_match(piece)
                    } else {
                        if carry.len() < MAX_LINE {
                            let take = piece.len().min(MAX_LINE - carry.len());
                            carry.extend_from_slice(&piece[..take]);
                        }
                        let hit = ERROR.is_match(&carry);
                        carry.clear();
                        hit
                    };
                    matched |= line_matched;
                    start = idx + 1;
                    carry_start = cursor - (n - start) as u64;
                }
            }
            if start < n {
                if carry.is_empty() {
                    carry_start = cursor - (n - start) as u64;
                }
                if carry.len() < MAX_LINE {
                    let tail = &buf[start..n];
                    let take = tail.len().min(MAX_LINE - carry.len());
                    carry.extend_from_slice(&tail[..take]);
                }
            }
        }
        self.offset = Some(if carry.is_empty() { cursor } else { carry_start });
        matched
    }
}

/// Extract the most recent conversation UUID from the tail of agy's cli.log.
pub(super) fn last_conversation_id(home: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    static CONV: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:convID=|conversation )([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})").unwrap()
    });
    let mut f = std::fs::File::open(path(home).with_file_name("cli.log")).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(128 * 1024);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    CONV.captures_iter(&text).last().and_then(|c| c.get(1)).map(|m| m.as_str().to_owned())
}

/// Signal Antidex-launched agy.exe processes to reload the new account in the same terminal window
/// and automatically resume the active conversation.
pub(super) fn signal_relaunch(home: &Path) {
    let processes = crate::connect::sys::processes();
    let exes = crate::connect::sys::exes();
    let Ok(launched) = crate::LAUNCHED.lock() else { return };
    let pids: Vec<u32> = exes
        .iter()
        .filter(|(_, key)| key.ends_with(r"\agy.exe"))
        .filter(|(pid, exe)| {
            launched.iter().any(|(card, item)| {
                let expected = match card.as_str() {
                    "agy" => item.agy_exe.as_ref() == Some(exe),
                    "terminal" => item.tree_exes.contains(exe),
                    _ => false,
                };
                expected && crate::loopback::in_live_launch(*pid, item.root, std::process::id(), || processes.clone())
            })
        })
        .map(|(pid, _)| *pid)
        .collect();
    drop(launched);
    if pids.is_empty() {
        return;
    }
    let sig = path(home).with_file_name(".antidex-switch");
    let conv_id = last_conversation_id(home).unwrap_or_default();
    if std::fs::write(&sig, conv_id.as_bytes()).is_err() {
        return;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
        for pid in pids {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    TerminateProcess(h, 0);
                    CloseHandle(h);
                }
            }
        }
    }
}

/// The number in agy's glog prefix is not a Windows PID. Reject ambiguous attribution:
/// all live agy processes must be in verified terminal trees on the same Antidex relay.
pub(super) fn active_relay() -> Option<u16> {
    let processes = crate::connect::sys::processes();
    let exes = crate::connect::sys::exes();
    let launched = crate::LAUNCHED.lock().ok()?;
    let mut relay = None;
    for (pid, exe) in exes.iter().filter(|(_, key)| key.ends_with(r"\agy.exe")) {
        let Some((_, instance)) = launched.iter().find(|(card, item)| {
            let expected = match card.as_str() {
                "agy" => item.agy_exe.as_ref() == Some(exe),
                "terminal" => item.tree_exes.contains(exe),
                _ => false,
            };
            expected && crate::loopback::in_live_launch(*pid, item.root, std::process::id(), || processes.clone())
        }) else {
            continue;
        };
        if relay.is_some_and(|p| p != instance.port) {
            return None;
        }
        relay = Some(instance.port);
    }
    relay.filter(|p| {
        crate::server_connection::own_ports().contains(p)
            && crate::loopback::loopback_allowed(*p, &|pid| pid == std::process::id())
    })
}

#[derive(Deserialize)]
struct Envelope {
    version: u8,
    kind: String,
    algorithm: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    email: String,
    #[serde(default)]
    disabled: bool,
    token: Token,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: String,
    token_type: String,
    email: Option<String>,
    expiry_timestamp: Option<i64>,
    expires_in: Option<i64>,
}

fn decrypt(bytes: &[u8], key: &str) -> R<Record> {
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if envelope.kind != "antigravity" || envelope.algorithm != "AES-256-GCM" || envelope.version != 1 {
        return Err(INVALID.into());
    }
    let decode = |s: &str| STANDARD.decode(s.trim()).map_err(|_| INVALID);
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &decode(key)?).map_err(|_| INVALID)?);
    let nonce = Nonce::try_assume_unique_for_key(&decode(&envelope.nonce)?).map_err(|_| INVALID)?;
    let mut buffer = decode(&envelope.ciphertext)?;
    let data = key.open_in_place(nonce, Aad::empty(), &mut buffer).map_err(|_| INVALID)?;
    serde_json::from_slice(data).map_err(|_| INVALID.into())
}

fn selected_optional(home: &Path, id: &str, email: &str) -> R<Option<Token>> {
    if !id.starts_with("antigravity_") || !super::accounts::valid_id(id) {
        return Err(INVALID.into());
    }
    let dir = home.join(".cockpit_tools");
    let account_path = dir.join("accounts").join(format!("{id}.json"));
    let file = match std::fs::read(&account_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(INVALID.into()),
    };
    let key = std::fs::read_to_string(dir.join("secure-account-storage.key")).map_err(|_| INVALID)?;
    let record = decrypt(&file, &key)?;
    let t = record.token;
    if record.disabled
        || record.id != id
        || email.is_empty()
        || !record.email.eq_ignore_ascii_case(email)
        || t.email.as_deref().is_some_and(|s| !s.eq_ignore_ascii_case(email))
        || t.access_token.is_empty()
        || t.refresh_token.is_empty()
        || t.token_type.is_empty()
    {
        return Err(INVALID.into());
    }
    Ok(Some(t))
}

#[cfg(test)]
fn selected(home: &Path, id: &str, email: &str) -> R<Token> {
    selected_optional(home, id, email)?.ok_or_else(|| INVALID.into())
}

fn secret_digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn doc_matches_record(doc: &Value, expected: Option<&Token>) -> bool {
    let Some(access) = doc["token"]["access_token"].as_str().filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(refresh) = doc["token"]["refresh_token"].as_str().filter(|s| !s.is_empty()) else {
        return false;
    };
    match expected {
        Some(record) => {
            let expiry_ok = doc["token"]["expiry"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some();
            expiry_ok
                && secret_digest(access) == secret_digest(&record.access_token)
                && secret_digest(refresh) == secret_digest(&record.refresh_token)
        }
        None => true,
    }
}

fn update(mut doc: Value, email: &str, t: Token) -> R<String> {
    let now = crate::now() as i64;
    // Require an absolute expiry timestamp instead of fabricating `now + expires_in` (#181).
    let expiry = t.expiry_timestamp.filter(|&ts| ts > 0).ok_or(INVALID)?;
    let date = chrono::DateTime::from_timestamp(expiry, 0).ok_or(INVALID)?;
    let duration = t.expires_in.unwrap_or_else(|| expiry.saturating_sub(now).max(0));
    // Replace the entire grant: never combine the new identity with any old token fields.
    doc["token"] = json!({
        "access_token": t.access_token, "token_type": t.token_type, "refresh_token": t.refresh_token,
        "expiry": date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true), "expires_in": duration,
    });
    doc["id_token_email"] = json!(email);
    serde_json::to_string(&doc).map_err(|_| INVALID.into())
}

pub(super) fn switch(home: &Path, id: &str, target: &str, desktop: impl FnOnce() -> R<()>) -> R<()> {
    sync_checked(home, target, desktop, || selected_optional(home, id, target))
}

#[cfg(test)]
fn sync(home: &Path, target: &str, desktop: impl FnOnce() -> R<()>, fallback: impl FnOnce() -> R<Token>) -> R<()> {
    sync_checked(home, target, desktop, || fallback().map(Some))
}

fn sync_checked(
    home: &Path,
    target: &str,
    desktop: impl FnOnce() -> R<()>,
    fallback: impl FnOnce() -> R<Option<Token>>,
) -> R<()> {
    let file = path(home);
    let original = config::read(&file)?;
    if !original.is_empty() {
        document(&original)?;
    }
    // Decrypt and validate Cockpit's encrypted record BEFORE switching Desktop so a GCM/expiry
    // error cannot leave Desktop and agy on different accounts (#181, #182).
    let candidate = fallback()?;
    if let Some(ref token) = candidate {
        let probe_doc = if original.is_empty() {
            json!({"auth_method":"consumer", "writer_id":"probe", "token":{}})
        } else {
            document(&original)?
        };
        let _ = update(
            probe_doc,
            target,
            Token {
                access_token: token.access_token.clone(),
                refresh_token: token.refresh_token.clone(),
                token_type: token.token_type.clone(),
                email: token.email.clone(),
                expiry_timestamp: token.expiry_timestamp,
                expires_in: token.expires_in,
            },
        )?;
    }
    config::backup(&file, &original)?;
    desktop()?;
    let after = config::read(&file)?;
    let doc = if after.is_empty() && original.is_empty() {
        json!({"auth_method":"consumer", "writer_id":format!("antidex-{}", uuid::Uuid::new_v4()), "token":{}})
    } else {
        document(&after)?
    };
    let matches = |s: &Value| s.as_str().is_some_and(|e| e.eq_ignore_ascii_case(target));
    let sync_unified = |token: Option<&Token>| -> R<()> {
        let Some(raw) = unified_read() else {
            return Ok(());
        };
        let mut udoc = document(&raw).unwrap_or_else(|_| {
            json!({"auth_method":"consumer", "unified":true, "writer_id":format!("antidex-{}", uuid::Uuid::new_v4()), "token":{}})
        });
        if matches(&udoc["id_token_email"]) && doc_matches_record(&udoc, token) {
            return Ok(());
        }
        let Some(t) = token else {
            return Ok(());
        };
        udoc["unified"] = json!(true);
        let next_u = update(
            udoc,
            target,
            Token {
                access_token: t.access_token.clone(),
                refresh_token: t.refresh_token.clone(),
                token_type: t.token_type.clone(),
                email: t.email.clone(),
                expiry_timestamp: t.expiry_timestamp,
                expires_in: t.expires_in,
            },
        )?;
        unified_write(&next_u)
    };
    if matches(&doc["id_token_email"]) && doc_matches_record(&doc, candidate.as_ref()) {
        sync_unified(candidate.as_ref())?;
        return Ok(());
    }
    if after != original {
        return Err("Во время переключения изменился вход agy. Проверь активный аккаунт и повтори.".into());
    }
    let token = candidate.ok_or(INVALID)?;
    sync_unified(Some(&token))?;
    let next = update(doc, target, token)?;
    config::replace(&file, &after, &next)?;
    if !email(home).is_some_and(|e| e.eq_ignore_ascii_case(target)) {
        return Err(INVALID.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_do_not_replay_history_after_an_open_error() {
        let home = tempfile::tempdir().unwrap();
        let file = path(home.path()).with_file_name("cli.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "E1218 02:10:30.429010     42 client.go:120] HTTP 429\n").unwrap();
        let mut limits = Limits::default();
        assert!(!limits.poll(home.path()));
        let saved = file.with_extension("tmp");
        std::fs::rename(&file, &saved).unwrap();
        assert!(!limits.poll(home.path()));
        std::fs::create_dir(&file).unwrap();
        assert!(!limits.poll(home.path()));
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(saved, &file).unwrap();
        assert!(!limits.poll(home.path()), "the existing line is still history");
    }

    #[test]
    fn limits_include_the_first_line_of_a_new_log_and_do_not_reprime() {
        let home = tempfile::tempdir().unwrap();
        let mut limits = Limits::default();
        limits.prime(home.path());
        let file = path(home.path()).with_file_name("cli.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "E1218 02:10:30.429010     42 client.go:120] HTTP 429\n").unwrap();
        limits.prime(home.path());
        assert!(limits.poll(home.path()));
        assert!(!limits.poll(home.path()));
    }

    #[test]
    fn limits_ignore_history_prompts_timestamps_and_partial_lines() {
        use std::io::Write;
        let home = tempfile::tempdir().unwrap();
        let file = path(home.path()).with_file_name("cli.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let mut out = std::fs::File::create(file).unwrap();
        let mut limits = Limits::default();
        let prefix = "E1218 02:10:30.429010     42 client.go:120] ";
        writeln!(out, "{prefix}HTTP 429").unwrap();
        assert!(!limits.poll(home.path()));
        writeln!(out, "{prefix}unrelated error\nignore 429\nI1218 02:10:30.429010  42 ui.go:3] HTTP 429").unwrap();
        assert!(!limits.poll(home.path()));
        write!(out, "{prefix}request failed: RESOURCE_").unwrap();
        assert!(!limits.poll(home.path()));
        writeln!(out, "EXHAUSTED").unwrap();
        assert!(limits.poll(home.path()));
        assert!(!limits.poll(home.path()));
        writeln!(out, "{prefix}status: 429").unwrap();
        assert!(limits.poll(home.path()));
    }
    #[test]
    #[ignore = "read-only check of the owner's selected Cockpit record"]
    fn live_agy_identity() {
        let home = super::super::home().unwrap();
        let current = email(&home).expect("agy is not signed in");
        let id = std::fs::read_dir(home.join(".cockpit_tools/accounts"))
            .unwrap()
            .flatten()
            .filter_map(|f| f.path().file_stem()?.to_str().map(str::to_owned))
            .filter(|id| id.starts_with("antigravity_"))
            .find_map(|id| selected(&home, &id, &current).ok())
            .expect("no matching record");
        let d = document(&config::read(&path(&home)).unwrap()).unwrap();
        let matches = d["token"]["refresh_token"] == id.refresh_token;
        let projected = update(d, &current, id).unwrap();
        let restored = document(&projected).unwrap();
        assert!(restored["id_token_email"] == current && matches);
    }

    #[test]
    #[ignore = "uses the installed agy and two owner records in a disposable home, no live switch"]
    fn live_agy_isolated_switch() {
        let home = super::super::home().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let scratch = temp.path();
        let cli = super::super::accounts::executable().unwrap();
        let group = super::super::accounts::Accounts::default().group(
            &home,
            &cli,
            super::super::accounts::Platform::Antigravity,
            None,
        );
        let data = serde_json::to_value(group).unwrap();
        let network = std::env::var("ANTIDEX_TEST_AGY_USAGE").as_deref() == Ok("1");
        let checked = network.then(dev_relay);
        let mut count = 0;
        for row in data["accounts"].as_array().unwrap() {
            let id = row["id"].as_str().unwrap();
            let target = row["email"].as_str().unwrap();
            let Ok(t) = selected(&home, id, target) else {
                continue;
            };
            let expected = t.refresh_token.clone();
            sync(scratch, target, || Ok(()), || Ok(t)).unwrap();
            let saved = document(&config::read(&path(scratch)).unwrap()).unwrap();
            assert!(saved["id_token_email"] == target && saved["token"]["refresh_token"] == expected);
            check_cli(scratch);
            if let Some((_, _, relay)) = &checked {
                let mut cmd = usage(scratch, *relay);
                let out = crate::process::output_within(&mut cmd, std::time::Duration::from_secs(40)).unwrap();
                assert!(out.status.success(), "agy usage did not complete through the verified dev relay");
                let data: Value = serde_json::from_slice(&out.stdout).ok().expect("expected usage JSON");
                let info = data["response"].to_string().to_ascii_lowercase();
                assert!(data["command"].to_string().contains("usage") && data["error"].is_null());
                assert!(data["status"] == "SUCCESS" && !data["usage"].is_null());
                assert!(info.contains("gemini") && info.contains("remaining") && info.contains('%'));
                if let Some(email) = data["email"].as_str() {
                    assert!(email.eq_ignore_ascii_case(target));
                }
                assert!(email(scratch).is_some_and(|s| s.eq_ignore_ascii_case(target)));
                println!("agy usage: received quota JSON for selection {}", count + 1);
            }
            count += 1;
            if count == 2 {
                break;
            }
        }
        assert_eq!(count, 2);
        temp.close().expect("clean up isolated agy home");
    }

    // Explicit additional opt-in only. Use the single previously verified dev profile, require
    // the same exit and never write settings or fall back to another profile.
    fn dev_relay() -> (tokio::runtime::Runtime, crate::relay::Relays, u16) {
        let dir = PathBuf::from(std::env::var_os("APPDATA").unwrap()).join("app.anonclient.prototype.dev");
        let profiles: Vec<crate::profiles::Profile> =
            serde_json::from_slice(&std::fs::read(dir.join("profiles.json")).unwrap()).ok().expect("dev profiles");
        let mut own = profiles.into_iter().filter(|p| p.proxy.is_some());
        let p = own.next().expect("no own dev profile");
        assert!(own.next().is_none() && !p.exit_ip.is_empty());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let relays = crate::relay::Relays::default();
        let port = rt.block_on(async {
            let port = relays
                .ensure("agy-check", crate::relay::Upstream::Direct(p.proxy.unwrap()), None)
                .await
                .ok()
                .expect("cannot start dev relay");
            let exit = crate::geo::checked(port).await.ok().expect("dev exit unavailable");
            assert!(
                crate::apps::exit_ready(&exit) && p.exit_ip == exit.ip && p.country == exit.country,
                "dev profile exit changed"
            );
            assert!(crate::apps::antigravity_exit("agy", &exit).is_ok());
            println!("Verified dev relay and exit");
            port
        });
        (rt, relays, port)
    }

    fn usage(scratch: &Path, port: u16) -> std::process::Command {
        let bin = crate::apps_catalogue::agy_path().unwrap();
        let mut cmd = std::process::Command::new(bin);
        cmd.current_dir(scratch).args(["usage", "--json"]);
        for key in ["USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"] {
            cmd.env(key, scratch);
        }
        crate::apps::relay_proxy_env(&mut cmd, port);
        cmd
    }

    fn check_cli(scratch: &Path) {
        // Observe the actual CONNECT, not localized CLI diagnostics. Reject every tunnel before
        // TLS. An expired grant may first require a refresh, which must use the same relay.
        use std::io::{BufRead, BufReader, Write};
        use std::time::Duration;
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        relay.set_nonblocking(true).unwrap();
        let mut cmd = usage(scratch, relay.local_addr().unwrap().port());
        let run = std::thread::spawn(move || crate::process::output_within(&mut cmd, Duration::from_secs(30)));
        let mut observed = false;
        while !run.is_finished() {
            let (mut client, _) = match relay.accept() {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => panic!("test relay failed: {e}"),
            };
            client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut first = String::new();
            let _ = BufReader::new(&client).read_line(&mut first);
            observed |= first.starts_with("CONNECT daily-cloudcode-pa.googleapis.com:443 ")
                || first.starts_with("CONNECT cloudcode-pa.googleapis.com:443 ")
                || first.starts_with("CONNECT oauth2.googleapis.com:443 ");
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        let result = run.join().unwrap().unwrap();
        assert!(observed, "agy did not request quota or token refresh through the test relay");
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stderr).to_ascii_lowercase().contains("sign in"));
    }
    #[test]
    fn fallback_validates_gcm_and_keeps_agys_metadata() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".cockpit_tools");
        let account = dir.join("accounts/antigravity_test.json");
        std::fs::create_dir_all(account.parent().unwrap()).unwrap();
        let key = [71; 32];
        std::fs::write(dir.join("secure-account-storage.key"), STANDARD.encode(key)).unwrap();
        let mut data = br#"{"id":"antigravity_test","email":"new@example.org","token":{"access_token":"sample","refresh_token":"sample-refresh","token_type":"Bearer","expiry_timestamp":1800000000,"expires_in":3600}}"#.to_vec();
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
        cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key([42; 12]), Aad::empty(), &mut data).unwrap();
        let envelope = |data: &[u8]| {
            json!({"version":1,"kind":"antigravity","algorithm":"AES-256-GCM","nonce":STANDARD.encode([42;12]),"ciphertext":STANDARD.encode(data)}).to_string()
        };
        std::fs::write(&account, envelope(&data)).unwrap();
        let original =
            r#"{"token":{},"id_token_email":"old@example.org","writer_id":"original","auth_method":"oauth","extra":3}"#;
        config::replace(&path(home), "", original).unwrap();
        assert!(selected(home, "antigravity_test", "wrong@example.org").is_err());
        assert!(selected(home, "antigravity_../test", "new@example.org").is_err());
        switch(home, "antigravity_test", "new@example.org", || Ok(())).unwrap();
        let v = document(&config::read(&path(home)).unwrap()).unwrap();
        assert_eq!(v["writer_id"], "original");
        assert_eq!(v["extra"], 3);
        assert_eq!(v["token"]["expiry"], "2027-01-15T08:00:00Z");
        assert_eq!(v["token"]["refresh_token"], "sample-refresh");
        assert_eq!(config::read(&path(home).with_extension("antidex.bak")).unwrap(), original);
        data[0] ^= 1;
        assert!(decrypt(envelope(&data).as_bytes(), &STANDARD.encode(key)).is_err());
        assert!(decrypt(b"{}", "invalid").is_err());
    }

    #[test]
    fn native_switch_needs_no_decryption_and_a_failure_keeps_the_file() {
        let d = tempfile::tempdir().unwrap();
        let file = path(d.path());
        let stub = r#"{"token":{"access_token":"a","refresh_token":"r"},"auth_method":"oauth","writer_id":"id","id_token_email":"test@example.org"}"#;
        switch(d.path(), "antigravity_test", "test@example.org", || config::replace(&file, "", stub)).unwrap();
        assert!(switch(d.path(), "antigravity_test", "other@example.org", || Err("failed".into())).is_err());
        assert_eq!(config::read(&file).unwrap(), stub);
    }

    #[test]
    fn limits_detect_429_after_same_size_replacement_and_large_burst() {
        use std::io::Write;
        let home = tempfile::tempdir().unwrap();
        let file = path(home.path()).with_file_name("cli.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let prefix = "E1218 02:10:30.429010     42 client.go:120] ";
        let filler = format!("{prefix}normal line\n");
        let rate_limit = format!("{prefix}HTTP 429 !!\n");
        assert_eq!(filler.len(), rate_limit.len());
        std::fs::write(&file, &filler).unwrap();

        let mut limits = Limits::default();
        assert!(!limits.poll(home.path()));

        // Replace log with a brand-new file of the exact same byte length containing a 429 (#426).
        let replacement = file.with_extension("new");
        std::fs::write(&replacement, &rate_limit).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::rename(&replacement, &file).unwrap();
        assert!(limits.poll(home.path()), "replaced same-size file must be scanned from byte 0");
        assert!(!limits.poll(home.path()));

        // Append a 429 followed by > 80 KiB of normal log lines in one tick (#426).
        let mut out = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
        out.write_all(rate_limit.as_bytes()).unwrap();
        let noise = format!("{prefix}{}\n", "x".repeat(200));
        for _ in 0..420 {
            out.write_all(noise.as_bytes()).unwrap();
        }
        out.flush().unwrap();
        assert!(limits.poll(home.path()), "429 before >64 KiB tail must not be skipped");
        assert!(!limits.poll(home.path()));
    }

    #[test]
    fn gcm_or_missing_expiry_fails_before_desktop_switch_and_stale_same_email_is_refreshed() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".cockpit_tools");
        let account = dir.join("accounts/antigravity_bad.json");
        std::fs::create_dir_all(account.parent().unwrap()).unwrap();
        let key = [55; 32];
        std::fs::write(dir.join("secure-account-storage.key"), STANDARD.encode(key)).unwrap();
        let mut payload = br#"{"id":"antigravity_bad","email":"same@example.org","token":{"access_token":"fresh-access","refresh_token":"fresh-refresh","token_type":"Bearer","expiry_timestamp":1800000000,"expires_in":3600}}"#.to_vec();
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
        cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key([9; 12]), Aad::empty(), &mut payload).unwrap();
        let mut bad = payload.clone();
        bad[0] ^= 0xFF;
        let wrap = |bytes: &[u8]| {
            json!({"version":1,"kind":"antigravity","algorithm":"AES-256-GCM","nonce":STANDARD.encode([9;12]),"ciphertext":STANDARD.encode(bytes)}).to_string()
        };
        std::fs::write(&account, wrap(&bad)).unwrap();

        let original = r#"{"token":{"access_token":"stale-access","refresh_token":"stale-refresh","expiry":"2020-01-01T00:00:00Z"},"id_token_email":"same@example.org","writer_id":"w","auth_method":"oauth"}"#;
        config::replace(&path(home), "", original).unwrap();

        // Corrupt GCM record must fail BEFORE desktop() runs (#182).
        let mut desktop_called = false;
        assert!(switch(home, "antigravity_bad", "same@example.org", || {
            desktop_called = true;
            Ok(())
        })
        .is_err());
        assert!(!desktop_called, "desktop switch must not run when Cockpit record fails GCM");
        assert_eq!(config::read(&path(home)).unwrap(), original);

        // Missing absolute expiry_timestamp must also be rejected (#181).
        let mut no_expiry = br#"{"id":"antigravity_bad","email":"same@example.org","token":{"access_token":"fresh","refresh_token":"fresh","token_type":"Bearer","expires_in":3600}}"#.to_vec();
        cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key([10; 12]), Aad::empty(), &mut no_expiry).unwrap();
        std::fs::write(
            &account,
            json!({"version":1,"kind":"antigravity","algorithm":"AES-256-GCM","nonce":STANDARD.encode([10;12]),"ciphertext":STANDARD.encode(&no_expiry)}).to_string(),
        )
        .unwrap();
        assert!(switch(home, "antigravity_bad", "same@example.org", || {
            desktop_called = true;
            Ok(())
        })
        .is_err());
        assert!(!desktop_called);

        // Valid Cockpit record for the same email refreshes stale credentials in agy (#181).
        std::fs::write(&account, wrap(&payload)).unwrap();
        switch(home, "antigravity_bad", "same@example.org", || Ok(())).unwrap();
        let updated = document(&config::read(&path(home)).unwrap()).unwrap();
        assert_eq!(updated["token"]["access_token"], "fresh-access");
        assert_eq!(updated["token"]["refresh_token"], "fresh-refresh");
    }

    #[test]
    fn accepts_cockpit_oauth_file_without_writer_id() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let dir = home.join(".cockpit_tools");
        let account = dir.join("accounts/antigravity_cockpit.json");
        std::fs::create_dir_all(account.parent().unwrap()).unwrap();
        let key = [77; 32];
        std::fs::write(dir.join("secure-account-storage.key"), STANDARD.encode(key)).unwrap();
        let mut payload = br#"{"id":"antigravity_cockpit","email":"next@example.org","token":{"access_token":"next-access","refresh_token":"next-refresh","token_type":"Bearer","expiry_timestamp":1800000000,"expires_in":3600}}"#.to_vec();
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
        cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key([11; 12]), Aad::empty(), &mut payload).unwrap();
        std::fs::write(
            &account,
            json!({"version":1,"kind":"antigravity","algorithm":"AES-256-GCM","nonce":STANDARD.encode([11;12]),"ciphertext":STANDARD.encode(&payload)}).to_string(),
        )
        .unwrap();

        let cockpit_written = r#"{"token":{"access_token":"old","token_type":"Bearer","refresh_token":"old-r","expiry":"2026-12-25T19:33:01.000000Z"},"auth_method":"consumer","id_token_email":"prev@example.org","id_token":"jwt"}"#;
        config::replace(&path(home), "", cockpit_written).unwrap();
        assert_eq!(email(home).as_deref(), Some("prev@example.org"));

        switch(home, "antigravity_cockpit", "next@example.org", || Ok(())).unwrap();
        let updated = document(&config::read(&path(home)).unwrap()).unwrap();
        assert_eq!(updated["id_token_email"], "next@example.org");
        assert_eq!(updated["token"]["access_token"], "next-access");
    }

    #[test]
    fn last_conversation_id_reads_latest_uuid_from_cli_log() {
        let d = tempfile::tempdir().unwrap();
        let file = path(d.path()).with_file_name("cli.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(
            &file,
            concat!(
                "I1225 18:43:46.442516 201 input_loop.go:1310] convID=11111111-2222-3333-4444-555555555555\n",
                "I1225 18:48:47.354214 66957 server.go:2298] Sending user message to conversation b910b126-6fa8-40ef-b8f3-651428977c42 (items=1)\n",
                "E1225 18:50:00.000000 100 errorreport.go:271] HTTP 429\n",
            ),
        )
        .unwrap();
        assert_eq!(last_conversation_id(d.path()).as_deref(), Some("b910b126-6fa8-40ef-b8f3-651428977c42"));
    }
}

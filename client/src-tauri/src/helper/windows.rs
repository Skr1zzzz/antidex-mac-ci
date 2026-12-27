use super::{protocol::*, HelperStatus, HELPER_VERSION, PIPE_NAME, SERVICE_NAME};
use crate::{cage, connect, R};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::thread::sleep;
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Com::CoTaskMemFree, Pipes::*, Services::*, Threading::*},
    UI::Shell::*,
};

mod scm;
pub use scm::{install_elevated, uninstall_elevated};
mod service;
pub use service::run_service;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn check(success: i32) -> io::Result<()> {
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn new(sddl: &str) -> io::Result<Self> {
        let mut ptr = null_mut();
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut ptr,
                null_mut(),
            )
        })?;
        Ok(Self(ptr))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn known_folder(id: &windows_sys::core::GUID, token: HANDLE) -> io::Result<PathBuf> {
    let mut raw = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as u32, token, &mut raw) };
    if hr < 0 || raw.is_null() {
        unsafe { CoTaskMemFree(raw.cast()) };
        return Err(io::Error::other("Windows folder unavailable"));
    }
    let path = unsafe {
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        PathBuf::from(path)
    };
    Ok(path)
}

const TICK: Duration = Duration::from_millis(25);
const BAD_REPLY: &str = "Не удалось подтвердить результат работы службы Antidex Helper.";

// Peek avoids an unbounded synchronous read when a peer stalls mid-frame.
fn read_line(
    pipe: &mut File,
    limit: usize,
    deadline: Instant,
    stopping: impl Fn() -> bool,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        if stopping() || Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut available = 0;
        check(unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        })?;
        if available == 0 {
            sleep(TICK);
            continue;
        }
        let capacity = chunk.len().min(available as usize);
        let n = pipe.read(&mut chunk[..capacity])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = &chunk[..n];
        let end = line.iter().position(|&b| b == b'\n').unwrap_or(n);
        if bytes.len() + end > limit {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.extend_from_slice(&line[..end]);
        if end < n {
            return Ok(bytes);
        }
    }
}

// None means no compatible service was reachable *before* submission. A rejection,
// timeout or broken reply after submitting a change must never trigger a second UAC write.
fn exchange(pid: u32, request: &Value, budget: Duration) -> R<Option<Value>> {
    exchange_on(PIPE_NAME, pid, request, budget)
}

fn exchange_on(name: &str, pid: u32, request: &Value, budget: Duration) -> R<Option<Value>> {
    let deadline = Instant::now() + budget;
    let mut pipe = loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IMPERSONATION)
            .open(name)
        {
            Ok(pipe) => break pipe,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if Instant::now() >= deadline {
                    return Err("Служба Antidex Helper занята. Повтори попытку.".into());
                }
                sleep(TICK);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(BAD_REPLY.into()),
        }
    };
    let mut server = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != pid
        || pid == 0
    {
        return Err(BAD_REPLY.into());
    }
    let mut data = serde_json::to_vec(request).map_err(|_| BAD_REPLY)?;
    if data.len() > MAX_REQUEST {
        return Err("Слишком много правил для одного запроса.".into());
    }
    data.push(b'\n');
    pipe.write_all(&data).map_err(|_| BAD_REPLY)?;
    let bytes = read_line(&mut pipe, 4096, deadline, || false).map_err(|_| BAD_REPLY)?;
    let reply = serde_json::from_slice(&bytes).map_err(|_| BAD_REPLY)?;
    Ok(Some(reply))
}

fn ping(pid: u32, budget: Duration) -> R<Option<u32>> {
    let Some(reply) = exchange(pid, &json!({"op":"ping"}), budget)? else {
        return Ok(None);
    };
    if reply["ok"] != true {
        return Err(BAD_REPLY.into());
    }
    reply["version"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .map(Some)
        .ok_or_else(|| BAD_REPLY.into())
}

fn probe(budget: Duration) -> R<HelperStatus> {
    let mut result = HelperStatus {
        supported: true,
        ..Default::default()
    };
    if let Some(state) = scm::query().map_err(|_| "Не удалось проверить службу Antidex Helper.")?
    {
        result.installed = true;
        result.running = state.dwCurrentState == SERVICE_RUNNING;
        if result.running {
            result.version = ping(state.dwProcessId, budget)?.unwrap_or(0);
            result.up_to_date = result.version == HELPER_VERSION;
        }
    }
    Ok(result)
}

pub fn status() -> HelperStatus {
    probe(Duration::from_secs(2)).unwrap_or_else(|_| {
        // A busy pipe is not proof that the service was removed or stopped.
        let state = scm::query().ok().flatten();
        HelperStatus {
            supported: true,
            installed: state.is_some(),
            running: state.is_some_and(|s| s.dwCurrentState == SERVICE_RUNNING),
            ..Default::default()
        }
    })
}

pub fn install() -> R<HelperStatus> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().map_err(|_| BAD_REPLY)?;
    // A busy or unverified server must not trigger an unnecessary UAC reinstall.
    let current = probe(Duration::from_secs(10))?;
    if current.running && current.up_to_date {
        return Ok(current);
    }
    let exe = std::env::current_exe().map_err(crate::e)?;
    let params = format!(r#"--install-helper "{}""#, exe.to_str().ok_or(BAD_REPLY)?);
    let code = connect::sys::runas_exe(&exe, &params)?;
    if code != 0 {
        return Err(format!(
            "Не удалось установить Antidex Helper (код {code})."
        ));
    }
    let result = status();
    if !result.running || !result.up_to_date {
        return Err("Служба Antidex Helper не запустилась.".into());
    }
    Ok(result)
}

fn change(request: Value) -> R<Option<u32>> {
    let Some(state) = scm::query().map_err(|_| "Не удалось проверить службу Antidex Helper.")?
    else {
        return Ok(None);
    };
    if state.dwCurrentState != SERVICE_RUNNING {
        return Ok(None);
    }
    let pid = state.dwProcessId;
    if ping(pid, Duration::from_secs(10))? != Some(HELPER_VERSION) {
        return Ok(None);
    }
    let Some(reply) = exchange(pid, &request, Duration::from_secs(120))? else {
        return Ok(None);
    };
    let code = reply["code"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(BAD_REPLY)?;
    if reply["ok"].as_bool() != Some(code == 0) {
        return Err(BAD_REPLY.into());
    }
    Ok(Some(code))
}

pub(crate) fn set_strict_rules(changes: &[(String, Vec<PathBuf>)]) -> R<Option<u32>> {
    let payload = connect::change_data(changes, || uuid::Uuid::new_v4().simple().to_string())?;
    change(
        json!({"op":"set_strict_rules", "changes":payload["changes"],
        "user_profile":payload["user_profile"], "users_root":payload["users_root"]}),
    )
}

pub(crate) fn sync_cage_rule(
    exe: &Path,
    relay: Option<cage::Relay>,
    saved_port: u16,
) -> R<Option<u32>> {
    change(json!({"op":"sync_cage_rule", "exe":exe, "relay":relay, "saved_port":saved_port}))
}

pub fn cleanup_current_user_strict() -> R<()> {
    let result = change(
        json!({"op":"cleanup_user_rules", "owner_tag":connect::owner_tag(),
        "user_profile":connect::current_user_profile()}),
    )?;
    if result == Some(0) {
        Ok(())
    } else {
        Err(BAD_REPLY.into())
    }
}

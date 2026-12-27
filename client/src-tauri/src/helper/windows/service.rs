use super::*;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

static STOP: AtomicBool = AtomicBool::new(false);
fn stopping() -> bool {
    STOP.load(Ordering::Acquire)
}

pub fn run_service() -> io::Result<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
}

unsafe extern "system" fn control(
    control: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => (),
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    NO_ERROR
}

fn report(
    handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    error: u32,
) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 10000 } else { 0 },
        ..Default::default()
    };
    check(unsafe { SetServiceStatus(handle, &status) })
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide(SERVICE_NAME).as_ptr(), Some(control), null())
    };
    if handle.is_null() {
        return;
    }
    let result = std::panic::catch_unwind(|| serve(handle));
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32) as u32,
        Err(_) => ERROR_GEN_FAILURE,
    };
    let _ = report(handle, SERVICE_STOPPED, code);
}

fn create_pipe(name: &str) -> io::Result<File> {
    let sd = Descriptor::new("D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;AU)")?;
    // A single, first instance stays open for the service lifetime. Never let
    // another server claim the name between a client ping and a firewall call.
    let pipe = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            (MAX_REQUEST + 1) as u32,
            0,
            &sd.attributes(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(pipe) })
}

fn serve(handle: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    report(handle, SERVICE_START_PENDING, 0)?;
    let mut pipe = create_pipe(PIPE_NAME)?;
    report(handle, SERVICE_RUNNING, 0)?;
    while !stopping() {
        if connected(&pipe)? {
            let _ = transact(&mut pipe, execute);
            unsafe {
                DisconnectNamedPipe(pipe.as_raw_handle());
            }
        } else {
            sleep(TICK);
        }
    }
    report(handle, SERVICE_STOP_PENDING, 0)
}

fn connected(pipe: &File) -> io::Result<bool> {
    // In PIPE_NOWAIT mode a successful first call can mean "now listening".
    // A connected client is confirmed by ERROR_PIPE_CONNECTED on the next call.
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|e| e as u32) {
        Some(ERROR_PIPE_CONNECTED) => Ok(true),
        Some(ERROR_PIPE_LISTENING) => Ok(false),
        Some(ERROR_NO_DATA | ERROR_BROKEN_PIPE) => {
            unsafe {
                DisconnectNamedPipe(pipe.as_raw_handle());
            }
            Ok(false)
        }
        _ => Err(error),
    }
}

fn transact(pipe: &mut File, apply: impl FnOnce(Action) -> R<u32>) -> io::Result<()> {
    let bytes = read_line(
        pipe,
        MAX_REQUEST,
        Instant::now() + Duration::from_secs(5),
        stopping,
    )?;
    let reply = match parse(&bytes).and_then(|request| authorize(pipe, request)) {
        Some(Action::Ping) => json!({"ok":true,"version":HELPER_VERSION}),
        Some(action) => {
            let code = apply(action).unwrap_or(1);
            json!({"ok":code == 0,"code":code})
        }
        None => json!({"ok":false,"code":ERROR_INVALID_PARAMETER}),
    };
    writeln!(pipe, "{reply}")?;
    // DisconnectNamedPipe discards unread output. Wait for the client to read
    // and close, with a bound instead of blocking forever in FlushFileBuffers.
    let _ = read_line(pipe, 0, Instant::now() + Duration::from_secs(1), stopping);
    Ok(())
}

struct Impersonation;
impl Drop for Impersonation {
    fn drop(&mut self) {
        // Never continue a privileged loop with the previous caller's identity.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

fn authorize(pipe: &File, request: Request) -> Option<Action> {
    if matches!(request, Request::Ping {}) {
        return Some(Action::Ping);
    }
    // Impersonation is confined to this synchronous function. Canonicalization
    // and file checks therefore cannot probe files using LocalSystem rights.
    check(unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) }).ok()?;
    let _guard = Impersonation;
    let mut raw = null_mut();
    check(unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
            1,
            &mut raw,
        )
    })
    .ok()?;
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut profile = vec![0u16; 32768];
    let mut len = profile.len() as u32;
    check(unsafe {
        GetUserProfileDirectoryW(token.as_raw_handle(), profile.as_mut_ptr(), &mut len)
    })
    .ok()?;
    let end = profile.iter().position(|&unit| unit == 0)?;
    let profile = PathBuf::from(OsString::from_wide(&profile[..end]));
    let local = known_folder(&FOLDERID_LocalAppData, token.as_raw_handle()).ok()?;
    if !connect::exe_key(&local).starts_with(&format!("{}\\", connect::exe_key(&profile))) {
        return None;
    }
    let mut windows = [0u16; 32768];
    let len =
        unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    if len == 0 || len >= windows.len() {
        return None;
    }
    let caller = Caller {
        tag: connect::owner_tag_for(Some(local.to_str()?)),
        profile,
        windows: PathBuf::from(OsString::from_wide(&windows[..len])),
    };
    let action = request.validate(&caller)?;
    if let Action::Cage { exe, .. } = &action {
        // A renamed executable elsewhere cannot open an inbound rule on behalf of Antidex.
        let mut pid = 0;
        check(unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) }).ok()?;
        let client = dunce::canonicalize(connect::sys::exe_path(pid)?).ok()?;
        if connect::exe_key(&client) != connect::exe_key(Path::new(exe)) {
            return None;
        }
    }
    Some(action)
}

fn execute(action: Action) -> R<u32> {
    let (encoded, _temp) = match action {
        Action::Strict(data) => connect::sys::strict_command(&data)?,
        Action::Cage {
            exe,
            relay,
            saved_port,
        } => (
            connect::sys::encoded_command(&cage::firewall_script(&exe, relay, saved_port)),
            None,
        ),
        Action::Cleanup(data) => {
            let bytes = serde_json::to_vec(&data).map_err(crate::e)?;
            let script = connect::data_loader(&bytes, None)
                + include_str!("../../../windows/strict-cleanup.ps1");
            (connect::sys::encoded_command(&script), None)
        }
        Action::Ping => return Err(BAD_REPLY.into()),
    };
    if encoded.len() > 30_000 {
        return Err(BAD_REPLY.into());
    }
    let powershell = connect::sys::system_powershell()?;
    let mut cmd = Command::new(&powershell);
    cmd.current_dir(powershell.parent().ok_or(BAD_REPLY)?)
        .args([
            "-WindowStyle",
            "Hidden",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let (mut child, job) = crate::process::spawn_tied(&mut cmd).map_err(crate::e)?;
    let deadline = Instant::now() + Duration::from_secs(105);
    loop {
        if let Some(result) = child.try_wait().map_err(crate::e)? {
            return Ok(result.code().unwrap_or(1) as u32);
        }
        if stopping() || Instant::now() >= deadline {
            drop(job);
            let _ = child.wait();
            return Err(BAD_REPLY.into());
        }
        sleep(TICK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_pipe_reuses_one_instance_and_checks_the_actual_caller() {
        let name = format!(r"\\.\pipe\AntidexHelper-test-{}", uuid::Uuid::new_v4());
        let mut pipe = create_pipe(&name).unwrap();
        let caller = connect::current_user_profile().unwrap();
        let tag = connect::owner_tag();
        let cleanup = json!({"op":"cleanup_user_rules","owner_tag":tag,"user_profile":caller});
        let mut wrong_owner = cleanup.clone();
        wrong_owner["owner_tag"] = json!(if tag == "deadbeef" {
            "0123abcd"
        } else {
            "deadbeef"
        });
        let budget = Duration::from_secs(8);
        let server = std::thread::spawn(move || {
            let mut applied = Vec::new();
            for _ in 0..4 {
                let deadline = Instant::now() + budget;
                while !connected(&pipe).unwrap() {
                    assert!(Instant::now() < deadline);
                    sleep(TICK);
                }
                // Test framing and authorization only. No PowerShell or firewall access.
                transact(&mut pipe, |action| {
                    let Action::Cleanup(data) = action else {
                        panic!("unexpected operation")
                    };
                    applied.push(data);
                    Ok(0)
                })
                .unwrap();
                check(unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) }).unwrap();
            }
            applied
        });
        let send = |v: &Value| {
            exchange_on(&name, std::process::id(), v, budget)
                .unwrap()
                .unwrap()
        };
        assert_eq!(
            send(&json!({"op":"ping"})),
            json!({"ok":true,"version":HELPER_VERSION})
        );
        let rejected = json!({"ok":false,"code":ERROR_INVALID_PARAMETER});
        assert_eq!(
            send(&json!({"op":"ping", "extra":"x".repeat(9000)})),
            rejected
        );
        assert_eq!(send(&wrong_owner), rejected);
        let reply = send(&cleanup);
        let applied = server.join().unwrap();
        assert_eq!(reply, json!({"ok":true,"code":0}));
        assert_eq!(applied, [json!({"owner_tag":tag, "user_profile":caller})]);
    }

    #[test]
    fn cleanup_preserves_other_users_and_ambiguous_legacy_names() {
        // Replace the policy object inside this process. No real firewall API is invoked.
        let harness = r#"
$ErrorActionPreference = 'Stop'
$data = @{owner_tag='1234abcd'; user_profile='C:\Users\Alice'}
$rules = [Collections.ArrayList]::new()
function New-Object([string]$ComObject) {
    if ($ComObject -ne 'HNetCfg.FwPolicy2') { throw 'Unexpected COM class' }
    return [pscustomobject]@{Rules=$rules}
}
function Add-Fixture($name, $path) {
    [void]$rules.Add([pscustomobject]@{Name=$name; ApplicationName=$path})
}
Add-Fixture 'Antidex strict 1234abcd-owned' 'C:\Program Files\App\a.exe'
Add-Fixture 'Antidex strict legacy' 'C:\Users\Alice\App\a.exe'
Add-Fixture 'Antidex strict deadbeef-other' 'C:\Users\Alice\b.exe'
Add-Fixture 'Antidex strict other' 'C:\Users\Alice2\b.exe'
Add-Fixture 'Antidex strict escaped' 'C:\Users\Alice\..\Bob\b.exe'
Add-Fixture 'Unrelated' 'C:\Users\Alice\a.exe'
if ($env:AMBIGUOUS) {
    Add-Fixture 'Antidex strict same' 'C:\Users\Alice\a.exe'
    Add-Fixture 'Antidex strict same' 'C:\Users\Bob\b.exe'
}
Add-Member -InputObject $rules -MemberType ScriptMethod -Name Remove -Force -Value {
    param($n)
    $this.psbase.Remove(($this | Where-Object Name -eq $n))
}
try { . ([scriptblock]::Create($env:CLEANUP_SCRIPT)) }
finally { ConvertTo-Json -Compress -InputObject @($rules | ForEach-Object { $_.Name }) }
"#;
        for ambiguous in [false, true] {
            let out = Command::new(connect::sys::system_powershell().unwrap())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    &connect::sys::encoded_command(harness),
                ])
                .env(
                    "CLEANUP_SCRIPT",
                    include_str!("../../../windows/strict-cleanup.ps1"),
                )
                .env("AMBIGUOUS", if ambiguous { "1" } else { "" })
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(i32::from(ambiguous)),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let mut expected = vec![
                "Antidex strict deadbeef-other",
                "Antidex strict other",
                "Antidex strict escaped",
                "Unrelated",
            ];
            if ambiguous {
                expected.extend(["Antidex strict same"; 2]);
            }
            assert_eq!(
                serde_json::from_slice::<Vec<String>>(&out.stdout).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn oversized_policy_is_staged_with_its_hash_and_removed_after_use() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sha2::{Digest, Sha256};
        let data = json!({"changes":[{"paths":["x".repeat(32000)]}]});
        let (encoded, file) = connect::sys::strict_command(&data).unwrap();
        let file = file.unwrap();
        let path = file.path().to_owned();
        assert!(encoded.len() <= 30000);
        let payload = std::fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&payload).unwrap(), data);
        let raw = STANDARD.decode(encoded).unwrap();
        let script = String::from_utf16(
            &raw.chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(script.contains(&hex::encode(Sha256::digest(&payload))));
        drop(file);
        assert!(!path.exists());
    }
}

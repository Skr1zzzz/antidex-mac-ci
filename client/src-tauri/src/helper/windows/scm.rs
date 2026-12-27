//! Service registration and the protected, machine-wide copy of the current application.
use super::*;
use std::os::windows::fs::MetadataExt;

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

impl Handle {
    fn new(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn manager(access: u32) -> io::Result<Self> {
        Self::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | access) })
    }

    fn service(&self, access: u32) -> io::Result<Option<Self>> {
        match Self::new(unsafe { OpenServiceW(self.0, wide(SERVICE_NAME).as_ptr(), access) }) {
            Ok(service) => Ok(Some(service)),
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut state = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        check(unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut state as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&state) as u32,
                &mut needed,
            )
        })?;
        Ok(state)
    }

    fn stop(&self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requested = false;
        loop {
            let state = self.status()?.dwCurrentState;
            if state == SERVICE_STOPPED {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if !requested && !matches!(state, SERVICE_STOP_PENDING | SERVICE_START_PENDING) {
                let mut status = SERVICE_STATUS::default();
                if let Err(e) =
                    check(unsafe { ControlService(self.0, SERVICE_CONTROL_STOP, &mut status) })
                {
                    if e.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                        return Err(e);
                    }
                }
                requested = true;
            }
            sleep(Duration::from_millis(100));
        }
    }

    fn start(&self) -> io::Result<()> {
        check(unsafe { StartServiceW(self.0, 0, null()) })?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let state = self.status()?;
            if state.dwCurrentState == SERVICE_RUNNING
                && ping(state.dwProcessId, left.min(Duration::from_millis(500)))
                    == Ok(Some(HELPER_VERSION))
            {
                return Ok(());
            }
            if state.dwCurrentState == SERVICE_STOPPED {
                return Err(io::Error::other("Helper stopped during startup"));
            }
            sleep(Duration::from_millis(100));
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

pub(super) fn query() -> io::Result<Option<SERVICE_STATUS_PROCESS>> {
    Handle::manager(0)?
        .service(SERVICE_QUERY_STATUS)?
        .map(|s| s.status())
        .transpose()
}

fn directory(create: bool) -> io::Result<PathBuf> {
    // ProgramFiles from a parent process's environment is not trusted across UAC.
    let dir = known_folder(&FOLDERID_ProgramFiles, null_mut())?.join("Antidex");
    let path = wide(dir.to_str().ok_or(io::ErrorKind::InvalidData)?);
    let acl = Descriptor::new("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)")?;
    if create {
        if let Err(e) = check(unsafe { CreateDirectoryW(path.as_ptr(), &acl.attributes()) }) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
    }
    let metadata = std::fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Never adopt a directory that a standard user owns (and could re-ACL).
    let mut owner = null_mut();
    let mut sd = null_mut();
    let error = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _sd = Descriptor(sd);
    if owner.is_null()
        || unsafe {
            IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
                && IsWellKnownSid(owner, WinLocalSystemSid) == 0
        }
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if create {
        check(unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                acl.0,
            )
        })?;
    }
    Ok(dir)
}

pub fn install_elevated(src_exe: &Path) -> io::Result<()> {
    // Only the running, UAC-approved executable can become a LocalSystem service.
    let source = dunce::canonicalize(src_exe)?;
    if !source.is_file() || source != dunce::canonicalize(std::env::current_exe()?)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut input = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&source)?;
    let manager = Handle::manager(SC_MANAGER_CREATE_SERVICE)?;
    let existing = manager.service(SERVICE_ALL_ACCESS)?;
    if let Some(service) = &existing {
        service.stop()?;
    }

    let dir = directory(true)?;
    let exe = dir.join("antidex-helper.exe");
    // Never replace a reparse point.  The service runs as LocalSystem, so following a
    // junction or symlink here would turn a normal helper upgrade into an arbitrary
    // machine-wide file overwrite.
    match std::fs::symlink_metadata(&exe) {
        Ok(metadata) => {
            if !metadata.is_file()
                || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut stage = tempfile::NamedTempFile::new_in(&dir)?;
    io::copy(&mut input, &mut stage)?;
    stage.as_file().sync_all()?;
    let staged = stage.into_temp_path();
    let source_path = wide(staged.to_str().ok_or(io::ErrorKind::InvalidData)?);
    let target_path = wide(exe.to_str().ok_or(io::ErrorKind::InvalidData)?);
    check(unsafe {
        MoveFileExW(
            source_path.as_ptr(),
            target_path.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    })?;

    let command = wide(&format!(r#""{}" --helper-service"#, exe.display()));
    let display = wide("Antidex Helper");
    let account = wide("LocalSystem");
    let service = match existing {
        Some(service) => {
            check(unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    account.as_ptr(),
                    null(),
                    display.as_ptr(),
                )
            })?;
            service
        }
        None => Handle::new(unsafe {
            CreateServiceW(
                manager.0,
                wide(SERVICE_NAME).as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                null(),
                null_mut(),
                null(),
                account.as_ptr(),
                null(),
            )
        })?,
    };
    let mut description =
        wide("Фоновая служба защиты сети Antidex (правила брандмауэра без окон UAC)");
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_mut_ptr(),
    };
    check(unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&info as *const SERVICE_DESCRIPTIONW).cast(),
        )
    })?;
    service.start()
}

pub fn uninstall_elevated() -> io::Result<()> {
    let manager = Handle::manager(0)?;
    if let Some(service) = manager.service(SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)? {
        service.stop()?;
        check(unsafe { DeleteService(service.0) })?;
    }
    let dir = match directory(false) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if let Err(e) = std::fs::remove_file(dir.join("antidex-helper.exe")) {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    let _ = std::fs::remove_dir(dir); // Only if empty.
    Ok(())
}

//! Short helper commands (firewall status and the like) that must end within a limit, with their whole process tree.

use std::io::{self, Read};
use std::process::{Child, Command, Stdio};

/// Runs `cmd` to the end within `limit`: stdin closed, stdout and stderr collected (each kept up to 4 MB, the rest
/// read and dropped). Past the limit its whole process tree is ended and the error kind is `TimedOut`.
pub(crate) fn output_within(cmd: &mut Command, limit: std::time::Duration) -> io::Result<std::process::Output> {
    const KEEP: u64 = 4 * 1024 * 1024;
    fn collect(pipe: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.by_ref().take(KEEP).read_to_end(&mut kept);
                let _ = io::copy(&mut pipe, &mut io::sink());
            }
            let _ = tx.send(kept);
        });
        rx
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let (mut child, tree) = Tree::spawn(cmd)?;
    let (out, err) = (collect(child.stdout.take()), collect(child.stderr.take()));
    let deadline = std::time::Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
            Ok(None) => break Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(error) => break Err(error),
        }
    };
    if status.is_err() {
        let _ = tree.stop();
        let _ = child.kill();
        let _ = child.wait();
    }
    // Descendants that outlive the command (e.g. after setsid() on Unix) can hold stdout/stderr open.
    // Bound pipe drain so Antidex never hangs waiting on detached reader threads.
    drop(tree);
    let drain_deadline = std::time::Instant::now() + if status.is_ok() {
        std::time::Duration::from_secs(2)
    } else {
        std::time::Duration::from_millis(250)
    };
    let take = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(drain_deadline.saturating_duration_since(std::time::Instant::now())).unwrap_or_default()
    };
    let (stdout, stderr) = (take(out), take(err));
    Ok(std::process::Output { status: status?, stdout, stderr })
}

/// A long-running helper (the phone link's Caddy) tied to Antidex: its whole process tree ends when the
/// returned handle is dropped, and on Windows also when Antidex itself ends, however it ends (a kill-on-close job).
pub(crate) struct Tied(#[allow(dead_code)] Tree);

pub(crate) fn spawn_tied(cmd: &mut Command) -> io::Result<(Child, Tied)> {
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let (child, tree) = Tree::spawn(cmd)?;
    Ok((child, Tied(tree)))
}

#[cfg(windows)]
struct Tree(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl Tree {
    fn spawn(cmd: &mut Command) -> io::Result<(Child, Self)> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::{JobObjects::*, Threading::*};

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let tree = Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(job.cast()) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe { SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(), std::mem::size_of_val(&limits) as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // The shell must not run before assignment, even if its first command spawns a child.
        let mut child = cmd.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW).spawn()?;
        let attached = if unsafe { AssignProcessToJobObject(job, child.as_raw_handle().cast()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Self::resume(child.id())
        };
        if let Err(error) = attached {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, tree))
    }

    fn resume(pid: u32) -> io::Result<()> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::{Diagnostics::ToolHelp::*, Threading::*};

        // std::process doesn't expose the primary thread handle. A suspended process has just one thread.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot.cast()) };
        let mut thread = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut found = unsafe { Thread32First(snapshot.as_raw_handle().cast(), &mut thread) };
        while found != 0 {
            if thread.th32OwnerProcessID == pid {
                let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread.th32ThreadID) };
                if handle.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
                return if unsafe { ResumeThread(handle.as_raw_handle().cast()) } == u32::MAX {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                };
            }
            found = unsafe { Thread32Next(snapshot.as_raw_handle().cast(), &mut thread) };
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "Не найден поток команды"))
    }

    fn stop(&self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        if unsafe { TerminateJobObject(self.0.as_raw_handle().cast(), 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
struct Tree(u32);

#[cfg(unix)]
impl Tree {
    fn spawn(cmd: &mut Command) -> io::Result<(Child, Self)> {
        use std::os::unix::process::CommandExt;
        let child = cmd.process_group(0).spawn()?;
        let tree = Self(child.id());
        Ok((child, tree))
    }

    fn stop(&self) -> io::Result<()> {
        if unsafe { libc::kill(-(self.0 as libc::pid_t), libc::SIGKILL) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(error) }
    }
}

#[cfg(unix)]
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_bounded_command_returns_its_output_or_is_ended_at_the_limit() {
        #[cfg(windows)]
        let (quick, slow) = ((r"cmd.exe", vec!["/C", "echo out & echo err 1>&2 & exit /b 3"]),
                             (r"powershell.exe", vec!["-NoProfile", "-Command", "Start-Sleep -Seconds 30"]));
        #[cfg(unix)]
        let (quick, slow) = (("/bin/sh", vec!["-c", "echo out; echo err >&2; exit 3"]), ("/bin/sh", vec!["-c", "sleep 30"]));
        let out = output_within(Command::new(quick.0).args(&quick.1), Duration::from_secs(20)).unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&out.stdout).contains("out") && String::from_utf8_lossy(&out.stderr).contains("err"));
        let started = Instant::now();
        let error = output_within(Command::new(slow.0).args(&slow.1), Duration::from_millis(500)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10), "ended at the limit: {:?}", started.elapsed());
    }
}

//! Finding the Claude Code CLI (the catalogue's «Claude Code CLI», the Xcode card on macOS) and its version and
//! sign-in state for the profile check. Only the official `claude` commands run; nothing of the sign-in passes
//! through this app.

use std::path::PathBuf;
#[cfg(any(not(target_os = "macos"), test))]
use std::path::Path;
use std::process::{Command, Stdio};

/// The user's home folder: USERPROFILE on Windows, HOME elsewhere, each as a fallback for the other.
pub fn home_dir() -> Option<PathBuf> {
    let (first, second) = if cfg!(windows) { ("USERPROFILE", "HOME") } else { ("HOME", "USERPROFILE") };
    [first, second].iter().filter_map(|k| std::env::var_os(k)).find(|v| !v.is_empty()).map(PathBuf::from)
}

/// Folders where the Claude Code binary usually lives, in order: the native installer's, then the
/// package managers' (Homebrew on Apple silicon / Intel, /usr/local, npm-style ~/.npm-global).
#[cfg(any(not(target_os = "macos"), test))]
fn claude_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = home.map(|h| vec![h.join(".local").join("bin")]).unwrap_or_default();
    if !cfg!(windows) {
        v.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map(PathBuf::from));
        if let Some(h) = home {
            v.push(h.join(".npm-global").join("bin"));
        }
    }
    v
}

/// Where Claude Code is installed (native installer first, then the usual folders, then PATH).
#[cfg(not(target_os = "macos"))]
pub fn find_claude() -> Option<PathBuf> {
    let name = if cfg!(windows) { "claude.exe" } else { "claude" };
    let home = home_dir();
    let path = std::env::var_os("PATH").unwrap_or_default();
    claude_dirs(home.as_deref())
        .into_iter()
        .chain(std::env::split_paths(&path).filter(|d| d.is_absolute()))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

#[cfg(target_os = "macos")]
pub fn find_claude() -> Option<PathBuf> {
    crate::macos::cli_command("claude").map(|cmd| PathBuf::from(cmd.get_program()))
}

#[cfg(target_os = "macos")]
fn claude_cmd() -> Option<Command> {
    crate::macos::cli_command("claude")
}

#[cfg(not(target_os = "macos"))]
fn claude_cmd() -> Option<Command> {
    let mut cmd = Command::new(find_claude()?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    Some(cmd)
}

fn status_command(cmd: Command, args: &[&str]) -> Command {
    #[cfg(target_os = "macos")]
    let cmd = crate::macos::without_network(cmd);
    let mut cmd = cmd;
    cmd.args(args).stdin(Stdio::null()).stderr(Stdio::null());
    cmd
}

async fn diagnostic_output(port: u16, args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut cmd = claude_cmd().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
    crate::apps::proxy_env(&mut cmd, port);
    let mut cmd = tokio::process::Command::from(status_command(cmd, args));
    tokio::time::timeout(std::time::Duration::from_secs(5), cmd.kill_on_drop(true).output()).await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

/// For the profile check: (installed, version, signed in, which request timed out), asked through the relay.
pub async fn diagnostic_status(port: u16) -> (bool, Option<String>, Option<bool>, Option<&'static str>) {
    if find_claude().is_none() {
        return (false, None, None, None);
    }
    #[derive(serde::Deserialize)]
    struct SignIn {
        #[serde(rename = "loggedIn")]
        logged_in: bool,
    }
    let (auth, version) = tokio::join!(diagnostic_output(port, &["auth", "status", "--json"]), diagnostic_output(port, &["--version"]));
    let timed_out = |result: &std::io::Result<_>| result.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut);
    let timeout = match (timed_out(&auth), timed_out(&version)) {
        (true, true) => Some("auth_and_version_timeout"),
        (true, false) => Some("auth_timeout"),
        (false, true) => Some("version_timeout"),
        (false, false) => None,
    };
    let signed_in = auth.ok()
        .and_then(|o| serde_json::from_slice::<SignIn>(&o.stdout).ok())
        .map(|s| s.logged_in);
    let version = version.ok().and_then(|o| parse_version(&o));
    (true, version, signed_in, timeout)
}

fn parse_version(output: &std::process::Output) -> Option<String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout.split_whitespace().next().unwrap_or_default();
    (output.status.success() && version.starts_with(|ch: char| ch.is_ascii_digit())).then(|| version.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_lookup_folders() {
        let home = Path::new("home-x");
        let d = claude_dirs(Some(home));
        assert_eq!(d[0], home.join(".local").join("bin"), "native installer first");
        assert_eq!(d.contains(&PathBuf::from("/opt/homebrew/bin")), !cfg!(windows));
        assert_eq!(d.contains(&PathBuf::from("/usr/local/bin")), !cfg!(windows));
        assert!(claude_dirs(None).iter().all(|p| !p.starts_with("home-x")));
    }
}

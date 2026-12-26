//! Finder launches with a short PATH. Include normal CLI installs and keep Node reachable for npm shims.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
#[cfg(target_os = "macos")]
const NO_NETWORK: &str = "(version 1)(allow default)(deny network*)";

fn cli_dirs(home: Option<&Path>, path: &OsStr) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = home.filter(|dir| dir.is_absolute()) {
        dirs.extend([home.join(".local/bin"), home.join(".npm-global/bin")]);
    }
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from));
    dirs.extend(std::env::split_paths(path).filter(|d| d.is_absolute()));
    dirs
}

#[cfg(target_os = "macos")]
pub(crate) fn cli_command(name: &str) -> Option<Command> {
    use std::os::unix::fs::PermissionsExt;

    let home = crate::claude_cli::home_dir();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs = cli_dirs(home.as_deref(), &path);
    let exe = dirs.iter().map(|d| d.join(name)).find(|p| {
        p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })?;
    let mut cmd = Command::new(exe);
    cmd.env("PATH", std::env::join_paths(dirs).ok()?);
    Some(cmd)
}

/// Wrap a local config or discovery command before setting up its stdio.
#[cfg(target_os = "macos")]
pub(crate) fn without_network(cmd: Command) -> Command {
    sandboxed(cmd, NO_NETWORK)
}

/// Strict Seatbelt profile for CLI agents, installers, Terminal and single-process desktop apps on macOS:
/// - Blocks all external IPv4/IPv6/UDP/DNS traffic (`(deny network*)`) and blocks local DNS leaks via `mDNSResponder`.
/// - Allows Unix domain sockets (`SingletonSocket`, Mojo IPC, Crashpad) and loopback bind/inbound for local callbacks.
/// - Restricts outbound loopback IP strictly to the profile's Antidex relay port (`localhost:{port}`) plus any
///   explicitly verified helper ports, preventing a strictly launched app from using another local HTTP/SOCKS proxy.
/// - Blocks `/usr/bin/open` so sign-in links hit Antidex's `gui-bin/open` shim instead of opening Safari/Chrome.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn gui_sandbox_profile_with_helpers(port: u16, helper_ports: &[u16]) -> String {
    let mut rules = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        "(allow network-bind (local unix-socket))".to_string(),
        "(allow network-inbound (local unix-socket))".to_string(),
        "(allow network-outbound (remote unix-socket))".to_string(),
        "(deny network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))".to_string(),
        "(deny network-outbound (remote unix-socket (path-literal \"/var/run/mDNSResponder\")))".to_string(),
        "(allow network-bind (local ip \"localhost:*\"))".to_string(),
        "(allow network-inbound (local ip \"localhost:*\"))".to_string(),
    ];
    let mut allowed = Vec::new();
    if port != 0 {
        allowed.push(port);
    }
    for &helper in helper_ports {
        if helper != 0 && !allowed.contains(&helper) {
            allowed.push(helper);
        }
    }
    for allowed_port in allowed {
        rules.push(format!("(allow network-outbound (remote ip \"localhost:{allowed_port}\"))"));
    }
    rules.push("(deny process-exec (literal \"/usr/bin/open\"))".to_string());
    rules.join("\n")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn gui_sandbox_profile(port: u16) -> String {
    gui_sandbox_profile_with_helpers(port, &[])
}

/// Seatbelt profile for Electron IDEs and multi-process GUI apps on macOS that spawn child helper servers on
/// dynamic OS-assigned ephemeral loopback ports (e.g. Antigravity's `language_server_macos_arm`, VS Code LSPs,
/// OpenCode/Cockpit/T3 backends):
/// - Still blocks ALL external network traffic (`(deny network*)`), `mDNSResponder`, and `/usr/bin/open`.
/// - Explicitly permits the profile relay port (`localhost:{port}`) and local loopback IPC (`localhost:*`),
///   failing closed (`port == 0` emits no outbound IP rule).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn gui_ipc_sandbox_profile(port: u16) -> String {
    let mut rules = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        "(allow network-bind (local unix-socket))".to_string(),
        "(allow network-inbound (local unix-socket))".to_string(),
        "(allow network-outbound (remote unix-socket))".to_string(),
        "(deny network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))".to_string(),
        "(deny network-outbound (remote unix-socket (path-literal \"/var/run/mDNSResponder\")))".to_string(),
        "(allow network-bind (local ip \"localhost:*\"))".to_string(),
        "(allow network-inbound (local ip \"localhost:*\"))".to_string(),
    ];
    if port != 0 {
        rules.push(format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
        rules.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
    }
    rules.push("(deny process-exec (literal \"/usr/bin/open\"))".to_string());
    rules.join("\n")
}

#[cfg(target_os = "macos")]
pub(crate) fn relay_only(cmd: Command, port: u16) -> Command {
    sandboxed(cmd, &gui_sandbox_profile(port))
}

#[cfg(target_os = "macos")]
pub(crate) fn relay_only_gui_ipc(cmd: Command, port: u16) -> Command {
    sandboxed(cmd, &gui_ipc_sandbox_profile(port))
}

#[cfg(target_os = "macos")]
fn sandboxed(cmd: Command, profile: &str) -> Command {
    let mut sandbox = Command::new(SANDBOX_EXEC);
    sandbox.args(["-p", profile]).arg(cmd.get_program()).args(cmd.get_args());
    for (name, value) in cmd.get_envs() {
        match value {
            Some(value) => { sandbox.env(name, value); }
            None => { sandbox.env_remove(name); }
        }
    }
    if let Some(dir) = cmd.get_current_dir() {
        sandbox.current_dir(dir);
    }
    sandbox
}

#[cfg(target_os = "macos")]
fn shell_word(word: &OsStr) -> crate::R<String> {
    let word = word.to_str().ok_or("Путь к программе должен быть в UTF-8.")?;
    Ok(format!("'{}'", word.replace('\'', "'\\''")))
}

#[cfg(target_os = "macos")]
fn terminal_script(command: &Command, banner: &str) -> crate::R<String> {
    use std::fmt::Write as _;
    let mut script = String::from("#!/bin/sh\n/bin/rm -f -- \"$0\"\n");
    if let Some(dir) = command.get_current_dir() {
        writeln!(script, "cd {} || exit 1", shell_word(dir.as_os_str())?).unwrap();
    }
    for (name, value) in command.get_envs() {
        let name = shell_word(name)?;
        match value {
            Some(value) => writeln!(script, "export {name}={}", shell_word(value)?).unwrap(),
            None => writeln!(script, "unset {name}").unwrap(),
        }
    }
    writeln!(script, "printf '%s\\n' {}", shell_word(OsStr::new(banner))?).unwrap();
    script.push_str("exec");
    for word in std::iter::once(command.get_program()).chain(command.get_args()) {
        write!(script, " {}", shell_word(word)?).unwrap();
    }
    script.push('\n');
    Ok(script)
}

/// Give the CLI an interactive TTY via Terminal, without granting Automation permissions.
#[cfg(target_os = "macos")]
pub(crate) fn open_claude_terminal(root: &Path, cli: Command, port: u16, exit: &crate::geo::Geo, folder: Option<&Path>, profile_id: &str) -> crate::R<()> {
    open_in_terminal(root, cli, port, exit, folder, profile_id, "Antidex: строгий режим, сеть только через прокси. Вход в Claude — в браузере Antidex.")
}

/// Any command line program in Terminal the strict way: a sandbox that allows only local sockets, the relay in
/// the proxy variables, the exit's TZ and LANG, `banner` printed first.
#[cfg(target_os = "macos")]
pub(crate) fn open_in_terminal(root: &Path, mut cli: Command, port: u16, exit: &crate::geo::Geo, folder: Option<&Path>, profile_id: &str, banner: &str) -> crate::R<()> {
    use std::{io::Write, os::unix::fs::PermissionsExt};

    let check = relay_only(Command::new("/usr/bin/true"), port).output().map_err(crate::e)?;
    if !check.status.success() {
        return Err("macOS не удалось включить строгий режим.".into());
    }
    crate::apps::relay_proxy_env(&mut cli, port);
    let (lang, region) = crate::geo::locale_of(&exit.country);
    cli.env("TZ", &exit.timezone).env("LANG", format!("{lang}_{region}.UTF-8"));
    let home = crate::claude_cli::home_dir().filter(|home| home.is_absolute()).ok_or("не нашёл домашнюю папку")?;
    crate::gui_apps::prepare_cli_links(&home, profile_id, &mut cli)?;
    cli.current_dir(folder.unwrap_or(&home));

    let script = terminal_script(&relay_only(cli, port), banner)?;
    let mut entry = tempfile::Builder::new().prefix("antidex-run-").suffix(".command").tempfile_in(root).map_err(crate::e)?;
    entry.write_all(script.as_bytes()).map_err(crate::e)?;
    entry.as_file().set_permissions(std::fs::Permissions::from_mode(0o700)).map_err(crate::e)?;
    let (file, path) = entry.keep().map_err(crate::e)?;
    drop(file);
    match Command::new("/usr/bin/open").args(["-b", "com.apple.Terminal"]).arg(&path).output() {
        Ok(result) if result.status.success() => Ok(()),
        result => {
            let _ = std::fs::remove_file(path);
            let error = match result {
                Ok(output) => String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                Err(error) => error.to_string(),
            };
            Err(format!("Не удалось открыть Терминал: {error}"))
        }
    }
}

/// The app menu with the native edit actions (copy and paste in the fields) and the window actions.
#[cfg(target_os = "macos")]
pub(crate) fn menu(app: &tauri::AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{Menu, SubmenuBuilder};

    let app_menu = SubmenuBuilder::new(app, app.package_info().name.as_str())
        .about(None).separator().hide().hide_others().separator().quit().build()?;
    let edit = SubmenuBuilder::new(app, "Правка")
        .undo().redo().separator().cut().copy().paste().select_all().build()?;
    let window = SubmenuBuilder::new(app, "Окно")
        .minimize().maximize().fullscreen().build()?;
    Menu::with_items(app, &[&app_menu, &edit, &window])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finder_path_finds_standard_installs_and_keeps_absolute_path_entries() {
        let home = std::env::current_dir().unwrap();
        let extra = home.join("bin with spaces");
        let path = std::env::join_paths([Path::new(""), Path::new("relative/bin"), extra.as_path()]).unwrap();
        let dirs = cli_dirs(Some(&home), &path);
        assert_eq!(dirs[0], home.join(".local/bin"));
        assert!(dirs.contains(&home.join(".npm-global/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
        assert!(dirs.contains(&PathBuf::from("/usr/local/bin")));
        assert_eq!(dirs.last(), Some(&extra));
        assert!(!dirs.contains(&PathBuf::from("relative/bin")));
    }

    #[test]
    fn sandbox_profile_blocks_external_network_and_mdns_while_allowing_only_relay_port() {
        let profile = gui_sandbox_profile(53001);
        let deny_net = profile.find("(deny network*)").expect("must deny network*");
        let allow_unix = profile.find("(allow network-outbound (remote unix-socket))").expect("must allow unix sockets");
        let deny_mdns = profile
            .find("(deny network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))")
            .expect("must deny mDNSResponder");
        assert!(deny_net < allow_unix, "unix-socket allow must follow deny network*");
        assert!(allow_unix < deny_mdns, "mDNSResponder deny must override generic unix-socket allow");
        assert!(profile.contains("(allow network-bind (local unix-socket))"));
        assert!(profile.contains("(allow network-inbound (local unix-socket))"));
        assert!(profile.contains("(allow network-bind (local ip \"localhost:*\"))"));
        assert!(profile.contains("(allow network-inbound (local ip \"localhost:*\"))"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:53001\"))"));
        assert!(!profile.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(profile.contains("(deny process-exec (literal \"/usr/bin/open\"))"));

        // Zero port emits no outbound IP rule at all (fail closed).
        let zero = gui_sandbox_profile(0);
        assert!(!zero.contains("(allow network-outbound (remote ip "));

        // Verified helper ports are listed explicitly and deduplicated.
        let with_helpers = gui_sandbox_profile_with_helpers(53001, &[54002, 53001, 0]);
        assert!(with_helpers.contains("(allow network-outbound (remote ip \"localhost:53001\"))"));
        assert!(with_helpers.contains("(allow network-outbound (remote ip \"localhost:54002\"))"));
        assert!(!with_helpers.contains("(allow network-outbound (remote ip \"localhost:0\"))"));
        assert!(!with_helpers.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert_eq!(with_helpers.matches("localhost:53001").count(), 1);
    }

    #[test]
    fn gui_ipc_sandbox_profile_keeps_external_network_and_mdns_blocked_while_allowing_ephemeral_ipc() {
        let profile = gui_ipc_sandbox_profile(53001);
        let deny_net = profile.find("(deny network*)").expect("must deny network*");
        let allow_unix = profile.find("(allow network-outbound (remote unix-socket))").expect("must allow unix sockets");
        let deny_mdns = profile
            .find("(deny network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))")
            .expect("must deny mDNSResponder");
        assert!(deny_net < allow_unix);
        assert!(allow_unix < deny_mdns);
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:53001\"))"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(profile.contains("(deny process-exec (literal \"/usr/bin/open\"))"));

        let zero = gui_ipc_sandbox_profile(0);
        assert!(!zero.contains("(allow network-outbound (remote ip "));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn strict_terminal_script_reaches_the_relay_and_blocks_other_local_ports() {
        use std::{io::Write, net::TcpListener};

        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let other_port = other.local_addr().unwrap().port().to_string();

        let check = Command::new("/usr/bin/nc").args(["-z", "-G", "2", "127.0.0.1", &other_port]).output().unwrap();
        assert!(check.status.success(), "The other port must really be reachable outside the sandbox");

        let mut cli = Command::new("/bin/sh");
        let home = tempfile::tempdir().unwrap();
        cli.env("PATH", "/usr/bin:/bin");
        crate::gui_apps::prepare_cli_links(home.path(), "p-1", &mut cli).unwrap();
        crate::apps::relay_proxy_env(&mut cli, relay_port);
        cli.args([
            "-c",
            r#"test "$1" = "name with ' and \$" && test "$HTTPS_PROXY" = "http://127.0.0.1:$2" &&
                test "$ANTIDEX_PROFILE" = p-1 && test "$BROWSER" = "$4/.antidex/bin/open-url" && test -x "$BROWSER" &&
                test "$(command -v open)" = "$4/.antidex/gui-bin/open" && test "$PATH" = "$4/.antidex/gui-bin:/usr/bin:/bin" &&
                /usr/bin/nc -z -G 2 127.0.0.1 "$2" && ! /usr/bin/nc -z -G 2 127.0.0.1 "$3""#,
            "fixture",
            "name with ' and $",
            &relay_port.to_string(),
            &other_port,
            home.path().to_str().unwrap(),
        ]);
        let mut entry = tempfile::NamedTempFile::new().unwrap();
        entry.write_all(terminal_script(&relay_only(cli, relay_port), "Antidex: it's a test").unwrap().as_bytes()).unwrap();
        let result = Command::new("/bin/sh").arg(entry.path()).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(!entry.path().exists(), "Terminal removes its one-shot launch script");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn local_settings_commands_run_but_cannot_connect_to_ip_sockets() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let mut cmd = Command::new("/usr/bin/nc");
        cmd.args(["-z", "-G", "2", "127.0.0.1", &port]);
        assert!(cmd.output().unwrap().status.success());
        assert!(!without_network(cmd).output().unwrap().status.success());
        assert!(without_network(Command::new("/usr/bin/true")).output().unwrap().status.success());
    }
}

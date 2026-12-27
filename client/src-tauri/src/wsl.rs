//! WSL for the cage (Windows): the few `wsl.exe` commands Antidex needs, behind `Runner` so the cage's flow is tested
//! with a fake one. Tests never run the real wsl.exe: the person's own distros are never touched.
//!
//! Commands into the guest use `--exec`, so their arguments reach the program as they are, with no shell of WSL's in
//! between. `wsl.exe`'s own messages are UTF-16; a guest program's output is whatever it writes (UTF-8 here).
use std::net::Ipv4Addr;
use std::path::Path;

pub struct Out {
    pub ok: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait Runner: Send + Sync {
    /// `wsl.exe <args>`, with `stdin` written to it when given.
    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> std::io::Result<Out>;
}

/// `wsl.exe`'s text: UTF-16LE (with or without a BOM) when it looks like it, else UTF-8. NULs and the BOM go.
pub fn decode(bytes: &[u8]) -> String {
    let utf16 = bytes.starts_with(&[0xFF, 0xFE]) || (bytes.len() >= 4 && bytes.len() % 2 == 0 && bytes[1] == 0 && bytes[3] == 0);
    let text = if utf16 {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    text.replace(['\u{feff}', '\0'], "")
}

/// `wsl -l -q`: one distro name per line.
pub fn distros(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// `ip -4 route show default` → the gateway (the host's side of the WSL network).
pub fn gateway(text: &str) -> Option<Ipv4Addr> {
    text.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("default") && w.next() == Some("via")).then(|| w.next()?.parse().ok()).flatten()
    })
}

/// WSL can prefix the guest's UTF-8 stderr with UTF-16LE warnings. Keep the guest error ahead of the length limit.
fn decode_stderr(bytes: &[u8]) -> String {
    let mut guest = bytes;
    while guest.strip_prefix(b"\xff\xfe").unwrap_or(guest).starts_with(b"w\0s\0l\0:\0") {
        let Some(end) = guest.chunks_exact(2).position(|pair| pair == b"\n\0") else { break };
        guest = &guest[(end + 1) * 2..];
        while let Some(rest) = guest.strip_prefix(b"\r\0\n\0").or_else(|| guest.strip_prefix(b"\n\0")) {
            guest = rest;
        }
    }
    if guest.len() == bytes.len() || guest.is_empty() {
        return decode(bytes);
    }
    let guest_text = std::str::from_utf8(guest).ok().filter(|s| {
        !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    });
    if guest_text.is_none() {
        return decode(bytes);
    }
    let warnings = decode(&bytes[..bytes.len() - guest.len()]);
    format!("{}\n{}", decode(guest).trim(), warnings.trim())
}

fn failed(what: &str, out: &Out) -> String {
    let said = decode_stderr(&out.stderr);
    let said = if said.trim().is_empty() { decode(&out.stdout) } else { said };
    let said: String = said.trim().chars().take(300).collect();
    if said.is_empty() { format!("{what}: WSL вернул ошибку") } else { format!("{what}: {said}") }
}

/// WSL 2 is there and answers (`wsl --status`).
pub fn available(r: &dyn Runner) -> bool {
    r.run(&["--status"], None).is_ok_and(|o| o.ok)
}

#[cfg(windows)]
pub fn exists(r: &dyn Runner, name: &str) -> bool {
    try_exists(r, name).unwrap_or(false)
}

/// Removal must distinguish a missing distro from a failed inventory.
pub fn try_exists(r: &dyn Runner, name: &str) -> Result<bool, String> {
    let out = r.run(&["-l", "-q"], None).map_err(|e| e.to_string())?;
    if !out.ok { return Err(failed("Не удалось проверить список машин", &out)); }
    Ok(distros(&decode(&out.stdout)).iter().any(|d| d.eq_ignore_ascii_case(name)))
}

pub fn import(r: &dyn Runner, name: &str, dir: &Path, file: &Path) -> Result<(), String> {
    let (dir, file) = (dir.to_string_lossy(), file.to_string_lossy());
    let out = r.run(&["--import", name, &dir, &file, "--version", "2"], None).map_err(|e| e.to_string())?;
    if out.ok { Ok(()) } else { Err(failed("Не удалось создать машину", &out)) }
}

/// A command in the guest as `user`, without a shell in between. Returns its stdout (UTF-8).
pub fn exec(r: &dyn Runner, name: &str, user: &str, argv: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
    let mut args = vec!["-d", name, "-u", user, "--exec"];
    args.extend_from_slice(argv);
    let out = r.run(&args, stdin).map_err(|e| e.to_string())?;
    if out.ok { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(failed(argv.first().copied().unwrap_or("wsl"), &out)) }
}

/// A shell script in the guest (`sh -s`, the script on stdin) as `user`.
pub fn script(r: &dyn Runner, name: &str, user: &str, text: &str) -> Result<String, String> {
    exec(r, name, user, &["sh", "-s"], Some(text.as_bytes()))
}

/// A script in a login shell (`bash -l`), so the environment file is read: the proxy variables, TZ, LANG.
pub fn login_script(r: &dyn Runner, name: &str, user: &str, text: &str) -> Result<String, String> {
    exec(r, name, user, &["bash", "-ls"], Some(text.as_bytes()))
}

/// Writes `text` to `path` in the guest as root (through a temporary file, so a broken write leaves the old file).
pub fn write_file(r: &dyn Runner, name: &str, path: &str, text: &str, mode: &str) -> Result<(), String> {
    const PUT: &str = r#"umask 022; mkdir -p "$(dirname "$1")" && cat > "$1.antidex-tmp" && chmod "$2" "$1.antidex-tmp" && mv -f "$1.antidex-tmp" "$1""#;
    exec(r, name, "root", &["sh", "-c", PUT, "sh", path, mode], Some(text.as_bytes())).map(|_| ())
}

pub fn terminate(r: &dyn Runner, name: &str) -> Result<(), String> {
    let out = r.run(&["--terminate", name], None).map_err(|e| e.to_string())?;
    if out.ok { Ok(()) } else { Err(failed("Не удалось остановить машину", &out)) }
}

pub fn unregister(r: &dyn Runner, name: &str) -> Result<(), String> {
    let out = r.run(&["--unregister", name], None).map_err(|e| e.to_string())?;
    if out.ok { Ok(()) } else { Err(failed("Не удалось удалить машину", &out)) }
}

/// The real `wsl.exe`, without a console window, each call capped in time.
#[cfg(windows)]
pub struct System;

#[cfg(windows)]
impl Runner for System {
    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> std::io::Result<Out> {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("wsl.exe");
        cmd.args(args).creation_flags(0x08000000)
            .stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn()?;
        let id = child.id();
        let kill_tree = |pid: u32| {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .creation_flags(0x08000000)
                .status();
        };
        let writer = if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
            let owned = data.to_vec();
            Some(std::thread::spawn(move || pipe.write_all(&owned)))
        } else {
            None
        };
        // the longest step (apt and the installer through the proxy) gets 15 minutes
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = tx.send(child.wait_with_output()); });
        match rx.recv_timeout(std::time::Duration::from_secs(900)) {
            Ok(out) => {
                let out = out?;
                if let Some(handle) = writer {
                    if let Ok(Err(e)) = handle.join() {
                        if out.status.success() && e.kind() != std::io::ErrorKind::BrokenPipe {
                            return Err(e);
                        }
                    }
                }
                Ok(Out { ok: out.status.success(), stdout: out.stdout, stderr: out.stderr })
            }
            Err(_) => {
                kill_tree(id);
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "WSL не ответил за 15 минут"))
            }
        }
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::Mutex;

    /// Records every call; answers from `answer(args) -> (ok, stdout)`.
    pub struct Fake {
        pub calls: Mutex<Vec<(Vec<String>, Option<String>)>>,
        pub answer: Box<dyn Fn(&[&str]) -> (bool, String) + Send + Sync>,
    }

    impl Fake {
        pub fn new(answer: impl Fn(&[&str]) -> (bool, String) + Send + Sync + 'static) -> Self {
            Self { calls: Mutex::new(Vec::new()), answer: Box::new(answer) }
        }
        pub fn calls(&self) -> Vec<(Vec<String>, Option<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> std::io::Result<Out> {
            self.calls.lock().unwrap().push((args.iter().map(|s| s.to_string()).collect(), stdin.map(|b| String::from_utf8_lossy(b).into_owned())));
            let (ok, stdout) = (self.answer)(args);
            Ok(Out { ok, stdout: stdout.into_bytes(), stderr: Vec::new() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsl_s_utf16_and_a_guest_s_utf8_are_both_read() {
        let utf16: Vec<u8> = "\u{feff}AlmaLinux-8\r\nantidex-cage\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(distros(&decode(&utf16)), ["AlmaLinux-8", "antidex-cage"]);
        let no_bom: Vec<u8> = "Ubuntu\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(distros(&decode(&no_bom)), ["Ubuntu"]);
        assert_eq!(decode("default via 172.24.160.1 dev eth0\n".as_bytes()), "default via 172.24.160.1 dev eth0\n");
        assert!(distros("\r\n  \r\n").is_empty());
    }

    #[test]
    fn native_multiline_errors_keep_their_order() {
        let text = "wsl: Ошибка запуска\r\nКод ошибки: Wsl/Service\r\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_stderr(&utf16), text);
        assert_eq!(decode_stderr(text.as_bytes()), text);
    }

    #[test]
    fn native_utf16_errors_without_a_trailing_newline_keep_their_order() {
        for text in ["wsl: WSL\r\nОшибка", "wsl: WSL\r\n拒绝访问。"] {
            let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(decode_stderr(&utf16), text);
        }
    }

    #[test]
    fn mixed_stderr_keeps_cyrillic_and_puts_the_guest_first_for_both_byte_lengths() {
        let warning = "wsl: Обнаружен прокси localhost\r\n";
        for guest in ["nft: ошибка", "nft: ошибка\n"] {
            let mut stderr: Vec<u8> = warning.encode_utf16().flat_map(u16::to_le_bytes).collect();
            stderr.extend_from_slice(guest.as_bytes());
            let out = Out { ok: false, stdout: vec![], stderr };
            assert_eq!(failed("net", &out), "net: nft: ошибка\nwsl: Обнаружен прокси localhost");
        }
    }

    #[test]
    fn mixed_stderr_skips_blank_utf16_lines_between_and_after_warnings() {
        for warnings in ["wsl: warning\r\n\r\n", "wsl: first\n\nwsl: warning\n\n\r\n"] {
            let mut stderr: Vec<u8> = warnings.encode_utf16().flat_map(u16::to_le_bytes).collect();
            stderr.extend_from_slice(b"nft: error");
            assert_eq!(decode_stderr(&stderr), format!("nft: error\n{}", warnings.trim_end()));
        }
    }

    #[test]
    fn mixed_stderr_prioritizes_the_guest_before_truncating_multiple_warnings() {
        let warnings = format!("\u{feff}wsl: Прокси\nwsl: {}\r\n", "я".repeat(300));
        let mut stderr: Vec<u8> = warnings.encode_utf16().flat_map(u16::to_le_bytes).collect();
        stderr.extend_from_slice(b"/dev/stdin:3:118: expecting newline or semicolon\n");
        let err = failed("net", &Out { ok: false, stdout: vec![], stderr });
        assert!(err.starts_with("net: /dev/stdin:3:118: expecting newline or semicolon\nwsl: Прокси\nwsl: я"), "{err}");
        assert_eq!(err.chars().count(), "net: ".len() + 300);
    }

    #[test]
    fn the_gateway_comes_from_the_default_route() {
        assert_eq!(gateway("default via 172.24.160.1 dev eth0 proto kernel\n172.24.160.0/20 dev eth0\n"), Some(Ipv4Addr::new(172, 24, 160, 1)));
        assert_eq!(gateway("172.24.160.0/20 dev eth0\n"), None);
        assert_eq!(gateway("default via nonsense dev eth0\n"), None);
    }

    #[test]
    fn guest_commands_go_through_exec_with_their_arguments_as_they_are() {
        let f = fake::Fake::new(|_| (true, String::new()));
        write_file(&f, "antidex-cage", "/etc/wsl.conf", "[boot]\n", "0644").unwrap();
        let (args, stdin) = f.calls().remove(0);
        assert_eq!(&args[..5], ["-d", "antidex-cage", "-u", "root", "--exec"]);
        assert_eq!(&args[5..7], ["sh", "-c"]);
        assert_eq!(&args[8..], ["sh", "/etc/wsl.conf", "0644"], "the path and mode are arguments, never pasted into a script");
        assert_eq!(stdin.as_deref(), Some("[boot]\n"));
        login_script(&f, "antidex-cage", "claude", "echo hi").unwrap();
        assert_eq!(&f.calls()[1].0[5..], ["bash", "-ls"]);
    }

    #[test]
    fn a_failure_says_what_wsl_said() {
        let f = fake::Fake::new(|_| (false, "Ошибка: такой дистрибутив уже есть".into()));
        let err = import(&f, "antidex-cage", Path::new(r"C:\x"), Path::new(r"C:\d.wsl")).unwrap_err();
        assert!(err.contains("уже есть"), "{err}");
        assert!(!available(&f));
    }
}

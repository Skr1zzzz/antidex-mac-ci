//! Launch profile apps with proxy settings understood by common runtimes.
use crate::geo::{self, Geo};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Program {
    pub id: String,
    pub path: PathBuf,
    pub chromium: bool,
    pub java: bool,
}

impl Program {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        if !path.is_absolute() || !path.is_file() {
            return Err("Выбери существующий исполняемый файл.".into());
        }
        #[cfg(windows)]
        if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
            return Err("Выбери файл .exe.".into());
        }
        let dir = path.parent().unwrap();
        let chromium = dir.join("resources/app.asar").is_file()
            || std::fs::read_dir(dir).is_ok_and(|entries| {
                entries.filter_map(Result::ok).any(|entry| {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    name.starts_with("chrome_") && name.ends_with(".pak") && entry.path().is_file()
                })
            });
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let java = name.eq_ignore_ascii_case("java") || name.eq_ignore_ascii_case("javaw");
        Ok(Self { id: uuid::Uuid::new_v4().to_string(), path, chromium, java })
    }
}

#[derive(Deserialize)]
pub struct LaunchOptions {
    pub args: Vec<String>,
    pub chromium: bool,
    /// still sent by the UI; the Java proxy settings now go to every program (`proxy_env`)
    #[allow(dead_code)]
    pub java: bool,
    pub capture: bool,
}

#[derive(Serialize)]
pub struct Output {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub fn exit_ready(exit: &Geo) -> bool {
    exit.ip.parse::<std::net::IpAddr>().is_ok()
        && exit.country.len() == 2 && exit.country.bytes().all(|b| b.is_ascii_uppercase())
        && !exit.timezone.trim().is_empty()
}

/// States Google does not offer Antigravity in: the ones missing from its list of 225 countries and territories
/// (antigravity.google/docs/faq, read 2026-12-12). The exit's country is the only sign before a start: without an
/// account Google answers 401 from every country alike.
const NO_ANTIGRAVITY: [&str; 14] = ["AD", "AF", "BY", "CN", "CU", "IR", "KP", "MC", "MD", "MM", "RU", "SM", "SY", "VA"];

/// Antigravity in every form Antidex starts: the app and its CLI by card, the Mac's `code-…`/`agent-…` id, a saved exe's path.
pub(crate) fn is_antigravity(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let name = name.strip_prefix("code-").or_else(|| name.strip_prefix("agent-")).unwrap_or(name);
    matches!(name, "antigravity" | "antigravity ide" | "antigravity-ide" | "agy")
}

/// Antigravity does not start on an exit Google refuses it on: the person reads why here, not a region error inside it.
pub fn antigravity_exit(program: &str, exit: &Geo) -> Result<(), String> {
    if is_antigravity(program) && NO_ANTIGRAVITY.contains(&exit.country.as_str()) {
        return Err(format!("Antigravity не работает в стране прокси ({}): Google её не обслуживает. Выбери прокси другой страны или напиши в поддержку.", exit.country));
    }
    Ok(())
}

pub fn require_launch_support() -> Result<(), String> {
    if cfg!(target_os = "macos") {
        return Err("Не удалось гарантировать прокси для запуска. Укажи адрес реле в самом приложении.".into());
    }
    Ok(())
}

/// The profile's relay for a program and everything it starts (the proxied terminal, apps, the browser, editor CLIs):
/// the proxy variables, plus what the runtimes that ignore them need. Programs that open raw connections past all of
/// this are what strict mode is for.
pub(crate) fn relay_proxy_env(cmd: &mut Command, relay_port: u16) {
    let proxy = format!("http://127.0.0.1:{relay_port}");
    // Patched Antigravity backends prefer AG_LS_PROXY, and gRPC can prefer its own proxy and bypass list.
    // Set these on the child so editors and terminals can start the backend without inheriting another route.
    for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy",
              "AG_LS_PROXY", "grpc_proxy", "GRPC_PROXY"] {
        cmd.env(k, &proxy);
    }
    for k in ["NO_PROXY", "no_proxy", "no_grpc_proxy", "NO_GRPC_PROXY"] {
        cmd.env(k, "localhost,127.0.0.1,::1");
    }
    // Node (MCP servers, hooks, scripts an agent runs, Electron's own Node) ignores the variables above unless asked
    cmd.env("NODE_USE_ENV_PROXY", "1");
    // Explicit relay port for Duo and child helpers so they can re-verify the route before every launch (#301).
    cmd.env("ANTIDEX_RELAY_PORT", relay_port.to_string());
}

pub fn proxy_env(cmd: &mut Command, relay_port: u16) {
    relay_proxy_env(cmd, relay_port);
    // Java ignores them as well: its own system properties, after whatever the person already had there
    cmd.env("JAVA_TOOL_OPTIONS", java_options(relay_port));
    // ssh cannot cross an HTTP proxy: git may use only http(s) and local repositories (an ssh remote fails instead
    // of connecting directly), and SSH addresses of the big hosts become https
    cmd.env("GIT_ALLOW_PROTOCOL", "https:http:file");
    git_ssh_as_https(cmd);
}

/// `JAVA_TOOL_OPTIONS` of this process with the relay's HTTP, HTTPS and SOCKS settings added.
fn java_options(relay_port: u16) -> String {
    let inherited = std::env::var("JAVA_TOOL_OPTIONS").unwrap_or_default();
    let port = relay_port;
    format!(
        "{} -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={port} \
         -DsocksProxyHost=127.0.0.1 -DsocksProxyPort={port} -Dhttp.nonProxyHosts=localhost|127.0.0.1|[::1] \
         -DsocksNonProxyHosts=localhost|127.0.0.1|[::1]",
        inherited.trim(),
    ).trim().to_string()
}

/// Hosts whose SSH remotes git is told to reach over https instead.
const SSH_HOSTS: [&str; 3] = ["github.com", "gitlab.com", "bitbucket.org"];

/// `url.https://<host>/.insteadOf` for the SSH forms of the big hosts, as `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`
/// after the ones this process already passes on.
fn git_ssh_as_https(cmd: &mut Command) {
    let inherited = std::env::var("GIT_CONFIG_COUNT").ok().and_then(|n| n.trim().parse::<usize>().ok())
        .filter(|&n| n <= 1000 && (0..n).all(|i| std::env::var_os(format!("GIT_CONFIG_KEY_{i}")).is_some()))
        .unwrap_or(0);
    let mut next = inherited;
    for host in SSH_HOSTS {
        for ssh in [format!("git@{host}:"), format!("ssh://git@{host}/")] {
            cmd.env(format!("GIT_CONFIG_KEY_{next}"), format!("url.https://{host}/.insteadOf"));
            cmd.env(format!("GIT_CONFIG_VALUE_{next}"), ssh);
            next += 1;
        }
    }
    cmd.env("GIT_CONFIG_COUNT", next.to_string());
}

/// `profile`: the profile this program runs in, passed as `ANTIDEX_PROFILE` to it and to everything it starts. The
/// browser's link router (links.rs) reads it from there: a sign-in link opened by the program goes to this profile.
pub fn command(program: &Program, options: &LaunchOptions, port: u16, exit: &Geo, profile: &str) -> Command {
    let proxy = format!("http://127.0.0.1:{port}");
    let (lang, region) = geo::locale_of(&exit.country);
    let mut child = Command::new(&program.path);
    child.current_dir(program.path.parent().unwrap());
    // JAVA_TOOL_OPTIONS for Java programs (`options.java`) comes with the proxy variables for every program
    proxy_env(&mut child, port);
    child.env("TZ", &exit.timezone).env("LANG", format!("{lang}_{region}.UTF-8"));
    child.env(crate::links::PROFILE_ENV, profile);
    if options.chromium {
        child.arg(format!("--proxy-server={proxy}"));
        // WebRTC would otherwise send UDP (STUN) past the proxy and show the real address to the other side
        child.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
    }
    // WebView2 apps (Tauri, e.g. the OpenCode app) take their browser flags from here; others ignore it
    child.env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        format!("--proxy-server={proxy} --force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
    child.args(&options.args);
    child
}

pub fn start(program: &Program, options: &LaunchOptions, port: u16, exit: &Geo, profile: &str) -> std::io::Result<tokio::process::Child> {
    spawn(command(program, options, port, exit, profile), options.capture)
}

pub fn spawn(command: Command, capture: bool) -> std::io::Result<tokio::process::Child> {
    let mut child = tokio::process::Command::from(command);
    if capture {
        child.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        #[cfg(windows)]
        child.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    child.spawn()
}

async fn read_output(mut stream: impl AsyncRead + Unpin) -> std::io::Result<(String, bool)> {
    const LIMIT: usize = 16 * 1024;
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let mut truncated = false;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated));
        }
        let keep = n.min(LIMIT - bytes.len());
        bytes.extend_from_slice(&buf[..keep]);
        truncated |= keep < n;
    }
}

pub async fn collect(child: tokio::process::Child) -> Result<Output, String> {
    collect_within(child, Duration::from_secs(30)).await
}

/// Wait for the program and its output, at most `limit` (the child is killed when the wait is dropped).
pub async fn collect_within(mut child: tokio::process::Child, limit: Duration) -> Result<Output, String> {
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (status, (stdout, out_cut), (stderr, err_cut)) = tokio::time::timeout(limit, async {
        tokio::try_join!(child.wait(), read_output(stdout), read_output(stderr))
    }).await.map_err(|_| format!("Превышено время ожидания вывода ({} с).", limit.as_secs()))?
        .map_err(|err| err.to_string())?;
    Ok(Output { success: status.success(), code: status.code(), stdout, stderr, truncated: out_cut || err_cut })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit() -> Geo {
        Geo { ip: "192.0.2.1".into(), country: "DE".into(), timezone: "Europe/Berlin".into(), ..Geo::default() }
    }

    #[test]
    fn antigravity_needs_an_exit_google_serves() {
        let exit = |country: &str| Geo { country: country.into(), ..exit() };
        for program in ["antigravity", "agy", "agent-agy", "code-antigravity", r"C:\Tools\Antigravity\Antigravity.exe", "Antigravity IDE.exe"] {
            for country in ["RU", "BY", "CN"] {
                let refusal = antigravity_exit(program, &exit(country)).unwrap_err();
                assert!(refusal.contains(country) && !refusal.contains("192.0.2.1"), "the country, never the address: {refusal}");
            }
            // Hong Kong is on Google's list for Antigravity, unlike its list for the Gemini API
            for country in ["ES", "FI", "US", "KZ", "HK"] {
                assert_eq!(antigravity_exit(program, &exit(country)), Ok(()), "{program} {country}");
            }
        }
        for other in ["terminal", "vscode", "cursor", "claude-cli", r"C:\antigravity\code.exe", "antigravity-notes.exe"] {
            assert_eq!(antigravity_exit(other, &exit("RU")), Ok(()), "{other}");
        }
    }

    #[test]
    fn requires_exit_ip_country_and_timezone() {
        assert!(exit_ready(&exit()));
        assert!(!exit_ready(&Geo { ip: "unknown".into(), ..exit() }));
        assert!(!exit_ready(&Geo { country: String::new(), ..exit() }));
        assert!(!exit_ready(&Geo { timezone: String::new(), ..exit() }));
    }

    #[test]
    fn cockpit_webview_and_workers_inherit_the_same_relay() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("cockpit-tools.exe");
        std::fs::write(&exe, []).unwrap();
        let program = Program::new(exe).unwrap();
        let options = LaunchOptions { chromium: true, java: false, capture: false, args: vec![] };
        let cmd = crate::desktop_command(&program, None, options, 12345, &exit(), "profile");
        let env = |name: &str| cmd.get_envs().find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v).unwrap().to_str().unwrap();
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            assert_eq!(env(name), "http://127.0.0.1:12345");
        }
        assert_eq!(env("NO_PROXY"), "localhost,127.0.0.1,::1");
        assert!(env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").contains("--proxy-server=http://127.0.0.1:12345"));
        assert!(cmd.get_args().next().is_none());
    }

    #[test]
    fn detects_runtimes_and_configures_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Program with spaces.exe");
        std::fs::write(&path, []).unwrap();
        assert!(!Program::new(path.clone()).unwrap().chromium);
        let pak = dir.path().join("chrome_100_percent.pak");
        std::fs::write(&pak, []).unwrap();
        assert!(Program::new(path.clone()).unwrap().chromium);
        std::fs::remove_file(&pak).unwrap();
        std::fs::create_dir(dir.path().join("resources")).unwrap();
        std::fs::write(dir.path().join("resources/app.asar"), []).unwrap();
        let program = Program::new(path).unwrap();
        assert!(program.chromium);
        let java = dir.path().join("javaw.exe");
        std::fs::write(&java, []).unwrap();
        assert!(Program::new(java).unwrap().java);
        let mut options = LaunchOptions { args: vec!["two words".into()], chromium: true, java: true, capture: false };
        let child = command(&program, &options, 12345, &exit(), "profile-1");
        assert_eq!(child.get_current_dir(), Some(dir.path()));
        assert_eq!(child.get_args().collect::<Vec<_>>(), ["--proxy-server=http://127.0.0.1:12345",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "two words"]);
        let env = |name: &str| child.get_envs().find(|(key, _)| {
            key.to_string_lossy().eq_ignore_ascii_case(name)
        }).and_then(|(_, value)| value).unwrap().to_str().unwrap();
        for name in ["http_proxy", "https_proxy", "all_proxy"] {
            assert_eq!(env(name), "http://127.0.0.1:12345");
        }
        assert_eq!(env("NO_PROXY"), "localhost,127.0.0.1,::1");
        // the profile a program runs in: its link router and its shortcuts find it through this variable
        assert_eq!(env("ANTIDEX_PROFILE"), "profile-1");
        assert_eq!(env("LANG"), "de_DE.UTF-8");
        assert_eq!(env("TZ"), "Europe/Berlin");
        let java_opts = env("JAVA_TOOL_OPTIONS");
        for option in ["-Dhttp.proxyPort=12345", "-Dhttps.proxyHost=127.0.0.1", "-DsocksProxyPort=12345"] {
            assert!(java_opts.split_whitespace().any(|opt| opt == option));
        }
        options.chromium = false;
        options.java = false;
        let child = command(&program, &options, 12345, &exit(), "profile-2");
        assert_eq!(child.get_args().collect::<Vec<_>>(), ["two words"]);
        assert_eq!(env_of(&child, "ANTIDEX_PROFILE").as_deref(), Some("profile-2"));
        // Java settings travel with the proxy variables for any program: a non-Java one ignores them
        assert!(child.get_envs().any(|(key, _)| key == "JAVA_TOOL_OPTIONS"));
    }

    fn env_of(cmd: &Command, name: &str) -> Option<String> {
        cmd.get_envs().find(|(k, _)| *k == name || (cfg!(windows) && k.to_string_lossy().eq_ignore_ascii_case(name)))
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    }

    #[test]
    fn antigravity_and_grpc_follow_the_profile_even_with_another_proxy_configured() {
        let mut cmd = Command::new("agy.exe");
        let proxies = ["AG_LS_PROXY", "HTTPS_PROXY", "grpc_proxy", "GRPC_PROXY"];
        let bypass = ["NO_PROXY", "no_grpc_proxy", "NO_GRPC_PROXY"];
        for key in proxies { cmd.env(key, "http://127.0.0.1:53129"); }
        for key in bypass { cmd.env(key, "*"); }
        relay_proxy_env(&mut cmd, 23456);
        for key in proxies {
            assert_eq!(env_of(&cmd, key).as_deref(), Some("http://127.0.0.1:23456"), "{key}");
        }
        for key in bypass {
            assert_eq!(env_of(&cmd, key).as_deref(), Some("localhost,127.0.0.1,::1"), "{key}");
        }
    }

    #[test]
    fn the_relay_reaches_node_java_and_git_too() {
        let mut cmd = Command::new("x");
        proxy_env(&mut cmd, 23456);
        assert_eq!(env_of(&cmd, "HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:23456"));
        assert_eq!(env_of(&cmd, "NODE_USE_ENV_PROXY").as_deref(), Some("1"));
        let java = env_of(&cmd, "JAVA_TOOL_OPTIONS").unwrap();
        for option in ["-Dhttps.proxyHost=127.0.0.1", "-Dhttps.proxyPort=23456", "-DsocksProxyPort=23456"] {
            assert!(java.split_whitespace().any(|o| o == option), "{java}");
        }
        assert_eq!(env_of(&cmd, "GIT_ALLOW_PROTOCOL").as_deref(), Some("https:http:file"));
        let count: usize = env_of(&cmd, "GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let pairs: Vec<(String, String)> = (0..count).filter_map(|i| Some((env_of(&cmd, &format!("GIT_CONFIG_KEY_{i}"))?, env_of(&cmd, &format!("GIT_CONFIG_VALUE_{i}"))?))).collect();
        assert!(pairs.contains(&("url.https://github.com/.insteadOf".into(), "git@github.com:".into())), "{pairs:?}");
        assert!(pairs.contains(&("url.https://gitlab.com/.insteadOf".into(), "ssh://git@gitlab.com/".into())));
    }

    /// A real git under these variables refuses ssh before connecting and rewrites the big hosts to https (which then
    /// goes to the refusing proxy: nothing here reaches the network).
    #[test]
    fn git_under_the_relay_never_uses_ssh() {
        if Command::new("git").arg("--version").output().is_err() {
            return println!("git is not installed: skipped");
        }
        let run = |url: &str| {
            let mut cmd = Command::new("git");
            // nothing listens on port 9: a request that would leave fails at once
            proxy_env(&mut cmd, 9);
            // a proxy in the developer's own git config must not take the test to the real host either
            cmd.args(["-c", "http.proxy=http://127.0.0.1:9", "ls-remote", url])
                .env("GIT_TERMINAL_PROMPT", "0").env("GIT_SSH_COMMAND", "exit 97");
            let out = crate::process::output_within(&mut cmd, Duration::from_secs(30)).unwrap();
            assert!(!out.status.success());
            String::from_utf8_lossy(&out.stderr).to_lowercase()
        };
        let other = run("ssh://git@example.invalid/a/b.git");
        assert!(other.contains("not allowed") || other.contains("transport"), "{other}");
        let github = run("git@github.com:a/b.git");
        assert!(github.contains("127.0.0.1") || github.contains("proxy") || github.contains("connect"), "{github}");
        assert!(!github.contains("not allowed"), "rewritten to https: {github}");
    }
}

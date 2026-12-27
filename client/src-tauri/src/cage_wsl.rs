//! The cage's guest side on Windows (WSL2), on top of `wsl.rs` and the texts in `cage.rs`. The app runs these in order
//! (lib.rs `cage_create`): download → import → the relay on the gateway → the guest's files → the root setup → a restart
//! (wsl.conf and the boot rules apply) → the official Claude Code installer → the network check → the cage checks.
//! Each function here is one step, testable with `wsl::fake::Fake`.
use crate::cage;
use crate::wsl::{self, Runner};
use std::net::Ipv4Addr;

/// What the guest needs to know.
pub struct Guest<'a> {
    /// the port of the cage's relay on the gateway
    pub port: u16,
    pub tz: &'a str,
    pub lang: &'a str,
    /// Windows paths: the link inbox (`~/.antidex/open`) and the shared project folder
    pub inbox: &'a str,
    pub project: Option<&'a str>,
}

/// The host's side of the WSL network as the guest sees it (where the cage's relay must listen).
pub fn gateway(r: &dyn Runner) -> Result<Ipv4Addr, String> {
    let out = wsl::exec(r, cage::NAME, "root", &["ip", "-4", "route", "show", "default"], None)?;
    wsl::gateway(&out).ok_or_else(|| "у машины нет сети WSL (нет маршрута по умолчанию)".to_string())
}

/// The guest's files, written as root. The distro's own first-run setup (OOBE) is taken out: the cage's user is ours.
pub fn write_files(r: &dyn Runner, g: &Guest) -> Result<(), String> {
    let files: [(&str, String, &str); 6] = [
        ("/etc/wsl.conf", cage::wsl_conf(), "0644"),
        (cage::RULES_FILE, cage::rules_template(g.port), "0644"),
        (cage::NET_SCRIPT, cage::net_script(), "0755"),
        (cage::ENV_FILE, cage::env_file(g.port, g.tz, g.lang)?, "0644"),
        (cage::OPEN_URL, cage::open_url_script(), "0755"),
        ("/etc/fstab", cage::fstab(g.inbox, g.project)?, "0644"),
    ];
    for (path, text, mode) in &files {
        wsl::write_file(r, cage::NAME, path, text, mode)?;
    }
    wsl::script(r, cage::NAME, "root", "rm -f /etc/wsl-distribution.conf\n").map(|_| ())
}

/// The root setup (tools through the relay, the user without sudo, the rules), then a restart so that wsl.conf (no
/// interop, no automount, the boot rules) takes effect.
pub fn setup(r: &dyn Runner, lang: &str) -> Result<(), String> {
    wsl::script(r, cage::NAME, "root", &cage::setup_script(lang))?;
    wsl::terminate(r, cage::NAME)?;
    // the next command boots it again: the boot script closes the network before anything else runs
    wsl::exec(r, cage::NAME, "root", &["true"], None).map(|_| ())
}

/// The official installer, as the cage's user, through the relay (a login shell reads the environment file).
pub fn install_claude(r: &dyn Runner) -> Result<(), String> {
    wsl::login_script(r, cage::NAME, cage::USER, &format!("{}\n", cage::INSTALL_CLAUDE)).map(|_| ())
}

/// Whether the cage's user listens on `port` (only asked when WSL's relay holds that port on the host).
#[cfg(windows)]
pub fn user_listens(r: &dyn Runner, port: u16) -> bool {
    wsl::script(r, cage::NAME, "root", &cage::listens_script(port))
        .is_ok_and(|out| cage::parse_checks(&out).get("listens").map(String::as_str) == Some("yes"))
}

/// Freehand in the cage: whether it is there, and its installation (through the relay, as the cage's user).
#[cfg(windows)]
pub fn freehand_ready(r: &dyn Runner) -> bool {
    wsl::exec(r, cage::NAME, cage::USER, &["test", "-x", cage::FREEHAND_BIN], None).is_ok()
}
#[cfg(windows)]
pub fn install_freehand(r: &dyn Runner) -> Result<String, String> {
    wsl::login_script(r, cage::NAME, cage::USER, &cage::install_freehand_script()).map(|out| out.trim().to_string())
}

/// The cage's lines for «Проверка защиты». `host_port`: a port on the host's 127.0.0.1 (the profile's relay) the guest
/// must not reach; `want_exit`: the profile's exit address, compared here and never shown.
pub fn check(r: &dyn Runner, relay: cage::Relay, host_port: u16, want_exit: &str) -> Vec<crate::checks::Check> {
    let closed = network_closed(r, relay).is_ok();
    let mut values = if closed {
        cage::parse_checks(&wsl::login_script(r, cage::NAME, cage::USER, &cage::checks_script(host_port)).unwrap_or_default())
    } else {
        Default::default()
    };
    values.insert("rules".into(), if closed { "yes" } else { "no" }.into());
    let exit_ok = values.get("exit").is_some_and(|e| !e.is_empty() && e == want_exit);
    cage::cage_checks(&values, exit_ok)
}

/// How many bytes of Claude Code's official download are in the cage so far (its installer keeps the binary under
/// the user's ~/.claude/downloads while it comes in); None before it starts.
#[cfg(windows)]
pub fn download_size(r: &dyn Runner) -> Option<u64> {
    let out = wsl::exec(r, cage::NAME, cage::USER, &["sh", "-c", "du -sb \"$HOME/.claude/downloads\" 2>/dev/null | cut -f1"], None).ok()?;
    out.trim().parse().ok().filter(|n| *n > 0)
}

/// Stop the whole distro, including background jobs. Never boot it again just to delete a table
/// shared by WSL. Its UID-scoped rules survive a failed unregister and the next setup replaces them.
pub fn remove(r: &dyn Runner) -> Result<(), String> {
    if wsl::try_exists(r, cage::NAME)? {
        wsl::terminate(r, cage::NAME)?;
        wsl::unregister(r, cage::NAME)?;
    }
    Ok(())
}

pub fn require_nat(r: &dyn Runner) -> Result<(), String> {
    let mode = wsl::exec(r, cage::NAME, "root", &["wslinfo", "--networking-mode"], None);
    cage::mode_allows_cage(mode.as_deref().ok().map(str::trim))
}

fn net(r: &dyn Runner, action: &str) -> Result<(), String> {
    wsl::exec(r, cage::NAME, "root", &[cage::NET_SCRIPT, action], None).map(|_| ())
}

/// Upgrade the boot guard of existing cages too. Once held, even an intervening reboot
/// can only install the drop-only table. No login is possible until activation.
/// If either writing the guard or applying `--hold` fails, terminate the WSL distro so running
/// processes cannot remain without verified isolation (#201).
pub fn hold(r: &dyn Runner) -> Result<(), String> {
    let write_res = wsl::write_file(r, cage::NAME, cage::NET_SCRIPT, &cage::net_script(), "0755");
    let hold_res = net(r, "--hold");
    if write_res.is_ok() && hold_res.is_ok() {
        return Ok(());
    }
    let mut errs = Vec::new();
    if let Err(err) = write_res {
        errs.push(format!("обновление скрипта блокировки: {err}"));
    }
    if let Err(err) = hold_res {
        errs.push(format!("блокировка сети клетки: {err}"));
    }
    if let Err(err) = wsl::terminate(r, cage::NAME) {
        errs.push(format!("остановка клетки: {err}"));
    }
    Err(errs.join("; "))
}

/// Called under the host's lifecycle lock with the guest held. Both files are replaced
/// before the one nft transaction that permits traffic to the new endpoint.
pub fn activate(r: &dyn Runner, relay: cage::Relay, tz: &str, lang: &str) -> Result<(), String> {
    let env = cage::env_file(relay.port, tz, lang)?;
    wsl::write_file(r, cage::NAME, cage::RULES_FILE, &cage::rules_template(relay.port), "0644")?;
    wsl::write_file(r, cage::NAME, cage::ENV_FILE, &env, "0644")?;
    net(r, "--activate")?;
    network_closed(r, relay)?;
    let _ = wsl::script(r, cage::NAME, "root", &cage::fstab_fix());
    Ok(())
}

fn verify_network(r: &dyn Runner, relay: cage::Relay) -> Result<(), String> {
    require_nat(r)?;
    if gateway(r)? != relay.host || !cage::rules_match(&wsl::script(r, cage::NAME, "root", &cage::rules_check())?, relay) {
        return Err("Не удалось подтвердить правила сети клетки для текущего ретранслятора.".into());
    }
    Ok(())
}

/// Never continue with an unverifiable live table. An open reapplies the known-good files first.
/// If emergency `--hold` fails, terminate the WSL distro and preserve both failure reasons (#201).
pub fn network_closed(r: &dyn Runner, relay: cage::Relay) -> Result<(), String> {
    if let Err(why) = verify_network(r, relay) {
        if let Err(hold_err) = net(r, "--hold") {
            let mut msg = format!("{why} Аварийная блокировка сети не удалась: {hold_err}.");
            if let Err(term_err) = wsl::terminate(r, cage::NAME) {
                msg.push_str(&format!(" Остановка клетки не удалась: {term_err}."));
            }
            return Err(msg);
        }
        return Err(why);
    }
    Ok(())
}

/// Check the login environment and the actual exit from inside the cage before opening a shell.
pub fn verify_exit(r: &dyn Runner, relay: cage::Relay, want: &str) -> Result<(), String> {
    let script = format!(r#"set -e
[ "$HTTPS_PROXY" = '{url}' ] && [ "$https_proxy" = "$HTTPS_PROXY" ] || exit 1
/usr/bin/curl -q -fsS --max-time 20 --retry 2 --proxy "$HTTPS_PROXY" --noproxy '' https://ipinfo.io/ip
"#, url = relay.url());
    let actual = wsl::login_script(r, cage::NAME, cage::USER, &script);
    if !want.is_empty() && actual.is_ok_and(|text| text.trim() == want) {
        return network_closed(r, relay);
    }
    Err("Выход из клетки не совпал с проверенным выходом профиля. Запуск отменён.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsl::fake::Fake;

    fn guest() -> Guest<'static> {
        Guest { port: 51234, tz: "Europe/Madrid", lang: "es_ES.UTF-8", inbox: r"C:\Users\a\.antidex\open", project: None }
    }

    #[test]
    fn the_files_go_in_as_root_and_the_first_run_setup_is_taken_out() {
        let f = Fake::new(|_| (true, String::new()));
        write_files(&f, &guest()).unwrap();
        let calls = f.calls();
        let written: Vec<&str> = calls.iter().filter(|(a, _)| a.get(6).map(String::as_str) == Some("-c")).map(|(a, _)| a[9].as_str()).collect();
        assert_eq!(written, ["/etc/wsl.conf", cage::RULES_FILE, cage::NET_SCRIPT, cage::ENV_FILE, cage::OPEN_URL, "/etc/fstab"]);
        assert!(calls.iter().all(|(a, _)| a[..4] == ["-d", "antidex-cage", "-u", "root"]), "all as root in the cage only");
        let rules = calls.iter().find(|(a, _)| a.get(9).map(String::as_str) == Some(cage::RULES_FILE)).unwrap();
        assert!(rules.1.as_deref().unwrap().contains("ip daddr @GW@ tcp dport 51234 accept"));
        assert_eq!(calls.last().unwrap().1.as_deref(), Some("rm -f /etc/wsl-distribution.conf\n"));
    }

    #[test]
    fn the_setup_restarts_the_guest_so_the_rules_and_wsl_conf_apply() {
        let f = Fake::new(|_| (true, String::new()));
        setup(&f, "es_ES.UTF-8").unwrap();
        let calls = f.calls();
        assert!(calls[0].1.as_deref().unwrap().contains("passwd -l root"));
        assert_eq!(calls[1].0, ["--terminate", "antidex-cage"]);
        assert_eq!(calls[2].0[4..], ["--exec", "true"]);
    }

    #[test]
    fn claude_is_installed_by_the_official_installer_as_the_cage_s_user_in_a_login_shell() {
        let f = Fake::new(|_| (true, String::new()));
        install_claude(&f).unwrap();
        let (args, stdin) = f.calls().remove(0);
        assert_eq!(args, ["-d", "antidex-cage", "-u", "claude", "--exec", "bash", "-ls"]);
        assert!(stdin.unwrap().contains("https://claude.ai/install.sh"));
    }

    const TABLE: &str = r#"table inet antidex_cage {
        chain output {
                type filter hook output priority filter; policy accept;
                meta skuid 60321 jump cage
        }

        chain cage {
                oifname "lo" accept
                ip daddr 172.24.160.1 tcp dport 51234 accept
                counter packets 17 bytes 852 drop
        }
    }
"#;

    fn endpoint() -> cage::Relay {
        cage::Relay { host: Ipv4Addr::new(172, 24, 160, 1), port: 51234 }
    }

    fn healthy(args: &[&str]) -> (bool, String) {
        let text = match args.last().copied() {
            Some("default") => "default via 172.24.160.1 dev eth0\n",
            Some("--networking-mode") => "nat\n",
            Some("-s") => TABLE,
            Some("-ls") => "203.0.113.9\n",
            _ => "",
        };
        (true, text.into())
    }

    #[test]
    fn only_a_complete_live_table_for_this_relay_passes() {
        let relay = endpoint();
        assert!(network_closed(&Fake::new(healthy), relay).is_ok());
        assert!(cage::rules_match(&TABLE.replace("priority filter", "priority 0"), relay));
        for broken in [
            TABLE.replace("meta skuid 60321", "meta skuid 1000"),
            TABLE.replace("hook output", "hook input"),
            TABLE.replace("jump cage", "accept"),
            TABLE.replace("oifname \"lo\" accept", "accept"),
            TABLE.replace("172.24.160.1", "172.24.160.2"),
            TABLE.replace("51234", "51235"),
            TABLE.replace("counter packets 17 bytes 852 drop", ""),
            TABLE.replace("drop", "accept"),
            TABLE.replace("chain cage {", "chain cage {\naccept"),
            TABLE.replace("drop", "drop\naccept"),
            "rules=yes\n".into(),
        ] {
            let f = Fake::new(move |args| if args.ends_with(&["-s"]) { (true, broken.clone()) } else { healthy(args) });
            assert!(network_closed(&f, relay).is_err());
            assert!(f.calls().last().unwrap().0.ends_with(&["--hold".into()]));
        }
        for (ok, mode) in [(true, "mirrored"), (true, "unknown"), (true, ""), (false, "nat")] {
            let f = Fake::new(move |args| if args.ends_with(&["--networking-mode"]) { (ok, mode.into()) } else { healthy(args) });
            assert!(network_closed(&f, relay).is_err());
        }
    }

    #[test]
    fn route_change_keeps_the_guest_held_until_both_files_are_ready() {
        let f = Fake::new(healthy);
        hold(&f).unwrap();
        activate(&f, endpoint(), "Europe/Madrid", "es_ES.UTF-8").unwrap();
        let calls = f.calls();
        assert_eq!(calls[1].0.last().unwrap(), "--hold");
        assert_eq!(calls[2].0[9], cage::RULES_FILE);
        assert!(calls[2].1.as_ref().unwrap().contains("tcp dport 51234"));
        assert_eq!(calls[3].0[9], cage::ENV_FILE);
        assert!(calls[3].1.as_ref().unwrap().contains("$ANTIDEX_GW:51234"));
        assert_eq!(calls[4].0.last().unwrap(), "--activate");
        assert!(verify_exit(&f, endpoint(), "203.0.113.9").is_ok());
        assert!(verify_exit(&f, endpoint(), "198.51.100.1").is_err());
        let failed = Fake::new(|args| if args.contains(&cage::ENV_FILE) { (false, String::new()) } else { healthy(args) });
        hold(&failed).unwrap();
        assert!(activate(&failed, endpoint(), "Europe/Madrid", "es_ES.UTF-8").is_err());
        assert!(!failed.calls().iter().any(|(args, _)| args.iter().any(|a| a == "--activate")));
    }

    #[test]
    fn removal_never_opens_the_network_or_reboots_the_guest() {
        for failure in ["-l", "--terminate", "--unregister", ""] {
            let f = Fake::new(move |args| (args[0] != failure, "antidex-cage\n".into()));
            assert_eq!(remove(&f).is_ok(), failure.is_empty());
            let calls = f.calls();
            let ordered = ["-l", "--terminate", "--unregister"];
            let count = ordered.iter().position(|v| *v == failure).map_or(3, |i| i + 1);
            assert_eq!(calls.iter().map(|(args, _)| args[0].as_str()).collect::<Vec<_>>(), ordered[..count]);
            assert!(calls.iter().all(|(_, script)| script.is_none()));
        }
        let missing = Fake::new(|_| (true, "Ubuntu\n".into()));
        remove(&missing).unwrap();
        assert_eq!(missing.calls().len(), 1);
    }

    #[test]
    fn the_cage_checks_compare_the_exit_without_showing_it() {
        let answers = "mode=nat\nexit=203.0.113.9\ndirect_blocked=yes\ndns_blocked=yes\nhost_loopback_blocked=yes\nno_sudo=yes\nno_interop=yes\nipv6_blocked=yes\ncage_uid=60321\n";
        let f = Fake::new(move |args| if args.contains(&"claude") { (true, answers.to_string()) } else { healthy(args) });
        let ok = check(&f, endpoint(), 50111, "203.0.113.9");
        assert!(ok.iter().all(|c| c.state == crate::checks::State::Ok), "{ok:?}");
        let other = check(&f, endpoint(), 50111, "198.51.100.1");
        assert_eq!(other.iter().find(|c| c.key == "cage_exit").unwrap().state, crate::checks::State::Fail);
        // the script got the host's loopback port to try
        assert!(f.calls().iter().any(|(_, stdin)| stdin.as_deref().is_some_and(|s| s.contains("/dev/tcp/127.0.0.1/50111"))));
    }

    #[test]
    fn failed_emergency_hold_terminates_wsl_and_keeps_both_errors() {
        let relay = endpoint();
        // network_closed: verification fails AND --hold fails -> must call wsl --terminate and keep both causes (#201)
        let f = Fake::new(|args| {
            if args.ends_with(&["-s"]) {
                (true, "broken\n".into())
            } else if args.ends_with(&["--hold"]) {
                (false, "nft failed".into())
            } else if args.first().map(std::ops::Deref::deref) == Some("--terminate") {
                (false, "terminate denied".into())
            } else {
                healthy(args)
            }
        });
        let err = network_closed(&f, relay).unwrap_err();
        assert!(err.contains("Не удалось подтвердить правила"), "{err}");
        assert!(err.contains("Аварийная блокировка сети не удалась"), "{err}");
        assert!(err.contains("Остановка клетки не удалась"), "{err}");
        assert!(f.calls().iter().any(|(a, _)| a == &["--terminate", cage::NAME]));

        // hold(): even if writing NET_SCRIPT fails, --hold still runs AND --terminate is called
        let h = Fake::new(|args| {
            if args.contains(&cage::NET_SCRIPT) && args.contains(&"-c") {
                (false, "ro fs".into())
            } else if args.ends_with(&["--hold"]) {
                (false, "nft down".into())
            } else {
                (true, String::new())
            }
        });
        let err = hold(&h).unwrap_err();
        assert!(err.contains("обновление скрипта блокировки") && err.contains("блокировка сети клетки"), "{err}");
        let calls = h.calls();
        assert!(calls.iter().any(|(a, _)| a.ends_with(&["--hold".into()])));
        assert!(calls.iter().any(|(a, _)| a == &["--terminate", cage::NAME]));
    }
}

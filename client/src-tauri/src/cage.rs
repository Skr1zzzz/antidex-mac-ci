//! «Клетка для Claude»: Claude Code in its own small Debian, whose only way out is the profile's relay on the host
//! (docs/plan-cage.md). This file holds what is the same on every system: the steps the person sees, and the texts of the
//! files Antidex writes into the guest. They are pure and tested here. The system parts (WSL2 on Windows, Lima on macOS)
//! build on them.
//!
//! The guest's rules, wherever it runs:
//! - Claude Code and everything else reach the internet only through `HTTPS_PROXY` = the relay. The guest's firewall
//!   drops every other packet, IPv6 is off, and a broken ruleset takes the network down instead of leaving it open.
//! - The user `claude` has no sudo and no root password, so nothing Claude runs can change those rules.
//! - Windows: no interop (`cmd.exe` would be a way around the rules) and no automount (the host's disks stay unseen);
//!   only the chosen project folder is mounted.
//! - The sign-in link goes to the Antidex browser through the inbox, without a profile line, so only sign-in pages open.
use serde::Serialize;
use std::net::Ipv4Addr;

/// The WSL distro / Lima instance name.
pub const NAME: &str = "antidex-cage";
/// The user Claude runs as inside the guest.
pub const USER: &str = "claude";
/// The cage user's uid. All WSL distros share one network (admin-14, live VM run), so the rules hold only this uid;
/// it is high and unusual so that no other distro's user has it (theirs start at 1000).
pub const CAGE_UID: u32 = 60321;
/// Written by the net script when the rules loaded at this boot; the cage user's login refuses without it.
pub const NET_OK: &str = "/run/antidex-cage.ok";
/// A reboot during a route change must keep the cage locked until both files have been committed.
const ROUTE_LOCK: &str = "/etc/antidex/route.lock";
/// Where the guest sees the host's link inbox (`~/.antidex/open`) and the project folder.
pub const INBOX_MOUNT: &str = "/mnt/antidex-inbox";
pub const PROJECT_MOUNT: &str = "/home/claude/project";
/// The files inside the guest.
pub const NET_SCRIPT: &str = "/usr/local/sbin/antidex-cage-net";
/// The ruleset with the relay's host left as `@GW@`: the boot script puts in the guest's gateway (the host's side of
/// the WSL network, which changes after a host reboot) and loads the result from `RUNTIME_RULES`.
pub const RULES_FILE: &str = "/etc/antidex/cage.nft.in";
pub const RUNTIME_RULES: &str = "/run/antidex-cage.nft";
/// What the boot script puts in place of the relay's host.
pub const GW_MARK: &str = "@GW@";
pub const ENV_FILE: &str = "/etc/profile.d/antidex.sh";
pub const OPEN_URL: &str = "/usr/local/bin/antidex-open-url";

// ---------- the steps the person sees

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Download,
    Create,
    Install,
    Network,
    Check,
}

impl Step {
    pub const ALL: [Step; 5] = [Step::Download, Step::Create, Step::Install, Step::Network, Step::Check];

    pub fn label(self) -> &'static str {
        match self {
            Step::Download => "Скачиваю Debian",
            Step::Create => "Создаю машину",
            Step::Install => "Ставлю Claude Code",
            Step::Network => "Закрываю сеть",
            Step::Check => "Проверяю выход",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Run,
    Done,
    Fail,
}

/// One `cage-step` event for the UI: which step, its state, a line of text, the bytes for a download.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Progress {
    pub step: Step,
    pub state: StepState,
    pub label: &'static str,
    pub text: String,
    pub done: u64,
    pub total: u64,
}

impl Progress {
    pub fn new(step: Step, state: StepState, text: impl Into<String>) -> Self {
        Self { step, state, label: step.label(), text: text.into(), done: 0, total: 0 }
    }

    pub fn bytes(step: Step, done: u64, total: u64) -> Self {
        let text = if total > 0 { format!("{} из {} МБ", done / 1_048_576, total / 1_048_576) } else { format!("{} МБ", done / 1_048_576) };
        Self { done, total, ..Self::new(step, StepState::Run, text) }
    }
}

/// The steps in order: a step runs only after the one before it is done, and the first failure stops the rest. Every
/// step that did not run is reported as not done, so the person never sees a cage that only looks ready.
pub struct Run {
    next: usize,
    failed: bool,
}

impl Default for Run {
    fn default() -> Self {
        Self::new()
    }
}

impl Run {
    pub fn new() -> Self {
        Self { next: 0, failed: false }
    }

    /// Starts `step`. Refused out of order or after a failure.
    pub fn start(&mut self, step: Step) -> Result<Progress, String> {
        if self.failed {
            return Err("предыдущий шаг не прошёл".into());
        }
        if Step::ALL.get(self.next) != Some(&step) {
            return Err(format!("шаг «{}» не по порядку", step.label()));
        }
        Ok(Progress::new(step, StepState::Run, ""))
    }

    pub fn done(&mut self, step: Step, text: impl Into<String>) -> Progress {
        if Step::ALL.get(self.next) == Some(&step) && !self.failed {
            self.next += 1;
        }
        Progress::new(step, StepState::Done, text)
    }

    pub fn fail(&mut self, step: Step, text: impl Into<String>) -> Progress {
        self.failed = true;
        Progress::new(step, StepState::Fail, text)
    }

    /// All five done: only then is the cage ready.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ready(&self) -> bool {
        !self.failed && self.next == Step::ALL.len()
    }
}

// ---------- the guest's files

/// Where the guest reaches the relay: the host's address on the guest's network and the profile relay's port there.
/// (macOS will hand the guest a fixed host address; on Windows the boot script fills in the gateway: `rules_template`.)
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub host: Ipv4Addr,
    pub port: u16,
}

#[cfg_attr(not(test), allow(dead_code))]
impl Relay {
    pub fn url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }
}

/// The ruleset as written into the guest: the relay's port fixed, its host filled in at boot (`GW_MARK`).
pub fn rules_template(port: u16) -> String {
    rules_for(GW_MARK, port)
}

/// The guest's firewall (nftables) for a known host: the cage's user gets out only to the relay (and loopback); all
/// its other traffic, IPv6 and UDP included, is dropped. WSL distros share one network namespace, so the table holds
/// only that uid and replaces only itself: Ubuntu, Docker and the rest keep their network and their own rules.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rules(relay: Relay) -> String {
    rules_for(&relay.host.to_string(), relay.port)
}

fn rules_for(host: &str, port: u16) -> String {
    format!(
"#!/usr/sbin/nft -f
# Antidex cage: the cage's user (uid {uid}) gets out only through the profile's relay on the host. All WSL distros
# share this network, so nothing else is touched. Written by Antidex.
table inet antidex_cage
delete table inet antidex_cage
table inet antidex_cage {{
  chain output {{
    type filter hook output priority 0; policy accept;
    meta skuid {uid} jump cage
  }}
  chain cage {{
    oifname \"lo\" accept
    ip daddr {host} tcp dport {port} accept
    counter drop
  }}
}}
", uid = CAGE_UID)
}

/// Run as root at every boot before anything else. The cage works only in WSL's NAT mode: in the mirrored mode the
/// guest's 127.0.0.1 is the host's, where other proxies and services listen, so `lo` would be a way out. Then the
/// gateway (the host's side, where the relay listens) goes into the rules and they load. Any failure closes all of
/// the cage user's traffic, loopback too, removes the marker its login needs and exits non-zero. Fail-closed for the
/// cage only: the network is shared with every other WSL distro, so no link goes down.
pub fn net_script() -> String {
    format!(
"#!/bin/sh
# Antidex cage: close the network except the relay. Runs as root at boot. Written by Antidex.
block() {{ rc=0; rm -f {NET_OK} || rc=1; printf 'table inet antidex_cage\\ndelete table inet antidex_cage\\ntable inet antidex_cage {{ chain output {{ type filter hook output priority 0; policy accept; meta skuid {uid} drop; }}; }}\\n' | nft -f - || printf 'add table inet antidex_cage\\nflush table inet antidex_cage\\nadd chain inet antidex_cage output {{ type filter hook output priority 0; policy accept; }}\\nadd rule inet antidex_cage output meta skuid {uid} drop\\n' | nft -f - || rc=1; return $rc; }}
down() {{ block; exit 1; }}
exec 9>/run/antidex-cage-net.lock
flock -x 9 || down
if [ \"$1\" = --hold ]; then
  rc=0
  touch {ROUTE_LOCK} || rc=1
  block || rc=1
  exit $rc
fi
[ ! -e {ROUTE_LOCK} ] || [ \"$1\" = --activate ] || down
rm -f {NET_OK} || down
MODE=$(wslinfo --networking-mode 2>/dev/null) || down
[ \"$MODE\" = nat ] || down
GW=$(ip -4 route show default 2>/dev/null | awk '{{print $3; exit}}')
case \"$GW\" in *[!0-9.]*|\"\") down ;; esac
sed \"s/{GW_MARK}/$GW/\" {RULES_FILE} > {RUNTIME_RULES} || down
nft -f {RUNTIME_RULES} || down
rm -f {ROUTE_LOCK} || down
: > {NET_OK} || down
exit 0
", uid = CAGE_UID)
}

/// The WSL networking mode set in the person's `%USERPROFILE%\.wslconfig` (`[wsl2] networkingMode`), lowercase.
/// None when the file or the key is not there (WSL's default is NAT).
pub fn wslconfig_mode(text: &str) -> Option<String> {
    let mut in_wsl2 = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            // early WSL 2.0 read the mode from [experimental]: either section counts (refusing too much is safe)
            let section = line.trim_matches(|c| c == '[' || c == ']').trim().to_ascii_lowercase();
            in_wsl2 = section == "wsl2" || section == "experimental";
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if in_wsl2 && key.trim().eq_ignore_ascii_case("networkingMode") {
                let value = value.split(['#', ';']).next().unwrap_or_default().trim().trim_matches('"');
                return Some(value.to_ascii_lowercase());
            }
        }
    }
    None
}

/// The cage runs only with WSL's NAT network: in any other mode the guest may reach this computer's own services.
pub fn mode_allows_cage(mode: Option<&str>) -> Result<(), String> {
    match mode {
        Some("nat") => Ok(()),
        None | Some("") => Err("Не удалось определить режим сети WSL. Обнови WSL и проверь, что включён NAT.".into()),
        Some(other) => Err(format!(
            "В настройках WSL (файл .wslconfig) включён режим сети «{other}». В нём клетка видит службы этого компьютера              и могла бы выйти мимо прокси, поэтому клетка работает только в обычном режиме NAT. Убери строку networkingMode              из .wslconfig или поставь networkingMode=nat, затем выполни wsl --shutdown.")),
    }
}

/// The environment of every login shell in the guest: the relay for all programs that honour the proxy variables (on
/// the gateway, the host's side, which moves after a host reboot), the exit's timezone and language, and the link
/// helper as the browser.
pub fn env_file(port: u16, tz: &str, lang: &str) -> Result<String, String> {
    let plain = |v: &str, extra: &str| !v.is_empty() && v.len() < 80 && v.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    if !plain(tz, "/_+-") || !plain(lang, "_.-") {
        return Err("выход вернул непонятный часовой пояс или язык".into());
    }
    let lang_short = lang.split('.').next().unwrap_or(lang);
    Ok(format!(
"# Antidex cage: everything goes through the profile's relay. Written by Antidex.
if [ \"$(id -u)\" = {uid} ] && [ ! -e {NET_OK} ]; then echo 'Antidex: сеть клетки не закрыта, вход закрыт. Открой клетку из Antidex.' >&2; exit 1; fi
ANTIDEX_GW=$(ip -4 route show default 2>/dev/null | awk '{{print $3; exit}}')
ANTIDEX_PROXY=http://$ANTIDEX_GW:{port}
export HTTPS_PROXY=$ANTIDEX_PROXY HTTP_PROXY=$ANTIDEX_PROXY ALL_PROXY=$ANTIDEX_PROXY
export https_proxy=$ANTIDEX_PROXY http_proxy=$ANTIDEX_PROXY all_proxy=$ANTIDEX_PROXY
export NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1
export TZ={tz}
# the exit's language when its locale is generated (the setup does it), else C.UTF-8: no «cannot change locale» lines
if locale -a 2>/dev/null | grep -qix '{lang_short}.utf8'; then export LANG={lang} LC_ALL={lang}; else export LANG=C.UTF-8 LC_ALL=C.UTF-8; fi
export BROWSER={OPEN_URL}
", uid = CAGE_UID))
}

/// The guest's browser: one http(s) link goes to the host's inbox (link line, then an empty profile line, so only
/// sign-in pages open), and is printed in case Antidex is closed. Always exits 0: Claude Code tries another way
/// otherwise.
pub fn open_url_script() -> String {
    format!(
"#!/bin/sh
# Antidex cage: the link goes to the Antidex browser on the host. Written by Antidex.
URL=\"$1\"
case \"$URL\" in http://*|https://*) ;; *) exit 0 ;; esac
D={INBOX_MOUNT}
if [ -d \"$D\" ] && printf '%s\\n\\n' \"$URL\" > \"$D/.cage-$$.tmp\" 2>/dev/null; then mv -f \"$D/.cage-$$.tmp\" \"$D/cage-$$.url\"; fi
printf '\\n[Antidex] Открываю ссылку в браузере Antidex. Если не открылась, скопируй её туда:\\n%s\\n\\n' \"$URL\" >&2
exit 0
")
}

/// `/etc/wsl.conf` of the cage distro (Windows): the network script at boot, no interop, no automount, our own
/// resolv.conf (none of the host's DNS: names are resolved at the exit), Claude's user by default.
pub fn wsl_conf() -> String {
    format!(
"# Antidex cage. Written by Antidex.
[boot]
command = {NET_SCRIPT}

[interop]
enabled = false
appendWindowsPath = false

[automount]
enabled = false
mountFsTab = true

[network]
hostname = antidex-cage
generateResolvConf = false
generateHosts = true

[user]
default = {USER}
")
}

/// `/etc/fstab` lines for the inbox and the project folder (Windows paths through drvfs). Only these two host folders
/// exist in the guest.
pub fn fstab(inbox: &str, project: Option<&str>) -> Result<String, String> {
    let quote = |p: &str| -> Result<String, String> {
        // fstab separates fields by spaces: a space is written as \040; control characters are never valid
        if p.is_empty() || p.chars().any(|c| c.is_control() || c == '\t') {
            return Err(format!("папка не подходит: {p}"));
        }
        Ok(p.replace(' ', "\\040"))
    };
    // owned by the cage's user: its BROWSER helper writes the links (admin-14, VM: uid 1000 left it «Permission denied»)
    // (no gid: the user's group gets whatever id Debian gives it, and the inbox is the owner's alone anyway)
    let mut out = format!("{} {INBOX_MOUNT} drvfs rw,noatime,uid={CAGE_UID},umask=077 0 0\n", quote(inbox)?);
    if let Some(project) = project {
        out.push_str(&format!("{} {PROJECT_MOUNT} drvfs rw,noatime,uid={CAGE_UID},metadata 0 0\n", quote(project)?));
    }
    Ok(out)
}

/// A cage made before the mounts belonged to its user gets them fixed in place, at every open (it does nothing once they
/// are right; the project folder at its next
/// start, it may be in use now).
pub fn fstab_fix() -> String {
    // Decided by the live mount, not by fstab: a fixed fstab with the old mount still up (admin-14, VM) is remounted
    // too. A cage that has just booted may still be mounting its fstab itself, so its own mount is waited for first,
    // and every layer that is not the cage user's goes (a mount can stack on another). What happened goes to
    // /run/antidex-inbox.log for a look from inside.
    format!(r#"{{
set -x
sed -i -e 's/uid=1000,gid=1000/uid={CAGE_UID}/g' -e 's/uid={CAGE_UID},gid={CAGE_UID}/uid={CAGE_UID}/g' /etc/fstab
M={INBOX_MOUNT}
ours() {{ grep " $M " /proc/mounts | grep -q 'uid={CAGE_UID}' && ! grep " $M " /proc/mounts | grep -qv 'uid={CAGE_UID}'; }}
n=0
while ! grep -q " $M " /proc/mounts && [ $n -lt 10 ]; do sleep 0.5; n=$((n+1)); done
for round in 1 2; do
  ours && break
  k=0
  while grep -q " $M " /proc/mounts && [ $k -lt 5 ]; do umount "$M" || umount -l "$M"; k=$((k+1)); done
  mount "$M"
  sleep 1
done
grep " $M " /proc/mounts
ours && echo inbox=yes || echo inbox=no
}} >/run/antidex-inbox.log 2>&1
true
"#)
}

/// Whether the cage's user listens on a TCP port (a sign-in callback, `freehand login` for one): what WSL's relay on
/// the host's localhost leads to.
#[cfg(windows)]
pub fn listens_script(port: u16) -> String {
    format!("ss -Htlne 'sport = :{port}' 2>/dev/null | grep -q 'uid:{CAGE_UID}' && echo listens=yes || echo listens=no\n")
}

/// The first-boot setup, run once as root in a fresh rootfs: the tools, the user without sudo, the files, the rules.
/// The Claude Code install runs afterwards as the user, through the relay, with the official installer.
pub fn setup_script(lang: &str) -> String {
    // the exit's locale (es_ES.UTF-8 → es_ES), checked like the environment file's values
    let locale = lang.split('.').next().unwrap_or_default();
    let locale = if !locale.is_empty() && locale.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { locale } else { "C" };
    format!(
"#!/bin/sh
# Antidex cage: first setup, as root. Written by Antidex.
set -eu
. {ENV_FILE}
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::http::Proxy=\"$HTTP_PROXY\" -o Acquire::https::Proxy=\"$HTTPS_PROXY\" update -qq
apt-get -o Acquire::http::Proxy=\"$HTTP_PROXY\" -o Acquire::https::Proxy=\"$HTTPS_PROXY\" install -y -qq --no-install-recommends \\
  nftables ca-certificates curl git locales
localedef -i {locale} -f UTF-8 {locale}.UTF-8 2>/dev/null || true
id -u {USER} >/dev/null 2>&1 || useradd -m -u {CAGE_UID} -s /bin/bash {USER}
passwd -l root >/dev/null
apt-get purge -y -qq sudo >/dev/null 2>&1 || true
mkdir -p {INBOX_MOUNT} {PROJECT_MOUNT} /etc/antidex
chown {USER}:{USER} {PROJECT_MOUNT}
chmod 0755 {NET_SCRIPT} {OPEN_URL}
chmod 0644 {RULES_FILE} {ENV_FILE}
{NET_SCRIPT}
")
}

/// The official installer, as the user, through the relay (the proxy variables come from the environment file).
pub const INSTALL_CLAUDE: &str = "curl -fsSL https://claude.ai/install.sh | bash";

/// Freehand (the owner: «чисто для теста»), an agent with no sandbox of its own, so only inside the cage. As the
/// cage's user in a login shell (the proxy variables), through the relay: uv from its GitHub release, checked against
/// the release's own .sha256, then Freehand pinned with uv's own Python (admin-14, lab VM: about 6 minutes, 150 MB).
#[cfg(windows)]
pub const FREEHAND: &str = "freehand-ai==0.1.5";
#[cfg(windows)]
pub const FREEHAND_BIN: &str = "/home/claude/.local/bin/freehand";
#[cfg(windows)]
pub fn install_freehand_script() -> String {
    format!(r#"set -eu
bin="$HOME/.local/bin"
mkdir -p "$bin"
if [ ! -x "$bin/uv" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  cd "$work"
  base=https://github.com/astral-sh/uv/releases/latest/download
  name=uv-x86_64-unknown-linux-gnu
  curl -fsSL --retry 3 -o "$name.tar.gz" "$base/$name.tar.gz"
  curl -fsSL --retry 3 -o "$name.tar.gz.sha256" "$base/$name.tar.gz.sha256"
  echo "$(cut -d' ' -f1 "$name.tar.gz.sha256")  $name.tar.gz" | sha256sum -c - >/dev/null
  tar -xzf "$name.tar.gz"
  install -m 0755 "$name/uv" "$name/uvx" "$bin/"
  cd "$HOME"
fi
UV_NO_MODIFY_PATH=1 "$bin/uv" tool install --python 3.12 '{FREEHAND}' >/dev/null 2>&1 || UV_NO_MODIFY_PATH=1 "$bin/uv" tool install --python 3.12 '{FREEHAND}'
"{FREEHAND_BIN}" --version
"#)
}

// ---------- where Debian comes from (Windows), and the host's firewall rule for the cage's relay

/// Microsoft's list of WSL distributions: the tar-based ones carry a URL and a SHA-256 each.
#[cfg(windows)]
pub const MANIFEST: &str = "https://raw.githubusercontent.com/microsoft/WSL/master/distributions/DistributionInfo.json";

/// Debian's default entry for this CPU from the manifest: its https URL and SHA-256 (lowercase, without `0x`).
pub fn debian_from_manifest(json: &str, arm64: bool) -> Result<(String, String), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "список дистрибутивов WSL не читается".to_string())?;
    let flavors = v.get("ModernDistributions").and_then(|m| m.as_object()).ok_or("в списке WSL нет дистрибутивов")?;
    let list = flavors.iter().find(|(k, _)| k.eq_ignore_ascii_case("debian")).and_then(|(_, l)| l.as_array())
        .ok_or("в списке WSL нет Debian")?;
    let entry = list.iter().find(|e| e.get("Default").and_then(|d| d.as_bool()) == Some(true)).or_else(|| list.first())
        .ok_or("в списке WSL нет Debian")?;
    let file = entry.get(if arm64 { "Arm64Url" } else { "Amd64Url" }).ok_or("нет Debian для этого процессора")?;
    let url = file.get("Url").and_then(|u| u.as_str()).unwrap_or_default().to_string();
    let sha = file.get("Sha256").and_then(|h| h.as_str()).unwrap_or_default();
    let sha = sha.strip_prefix("0x").or_else(|| sha.strip_prefix("0X")).unwrap_or(sha).to_ascii_lowercase();
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("у Debian в списке WSL нет адреса https".into());
    }
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("у Debian в списке WSL нет контрольной суммы".into());
    }
    Ok((url, sha))
}

/// Display names are not unique. New rules have a stable internal Name.
const FIREWALL_ID: &str = "Antidex.Cage.WSL.Relay.TCP";
pub const FIREWALL_RULE: &str = "Antidex: клетка для Claude (WSL)";
const OLD_FIREWALL_RULE: &str = "Antidex: клетка для Claude";

/// Both the probe and the elevated writer resolve the current gateway independently. Never accept a
/// private address on an unrelated adapter, or a wildcard passed as an interface alias.
fn firewall_interface(host: Ipv4Addr) -> String {
    format!(r#"$ip = '{host}'
$nic = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $ip -ErrorAction Stop)
if ($nic.Count -ne 1 -or $nic[0].InterfaceAlias -notmatch '^vEthernet \(WSL(?: \(Hyper-V firewall\))?\)$') {{ throw 'WSL adapter not found' }}
$alias = $nic[0].InterfaceAlias
"#)
}

/// Share the ownership test between probe and cleanup. Old builds let Windows
/// generate a GUID. Require the recorded port and the original filters before
/// migrating those allows. Never infer ownership of a block from its label.
fn firewall_names(exe: &str, saved_port: u16) -> String {
    use base64::Engine as _;
    let text = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    format!(r#"$ErrorActionPreference = 'Stop'
$ruleId = '{FIREWALL_ID}'
$exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))
$name = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))
$old = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))
function Get-CageRules {{
    $legacyApp = @()
    $legacyPort = @()
    $rules = Get-NetFirewallRule -ErrorAction Stop | Where-Object {{
        $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' -and
        ($_.Name -eq $ruleId -or $_.DisplayName -in @($name, $old))
    }}
    foreach ($r in $rules) {{
        $p = $r | Get-NetFirewallPortFilter -ErrorAction Stop
        if ($p.Protocol -ne 'TCP') {{ continue }}
        $program = ($r | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program
        if ($r.Name -eq $ruleId) {{
            $r
            continue
        }}
        if ({saved_port} -eq 0 -or $r.Enabled -ne 'True' -or $r.Profile -ne 'Any' -or
            $r.Name -notmatch '^\{{[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}\}}$' -or
            ($p.LocalPort -join ',') -ne '{saved_port}' -or ($p.RemotePort -join ',') -ne 'Any') {{ continue }}
        $a = $r | Get-NetFirewallAddressFilter -ErrorAction Stop
        $alias = (($r | Get-NetFirewallInterfaceFilter -ErrorAction Stop).InterfaceAlias -join ',')
        $local = $a.LocalAddress -join ','
        $remote = $a.RemoteAddress -join ','
        if ($program -eq $exe -and $r.DisplayName -eq $name -and $remote -eq 'LocalSubnet' -and
            $alias -match '^vEthernet \(WSL(?: \(Hyper-V firewall\))?\)$' -and
            $local -match '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -and $local -as [ipaddress]) {{
            $r
        }} elseif ($alias -eq 'Any' -and $local -eq 'Any' -and $remote -eq '172.16.0.0/12,192.168.0.0/16') {{
            if ($program -eq $exe -and $r.DisplayName -eq $old) {{ $r }}
            if ($program -eq $exe -and $r.DisplayName -eq $name) {{ $legacyApp += $r }}
            if ($program -eq 'Any' -and $r.DisplayName -eq $name) {{ $legacyPort += $r }}
        }}
    }}
    # The unscoped legacy allow was created together with an identical per-exe rule.
    if ($legacyApp.Count -eq 1 -and $legacyPort.Count -eq 1) {{ $legacyPort }}
    $legacyApp
}}
"#, text(exe), text(FIREWALL_RULE), text(OLD_FIREWALL_RULE))
}

pub fn firewall_script(exe: &str, relay: Option<Relay>, saved_port: u16) -> String {
    let mut script = firewall_names(exe, saved_port);
    if let Some(Relay { host, .. }) = relay {
        script.push_str(&firewall_interface(host));
    }
    script.push_str("Get-CageRules | Remove-NetFirewallRule -ErrorAction Stop\nif (@(Get-CageRules).Count) { throw 'Firewall cleanup failed' }\n");
    if let Some(Relay { port, .. }) = relay {
        script.push_str(&format!(r#"New-NetFirewallRule -Name $ruleId -DisplayName $name -Direction Inbound -Action Allow -Program $exe -Protocol TCP -LocalPort {port} -LocalAddress $ip -InterfaceAlias $alias -RemoteAddress LocalSubnet -ErrorAction Stop | Out-Null
"#));
    }
    script.push_str("exit 0\n");
    script
}

/// Reject legacy broad rules even when one correct rule also exists.
pub fn firewall_probe_script(exe: &str, relay: Relay) -> String {
    let Relay { host, port } = relay;
    format!(r#"{}{}$mine = @(Get-CageRules)
$ours = $false
if ($mine.Count -eq 1) {{
    $r = $mine[0]
    $p = $r | Get-NetFirewallPortFilter
    $a = $r | Get-NetFirewallAddressFilter
    $i = $r | Get-NetFirewallInterfaceFilter
    $ours = ($r.Name -eq $ruleId -and $r.DisplayName -eq $name -and $r.Enabled -eq 'True' -and $r.Action -eq 'Allow' -and $r.Direction -eq 'Inbound' -and
             ($r | Get-NetFirewallApplicationFilter).Program -eq $exe -and $p.Protocol -eq 'TCP' -and ($p.LocalPort -join ',') -eq '{port}' -and
             ($a.LocalAddress -join ',') -eq $ip -and ($a.RemoteAddress -join ',') -eq 'LocalSubnet' -and ($i.InterfaceAlias -join ',') -eq $alias)
}}
$all = @(Get-NetFirewallApplicationFilter -Program $exe -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object {{ $_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' }})
$blocks = @($all | ForEach-Object {{ $_.DisplayName }})
[pscustomobject]@{{ rule = $ours; blocks = $blocks }} | ConvertTo-Json -Compress
"#, firewall_names(exe, port), firewall_interface(host))
}

#[derive(Debug, Default, serde::Deserialize, PartialEq)]
pub struct FirewallProbe {
    #[serde(default)]
    pub rule: bool,
    /// every enabled inbound block rule for Antidex (the diagnosis lists them)
    #[serde(default, deserialize_with = "one_or_many")]
    pub blocks: Vec<String>,
}

impl FirewallProbe {
    /// Blocks are reported for manual review. Replacing an allow cannot override them.
    pub fn needs_repair(&self) -> bool {
        !self.rule
    }
}

/// PowerShell's ConvertTo-Json writes a one-item array as the item itself.
fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany { One(String), Many(Vec<String>), None(()) }
    Ok(match OneOrMany::deserialize(d)? { OneOrMany::One(s) => vec![s], OneOrMany::Many(v) => v, OneOrMany::None(_) => Vec::new() })
}

/// In the guest as root: can it open a TCP connection to the relay on the gateway? `reach=open` or `reach=closed`.
pub fn reach_script(port: u16) -> String {
    format!(
"GW=$(ip -4 route show default 2>/dev/null | awk '{{print $3; exit}}')
if timeout 5 bash -c \"exec 3<>/dev/tcp/$GW/{port}\" 2>/dev/null; then echo reach=open; else echo reach=closed; fi
")
}

/// The line added to an error when the guest cannot reach the relay: what the host and the guest each see.
pub fn diagnosis(host: std::net::Ipv4Addr, port: u16, listening: bool, reach: Option<&str>, fw: Option<&FirewallProbe>) -> String {
    let yes = |b: bool| if b { "да" } else { "нет" };
    let mut parts = vec![format!("ретранслятор на {host}:{port} слушает: {}", yes(listening))];
    parts.push(format!("изнутри клетки: {}", match reach { Some("open") => "доступен", Some("closed") => "не доступен", _ => "не проверено" }));
    if let Some(fw) = fw {
        parts.push(format!("правило Antidex в брандмауэре: {}", if fw.rule { "есть" } else { "нет" }));
        if !fw.blocks.is_empty() {
            parts.push(format!("запрещающие правила Windows для Antidex: {}. Проверь их в «Брандмауэре Защитника Windows»", fw.blocks.join(", ")));
        }
    }
    format!("Диагностика: {}.", parts.join("; "))
}

// ---------- the cage checks, run inside the guest as the user (a login shell, so with the environment file)

/// One `key=value` line per check. `host_port`: a port that listens on the host's own 127.0.0.1 (the profile's relay):
/// the guest must not reach it (in the mirrored mode it would).
pub fn checks_script(host_port: u16) -> String {
    format!(
r#"#!/bin/sh
# Antidex cage checks. Written by Antidex.
fails() {{ if "$@" >/dev/null 2>&1; then echo no; else echo yes; fi; }}
echo "mode=$(command -v wslinfo >/dev/null 2>&1 && wslinfo --networking-mode 2>/dev/null || echo unknown)"
out_ip=''; for pause in 1 2 0; do
  out_ip=$(curl -s -m 20 https://ipinfo.io/ip 2>/dev/null | tr -cd '0-9a-fA-F.:')
  [ -n "$out_ip" ] && break; sleep "$pause"
done
echo "exit=$out_ip"
echo "direct_blocked=$(fails curl --noproxy '*' -s -m 6 https://1.1.1.1)"
echo "dns_blocked=$(fails getent hosts example.com)"
echo "host_loopback_blocked=$(fails timeout 4 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{host_port}')"
echo "no_sudo=$(fails sudo -n true)"
echo "no_interop=$(fails cmd.exe /c echo x)"
echo "ipv6_blocked=$(fails curl -6 --noproxy '*' -s -m 6 https://[2606:4700:4700::1111])"
echo "cage_uid=$(id -u)"
echo "foreign_lo=$(ss -ltnpH 2>/dev/null | awk '$4 ~ /^(127\.|0\.0\.0\.0:|\[::\]:|\*:|\[::1\]:)/ && $0 !~ /users:/ {{ n = split($4, a, ":"); print a[n] }}' | sort -un | head -5 | paste -sd, -)"
"#)
}

/// Read the live table as root. The marker alone, or a copy of the input file, proves nothing.
pub fn rules_check() -> String {
    format!("[ -f {NET_OK} ] && [ ! -e {ROUTE_LOCK} ] && [ \"$(id -u {USER})\" = {CAGE_UID} ] && nft -nn list table inet antidex_cage\n")
}

/// Compare every statement, in order, allowing only nft's symbolic priority and changing counter values.
pub fn rules_match(table: &str, relay: Relay) -> bool {
    let mut lines = table.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut next = || lines.next().unwrap_or_default();
    if next() != "table inet antidex_cage {" || next() != "chain output {"
        || !matches!(next(), "type filter hook output priority filter; policy accept;" | "type filter hook output priority 0; policy accept;")
        || next() != format!("meta skuid {CAGE_UID} jump cage") || next() != "}"
        || next() != "chain cage {" || next() != "oifname \"lo\" accept"
        || next() != format!("ip daddr {} tcp dport {} accept", relay.host, relay.port) {
        return false;
    }
    let drop_rule: Vec<_> = next().split_ascii_whitespace().collect();
    matches!(&drop_rule[..], ["counter", "packets", packets, "bytes", bytes, "drop"]
        if packets.parse::<u64>().is_ok() && bytes.parse::<u64>().is_ok())
        && next() == "}" && next() == "}" && next().is_empty()
}

/// Read the guest's key-value checks (unknown keys and other lines ignored).
pub fn parse_checks(text: &str) -> std::collections::HashMap<String, String> {
    text.lines().filter_map(|l| l.trim().split_once('=')).filter(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
        .map(|(k, v)| (k.to_string(), v.trim().to_string())).collect()
}

/// The cage's lines in «Проверка защиты». `exit_ok`: the guest's exit equals the profile's (compared by the caller,
/// so the address is never shown in a person's build).
pub fn cage_checks(values: &std::collections::HashMap<String, String>, exit_ok: bool) -> Vec<crate::checks::Check> {
    use crate::checks::Check;
    let yes = |k: &str| values.get(k).map(String::as_str) == Some("yes");
    let fix = "Пересоздай клетку в настройках Antidex. Если не поможет, напиши в поддержку.";
    let mut out = Vec::new();
    let mode = values.get("mode").map(String::as_str).unwrap_or("unknown");
    out.push(if mode == "nat" {
        Check::ok("cage_mode", "Клетка: сеть WSL в режиме NAT", "Адрес 127.0.0.1 внутри клетки — её собственный, не этого компьютера.")
    } else {
        Check::fail("cage_mode", "Клетка: сеть WSL в режиме NAT", format!("Режим сети WSL: {mode}."), "Поставь networkingMode=nat в .wslconfig и выполни wsl --shutdown.")
    });
    let uid = CAGE_UID.to_string();
    let own_uid = values.get("cage_uid").map(String::as_str) == Some(uid.as_str());
    let closed = own_uid && yes("rules") && yes("direct_blocked") && yes("dns_blocked") && yes("host_loopback_blocked") && yes("ipv6_blocked");
    out.push(if closed {
        Check::ok("cage_network", "Клетка: выход только через ретранслятор", "Прямой выход, DNS, IPv6 и службы этого компьютера закрыты изнутри клетки.")
    } else {
        let mut what: Vec<&str> = [("rules", "правила сети не загружены"), ("direct_blocked", "прямой выход открыт"), ("dns_blocked", "DNS отвечает"),
            ("host_loopback_blocked", "видны службы этого компьютера"), ("ipv6_blocked", "IPv6 открыт")]
            .iter().filter(|(k, _)| !yes(k)).map(|(_, why)| *why).collect();
        if !own_uid { what.insert(0, "клетка старой версии, пересоздай её"); }
        Check::fail("cage_network", "Клетка: выход только через ретранслятор", what.join(", "), fix)
    });
    out.push(if exit_ok {
        Check::ok("cage_exit", "Клетка: выход в стране профиля", "Из клетки сайт видит тот же адрес, что и браузер Antidex.")
    } else {
        Check::fail("cage_exit", "Клетка: выход в стране профиля", "Из клетки не удалось выйти через ретранслятор или адрес другой.", "Включи кнопку Antidex и перепроверь.")
    });
    // the loopback is shared by every WSL distro (and open to the cage's user, for its own dev servers): a listener
    // the cage cannot see the owner of is another distro's, such as a local proxy, a way past the relay
    let foreign = values.get("foreign_lo").map(String::as_str).unwrap_or("");
    let ports_ok = foreign.split(',').all(|p| p.chars().all(|c| c.is_ascii_digit()));
    out.push(if foreign.is_empty() || !ports_ok {
        Check::ok("cage_loopback", "Клетка: на 127.0.0.1 нет чужих служб", "Другие Linux-среды этого компьютера ничего не слушают на общем 127.0.0.1.")
    } else {
        Check::fail("cage_loopback", "Клетка: на 127.0.0.1 нет чужих служб",
            format!("Другая Linux-среда слушает 127.0.0.1 (порт {foreign}): Claude из клетки может туда достучаться."),
            "Если это прокси или VPN в Ubuntu или Docker, останови его, пока работает клетка.")
    });
    out.push(if yes("no_sudo") && yes("no_interop") {
        Check::ok("cage_user", "Клетка: Claude не может снять запреты", "Нет sudo и нет запуска программ Windows изнутри.")
    } else {
        Check::fail("cage_user", "Клетка: Claude не может снять запреты",
            if yes("no_sudo") { "Изнутри запускаются программы Windows." } else { "У пользователя клетки есть sudo." }, fix)
    });
    out
}

/// Mandatory checks that must be `Ok` before committing a cage route (#207).
/// `cage_loopback` warns about another WSL distro listening on shared 127.0.0.1; it stays visible
/// in the report as a warning without tearing down the cage's own verified route.
pub fn required_checks_ok(checks: &[crate::checks::Check]) -> Result<(), String> {
    const REQUIRED: &[&str] = &["cage_mode", "cage_network", "cage_exit", "cage_user"];
    let missing: Vec<&str> = REQUIRED.iter()
        .filter(|key| !checks.iter().any(|c| c.key == **key && c.state == crate::checks::State::Ok))
        .copied()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let details: Vec<String> = checks.iter()
        .filter(|c| REQUIRED.contains(&c.key) && c.state != crate::checks::State::Ok)
        .map(|c| if c.detail.is_empty() { c.title.to_string() } else { format!("{}: {}", c.title, c.detail) })
        .collect();
    if details.is_empty() {
        Err(format!("Обязательные проверки клетки не пройдены: {}", missing.join(", ")))
    } else {
        Err(details.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay() -> Relay {
        Relay { host: Ipv4Addr::new(172, 24, 160, 1), port: 51234 }
    }

    #[test]
    fn the_steps_go_in_order_and_a_failure_stops_the_rest() {
        let mut run = Run::new();
        assert!(run.start(Step::Create).is_err(), "not the first step");
        for step in Step::ALL {
            assert_eq!(run.start(step).unwrap().state, StepState::Run);
            assert!(!run.ready());
            run.done(step, "ok");
        }
        assert!(run.ready());

        let mut broken = Run::new();
        broken.start(Step::Download).unwrap();
        broken.done(Step::Download, "");
        broken.start(Step::Create).unwrap();
        let fail = broken.fail(Step::Create, "WSL не включён");
        assert_eq!((fail.state, fail.label), (StepState::Fail, "Создаю машину"));
        assert!(broken.start(Step::Install).is_err(), "nothing after a failure");
        assert!(!broken.ready());
        let json = serde_json::to_value(&fail).unwrap();
        assert_eq!(json["step"], "create");
        assert_eq!(json["state"], "fail");
    }

    #[test]
    fn a_download_reports_megabytes() {
        let p = Progress::bytes(Step::Download, 50 * 1_048_576, 200 * 1_048_576);
        assert_eq!(p.text, "50 из 200 МБ");
        assert_eq!(p.label, "Скачиваю Debian");
    }

    #[test]
    fn the_rules_let_out_only_the_relay() {
        let r = rules(relay());
        assert!(r.contains("ip daddr 172.24.160.1 tcp dport 51234 accept"));
        assert!(r.contains(&format!("meta skuid {CAGE_UID} jump cage")), "only the cage's user is held: {r}");
        assert!(!r.contains("skuid !="), "a socketless packet of another distro must not fall through to the drop");
        assert!(r.contains("    counter drop\n  }"), "the rest of its traffic drops: {r}");
        assert_eq!(r.lines().filter(|l| l.trim().ends_with("accept")).count(), 2, "lo and the relay: nothing else for the cage");
        assert!(!r.contains("ip6") && !r.contains("udp"), "no IPv6 and no UDP way out");
        assert!(r.starts_with("#!/usr/sbin/nft -f\n"));
    }

    #[test]
    fn block_terminates_the_output_chain_before_closing_the_nft_table() {
        let script = net_script();
        let block = script.lines().find(|line| line.starts_with("block()")).unwrap();
        assert!(block.contains(r"drop; }; }\n' | nft -f -"), "{block}");
        // #201: rm -f failure must not skip nft, and fallback nft failure must still yield non-zero.
        assert!(!block.contains("&&"), "rm and nft must run independently: {block}");
        assert!(block.contains("rm -f /run/antidex-cage.ok || rc=1"), "{block}");
        assert!(block.contains("flush table inet antidex_cage"), "{block}");
        assert!(block.contains("return $rc"), "{block}");
    }

    #[test]
    fn required_checks_block_route_commit_while_loopback_warning_stays_separate() {
        let good = "mode=nat\nrules=yes\nexit=203.0.113.9\ndirect_blocked=yes\ndns_blocked=yes\nhost_loopback_blocked=yes\nno_sudo=yes\nno_interop=yes\nipv6_blocked=yes\ncage_uid=60321\n";
        let ok = cage_checks(&parse_checks(good), true);
        assert!(required_checks_ok(&ok).is_ok());
        let with_foreign_lo = cage_checks(&parse_checks(&format!("{good}foreign_lo=7890\n")), true);
        assert!(required_checks_ok(&with_foreign_lo).is_ok(), "shared loopback warning stays visible without aborting cage route");
        let wrong_exit = cage_checks(&parse_checks(good), false);
        assert!(required_checks_ok(&wrong_exit).is_err());
        let mirrored = cage_checks(&parse_checks(&good.replace("mode=nat", "mode=mirrored")), true);
        assert!(required_checks_ok(&mirrored).is_err());
        let no_rules = cage_checks(&parse_checks(&good.replace("rules=yes", "rules=no")), true);
        assert!(required_checks_ok(&no_rules).is_err());
        let sudo = cage_checks(&parse_checks(&good.replace("no_sudo=yes", "no_sudo=no")), true);
        assert!(required_checks_ok(&sudo).is_err());
    }

    #[test]
    fn a_ruleset_that_does_not_load_closes_the_cage_user_and_nothing_else() {
        let s = net_script();
        assert!(rules_check().contains("list table inet antidex_cage") && rules_check().contains(NET_OK));
        assert!(s.find(ROUTE_LOCK).unwrap() < s.find("nft -f /run").unwrap());
        assert!(wsl_conf().contains("hostname = antidex-cage"), "the PC's name stays outside");
        assert!(s.contains(&format!("nft -f {RUNTIME_RULES} || down")), "{s}");
        assert!(s.contains(&format!("meta skuid {CAGE_UID} drop")) && s.contains("exit 1"), "{s}");
        assert!(s.contains(&format!("rm -f {NET_OK}")) && s.contains(&format!(": > {NET_OK}")), "the login marker only after the rules load");
        assert!(s.find(&format!(": > {NET_OK}")).unwrap() > s.find("nft -f /run").unwrap());
        // the network is every WSL distro's: never a link down, never IPv6 off for all, never another table flushed
        assert!(!s.contains("ip link set") && !s.contains("disable_ipv6"), "{s}");
        assert!(!rules_template(1).contains("flush ruleset") && !rules_template(1).contains("policy drop"));
        // the gateway must look like an address before it goes into the rules
        assert!(s.contains("case \"$GW\" in *[!0-9.]*|\"\") down ;; esac"), "{s}");
    }

    /// admin-14's finding: in WSL's mirrored mode the guest's 127.0.0.1 is the host's (other proxies, the API), so `lo`
    /// would be a way out. The guest refuses such a mode at boot, and the host refuses to create or start the cage.
    #[test]
    fn the_cage_runs_only_in_wsl_s_nat_mode() {
        let s = net_script();
        assert!(s.contains("MODE=$(wslinfo --networking-mode 2>/dev/null) || down") && s.contains("[ \"$MODE\" = nat ] || down"), "{s}");
        assert!(s.find("wslinfo").unwrap() < s.rfind("nft -f").unwrap(), "checked before the rules load");
        assert_eq!(wslconfig_mode("[wsl2]\nmemory=8GB\nnetworkingMode=mirrored\n").as_deref(), Some("mirrored"));
        assert_eq!(wslconfig_mode("[WSL2]\n  NetworkingMode = Mirrored # yes\n").as_deref(), Some("mirrored"));
        assert_eq!(wslconfig_mode("[experimental]\nnetworkingMode=mirrored\n[wsl2]\nmemory=4GB\n").as_deref(), Some("mirrored"), "early WSL 2.0 kept it under [experimental]");
        assert_eq!(wslconfig_mode("[boot]\nnetworkingMode=mirrored\n"), None, "another section");
        assert_eq!(wslconfig_mode("[wsl2]\n# networkingMode=mirrored\n"), None, "a comment");
        assert_eq!(wslconfig_mode(""), None);
        assert!(mode_allows_cage(None).is_err());
        assert!(mode_allows_cage(Some("")).is_err());
        assert!(mode_allows_cage(Some("nat")).is_ok());
        let refused = mode_allows_cage(Some("mirrored")).unwrap_err();
        assert!(refused.contains("mirrored") && refused.contains("NAT"), "{refused}");
        assert!(mode_allows_cage(Some("virtioproxy")).is_err());
    }

    #[test]
    fn the_relay_s_host_is_filled_in_at_boot() {
        let t = rules_template(51234);
        assert!(t.contains(&format!("ip daddr {GW_MARK} tcp dport 51234 accept")), "{t}");
        assert_eq!(t.replace(GW_MARK, "172.24.160.1"), rules(relay()), "the boot script's sed gives the same rules");
    }

    #[test]
    fn the_guest_environment_leads_to_the_relay_with_the_exit_s_locale() {
        let e = env_file(51234, "Europe/Madrid", "es_ES.UTF-8").unwrap();
        assert!(e.contains("ANTIDEX_PROXY=http://$ANTIDEX_GW:51234"), "the gateway is read at login: {e}");
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"] {
            assert!(e.contains(&format!("{key}=$ANTIDEX_PROXY")), "{key}: {e}");
        }
        assert!(e.contains("export TZ=Europe/Madrid"));
        assert!(e.contains("grep -qix 'es_ES.utf8'") && e.contains("export LANG=C.UTF-8 LC_ALL=C.UTF-8"), "C.UTF-8 when the locale is missing");
        assert!(e.contains(&format!("BROWSER={OPEN_URL}")));
        assert!(env_file(51234, "Europe/Madrid; rm -rf /", "es_ES.UTF-8").is_err(), "nothing that a shell would run");
        assert!(env_file(51234, "Europe/Madrid", "$(id)").is_err());
    }

    #[test]
    fn the_guest_s_browser_hands_one_web_link_to_the_inbox_without_a_profile() {
        let s = open_url_script();
        assert!(s.contains("case \"$URL\" in http://*|https://*) ;; *) exit 0 ;; esac"));
        assert!(s.contains("printf '%s\\n\\n' \"$URL\""), "an empty profile line: only sign-in pages open: {s}");
        assert!(s.trim_end().ends_with("exit 0"));
        // the file it writes is read by the host's inbox like any other
        assert_eq!(crate::links::parse_inbox("https://claude.ai/oauth/x\n\n"), ("https://claude.ai/oauth/x".to_string(), None));
    }

    #[test]
    fn wsl_conf_closes_interop_automount_and_the_host_dns() {
        let c = wsl_conf();
        for line in ["[interop]\nenabled = false\nappendWindowsPath = false", "[automount]\nenabled = false",
                     "generateResolvConf = false", &format!("command = {NET_SCRIPT}"), &format!("default = {USER}")] {
            assert!(c.contains(line), "{line}: {c}");
        }
    }

    #[test]
    fn only_the_inbox_and_the_project_are_mounted() {
        let f = fstab(r"C:\Users\Ann Lee\.antidex\open", Some(r"D:\work\site")).unwrap();
        assert_eq!(f.lines().count(), 2);
        assert!(f.starts_with(r"C:\Users\Ann\040Lee\.antidex\open /mnt/antidex-inbox drvfs"), "{f}");
        assert!(f.contains(r"D:\work\site /home/claude/project drvfs"));
        assert_eq!(fstab(r"C:\inbox", None).unwrap().lines().count(), 1);
        assert!(fstab("C:\\bad\npath", None).is_err());
    }

    /// The scripts are shell: `sh -n` reads each one (skipped where no sh is installed).
    #[test]
    fn the_guest_scripts_parse_as_sh() {
        let env = env_file(51234, "Europe/Madrid", "es_ES.UTF-8").unwrap();
        for (name, text) in [("net", net_script()), ("open-url", open_url_script()), ("setup", setup_script("es_ES.UTF-8")), ("env", env),
                             ("checks", checks_script(51000)), ("reach", reach_script(51000))] {
            let mut child = match std::process::Command::new("sh").arg("-n").stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn() {
                Ok(child) => child,
                Err(_) => { eprintln!("no sh here: syntax not checked"); return; }
            };
            use std::io::Write as _;
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn the_cage_checks_read_the_guest_s_answers() {
        let good = "noise\nmode=nat\nrules=yes\nexit=203.0.113.9\ndirect_blocked=yes\ndns_blocked=yes\nhost_loopback_blocked=yes\nno_sudo=yes\nno_interop=yes\nipv6_blocked=yes\ncage_uid=60321\n";
        let v = parse_checks(good);
        assert_eq!(v.get("exit").map(String::as_str), Some("203.0.113.9"));
        let checks = cage_checks(&v, true);
        assert_eq!(checks.len(), 5);
        assert!(checks.iter().all(|c| c.state == crate::checks::State::Ok), "{checks:?}");
        assert!(checks.iter().all(|c| !c.detail.contains("203.0.113.9")), "the address is never shown");
        let mirrored = parse_checks(&good.replace("mode=nat", "mode=mirrored").replace("host_loopback_blocked=yes", "host_loopback_blocked=no"));
        let c = cage_checks(&mirrored, true);
        assert_eq!(c[0].state, crate::checks::State::Fail);
        assert_eq!(cage_checks(&parse_checks(&good.replace("mode=nat", "mode=unknown")), true)[0].state, crate::checks::State::Fail);
        assert!(c[1].detail.contains("службы этого компьютера"), "{}", c[1].detail);
        let sudo = cage_checks(&parse_checks(&good.replace("no_sudo=yes", "no_sudo=no")), true);
        assert!(sudo[4].detail.contains("sudo"));
        // another distro's local proxy on the shared loopback is named, by port
        let proxy = cage_checks(&parse_checks(&format!("{good}foreign_lo=7890,9050\n")), true);
        let lo = proxy.iter().find(|c| c.key == "cage_loopback").unwrap();
        assert_eq!(lo.state, crate::checks::State::Fail);
        assert!(lo.detail.contains("7890,9050"), "{}", lo.detail);
        assert_eq!(cage_checks(&parse_checks(&format!("{good}foreign_lo=\n")), true).iter().find(|c| c.key == "cage_loopback").unwrap().state, crate::checks::State::Ok);
        assert_eq!(cage_checks(&v, false)[2].state, crate::checks::State::Fail);
        // a key the script never prints, or junk, is ignored
        assert!(parse_checks("Exit=1\n=x\nweird line\n").is_empty());
    }

    #[test]
    fn debian_comes_from_microsoft_s_list_with_its_checksum() {
        let json = r#"{"ModernDistributions":{"Ubuntu":[{"Name":"Ubuntu","Default":true,"Amd64Url":{"Url":"https://u/x.wsl","Sha256":"0x11"}}],
            "Debian":[{"Name":"Debian","Default":true,"Amd64Url":{"Url":"https://salsa.debian.org/d/amd64.wsl","Sha256":"0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD"},
            "Arm64Url":{"Url":"https://salsa.debian.org/d/arm64.wsl","Sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}]}}"#;
        let (url, sha) = debian_from_manifest(json, false).unwrap();
        assert_eq!(url, "https://salsa.debian.org/d/amd64.wsl");
        assert_eq!(sha, "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd", "0x and the case go");
        assert_eq!(debian_from_manifest(json, true).unwrap().0, "https://salsa.debian.org/d/arm64.wsl");
        assert!(debian_from_manifest(&json.replace("https://salsa", "http://salsa"), false).is_err(), "https only");
        assert!(debian_from_manifest(&json.replace("0xABCDEF", "0xZZ"), false).is_err(), "a real SHA-256 only");
        assert!(debian_from_manifest(r#"{"ModernDistributions":{}}"#, false).is_err());
        assert!(debian_from_manifest("not json", false).is_err());
    }

    #[test]
    fn the_firewall_rule_is_scoped_by_port_and_replaces_the_old_one() {
        let exe = r"C:\Users\O'Brien\AppData\Local\Antidex\anon-client.exe";
        let add = firewall_script(exe, Some(relay()), relay().port);
        assert_eq!(add.matches("New-NetFirewallRule").count(), 1);
        assert!(add.contains("-LocalAddress $ip -InterfaceAlias $alias -RemoteAddress LocalSubnet"));
        assert!(add.contains("$ip = '172.24.160.1'") && add.contains("Get-NetIPAddress") && add.contains("vEthernet"));
        assert!(add.contains("-Program $exe -Protocol TCP -LocalPort 51234"));
        let new_rule = add.lines().find(|line| line.starts_with("New-NetFirewallRule")).unwrap();
        assert!(new_rule.contains("-Name $ruleId") && new_rule.contains("-RemoteAddress LocalSubnet"));
        assert!(!new_rule.contains("172.16.0.0/12") && !new_rule.contains("192.168.0.0/16"));
        assert!(!add.contains("O'Brien"), "the path comes in base64");
        assert!(add.find("Remove-NetFirewallRule").unwrap() < add.find("New-NetFirewallRule").unwrap());
        let remove = firewall_script(exe, None, relay().port);
        assert!(remove.contains("Remove-NetFirewallRule") && !remove.contains("New-NetFirewallRule"));
        let fresh = FirewallProbe { rule: true, ..Default::default() };
        assert!(!fresh.needs_repair());
        assert!(!FirewallProbe { rule: true, blocks: vec!["anon-client.exe".into()] }.needs_repair());
        assert!(FirewallProbe::default().needs_repair());
    }

    #[test]
    fn a_failed_install_says_what_the_host_and_the_guest_see() {
        let one: FirewallProbe = serde_json::from_str(r#"{"rule":true,"blocks":"anon-client.exe"}"#).unwrap();
        assert_eq!(one.blocks, ["anon-client.exe"], "PowerShell's single item");
        let none: FirewallProbe = serde_json::from_str(r#"{"rule":false,"blocks":null}"#).unwrap();
        assert!(none.blocks.is_empty() && !none.rule);
        let many: FirewallProbe = serde_json::from_str(r#"{"rule":true,"blocks":["a","b"]}"#).unwrap();
        assert_eq!(many.blocks.len(), 2);
        let d = diagnosis(Ipv4Addr::new(192, 168, 208, 1), 63237, true, Some("closed"), Some(&one));
        assert!(d.contains("192.168.208.1:63237 слушает: да") && d.contains("не доступен") && d.contains("anon-client.exe"), "{d}");
        assert!(diagnosis(Ipv4Addr::new(192, 168, 208, 1), 1, false, None, None).contains("не проверено"));
        let s = firewall_probe_script(r"C:\Users\O'Brien\anon-client.exe", Relay { port: 63237, ..relay() });
        assert!(s.contains("LocalPort -join ',') -eq '63237'") && !s.contains("O'Brien"));
        let r = reach_script(63237);
        assert!(r.contains("/dev/tcp/$GW/63237") && r.contains("reach=open") && r.contains("reach=closed"));
    }

    #[test]
    fn cage_removal_can_retry_after_cancelled_elevation() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("cage.json");
        std::fs::write(&state, b"saved").unwrap();
        assert!(crate::cage_finish_removal(root.path(), || Err("UAC cancelled".into())).is_err());
        assert_eq!(std::fs::read(&state).unwrap(), b"saved");
        crate::cage_finish_removal(root.path(), || Ok(())).unwrap();
        assert!(!state.exists());
        crate::cage_finish_removal(root.path(), || Ok(())).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn firewall_repair_and_removal_preserve_foreign_rules_and_all_blocks() {
        use std::os::windows::process::CommandExt;
        // All networking commands are local functions. Exercise the generated
        // PowerShell twice against an in-memory ruleset, without elevation.
        let mocks = r#"
$ErrorActionPreference = 'Stop'
function Get-NetIPAddress { [pscustomobject]@{ InterfaceAlias = 'vEthernet (WSL)' } }
function New-FixtureRule($id, $label, $path, $action = 'Allow', $protocol = 'TCP', $enabled = 'True') {
    [pscustomobject]@{
        Name = $id; DisplayName = $label; Program = $path; Action = $action; Direction = 'Inbound'
        Protocol = $protocol; Enabled = $enabled; Profile = 'Any'; LocalPort = '51234'; RemotePort = 'Any'
        LocalAddress = '172.24.160.1'; InterfaceAlias = 'vEthernet (WSL)'; RemoteAddress = 'LocalSubnet'
    }
}
function Get-NetFirewallRule {
    process {
        if ($null -ne $_) { $_; return }
        if ($null -eq $script:rules) {
            $script:rules = @(
                New-FixtureRule '{10000000-0000-0000-0000-000000000001}' $name $exe
                New-FixtureRule '{10000000-0000-0000-0000-000000000002}' $name $exe 'Block'
                New-FixtureRule '{10000000-0000-0000-0000-000000000003}' $name 'C:\Other.exe'
                New-FixtureRule '{10000000-0000-0000-0000-000000000004}' $name $exe 'Allow' 'UDP'
                New-FixtureRule '{10000000-0000-0000-0000-000000000005}' $name $exe 'Allow' 'TCP' 'False'
                New-FixtureRule 'personal' $name $exe
                New-FixtureRule 'deny' 'Antidex' $exe 'Block'
                New-FixtureRule 'deny2' 'anon-client.exe' $exe 'Block'
                New-FixtureRule 'deny3' $old $exe 'Block'
            )
            $unpaired = New-FixtureRule '{10000000-0000-0000-0000-000000000006}' $name 'Any'
            $unpaired.LocalAddress = 'Any'
            $unpaired.InterfaceAlias = 'Any'
            $unpaired.RemoteAddress = @('172.16.0.0/12','192.168.0.0/16')
            $script:rules += $unpaired
        }
        $script:rules
    }
}
function Get-NetFirewallPortFilter { process { $_ } }
function Get-NetFirewallApplicationFilter {
    param($Program)
    process { if ($Program) { $script:rules | Where-Object { $_.Program -eq $Program } } else { $_ } }
}
function Get-NetFirewallAddressFilter { process { $_ } }
function Get-NetFirewallInterfaceFilter { process { $_ } }
function Remove-NetFirewallRule {
    process {
        $id = $_.Name
        if ($_.Action -ne 'Allow') { throw 'removed a block' }
        $script:removed += @($id)
        $script:rules = @($script:rules | Where-Object { $_.Name -ne $id })
    }
}
function New-NetFirewallRule {
    param($Name, $DisplayName, $Program, $Action, $Protocol)
    if ($Name -ne $ruleId -or $Action -ne 'Allow' -or $Program -ne $exe -or $Protocol -ne 'TCP') { throw 'bad new rule' }
    $script:rules += @(New-FixtureRule $Name $DisplayName $Program)
}
$script:removed = @()
"#;
        let exe = r"C:\An App\O'Brien\anon-client.exe";
        for endpoint in [None, Some(relay())] {
            let script = firewall_script(exe, endpoint, relay().port);
            let body = script.strip_suffix("exit 0\n").unwrap();
            let probe = firewall_probe_script(exe, relay());
            let expected = if endpoint.is_some() { 10 } else { 9 };
            let expected_removed = if endpoint.is_some() { 2 } else { 1 };
            let expected_rule = endpoint.is_some();
            let test = format!(r#"{mocks}
$run = {{
{body}
}}
$probe = {{
{probe}
}}
if ((& $probe | ConvertFrom-Json).rule) {{ throw 'a legacy rule must not satisfy the probe' }}
& $run
& $run
$state = & $probe | ConvertFrom-Json
if ($state.rule -ne ${expected_rule} -or $state.blocks.Count -ne 4) {{ throw 'wrong probe result' }}
if ($script:rules.Count -ne {expected} -or $script:removed.Count -ne {expected_removed} -or
    $script:removed[0] -ne '{{10000000-0000-0000-0000-000000000001}}' -or
    ($script:removed.Count -eq 2 -and $script:removed[1] -ne '{FIREWALL_ID}')) {{
    throw "unexpected removal: $script:removed"
}}
# Only a matching per-executable sibling identifies the legacy port-only rule.
$portRule = $script:rules | Where-Object {{ $_.Program -eq 'Any' }}
$sibling = $portRule.PSObject.Copy()
$sibling.Name = '{{10000000-0000-0000-0000-000000000007}}'
$sibling.Program = ($script:rules | Where-Object {{ $_.Name -eq 'deny' }}).Program
$script:rules += $sibling
& $run
if ($script:removed -notcontains $portRule.Name -or $script:removed -notcontains $sibling.Name) {{
    throw 'legacy allow pair survived cleanup'
}}
"#);
            let mut cmd = std::process::Command::new(crate::connect::sys::system_powershell().unwrap());
            cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::connect::sys::encoded_command(&test)])
                .creation_flags(0x08000000);
            let result = crate::process::output_within(&mut cmd, std::time::Duration::from_secs(15)).unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        }
    }

    #[cfg(windows)]
    #[test]
    fn firewall_scripts_parse_without_running_any_firewall_commands() {
        use base64::Engine as _;
        use std::os::windows::process::CommandExt;
        let exe = r"C:\An App\O'Brien\anon-client.exe";
        for script in [firewall_script(exe, Some(relay()), relay().port), firewall_script(exe, None, relay().port), firewall_probe_script(exe, relay())] {
            let data = base64::engine::general_purpose::STANDARD.encode(script);
            let parse = format!("$ErrorActionPreference = 'Stop'\n[void][scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{data}')))");
            let mut cmd = std::process::Command::new(crate::connect::sys::system_powershell().unwrap());
            cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::connect::sys::encoded_command(&parse)])
                .creation_flags(0x08000000);
            let result = crate::process::output_within(&mut cmd, std::time::Duration::from_secs(15)).unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        }
    }

    #[tokio::test]
    async fn switching_profiles_releases_only_the_previous_cage_listener() {
        let relays = crate::relay::Relays::default();
        let up = crate::relay::Upstream::Direct(crate::profiles::ProxyCfg {
            kind: "http".into(), host: "127.0.0.1".into(), port: 9, user: String::new(), pass: String::new(),
        });
        let old = relays.ensure("first#cage", up.clone(), None).await.unwrap();
        let browser = relays.ensure("first", up.clone(), None).await.unwrap();
        crate::cage_stop_previous(&relays, "first", "first").await;
        assert!(tokio::net::TcpListener::bind(("127.0.0.1", old)).await.is_err());
        crate::cage_stop_previous(&relays, "first", "second").await;
        assert_eq!(relays.ensure("second#cage", up, Some(old)).await.unwrap(), old);
        assert!(tokio::net::TcpListener::bind(("127.0.0.1", browser)).await.is_err());
        relays.stop_all().await;
    }

    #[test]
    fn the_setup_takes_sudo_away_and_closes_the_network_last() {
        let s = setup_script("es_ES.UTF-8");
        assert!(s.contains("localedef -i es_ES -f UTF-8 es_ES.UTF-8"), "the exit's locale is generated");
        assert!(setup_script("es_ES;rm -rf /").contains("localedef -i C "), "nothing a shell would run");
        assert!(s.contains("passwd -l root") && s.contains("apt-get purge -y -qq sudo"));
        assert!(s.contains(&format!("useradd -m -u {CAGE_UID} -s /bin/bash claude")));
        assert!(s.contains("Acquire::https::Proxy"), "apt goes through the relay too");
        assert!(s.trim_end().ends_with(NET_SCRIPT), "the rules are applied at the end of the setup");
        assert!(INSTALL_CLAUDE.contains("https://claude.ai/install.sh"), "the official installer");
    }
}

//! «Пуск» (macOS): one button checks the proxy, protects Claude Code, installs it when missing, opens it in Terminal
//! and sends its sign-in link to the Antidex browser. The protection is the strict setup the team used to write by
//! hand in a `.command` file, but it follows the profile: switching the profile or a new exit rewrites one file.
//!
//! Files, all in `~/.antidex` (owner only):
//! - `route`: the relay port, the exit IP Antidex verified, its timezone and locale. The only file rewritten when the
//!   profile or its exit changes.
//! - `bin/claude`: the `claude` of every new shell (a block in `.zshrc`, `.zshenv`, `.bash_profile`). Reads `route`,
//!   checks the exit, starts the real CLI in a sandbox that may connect only to the relay.
//! - `ip-gate.sh`: a UserPromptSubmit hook. Runs inside Claude Code however it was started (an editor extension too)
//!   and drops the prompt unless Claude Code's proxy is the relay and its exit is the one Antidex verified. On a
//!   mismatch it asks Antidex to check again (`recheck`), so a proxy swapped on the server heals itself.
//! - `bin/open-url`: Claude Code's BROWSER. The link lands in `open/`, Antidex opens it in its browser; never Safari.
//!
//! `~/.claude/settings.json` gets the relay in `env`, the BROWSER and the hook. The system level (one administrator
//! prompt) is the protection against an accidental start: the managed settings get the hook (no project can switch
//! it off) and `/etc/hosts` answers Claude's and Anthropic's names with nothing, so a Claude started past Antidex
//! (Claude Desktop, Safari, the CLI by its full path) finds no server instead of going out from the person's address.
//! Only `127.0.0.1:<port>` is written: nothing of the upstream proxy (AGENTS.md). A swapped proxy needs no update:
//! the server hands out the new one, Antidex checks the exit and rewrites `route`. Leftovers of the hand-made
//! `claude-ua` setup go, its script with the raw proxy password among them. The protection is set up by itself once a
//! profile works on the first start (`claude_route_enable`), each start refreshes the scripts (an update brings its
//! own), and `~/Desktop/Claude Code.command` starts Claude like the old hand-made file did.

// Windows and Linux build the commands (they answer «only on macOS») and the tested pure parts
#![cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use crate::links;

#[cfg(not(windows))]
const BEGIN: &str = "# >>> antidex claude >>>";
#[cfg(not(windows))]
const END: &str = "# <<< antidex claude <<<";
#[cfg(not(windows))]
const OLD_BEGIN: &str = "# >>> claude-ua guard >>>";
#[cfg(not(windows))]
const OLD_END: &str = "# <<< claude-ua guard <<<";
const NO_PROXY: &str = "localhost,127.0.0.1,::1";
/// The hook as Claude Code runs it (through a shell, so `$HOME` works for the managed copy too). On Windows Claude Code
/// runs hooks through Git Bash, where `%USERPROFILE%` is not expanded: the path is written out, with forward slashes.
#[cfg(not(windows))]
fn gate_command() -> String {
    "\"$HOME/.antidex/ip-gate.sh\"".into()
}
#[cfg(windows)]
fn gate_command() -> String {
    let home = crate::claude_cli::home_dir().unwrap_or_default().to_string_lossy().replace('\\', "/");
    format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{home}/.antidex/ip-gate.ps1\"")
}
/// Both the `.sh` and the `.ps1` hook carry it, so either one is found and replaced.
const GATE_MARK: &str = ".antidex/ip-gate.";
const OLD_GATE_MARK: &str = ".claude-ua/ip-gate.sh";
const OLD_BROWSER_MARK: &str = ".claude-ua/bin/print-url";
const OUR_BROWSER_MARK: &str = ".antidex/bin/open-url";
#[cfg(target_os = "macos")]
const MANAGED: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";
#[cfg(windows)]
const MANAGED: &str = r"C:\ProgramData\ClaudeCode\managed-settings.json";
/// A sign-in link older than this is not opened (Antidex was closed when Claude Code asked).
const LINK_TTL: std::time::Duration = std::time::Duration::from_secs(120);
/// Claude's and Anthropic's names, answered on this Mac with nothing (`/etc/hosts`): a Claude started past Antidex
/// by accident (Claude Desktop, Safari or Chrome, the CLI by its full path, a project that swaps the proxy) finds no
/// server instead of going out from the person's own address. Antidex's own traffic does not look these names up:
/// the relay hands them to the proxy, which resolves them at the exit.
const BLOCKED_HOSTS: &[&str] = &[
    "claude.ai", "www.claude.ai", "api.claude.ai", "downloads.claude.ai",
    "claude.com", "www.claude.com", "platform.claude.com", "code.claude.com",
    "anthropic.com", "www.anthropic.com", "api.anthropic.com", "console.anthropic.com",
    "statsig.anthropic.com", "mcp-proxy.anthropic.com",
];
const HOSTS_BEGIN: &str = "# >>> antidex: Claude only through Antidex >>>";
const HOSTS_END: &str = "# <<< antidex: Claude only through Antidex <<<";
#[cfg(target_os = "macos")]
const HOSTS: &str = "/private/etc/hosts";
#[cfg(windows)]
const HOSTS: &str = r"C:\Windows\System32\drivers\etc\hosts";
/// The hook's time limit: past it Claude Code would send the prompt anyway. The gate's worst case (two checks of
/// two probes and the wait for Antidex) stays well under it.
const GATE_TIMEOUT: u64 = 90;
/// Marks the files Antidex writes outside `~/.antidex` (the Desktop shortcut), so only ours are replaced or removed.
const SHORTCUT_MARK: &str = "# antidex-claude-shortcut";
const SHORTCUT_NAME: &str = "Claude Code.command";

/// What `route` holds: where Claude Code connects and what Antidex saw at the exit.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    pub port: u16,
    pub ip: String,
    pub tz: String,
    pub lang: String,
}

impl Route {
    pub fn new(port: u16, exit: &crate::geo::Geo) -> Route {
        let (lang, region) = crate::geo::locale_of(&exit.country);
        Route { port, ip: exit.ip.clone(), tz: exit.timezone.clone(), lang: format!("{lang}_{region}.UTF-8") }
    }

    fn proxy(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// `route` is sourced by bash: every value is checked to be a plain word first.
    fn text(&self) -> crate::R<String> {
        let plain = |v: &str, extra: &str| !v.is_empty() && v.len() < 80 && v.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
        if self.port == 0 || !plain(&self.ip, ".:") || !plain(&self.tz, "/_+-") || !plain(&self.lang, "_.-") {
            return Err("выход вернул непонятный адрес или часовой пояс".into());
        }
        Ok(format!(
            "# Antidex: where Claude Code goes. Rewritten by Antidex when the profile or its exit changes.\n\
             ANTIDEX_PORT={}\nANTIDEX_IP={}\nANTIDEX_TZ={}\nANTIDEX_LANG={}\n",
            self.port, exit_hash(&self.ip), self.tz, self.lang
        ))
    }
}

/// What `route` keeps instead of the exit address: the scripts hash what they see the same way and compare, so the
/// proxy's address is not lying in a file or printed in a terminal.
pub fn exit_hash(ip: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("antidex-exit:{ip}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// The switch on the home screen turned off: the guard and the hook refuse with it (Claude does not go anywhere, the
/// protection itself stays). It lives in `route`, so a profile switch keeps it.
const OFF_LINE: &str = "ANTIDEX_OFF=1";
/// Written before verifying a newly selected profile so the old route cannot pass while the switch is incomplete (#209).
const PENDING_LINE: &str = "ANTIDEX_PENDING=1";

/// `route` text with the off line added or taken out.
fn route_with_off(text: &str, off: bool) -> String {
    let mut out: String = text.lines().filter(|l| l.trim() != OFF_LINE).map(|l| format!("{l}\n")).collect();
    if off {
        out.push_str(OFF_LINE);
        out.push('\n');
    }
    out
}

/// Pending route written before verifying the new profile's exit: drops the old port/IP while preserving `ANTIDEX_OFF=1` (#209).
fn route_pending(off: bool) -> String {
    let mut out = format!("# Antidex: profile switch pending.\n{PENDING_LINE}\n");
    if off {
        out.push_str(OFF_LINE);
        out.push('\n');
    }
    out
}

/// Where everything lives for one home folder (a scratch folder in tests).
pub struct Paths {
    home: PathBuf,
    dir: PathBuf,
}

impl Paths {
    pub fn new(home: &Path) -> Paths {
        Paths { home: home.to_path_buf(), dir: home.join(".antidex") }
    }
    fn route(&self) -> PathBuf { self.dir.join("route") }
    fn bin(&self) -> PathBuf { self.dir.join("bin") }
    fn guard(&self) -> PathBuf { self.bin().join(if cfg!(windows) { "claude.cmd" } else { "claude" }) }
    fn open_url(&self) -> PathBuf { self.bin().join(if cfg!(windows) { "open-url.cmd" } else { "open-url" }) }
    fn gate(&self) -> PathBuf { self.dir.join(if cfg!(windows) { "ip-gate.ps1" } else { "ip-gate.sh" }) }
    /// Windows: the scripts behind the `.cmd` files and the `claude` of Git Bash (macOS has none of these).
    fn extra_files(&self) -> Vec<PathBuf> {
        if cfg!(windows) { vec![self.bin().join("claude"), self.dir.join("claude-guard.ps1"), self.dir.join("open-url.ps1")] } else { Vec::new() }
    }
    fn inbox(&self) -> PathBuf { self.dir.join("open") }
    fn recheck(&self) -> PathBuf { self.dir.join("recheck") }
    fn env_before(&self) -> PathBuf { self.dir.join("env-before.json") }
    fn settings(&self) -> PathBuf { self.home.join(".claude").join("settings.json") }
    fn shortcut(&self) -> PathBuf { self.home.join("Desktop").join(SHORTCUT_NAME) }
    /// The hand-made setup's files: its `bin/claude` holds the raw proxy with the password.
    fn old_files(&self) -> [PathBuf; 3] {
        let old = self.home.join(".claude-ua");
        [old.join("bin").join("claude"), old.join("bin").join("print-url"), old.join("ip-gate.sh")]
    }
    #[cfg(not(windows))]
    fn rc_files(&self) -> [(PathBuf, &'static str); 3] {
        [(self.home.join(".zshrc"), RC_FULL), (self.home.join(".zshenv"), RC_PATH), (self.home.join(".bash_profile"), RC_FULL)]
    }
    pub fn installed(&self) -> bool {
        self.route().is_file()
    }
    /// Turned off with the switch (see `OFF_LINE`).
    pub fn off(&self) -> bool {
        std::fs::read_to_string(self.route()).is_ok_and(|t| t.lines().any(|l| l.trim() == OFF_LINE))
    }
}

#[cfg(not(windows))]
const RC_PATH: &str = "export PATH=\"$HOME/.antidex/bin:$PATH\"";
#[cfg(not(windows))]
const RC_FULL: &str = "export PATH=\"$HOME/.antidex/bin:$PATH\"\nunalias claude 2>/dev/null\nclaude() { \"$HOME/.antidex/bin/claude\" \"$@\"; }";

#[cfg(not(windows))]
const GUARD: &str = r#"#!/bin/bash
# Antidex: `claude` in any terminal goes only through the Antidex proxy of the chosen profile.
# Written by Antidex. ~/.antidex/route is rewritten when the profile or its exit changes.
# Remove: Antidex -> Настройки -> Дополнительно -> «Снять защиту Claude».
A="$HOME/.antidex"
check_off() {
  if /usr/bin/grep -qx 'ANTIDEX_OFF=1' "$A/route" 2>/dev/null; then
    echo "[Antidex] В Antidex выключено: Claude не выходит в сеть. Включи кнопкой в Antidex." >&2
    exit 1
  fi
}
check_off
exit_hash() { printf 'antidex-exit:%s' "$1" | /usr/bin/shasum -a 256 | /usr/bin/cut -c1-64; }
verify() {   # 0 = the relay answers and its exit is the one Antidex verified (route keeps only its hash)
  check_off
  ANTIDEX_PORT=; ANTIDEX_IP=; ANTIDEX_OFF=; ANTIDEX_PENDING=; IP=; PENDING=
  . "$A/route" 2>/dev/null
  [ "$ANTIDEX_OFF" = 1 ] && check_off
  if [ "$ANTIDEX_PENDING" = 1 ]; then PENDING=1; return 1; fi
  [ -n "$ANTIDEX_PORT" ] && [ -n "$ANTIDEX_IP" ] || { IP=; return 1; }
  P="http://127.0.0.1:$ANTIDEX_PORT"
  probe() { /usr/bin/curl -s --fail --noproxy "" --proxy "$P" --connect-timeout 5 --max-time 15 https://api.ipify.org 2>/dev/null; }
  IP=$(probe) || IP=$(probe)   # one retry: a single dropped request is not a dead proxy
  check_off
  [ -n "$IP" ] && [ "$(exit_hash "$IP")" = "$ANTIDEX_IP" ]
}
ask_antidex() {   # Antidex checks the profile again, rewrites route and deletes the request
  : > "$A/recheck" 2>/dev/null
  for i in $(seq 1 60); do [ -e "$A/recheck" ] || return 0; sleep 0.5; done
  return 1
}
if ! verify; then
  check_off
  if [ -z "$PENDING" ] && [ -z "$IP" ]; then
    echo "[Antidex] Прокси живёт в Antidex, запускаю его…" >&2
    /usr/bin/open -gb app.anonclient.prototype 2>/dev/null
  fi
  if [ -z "$PENDING" ]; then ask_antidex; fi
  check_off
  if ! verify; then
    if [ -n "$PENDING" ]; then echo "[Antidex] Смена профиля не завершена." >&2
    elif [ -z "$IP" ]; then echo "[Antidex] Прокси не отвечает." >&2
    else echo "[Antidex] Прокси не прошёл проверку: выход не тот, что подтвердил Antidex." >&2; fi
    echo "[Antidex] Без прокси Claude не запускается. Открой Antidex и проверь прокси." >&2
    exit 1
  fi
fi

REAL=""
OLDIFS=$IFS; IFS=:
for d in $PATH "$HOME/.local/bin" /opt/homebrew/bin /usr/local/bin "$HOME/.npm-global/bin" "$HOME/.claude/local"; do
  [ -n "$d" ] && [ -x "$d/claude" ] && [ ! -d "$d/claude" ] && [ ! "$d/claude" -ef "$0" ] && { REAL="$d/claude"; break; }
done
IFS=$OLDIFS
if [ -z "$REAL" ]; then
  echo "[Antidex] Claude Code не установлен. Открой Antidex и нажми «Терминал»: он поставит его через прокси." >&2
  exit 127
fi

check_off
if /usr/bin/grep -qx 'ANTIDEX_PENDING=1' "$A/route" 2>/dev/null; then
  echo "[Antidex] Смена профиля не завершена. Открой Antidex и проверь прокси." >&2
  exit 1
fi

export HTTP_PROXY="$P" HTTPS_PROXY="$P" ALL_PROXY="$P" http_proxy="$P" https_proxy="$P" all_proxy="$P"
export NO_PROXY="localhost,127.0.0.1,::1" no_proxy="localhost,127.0.0.1,::1" NODE_USE_ENV_PROXY=1
export TZ="$ANTIDEX_TZ" LANG="$ANTIDEX_LANG" LC_ALL="$ANTIDEX_LANG" BROWSER="$A/bin/open-url"
# the kill switch: the CLI and everything it starts may connect only to the relay
exec /usr/bin/sandbox-exec -p "(version 1)(allow default)(deny network*)
(allow network-outbound (remote ip \"localhost:$ANTIDEX_PORT\"))
(allow network-bind (local ip \"localhost:*\"))
(allow network-inbound (local ip \"localhost:*\"))
(deny process-exec (literal \"/usr/bin/open\"))" "$REAL" "$@"
"#;

#[cfg(not(windows))]
const GATE: &str = r#"#!/bin/bash
# Antidex prompt gate (UserPromptSubmit hook), written by Antidex. Runs inside Claude Code however it was started,
# editor extensions included. No prompt leaves unless Claude Code's proxy is the Antidex relay and its exit is the
# one Antidex verified. Exit 2 = Claude Code drops the prompt and shows the message.
A="$HOME/.antidex"
P="${HTTPS_PROXY:-$https_proxy}"
check_off() {
  if /usr/bin/grep -qx 'ANTIDEX_OFF=1' "$A/route" 2>/dev/null; then
    echo "[Antidex] Запрос не отправлен: в Antidex выключено. Включи кнопкой в Antidex." >&2
    exit 2
  fi
}
check_off
exit_hash() { printf 'antidex-exit:%s' "$1" | /usr/bin/shasum -a 256 | /usr/bin/cut -c1-64; }
verify() {
  check_off
  ANTIDEX_PORT=; ANTIDEX_IP=; ANTIDEX_OFF=; ANTIDEX_PENDING=; IP=; PROBED=; PENDING=
  . "$A/route" 2>/dev/null
  [ "$ANTIDEX_OFF" = 1 ] && check_off
  if [ "$ANTIDEX_PENDING" = 1 ]; then
    PENDING=1
    WHY="смена профиля не завершена. Открой Antidex"
    return 1
  fi
  if [ -z "$ANTIDEX_PORT" ] || [ "$P" != "http://127.0.0.1:$ANTIDEX_PORT" ]; then
    WHY="Claude Code запущен не через Antidex. Перезапусти claude"
    return 1
  fi
  probe() { /usr/bin/curl -s --fail --noproxy "" --proxy "$P" --connect-timeout 5 --max-time 8 https://api.ipify.org 2>/dev/null; }
  PROBED=1
  IP=$(probe) || IP=$(probe)   # one retry: a single dropped request is not a dead proxy
  check_off
  if /usr/bin/grep -qx 'ANTIDEX_PENDING=1' "$A/route" 2>/dev/null; then
    PENDING=1
    WHY="смена профиля не завершена. Открой Antidex"
    return 1
  fi
  [ -n "$IP" ] && [ "$(exit_hash "$IP")" = "$ANTIDEX_IP" ] && return 0
  if [ -z "$IP" ]; then WHY="прокси не отвечает. Открой Antidex"; else WHY="выход не тот, что подтвердил Antidex. Открой Antidex"; fi
  return 1
}
verify && { check_off; ! /usr/bin/grep -qx 'ANTIDEX_PENDING=1' "$A/route" 2>/dev/null && exit 0; }
check_off
if [ -z "$PENDING" ]; then
  # the relay is silent: Antidex is closed (an editor started Claude Code on its own), open it in the background
  [ -n "$PROBED" ] && [ -z "$IP" ] && /usr/bin/open -gb app.anonclient.prototype 2>/dev/null
  : > "$A/recheck" 2>/dev/null
  for i in $(seq 1 50); do [ -e "$A/recheck" ] || break; sleep 0.5; done
  check_off
  verify && { check_off; ! /usr/bin/grep -qx 'ANTIDEX_PENDING=1' "$A/route" 2>/dev/null && exit 0; }
fi
echo "[Antidex] Запрос не отправлен: $WHY." >&2
exit 2
"#;

/// The Desktop shortcut, like the hand-made `Claude-Proxy.command`, but with nothing of the proxy in it: it starts
/// `claude` through the guard, which reads the route Antidex keeps current (and opens Antidex when it is closed).
#[cfg(any(target_os = "macos", test))]
const SHORTCUT: &str = r#"#!/bin/bash
# antidex-claude-shortcut
# Antidex: Claude Code через прокси Antidex. Двойной клик — Терминал с Claude.
# Прокси и пароля здесь нет: маршрут ведёт Antidex, при смене прокси этот файл менять не нужно.
# Если Antidex закрыт, Claude сам его откроет. Файл пишет Antidex, удалить можно в любой момент.
printf '\033]0;Claude Code · Antidex\007'
cd "$HOME" || exit 1
"$HOME/.antidex/bin/claude" "$@"
code=$?
if [ "$code" -ne 0 ]; then
  echo
  printf 'Нажми Enter, чтобы закрыть… '
  read -r _
fi
exit "$code"
"#;

#[cfg(not(windows))]
const OPEN_URL: &str = r#"#!/bin/bash
# Antidex: Claude Code's BROWSER, written by Antidex. The link goes to the Antidex browser (the profile's IP,
# timezone and fingerprint), never to Safari or the default browser. It is also copied and printed in case
# Antidex is closed. Always exit 0: on an error Claude Code would try another browser.
URL="$1"
[ -n "$URL" ] || exit 0
# the profile a program started through Antidex belongs to (ANTIDEX_PROFILE, plain ids only); empty otherwise
P="${ANTIDEX_PROFILE:-}"
case "$P" in ""|*[!A-Za-z0-9_-]*) P="" ;; esac
printf '%s' "$URL" | /usr/bin/pbcopy 2>/dev/null
D="$HOME/.antidex/open"
/bin/mkdir -p "$D" 2>/dev/null && printf '%s\n%s\n' "$URL" "$P" > "$D/.$$.tmp" 2>/dev/null && /bin/mv -f "$D/.$$.tmp" "$D/$$.url" 2>/dev/null
# the log keeps the host only: no path, no query
H=$(printf '%s' "$URL" | /usr/bin/sed -E 's|^[A-Za-z][A-Za-z0-9+.-]*://||; s|[/?#].*$||; s|^.*@||; s|:[0-9]+$||')
printf '%s open-url %s\n' "$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)" "$H" >> "$HOME/.antidex/links.log" 2>/dev/null
say() { printf '\r\n[Antidex] Открываю ссылку в браузере Antidex. Если не открылась, вставь её туда (она уже скопирована, Cmd+V):\r\n%s\r\n\r\n' "$URL"; }
{ say > /dev/tty; } 2>/dev/null || say >&2
exit 0
"#;


// ---------- Windows: the same protection in PowerShell. `claude` of every new console and of Git Bash is the guard (our
// `bin` leads the user's PATH); the hook is `ip-gate.ps1`; the system level is the managed settings in
// `C:\ProgramData\ClaudeCode` and the hosts file (one administrator prompt). No sandbox here: a Claude that goes past
// the proxy finds Claude's names answered with nothing.

#[cfg(windows)]
const GUARD_CMD: &str = "@echo off\r\nrem Antidex: claude goes only through the Antidex proxy of the chosen profile (written by Antidex)\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0..\\claude-guard.ps1\" %*\r\nexit /b %ERRORLEVEL%\r\n";

#[cfg(windows)]
const GUARD_SH: &str = "#!/bin/sh\n# Antidex: claude in Git Bash goes through the guard too (written by Antidex)\nd=$(dirname \"$0\")\nexec powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"$(cygpath -w \"$d/../claude-guard.ps1\")\" \"$@\"\n";

#[cfg(windows)]
const OPEN_URL_CMD: &str = "@echo off\r\nrem Antidex: Claude Code's BROWSER (written by Antidex). Always exits 0.\r\nif \"%~1\"==\"\" exit /b 0\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0..\\open-url.ps1\" \"%~1\"\r\nexit /b 0\r\n";

#[cfg(windows)]
const OPEN_URL_PS: &str = r#"# Antidex: the link goes to the Antidex browser (the profile's IP, timezone and fingerprint), never to the default one.
# It is also copied in case Antidex is closed.
param([string]$Url)
$ErrorActionPreference = 'SilentlyContinue'
if (-not $Url) { exit 0 }
Set-Clipboard -Value $Url
$d = Join-Path $env:USERPROFILE '.antidex\open'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$name = [guid]::NewGuid().ToString()
$tmp = Join-Path $d ('.' + $name + '.tmp')
[IO.File]::WriteAllText($tmp, $Url + "`n")
Move-Item -Force -LiteralPath $tmp -Destination (Join-Path $d ($name + '.url'))
[Console]::Error.WriteLine("`n[Antidex] Открываю ссылку в браузере Antidex. Если не открылась, вставь её туда (она уже скопирована, Ctrl+V):`n$Url`n")
exit 0
"#;

#[cfg(windows)]
const GUARD_PS_COMMON: &str = r#"$ProgressPreference = 'SilentlyContinue'
$A = Join-Path $env:USERPROFILE '.antidex'
function Say([string]$t) { [Console]::Error.WriteLine($t) }
function Get-Route {
  $h = @{}
  $f = Join-Path $A 'route'
  if (Test-Path -LiteralPath $f) { foreach ($l in [IO.File]::ReadAllLines($f)) { if ($l -match '^(ANTIDEX_[A-Z]+)=(.*)$') { $h[$Matches[1]] = $Matches[2].Trim() } } }
  $h
}
function Probe([string]$Proxy) {
  $url = if ($env:ANTIDEX_PROBE_URL) { $env:ANTIDEX_PROBE_URL } else { 'https://api.ipify.org' }
  for ($i = 0; $i -lt 2; $i++) {   # one retry: a single dropped request is not a dead proxy
    try {
      if ($gateClock) {
        # Bound the entire response, including a stalled body, on Windows PowerShell 5.1.
        [void](Gate-Remaining)
        $client = [Net.WebClient]::new()
        try {
          $client.Proxy = [Net.WebProxy]::new($Proxy)
          $pending = $client.DownloadStringTaskAsync([uri]$url)
          if (-not $pending.Wait((Gate-Remaining 15000))) { $client.CancelAsync(); continue }
          $c = $pending.Result
        } finally { $client.Dispose() }
      } else {
        $c = (Invoke-WebRequest -Uri $url -Proxy $Proxy -UseBasicParsing -TimeoutSec 15).Content
      }
      if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }   # no Content-Type: PowerShell 5.1 hands over bytes
      $t = ([string]$c).Trim()
      if ($t) { return $t }
    } catch {}
  }
  return ''
}
function Get-ExitHash([string]$Ip) {   # route keeps only this hash of the exit, never the address
  $b = [Text.Encoding]::UTF8.GetBytes('antidex-exit:' + $Ip)
  -join ([Security.Cryptography.SHA256]::Create().ComputeHash($b) | ForEach-Object { $_.ToString('x2') })
}
function Ask-Antidex {   # Antidex checks the profile again, rewrites route and deletes the request
  $f = Join-Path $A 'recheck'
  try { New-Item -ItemType File -Force -Path $f | Out-Null } catch {}
  $n = if ($env:ANTIDEX_RECHECK_WAIT -match '^\d+$') { [int]$env:ANTIDEX_RECHECK_WAIT } else { 60 }
  for ($i = 0; $i -lt $n; $i++) {
    if (-not (Test-Path -LiteralPath $f)) { return }
    $ms = if ($gateClock) { Gate-Remaining 500 } else { 500 }
    Start-Sleep -Milliseconds $ms
  }
}
function Open-Antidex {
  $exe = Join-Path $env:LOCALAPPDATA 'Antidex\anon-client.exe'
  if (Test-Path -LiteralPath $exe) { try { Start-Process -FilePath $exe } catch {} }
}
"#;

#[cfg(windows)]
fn guard_ps() -> String {
    format!(r#"# Antidex: `claude` in any terminal goes only through the Antidex proxy of the chosen profile.
# Written by Antidex. ~/.antidex/route is rewritten when the profile or its exit changes.
# Remove: Antidex -> Настройки -> Дополнительно -> «Снять защиту Claude».
{GUARD_PS_COMMON}
function Check-Off {{
  $cur = Get-Route
  if ($cur['ANTIDEX_OFF'] -eq '1') {{
    Say '[Antidex] В Antidex выключено: Claude не выходит в сеть. Включи кнопкой в Antidex.'
    exit 1
  }}
  return $cur
}}
$script:r = Check-Off
$script:pending = $false
function Verify {{   # true = the relay answers and its exit is the one Antidex verified
  $script:r = Check-Off
  $script:ip = ''
  $script:pending = ($r['ANTIDEX_PENDING'] -eq '1')
  if ($script:pending) {{ return $false }}
  if (-not $r['ANTIDEX_PORT'] -or -not $r['ANTIDEX_IP']) {{ return $false }}
  $script:proxy = "http://127.0.0.1:$($r['ANTIDEX_PORT'])"
  $script:ip = Probe $proxy
  $after = Check-Off
  if ($after['ANTIDEX_PENDING'] -eq '1') {{ $script:pending = $true; return $false }}
  return ($script:ip -ne '' -and (Get-ExitHash $script:ip) -eq $r['ANTIDEX_IP'])
}}
if (-not (Verify)) {{
  [void](Check-Off)
  if (-not $pending -and -not $ip) {{ Say '[Antidex] Прокси живёт в Antidex, запускаю его…'; Open-Antidex }}
  if (-not $pending) {{ Ask-Antidex }}
  [void](Check-Off)
  if (-not (Verify)) {{
    if ($pending) {{ Say '[Antidex] Смена профиля не завершена.' }} elseif ($ip) {{ Say '[Antidex] Прокси не прошёл проверку: выход не тот, что подтвердил Antidex.' }} else {{ Say '[Antidex] Прокси не отвечает.' }}
    Say '[Antidex] Без прокси Claude не запускается. Открой Antidex и проверь прокси.'
    exit 1
  }}
}}

$mine = (Join-Path $A 'bin').TrimEnd('\')
$dirs = @($env:PATH -split ';') + @((Join-Path $env:USERPROFILE '.local\bin'), (Join-Path $env:APPDATA 'npm'), (Join-Path $env:USERPROFILE '.claude\local'))
$real = $null
foreach ($d in $dirs) {{
  if (-not $d -or $d.TrimEnd('\') -ieq $mine) {{ continue }}
  foreach ($n in 'claude.exe', 'claude.cmd') {{
    $c = Join-Path $d $n
    if (Test-Path -LiteralPath $c -PathType Leaf) {{ $real = $c; break }}
  }}
  if ($real) {{ break }}
}}
if (-not $real) {{
  Say '[Antidex] Claude Code не установлен. Открой Antidex и нажми кнопку: он поставит его через прокси.'
  exit 127
}}
$final = Check-Off
if ($final['ANTIDEX_PENDING'] -eq '1') {{
  Say '[Antidex] Смена профиля не завершена. Открой Antidex и проверь прокси.'
  exit 1
}}
foreach ($k in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy') {{ Set-Item -Path "Env:$k" -Value $proxy }}
$env:NO_PROXY = 'localhost,127.0.0.1,::1'; $env:no_proxy = $env:NO_PROXY; $env:NODE_USE_ENV_PROXY = '1'
if ($r['ANTIDEX_TZ']) {{ $env:TZ = $r['ANTIDEX_TZ'] }}
if ($r['ANTIDEX_LANG']) {{ $env:LANG = $r['ANTIDEX_LANG']; $env:LC_ALL = $r['ANTIDEX_LANG'] }}
& $real @args
exit $LASTEXITCODE
"#)
}

#[cfg(windows)]
fn gate_ps() -> String {
    // Reserve ten seconds for PowerShell startup and shutdown outside the script.
    gate_ps_with_budget((GATE_TIMEOUT - 10) * 1000)
}

#[cfg(windows)]
fn gate_ps_with_budget(budget_ms: u64) -> String {
    format!(r#"# Antidex prompt gate (UserPromptSubmit hook), written by Antidex. Runs inside Claude Code however it was started,
# editor extensions included. No prompt leaves unless Claude Code's proxy is the Antidex relay and its exit is the
# one Antidex verified. Exit 2 = Claude Code drops the prompt and shows the message.
$gateClock = [Diagnostics.Stopwatch]::StartNew()
{GUARD_PS_COMMON}
function Gate-Remaining([int]$cap = 15000) {{
  $left = {budget_ms} - $gateClock.ElapsedMilliseconds
  if ($left -le 0) {{
    Say '[Antidex] Запрос не отправлен: истекло время проверки прокси.'
    exit 2
  }}
  return [Math]::Min($cap, [int]$left)
}}
function Check-Off {{
  $cur = Get-Route
  if ($cur['ANTIDEX_OFF'] -eq '1') {{
    Say '[Antidex] Запрос не отправлен: в Antidex выключено. Включи кнопкой в Antidex.'
    exit 2
  }}
  return $cur
}}
$p = if ($env:HTTPS_PROXY) {{ $env:HTTPS_PROXY }} else {{ $env:https_proxy }}
[void](Check-Off)
$script:why = ''
$script:probed = $false
$script:pending = $false
function Verify {{
  [void](Gate-Remaining)
  $script:r = Check-Off
  $script:ip = ''
  $script:pending = ($r['ANTIDEX_PENDING'] -eq '1')
  if ($script:pending) {{
    $script:why = 'смена профиля не завершена. Открой Antidex'
    return $false
  }}
  $port = $r['ANTIDEX_PORT']
  if (-not $port -or $p -ne "http://127.0.0.1:$port") {{
    $script:why = 'Claude Code запущен не через Antidex. Перезапусти claude'
    return $false
  }}
  $script:probed = $true
  $script:ip = Probe $p
  $after = Check-Off
  if ($after['ANTIDEX_PENDING'] -eq '1') {{
    $script:pending = $true
    $script:why = 'смена профиля не завершена. Открой Antidex'
    return $false
  }}
  $matched = $script:ip -ne '' -and (Get-ExitHash $script:ip) -eq $r['ANTIDEX_IP']
  [void](Gate-Remaining)
  if ($matched) {{ return $true }}
  $script:why = if ($script:ip) {{ 'выход не тот, что подтвердил Antidex. Открой Antidex' }} else {{ 'прокси не отвечает. Открой Antidex' }}
  return $false
}}
if (Verify) {{
  $final = Check-Off
  if ($final['ANTIDEX_PENDING'] -ne '1') {{ exit 0 }}
  $script:why = 'смена профиля не завершена. Открой Antidex'
}}
[void](Check-Off)
if (-not $pending) {{
  # the relay is silent: Antidex is closed (an editor started Claude Code on its own), open it in the background
  if ($probed -and -not $ip) {{ Open-Antidex }}
  Ask-Antidex
  [void](Check-Off)
  if (Verify) {{
    $final = Check-Off
    if ($final['ANTIDEX_PENDING'] -ne '1') {{ exit 0 }}
    $script:why = 'смена профиля не завершена. Открой Antidex'
  }}
}}
Say "[Antidex] Запрос не отправлен: $why."
exit 2
"#)
}

// ---------- pure parts (tested on every OS)

/// Text without the blocks between these marker lines.
fn strip_marked(text: &str, marks: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut skip: Option<&str> = None;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        match skip {
            None => match marks.iter().find(|(begin, _)| bare == *begin) {
                Some((_, end)) => skip = Some(end),
                None => out.push_str(line),
            },
            Some(end) if bare == end => skip = None,
            Some(_) => {}
        }
    }
    out
}

/// Text without our block and without the hand-made `claude-ua` block.
#[cfg(not(windows))]
fn strip_blocks(text: &str) -> String {
    strip_marked(text, &[(BEGIN, END), (OLD_BEGIN, OLD_END)])
}

/// `/etc/hosts` with our block of Claude's names at the end (`install`) or without it; every other line kept.
fn merge_hosts(existing: &str, install: bool) -> String {
    let mut out = strip_marked(existing, &[(HOSTS_BEGIN, HOSTS_END)]);
    if install {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(HOSTS_BEGIN);
        out.push('\n');
        for host in BLOCKED_HOSTS {
            out.push_str(&format!("0.0.0.0 {host}\n:: {host}\n"));
        }
        out.push_str(HOSTS_END);
        out.push('\n');
    }
    out
}

/// Our block at the very end (after anything that edits PATH), the old ones gone.
#[cfg(not(windows))]
fn put_block(text: &str, body: &str) -> String {
    let mut out = strip_blocks(text);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{BEGIN}\n{body}\n{END}\n"));
    out
}

fn parse_object(text: &str) -> crate::R<Map<String, Value>> {
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err("файл настроек Claude Code повреждён, его не трогаю".into()),
    }
}

fn hook_has(group: &Value, mark: &str) -> bool {
    group.get("hooks").and_then(Value::as_array).is_some_and(|hooks| {
        hooks.iter().any(|h| h.get("command").and_then(Value::as_str).is_some_and(|c| c.contains(mark)))
    })
}

/// Removes our hook and the old `claude-ua` one; true when the old one was there.
fn drop_gates(map: &mut Map<String, Value>) -> bool {
    let mut had_old = false;
    if let Some(Value::Object(hooks)) = map.get_mut("hooks") {
        if let Some(Value::Array(groups)) = hooks.get_mut("UserPromptSubmit") {
            had_old = groups.iter().any(|g| hook_has(g, OLD_GATE_MARK));
            groups.retain(|g| !hook_has(g, GATE_MARK) && !hook_has(g, OLD_GATE_MARK));
            if groups.is_empty() {
                hooks.remove("UserPromptSubmit");
            }
        }
        if hooks.is_empty() {
            map.remove("hooks");
        }
    }
    had_old
}

fn add_gate(map: &mut Map<String, Value>) -> crate::R<()> {
    let hooks = map.entry("hooks").or_insert_with(|| json!({}));
    let groups = hooks.as_object_mut().ok_or("в настройках Claude Code странные hooks")?
        .entry("UserPromptSubmit").or_insert_with(|| json!([]));
    groups.as_array_mut().ok_or("в настройках Claude Code странный UserPromptSubmit")?
        .push(json!({ "hooks": [{ "type": "command", "command": gate_command(), "timeout": GATE_TIMEOUT }] }));
    Ok(())
}

fn env_mut(map: &mut Map<String, Value>) -> crate::R<&mut Map<String, Value>> {
    map.entry("env").or_insert_with(|| json!({})).as_object_mut().ok_or_else(|| "в настройках Claude Code странный env".into())
}

fn drop_empty_env(map: &mut Map<String, Value>) {
    if map.get("env").and_then(Value::as_object).is_some_and(Map::is_empty) {
        map.remove("env");
    }
}

fn pretty(map: Map<String, Value>) -> String {
    serde_json::to_string_pretty(&Value::Object(map)).unwrap_or_else(|_| "{}".into()) + "\n"
}

/// `~/.claude/settings.json` with the relay, the timezone, the BROWSER and the hook; everything else kept.
fn merge_settings(existing: &str, open_url: &Path, r: &Route) -> crate::R<String> {
    let mut map = parse_object(existing)?;
    drop_gates(&mut map);
    add_gate(&mut map)?;
    let proxy = r.proxy();
    let env = env_mut(&mut map)?;
    for (k, v) in [("HTTPS_PROXY", proxy.as_str()), ("HTTP_PROXY", proxy.as_str()), ("NO_PROXY", NO_PROXY),
                   ("TZ", r.tz.as_str()), ("LANG", r.lang.as_str()), ("LC_ALL", r.lang.as_str())] {
        env.insert(k.into(), v.into());
    }
    env.insert("BROWSER".into(), open_url.to_string_lossy().into_owned().into());
    Ok(pretty(map))
}

/// The person's own values of the keys `merge_settings` sets, to give back on removal. Values of the hand-made
/// `claude-ua` setup (its raw proxy with the password among them) are not the person's and are not kept.
fn previous_env(existing: &str) -> Map<String, Value> {
    let Ok(map) = parse_object(existing) else { return Map::new() };
    let old_setup = existing.contains(OLD_GATE_MARK);
    let Some(Value::Object(env)) = map.get("env") else { return Map::new() };
    env.iter().filter(|(k, v)| {
        let v = v.as_str().unwrap_or_default();
        match k.as_str() {
            "HTTPS_PROXY" | "HTTP_PROXY" | "NO_PROXY" | "TZ" | "LANG" | "LC_ALL" => !old_setup && !v.starts_with("http://127.0.0.1:"),
            "BROWSER" => !v.contains(".claude-ua/") && !v.replace('\\', "/").contains(OUR_BROWSER_MARK),
            _ => false,
        }
    }).map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// What `merge_settings` added, taken out again (removing the protection); the person's earlier values come back.
fn unmerge_settings(existing: &str, before: &Map<String, Value>) -> crate::R<String> {
    let mut map = parse_object(existing)?;
    drop_gates(&mut map);
    if let Some(Value::Object(env)) = map.get_mut("env") {
        let ours = |k: &str, v: &str| match k {
            "HTTPS_PROXY" | "HTTP_PROXY" => v.starts_with("http://127.0.0.1:"),
            "NO_PROXY" => v == NO_PROXY,
            "BROWSER" => v.replace('\\', "/").contains(OUR_BROWSER_MARK),
            "TZ" | "LANG" | "LC_ALL" => true,
            _ => false,
        };
        env.retain(|k, v| !v.as_str().is_some_and(|v| ours(k, v)));
    }
    if !before.is_empty() {
        let env = env_mut(&mut map)?;
        for (k, v) in before {
            env.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    drop_empty_env(&mut map);
    Ok(pretty(map))
}

/// The managed settings: our hook only (it reads `route`, so it never needs another password), the old `claude-ua`
/// values gone (they would outrank the user settings and keep Claude Code on the old proxy).
fn merge_managed(existing: &str, install: bool) -> crate::R<String> {
    let mut map = parse_object(existing)?;
    let had_old = drop_gates(&mut map);
    if let Some(Value::Object(env)) = map.get_mut("env") {
        if had_old {
            for k in ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "TZ", "LANG", "LC_ALL"] {
                env.remove(k);
            }
        }
        if env.get("BROWSER").and_then(Value::as_str).is_some_and(|v| v.contains(OLD_BROWSER_MARK) || v.contains(OUR_BROWSER_MARK)) {
            env.remove("BROWSER");
        }
    }
    drop_empty_env(&mut map);
    if install {
        add_gate(&mut map)?;
    }
    Ok(pretty(map))
}

/// The managed file still carries the hand-made setup (its proxy outranks ours).
fn managed_has_old(existing: &str) -> bool {
    existing.contains(OLD_GATE_MARK) || existing.contains(OLD_BROWSER_MARK)
}

// ---------- files

pub(crate) fn write_atomic(path: &Path, text: &str, mode: u32) -> crate::R<()> {
    let dir = path.parent().ok_or("нет папки")?;
    std::fs::create_dir_all(dir).map_err(crate::e)?;
    // a unique name: the profile sync and the background recheck may write the same file at once
    let mut tmp = tempfile::Builder::new().prefix(".antidex-").tempfile_in(dir).map_err(crate::e)?;
    std::io::Write::write_all(&mut tmp, text.as_bytes()).map_err(crate::e)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file().set_permissions(std::fs::Permissions::from_mode(mode)).map_err(crate::e)?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(path).map(drop).map_err(|err| crate::e(err.error))
}

fn read_or_empty(path: &Path) -> crate::R<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(crate::e(err)),
    }
}

fn private_dir(dir: &Path) -> crate::R<()> {
    std::fs::create_dir_all(dir).map_err(crate::e)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(crate::e)?;
    }
    Ok(())
}

/// The route and the env in Claude Code's settings: all a profile switch or a new exit changes.
pub fn write_route(p: &Paths, r: &Route) -> crate::R<()> {
    private_dir(&p.dir)?;
    // a profile switch or a new exit keeps the switch where the person left it
    write_atomic(&p.route(), &route_with_off(&r.text()?, p.off()), 0o600)?;
    let settings = p.settings();
    let existing = read_or_empty(&settings)?;
    let backup = settings.with_extension("json.before-antidex");
    if !existing.is_empty() && !backup.exists() {
        std::fs::write(&backup, &existing).map_err(crate::e)?;
    }
    if !p.env_before().exists() {
        let before = serde_json::to_string(&previous_env(&existing)).map_err(crate::e)?;
        write_atomic(&p.env_before(), &before, 0o600)?;
    }
    write_atomic(&settings, &merge_settings(&existing, &p.open_url(), r)?, 0o600)
}

/// Everything in the home folder: scripts, shell blocks, route and settings.
pub fn install(p: &Paths, r: &Route) -> crate::R<()> {
    write_files(p)?;
    clean_old(p);
    write_route(p, r)
}

/// The scripts and the shell blocks, without the route and the settings: `install`, and every start of Antidex while
/// the protection is on, so an update brings its scripts along and our block is back at the end of each shell file
/// (an installer that appends to `.zshrc` afterwards would otherwise put its PATH before ours).
pub fn write_files(p: &Paths) -> crate::R<()> {
    private_dir(&p.dir)?;
    private_dir(&p.bin())?;
    for (path, body) in script_set(p) {
        if read_or_empty(&path)? != body {
            write_atomic(&path, &body, 0o700)?;
        }
    }
    #[cfg(not(windows))]
    for (file, body) in p.rc_files() {
        let existing = read_or_empty(&file)?;
        let mut text = existing.clone();
        // a new .bash_profile hides ~/.profile from bash: keep it read
        if existing.is_empty() && file.ends_with(".bash_profile") && p.home.join(".profile").is_file() {
            text = "[ -f \"$HOME/.profile\" ] && . \"$HOME/.profile\"\n".into();
        }
        let next = put_block(&text, body);
        if next != existing {
            std::fs::write(&file, next).map_err(crate::e)?;   // in place: the file keeps its owner and mode
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn script_set(p: &Paths) -> Vec<(PathBuf, String)> {
    vec![(p.guard(), GUARD.into()), (p.gate(), GATE.into()), (p.open_url(), OPEN_URL.into())]
}

/// Windows PowerShell 5.1 reads a script without a byte order mark in the ANSI code page: Russian text would break.
#[cfg(windows)]
fn bom(text: String) -> String {
    format!("\u{feff}{text}")
}

#[cfg(windows)]
fn script_set(p: &Paths) -> Vec<(PathBuf, String)> {
    vec![(p.guard(), GUARD_CMD.into()), (p.bin().join("claude"), GUARD_SH.into()), (p.dir.join("claude-guard.ps1"), bom(guard_ps())),
         (p.gate(), bom(gate_ps())), (p.open_url(), OPEN_URL_CMD.into()), (p.dir.join("open-url.ps1"), bom(OPEN_URL_PS.into()))]
}

/// The hand-made setup's scripts go (its `bin/claude` holds the raw proxy with the password). Only files that are
/// really its own, and its folders only when empty: the state of its browser policy stays for its own uninstaller.
fn clean_old(p: &Paths) {
    for file in p.old_files() {
        if std::fs::read_to_string(&file).is_ok_and(|text| text.contains("claude-ua")) {
            let _ = std::fs::remove_file(&file);
        }
    }
    let old = p.home.join(".claude-ua");
    for dir in [old.join("bin"), old] {
        let _ = std::fs::remove_dir(dir);
    }
}

/// The Desktop shortcut: put there the first time (`first`), refreshed over our own copy later, never over a file
/// that is not ours. Ok(true) when it is in place.
#[cfg(any(target_os = "macos", test))]
fn write_shortcut(p: &Paths, first: bool) -> crate::R<bool> {
    let path = p.shortcut();
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(false);   // no Desktop folder: nowhere to put it
    }
    let existing = read_or_empty(&path)?;
    if existing == SHORTCUT {
        return Ok(true);
    }
    let ours = existing.contains(SHORTCUT_MARK);
    if !ours && !(first && !path.exists()) {
        return Ok(false);
    }
    write_atomic(&path, SHORTCUT, 0o755)?;
    Ok(true)
}

fn remove_shortcut(p: &Paths) {
    if read_or_empty(&p.shortcut()).is_ok_and(|text| text.contains(SHORTCUT_MARK)) {
        let _ = std::fs::remove_file(p.shortcut());
    }
}

/// Undo `install` in the home folder (the managed file is separate: it needs the administrator).
pub fn uninstall(p: &Paths) -> crate::R<()> {
    remove_shortcut(p);
    #[cfg(not(windows))]
    for (file, _) in p.rc_files() {
        let existing = read_or_empty(&file)?;
        let next = strip_blocks(&existing);
        if next != existing {
            std::fs::write(&file, next).map_err(crate::e)?;
        }
    }
    let settings = p.settings();
    let existing = read_or_empty(&settings)?;
    if !existing.is_empty() {
        let before = std::fs::read(p.env_before()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        write_atomic(&settings, &unmerge_settings(&existing, &before)?, 0o600)?;
    }
    for file in [p.route(), p.guard(), p.open_url(), p.gate(), p.recheck(), p.env_before(), p.dir.join("links.log"), p.dir.join("links.log.1")]
        .into_iter().chain(p.extra_files()) {
        let _ = std::fs::remove_file(file);
    }
    if let Ok(links) = std::fs::read_dir(p.inbox()) {
        for link in links.flatten() {
            let _ = std::fs::remove_file(link.path());
        }
    }
    for dir in [p.inbox(), p.bin(), p.dir.clone()] {
        let _ = std::fs::remove_dir(dir);   // only when empty: nothing of anyone else goes
    }
    Ok(())
}

/// Inbox links refused since the last pass (the app says so: the program's window still shows the link to copy).
static REFUSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Debug, PartialEq, Eq)]
struct InboxLink {
    url: String,
    profile: Option<String>,
    from_cage: bool,
}

/// Links the helpers dropped in the inbox (fresh ones only; each file is taken once), with the profile the helper named.
/// Guest cage links (`cage-*.url`) ignore any profile line inside the file and are routed strictly to the confirmed cage profile (#205).
/// Every decision goes to `links.log` with the host only.
fn take_inbox_links(p: &Paths) -> Vec<InboxLink> {
    let Ok(entries) = std::fs::read_dir(p.inbox()) else { return Vec::new() };
    let mut links = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|x| x != "url") {
            continue;
        }
        let from_cage = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("cage-"));
        let fresh = entry.metadata().ok().and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok()).is_some_and(|age| age < LINK_TTL);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(&path);
        if !fresh {
            continue;
        }
        let (url, parsed_profile) = links::parse_inbox(&text);
        let profile = if from_cage { None } else { parsed_profile };
        // a program started through Antidex named its profile: any web link; Claude Code in a terminal / cage: sign-in pages only
        let opens = links::inbox_opens(&url, profile.as_deref());
        let what = if opens { "inbox opened" } else { "inbox refused" };
        links::append_log(&p.dir, &links::log_line(links::now_secs(), what, &links::host_of(&url)));
        if opens {
            links.push(InboxLink { url, profile, from_cage });
        } else {
            REFUSED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    links
}

#[cfg(test)]
fn take_links(p: &Paths) -> Vec<(String, Option<String>)> {
    take_inbox_links(p).into_iter().map(|l| (l.url, l.profile)).collect()
}

/// The BROWSER helper alone, for a program started through Antidex when the protection is not on (gui_apps.rs).
#[cfg(target_os = "macos")]
pub(crate) fn write_open_url(home: &Path) -> crate::R<()> {
    let p = Paths::new(home);
    private_dir(&p.dir)?;
    private_dir(&p.bin())?;
    if read_or_empty(&p.open_url())? != OPEN_URL {
        write_atomic(&p.open_url(), OPEN_URL, 0o700)?;
    }
    Ok(())
}

/// A program supported by the strict GUI launcher, including native desktop clients.
#[cfg(target_os = "macos")]
pub(crate) fn code_app_named(home: &Path, id: &str) -> Option<(String, PathBuf)> {
    find_tools(home).into_iter().find(|t| t.id == id && t.kind == Kind::Code).map(|t| (t.name, t.path))
}

// ---------- the app's side

/// Which profile the route follows; whether the person declined the system level (the automatic setup does not ask
/// again then, the button does); whether they removed the protection themselves (then it is not put back on its own);
/// whether the Desktop shortcut was put there once (a deleted shortcut is not recreated).
#[derive(Default, Serialize, Deserialize)]
struct Config {
    profile: Option<String>,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    managed_skipped: bool,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    shortcut: bool,
}

/// The protection exists on macOS and on Windows.
const SUPPORTED: bool = cfg!(any(target_os = "macos", windows));

fn config_path(root: &Path) -> PathBuf {
    root.join("claude-route.json")
}

fn load_config(root: &Path) -> Config {
    std::fs::read(config_path(root)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_config(root: &Path, cfg: &Config) -> crate::R<()> {
    write_atomic(&config_path(root), &serde_json::to_string(cfg).map_err(crate::e)?, 0o600)
}

pub(crate) fn home_paths() -> crate::R<Paths> {
    let home = crate::claude_cli::home_dir().filter(|h| h.is_absolute()).ok_or("не нашёл домашнюю папку")?;
    Ok(Paths::new(&home))
}

static SYNC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ROUTE_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

enum ProfileSync {
    Switch(u64),
    Recheck(u64),
}

impl ProfileSync {
    fn switch() -> Self {
        crate::invalidate_protection_checks();
        Self::Switch(SYNC_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
    }

    // Snapshot before reading the saved profile. Only a user switch can supersede another switch.
    fn recheck() -> Self {
        crate::invalidate_protection_checks();
        Self::Recheck(SYNC_SEQ.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Mark a profile switch pending before checking the new profile's exit so the old route cannot
    /// continue passing (including via background recheck) if the new profile fails (#209).
    fn begin_switch(&self, root: &Path, paths: &Paths, id: &str) -> crate::R<bool> {
        let Self::Switch(seq) = *self else { return Ok(true) };
        let mut cfg = load_config(root);
        let current = SYNC_SEQ.load(std::sync::atomic::Ordering::SeqCst);
        if seq != current || cfg.removed || !paths.installed() {
            return Ok(false);
        }
        if cfg.profile.as_deref() != Some(id) || cfg.pending {
            cfg.profile = Some(id.to_string());
            cfg.pending = true;
            save_config(root, &cfg)?;
            // Preserve ANTIDEX_OFF=1 independently while invalidating the previous port/IP.
            write_atomic(&paths.route(), &route_pending(paths.off()), 0o600)?;
        }
        Ok(true)
    }

    fn commit(self, root: &Path, paths: &Paths, id: &str, route: &Route) -> crate::R<bool> {
        let mut cfg = load_config(root);
        let current = SYNC_SEQ.load(std::sync::atomic::Ordering::SeqCst);
        // A recheck started during a switch can share its sequence but still have read the old profile,
        // and must never confirm an old route while a switch is pending or manual OFF is active (#209, #211).
        let valid = match self {
            Self::Switch(seq) => seq == current,
            Self::Recheck(seq) => seq == current
                && !cfg.pending
                && !paths.off()
                && cfg.profile.as_deref().is_some_and(|active| active == id),
        };
        // Removal may have finished while the exit was being checked. Check both
        // the saved decision and the file under the same lock as uninstall.
        if !valid || cfg.removed || !paths.installed() {
            return Ok(false);
        }
        write_route(paths, route)?;
        if cfg.profile.as_deref() != Some(id) || cfg.pending {
            cfg.profile = Some(id.to_string());
            cfg.pending = false;
            save_config(root, &cfg)?;
        }
        Ok(true)
    }
}

/// Profile `id`'s relay and exit into the route and the settings (no prompts): the profile switch, a new exit.
/// Serialized with a monotonic sequence number so a slower earlier profile switch can never overwrite a newer one.
async fn sync_profile(app: &crate::App, id: &str, sync: ProfileSync) -> crate::R<bool> {
    if !SUPPORTED {
        return Ok(false);
    }
    let p = home_paths()?;
    if !p.installed() {
        return Ok(false);
    }
    let is_switch = matches!(sync, ProfileSync::Switch(_));
    if is_switch {
        let write_guard = ROUTE_WRITE_LOCK.lock().await;
        let root = app.root.clone();
        let p_begin = Paths::new(&p.home);
        let id_owned = id.to_string();
        let seq_ok = match sync {
            ProfileSync::Switch(seq) => tokio::task::spawn_blocking(move || {
                let _guard = write_guard;
                ProfileSync::Switch(seq).begin_switch(&root, &p_begin, &id_owned)
            }).await.map_err(crate::e)??,
            ProfileSync::Recheck(_) => true,
        };
        if !seq_ok {
            return Ok(false);
        }
        // Hold any existing WSL cage before verifying the new profile so a failed switch keeps the guest locked (#205).
        #[cfg(windows)]
        let _ = crate::cage_hold_if_exists(app).await;
    } else {
        let cfg = load_config(&app.root);
        if cfg.pending || p.off() {
            return Ok(false);
        }
    }
    let profile = crate::get(app, id)?;
    let (port, exit) = crate::program_exit(app, &profile).await?;
    let write_guard = ROUTE_WRITE_LOCK.lock().await;
    let root = app.root.clone();
    let p_commit = Paths::new(&p.home);
    let (id_owned, written) = (id.to_string(), Route::new(port, &exit));
    let committed = tokio::task::spawn_blocking(move || {
        let _guard = write_guard;
        sync.commit(&root, &p_commit, &id_owned, &written)
    }).await.map_err(crate::e)??;
    if !committed {
        return Ok(false);
    }
    // Keep the WSL cage synchronized on every profile switch outside cached protection_checks (#205).
    #[cfg(windows)]
    if !is_off() {
        crate::cage_sync_for_route(app, &profile, &exit).await?;
    }
    Ok(true)
}

#[derive(Serialize)]
pub struct Status {
    installed: bool,
    profile: Option<String>,
    supported: bool,
    /// the person removed the protection: the app does not put it back on its own
    removed: bool,
    /// turned off with the switch: Claude goes nowhere until it is turned on
    off: bool,
}

#[tauri::command]
pub fn claude_route_status(app: tauri::State<'_, crate::App>) -> Status {
    let paths = home_paths().ok().filter(|_| SUPPORTED);
    let installed = paths.as_ref().is_some_and(Paths::installed);
    let cfg = load_config(&app.root);
    Status { installed, profile: cfg.profile, supported: SUPPORTED, removed: cfg.removed,
             off: installed && paths.as_ref().is_some_and(Paths::off) }
}

#[cfg(windows)]
pub(crate) fn is_off() -> bool {
    SUPPORTED && home_paths().ok().is_some_and(|p| p.installed() && p.off())
}

/// Serialize manual and subscription OFF transitions under `ROUTE_WRITE_LOCK` and invalidate in-flight syncs (#211).
fn set_off_locked(p: &Paths, off: bool) -> crate::R<()> {
    let _guard = ROUTE_WRITE_LOCK.blocking_lock();
    SYNC_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    crate::invalidate_protection_checks();
    set_off(p, off)
}

pub(crate) fn subscription_off() -> crate::R<()> {
    if SUPPORTED {
        let p = home_paths()?;
        set_off_locked(&p, true)?;
    }
    Ok(())
}

/// The switch off: one line in `route` (no password, no network). The protection stays, Claude goes nowhere.
fn set_off(p: &Paths, off: bool) -> crate::R<()> {
    let text = read_or_empty(&p.route())?;
    if text.is_empty() {
        return Ok(());
    }
    write_atomic(&p.route(), &route_with_off(&text, off), 0o600)
}

/// The whole protection for profile `id` whose exit was just checked: the home folder, the system level (one
/// password) and the Desktop shortcut. `ask`: the person pressed the button, so a system level they declined before
/// is asked again; the automatic setup at the first start asks once and then respects the answer.
#[cfg(any(target_os = "macos", windows))]
async fn protect(app: &crate::App, id: &str, route: Route, ask: bool, seq: u64) -> crate::R<&'static str> {
    let p = home_paths()?;
    let subscription = !crate::is_admin() || crate::get(app, id)?.proxy.is_none();
    let account = app.account.clone();
    let (root, id) = (app.root.clone(), id.to_string());
    tokio::task::spawn_blocking(move || -> crate::R<&'static str> {
        let mut cfg;
        {
            let _guard = ROUTE_WRITE_LOCK.blocking_lock();
            if SYNC_SEQ.load(std::sync::atomic::Ordering::SeqCst) != seq {
                return Err("Состояние защиты изменилось во время включения. Повтори действие.".into());
            }
            if subscription && account.subscription_blocked() {
                return Err("Нет активной подписки.".into());
            }
            install(&p, &route)?;
            set_off(&p, false)?;
            cfg = load_config(&root);
            cfg.profile = Some(id);
            cfg.pending = false;
            cfg.removed = false;
            save_config(&root, &cfg)?;
        }
        #[cfg(windows)]
        set_user_path(&p, true)?;
        let note = system_step(&mut cfg, ask)?;
        // the Desktop may be refused by macOS (privacy): the protection works without the shortcut
        #[cfg(target_os = "macos")]
        if write_shortcut(&p, !cfg.shortcut).unwrap_or(false) {
            cfg.shortcut = true;
        }
        {
            let _guard = ROUTE_WRITE_LOCK.blocking_lock();
            let mut latest = load_config(&root);
            latest.managed_skipped = cfg.managed_skipped;
            latest.shortcut = cfg.shortcut;
            save_config(&root, &latest)?;
        }
        Ok(note)
    }).await.map_err(crate::e)?
}

/// The protection without the button: the app calls it once a profile works, on the first start (and after an
/// update that brings it). Never runs again after the person removed it.
#[tauri::command]
pub async fn claude_route_enable(app: tauri::State<'_, crate::App>, id: String) -> crate::R<String> {
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (app, id);
        Err("Только на macOS и Windows.".into())
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        if load_config(&app.root).removed {
            return Err("Защиту сняли в настройках: сама она не включается.".into());
        }
        let _work = app.start_work()?;
        let seq = SYNC_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let profile = crate::get(&app, &id)?;
        let (port, exit) = crate::program_exit(&app, &profile).await?;
        protect(&app, &id, Route::new(port, &exit), false, seq).await.map(str::to_string)
    }
}

/// The profile changed (or its exit did): rewrite the route if the protection is on. Never prompts.
#[tauri::command]
pub async fn claude_route_sync(app: tauri::State<'_, crate::App>, id: String) -> crate::R<bool> {
    sync_profile(&app, &id, ProfileSync::switch()).await
}

/// Is the person signed in to Claude Code (asked locally, without network).
#[tauri::command]
pub async fn claude_signed_in() -> Option<bool> {
    // the status command runs with no network on macOS: the port only fills the proxy variables
    crate::claude_cli::diagnostic_status(9).await.2
}

#[tauri::command]
pub async fn claude_pick_folder(window: tauri::WebviewWindow) -> crate::R<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel();
    window.dialog().file().set_parent(&window).set_title("Папка для Claude").pick_folder(move |dir| { let _ = tx.send(dir); });
    let Some(dir) = rx.await.map_err(crate::e)? else { return Ok(None) };
    Ok(Some(dir.into_path().map_err(crate::e)?.to_string_lossy().into_owned()))
}

#[derive(Serialize)]
pub struct Power {
    on: bool,
    note: String,
}

/// The switch on the home screen. On: the exit checked, the protection set up (the system level asks for the password
/// when it is missing), Claude Code installed when it is not; each stage is sent as a `claude-power` event with its
/// text. Off: Claude goes nowhere (one line in `route`, no password); the protection stays in place.
#[tauri::command]
pub async fn claude_power(app: tauri::State<'_, crate::App>, window: tauri::WebviewWindow, id: String, on: bool) -> crate::R<Power> {
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (app, window, id, on);
        Err("Только на macOS и Windows.".into())
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        use tauri::Emitter;
        if !on {
            crate::invalidate_protection_checks();
            let p = home_paths()?;
            tokio::task::spawn_blocking(move || set_off_locked(&p, true)).await.map_err(crate::e)??;
            #[cfg(windows)]
            crate::cage_disable(&app).await?;
            crate::invalidate_protection_checks();
            return Ok(Power { on: false, note: "Claude не выходит в сеть, пока не включишь".into() });
        }
        let _work = app.start_work()?;
        let seq = SYNC_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let say = |text: &str| { let _ = window.emit("claude-power", text.to_string()); };
        say("Проверяю прокси…");
        let profile = crate::get(&app, &id)?;
        let (port, exit) = crate::program_exit(&app, &profile).await?;
        say("Ставлю защиту…");
        let note = protect(&app, &id, Route::new(port, &exit), true, seq).await?;
        if cli_missing() {
            say("Ставлю Claude Code официальным установщиком…");
            install_cli(port).await?;
        }
        Ok(Power { on: true, note: note.into() })
    }
}

/// What a place to work is, and so what opening it does:
/// - `Code`: VS Code and its forks, or a strict desktop app without an extension directory.
/// - `Jetbrains`: a JetBrains IDE or Android Studio. Its plugin runs `claude` in the IDE's terminal, where the shell
///   block's guard keeps it on the proxy.
/// - `App`: another IDE (Xcode, Zed, Eclipse…), opened as it is.
/// - `Terminal`: a terminal app; `claude` typed there goes through the guard.
/// - `Agent`: a command line agent (Codex CLI, Gemini CLI, Aider…), started in Terminal with the network only
///   through the relay.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub enum Kind {
    Code,
    Jetbrains,
    App,
    Terminal,
    Agent,
}

/// A place to work found on this Mac.
#[derive(Debug)]
#[cfg(any(target_os = "macos", test))]
struct Tool {
    id: String,
    /// apps: as Finder shows them (the bundle's name without `.app`)
    name: String,
    kind: Kind,
    /// the app bundle, or the agent's executable
    path: PathBuf,
    /// VS Code family: its command line tool, which installs the extension
    cli: Option<PathBuf>,
    /// where its extensions or plugins live
    addons: Option<PathBuf>,
    /// it opens a folder handed to it
    folder: bool,
    /// the short word at the right of its row when Claude Code is not part of it (none: the group says it all)
    tag: &'static str,
    /// what opening it does, in a sentence (the row's tooltip) when Claude Code is not part of it
    sub: &'static str,
}

#[cfg(any(target_os = "macos", test))]
const CLAUDE_EXTENSION: &str = "anthropic.claude-code";
#[cfg(any(target_os = "macos", test))]
const AS_IS: &str = "Откроется как есть";
#[cfg(any(target_os = "macos", test))]
const IN_TERMINAL: &str = "Откроется в Терминале, сеть через прокси";
#[cfg(any(target_os = "macos", test))]
const CLAUDE_HERE: &str = "claude здесь идёт через прокси";
#[cfg(any(target_os = "macos", test))]
const STRICT_PROXY: &str = "Запускается через прокси профиля";

#[cfg(any(target_os = "macos", test))]
impl Tool {
    /// Claude Code is in this editor already: the extension's folder, or a plugin named after Claude.
    fn has_claude(&self) -> bool {
        let prefix = format!("{CLAUDE_EXTENSION}-");
        self.addons.as_ref().is_some_and(|dir| std::fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            match self.kind {
                Kind::Code => name.starts_with(&prefix) && e.path().is_dir(),
                _ => name.contains("claude"),
            }
        })))
    }

    fn is_strict_desktop(&self) -> bool {
        self.kind == Kind::Code && (self.addons.is_none() || crate::apps::is_antigravity(&self.id))
    }

    fn sub(&self) -> &'static str {
        if self.is_strict_desktop() {
            return if self.sub.is_empty() { STRICT_PROXY } else { self.sub };
        }
        match (self.kind, self.has_claude()) {
            (Kind::Code, true) => "Расширение Claude Code",
            (Kind::Code, false) => "Поставлю расширение Claude Code",
            (Kind::Jetbrains, true) => "Плагин Claude Code",
            (Kind::Jetbrains, false) => "Нужен плагин Claude Code",
            _ => self.sub,
        }
    }

    /// The short word at the right of its row, and whether it warns.
    fn tag(&self) -> (&'static str, bool) {
        if self.is_strict_desktop() {
            return ("", false);
        }
        match (self.kind, self.has_claude()) {
            (Kind::Code | Kind::Jetbrains, true) => ("Claude Code", false),
            (Kind::Code, false) => ("поставлю Claude Code", false),
            (Kind::Jetbrains, false) => ("нужен плагин", true),
            _ => (self.tag, !self.tag.is_empty()),
        }
    }
}

/// Other apps people code in, by their Finder name (`exact`: the whole name, else its start). Claude Code has no
/// extension in them.
#[cfg(any(target_os = "macos", test))]
struct Known {
    stem: &'static str,
    exact: bool,
    kind: Kind,
    folder: bool,
    tag: &'static str,
    sub: &'static str,
}

#[cfg(any(target_os = "macos", test))]
const KNOWN: &[Known] = &[
    // Xcode's own Claude sign-in goes past the proxy, so the hosts block shuts it
    Known { stem: "xcode", exact: false, kind: Kind::App, folder: true, tag: "Claude закрыт",
        sub: "Встроенный Claude закрыт: он мимо прокси" },
    Known { stem: "zed", exact: false, kind: Kind::App, folder: true, tag: "", sub: "claude в его терминале идёт через прокси" },
    Known { stem: "visual studio", exact: true, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "eclipse", exact: false, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "apache netbeans", exact: false, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "netbeans", exact: false, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "matlab", exact: false, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "rstudio", exact: false, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "sublime text", exact: false, kind: Kind::App, folder: true, tag: "", sub: AS_IS },
    Known { stem: "nova", exact: true, kind: Kind::App, folder: true, tag: "", sub: AS_IS },
    Known { stem: "goose", exact: true, kind: Kind::App, folder: false, tag: "", sub: AS_IS },
    Known { stem: "warp", exact: false, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
    Known { stem: "iterm", exact: false, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
    Known { stem: "ghostty", exact: true, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
    Known { stem: "wezterm", exact: true, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
    Known { stem: "kitty", exact: true, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
    Known { stem: "alacritty", exact: true, kind: Kind::Terminal, folder: false, tag: "", sub: CLAUDE_HERE },
];

/// Command line agents. `hint`: a word the real file's path must hold where the command name alone is shared with
/// another tool (AWS has a `copilot` too).
#[cfg(any(target_os = "macos", test))]
struct AgentDef {
    bin: &'static str,
    name: &'static str,
    hint: Option<&'static str>,
}

#[cfg(any(target_os = "macos", test))]
const AGENTS: &[AgentDef] = &[
    AgentDef { bin: "codex", name: "Codex CLI", hint: None },
    AgentDef { bin: "agy", name: "Antigravity CLI", hint: None },
    AgentDef { bin: "gemini", name: "Gemini CLI", hint: Some("gemini") },
    AgentDef { bin: "junie", name: "Junie CLI", hint: None },
    AgentDef { bin: "aider", name: "Aider", hint: None },
    AgentDef { bin: "opencode", name: "OpenCode", hint: None },
    AgentDef { bin: "hermes", name: "Hermes Agent", hint: None },
    AgentDef { bin: "crush", name: "Crush", hint: None },
    AgentDef { bin: "plandex", name: "Plandex", hint: None },
    AgentDef { bin: "openclaw", name: "OpenClaw", hint: None },
    AgentDef { bin: "droid", name: "Factory Droid", hint: None },
    AgentDef { bin: "amp", name: "Amp", hint: None },
    AgentDef { bin: "cursor-agent", name: "Cursor CLI", hint: None },
    AgentDef { bin: "qwen", name: "Qwen Code", hint: Some("qwen") },
    AgentDef { bin: "copilot", name: "GitHub Copilot CLI", hint: Some("github") },
];

/// A folder name from an app's own file is used only when it is one plain name (no path, no `..`).
#[cfg(any(target_os = "macos", test))]
fn plain_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "._- ".contains(c))
}

/// `.vscode-insiders` → `vscode-insiders`, `IntelliJIdea2025.2` → `intellijidea2025-2`: an id that is also a file name.
#[cfg(any(target_os = "macos", test))]
fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

#[cfg(any(target_os = "macos", test))]
fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

#[cfg(any(target_os = "macos", test))]
fn finder_name(bundle: &Path) -> String {
    bundle.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// VS Code or a fork: `Contents/Resources/app/product.json` names its command (`applicationName`) and its folder in
/// the home folder (`dataFolderName`; the extensions are in `<it>/extensions`).
#[cfg(any(target_os = "macos", test))]
fn code_app(bundle: &Path, home: &Path) -> Option<Tool> {
    let app = bundle.join("Contents/Resources/app");
    let product = read_json(&app.join("product.json"))?;
    let command = product["applicationName"].as_str().filter(|s| plain_name(s))?;
    let data = product["dataFolderName"].as_str().filter(|s| plain_name(s))?;
    let cli = app.join("bin").join(command);
    Some(Tool {
        id: format!("code-{}", slug(data)),
        name: finder_name(bundle),
        kind: Kind::Code,
        path: bundle.to_path_buf(),
        cli: cli.is_file().then_some(cli),
        addons: Some(home.join(data).join("extensions")),
        folder: true,
        tag: "",
        sub: "",
    })
}

/// A JetBrains IDE or Android Studio: `Contents/product-info.json` names its folder; the plugins are in
/// `~/Library/Application Support/{JetBrains|Google}/<it>/plugins`. Gateway (a remote client) is not an editor here.
#[cfg(any(target_os = "macos", test))]
fn jetbrains_app(bundle: &Path, home: &Path) -> Option<Tool> {
    let info = read_json(&bundle.join("Contents/product-info.json"))?;
    let data = info["dataDirectoryName"].as_str().filter(|s| plain_name(s))?;
    let code = info["productCode"].as_str().unwrap_or_default();
    if code == "GW" {
        return None;
    }
    let vendor = if code == "AI" { "Google" } else { "JetBrains" };
    Some(Tool {
        id: format!("jb-{}", slug(data)),
        name: finder_name(bundle),
        kind: Kind::Jetbrains,
        path: bundle.to_path_buf(),
        cli: None,
        addons: Some(home.join("Library/Application Support").join(vendor).join(data).join("plugins")),
        folder: true,
        tag: "",
        sub: "",
    })
}

/// One of the other IDEs or terminals, by its Finder name.
#[cfg(any(target_os = "macos", test))]
fn known_app(bundle: &Path) -> Option<Tool> {
    let name = finder_name(bundle);
    let lower = name.to_lowercase();
    // «Xcode-beta», «MATLAB_R2025a», «Zed Preview»: the start, then not a letter («Zedge» is another app)
    let known = KNOWN.iter().find(|k| if k.exact { lower == k.stem } else {
        lower.strip_prefix(k.stem).is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphabetic()))
    })?;
    let prefix = if known.kind == Kind::Terminal { "term" } else { "app" };
    Some(Tool {
        id: format!("{prefix}-{}", slug(&name)),
        name,
        kind: known.kind,
        path: bundle.to_path_buf(),
        cli: None,
        addons: None,
        folder: known.folder,
        tag: known.tag,
        sub: known.sub,
    })
}

#[cfg(any(target_os = "macos", test))]
fn is_hidden_or_backup(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name.starts_with('.') || name.ends_with(".old") || name.starts_with("antidex-bak-")
}

#[cfg(any(target_os = "macos", test))]
fn is_app(path: &Path) -> bool {
    !is_hidden_or_backup(path)
        && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"))
        && path.is_dir()
}

/// The apps in these folders and one level of folders inside them (JetBrains Toolbox, a «Dev» folder).
/// Hidden staging directories (e.g. `.antidex-app-new-*`) and backup folders are never scanned.
#[cfg(any(target_os = "macos", test))]
fn app_bundles(roots: &[PathBuf]) -> Vec<PathBuf> {
    let sorted = |dir: &Path| -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir).map(|e| e.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        paths.sort();
        paths
    };
    let mut out = Vec::new();
    for root in roots {
        for path in sorted(root) {
            if is_hidden_or_backup(&path) {
                continue;
            }
            if is_app(&path) {
                out.push(path);
            } else if path.is_dir() {
                out.extend(sorted(&path).into_iter().filter(|p| is_app(p)));
            }
        }
    }
    out
}

/// True for a real Electron desktop bundle on macOS (Antigravity 2.0, Claude Desktop), not a thin shell/AppleScript
/// wrapper or one of Antidex's own Dock launchers.
#[cfg(any(target_os = "macos", test))]
fn is_electron_desktop_bundle(bundle: &Path) -> bool {
    let resources = bundle.join("Contents/Resources");
    if resources.join("app.asar").is_file()
        || resources.join("app/dist/main.js").is_file()
        || bundle.join("Contents/Frameworks/Electron Framework.framework").is_dir()
    {
        return true;
    }
    std::fs::read_dir(resources.join("bin")).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.file_name().to_string_lossy().starts_with("language_server") && e.path().is_file()
        })
    })
}

/// Electron desktop AI apps without VS Code's `product.json` (Antigravity 2.0, Claude Desktop).
/// They run through `gui_apps::strict_launch` (sandbox + proxy env/flags + Antigravity eligibility patch).
#[cfg(any(target_os = "macos", test))]
fn desktop_electron_app(bundle: &Path) -> Option<Tool> {
    let name = finder_name(bundle);
    let lower = name.to_lowercase();
    if lower.contains("(antidex)") || !is_electron_desktop_bundle(bundle) {
        return None;
    }
    let id = if lower == "antigravity"
        || lower.strip_prefix("antigravity").is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphabetic()))
    {
        "code-antigravity"
    } else if lower == "claude" {
        "code-claude"
    } else if lower == "codex" || lower.starts_with("codex ") {
        "code-codex"
    } else if lower == "opencode" {
        "code-opencode"
    } else if lower == "openclaw" {
        "code-openclaw"
    } else {
        return None;
    };
    Some(Tool {
        id: id.to_string(),
        name,
        kind: Kind::Code,
        path: bundle.to_path_buf(),
        cli: None,
        addons: None,
        folder: false,
        tag: "",
        sub: STRICT_PROXY,
    })
}

/// Keep stable card ids across bundle variants. Kind::Code without add-ons selects the
/// strict launcher (including its running-instance check and restart prompt) in both
/// claude_open and the Programs UI. Telegram instead needs its own SOCKS confirmation.
#[cfg(any(target_os = "macos", test))]
fn proxy_desktop_app(bundle: &Path) -> Option<Tool> {
    let name = finder_name(bundle);
    let lower = name.to_lowercase();
    if lower.contains("(antidex)") {
        return None;
    }
    let named = |stem: &str| lower.strip_prefix(stem).is_some_and(|s| s.is_empty() || s.starts_with(' '));
    let (id, kind, sub) = if named("telegram") || named("telegramdesktop") || named("telegramlite") {
        ("app-telegram", Kind::App, "Подтверди подключение SOCKS5-прокси профиля в Telegram")
    } else if named("chatgpt") {
        let id = if is_electron_desktop_bundle(bundle) { "code-chatgpt" } else { "app-chatgpt" };
        (id, Kind::Code, STRICT_PROXY)
    } else if named("cockpit tools") || named("cockpit-tools") || named("cockpittools") {
        ("app-cockpit", Kind::Code, "Менеджер аккаунтов Gemini и ChatGPT через прокси профиля")
    } else {
        return None;
    };
    Some(Tool {
        id: id.into(),
        name,
        kind,
        path: bundle.to_path_buf(),
        cli: None,
        addons: None,
        folder: false,
        tag: "",
        sub,
    })
}

pub(crate) fn telegram_socks_url(port: u16) -> String {
    format!("tg://socks?server=127.0.0.1&port={port}")
}

/// Every app to work in: any VS Code fork, Electron AI desktop app (Antigravity 2.0, Claude Desktop, ChatGPT),
/// JetBrains IDE, Telegram, native ChatGPT, Cockpit Tools, and the other IDEs and terminals by name.
/// The first copy wins (/Applications before ~/Applications); sorted by name.
#[cfg(any(target_os = "macos", test))]
fn find_apps(home: &Path, roots: &[PathBuf]) -> Vec<Tool> {
    let mut found: Vec<Tool> = Vec::new();
    for bundle in app_bundles(roots) {
        if finder_name(&bundle).to_lowercase().contains("(antidex)") {
            continue; // Never launch our Dock wrapper recursively, even if it carries product metadata.
        }
        let tool = proxy_desktop_app(&bundle)
            .or_else(|| code_app(&bundle, home))
            .or_else(|| desktop_electron_app(&bundle))
            .or_else(|| jetbrains_app(&bundle, home))
            .or_else(|| known_app(&bundle));
        if let Some(tool) = tool.filter(|t| !found.iter().any(|f| f.id == t.id)) {
            found.push(tool);
        }
    }
    found.sort_by_key(|t| t.name.to_lowercase());
    found
}

/// Where command line agents get installed: the user's own bins (Google Antigravity CLI, npm, bun, cargo, go, volta,
/// pnpm, nvm's Node versions, newest first) and Homebrew's.
#[cfg(any(target_os = "macos", test))]
fn agent_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        ".antidex/tools/bin", ".antidex/tools/node/bin",
        ".gemini/bin", ".gemini/antigravity-cli/bin",
        ".hermes/bin", ".hermes/hermes-agent/.hermes/bin",
        ".local/bin", ".npm-global/bin", ".bun/bin", ".cargo/bin", "go/bin", ".volta/bin", "Library/pnpm", ".opencode/bin",
    ]
        .iter().map(|dir| home.join(dir)).collect();
    if let Ok(versions) = std::fs::read_dir(home.join(".nvm/versions/node")) {
        let mut bins: Vec<PathBuf> = versions.flatten().map(|v| v.path().join("bin")).collect();
        bins.sort();
        dirs.extend(bins.into_iter().rev());
    }
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    dirs
}

#[cfg(any(target_os = "macos", test))]
fn is_exe(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// The command line agents installed in these folders.
#[cfg(any(target_os = "macos", test))]
fn find_agents(dirs: &[PathBuf]) -> Vec<Tool> {
    AGENTS.iter().filter_map(|agent| {
        let path = dirs.iter().map(|dir| dir.join(agent.bin)).find(|p| is_exe(p))?;
        if let Some(hint) = agent.hint {
            let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !real.to_string_lossy().to_lowercase().contains(hint) {
                return None;
            }
        }
        Some(Tool {
            id: format!("agent-{}", agent.bin),
            name: agent.name.to_string(),
            kind: Kind::Agent,
            path,
            cli: None,
            addons: None,
            folder: true,
            tag: "",
            sub: IN_TERMINAL,
        })
    }).collect()
}

#[cfg(target_os = "macos")]
fn find_tools(home: &Path) -> Vec<Tool> {
    let mut tools = find_apps(home, &[PathBuf::from("/Applications"), home.join("Applications")]);
    tools.extend(find_agents(&agent_dirs(home)));
    tools
}

/// Include the same alternate bundle names and CLI locations that the Programs list can launch.
#[cfg(target_os = "macos")]
pub(crate) fn antigravity_locations(home: &Path) -> Vec<PathBuf> {
    find_tools(home).into_iter()
        .filter(|t| t.id.starts_with("code-antigravity") || t.id == "agent-agy")
        .map(|t| t.path)
        .collect()
}

/// Ids of all tools currently discovered on this Mac (used by `install_catalog` to hide already-installed items).
#[cfg(target_os = "macos")]
pub(crate) fn installed_tool_ids(home: &Path) -> Vec<String> {
    find_tools(home).into_iter().map(|t| t.id).collect()
}

#[derive(Serialize)]
pub struct Env {
    id: String,
    name: String,
    kind: Kind,
    /// the short word at the right of the row (empty: none) and whether it warns
    tag: &'static str,
    warn: bool,
    /// whether Claude Code is in it, or what opening it does: the row's tooltip
    sub: &'static str,
    /// the app's own icon as a data URL (none: the page draws a letter)
    icon: Option<String>,
    /// true for desktop apps whose row always runs `gui_strict_launch`
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    strict_only: bool,
}

/// The places to work on this Mac, with their icons. Asked again when the window comes back, so an app installed
/// meanwhile shows up.
#[tauri::command]
pub async fn claude_envs(app: tauri::State<'_, crate::App>) -> crate::R<Vec<Env>> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        Ok(Vec::new())
    }
    #[cfg(target_os = "macos")]
    {
        let home = crate::claude_cli::home_dir().filter(|h| h.is_absolute()).ok_or("не нашёл домашнюю папку")?;
        let cache = app.root.join("ide-icons");
        tokio::task::spawn_blocking(move || {
            find_tools(&home).into_iter().map(|t| Env {
                icon: if t.kind == Kind::Agent { None } else { app_icon(&t.path, &cache, &t.id) },
                sub: t.sub(),
                tag: t.tag().0,
                warn: t.tag().1,
                strict_only: t.is_strict_desktop(),
                id: t.id,
                name: t.name,
                kind: t.kind,
            }).collect()
        }).await.map_err(crate::e)
    }
}

/// The app's icon as a PNG data URL: its `.icns` (Info.plist → CFBundleIconFile) through `sips`, kept in the cache
/// until the app is updated.
#[cfg(target_os = "macos")]
fn app_icon(app: &Path, cache: &Path, id: &str) -> Option<String> {
    use base64::Engine;
    let plist = app.join("Contents/Info.plist");
    let png = cache.join(format!("{id}.png"));
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let fresh = matches!((modified(&png), modified(&plist)), (Some(made), Some(app)) if made >= app);
    if !fresh {
        let out = std::process::Command::new("/usr/bin/plutil")
            .args(["-extract", "CFBundleIconFile", "raw", "-o", "-"]).arg(&plist).output().ok()?;
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || name.is_empty() || name.contains('/') {
            return None;
        }
        let icns = app.join("Contents/Resources").join(if name.ends_with(".icns") { name } else { format!("{name}.icns") });
        std::fs::create_dir_all(cache).ok()?;
        let made = std::process::Command::new("/usr/bin/sips").args(["-s", "format", "png", "-Z", "96"]).arg(&icns)
            .arg("--out").arg(&png).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().ok()?;
        if !made.success() {
            return None;
        }
    }
    let bytes = std::fs::read(&png).ok()?;
    Some(format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes)))
}

/// Opens Claude where the person works: `terminal` (Claude Code in Terminal, strict, installed first when missing) or
/// an editor (the Claude Code extension installed first when missing, the folder opened in it). Only with the
/// protection on: that is what keeps Claude on the proxy in there.
#[tauri::command]
pub async fn claude_open(handle: tauri::AppHandle, app: tauri::State<'_, crate::App>, id: String, env: String, folder: Option<String>) -> crate::R<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (handle, app, id, env, folder);
        Err("Только на macOS.".into())
    }
    #[cfg(target_os = "macos")]
    {
        let p = home_paths()?;
        let folder = folder.map(PathBuf::from).filter(|dir| dir.is_absolute() && dir.is_dir());
        let signed_in = || async { crate::claude_cli::diagnostic_status(9).await.2 == Some(true) };
        if env == "terminal" {
            if !p.installed() || p.off() {
                return Err("Сначала включи кнопкой: без неё Claude не выходит в сеть.".into());
            }
            let _work = app.start_work()?;
            let profile = crate::get(&app, &id)?;
            let (port, exit) = crate::verified_exit_for_app(&app, &profile, "claude-cli", "claude", None)
                .await
                .map_err(crate::e)?;
            if crate::macos::cli_command("claude").is_none() {
                install_cli(port).await?;
            }
            let cli = crate::macos::cli_command("claude").ok_or("установщик закончил, но claude не появился. Поставь его с code.claude.com")?;
            let root = app.root.clone();
            tokio::task::spawn_blocking(move || crate::macos::open_claude_terminal(&root, cli, port, &exit, folder.as_deref(), &id))
                .await.map_err(crate::e)??;
            return Ok(if signed_in().await { "Claude открыт в Терминале" } else { "Claude открыт в Терминале. Вход откроется в браузере Antidex" }.into());
        }
        let home = p.home.clone();
        let tool = find_tools(&home).into_iter().find(|t| t.id == env).ok_or("Этого больше нет на Маке")?;
        // Strict desktop apps (Antigravity, Claude Desktop…) and CLI agents run inside their own per-process
        // relay_only sandbox — they work immediately once a profile proxy is ready, without requiring the Claude Code toggle.
        if tool.is_strict_desktop() {
            let outcome = crate::gui_apps::strict_launch(&handle, &app, &id, &tool.id, false).await.map_err(|err| crate::launch_error_text(&err))?;
            return if outcome.needs_restart {
                Err(outcome.message)
            } else {
                Ok(outcome.message)
            };
        }
        if tool.id == "app-telegram" {
            let _work = app.start_work()?;
            let profile = crate::get(&app, &id)?;
            let (port, _exit) = crate::verified_exit_for_app(&app, &profile, "telegram", &tool.name, Some(&tool.path)).await
                .map_err(|issue| crate::launch_error_text(&crate::LaunchError::network(issue, &id, "Запуск остановлен.")))?;
            let url = telegram_socks_url(port);
            // Target this bundle, never the default tg:// handler. A successful handoff
            // only displays Telegram's confirmation, it does not prove a proxy connection.
            let mut open = tokio::process::Command::new("/usr/bin/open");
            open.arg("-a").arg(&tool.path).arg(url).kill_on_drop(true);
            let status = tokio::time::timeout(std::time::Duration::from_secs(10), open.status())
                .await.map_err(|_| "Telegram не ответил на запрос настройки прокси.")?
                .map_err(|_| "Не удалось открыть Telegram.")?;
            if !status.success() {
                return Err(format!("Не удалось открыть настройки прокси в {}.", tool.name));
            }
            return Ok(format!(
                "В окне {} нажми «Включить». До подтверждения Telegram может работать без прокси.",
                tool.name
            ));
        }
        if tool.kind != Kind::Agent && (!p.installed() || p.off()) {
            return Err("Сначала включи кнопкой: без неё Claude не выходит в сеть.".into());
        }
        let mut note = String::new();
        match tool.kind {
            // CLI agents share Claude's sandbox, proxy and sign-in link helpers.
            Kind::Agent => {
                let _work = app.start_work()?;
                let profile = crate::get(&app, &id)?;
                let is_ag = crate::apps::is_antigravity(&tool.id);
                let mut progress = crate::ag_progress::Launch::begin(&handle, is_ag, false);
                let (port, exit) = crate::verified_exit_for_app(&app, &profile, &tool.id, &tool.name, Some(&tool.path))
                    .await
                    .map_err(crate::e)?;
                crate::apps::antigravity_exit(&tool.id, &exit)?;
                let mut patch = None;
                if is_ag {
                    progress.checking();
                    let bin = tool.path.clone();
                    let summary = tokio::task::spawn_blocking(move || crate::ag_patch::patch_cli(&bin))
                        .await
                        .map_err(|e| format!("не удалось запатчить {}: {e}", tool.name))?;
                    patch = Some(summary);
                }
                progress.starting(patch.as_ref());
                let mut cmd = std::process::Command::new(&tool.path);
                let mut path: Vec<PathBuf> = tool.path.parent().map(Path::to_path_buf).into_iter().collect();
                path.extend(agent_dirs(&home));
                path.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from));
                cmd.env("PATH", std::env::join_paths(path).map_err(crate::e)?);
                let banner = format!("Antidex: {}, сеть только через прокси.", tool.name);
                let root = app.root.clone();
                tokio::task::spawn_blocking(move || crate::macos::open_in_terminal(&root, cmd, port, &exit, folder.as_deref(), &id, &banner))
                    .await.map_err(crate::e)??;
                let patch_note = progress.finish(patch);
                return Ok(match patch_note {
                    Some(note) => format!("{} открыт в Терминале, сеть только через прокси. Обход: {note}.", tool.name),
                    None => format!("{} открыт в Терминале, сеть только через прокси.", tool.name),
                });
            }
            Kind::Code if !tool.has_claude() => {
                let installed = match &tool.cli {
                    Some(cli) => {
                        // Verify the profile exit and run VS Code's extension installer inside relay_only sandbox (#257).
                        let _work = app.start_work()?;
                        let profile = crate::get(&app, &id)?;
                        let (port, _) = crate::program_exit(&app, &profile).await?;
                        let mut cmd = tokio::process::Command::from(vscode_extension_command(cli, port));
                        cmd.stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .kill_on_drop(true);
                        tokio::time::timeout(std::time::Duration::from_secs(180), cmd.status()).await
                            .is_ok_and(|status| status.is_ok_and(|s| s.success()))
                    }
                    None => false,
                };
                if !installed {
                    note = format!(" Расширение Claude Code поставь в {} сам: Extensions → Claude Code.", tool.name);
                }
            }
            // the plugin runs `claude` in the IDE's terminal and has no copy of its own: it is installed through the proxy
            Kind::Jetbrains => {
                if crate::macos::cli_command("claude").is_none() {
                    let _work = app.start_work()?;
                    let profile = crate::get(&app, &id)?;
                    let (port, _) = crate::program_exit(&app, &profile).await?;
                    install_cli(port).await?;
                }
                if !tool.has_claude() {
                    note = format!(" Поставь в {} плагин Claude Code: Settings → Plugins → Marketplace, потом перезапусти.", tool.name);
                }
            }
            Kind::Code | Kind::App | Kind::Terminal => {}
        }
        let mut open = std::process::Command::new("/usr/bin/open");
        open.arg("-a").arg(&tool.path);
        if let Some(dir) = folder.as_ref().filter(|_| tool.folder) {
            open.arg(dir);
        }
        let out = tokio::task::spawn_blocking(move || open.output()).await.map_err(crate::e)?.map_err(crate::e)?;
        if !out.status.success() {
            return Err(format!("{} не открылся: {}", tool.name, String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(match tool.kind {
            Kind::Code | Kind::Jetbrains => {
                if !signed_in().await {
                    note.push_str(if tool.kind == Kind::Code {
                        // the extension signs in through the system browser, and Safari is closed for Claude
                        " Войди в Claude один раз через «Терминал»: вход из редактора открывает Safari, а он для Claude закрыт."
                    } else {
                        " Вход откроется в браузере Antidex."
                    });
                }
                format!("{} открыт, Claude в нём идёт через прокси.{note}", tool.name)
            }
            Kind::Terminal => format!("{} открыт: набери claude, он пойдёт через прокси.", tool.name),
            _ => format!("{} открыт.", tool.name),
        })
    }
}

#[cfg(target_os = "macos")]
fn vscode_extension_command(cli: &Path, port: u16) -> std::process::Command {
    let mut cmd = std::process::Command::new(cli);
    cmd.args(["--install-extension", CLAUDE_EXTENSION]).env_remove("VSCODE_IPC_HOOK_CLI");
    crate::apps::relay_proxy_env(&mut cmd, port);
    crate::macos::relay_only(cmd, port)
}

/// Snapshot of a system target before elevation so concurrent external edits are never clobbered (#351).
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExpectedTarget {
    Missing,
    Sha256(String),
}

fn sha256_upper(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02X}")).collect()
}

fn snapshot_target(path: &Path) -> crate::R<(String, ExpectedTarget)> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let hash = sha256_upper(&bytes);
            let text = String::from_utf8(bytes).map_err(crate::e)?;
            Ok((text, ExpectedTarget::Sha256(hash)))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), ExpectedTarget::Missing)),
        Err(err) => Err(crate::e(err)),
    }
}

/// The system level: the hook in the managed settings (no project can switch it off) and Claude's names blocked in
/// `/etc/hosts` (a Claude started past Antidex finds no server). One administrator prompt for both; asked once by the
/// automatic setup, again on the button, and always while the old hand-made setup sits in the managed file.
#[cfg(any(target_os = "macos", windows))]
fn system_step(cfg: &mut Config, ask: bool) -> crate::R<&'static str> {
    const DONE: &str = "Claude выходит в сеть только через Antidex: в терминале, редакторе и браузере";
    let skipped: &str = if cfg!(windows) { "claude ходит только через прокси · защита всего компьютера пропущена" }
        else { "claude ходит только через прокси · защита всего Mac пропущена" };
    let (managed, managed_orig) = snapshot_target(Path::new(MANAGED))?;
    let (hosts, hosts_orig) = snapshot_target(Path::new(HOSTS))?;
    let old = managed_has_old(&managed);
    let wanted_managed = merge_managed(&managed, true)?;
    let wanted_hosts = merge_hosts(&hosts, true);
    let changes: Vec<(&str, ExpectedTarget, String)> = [
        (MANAGED, managed, managed_orig, wanted_managed),
        (HOSTS, hosts, hosts_orig, wanted_hosts),
    ]
        .into_iter()
        .filter(|(_, now, _, wanted)| now != wanted)
        .map(|(path, _, orig, wanted)| (path, orig, wanted))
        .collect();
    if changes.is_empty() {
        cfg.managed_skipped = false;
        return Ok(DONE);
    }
    if cfg.managed_skipped && !ask && !old {
        return Ok(skipped);
    }
    match write_system(&changes, "Antidex закрепит защиту Claude для всего Mac: без прокси Claude не выйдет в сеть, даже если его запустить случайно.") {
        Ok(true) => {
            cfg.managed_skipped = false;
            Ok(DONE)
        }
        Ok(false) if old => Err("Старая ручная настройка Claude держит прежний прокси. Без пароля Mac её не убрать: нажми «Пуск» ещё раз и введи пароль.".into()),
        Ok(false) => {
            cfg.managed_skipped = true;
            Ok(skipped)
        }
        Err(err) => Err(err),
    }
}

/// Build the macOS elevated shell command with a pre-write CAS verification pass over every target (#351).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn macos_write_system_script(copies: &[(&Path, &str, &ExpectedTarget)], flush_dns: bool) -> crate::R<String> {
    let word = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"));
    let mut shell = String::from("set -e");
    // Pass 1: verify every target still matches its pre-prompt snapshot before modifying any file.
    for (_, target, expected) in copies {
        let dst = word(Path::new(target));
        match expected {
            ExpectedTarget::Missing => {
                shell.push_str(&format!(
                    "; if [ -e {dst} ]; then echo 'системный файл изменился во время подтверждения прав' >&2; exit 2; fi"
                ));
            }
            ExpectedTarget::Sha256(hash) => {
                let lower = hash.to_ascii_lowercase();
                shell.push_str(&format!(
                    "; if [ ! -f {dst} ] || [ \"$(/usr/bin/shasum -a 256 {dst} | /usr/bin/awk '{{print $1}}')\" != '{lower}' ]; then echo 'системный файл изменился во время подтверждения прав' >&2; exit 2; fi"
                ));
            }
        }
    }
    // Pass 2: atomically install every staged file only after all checks succeeded.
    for (tmp, target, _) in copies {
        let dir = Path::new(target).parent().ok_or("нет папки")?;
        shell.push_str(&format!(
            "; /usr/bin/install -d -m 755 {}; /usr/bin/install -S -m 644 {} {}",
            word(dir), word(tmp), word(Path::new(target))
        ));
    }
    if flush_dns {
        shell.push_str("; /usr/bin/dscacheutil -flushcache || true; /usr/bin/killall -HUP mDNSResponder || true");
    }
    Ok(shell)
}

/// Writes system files (the managed settings, `/etc/hosts`) through one macOS administrator prompt, verifying
/// every target against its pre-prompt snapshot before writing any file, then flushes the name cache. Ok(false) = cancelled.
#[cfg(target_os = "macos")]
fn write_system(files: &[(&str, ExpectedTarget, String)], why: &str) -> crate::R<bool> {
    use std::io::Write;
    let mut temps = Vec::new();
    for (target, expected, text) in files {
        let mut tmp = tempfile::NamedTempFile::new().map_err(crate::e)?;
        tmp.write_all(text.as_bytes()).map_err(crate::e)?;
        tmp.flush().map_err(crate::e)?;
        temps.push((tmp, *target, expected));
    }
    let copies: Vec<(&Path, &str, &ExpectedTarget)> = temps.iter().map(|(tmp, target, expected)| (tmp.path(), *target, *expected)).collect();
    let shell = macos_write_system_script(&copies, files.iter().any(|(target, _, _)| *target == HOSTS))?;
    let script = "on run argv\ndo shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges\nend run";
    let out = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(script).arg(&shell).arg(why)
        .output().map_err(crate::e)?;
    drop(temps);
    if out.status.success() {
        return Ok(true);
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("-128") {
        return Ok(false);
    }
    Err(format!("macOS не дал записать системные настройки: {}", err.trim()))
}

#[cfg(target_os = "macos")]
fn cli_missing() -> bool {
    crate::macos::cli_command("claude").is_none()
}

#[cfg(windows)]
fn cli_missing() -> bool {
    crate::claude_cli::find_claude().is_none()
}

/// Claude Code's own installer (`claude.ai/install.ps1`), through the relay: this process's own web client is pointed
/// at it, and the proxy variables carry the same for what the installer starts.
#[cfg(windows)]
async fn install_cli(port: u16) -> crate::R<()> {
    use std::os::windows::process::CommandExt;
    let proxy = format!("http://127.0.0.1:{port}");
    let script = format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; \
         [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
         [Net.WebRequest]::DefaultWebProxy=New-Object Net.WebProxy('{proxy}'); \
         $env:HTTP_PROXY='{proxy}'; $env:HTTPS_PROXY='{proxy}'; $env:NO_PROXY='localhost,127.0.0.1,::1'; \
         Invoke-RestMethod https://claude.ai/install.ps1 | Invoke-Expression");
    let mut cmd = std::process::Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script]).creation_flags(0x0800_0000);
    let mut cmd = tokio::process::Command::from(cmd);
    cmd.stdin(std::process::Stdio::null()).kill_on_drop(true);
    let out = tokio::time::timeout(std::time::Duration::from_secs(600), cmd.output()).await
        .map_err(|_| "установщик Claude Code не уложился в 10 минут".to_string())?.map_err(crate::e)?;
    if out.status.success() && !cli_missing() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("без подробностей");
    Err(format!("установщик Claude Code не сработал: {last}"))
}

/// Claude Code's own installer (`claude.ai/install.sh`), through the relay and inside the same sandbox.
#[cfg(target_os = "macos")]
async fn install_cli(port: u16) -> crate::R<()> {
    let mut cmd = std::process::Command::new("/bin/bash");
    cmd.args(["-c", "set -o pipefail; /usr/bin/curl -fsSL https://claude.ai/install.sh | /bin/bash"]);
    crate::apps::relay_proxy_env(&mut cmd, port);
    if let Some(home) = crate::claude_cli::home_dir().filter(|h| h.is_absolute()) {
        cmd.current_dir(home);
    }
    let mut cmd = tokio::process::Command::from(crate::macos::relay_only(cmd, port));
    cmd.stdin(std::process::Stdio::null()).kill_on_drop(true);
    let out = tokio::time::timeout(std::time::Duration::from_secs(600), cmd.output()).await
        .map_err(|_| "установщик Claude Code не уложился в 10 минут".to_string())?.map_err(crate::e)?;
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("без подробностей");
    Err(format!("установщик Claude Code не сработал: {last}"))
}

/// Windows: the user's PATH with our `bin` first (`install`) or without it. The other entries stay as they are.
#[cfg(windows)]
pub fn set_user_path(p: &Paths, install: bool) -> crate::R<()> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", SET_PATH_PS])
        .env("ANTIDEX_BIN", p.bin()).env("ANTIDEX_INSTALL", if install { "1" } else { "0" })
        .creation_flags(0x0800_0000).output().map_err(crate::e)?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("не удалось поправить PATH: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// Registry key under HKCU holding `Path`: `Environment`, another one in tests.
#[cfg(windows)]
const SET_PATH_PS: &str = r#"$ErrorActionPreference = 'Stop'
$dir = $env:ANTIDEX_BIN.TrimEnd('\')
$sub = if ($env:ANTIDEX_ENV_KEY) { $env:ANTIDEX_ENV_KEY } else { 'Environment' }
$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub)
$old = [string]$k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$parts = @($old -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $dir) })
if ($env:ANTIDEX_INSTALL -eq '1') { $parts = @($dir) + $parts }
$new = $parts -join ';'
if ($new -ne $old) {
  $k.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
  if (-not $env:ANTIDEX_ENV_KEY) {   # tells running programs (Explorer, new consoles) to read the environment again
    $t = 'ANTIDEX_REFRESH'
    [Environment]::SetEnvironmentVariable($t, [guid]::NewGuid().ToString(), 'User')
    [Environment]::SetEnvironmentVariable($t, $null, 'User')
  }
}
$k.Close()
"#;

/// Close the staging file before the elevated process reads it to avoid a Windows sharing violation.
/// The `TempPath` still deletes the file when dropped.
#[cfg(windows)]
fn staged(text: &str) -> crate::R<(tempfile::TempPath, String)> {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new().map_err(crate::e)?;
    tmp.write_all(text.as_bytes()).map_err(crate::e)?;
    tmp.flush().map_err(crate::e)?;
    let hash = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
    Ok((tmp.into_temp_path(), hash))
}

/// The elevated script hashes all staged copies AND verifies every target's pre-prompt state
/// BEFORE writing a single byte to any destination (#351). Never reopen staged paths after verification.
/// Failures go to `log` with exit code 2 because the caller cannot read the elevated window's output.
#[cfg(windows)]
fn elevated_copy_script(copies: &[(&Path, &str, &str, &ExpectedTarget)], flush_dns: bool, log: &Path) -> crate::R<String> {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut body = String::from("$staged = @(); ");
    // Pass 1: verify every staged temp file and every destination target before any write.
    for (src, hash, target, expected) in copies {
        let dst = quote(target);
        body.push_str(&format!(
            "$bytes = [IO.File]::ReadAllBytes({src}); $sha = [Security.Cryptography.SHA256]::Create(); \
             try {{ $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }} finally {{ $sha.Dispose() }}; \
             if ($actual -ne '{hash}') {{ throw 'файл изменился до копирования' }}; \
             $staged += ,$bytes; ",
            src = quote(&src.to_string_lossy())));
        match expected {
            ExpectedTarget::Missing => {
                body.push_str(&format!(
                    "if (Test-Path -LiteralPath {dst}) {{ throw 'системный файл изменился во время подтверждения прав' }}; "
                ));
            }
            ExpectedTarget::Sha256(orig_hash) => {
                body.push_str(&format!(
                    "if (-not (Test-Path -LiteralPath {dst} -PathType Leaf)) {{ throw 'системный файл изменился во время подтверждения прав' }}; \
                     $curBytes = [IO.File]::ReadAllBytes({dst}); $curSha = [Security.Cryptography.SHA256]::Create(); \
                     try {{ $curHash = [BitConverter]::ToString($curSha.ComputeHash($curBytes)).Replace('-', '') }} finally {{ $curSha.Dispose() }}; \
                     if ($curHash -ne '{orig_hash}') {{ throw 'системный файл изменился во время подтверждения прав' }}; "
                ));
            }
        }
    }
    // Pass 2: write all verified targets.
    for (idx, (_, _, target, _)) in copies.iter().enumerate() {
        let dir = Path::new(target).parent().ok_or("нет папки")?;
        body.push_str(&format!(
            "New-Item -ItemType Directory -Force -Path {dir} | Out-Null; [IO.File]::WriteAllBytes({dst}, $staged[{idx}]); ",
            dir = quote(&dir.to_string_lossy()), dst = quote(target)));
    }
    if flush_dns {
        // a failed flush (the DNS client service off) must not fail the copies, which the caller checks byte by byte
        body.push_str("ipconfig /flushdns | Out-Null; ");
    }
    body.push_str("exit 0; ");
    Ok(format!(
        "$ErrorActionPreference='Stop'; try {{ {body}}} catch {{ [IO.File]::WriteAllText({log}, $_.Exception.Message); exit 2 }}",
        log = quote(&log.to_string_lossy())))
}

/// A PowerShell script for `-EncodedCommand` (UTF-16LE in base64).
#[cfg(windows)]
fn encoded_command(script: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

/// Writes system files (the managed settings, the hosts file) through one UAC prompt. The elevated command carries
/// everything on its own command line (no script file anyone could swap), checks each temp file against its
/// SHA-256 and each destination against its pre-prompt snapshot before writing (#351). Ok(false) = cancelled.
#[cfg(windows)]
fn write_system(files: &[(&str, ExpectedTarget, String)], _why: &str) -> crate::R<bool> {
    use std::os::windows::process::CommandExt;
    let mut temps = Vec::new();
    for (target, expected, text) in files {
        let (tmp, hash) = staged(text)?;
        temps.push((tmp, hash, *target, expected));
    }
    let log = tempfile::Builder::new().prefix("antidex-elevated-").suffix(".log").tempfile().map_err(crate::e)?.into_temp_path();
    let copies: Vec<(&Path, &str, &str, &ExpectedTarget)> = temps.iter().map(|(tmp, hash, target, expected)| (tmp.as_ref(), hash.as_str(), *target, *expected)).collect();
    let inner = elevated_copy_script(&copies, files.iter().any(|(target, _, _)| *target == HOSTS), &log)?;
    let outer = format!(
        "try {{ $p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
         -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{}'; exit $p.ExitCode }} catch {{ exit 1223 }}",
        encoded_command(&inner));
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &outer]).creation_flags(0x0800_0000)
        .output().map_err(crate::e)?;
    // the elevated script's own words, or the outer PowerShell's
    let reason = std::fs::read_to_string(&log).unwrap_or_default().trim().to_string();
    let reason = if reason.is_empty() { String::from_utf8_lossy(&out.stderr).trim().to_string() } else { reason };
    drop(temps);
    drop(log);
    match out.status.code() {
        Some(0) => {
            // what is there now is what was asked for, or the elevated helper failed quietly
            for (target, _, text) in files {
                if read_or_empty(Path::new(target))?.replace("\r\n", "\n") != text.replace("\r\n", "\n") {
                    return Err("Windows не дал записать системные настройки".into());
                }
            }
            Ok(true)
        }
        Some(1223) => Ok(false),
        _ if reason.is_empty() => Err("Windows не дал записать системные настройки".into()),
        _ => Err(format!("Windows не дал записать системные настройки: {reason}")),
    }
}

// Run on the blocking worker after the admin prompt. A sync must not write
// between restoring the user's settings and recording the removal.
fn remove_home_route(root: &Path, paths: &Paths) -> crate::R<()> {
    let _guard = ROUTE_WRITE_LOCK.blocking_lock();
    uninstall(paths)?;
    save_config(root, &Config { removed: true, ..Config::default() })
}

/// Remove the protection: the home folder at once, the managed hook with the administrator's password.
#[tauri::command]
pub async fn claude_route_remove(app: tauri::State<'_, crate::App>) -> crate::R<String> {
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = app;
        Err("Только на macOS и Windows.".into())
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let root = app.root.clone();
        tokio::task::spawn_blocking(move || {
            // the system level goes first: the hook left behind without its file would only show an error, and the
            // blocked names would keep Claude off the network everywhere
            let (managed, managed_orig) = snapshot_target(Path::new(MANAGED))?;
            let (hosts, hosts_orig) = snapshot_target(Path::new(HOSTS))?;
            let mut changes = Vec::new();
            if managed.contains(GATE_MARK) {
                changes.push((MANAGED, managed_orig, merge_managed(&managed, false)?));
            }
            if hosts.contains(HOSTS_BEGIN) {
                changes.push((HOSTS, hosts_orig, merge_hosts(&hosts, false)));
            }
            if !changes.is_empty() && !write_system(&changes, "Antidex уберёт свою защиту Claude из системных настроек.")? {
                return Err(if cfg!(windows) {
                    "Чтобы снять защиту, подтверди запрос прав администратора Windows. Настройки не изменились."
                } else {
                    "Без пароля Mac защиту не снять: она закреплена в системных настройках. Ничего не поменял."
                }.into());
            }
            let paths = home_paths()?;
            #[cfg(windows)]
            set_user_path(&paths, false)?;
            remove_home_route(&root, &paths)?;
            Ok("Защита снята. Открой новый терминал.".into())
        }).await.map_err(crate::e)?
    }
}

/// Background duty while the protection is on: sign-in links into the Antidex browser, recheck requests from the
/// guard and the hook (a new exit, Antidex just started) answered by checking the profile again.
#[cfg(any(target_os = "macos", windows))]
pub fn watch(handle: tauri::AppHandle) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tauri::{Emitter, Manager};
    let busy = Arc::new(AtomicBool::new(false));
    // a start (an update among them): this version's scripts and shortcut, our shell blocks back at the end. The route
    // and the settings env follow with the first profile check (claude-go.js); the system level changes only with
    // the person's password, so nothing here prompts.
    if let Some(p) = home_paths().ok().filter(Paths::installed) {
        let _ = write_files(&p);
        clean_old(&p);
        #[cfg(target_os = "macos")]
        let _ = write_shortcut(&p, false);
    }
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(700));
        let Ok(p) = home_paths() else { continue };
        let profile = || {
            let app = handle.state::<crate::App>();
            load_config(&app.root).profile.or_else(|| app.list.lock().unwrap().first().map(|x| x.id.clone()))
        };
        // the links come first: a program started through Antidex may need one before the protection is on (gui_apps.rs)
        for link in take_inbox_links(&p) {
            let id = if link.from_cage {
                let app = handle.state::<crate::App>();
                crate::cage_confirmed_profile(&app)
            } else {
                link.profile.or_else(|| profile())
            };
            let handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                let opened = match id {
                    Some(id) => {
                        let app = handle.state::<crate::App>();
                        crate::open_program_url_in_profile(&app, &link.url, Some(id)).await.is_ok()
                    }
                    None => false,
                };
                let _ = handle.emit("claude-go:link", opened);
            });
        }
        if REFUSED.swap(0, Ordering::SeqCst) > 0 {
            let _ = handle.emit("claude-go:link", "refused");
        }
        if !p.installed() {
            continue;
        }
        if p.recheck().exists() && !busy.swap(true, Ordering::SeqCst) {
            let sync = ProfileSync::recheck();
            let (handle, busy, recheck) = (handle.clone(), busy.clone(), p.recheck());
            let (id, blocked) = {
                let app = handle.state::<crate::App>();
                let cfg = load_config(&app.root);
                let id = cfg.profile.or_else(|| app.list.lock().unwrap().first().map(|x| x.id.clone()));
                (id, cfg.pending || p.off())
            };
            let stamp = std::fs::metadata(&recheck).and_then(|m| m.modified()).ok();
            tauri::async_runtime::spawn(async move {
                if !blocked {
                    if let Some(id) = id {
                        let app = handle.state::<crate::App>();
                        if matches!(sync_profile(&app, &id, sync).await, Ok(true)) {
                            let _ = handle.emit("claude-go:synced", ());
                        }
                    }
                }
                // touched again while the sync ran: that request needs a fresh one, the next pass makes it
                if std::fs::metadata(&recheck).and_then(|m| m.modified()).ok() == stamp {
                    let _ = std::fs::remove_file(&recheck);
                }
                busy.store(false, Ordering::SeqCst);
            });
        }
    });
}

// ---------- «Проверка защиты» (checks.rs): what the protection set up, read back from the real files

/// The Claude part of the checks for the exit just seen (`route`): `claude` answers with our guard first, Claude Code's
/// settings lead to the profile's relay with the exit's timezone and language, nothing outranks them, and its names
/// are closed in hosts for a Claude started past Antidex.
pub fn protection_checks(p: &Paths, route: &Route, first_claude: Option<PathBuf>) -> Vec<crate::checks::Check> {
    use crate::checks::Check;
    if !p.installed() {
        return vec![Check::fail("claude_guard", GUARD_TITLE, "Защита Claude ещё не установлена.", "Нажми большую кнопку: защита поставится сама.")];
    }
    if p.off() {
        return vec![Check::skip("claude_guard", GUARD_TITLE, "Выключено кнопкой: Claude сейчас не выходит в сеть вообще.")];
    }
    let settings = std::fs::read_to_string(p.settings()).unwrap_or_default();
    #[cfg(any(target_os = "macos", windows))]
    let (managed, hosts) = (std::fs::read_to_string(MANAGED).ok(), std::fs::read_to_string(HOSTS).unwrap_or_default());
    #[cfg(not(any(target_os = "macos", windows)))]
    let (managed, hosts): (Option<String>, String) = (None, String::new());
    vec![
        guard_check(p, first_claude.as_deref()),
        settings_check(&settings, managed.as_deref(), route),
        locale_check(&settings, route),
        hosts_check(&hosts),
    ]
}

const GUARD_TITLE: &str = "Claude Code запускается через Antidex";

/// The `claude` a new console finds on Windows: the machine's PATH, then the person's (that is how Windows joins them,
/// so a machine folder with its own `claude` comes before our `bin`), with PATHEXT inside each folder.
#[cfg(windows)]
pub fn find_claude() -> Option<PathBuf> {
    use crate::links::reg::{get, Root};
    let machine = get(Root::LocalMachine, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path");
    let user = get(Root::CurrentUser, "Environment", "Path");
    let dirs: Vec<PathBuf> = [machine, user].into_iter().flatten()
        .flat_map(|v| v.split(';').map(|d| d.trim().trim_matches('"').to_string()).filter(|d| !d.is_empty()).collect::<Vec<_>>())
        .map(PathBuf::from).collect();
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let endings: Vec<String> = pathext.split(';').filter(|e| !e.is_empty()).map(str::to_ascii_lowercase).collect();
    first_claude(&dirs, &endings.iter().map(String::as_str).collect::<Vec<_>>(), &|p| p.is_file())
}

/// The `claude` a new Terminal finds on macOS. Terminal opens an interactive login zsh: `.zshenv`, then the system's
/// `path_helper` (which may move system folders ahead), then `.zshrc`, where our block makes `claude` a function that
/// calls the guard. A function or an alias wins over PATH, so those are named first, then the PATH lookup.
#[cfg(target_os = "macos")]
pub fn find_claude() -> Option<PathBuf> {
    let mut cmd = std::process::Command::new("/bin/zsh");
    cmd.args(["-ilc", WHO_ANSWERS]);
    let out = crate::process::output_within(&mut cmd, std::time::Duration::from_secs(10)).ok()?;
    parse_who_answers(&String::from_utf8_lossy(&out.stdout))
}

/// zsh: what `claude` runs in this shell. Our guard's path when our function or alias calls it, `alias:` or
/// `function:` for a foreign one, else the PATH lookup.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const WHO_ANSWERS: &str = r#"if alias claude >/dev/null 2>&1; then case "$(alias claude)" in *.antidex/bin/claude*) echo "$HOME/.antidex/bin/claude" ;; *) echo "alias:claude" ;; esac; elif whence -w claude 2>/dev/null | grep -q function; then case "$(functions claude)" in *.antidex/bin/claude*) echo "$HOME/.antidex/bin/claude" ;; *) echo "function:claude" ;; esac; else whence -p claude; fi"#;

/// The last line `WHO_ANSWERS` printed (an interactive shell may print its own lines before it).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_who_answers(text: &str) -> Option<PathBuf> {
    let last = text.lines().map(str::trim).filter(|l| !l.is_empty()).last()?;
    if last.starts_with('/') {
        Some(PathBuf::from(last))
    } else if last == "alias:claude" {
        Some(PathBuf::from("алиас claude"))
    } else if last == "function:claude" {
        Some(PathBuf::from("функция claude"))
    } else {
        None
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn find_claude() -> Option<PathBuf> {
    None
}

fn guard_check(p: &Paths, first: Option<&Path>) -> crate::checks::Check {
    use crate::checks::Check;
    let fix = "Нажми большую кнопку ещё раз: Antidex поставит себя первым. Потом открой новый терминал.";
    if !p.guard().is_file() {
        return Check::fail("claude_guard", GUARD_TITLE, "Файл охранника пропал.", fix);
    }
    match first {
        Some(found) if found.starts_with(p.bin()) => Check::ok("claude_guard", GUARD_TITLE, "Команда claude в новом терминале — охранник Antidex: без проверенного выхода Claude не стартует."),
        Some(found) => Check::fail("claude_guard", GUARD_TITLE,
            format!("Первой на команду claude отвечает другая копия: {}.", found.file_name().unwrap_or_default().to_string_lossy()), fix),
        None => Check::fail("claude_guard", GUARD_TITLE, "Команда claude в новом терминале не находится.", fix),
    }
}

/// Where a new terminal finds `claude`: the first match along `dirs` with the system's program endings (Windows:
/// PATHEXT order inside each folder, as cmd and PowerShell look it up).
#[cfg(any(windows, test))]
pub fn first_claude(dirs: &[PathBuf], endings: &[&str], exists: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    dirs.iter().flat_map(|dir| endings.iter().map(move |end| dir.join(format!("claude{end}")))).find(|path| exists(path))
}

fn settings_check(settings: &str, managed: Option<&str>, route: &Route) -> crate::checks::Check {
    use crate::checks::Check;
    const TITLE: &str = "Claude Code идёт через ретранслятор";
    let fix = "Нажми большую кнопку ещё раз: настройки перепишутся.";
    let env = parse_object(settings).ok().and_then(|m| m.get("env").cloned()).unwrap_or(Value::Null);
    let proxy = route.proxy();
    for key in ["HTTPS_PROXY", "HTTP_PROXY"] {
        if env.get(key).and_then(Value::as_str) != Some(proxy.as_str()) {
            return Check::fail("claude_settings", TITLE, format!("В настройках Claude Code {key} ведёт не в ретранслятор профиля."), fix);
        }
    }
    if !settings.contains(GATE_MARK) {
        return Check::fail("claude_settings", TITLE, "Нет проверки выхода перед каждым запросом.", fix);
    }
    if let Some(managed) = managed {
        // the system's settings outrank the person's: a proxy there would take Claude past the relay
        let menv = parse_object(managed).ok().and_then(|m| m.get("env").cloned()).unwrap_or(Value::Null);
        if ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"].iter()
            .any(|k| menv.get(k).and_then(Value::as_str).is_some_and(|v| v != proxy)) {
            return Check::fail("claude_settings", TITLE, "Системные настройки Claude направляют его в другой прокси.",
                "Нажми большую кнопку ещё раз и разреши запрос администратора: чужой прокси уберётся.");
        }
    }
    Check::ok("claude_settings", TITLE, "Только через ретранслятор профиля, с проверкой выхода перед каждым запросом.")
}

fn locale_check(settings: &str, route: &Route) -> crate::checks::Check {
    use crate::checks::Check;
    const TITLE: &str = "Часовой пояс и язык Claude — страны выхода";
    let env = parse_object(settings).ok().and_then(|m| m.get("env").cloned()).unwrap_or(Value::Null);
    let get = |k: &str| env.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    if get("TZ") == route.tz && get("LANG") == route.lang {
        Check::ok("claude_locale", TITLE, format!("{} · {}", route.tz, route.lang))
    } else {
        Check::fail("claude_locale", TITLE, format!("У Claude {} · {}, а у выхода {} · {}.", or_none(&get("TZ")), or_none(&get("LANG")), route.tz, route.lang),
            "Нажми большую кнопку ещё раз: Antidex возьмёт пояс и язык нового выхода.")
    }
}

fn or_none(v: &str) -> &str {
    if v.is_empty() { "не задан" } else { v }
}

fn hosts_check(hosts: &str) -> crate::checks::Check {
    use crate::checks::Check;
    const TITLE: &str = "Без Antidex Claude в сеть не выйдет";
    let block = hosts.split_once(HOSTS_BEGIN).and_then(|(_, rest)| rest.split_once(HOSTS_END)).map(|(b, _)| b);
    // each name needs both lines: one for IPv4 and one for IPv6, or the other address family still finds the server
    let has = |b: &str, ip: &str, host: &str| b.lines().any(|l| { let mut w = l.split_whitespace(); w.next() == Some(ip) && w.next() == Some(host) });
    let missing = block.map(|b| BLOCKED_HOSTS.iter().filter(|h| !has(b, "0.0.0.0", h) || !has(b, "::", h)).count());
    match missing {
        Some(0) => Check::ok("hosts", TITLE, "Claude Desktop, сайт в обычном браузере или claude по полному пути не находят серверов Claude."),
        Some(n) => Check::fail("hosts", TITLE, format!("В блоке hosts не хватает {n} имён Claude."), "Нажми большую кнопку ещё раз и разреши запрос администратора."),
        None => Check::fail("hosts", TITLE, "Блока Antidex в hosts нет: Claude мимо Antidex выйдет с твоего адреса.", "Нажми большую кнопку ещё раз и разреши запрос администратора."),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn starting_a_profile_recheck_invalidates_in_flight_protection_checks() {
        let _operation = crate::CAGE_LIFECYCLE.lock().await;
        for start in [ProfileSync::switch, ProfileSync::recheck] {
            let check = Some(crate::next_protection_check());
            assert!(crate::check_current(check).is_ok());
            start();
            assert!(crate::check_current(check).is_err());
        }
    }

    #[tokio::test]
    async fn a_background_recheck_cannot_cancel_or_undo_a_profile_switch() {
        let _operation = crate::CAGE_LIFECYCLE.lock().await;
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let paths = Paths::new(root);
        write_route(&paths, &fake_route()).unwrap();
        save_config(root, &Config { profile: Some("old".into()), ..Config::default() }).unwrap();
        let before = ProfileSync::recheck();
        let switch = ProfileSync::switch();
        let during = ProfileSync::recheck();
        assert!(!before.commit(root, &paths, "old", &route()).unwrap());
        assert_eq!(std::fs::read_to_string(paths.route()).unwrap(), fake_route().text().unwrap());
        let new_route = Route { port: 53999, ..route() };
        assert!(switch.commit(root, &paths, "new", &new_route).unwrap());
        assert!(!during.commit(root, &paths, "old", &route()).unwrap());
        assert_eq!(load_config(root).profile.as_deref(), Some("new"));
        assert_eq!(std::fs::read_to_string(paths.route()).unwrap(), new_route.text().unwrap());
        assert!(ProfileSync::recheck().commit(root, &paths, "new", &route()).unwrap());
    }

    #[tokio::test]
    async fn a_delayed_recheck_cannot_restore_removed_protection() {
        let _operation = crate::CAGE_LIFECYCLE.lock().await;
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let paths = Paths::new(root);
        install(&paths, &route()).unwrap();
        let pending = ProfileSync::recheck();
        let scratch = root.to_owned();
        tokio::task::spawn_blocking(move || remove_home_route(&scratch, &Paths::new(&scratch)))
            .await.unwrap().unwrap();
        let restored = std::fs::read(paths.settings()).unwrap();

        assert!(!pending.commit(root, &paths, "old", &fake_route()).unwrap());
        assert!(!paths.dir.exists());
        assert_eq!(std::fs::read(paths.settings()).unwrap(), restored);
        let cfg = load_config(root);
        assert!(cfg.removed && cfg.profile.is_none());
    }

    #[tokio::test]
    async fn profile_sync_requires_both_an_installed_route_and_active_protection() {
        let _operation = crate::CAGE_LIFECYCLE.lock().await;
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let paths = Paths::new(root);
        for start in [ProfileSync::switch, ProfileSync::recheck] {
            // A missing route alone must stop the write, even without a removal flag.
            save_config(root, &Config::default()).unwrap();
            assert!(!start().commit(root, &paths, "old", &route()).unwrap());
            assert!(!paths.route().exists());
            // A route left behind on disk must not override an explicit removal.
            write_atomic(&paths.route(), "leftover", 0o600).unwrap();
            save_config(root, &Config { removed: true, ..Config::default() }).unwrap();
            assert!(!start().commit(root, &paths, "old", &route()).unwrap());
            assert_eq!(std::fs::read_to_string(paths.route()).unwrap(), "leftover");
            assert!(!paths.settings().exists());
            std::fs::remove_file(paths.route()).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn replacing_the_staged_file_after_hashing_cannot_change_the_written_bytes() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("copy").join("settings.json");
        let text = "\u{feff}проверено\r\n";
        let (tmp, hash) = staged(text).unwrap();
        let log = dir.path().join("failure.log");
        let script = elevated_copy_script(&[(&tmp, &hash, target.to_str().unwrap(), &ExpectedTarget::Missing)], false, &log).unwrap();
        // Simulate replacing the staging file at the directory-creation step.
        let swap = format!("[IO.File]::WriteAllText('{}', 'changed'); New-Item ", tmp.display().to_string().replace('\'', "''"));
        let script = script.replacen("New-Item ", &swap, 1);
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded_command(&script)])
            .creation_flags(0x0800_0000).status().unwrap();
        assert!(status.success(), "{}", std::fs::read_to_string(log).unwrap_or_default());
        assert_eq!(std::fs::read(&tmp).unwrap(), b"changed");
        assert_eq!(std::fs::read(target).unwrap(), text.as_bytes());
    }

    /// The elevated copy, run without elevation into a scratch folder: it must read the staged temp files (closed, not
    /// held open) and copy them, and a refused copy must leave its reason in the log (live VM run, 10.12: an open temp
    /// file made every Windows power-on fail with an empty error).
    #[cfg(windows)]
    #[test]
    fn the_elevated_copy_reads_its_staged_files_and_says_why_it_failed() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ProgramData").join("managed-settings.json");
        let target = target.to_string_lossy().into_owned();
        let text = "{\"hooks\":{}}\n";
        let (tmp, hash) = super::staged(text).unwrap();
        let log = tempfile::NamedTempFile::new().unwrap().into_temp_path();
        let run = |script: &str| std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &super::encoded_command(script)])
            .creation_flags(0x0800_0000).status().unwrap();
        let script = super::elevated_copy_script(&[(tmp.as_ref(), hash.as_str(), target.as_str(), &super::ExpectedTarget::Missing)], false, &log).unwrap();
        assert!(run(&script).success(), "{}", std::fs::read_to_string(&log).unwrap_or_default());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), text);
        // bytes that are not the ones shown are refused, and the reason reaches the caller
        let wrong = "0".repeat(64);
        let (_, existing) = super::snapshot_target(Path::new(&target)).unwrap();
        let script = super::elevated_copy_script(&[(tmp.as_ref(), wrong.as_str(), target.as_str(), &existing)], false, &log).unwrap();
        assert_eq!(run(&script).code(), Some(2));
        assert!(std::fs::read_to_string(&log).unwrap().contains("файл изменился"));
    }

    use super::*;

    fn fake_route() -> Route {
        Route { port: 53111, ip: "203.0.113.9".into(), tz: "Europe/Madrid".into(), lang: "es_ES.UTF-8".into() }
    }

    #[test]
    fn the_first_claude_on_the_path_must_be_the_guard() {
        let ours = PathBuf::from("/h/.antidex/bin");
        let other = PathBuf::from("/usr/local/bin");
        let have = |set: &'static [&'static str]| move |p: &Path| set.iter().any(|s| p == Path::new(s));
        // Windows order: the folder first, then PATHEXT inside it
        let both = have(&["/usr/local/bin/claude.exe", "/h/.antidex/bin/claude.cmd"]);
        let exts = [".com", ".exe", ".bat", ".cmd"];
        assert_eq!(first_claude(&[ours.clone(), other.clone()], &exts, &both), Some(ours.join("claude.cmd")));
        assert_eq!(first_claude(&[other.clone(), ours.clone()], &exts, &both), Some(other.join("claude.exe")),
            "a machine PATH folder before ours wins");
        assert_eq!(first_claude(&[other], &[""], &have(&[])), None);
    }

    #[test]
    fn the_protection_checks_read_back_what_install_wrote() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        let r = fake_route();
        let first = Some(p.bin().join(if cfg!(windows) { "claude.cmd" } else { "claude" }));
        // nothing set up yet
        let none = protection_checks(&p, &r, first.clone());
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].state, crate::checks::State::Fail);
        install(&p, &r).unwrap();
        let settings = std::fs::read_to_string(p.settings()).unwrap();
        assert_eq!(guard_check(&p, first.as_deref()).state, crate::checks::State::Ok);
        assert_eq!(guard_check(&p, Some(Path::new("/usr/local/bin/claude"))).state, crate::checks::State::Fail);
        assert_eq!(settings_check(&settings, None, &r).state, crate::checks::State::Ok, "{settings}");
        assert_eq!(locale_check(&settings, &r).state, crate::checks::State::Ok);
        // another exit: the timezone must follow it
        let moved = Route { tz: "Europe/Berlin".into(), lang: "de_DE.UTF-8".into(), ..r.clone() };
        assert_eq!(locale_check(&settings, &moved).state, crate::checks::State::Fail);
        // another relay port: the settings no longer lead to this profile
        assert_eq!(settings_check(&settings, None, &Route { port: 1, ..r.clone() }).state, crate::checks::State::Fail);
        // the system's settings outrank the person's
        let foreign = r#"{"env":{"HTTPS_PROXY":"http://corp.example:8080"},"hooks":{}}"#;
        let failed = settings_check(&settings, Some(foreign), &r);
        assert_eq!(failed.state, crate::checks::State::Fail);
        assert!(failed.detail.contains("Системные"), "{}", failed.detail);
        assert_eq!(settings_check(&settings, Some(&merge_managed("", true).unwrap()), &r).state, crate::checks::State::Ok);
        // switched off: Claude goes nowhere, nothing to check
        set_off(&p, true).unwrap();
        assert_eq!(protection_checks(&p, &r, first)[0].state, crate::checks::State::Skip);
    }

    /// The machine's PATH as Windows joins it for a new console: read (only read) from the real registry, with the
    /// `%SystemRoot%`-style names expanded, so the guard check compares real folders.
    #[cfg(windows)]
    #[test]
    fn the_windows_path_is_read_expanded_from_the_registry() {
        use crate::links::reg::{get, Root};
        let machine = get(Root::LocalMachine, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path").unwrap();
        assert!(!machine.contains('%'), "expanded: {machine}");
        assert!(machine.to_ascii_lowercase().contains(r"c:\windows\system32"), "{machine}");
        let _ = find_claude(); // never panics, whatever this PC has
    }

    #[test]
    fn a_new_terminal_s_answer_is_read_from_its_last_line() {
        assert_eq!(parse_who_answers("Welcome to oh-my-zsh\n/Users/a/.antidex/bin/claude\n"), Some(PathBuf::from("/Users/a/.antidex/bin/claude")));
        assert_eq!(parse_who_answers("/opt/homebrew/bin/claude\n"), Some(PathBuf::from("/opt/homebrew/bin/claude")));
        assert_eq!(parse_who_answers("alias:claude\n").unwrap().file_name().unwrap(), "алиас claude");
        assert_eq!(parse_who_answers("function:claude\n").unwrap().file_name().unwrap(), "функция claude");
        assert_eq!(parse_who_answers("claude not found\n"), None);
        assert_eq!(parse_who_answers(""), None);
        // our block's function calls the guard: the script names the guard for it
        assert!(WHO_ANSWERS.contains("*.antidex/bin/claude*"));
        #[cfg(not(windows))]
        assert!(RC_FULL.contains(".antidex/bin/claude"));
    }

    #[test]
    fn the_hosts_check_wants_every_name_inside_our_block() {
        let full = merge_hosts("127.0.0.1 localhost\n", true);
        assert_eq!(hosts_check(&full).state, crate::checks::State::Ok, "{full}");
        assert_eq!(hosts_check("127.0.0.1 localhost\n").state, crate::checks::State::Fail);
        let short = full.replacen("api.anthropic.com", "api.example.com", 1);
        assert!(hosts_check(&short).detail.contains("не хватает 1"), "{}", hosts_check(&short).detail);
        let no_v6 = full.replace(":: claude.ai\n", "");
        assert_eq!(hosts_check(&no_v6).state, crate::checks::State::Fail, "IPv6 must be closed too");
        // the names outside our block do not count
        let outside = format!("0.0.0.0 claude.ai\n{HOSTS_BEGIN}\n{HOSTS_END}\n");
        assert_eq!(hosts_check(&outside).state, crate::checks::State::Fail);
    }

    fn route() -> Route {
        Route { port: 53123, ip: "203.0.113.7".into(), tz: "Europe/Madrid".into(), lang: "es_ES.UTF-8".into() }
    }

    #[test]
    fn route_text_is_plain_words_only() {
        let text = route().text().unwrap();
        assert!(text.contains("ANTIDEX_PORT=53123\n") && text.contains(&format!("ANTIDEX_IP={}\n", exit_hash("203.0.113.7"))));
        assert!(!text.contains("203.0.113"), "the proxy's address is not written: {text}");
        assert_eq!(exit_hash("1.2.3.4").len(), 64);
        assert!(text.contains("ANTIDEX_TZ=Europe/Madrid\n") && text.contains("ANTIDEX_LANG=es_ES.UTF-8\n"));
        for bad in ["1.2.3.4;rm -rf ~", "$(id)", "a b", ""] {
            assert!(Route { ip: bad.into(), ..route() }.text().is_err(), "{bad}");
            assert!(Route { tz: bad.into(), ..route() }.text().is_err(), "{bad}");
        }
        assert!(Route { port: 0, ..route() }.text().is_err());
    }

    #[test]
    fn route_follows_the_exit_country() {
        let geo = crate::geo::Geo { ip: "1.2.3.4".into(), country: "ES".into(), city: String::new(), timezone: "Europe/Madrid".into(), lat: None, lon: None };
        let r = Route::new(4000, &geo);
        assert_eq!((r.lang.as_str(), r.proxy().as_str()), ("es_ES.UTF-8", "http://127.0.0.1:4000"));
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_block_replaces_the_old_guard_and_stays_last() {
        let rc = format!("export A=1\n{OLD_BEGIN}\nexport PATH=\"$HOME/.claude-ua/bin:$PATH\"\n{OLD_END}\nalias ll='ls -l'");
        let once = put_block(&rc, RC_FULL);
        assert!(!once.contains("claude-ua"), "{once}");
        assert!(once.starts_with("export A=1\nalias ll='ls -l'\n"));
        assert!(once.ends_with(&format!("{BEGIN}\n{RC_FULL}\n{END}\n")));
        assert_eq!(put_block(&once, RC_FULL), once, "a second install changes nothing");
        assert_eq!(strip_blocks(&once), "export A=1\nalias ll='ls -l'\n");
        assert_eq!(put_block("", RC_PATH), format!("{BEGIN}\n{RC_PATH}\n{END}\n"));
    }

    #[test]
    fn settings_keep_the_persons_keys_and_replace_the_old_proxy() {
        let old = r#"{"model":"opus","env":{"HTTPS_PROXY":"http://user:secret@203.0.113.7:10000","FOO":"1",
            "BROWSER":"/Users/a/.claude-ua/bin/print-url"},
            "hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"\"/Users/a/.claude-ua/ip-gate.sh\""}]},
            {"hooks":[{"type":"command","command":"echo mine"}]}]}}"#;
        let out = merge_settings(old, Path::new("/Users/a/.antidex/bin/open-url"), &route()).unwrap();
        assert!(!out.contains("secret") && !out.contains("claude-ua"), "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["model"], "opus");
        assert_eq!(v["env"]["FOO"], "1");
        assert_eq!(v["env"]["HTTPS_PROXY"], "http://127.0.0.1:53123");
        assert_eq!(v["env"]["TZ"], "Europe/Madrid");
        assert_eq!(v["env"]["BROWSER"], "/Users/a/.antidex/bin/open-url");
        let groups = v["hooks"]["UserPromptSubmit"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "the person's hook stays, ours added once");
        assert_eq!(merge_settings(&out, Path::new("/Users/a/.antidex/bin/open-url"), &route()).unwrap(), out);

        let back: Value = serde_json::from_str(&unmerge_settings(&out, &previous_env(old)).unwrap()).unwrap();
        assert_eq!(back, json!({"model": "opus", "env": {"FOO": "1"}, "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo mine"}]}]}}));
        assert!(merge_settings("[1]", Path::new("/x"), &route()).is_err(), "a broken file is left alone");
        assert!(merge_settings("", Path::new("/x"), &route()).is_ok());
    }

    #[test]
    fn managed_gets_the_hook_only_and_loses_the_old_proxy() {
        let old = r#"{"permissions":{"deny":["Read(./.env)"]},"env":{"HTTPS_PROXY":"http://u:p@203.0.113.7:10000","TZ":"Europe/Madrid",
            "BROWSER":"/Users/a/.claude-ua/bin/print-url"},"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"\"/Users/a/.claude-ua/ip-gate.sh\""}]}]}}"#;
        assert!(managed_has_old(old));
        let out = merge_managed(old, true).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v.get("env").is_none(), "{out}");
        assert_eq!(v["permissions"]["deny"][0], "Read(./.env)");
        assert_eq!(v["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"], gate_command());
        assert!(!managed_has_old(&out));
        assert_eq!(merge_managed(&out, true).unwrap(), out, "nothing to ask the second time");
        let removed: Value = serde_json::from_str(&merge_managed(&out, false).unwrap()).unwrap();
        assert_eq!(removed, json!({"permissions": {"deny": ["Read(./.env)"]}}));
        // someone else's proxy in a managed file without the old setup is not ours to drop
        let foreign: Value = serde_json::from_str(&merge_managed(r#"{"env":{"HTTPS_PROXY":"http://corp:8080"}}"#, true).unwrap()).unwrap();
        assert_eq!(foreign["env"]["HTTPS_PROXY"], "http://corp:8080");
    }

    #[test]
    fn install_and_uninstall_in_a_scratch_home() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        std::fs::write(home.path().join(".zshrc"), "export A=1\n").unwrap();
        std::fs::write(home.path().join(".profile"), "export B=2\n").unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(p.settings(), r#"{"model":"opus","env":{"TZ":"Asia/Yerevan"}}"#).unwrap();
        install(&p, &route()).unwrap();
        assert!(p.installed() && p.guard().is_file() && p.gate().is_file() && p.open_url().is_file());
        if cfg!(not(windows)) {
        let zshrc = std::fs::read_to_string(home.path().join(".zshrc")).unwrap();
        assert!(zshrc.starts_with("export A=1\n") && zshrc.contains(".antidex/bin/claude"));
        let bash = std::fs::read_to_string(home.path().join(".bash_profile")).unwrap();
        assert!(bash.starts_with("[ -f \"$HOME/.profile\" ]"), "a new .bash_profile keeps ~/.profile: {bash}");
        }
        assert!(std::fs::read_to_string(p.settings().with_extension("json.before-antidex")).unwrap().contains("opus"));

        // a profile switch rewrites the route and the env, nothing else
        let next = Route { port: 53999, ip: "5.6.7.8".into(), tz: "Europe/Warsaw".into(), lang: "pl_PL.UTF-8".into() };
        write_route(&p, &next).unwrap();
        assert!(std::fs::read_to_string(p.route()).unwrap().contains(&format!("ANTIDEX_IP={}", exit_hash("5.6.7.8"))));
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p.settings()).unwrap()).unwrap();
        assert_eq!(v["env"]["HTTPS_PROXY"], "http://127.0.0.1:53999");
        assert_eq!(v["env"]["TZ"], "Europe/Warsaw");

        std::fs::create_dir_all(p.inbox()).unwrap();
        std::fs::write(p.inbox().join("1.url"), "https://claude.ai/oauth/authorize?x=1\n").unwrap();
        std::fs::write(p.inbox().join("2.url"), "https://evil.example/\n").unwrap();
        std::fs::write(p.inbox().join("3.url"), "https://accounts.google.com/o/oauth2/v2/auth?x=1\nprofile-9\n").unwrap();
        // a program started through Antidex named its profile: any of its web links opens there, not only a sign-in
        std::fs::write(p.inbox().join("4.url"), "https://docs.example/start\nprofile-9\n").unwrap();
        std::fs::write(p.inbox().join("5.url"), "file:///etc/passwd\nprofile-9\n").unwrap();
        let mut taken = take_links(&p);
        taken.sort();
        assert_eq!(taken, vec![("https://accounts.google.com/o/oauth2/v2/auth?x=1".to_string(), Some("profile-9".to_string())),
                               ("https://claude.ai/oauth/authorize?x=1".to_string(), None),
                               ("https://docs.example/start".to_string(), Some("profile-9".to_string()))]);
        assert!(take_links(&p).is_empty(), "each link is taken once");
        let log = std::fs::read_to_string(p.dir.join("links.log")).unwrap();
        assert!(log.contains("inbox refused evil.example") && log.contains("inbox opened accounts.google.com"), "{log}");
        assert!(!log.contains("oauth2"), "the log keeps the host only: {log}");

        uninstall(&p).unwrap();
        assert!(!p.installed() && !home.path().join(".antidex").exists());
        if cfg!(not(windows)) { assert_eq!(std::fs::read_to_string(home.path().join(".zshrc")).unwrap(), "export A=1\n"); }
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p.settings()).unwrap()).unwrap();
        assert_eq!(v, json!({"model": "opus", "env": {"TZ": "Asia/Yerevan"}}), "the person's own timezone comes back");
    }

    /// Windows: every script written parses as PowerShell (a typo here would only show on the person's PC).
    #[cfg(windows)]
    #[test]
    fn the_windows_scripts_parse_as_powershell() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        install(&p, &route()).unwrap();
        for (path, _) in script_set(&p).iter().filter(|(path, _)| path.extension().is_some_and(|e| e == "ps1")) {
            let out = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:PS_FILE,[ref]$null,[ref]$e); if ($e) { $e | ForEach-Object { $_.ErrorId + ' ' + $_.Message + ' @' + $_.Extent.StartLineNumber }; exit 1 }"])
                .env("PS_FILE", path).output().unwrap();
            assert!(out.status.success(), "{}: {}", path.display(), String::from_utf8_lossy(&out.stdout));
        }
    }

    /// Windows end to end: the real scripts against a fake relay that answers with a fixed exit IP.
    #[cfg(windows)]
    #[test]
    fn the_windows_guard_and_gate_follow_the_relay() {
        use std::io::{Read, Write};
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = relay.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in relay.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                if String::from_utf8_lossy(&buf[..n]).contains("/slow") {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n");
                    std::thread::sleep(std::time::Duration::from_secs(8));
                    let _ = stream.write_all(b"9.9.9.9");
                    continue;
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n9.9.9.9");
            }
        });
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        install(&p, &Route { port, ip: "9.9.9.9".into(), tz: "Europe/Madrid".into(), lang: "es_ES.UTF-8".into() }).unwrap();
        let fake = home.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        std::fs::write(fake.join("claude.cmd"), "@echo CLAUDE proxy=%HTTPS_PROXY% tz=%TZ% args=%*\r\n").unwrap();
        let sys = std::env::var("SystemRoot").unwrap();
        let path = format!(r"{};{}\System32;{};{}\System32\WindowsPowerShell\v1.0", p.bin().display(), sys, fake.display(), sys);
        let run = |args: &[&str], extra: &[(&str, &str)]| {
            let mut cmd = std::process::Command::new(format!(r"{sys}\System32\WindowsPowerShell\v1.0\powershell.exe"));
            cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).args(args)
                .env("USERPROFILE", home.path()).env("PATH", &path).env("ANTIDEX_PROBE_URL", "http://probe.invalid/")
                .env_remove("HTTPS_PROXY").env_remove("https_proxy");
            for (k, v) in extra {
                cmd.env(k, v);
            }
            let out = cmd.output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
        };
        let guard = p.dir.join("claude-guard.ps1");
        let guard = guard.to_str().unwrap();
        // verified exit: the real claude runs with the relay as its proxy and the profile's timezone
        let (code, out, err) = run(&[guard, "--hello"], &[("ANTIDEX_RECHECK_WAIT", "0")]);
        assert_eq!(code, Some(0), "{out} {err}");
        assert!(out.contains(&format!("proxy=http://127.0.0.1:{port}")) && out.contains("tz=Europe/Madrid") && out.contains("--hello"), "{out}");
        // the exit differs from the verified one: nothing starts
        std::fs::write(p.route(), format!("ANTIDEX_PORT={port}\nANTIDEX_IP={}\nANTIDEX_TZ=Europe/Madrid\nANTIDEX_LANG=es_ES.UTF-8\n", exit_hash("1.2.3.4"))).unwrap();
        let (code, out, err) = run(&[guard], &[("ANTIDEX_RECHECK_WAIT", "0")]);
        assert_eq!(code, Some(1), "{out}");
        assert!(!out.contains("CLAUDE"), "{out}");
        assert!(!err.contains("9.9.9.9") && !err.contains("1.2.3.4"), "no address in the message: {err}");
        // switched off
        std::fs::write(p.route(), format!("ANTIDEX_PORT={port}\nANTIDEX_IP={}\nANTIDEX_OFF=1\n", exit_hash("9.9.9.9"))).unwrap();
        let (code, out, _) = run(&[guard], &[("ANTIDEX_RECHECK_WAIT", "0")]);
        assert_eq!(code, Some(1), "{out}");
        assert!(!out.contains("CLAUDE"), "{out}");
        // the hook: right proxy passes, none or a foreign one is dropped with exit 2
        std::fs::write(p.route(), format!("ANTIDEX_PORT={port}\nANTIDEX_IP={}\n", exit_hash("9.9.9.9"))).unwrap();
        let gate = p.gate();
        let gate = gate.to_str().unwrap();
        let proxy = format!("http://127.0.0.1:{port}");
        assert_eq!(run(&[gate], &[("HTTPS_PROXY", &proxy)]).0, Some(0));
        assert_eq!(run(&[gate], &[("HTTPS_PROXY", "http://127.0.0.1:1"), ("ANTIDEX_RECHECK_WAIT", "0")]).0, Some(2));
        assert_eq!(run(&[gate], &[("ANTIDEX_RECHECK_WAIT", "0")]).0, Some(2));

        // Scale down the hook budget. Neither an unanswered recheck nor a late valid
        // body may keep Claude waiting for its own timeout.
        std::fs::write(gate, bom(gate_ps_with_budget(1500))).unwrap();
        for proxy in ["http://127.0.0.1:1", &proxy] {
            let start = std::time::Instant::now();
            let (code, _, err) = run(&[gate], &[("HTTPS_PROXY", proxy), ("ANTIDEX_RECHECK_WAIT", "20"),
                ("ANTIDEX_PROBE_URL", "http://probe.invalid/slow")]);
            assert_eq!(code, Some(2), "{err}");
            assert!(start.elapsed().as_secs() < 6, "gate exceeded its deadline: {err}");
        }
    }

    /// Windows: our `bin` goes first in the user's PATH and out again, the other entries untouched (a scratch key, not
    /// the real `Environment`).
    #[cfg(windows)]
    #[test]
    fn the_user_path_gets_our_bin_first_and_loses_it_again() {
        let key = format!(r"Software\AntidexTest{}", std::process::id());
        let read = || {
            let out = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", r"[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($env:K).GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)"])
                .env("K", &key).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let seed = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", r"New-Item -Path ('HKCU:\' + $env:K) -Force | Out-Null; Set-ItemProperty -LiteralPath ('HKCU:\' + $env:K) -Name Path -Value 'C:\a;%USERPROFILE%\b'"])
            .env("K", &key).output().unwrap();
        assert!(seed.status.success());
        std::env::set_var("ANTIDEX_ENV_KEY", &key);
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        set_user_path(&p, true).unwrap();
        set_user_path(&p, true).unwrap();
        let bin = p.bin().display().to_string();
        assert_eq!(read(), format!(r"{bin};C:\a;%USERPROFILE%\b"), "ours first once, %VAR% entries kept as they are");
        set_user_path(&p, false).unwrap();
        assert_eq!(read(), r"C:\a;%USERPROFILE%\b");
        std::env::remove_var("ANTIDEX_ENV_KEY");
        let _ = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", r"Remove-Item -LiteralPath ('HKCU:\' + $env:K) -Force"]).env("K", &key).output();
    }

    #[test]
    fn the_switch_is_one_line_in_route_and_survives_a_profile_switch() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        install(&p, &route()).unwrap();
        assert!(!p.off());
        set_off(&p, true).unwrap();
        assert!(p.off());
        let text = std::fs::read_to_string(p.route()).unwrap();
        assert_eq!(text.matches(OFF_LINE).count(), 1);
        assert_eq!(route_with_off(&text, true), text, "off twice is still one line");
        // a profile switch rewrites the route and keeps it off
        write_route(&p, &Route { port: 53999, ..route() }).unwrap();
        assert!(p.off() && std::fs::read_to_string(p.route()).unwrap().contains("ANTIDEX_PORT=53999"));
        set_off(&p, false).unwrap();
        assert!(!p.off());
        assert_eq!(std::fs::read_to_string(p.route()).unwrap(), Route { port: 53999, ..route() }.text().unwrap());
        // nothing installed: the switch writes nothing
        let empty = Paths::new(tempfile::tempdir().unwrap().path());
        set_off(&empty, true).unwrap();
        assert!(!empty.installed());
    }

    #[test]
    fn every_app_to_work_in_is_found_by_what_is_inside_it_or_its_name() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let system = h.join("System Applications"); // stands in for /Applications
        let code = |dir: &Path, product: &str, cli: Option<&str>| {
            let app = dir.join("Contents/Resources/app");
            std::fs::create_dir_all(app.join("bin")).unwrap();
            std::fs::write(app.join("product.json"), product).unwrap();
            if let Some(cli) = cli {
                std::fs::write(app.join("bin").join(cli), "").unwrap();
            }
        };
        let jetbrains = |dir: &Path, info: &str| {
            std::fs::create_dir_all(dir.join("Contents")).unwrap();
            std::fs::write(dir.join("Contents/product-info.json"), info).unwrap();
        };
        code(&system.join("Visual Studio Code.app"), r#"{"nameShort":"Code","applicationName":"code","dataFolderName":".vscode"}"#, Some("code"));
        code(&system.join("Cursor.app"), r#"{"applicationName":"cursor","dataFolderName":".cursor"}"#, None);
        // a second copy in ~/Applications: the first one wins
        code(&h.join("Applications/Visual Studio Code.app"), r#"{"applicationName":"code","dataFolderName":".vscode"}"#, Some("code"));
        // JetBrains Toolbox puts the IDEs one folder deeper
        jetbrains(&h.join("Applications/JetBrains Toolbox/PyCharm.app"), r#"{"name":"PyCharm","productCode":"PY","dataDirectoryName":"PyCharm2025.2"}"#);
        jetbrains(&system.join("Android Studio.app"), r#"{"name":"Android Studio","productCode":"AI","dataDirectoryName":"AndroidStudio2025.1"}"#);
        jetbrains(&system.join("JetBrains Gateway.app"), r#"{"productCode":"GW","dataDirectoryName":"JetBrainsGateway2025.2"}"#);
        // the other IDEs and the terminals, by name
        for app in ["Xcode.app", "Zed Preview.app", "MATLAB_R2025a.app", "Visual Studio.app", "Warp.app", "Zedge.app"] {
            std::fs::create_dir_all(system.join(app).join("Contents")).unwrap();
        }
        std::fs::create_dir_all(h.join("Applications/iTerm.app/Contents")).unwrap();
        // not places to work: a plain app, a product.json pointing outside the home folder, a folder that is not an app
        std::fs::create_dir_all(system.join("Safari.app/Contents")).unwrap();
        code(&system.join("Evil.app"), r#"{"applicationName":"x","dataFolderName":"../../etc"}"#, None);
        std::fs::create_dir_all(system.join("Utilities")).unwrap();

        let found = find_apps(h, &[system.clone(), h.join("Applications")]);
        let list: Vec<_> = found.iter().map(|t| (t.id.as_str(), t.name.as_str(), t.kind)).collect();
        assert_eq!(list, [
            ("jb-androidstudio2025-1", "Android Studio", Kind::Jetbrains),
            ("code-cursor", "Cursor", Kind::Code),
            ("term-iterm", "iTerm", Kind::Terminal),
            ("app-matlab-r2025a", "MATLAB_R2025a", Kind::App),
            ("jb-pycharm2025-2", "PyCharm", Kind::Jetbrains),
            ("app-visual-studio", "Visual Studio", Kind::App),
            ("code-vscode", "Visual Studio Code", Kind::Code),
            ("term-warp", "Warp", Kind::Terminal),
            ("app-xcode", "Xcode", Kind::App),
            ("app-zed-preview", "Zed Preview", Kind::App),
        ]);
        let (vscode, pycharm) = (&found[6], &found[4]);
        assert!(vscode.path.starts_with(&system), "the /Applications copy wins");
        assert_eq!(vscode.cli, Some(system.join("Visual Studio Code.app/Contents/Resources/app/bin/code")));
        assert_eq!(found[1].cli, None, "no command line tool: the extension is put in by hand");
        assert_eq!(found[0].addons, Some(h.join("Library/Application Support/Google/AndroidStudio2025.1/plugins")));
        assert_eq!(pycharm.addons, Some(h.join("Library/Application Support/JetBrains/PyCharm2025.2/plugins")));
        assert!(found[8].folder && !found[3].folder, "Xcode opens a folder, MATLAB does not get one");
        assert_eq!(found[3].sub(), AS_IS);
        assert_eq!(found[3].tag(), ("", false), "as it is: nothing to say on its row");
        assert_eq!(found[7].sub(), CLAUDE_HERE);
        assert_eq!(found[8].tag(), ("Claude закрыт", true));

        // Claude Code inside: the extension's folder (not another extension, not a stray file), a plugin named after it
        assert_eq!(vscode.sub(), "Поставлю расширение Claude Code", "no folder yet");
        let ext = h.join(".vscode/extensions");
        std::fs::create_dir_all(ext.join("anthropic.claude-codex-1.0.0")).unwrap();
        std::fs::write(ext.join("anthropic.claude-code-2.1.0"), "").unwrap();
        assert!(!vscode.has_claude(), "another extension or a stray file is not it");
        std::fs::create_dir_all(ext.join("anthropic.claude-code-2.1.0-darwin-arm64")).unwrap();
        assert_eq!(vscode.sub(), "Расширение Claude Code");
        assert_eq!(vscode.tag(), ("Claude Code", false));
        assert_eq!(pycharm.sub(), "Нужен плагин Claude Code");
        assert_eq!(pycharm.tag(), ("нужен плагин", true));
        std::fs::create_dir_all(pycharm.addons.as_ref().unwrap().join("claude-code-jetbrains-plugin")).unwrap();
        assert_eq!(pycharm.sub(), "Плагин Claude Code");
        assert_eq!(slug(".vscode-insiders"), "vscode-insiders");
    }

    #[test]
    fn electron_ai_desktop_apps_without_product_json_are_found_on_macos() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let system = h.join("System Applications");

        // Antigravity 2.0 (Electron Desktop: app.asar, no product.json)
        let ag = system.join("Antigravity.app/Contents/Resources");
        std::fs::create_dir_all(&ag).unwrap();
        std::fs::write(ag.join("app.asar"), b"asar").unwrap();

        // Claude Desktop (Electron: app.asar)
        let claude = system.join("Claude.app/Contents/Resources");
        std::fs::create_dir_all(&claude).unwrap();
        std::fs::write(claude.join("app.asar"), b"asar").unwrap();

        // Thin wrapper (Antigravity Spain.app) and Antidex's own Dock launcher: must NOT be matched
        std::fs::create_dir_all(system.join("Antigravity Spain.app/Contents/MacOS")).unwrap();
        let dock_launcher = h.join("Applications/Antigravity (Antidex).app/Contents/Resources");
        std::fs::create_dir_all(&dock_launcher).unwrap();
        std::fs::write(dock_launcher.join("app.asar"), b"asar").unwrap();

        let found = find_apps(h, &[system, h.join("Applications")]);
        let list: Vec<_> = found.iter().map(|t| (t.id.as_str(), t.name.as_str(), t.kind, t.is_strict_desktop())).collect();
        assert_eq!(list, [
            ("code-antigravity", "Antigravity", Kind::Code, true),
            ("code-claude", "Claude", Kind::Code, true),
        ]);
        assert_eq!(found[0].sub(), STRICT_PROXY);
        assert_eq!(found[0].tag(), ("", false));
        assert_eq!(found[1].sub(), STRICT_PROXY);
        assert_eq!(found[1].tag(), ("", false));

        // Antigravity 2.0 detected via bin/language_server* even without app.asar
        let home2 = tempfile::tempdir().unwrap();
        let ls_dir = home2.path().join("Applications/Antigravity.app/Contents/Resources/bin");
        std::fs::create_dir_all(&ls_dir).unwrap();
        std::fs::write(ls_dir.join("language_server_darwin_arm64"), b"bin").unwrap();
        let found2 = find_apps(home2.path(), &[home2.path().join("Applications")]);
        assert_eq!(found2.len(), 1);
        assert_eq!(found2[0].id, "code-antigravity");
    }

    #[test]
    fn chatgpt_cockpit_and_telegram_use_their_own_launch_paths_on_macos() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let apps = h.join("Applications");

        // Native Swift ChatGPT.app (no Electron framework)
        std::fs::create_dir_all(apps.join("ChatGPT.app/Contents/MacOS")).unwrap();
        std::fs::create_dir_all(apps.join("Cockpit Tools.app/Contents/MacOS")).unwrap();
        // Telegram.app
        std::fs::create_dir_all(apps.join("Telegram.app/Contents/MacOS")).unwrap();
        // Electron Codex.app
        let codex = apps.join("Codex.app/Contents/Resources");
        std::fs::create_dir_all(&codex).unwrap();
        std::fs::write(codex.join("app.asar"), b"asar").unwrap();

        let found = find_apps(h, &[apps]);
        let list: Vec<_> = found.iter().map(|t| (t.id.as_str(), t.name.as_str(), t.kind, t.is_strict_desktop())).collect();
        assert_eq!(list, [
            ("app-chatgpt", "ChatGPT", Kind::Code, true),
            ("app-cockpit", "Cockpit Tools", Kind::Code, true),
            ("code-codex", "Codex", Kind::Code, true),
            ("app-telegram", "Telegram", Kind::App, false),
        ]);
        assert!(found.iter().all(|t| !t.folder && t.tag() == ("", false)));
        assert_eq!(telegram_socks_url(10461), "tg://socks?server=127.0.0.1&port=10461");

        // Electron ChatGPT.app upgrades to strict desktop (`code-chatgpt`)
        let home2 = tempfile::tempdir().unwrap();
        let cg = home2.path().join("Applications/ChatGPT.app/Contents/Resources");
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("app.asar"), b"asar").unwrap();
        let found2 = find_apps(home2.path(), &[home2.path().join("Applications")]);
        assert_eq!(found2.len(), 1);
        assert_eq!(found2[0].id, "code-chatgpt");
        assert!(found2[0].is_strict_desktop());
    }

    #[test]
    fn desktop_aliases_keep_their_ids_and_dock_launchers_never_shadow_them() {
        for name in ["CockpitTools.app", "cockpit-tools.app", "COCKPIT TOOLS Beta.app"] {
            let tool = proxy_desktop_app(Path::new(name)).unwrap();
            assert_eq!(tool.id, "app-cockpit");
            assert!(tool.is_strict_desktop());
        }
        for name in ["Telegram Desktop.app", "Telegram Lite.app", "TelegramDesktop.app"] {
            let tool = proxy_desktop_app(Path::new(name)).unwrap();
            assert_eq!(tool.id, "app-telegram");
            assert!(!tool.is_strict_desktop());
        }
        for name in ["Cockpit.app", "Cockpit Toolshed.app", "Telegrammer.app", "ChatGPTX.app"] {
            assert!(proxy_desktop_app(Path::new(name)).is_none());
        }
        let home = tempfile::tempdir().unwrap();
        let apps = home.path().join("Applications");
        for name in ["Cockpit Tools (Antidex)", "ChatGPT (Antidex)", "Telegram (Antidex)", "CockpitTools"] {
            let app = apps.join(format!("{name}.app/Contents/Resources/app"));
            std::fs::create_dir_all(&app).unwrap();
            std::fs::write(app.join("product.json"), r#"{"applicationName":"test","dataFolderName":".test"}"#).unwrap();
        }
        let found = find_apps(home.path(), &[apps]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "app-cockpit");
        assert!(found[0].is_strict_desktop());
    }

    #[test]
    fn command_line_agents_are_found_where_they_get_installed() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let exe = |path: PathBuf| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            write_atomic(&path, "#!/bin/sh\n", 0o755).unwrap();
        };
        exe(h.join(".npm-global/bin/codex"));
        exe(h.join(".gemini/bin/agy"));
        exe(h.join(".nvm/versions/node/v22.1.0/bin/gemini"));
        // AWS's `copilot`: nothing in its path says GitHub
        exe(h.join(".local/bin/copilot"));
        // a folder named like an agent is not a program
        std::fs::create_dir_all(h.join(".local/bin/opencode")).unwrap();
        let dirs = agent_dirs(h);
        assert!(dirs.contains(&h.join(".gemini/bin")));
        assert!(dirs.contains(&h.join(".gemini/antigravity-cli/bin")));
        assert!(dirs.contains(&h.join(".nvm/versions/node/v22.1.0/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
        let mine: Vec<PathBuf> = dirs.into_iter().filter(|d| d.starts_with(h)).collect();
        let found = find_agents(&mine);
        let list: Vec<_> = found.iter().map(|t| (t.id.as_str(), t.name.as_str(), t.kind)).collect();
        assert_eq!(list, [
            ("agent-codex", "Codex CLI", Kind::Agent),
            ("agent-agy", "Antigravity CLI", Kind::Agent),
            ("agent-gemini", "Gemini CLI", Kind::Agent),
        ]);
        assert_eq!(found[0].path, h.join(".npm-global/bin/codex"));
        assert_eq!(found[1].path, h.join(".gemini/bin/agy"));
        assert_eq!(found[2].sub(), IN_TERMINAL);
    }

    #[test]
    fn hosts_block_goes_at_the_end_once_and_comes_out_clean() {
        let hosts = "##\n# Host Database\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost";
        let on = merge_hosts(hosts, true);
        assert!(on.starts_with(&format!("{hosts}\n{HOSTS_BEGIN}\n")), "{on}");
        assert!(on.ends_with(&format!("{HOSTS_END}\n")));
        for host in ["claude.ai", "api.anthropic.com", "platform.claude.com"] {
            assert!(on.contains(&format!("\n0.0.0.0 {host}\n:: {host}\n")), "{host}");
        }
        assert!(!on.contains("ipify") && !on.contains("googleapis"), "the exit check and the installer's downloads stay reachable");
        assert_eq!(merge_hosts(&on, true), on, "a second setup changes nothing");
        assert_eq!(merge_hosts(&on, false), format!("{hosts}\n"), "removal leaves the person's lines");
        assert_eq!(merge_hosts("", false), "");
        // a line the person added after our block stays where it is
        let later = format!("{on}10.0.0.5 nas.local\n");
        assert_eq!(merge_hosts(&later, false), format!("{hosts}\n10.0.0.5 nas.local\n"));
    }

    #[test]
    fn the_old_setups_scripts_with_the_password_go_and_its_browser_state_stays() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        let old = home.path().join(".claude-ua");
        std::fs::create_dir_all(old.join("bin")).unwrap();
        std::fs::create_dir_all(old.join("browser-policy")).unwrap();
        std::fs::write(old.join("bin/claude"), "#!/bin/bash\n# claude-ua guard\nPROXY=\"http://u:secret@1.2.3.4:10000\"\n").unwrap();
        std::fs::write(old.join("bin/print-url"), "#!/bin/bash\n# claude-ua print-url\n").unwrap();
        std::fs::write(old.join("ip-gate.sh"), "#!/bin/bash\n# claude-ua gate\n").unwrap();
        std::fs::write(old.join("browser-policy/com.google.Chrome.json"), "{}").unwrap();
        install(&p, &route()).unwrap();
        assert!(!old.join("bin").exists() && !old.join("ip-gate.sh").exists(), "the scripts and the password are gone");
        assert!(old.join("browser-policy/com.google.Chrome.json").is_file(), "its uninstaller still finds its state");

        // a file of the same name that is not the old setup's is not touched
        std::fs::create_dir_all(old.join("bin")).unwrap();
        std::fs::write(old.join("bin/claude"), "mine\n").unwrap();
        clean_old(&p);
        assert_eq!(std::fs::read_to_string(old.join("bin/claude")).unwrap(), "mine\n");
    }

    #[test]
    fn the_desktop_shortcut_is_put_once_and_never_over_a_foreign_file() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        assert!(!write_shortcut(&p, true).unwrap(), "no Desktop folder: nothing");
        std::fs::create_dir_all(home.path().join("Desktop")).unwrap();
        assert!(write_shortcut(&p, true).unwrap());
        let text = std::fs::read_to_string(p.shortcut()).unwrap();
        assert!(text.contains("$HOME/.antidex/bin/claude") && !text.contains("PROXY"), "{text}");
        // the person deleted it: the next start does not bring it back
        std::fs::remove_file(p.shortcut()).unwrap();
        assert!(!write_shortcut(&p, false).unwrap() && !p.shortcut().exists());
        // an older copy of ours is refreshed, someone else's file of that name is left alone
        std::fs::write(p.shortcut(), format!("#!/bin/bash\n{SHORTCUT_MARK}\nold\n")).unwrap();
        assert!(write_shortcut(&p, false).unwrap());
        assert_eq!(std::fs::read_to_string(p.shortcut()).unwrap(), SHORTCUT);
        std::fs::write(p.shortcut(), "#!/bin/bash\necho mine\n").unwrap();
        assert!(!write_shortcut(&p, true).unwrap());
        remove_shortcut(&p);
        assert_eq!(std::fs::read_to_string(p.shortcut()).unwrap(), "#!/bin/bash\necho mine\n");
        std::fs::write(p.shortcut(), SHORTCUT).unwrap();
        remove_shortcut(&p);
        assert!(!p.shortcut().exists());
    }

    #[test]
    fn the_hook_has_time_for_antidex_to_start() {
        let v: Value = serde_json::from_str(&merge_managed("", true).unwrap()).unwrap();
        assert_eq!(v["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"], GATE_TIMEOUT);
        // an older install with the short limit is replaced, not doubled
        let old = r#"{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"\"$HOME/.antidex/ip-gate.sh\"","timeout":30}]}]}}"#;
        let v: Value = serde_json::from_str(&merge_managed(old, true).unwrap()).unwrap();
        assert_eq!(v["hooks"]["UserPromptSubmit"].as_array().unwrap().len(), 1);
        assert_eq!(v["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"], GATE_TIMEOUT);
    }

    /// The scripts must at least parse (bash -n) where bash exists.
    #[cfg(unix)]
    #[test]
    fn scripts_parse() {
        for (name, text) in [("guard", GUARD), ("gate", GATE), ("open-url", OPEN_URL), ("shortcut", SHORTCUT)] {
            let out = std::process::Command::new("/bin/bash").args(["-n", "-c", text]).output().unwrap();
            assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    /// The gate against a fake relay: the right exit passes, another exit is refused with exit 2.
    #[cfg(target_os = "macos")]
    #[test]
    fn gate_passes_only_the_verified_exit() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                // answers the CONNECT and then nothing useful: curl fails, the gate sees "no answer"
                let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        install(&p, &Route { port, ..route() }).unwrap();
        // stands in for Antidex: answers every recheck request without changing the route
        let recheck = p.recheck();
        std::thread::spawn(move || loop {
            let _ = std::fs::remove_file(&recheck);
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        let run =|proxy: &str| std::process::Command::new(p.gate()).env("HOME", home.path()).env("HTTPS_PROXY", proxy)
            .output().unwrap();
        // the wrong proxy is refused at once (no network needed)
        let wrong = run("http://127.0.0.1:1");
        assert_eq!(wrong.status.code(), Some(2), "{}", String::from_utf8_lossy(&wrong.stderr));
        // the right port but a dead exit: refused after asking Antidex (nobody answers in the test)
        let dead = run(&format!("http://127.0.0.1:{port}"));
        assert_eq!(dead.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&dead.stderr).contains("не отвечает"));
    }

    /// The link helper drops the link for Antidex and never fails Claude Code.
    #[cfg(target_os = "macos")]
    #[test]
    fn open_url_drops_the_link_for_antidex() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        install(&p, &route()).unwrap();
        let out = std::process::Command::new(p.open_url()).arg("https://claude.ai/oauth/authorize?x=1")
            .env("HOME", home.path()).stdin(std::process::Stdio::null()).output().unwrap();
        assert!(out.status.success());
        assert_eq!(take_links(&p), vec![("https://claude.ai/oauth/authorize?x=1".to_string(), None)]);
        let empty = std::process::Command::new(p.open_url()).env("HOME", home.path()).output().unwrap();
        assert!(empty.status.success());
    }

    /// No answer from the relay: the guard asks Antidex, then refuses to start Claude (exit 1), never runs it.
    #[cfg(target_os = "macos")]
    #[test]
    fn guard_refuses_without_a_verified_exit() {
        let home = tempfile::tempdir().unwrap();
        let p = Paths::new(home.path());
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        install(&p, &Route { port: dead, ..route() }).unwrap();
        // a fake claude that would leave a mark if it ever ran
        let bin = home.path().join("fake");
        std::fs::create_dir_all(&bin).unwrap();
        let mark = home.path().join("ran");
        write_atomic(&bin.join("claude"), &format!("#!/bin/sh
touch '{}'
", mark.display()), 0o755).unwrap();
        let recheck = p.recheck();
        std::thread::spawn(move || loop {
            let _ = std::fs::remove_file(&recheck);
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        let out = std::process::Command::new(p.guard()).env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display())).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!mark.exists(), "claude must not start without the proxy");
    }

    #[tokio::test]
    async fn failed_switch_blocks_old_route_and_recheck_while_keeping_manual_off() {
        let _operation = crate::CAGE_LIFECYCLE.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        std::fs::create_dir_all(&root).unwrap();
        let home = dir.path().join("home");
        let p = Paths::new(&home);
        install(&p, &route()).unwrap();
        save_config(&root, &Config { profile: Some("prof-a".into()), ..Default::default() }).unwrap();

        // Start switch A -> B: route becomes pending and old port/IP disappear (#209).
        let sw = ProfileSync::switch();
        assert!(sw.begin_switch(&root, &p, "prof-b").unwrap());
        let text = std::fs::read_to_string(p.route()).unwrap();
        assert!(text.contains(PENDING_LINE) && !text.contains("ANTIDEX_PORT="), "{text}");
        assert!(load_config(&root).pending);

        // Background recheck for A (or B) must be rejected while switch is pending.
        let rc_a = ProfileSync::recheck();
        assert!(!rc_a.commit(&root, &p, "prof-a", &route()).unwrap());
        let rc_b = ProfileSync::recheck();
        assert!(!rc_b.commit(&root, &p, "prof-b", &route()).unwrap());

        // Turn OFF manually during pending switch; in-flight switch from before OFF must not clobber OFF (#211).
        let home_c = home.clone();
        tokio::task::spawn_blocking(move || set_off_locked(&Paths::new(&home_c), true)).await.unwrap().unwrap();
        assert!(p.off());
        assert!(!sw.commit(&root, &p, "prof-b", &Route { port: 54001, ..route() }).unwrap());
        assert!(p.off());

        // A new retry switch for B succeeds, clears pending, writes B, and preserves manual OFF (#209, #211).
        let sw2 = ProfileSync::switch();
        assert!(sw2.begin_switch(&root, &p, "prof-b").unwrap());
        assert!(p.off());
        assert!(sw2.commit(&root, &p, "prof-b", &Route { port: 54002, ..route() }).unwrap());
        let final_route = std::fs::read_to_string(p.route()).unwrap();
        assert!(final_route.contains("ANTIDEX_PORT=54002") && !final_route.contains(PENDING_LINE) && p.off(), "{final_route}");
        let cfg = load_config(&root);
        assert_eq!(cfg.profile.as_deref(), Some("prof-b"));
        assert!(!cfg.pending);
    }

    #[test]
    fn cage_inbox_links_are_tagged_and_cannot_inject_a_profile() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::new(dir.path());
        std::fs::create_dir_all(p.inbox()).unwrap();
        // Even if the guest writes a profile line, cage-*.url must ignore it and only allow sign-in URLs (#205).
        std::fs::write(p.inbox().join("cage-42.url"), "https://claude.ai/oauth/authorize?x=1\nprof-a\n").unwrap();
        std::fs::write(p.inbox().join("cage-43.url"), "https://evil.example/anything\nprof-a\n").unwrap();
        let taken = take_inbox_links(&p);
        assert_eq!(taken, vec![InboxLink {
            url: "https://claude.ai/oauth/authorize?x=1".into(),
            profile: None,
            from_cage: true,
        }]);
    }

    #[test]
    fn macos_system_script_verifies_all_targets_before_any_install() {
        let tmp1 = Path::new("/tmp/t1");
        let tmp2 = Path::new("/tmp/t2");
        let exp1 = ExpectedTarget::Missing;
        let exp2 = ExpectedTarget::Sha256("AABBCC".into());
        let script = macos_write_system_script(&[
            (tmp1, "/Library/Application Support/ClaudeCode/managed-settings.json", &exp1),
            (tmp2, "/private/etc/hosts", &exp2),
        ], true).unwrap();
        let first_install = script.find("/usr/bin/install").unwrap();
        let missing_check = script.find("[ -e '/Library/Application Support/ClaudeCode/managed-settings.json' ]").unwrap();
        let hash_check = script.find("aabbcc").unwrap();
        assert!(missing_check < first_install && hash_check < first_install, "{script}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_elevated_copy_aborts_all_writes_on_edit_delete_or_creation_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let dst_a = dir.path().join("managed-settings.json");
        let dst_b = dir.path().join("hosts");
        let run_script = |copies: &[(&Path, &str, &str, &ExpectedTarget)]| -> (Option<i32>, String) {
            let log = dir.path().join("elevated.log");
            let _ = std::fs::remove_file(&log);
            let script = elevated_copy_script(copies, false, &log).unwrap();
            let out = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded_command(&script)])
                .output().unwrap();
            let msg = std::fs::read_to_string(&log).unwrap_or_default();
            (out.status.code(), msg)
        };

        // 1. Concurrent edit to second file: NEITHER file may be overwritten (#351).
        std::fs::write(&dst_a, "orig-a").unwrap();
        std::fs::write(&dst_b, "orig-b").unwrap();
        let (_, exp_a) = snapshot_target(&dst_a).unwrap();
        let (_, exp_b) = snapshot_target(&dst_b).unwrap();
        let (tmp_a, hash_a) = staged("new-a").unwrap();
        let (tmp_b, hash_b) = staged("new-b").unwrap();
        std::fs::write(&dst_b, "concurrent-edit-b").unwrap();
        let (code, msg) = run_script(&[
            (tmp_a.as_ref(), &hash_a, dst_a.to_str().unwrap(), &exp_a),
            (tmp_b.as_ref(), &hash_b, dst_b.to_str().unwrap(), &exp_b),
        ]);
        assert_eq!(code, Some(2), "{msg}");
        assert_eq!(std::fs::read_to_string(&dst_a).unwrap(), "orig-a");
        assert_eq!(std::fs::read_to_string(&dst_b).unwrap(), "concurrent-edit-b");

        // 2. Concurrent deletion of existing file: conflict aborts all writes (#351).
        let (_, exp_a2) = snapshot_target(&dst_a).unwrap();
        let (_, exp_b2) = snapshot_target(&dst_b).unwrap();
        std::fs::remove_file(&dst_b).unwrap();
        let (code, _) = run_script(&[
            (tmp_a.as_ref(), &hash_a, dst_a.to_str().unwrap(), &exp_a2),
            (tmp_b.as_ref(), &hash_b, dst_b.to_str().unwrap(), &exp_b2),
        ]);
        assert_eq!(code, Some(2));
        assert_eq!(std::fs::read_to_string(&dst_a).unwrap(), "orig-a");
        assert!(!dst_b.exists());

        // 3. Concurrent creation of previously-missing file: conflict aborts all writes (#351).
        let (_, exp_a3) = snapshot_target(&dst_a).unwrap();
        let (_, exp_b3) = snapshot_target(&dst_b).unwrap();
        assert_eq!(exp_b3, ExpectedTarget::Missing);
        std::fs::write(&dst_b, "created-during-uac").unwrap();
        let (code, _) = run_script(&[
            (tmp_a.as_ref(), &hash_a, dst_a.to_str().unwrap(), &exp_a3),
            (tmp_b.as_ref(), &hash_b, dst_b.to_str().unwrap(), &exp_b3),
        ]);
        assert_eq!(code, Some(2));
        assert_eq!(std::fs::read_to_string(&dst_a).unwrap(), "orig-a");
        assert_eq!(std::fs::read_to_string(&dst_b).unwrap(), "created-during-uac");

        // 4. Unchanged targets succeed cleanly.
        let (_, exp_a4) = snapshot_target(&dst_a).unwrap();
        let (_, exp_b4) = snapshot_target(&dst_b).unwrap();
        let (code, msg) = run_script(&[
            (tmp_a.as_ref(), &hash_a, dst_a.to_str().unwrap(), &exp_a4),
            (tmp_b.as_ref(), &hash_b, dst_b.to_str().unwrap(), &exp_b4),
        ]);
        assert_eq!(code, Some(0), "{msg}");
        assert_eq!(std::fs::read_to_string(&dst_a).unwrap(), "new-a");
        assert_eq!(std::fs::read_to_string(&dst_b).unwrap(), "new-b");
    }

    #[cfg(windows)]
    #[test]
    fn windows_gate_and_guard_recheck_off_and_pending() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::new(dir.path());
        install(&p, &Route { port: 53123, ip: "9.9.9.9".into(), tz: "Europe/Madrid".into(), lang: "es_ES.UTF-8".into() }).unwrap();
        // Pending route blocks both guard and gate immediately (#209).
        std::fs::write(p.route(), route_pending(false)).unwrap();
        let sys = std::env::var("SystemRoot").unwrap();
        let run = |script: &Path| {
            std::process::Command::new(format!(r"{sys}\System32\WindowsPowerShell\v1.0\powershell.exe"))
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).arg(script)
                .env("USERPROFILE", dir.path())
                .env("HTTPS_PROXY", "http://127.0.0.1:53123")
                .env("ANTIDEX_RECHECK_WAIT", "0")
                .output().unwrap().status.code()
        };
        assert_eq!(run(&p.dir.join("claude-guard.ps1")), Some(1));
        assert_eq!(run(&p.gate()), Some(2));
        // OFF during recheck wait blocks gate even if recheck removes the marker (#211).
        std::fs::write(p.route(), format!("ANTIDEX_PORT=1\nANTIDEX_IP={}\n", exit_hash("9.9.9.9"))).unwrap();
        let route_path = p.route();
        let recheck_path = p.recheck();
        let writer = std::thread::spawn(move || {
            for _ in 0..40 {
                if recheck_path.exists() {
                    let _ = std::fs::write(&route_path, format!("ANTIDEX_PORT=53123\nANTIDEX_IP={}\nANTIDEX_OFF=1\n", exit_hash("9.9.9.9")));
                    let _ = std::fs::remove_file(&recheck_path);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        let out = std::process::Command::new(format!(r"{sys}\System32\WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).arg(p.gate())
            .env("USERPROFILE", dir.path())
            .env("HTTPS_PROXY", "http://127.0.0.1:53123")
            .env("ANTIDEX_RECHECK_WAIT", "10")
            .output().unwrap();
        writer.join().unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn app_bundles_skips_hidden_staging_and_backup_directories() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("Applications");
        let real = apps.join("Cursor.app");
        let nested = apps.join("Dev/Antigravity.app");
        let staged = apps.join(".antidex-app-new-abc/Cursor.app");
        let backup_dir = apps.join(".antidex-bak-Cursor.app-123/payload/Cursor.app");
        let dot_app = apps.join(".Hidden.app");
        let old_app = apps.join("Cursor.app.old");
        let nested_hidden = apps.join("Dev/.Staged.app");
        for path in [&real, &nested, &staged, &backup_dir, &dot_app, &old_app, &nested_hidden] {
            std::fs::create_dir_all(path).unwrap();
        }
        let found = app_bundles(&[apps]);
        assert_eq!(found, vec![real, nested]);
    }
}

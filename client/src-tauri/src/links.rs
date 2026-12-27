//! Links from programs, on every system.
//!
//! Windows: Windows hands every http(s) link to the default browser. When Antidex is registered as one (HKCU, below)
//! and the person picks it in Windows' settings, Windows runs `anon-client.exe --open-url "<link>"`.
//! - The program carries `ANTIDEX_PROFILE` (apps.rs). Its link handler process inherits it, so the link opens in that
//!   profile's Antidex browser, through the relay. It never falls back to an ordinary browser.
//! - Any other link goes to the browser that was the default before (saved at registration); Antidex does not start.
//!
//! The inbox (macOS and Windows): a link reaches it from `open-url` (Claude Code's BROWSER, and on macOS the `open` shim
//! of the programs started through Antidex). A link from a program started through Antidex names its profile and opens
//! in that profile's Antidex browser whatever the page, as on Windows; a link without a profile (Claude Code in a
//! terminal) opens only when it is a sign-in page on the list below (`inbox_opens`).
//!
//! The decisions, the command-line parsing and the inbox format are pure (tested on every platform). The registry code
//! writes only below `Scope`: the person's HKCU for the app, a scratch subkey in tests. `links.log` keeps the host
//! only, never the path or the query.
use serde::Serialize;
use std::env::VarError;
use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;

/// Set by the launcher on every program it starts (apps.rs); its value is the profile id.
pub const PROFILE_ENV: &str = "ANTIDEX_PROFILE";
pub const OPEN_URL_ARG: &str = "--open-url";
pub const PROFILE_ARG: &str = "--profile";
pub const LAUNCH_ARG: &str = "--launch";
/// The name in «Приложения по умолчанию» (the RegisteredApplications value name) and in the registry keys.
pub const APP_NAME: &str = "Antidex";
/// The ProgId Windows associates with http and https once Antidex is chosen.
pub const PROG_ID: &str = "AntidexURL";
pub const SETTINGS_URL: &str = "ms-settings:defaultapps?registeredAppUser=Antidex";
pub const SETTINGS_PLAIN: &str = "ms-settings:defaultapps";

/// The launcher's own options from the command line (argv without the program's name).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub open_url: Option<String>,
    pub profile: Option<String>,
    pub launch: Option<String>,
}

pub fn parse_args(args: &[String]) -> Args {
    let mut out = Args::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            OPEN_URL_ARG => out.open_url = rest.next().cloned(),
            PROFILE_ARG => out.profile = rest.next().cloned(),
            LAUNCH_ARG => out.launch = rest.next().cloned(),
            _ => {}
        }
    }
    out
}

/// Only web links. Refuse raw quotes and ambiguous Windows path separators at the router boundary.
pub fn valid_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() <= 4096
        && !url.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\'))
        && reqwest::Url::parse(url).is_ok_and(|u| u.host_str().is_some())
}

/// A link from a program started through Antidex, on every system: a web link (`valid_url`) that does not hide its real
/// host behind a name (`https://user@host/…`). The Windows router and the inbox ask the same question.
pub fn program_link(url: &str) -> bool {
    valid_url(url) && !url_has_userinfo(url)
}

/// `https://user@host/…`: the part before the host carries a name. Text without a scheme counts as hiding it.
fn url_has_userinfo(url: &str) -> bool {
    url.split_once("://").map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default().contains('@')).unwrap_or(true)
}

/// A profile id as the app makes them (a UUID): letters, digits and dashes.
pub fn valid_profile_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// not a link call: the app starts as usual
    Normal,
    /// a program's link for a named profile: the app opens it there (a running app receives it from the single instance)
    Open { url: String, profile: String },
    /// a program's link where only the environment names the profile: start again with the profile on the command line
    Forward { url: String, profile: String },
    /// an ordinary link: the previous default browser opens it, and Antidex does not start
    Previous { url: String },
    /// not a web link or a bad profile id: nothing opens
    Refused,
}

/// What `--open-url` means, given the launcher's arguments and the `ANTIDEX_PROFILE` value of this process.
pub fn route(args: &Args, marker: Result<String, VarError>) -> Route {
    let Some(url) = args.open_url.as_deref() else { return Route::Normal };
    if !valid_url(url) {
        return Route::Refused;
    }
    let url = url.to_string();
    // a program's link (a profile on the command line or in the marker) opens in Antidex only as a `program_link`; an
    // ordinary link goes on to the previous browser as it is
    let program = program_link(&url);
    match (args.profile.as_deref(), marker) {
        (_, Err(VarError::NotUnicode(_))) => Route::Refused,
        (Some(profile), _) if valid_profile_id(profile) && program => Route::Open { url, profile: profile.into() },
        (None, Ok(profile)) if valid_profile_id(&profile) && program => Route::Forward { url, profile },
        (None, Err(VarError::NotPresent)) => Route::Previous { url },
        _ => Route::Refused,
    }
}

/// Split a browser's argument template before inserting any untrusted text. Windows counts
/// backslashes specially only immediately before a quote. Reject incomplete quoted arguments.
#[cfg(any(windows, test))]
fn browser_args(template: &str, url: &str) -> Option<Vec<String>> {
    let mut args = Vec::new();
    let mut inserted = false;
    let mut input = template.chars().peekable();
    while let Some(c) = input.peek() {
        if matches!(c, ' ' | '\t') {
            input.next();
            continue;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while let Some(c) = input.next() {
            match c {
                ' ' | '\t' if !quoted => break,
                '\\' | '"' => {
                    let mut slashes = 0;
                    if c == '\\' {
                        slashes = 1;
                        while input.next_if_eq(&'\\').is_some() { slashes += 1; }
                        if input.next_if_eq(&'"').is_none() {
                            arg.extend(std::iter::repeat_n('\\', slashes));
                            continue;
                        }
                    }
                    arg.extend(std::iter::repeat_n('\\', slashes / 2));
                    if slashes % 2 == 1 || (quoted && input.next_if_eq(&'"').is_some()) {
                        arg.push('"');
                    } else {
                        quoted = !quoted;
                    }
                }
                c if c.is_control() => return None,
                c => arg.push(c),
            }
        }
        if quoted { return None; }
        const KEYS: [&str; 4] = ["%1", "%L", "%l", "%*"];
        if KEYS.contains(&arg.as_str()) {
            if inserted { return None; }
            inserted = true;
            args.push(url.to_string());
        } else if KEYS.iter().any(|key| arg.contains(key)) {
            return None; // Never splice a URL into a switch or another command.
        } else {
            args.push(arg);
        }
    }
    if !inserted { args.push(url.to_string()); }
    Some(args)
}

/// Only pass a link to a browser executable as one complete argument.
#[cfg(any(windows, test))]
pub fn previous_launch(command: &str, url: &str) -> Option<(PathBuf, Vec<String>)> {
    if !valid_url(url) { return None; }
    let (exe, rest) = split_command(command)?;
    let exe = Path::new(exe);
    let name = exe.file_name()?.to_str()?.to_ascii_lowercase();
    if !exe.is_absolute() || !name.ends_with(".exe")
        || matches!(name.as_str(), "anon-client.exe" | "cmd.exe" | "powershell.exe" | "pwsh.exe" | "wscript.exe" | "cscript.exe") {
        return None;
    }
    Some((exe.to_path_buf(), browser_args(rest, url)?))
}

/// Program and remaining arguments of a command line, quoted or not.
fn split_command(command: &str) -> Option<(&str, &str)> {
    let command = command.trim();
    let (exe, rest) = if let Some(quoted) = command.strip_prefix('"') {
        quoted.split_once('"')?
    } else {
        match command.find(char::is_whitespace) {
            Some(i) => (&command[..i], &command[i..]),
            None => (command, ""),
        }
    };
    let exe = exe.trim();
    (!exe.is_empty()).then_some((exe, rest))
}

/// The name a person knows a browser by, from its ProgId (and its command when the ProgId is unknown).
pub fn browser_name(prog_id: &str, command: Option<&str>) -> String {
    const KNOWN: [(&str, &str); 9] = [
        ("ChromeHTML", "Google Chrome"),
        ("MSEdgeHTM", "Microsoft Edge"),
        ("FirefoxURL", "Firefox"),
        ("BraveHTML", "Brave"),
        ("Opera", "Opera"),
        ("Vivaldi", "Vivaldi"),
        ("YandexHTML", "Яндекс Браузер"),
        ("Yandex", "Яндекс Браузер"),
        ("ThoriumHTML", "Thorium"),
    ];
    if let Some((_, name)) = KNOWN.iter().find(|(id, _)| prog_id.starts_with(id)) {
        return (*name).to_string();
    }
    command
        .and_then(split_command)
        .and_then(|(exe, _)| Path::new(exe).file_stem().map(|stem| stem.to_string_lossy().into_owned()))
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| prog_id.to_string())
}

/// Where the registration lives. `user()` is the person's HKCU; `under` is a scratch subkey for tests, so the real
/// default-browser settings and the keys of other apps are never written.
#[derive(Clone, Debug)]
pub struct Scope {
    base: String,
}

impl Scope {
    pub fn user() -> Self {
        Self { base: String::new() }
    }

    #[cfg(all(windows, test))]
    pub fn under(path: &str) -> Self {
        Self { base: format!("{path}\\") }
    }

    fn path(&self, rel: &str) -> String {
        format!("{}{rel}", self.base)
    }

    fn class_key(&self) -> String {
        self.path(r"Software\Classes\AntidexURL")
    }

    fn client_key(&self) -> String {
        self.path(r"Software\Clients\StartMenuInternet\Antidex")
    }

    fn saved_key(&self) -> String {
        self.path(r"Software\Antidex\LinkRouter")
    }

    fn registered_key(&self) -> String {
        self.path(r"Software\RegisteredApplications")
    }

    /// Windows' record of the person's choice for a scheme (the hash-protected UserChoice key is read only).
    fn choice_key(&self, scheme: &str) -> String {
        self.path(&format!(r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"))
    }

    /// `shell\open\command` of a ProgId: this person's classes first, then the machine's (as HKCR merges them).
    fn progid_command(&self, prog_id: &str) -> Option<String> {
        let rel = format!(r"Software\Classes\{prog_id}\shell\open\command");
        reg::get(reg::Root::CurrentUser, &self.path(&rel), "").or_else(|| {
            (self.base.is_empty()).then(|| reg::get(reg::Root::LocalMachine, &rel, "")).flatten()
        })
    }

    fn choice(&self, scheme: &str) -> Option<String> {
        reg::get(reg::Root::CurrentUser, &self.choice_key(scheme), "ProgId")
    }

    /// The browser that handled web links before Antidex: the command saved at registration, else the Chrome or Edge
    /// command when Windows has one (the route for a link when nothing was saved).
    #[cfg(windows)]
    pub fn previous_command(&self) -> Option<String> {
        reg::get(reg::Root::CurrentUser, &self.saved_key(), "PreviousCommand")
            .or_else(|| ["ChromeHTML", "MSEdgeHTM"].iter().find_map(|id| self.progid_command(id)))
    }

    /// Name of the browser saved at registration, if one was saved.
    pub fn previous_name(&self) -> Option<String> {
        let prog_id = reg::get(reg::Root::CurrentUser, &self.saved_key(), "PreviousProgId")?;
        let command = reg::get(reg::Root::CurrentUser, &self.saved_key(), "PreviousCommand");
        Some(browser_name(&prog_id, command.as_deref()))
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Antidex is registered as a browser (the keys exist)
    pub registered: bool,
    /// Windows routes both http and https links to Antidex (its own record of the person's choice). Still true after
    /// `disable` until the person picks another browser: then links reach a removed handler, so the UI asks for it.
    pub chosen: bool,
    /// the browser that was the default before, when it was saved
    pub previous: Option<String>,
}

pub fn status(scope: &Scope) -> Status {
    let registered = reg::get(reg::Root::CurrentUser, &scope.registered_key(), APP_NAME).is_some();
    let chosen = ["http", "https"].iter().all(|scheme| scope.choice(scheme).as_deref() == Some(PROG_ID));
    Status { registered, chosen, previous: scope.previous_name() }
}

/// Registers Antidex as a browser for the person and saves the browser that was the default before, so that other
/// links keep going there. Windows itself is what makes the choice: the caller opens its settings page next.
pub fn enable(scope: &Scope, exe: &Path) -> Result<(), String> {
    // the default that is in place now is the one to go back to (unless it is Antidex already)
    let before = ["http", "https"].iter().filter_map(|scheme| scope.choice(scheme)).find(|id| id != PROG_ID);
    if let Some(prog_id) = before {
        reg::set(reg::Root::CurrentUser, &scope.saved_key(), "PreviousProgId", &prog_id)?;
        // without a command the route falls back to Chrome or Edge (`previous_command`)
        if let Some(command) = scope.progid_command(&prog_id) {
            reg::set(reg::Root::CurrentUser, &scope.saved_key(), "PreviousCommand", &command)?;
        }
    }
    let exe = exe.display().to_string();
    let class = scope.class_key();
    let client = scope.client_key();
    let caps = format!(r"{client}\Capabilities");
    let set = |key: &str, name: &str, value: &str| reg::set(reg::Root::CurrentUser, key, name, value);
    set(&class, "", "Antidex")?;
    set(&format!(r"{class}\DefaultIcon"), "", &format!("\"{exe}\",0"))?;
    set(&format!(r"{class}\shell\open\command"), "", &format!("\"{exe}\" {OPEN_URL_ARG} \"%1\""))?;
    set(&client, "", APP_NAME)?;
    set(&format!(r"{client}\shell\open\command"), "", &format!("\"{exe}\""))?;
    set(&caps, "ApplicationName", APP_NAME)?;
    set(&caps, "ApplicationDescription", "Ссылки входа из программ открываются в браузере Antidex, в профиле, из которого запущена программа")?;
    set(&caps, "ApplicationIcon", &format!("\"{exe}\",0"))?;
    set(&format!(r"{caps}\URLAssociations"), "http", PROG_ID)?;
    set(&format!(r"{caps}\URLAssociations"), "https", PROG_ID)?;
    set(&scope.registered_key(), APP_NAME, &format!(r"Software\Clients\StartMenuInternet\{APP_NAME}\Capabilities"))?;
    Ok(())
}

/// Removes everything `enable` wrote. Returns the name of the browser to pick again, when it was saved.
pub fn disable(scope: &Scope) -> Result<Option<String>, String> {
    let previous = scope.previous_name();
    reg::delete_tree(reg::Root::CurrentUser, &scope.class_key())?;
    reg::delete_tree(reg::Root::CurrentUser, &scope.client_key())?;
    reg::delete_value(reg::Root::CurrentUser, &scope.registered_key(), APP_NAME)?;
    reg::delete_tree(reg::Root::CurrentUser, &scope.saved_key())?;
    Ok(previous)
}

/// Opens a web link with the browser that was the default before. False when there is none to open with.
#[cfg(windows)]
pub fn open_previous(url: &str) -> bool {
    let Some(command) = Scope::user().previous_command() else { return false };
    let Some((exe, args)) = previous_launch(&command, url) else { return false };
    std::process::Command::new(exe).args(args).spawn().is_ok()
}

#[cfg(not(windows))]
pub fn open_previous(_url: &str) -> bool {
    false
}

/// Hands a link to the running Antidex (or starts it) with the profile on the command line.
pub fn forward(url: &str, profile: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let mut cmd = std::process::Command::new(exe);
    cmd.args([OPEN_URL_ARG, url, PROFILE_ARG, profile]);
    // This process inherited the program's environment (apps.rs): its proxy variables point at a relay that only a
    // running Antidex serves, and WebView2 would take the program's --proxy-server. When no Antidex runs yet, the new
    // process becomes the app itself, so it must start with the person's own environment, not the program's.
    for name in INHERITED_FROM_PROGRAM {
        cmd.env_remove(name);
    }
    cmd.spawn().is_ok()
}

/// What apps.rs sets on a launched program (plus our marker): removed before Antidex starts itself from a link.
pub const INHERITED_FROM_PROGRAM: &[&str] = &[
    "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy", "NO_PROXY", "no_proxy",
    "AG_LS_PROXY", "ANTIDEX_RELAY_PORT", "grpc_proxy", "GRPC_PROXY", "no_grpc_proxy", "NO_GRPC_PROXY",
    "NODE_USE_ENV_PROXY", "JAVA_TOOL_OPTIONS", "GIT_ALLOW_PROTOCOL", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    "TZ", "LANG", PROFILE_ENV,
];

/// Puts text on the clipboard (Unicode). A link that did not open is copied so the person can paste it themselves.
#[cfg(windows)]
pub fn copy_text(text: &str) -> bool {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2);
        if memory.is_null() {
            return false;
        }
        let target = GlobalLock(memory) as *mut u16;
        if target.is_null() {
            GlobalFree(memory);
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), target, wide.len());
        GlobalUnlock(memory);
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            GlobalFree(memory);
            return false;
        }
        EmptyClipboard();
        // on success the system owns the memory now
        let ok = !SetClipboardData(CF_UNICODETEXT, memory).is_null();
        CloseClipboard();
        if !ok {
            GlobalFree(memory);
        }
        ok
    }
}

#[cfg(not(windows))]
pub fn copy_text(_text: &str) -> bool {
    false
}

/// Registry access: string values under HKCU (and HKLM for the machine's ProgIds and PATH). Windows only.
#[cfg(windows)]
pub(crate) mod reg {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        REG_SZ, RRF_RT_REG_SZ,
    };

    #[derive(Clone, Copy)]
    pub enum Root {
        CurrentUser,
        LocalMachine,
    }

    impl Root {
        fn key(self) -> HKEY {
            match self {
                Root::CurrentUser => HKEY_CURRENT_USER,
                Root::LocalMachine => HKEY_LOCAL_MACHINE,
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A string value (`name` empty: the default value).
    pub fn get(root: Root, path: &str, name: &str) -> Option<String> {
        let (path, name) = (wide(path), wide(name));
        let mut buf = vec![0u16; 32_768];
        let mut size = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(root.key(), path.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(),
                buf.as_mut_ptr().cast(), &mut size)
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(size as usize / 2);
        Some(String::from_utf16_lossy(&buf).trim_end_matches('\0').to_string())
    }

    /// Creates the key (and its parents) and sets a string value. `name` empty: the default value.
    pub fn set(root: Root, path: &str, name: &str, value: &str) -> Result<(), String> {
        let (path, value) = (wide(path), wide(value));
        let name = wide(name);
        let name_ptr = if name.len() == 1 { std::ptr::null() } else { name.as_ptr() };
        let status = unsafe {
            RegSetKeyValueW(root.key(), path.as_ptr(), name_ptr, REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32)
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("Не удалось записать настройки Windows ({status})."))
        }
    }

    /// Removes a key with everything below it; a missing key is not an error.
    pub fn delete_tree(root: Root, path: &str) -> Result<(), String> {
        let path = wide(path);
        match unsafe { RegDeleteTreeW(root.key(), path.as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            status => Err(format!("Не удалось убрать настройки Windows ({status}).")),
        }
    }

    pub fn delete_value(root: Root, path: &str, name: &str) -> Result<(), String> {
        let (path, name) = (wide(path), wide(name));
        match unsafe { RegDeleteKeyValueW(root.key(), path.as_ptr(), name.as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            status => Err(format!("Не удалось убрать настройки Windows ({status}).")),
        }
    }
}

/// Other systems have no default-browser registration in this build.
#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) mod reg {
    #[derive(Clone, Copy)]
    pub enum Root {
        CurrentUser,
        LocalMachine,
    }

    pub fn get(_root: Root, _path: &str, _name: &str) -> Option<String> {
        None
    }

    pub fn set(_root: Root, _path: &str, _name: &str, _value: &str) -> Result<(), String> {
        Err("Ссылки входа работают только в Windows.".into())
    }

    pub fn delete_tree(_root: Root, _path: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn delete_value(_root: Root, _path: &str, _name: &str) -> Result<(), String> {
        Ok(())
    }
}

// ---------- macOS: the sign-in pages the inbox opens, the link log and the `open` shim

/// Pages a sign-in can open from the inbox: exact hosts and their subdomains. Claude's own pages; Google's sign-in and
/// Antigravity's own pages, for the programs started through Antidex. The Google token endpoint is not a page a person
/// signs in on, so it is not here.
// auth.openai.com: ChatGPT sign-in of the console agents (Codex CLI, Freehand in the cage)
const SIGN_IN_HOSTS: &[&str] = &["claude.ai", "claude.com", "anthropic.com", "accounts.google.com", "antigravity.google", "auth.openai.com"];

/// Whether an inbox link opens. The helper names the profile only for a program started through Antidex (its
/// `ANTIDEX_PROFILE`): any web link of such a program opens in that profile's browser, as on Windows. Without a profile
/// (Claude Code's BROWSER in a terminal) only the sign-in pages above open.
pub fn inbox_opens(url: &str, profile: Option<&str>) -> bool {
    match profile {
        Some(_) => program_link(url),
        None => sign_in_link(url),
    }
}

/// Whether `url` is an https link to one of the pages above (no userinfo, no spaces, no control characters).
pub fn sign_in_link(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    if url.len() > 4096 || url.contains('\\') || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    // URL parsing normalizes empty userinfo away. Reject that spelling as well.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let Ok(parsed) = reqwest::Url::parse(url) else { return false };
    if authority.is_empty() || authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else { return false };
    SIGN_IN_HOSTS.iter().any(|d| host == *d || host.strip_suffix(d).is_some_and(|prefix| prefix.ends_with('.')))
}

/// The host of a link for the log: no scheme, userinfo, port or path. Empty when the text has no host.
pub fn host_of(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else { return String::new() };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default().to_string()
    };
    host.chars().filter(|c| c.is_ascii_alphanumeric() || ".-[]:".contains(*c)).take(253).collect()
}

/// What an inbox file holds: the link on the first line, and on the second the profile id that `ANTIDEX_PROFILE` named
/// (empty when none). A file of the older format has the link alone.
pub fn parse_inbox(text: &str) -> (String, Option<String>) {
    let mut lines = text.lines();
    let url = lines.next().unwrap_or_default().trim().to_string();
    let profile = lines.next().map(str::trim)
        .filter(|id| valid_profile_id(id))
        .map(str::to_string);
    (url, profile)
}

/// One line of `links.log`: the UTC time, what happened, the host. The shell helpers write the same shape.
pub fn log_line(unix_secs: u64, what: &str, host: &str) -> String {
    format!("{} {what} {host}\n", utc_stamp(unix_secs))
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `2026-12-09T10:00:00Z` for a Unix time (UTC; the civil date from days, Howard Hinnant's algorithm).
fn utc_stamp(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Appends a line to `links.log` in the Antidex folder (owner only). Past 256 KB the old file moves to `links.log.1`.
pub fn append_log(dir: &Path, line: &str) {
    use std::io::Write;
    let path = dir.join("links.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 256 * 1024) {
        let _ = std::fs::rename(&path, dir.join("links.log.1"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// The `open` of the programs started through Antidex (`~/.antidex/gui-bin`, first in their PATH; never in the user's
/// own shell). One http(s) link is handed on to the Antidex browser through `open-url`; anything else is refused. The
/// real /usr/bin/open is denied inside their sandbox.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const OPEN_SHIM: &str = r#"#!/bin/sh
# Antidex: `open` of the programs started through Antidex (written by Antidex). One http(s) link goes on to the
# Antidex browser through open-url; anything else is refused with a message.
if [ "$#" -eq 1 ]; then
  case "$1" in
    http://*|https://*) exec "$HOME/.antidex/bin/open-url" "$1" ;;
  esac
fi
printf '%s shim refused\n' "$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$HOME/.antidex/links.log" 2>/dev/null
echo "Antidex: эта команда open открывает только одну ссылку http(s) в браузере Antidex." >&2
exit 1
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::VarError::NotPresent;

    fn own() -> PathBuf {
        PathBuf::from(r"C:\Users\a\AppData\Local\Antidex\anon-client.exe")
    }

    #[test]
    fn arguments_are_read_in_any_order() {
        let args: Vec<String> = ["--hidden", "--profile", "p1", "--open-url", "https://a.example/x?y=1"]
            .iter().map(|s| s.to_string()).collect();
        let parsed = parse_args(&args);
        assert_eq!(parsed, Args { open_url: Some("https://a.example/x?y=1".into()), profile: Some("p1".into()), launch: None });
        let launch: Vec<String> = ["--launch", "antigravity", "--profile", "p2"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_args(&launch).launch.as_deref(), Some("antigravity"));
        assert_eq!(parse_args(&["--open-url".to_string()]).open_url, None, "a flag without its value is nothing");
    }

    #[test]
    fn only_web_links_without_spaces_or_control_characters() {
        assert!(valid_url("https://accounts.google.com/o/oauth2/auth?x=1"));
        assert!(valid_url("http://127.0.0.1:8080/callback"));
        assert!(!valid_url("ms-settings:defaultapps"));
        assert!(!valid_url("file:///C:/x.html"));
        assert!(!valid_url("https://a.example/a b"));
        assert!(!valid_url("https://a.example/\r\nX: y"));
        assert!(!valid_url("https://a.example/\u{0}"));
        assert!(!valid_url(&format!("https://a.example/{}", "a".repeat(5000))));
    }

    #[test]
    fn route_depends_on_the_profile_arguments_and_the_marker() {
        let url = "https://login.example/auth";
        let with_profile = Args { open_url: Some(url.into()), profile: Some("p-1".into()), launch: None };
        assert_eq!(route(&with_profile, Err(NotPresent)), Route::Open { url: url.into(), profile: "p-1".into() });
        // the marker set by the launcher is only a hint: an explicit profile wins
        assert_eq!(route(&with_profile, Ok("p-2".into())), Route::Open { url: url.into(), profile: "p-1".into() });
        let plain = Args { open_url: Some(url.into()), profile: None, launch: None };
        assert_eq!(route(&plain, Ok("p-2".into())), Route::Forward { url: url.into(), profile: "p-2".into() });
        assert_eq!(route(&plain, Err(NotPresent)), Route::Previous { url: url.into() });
        let bad_profile = Args { open_url: Some(url.into()), profile: Some("../x".into()), launch: None };
        assert_eq!(route(&bad_profile, Err(NotPresent)), Route::Refused);
        let not_web = Args { open_url: Some("calc.exe".into()), profile: None, launch: None };
        assert_eq!(route(&not_web, Ok("p-2".into())), Route::Refused);
        assert_eq!(route(&Args::default(), Ok("p-2".into())), Route::Normal, "no link: the app starts as usual");
        let launch = Args { launch: Some("cursor".into()), ..Args::default() };
        assert_eq!(route(&launch, Err(NotPresent)), Route::Normal);
    }

    #[test]
    fn invalid_profile_markers_never_fall_back_to_the_previous_browser() {
        let plain = Args { open_url: Some("https://login.example/auth".into()), ..Args::default() };
        for marker in ["", "bad id!", "../profile", &"a".repeat(65)] {
            assert_eq!(route(&plain, Ok(marker.into())), Route::Refused, "{marker:?}");
        }
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn a_non_unicode_profile_marker_is_not_an_absent_marker() {
        #[cfg(windows)]
        use std::os::windows::ffi::OsStringExt;
        #[cfg(unix)]
        use std::os::unix::ffi::OsStringExt;
        #[cfg(windows)]
        let raw = std::ffi::OsString::from_wide(&[0xd800]);
        #[cfg(unix)]
        let raw = std::ffi::OsString::from_vec(vec![0xff]);
        let invalid = || raw.clone().into_string().map_err(VarError::NotUnicode);
        let url = "https://login.example/auth";
        let args = Args { open_url: Some(url.into()), ..Args::default() };
        assert_eq!(route(&args, invalid()), Route::Refused);
        assert_eq!(route(&args, Err(NotPresent)), Route::Previous { url: url.into() });
        let explicit = Args { profile: Some("p-1".into()), ..args };
        assert_eq!(route(&explicit, invalid()), Route::Refused);
        assert_eq!(route(&Args::default(), invalid()), Route::Normal);
    }

    #[test]
    fn a_program_s_link_that_hides_its_host_is_refused_as_on_the_mac() {
        let sneaky = "https://accounts.google.com@evil.example/login";
        let marked = Args { open_url: Some(sneaky.into()), profile: Some("p-1".into()), launch: None };
        assert_eq!(route(&marked, Err(NotPresent)), Route::Refused, "a profile on the command line");
        let plain = Args { open_url: Some(sneaky.into()), profile: None, launch: None };
        assert_eq!(route(&plain, Ok("p-2".into())), Route::Refused, "a profile in the marker");
        assert!(!inbox_opens(sneaky, Some("p-1")), "the inbox says the same");
        // an ordinary link is not Antidex's to judge: it goes to the previous browser as it is
        assert_eq!(route(&plain, Err(NotPresent)), Route::Previous { url: sneaky.into() });
        // an @ after the host (a path or a query) is no userinfo
        let mail = "https://example.com/u/@name?to=a@b.example";
        assert!(program_link(mail));
        assert_eq!(route(&Args { open_url: Some(mail.into()), profile: Some("p-1".into()), launch: None }, Err(NotPresent)),
            Route::Open { url: mail.into(), profile: "p-1".into() });
    }

    #[cfg(windows)]
    #[test]
    fn the_previous_browser_gets_the_link_in_place_of_the_placeholder() {
        let url = "https://accounts.example/sign?state=1";
        let chrome = r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1"#;
        let (exe, args) = previous_launch(chrome, url).unwrap();
        assert_eq!(exe, PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert_eq!(args, ["--single-argument", url]);
        let edge = r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --profile-directory=Default "%1""#;
        let (_, args) = previous_launch(edge, url).unwrap();
        assert_eq!(args, ["--profile-directory=Default", url]);
        let bare = r"C:\Apps\router.exe";
        assert_eq!(previous_launch(bare, url).unwrap().1, [url]);
        let unquoted = r"C:\Apps\router.exe %1";
        assert_eq!(previous_launch(unquoted, url).unwrap().1, [url]);
        assert!(previous_launch(unquoted, "https://a.example/\"--flag").is_none());
        assert!(previous_launch(r#"C:\Windows\System32\cmd.exe /c "%1""#, url).is_none());
    }

    #[test]
    fn browser_arguments_are_parsed_before_the_url_is_inserted_once() {
        let url = "https://a.example/?x=%1%L%*&z=%22";
        for key in ["%1", "%L", "%l", "%*"] {
            let args = browser_args(&format!(r#"--profile="Ann Lee" "" "{key}" --tail"#), url).unwrap();
            assert_eq!(args, ["--profile=Ann Lee", "", url, "--tail"]);
        }
        assert_eq!(browser_args(r#"--dir "C:\A B\\" --arg=\"x\""#, url).unwrap(),
                   ["--dir", "C:\\A B\\", "--arg=\"x\"", url]);
        for bad in [r#""unclosed"#, "--switch=%1", "%1 %L", "%1\n--flag"] {
            assert!(browser_args(bad, url).is_none());
        }
    }

    #[test]
    fn a_previous_command_never_starts_antidex_or_a_relative_program() {
        let url = "https://a.example/x";
        let ours = format!(r#""{}" --open-url "%1""#, own().display());
        assert_eq!(previous_launch(&ours, url), None, "a loop back into Antidex");
        let other_copy = r#""C:\Old\anon-client.exe" --open-url "%1""#;
        assert_eq!(previous_launch(other_copy, url), None);
        assert_eq!(previous_launch(r#"router.exe "%1""#, url), None, "a program name without a path");
        assert_eq!(previous_launch("", url), None);
        assert_eq!(previous_launch(r#""unterminated"#, url), None);
    }

    #[cfg(windows)]
    #[test]
    fn browser_names_come_from_the_program_id() {
        assert_eq!(browser_name("ChromeHTML", None), "Google Chrome");
        assert_eq!(browser_name("MSEdgeHTM", None), "Microsoft Edge");
        assert_eq!(browser_name("FirefoxURL-308046B0AF4A39CB", None), "Firefox");
        assert_eq!(browser_name("AgDolphinRouterURL", Some(r#""C:\Apps\Dolphin Router.exe" "%1""#)), "Dolphin Router");
        assert_eq!(browser_name("Mystery", None), "Mystery");
    }

    #[cfg(windows)]
    mod registry {
        use super::*;

        /// A scratch subkey of HKCU, deleted when the test ends (nothing else of the person's is touched).
        struct Scratch(String);

        impl Scratch {
            fn new() -> Self {
                // one level below Software: the drop removes everything the test wrote, the parent included
                Self(format!("Software\\AntidexLinkTest-{}", uuid::Uuid::new_v4().simple()))
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = reg::delete_tree(reg::Root::CurrentUser, &self.0);
            }
        }

        #[test]
        fn enable_saves_the_previous_browser_and_disable_removes_everything() {
            let scratch = Scratch::new();
            let scope = Scope::under(&scratch.0);
            let previous_id = "FakeBrowserURL";
            let previous_cmd = r#""C:\Apps\Fake Browser\fake.exe" "%1""#;
            reg::set(reg::Root::CurrentUser, &scope.path(r"Software\Classes\FakeBrowserURL\shell\open\command"), "", previous_cmd).unwrap();
            reg::set(reg::Root::CurrentUser, &scope.path(r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice"), "ProgId", previous_id).unwrap();
            assert_eq!(status(&scope), Status { registered: false, chosen: false, previous: None });

            let exe = PathBuf::from(r"C:\Users\a\AppData\Local\Antidex\anon-client.exe");
            enable(&scope, &exe).unwrap();
            let st = status(&scope);
            assert!(st.registered && !st.chosen);
            assert_eq!(st.previous.as_deref(), Some("fake"), "the stored name comes from the command's program");
            assert_eq!(scope.previous_command().as_deref(), Some(previous_cmd));
            assert_eq!(reg::get(reg::Root::CurrentUser, &scope.class_key(), "").as_deref(), Some("Antidex"));
            assert_eq!(reg::get(reg::Root::CurrentUser, &format!(r"{}\shell\open\command", scope.class_key()), "").as_deref(),
                Some(r#""C:\Users\a\AppData\Local\Antidex\anon-client.exe" --open-url "%1""#));
            assert_eq!(reg::get(reg::Root::CurrentUser, &scope.registered_key(), APP_NAME).as_deref(),
                Some(r"Software\Clients\StartMenuInternet\Antidex\Capabilities"));

            // a second enable keeps the saved previous browser (the choice is Antidex now, nothing to save)
            reg::set(reg::Root::CurrentUser, &scope.choice_key("http"), "ProgId", PROG_ID).unwrap();
            reg::set(reg::Root::CurrentUser, &scope.choice_key("https"), "ProgId", PROG_ID).unwrap();
            enable(&scope, &exe).unwrap();
            assert_eq!(scope.previous_command().as_deref(), Some(previous_cmd));
            assert_eq!(status(&scope), Status { registered: true, chosen: true, previous: Some("fake".into()) });

            assert_eq!(disable(&scope).unwrap().as_deref(), Some("fake"));
            assert_eq!(status(&scope), Status { registered: false, chosen: true, previous: None }, "Windows keeps its own choice record");
            assert_eq!(reg::get(reg::Root::CurrentUser, &scope.class_key(), ""), None);
            assert_eq!(reg::get(reg::Root::CurrentUser, &scope.registered_key(), APP_NAME), None);
        }
    }

    /// A link from a program may start Antidex itself: none of the program's proxy setup may reach that process.
    #[test]
    fn forward_strips_every_variable_a_launched_program_gets() {
        let mut cmd = std::process::Command::new("program.exe");
        crate::apps::proxy_env(&mut cmd, 5555);
        cmd.env("TZ", "Europe/Madrid").env("LANG", "es_ES.UTF-8").env(PROFILE_ENV, "p1")
            .env("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--proxy-server=http://127.0.0.1:5555");
        for (name, _) in cmd.get_envs() {
            let name = name.to_string_lossy();
            if name.starts_with("GIT_CONFIG_") {
                continue; // git URL rewrites only: no proxy, harmless for Antidex
            }
            assert!(INHERITED_FROM_PROGRAM.contains(&name.as_ref()), "{name} would reach Antidex started from a link");
        }
    }

    // ---------- macOS side

    #[test]
    fn sign_in_uses_the_browser_host_and_rejects_ambiguous_authorities() {
        assert!(sign_in_link("https://Login.CLAUDE.ai:443/a?next=user@example.org"));
        for bad in [
            r"https://evil.example\.claude.ai/", r"https://evil.example\@claude.ai/",
            "https://evil.example%5C.claude.ai/", "https://@claude.ai/",
            "https://:pass@claude.ai/", "https:///claude.ai/", "https://claude.ai:invalid/",
            "https://claude.ai:65536/", "https://claude.ai%2eevil.example/",
        ] {
            assert!(!inbox_opens(bad, None), "{bad}");
        }
    }

    #[test]
    fn only_claude_and_google_sign_in_pages_are_opened() {
        for ok in ["https://claude.ai/oauth/authorize?code=true&x=1", "https://platform.claude.com/oauth/code/callback",
                   "https://console.anthropic.com/x", "https://claude.com/cai/oauth/authorize?a=b",
                   "https://accounts.google.com/o/oauth2/v2/auth?client_id=x&redirect_uri=http%3A%2F%2F127.0.0.1%3A1234",
                   "https://accounts.google.com:443/signin", "https://antigravity.google/login", "https://auth.antigravity.google/x"] {
            assert!(sign_in_link(ok), "{ok}");
        }
        for bad in ["http://claude.ai/x", "https://claude.ai.evil.com/", "https://evilclaude.ai/", "https://user@claude.ai/",
                    "https://claude.ai/ x", "file:///etc/passwd", "https://example.com/?u=claude.ai",
                    "https://oauth2.googleapis.com/token", "https://google.com/", "https://evil.accounts.google.com.attacker.net/",
                    "https://evilantigravity.google.attacker.net/", "https://accounts.google.com@evil.example/", "https://127.0.0.1:8080/"] {
            assert!(!sign_in_link(bad), "{bad}");
        }
    }

    #[test]
    fn a_program_s_links_all_open_and_a_terminal_s_only_sign_in_pages() {
        // a program started through Antidex (the helper named its profile): any web link, as on Windows
        for ok in ["https://antigravity.google/docs", "https://example.com/a?b=1", "http://localhost:3000/", "https://accounts.google.com/x"] {
            assert!(inbox_opens(ok, Some("p-1")), "{ok}");
        }
        for bad in ["file:///etc/passwd", "javascript:alert(1)", "https://a.example/a b", "https://user@evil.example/", "ms-settings:x", ""] {
            assert!(!inbox_opens(bad, Some("p-1")), "{bad}");
        }
        // no profile (Claude Code's BROWSER in a terminal): the sign-in pages only
        assert!(inbox_opens("https://claude.ai/oauth/authorize?x=1", None));
        assert!(!inbox_opens("https://example.com/", None));
        assert!(!inbox_opens("https://antigravity.google.attacker.net/", None));
    }

    #[test]
    fn the_log_keeps_the_host_only() {
        assert_eq!(host_of("https://accounts.google.com/o/oauth2/v2/auth?client_id=secret&x=1"), "accounts.google.com");
        assert_eq!(host_of("https://user:pw@claude.ai:443/x"), "claude.ai");
        assert_eq!(host_of("http://[::1]:8080/cb?code=abc"), "[::1]");
        assert_eq!(host_of("not a link"), "");
    }

    #[test]
    fn an_inbox_file_carries_the_link_and_the_profile() {
        assert_eq!(parse_inbox("https://claude.ai/x\nprofile-7\n"), ("https://claude.ai/x".to_string(), Some("profile-7".to_string())));
        assert_eq!(parse_inbox("https://claude.ai/x\n\n"), ("https://claude.ai/x".to_string(), None));
        assert_eq!(parse_inbox("https://claude.ai/x\n"), ("https://claude.ai/x".to_string(), None), "the older format has no profile line");
        assert_eq!(parse_inbox("https://claude.ai/x\nbad id/../x\n").1, None, "a profile id is plain or ignored");
    }

    #[test]
    fn log_lines_are_utc_and_stable() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(1_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(utc_stamp(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(log_line(0, "inbox", "claude.ai"), "1970-01-01T00:00:00Z inbox claude.ai\n");
    }

    #[test]
    fn the_shim_hands_on_exactly_one_link_and_refuses_the_rest() {
        assert!(OPEN_SHIM.starts_with("#!/bin/sh\n"));
        assert!(OPEN_SHIM.contains("exec \"$HOME/.antidex/bin/open-url\" \"$1\""));
        assert!(OPEN_SHIM.contains("if [ \"$#\" -eq 1 ]") && OPEN_SHIM.contains("exit 1"));
    }

    /// The shim behaves on a Mac or wherever `sh` runs: a fake open-url records what it gets.
    #[cfg(unix)]
    #[test]
    fn the_shim_runs_open_url_for_one_link_only() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".antidex/bin")).unwrap();
        let fake = home.path().join(".antidex/bin/open-url");
        std::fs::write(&fake, "#!/bin/sh\nprintf '%s' \"$1\" > \"$HOME/got\"\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let shim = home.path().join("open");
        std::fs::write(&shim, OPEN_SHIM).unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
        let run = |args: &[&str]| std::process::Command::new(&shim).args(args).env("HOME", home.path()).output().unwrap();
        assert!(run(&["https://accounts.google.com/x"]).status.success());
        assert_eq!(std::fs::read_to_string(home.path().join("got")).unwrap(), "https://accounts.google.com/x");
        std::fs::remove_file(home.path().join("got")).unwrap();
        let refused: [&[&str]; 4] = [&["-a", "Safari"], &["file:///etc/passwd"], &[], &["https://a.example", "https://b.example"]];
        for args in refused {
            let out = run(args);
            assert!(!out.status.success(), "{args:?}");
            assert!(!home.path().join("got").exists(), "{args:?} must not reach open-url");
        }
        let log = std::fs::read_to_string(home.path().join(".antidex/links.log")).unwrap();
        assert_eq!(log.lines().filter(|l| l.contains("shim refused")).count(), 4, "{log}");
    }
}

//! «Подключить»: the person's own programs (Claude Desktop, Cursor, VS Code, a terminal with claude/codex/git, any
//! installed app) started through the profile's proxy, and a live check that they really go through it.
//!
//! A program is started with the proxy variables and, for Chromium/Electron apps, `--proxy-server` (apps.rs). The
//! check reads the system TCP table: every established connection of the program's processes must lead to the
//! profile's relay on 127.0.0.1; anything else is a connection past the proxy and is shown to the person.
//! Windows only for now; elsewhere the install list is empty.
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Programs people in our audience use to work with AI. Found by the exe name in the Start Menu, in the install
/// records of Windows, at the usual install path or as a Microsoft Store package; everything else installed shows in
/// «Другие программы».
pub struct Known {
    pub id: &'static str,
    pub name: &'static str,
    pub exe: &'static str,
    /// %LOCALAPPDATA% / %ProgramFiles% relative fallbacks
    pub paths: &'static [&'static str],
    pub hint: &'static str,
    pub package: Option<Package>,
}

impl Known {
    fn exe_names(&self) -> impl Iterator<Item = &'static str> {
        std::iter::once(self.exe).chain((self.id == "windsurf").then_some("windsurf.exe"))
    }
}

/// A Microsoft Store (MSIX) install of a program: no Start Menu shortcut, no usual path, its files under WindowsApps.
/// It is started through its command-line alias, which keeps the package's identity, so its own login and data
/// stay with it (started from its folder directly it would be a stranger to them).
pub struct Package {
    /// the package name and publisher id: folders `<name>_<version>_<arch>__<publisher>`
    pub name: &'static str,
    pub publisher: &'static str,
    /// the program inside the package folder
    pub exe: &'static str,
    /// its alias in %LOCALAPPDATA%\Microsoft\WindowsApps
    pub alias: &'static str,
}

pub const KNOWN: &[Known] = &[
    Known { id: "claude", name: "Claude", exe: "claude.exe", paths: &[r"LOCALAPPDATA\AnthropicClaude\claude.exe", r"LOCALAPPDATA\Programs\Claude\Claude.exe"],
            hint: "Приложение Claude для компьютера",
            package: Some(Package { name: "Claude", publisher: "pzs8sxrjxfjjc", exe: r"app\Claude.exe", alias: "claude-desktop.exe" }) },
    // ChatGPT for Windows (Store package «OpenAI.Codex», Electron, Codex inside): started through its alias with the
    // relay in env and the Chromium flag, its own codex.exe honours only the env (admin-14, VM 10.12)
    Known { id: "chatgpt", name: "ChatGPT для Windows", exe: "chatgpt.exe", paths: &[], hint: "Приложение ChatGPT и Codex от OpenAI",
            package: Some(Package { name: "OpenAI.Codex", publisher: "2p2nqsd0c76g0", exe: r"app\ChatGPT.exe", alias: "chatgpt-desktop.exe" }) },
    Known { id: "cursor", name: "Cursor", exe: "cursor.exe", paths: &[r"LOCALAPPDATA\Programs\cursor\Cursor.exe"], hint: "Редактор с ИИ", package: None },
    Known { id: "vscode", name: "VS Code", exe: "code.exe", paths: &[r"LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe", r"ProgramFiles\Microsoft VS Code\Code.exe"],
            hint: "С расширениями Claude Code, Codex, Copilot", package: None },
    Known { id: "windsurf", name: "Windsurf", exe: "devin.exe", paths: &[r"LOCALAPPDATA\Programs\Devin\Devin.exe", r"LOCALAPPDATA\Programs\Windsurf\Windsurf.exe"],
            hint: "Редактор с ИИ (теперь Devin)", package: None },
    Known { id: "trae", name: "Trae", exe: "trae.exe", paths: &[r"LOCALAPPDATA\Programs\Trae\Trae.exe"], hint: "Редактор с ИИ", package: None },
    Known { id: "kiro", name: "Kiro", exe: "kiro.exe", paths: &[r"LOCALAPPDATA\Programs\Kiro\Kiro.exe"], hint: "Редактор с ИИ от AWS", package: None },
    Known { id: "antigravity", name: "Antigravity", exe: "antigravity.exe", paths: &[r"LOCALAPPDATA\Programs\Antigravity\Antigravity.exe"], hint: "Редактор с ИИ от Google", package: None },
    Known { id: "zed", name: "Zed", exe: "zed.exe", paths: &[r"LOCALAPPDATA\Programs\Zed\Zed.exe"], hint: "Быстрый редактор с ИИ", package: None },
    Known { id: "qoder", name: "Qoder", exe: "qoder.exe", paths: &[r"LOCALAPPDATA\Programs\Qoder\Qoder.exe", r"ProgramFiles\Qoder\Qoder.exe"],
            hint: "Редактор с ИИ от Alibaba", package: None },
    Known { id: "codebuddy", name: "CodeBuddy", exe: "codebuddy.exe", paths: &[r"LOCALAPPDATA\Programs\CodeBuddy\CodeBuddy.exe", r"ProgramFiles\CodeBuddy\CodeBuddy.exe"],
            hint: "Редактор с ИИ от Tencent", package: None },
    Known { id: "zcode", name: "ZCode", exe: "zcode.exe", paths: &[r"LOCALAPPDATA\Programs\ZCode\ZCode.exe", r"ProgramFiles\ZCode\ZCode.exe"],
            hint: "Среда для агентов от Z.ai", package: None },
    Known { id: "opencode", name: "OpenCode", exe: "opencode.exe", paths: &[r"LOCALAPPDATA\OpenCode\OpenCode.exe", r"LOCALAPPDATA\Programs\OpenCode\OpenCode.exe"],
            hint: "Приложение OpenCode", package: None },
    Known { id: "telegram", name: "Telegram", exe: "telegram.exe",
            paths: &[r"APPDATA\Telegram Desktop\Telegram.exe", r"LOCALAPPDATA\Programs\Telegram Desktop\Telegram.exe"],
            hint: "Нажми «Включить» в Telegram, чтобы подключить SOCKS5-прокси профиля",
            package: Some(Package { name: "TelegramMessengerLLP.TelegramDesktop", publisher: "t4vj0pshhgkwm", exe: "Telegram.exe", alias: "Telegram.exe" }) },
    Known { id: "cockpit", name: "Cockpit Tools", exe: "cockpit-tools.exe",
            paths: &[r"LOCALAPPDATA\Cockpit Tools\cockpit-tools.exe", r"LOCALAPPDATA\Programs\Cockpit Tools\cockpit-tools.exe",
                     r"ProgramFiles\Cockpit Tools\cockpit-tools.exe", r"ProgramFiles(x86)\Cockpit Tools\cockpit-tools.exe"],
            hint: "Менеджер аккаунтов Gemini и ChatGPT через прокси профиля", package: None },
];

/// The programs a KNOWN app starts from its own folder that open connections of their own (an agent next to the
/// editor). Strict mode closes them together with the app, and a restart closes them too.
fn helpers(id: &str) -> &'static [&'static str] {
    match id {
        "opencode" => &["opencode-cli.exe"],
        "qoder" => &[r"resources\app\resources\bin\x86_64_windows\qodercli.exe"],
        // the language server opens the sign-in page and gets its callback on a loopback port (loopback.rs)
        "antigravity" => &[r"resources\bin\language_server.exe"],
        "cockpit" => &["cockpit-cli-bundled.exe"],
        _ => &[],
    }
}

/// Command-line tools that go through the proxy inside the «Терминал через прокси» window.
pub const CLIS: &[&str] = &["claude", "codex", "gemini", "opencode", "qwen", "git", "npm", "pip"];

#[derive(Serialize, Clone, Debug)]
pub struct Tool {
    /// a KNOWN id, "terminal", "browser", or "app:<n>" for another installed program
    pub id: String,
    pub name: String,
    pub hint: String,
    pub path: Option<String>,
    pub icon: Option<String>,
    /// some of its processes are running now
    pub running: bool,
    pub strict: StrictStatus,
    /// strict mode can be put on it (not on a Windows part or a Store app)
    pub can_strict: bool,
    /// short names of what its strict mode closes besides the program itself (the terminal: its console tools)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<String>,
    /// true when a Windows shortcut for this program is currently bound to launch through Antidex
    #[serde(default)]
    pub shortcut_managed: bool,
    /// profile ID when a live process of this program is currently running through Antidex
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_antidex: Option<String>,
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Traffic {
    /// the program has live processes
    pub alive: bool,
    /// established connections to the profile's relay
    pub via_proxy: usize,
    pub foreign_proxy: usize,
    pub local_ipc: usize,
    /// established connections past the proxy: "ip:port", at most 6
    pub direct: Vec<String>,
    pub direct_count: usize,
    /// connections past the proxy still being opened (SYN sent, no answer yet): with strict mode on these are the
    /// attempts the firewall stopped, without it a leak starting
    pub attempts: usize,
}

/// Install places Windows records for programs: the exe of each «Installed apps» entry's icon, its install folder,
/// and App Paths. They find a program put into another folder or onto another drive, with no Start Menu shortcut.
#[derive(Default, Clone)]
pub struct Hints {
    pub exes: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
}

/// A slow read shared by everyone who asks within `fresh`: the first caller reads, callers at the same moment wait
/// for that read instead of making their own (the page asks for its program lists at once when it opens).
pub fn cached<T: Clone>(slot: &std::sync::Mutex<Option<(std::time::Instant, T)>>, fresh: std::time::Duration, read: impl FnOnce() -> T) -> T {
    let mut slot = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, value)) = slot.as_ref().filter(|(at, _)| at.elapsed() < fresh) {
        return value.clone();
    }
    let value = read();
    *slot = Some((std::time::Instant::now(), value.clone()));
    value
}

static INSTALLS: std::sync::Mutex<Option<(std::time::Instant, (Vec<crate::installed::Installed>, Hints))>> = std::sync::Mutex::new(None);

/// The Start Menu programs (with their icons, the slow part) and the install records, reused for 20 seconds.
pub fn installs() -> (Vec<crate::installed::Installed>, Hints) {
    cached(&INSTALLS, std::time::Duration::from_secs(20), || {
        #[cfg(windows)]
        let hints = sys::hints();
        #[cfg(not(windows))]
        let hints = Hints::default();
        (crate::installed::scan(), hints)
    })
}

/// Where a KNOWN program is installed: the Start Menu list, the install records of Windows, the usual paths, and
/// last a Microsoft Store package.
pub fn locate(known: &Known, installed: &[crate::installed::Installed], hints: &Hints) -> Option<(String, Option<String>)> {
    // The scan is cached. A removed shortcut target or an execution alias (notably Telegram.exe)
    // must not shadow a working install. Resolve Store installs from the package registry below.
    let usable = |path: &Path| path.is_absolute() && !windows_apps_path(path) && path.is_file();
    if let Some(app) = known.exe_names().find_map(|name| installed.iter().find(|a| {
        file_name_is(&a.path, name) && usable(Path::new(&a.path))
    })) {
        return Some((app.path.clone(), app.icon.clone()));
    }
    let recorded = known.exe_names().find_map(|name| {
        hints.exes.iter().find(|p| file_name_is(&p.to_string_lossy(), name) && usable(p)).cloned()
            .or_else(|| hints.dirs.iter().map(|d| d.join(name)).find(|p| usable(p)))
    });
    // A shortcut or DisplayIcon can point at the sidecar. It is only a hint for the GUI's folder.
    let sibling = || {
        if known.id != "cockpit" { return None; }
        installed.iter().map(|a| Path::new(&a.path)).chain(hints.exes.iter().map(PathBuf::as_path))
            .filter(|p| is_cockpit_helper(p))
            .map(|p| p.with_file_name(known.exe))
            .find(|p| usable(p))
    };
    let usual = || known.paths.iter().find_map(|rel| {
        let (var, rest) = rel.split_once('\\')?;
        let path = PathBuf::from(std::env::var_os(var)?).join(rest);
        usable(&path).then_some(path)
    });
    if let Some(path) = recorded.or_else(sibling).or_else(usual) {
        return Some((path.display().to_string(), None));
    }
    store_root(known).map(|(pkg, root)| (root.join(pkg.exe).display().to_string(), store_logo(&root)))
}

pub fn is_cockpit_helper(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("cockpit-cli-bundled.exe"))
}

fn windows_apps_path(path: &Path) -> bool {
    path.iter().any(|part| part.eq_ignore_ascii_case("WindowsApps"))
}

/// The exe in a registry path value: `"C:\x\app.exe",0`, `C:\x\app.exe,1`, `%LOCALAPPDATA%\x\app.exe`.
#[cfg(any(windows, test))]
pub fn icon_exe(value: &str) -> Option<PathBuf> {
    let v = value.trim();
    let v = match v.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => v.rsplit_once(',')
            .filter(|(_, n)| n.trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()))
            .map_or(v, |(path, _)| path),
    };
    let path = expand_env(v.trim());
    path.to_ascii_lowercase().ends_with(".exe").then(|| PathBuf::from(path))
}

/// `%NAME%` replaced by the environment variable (left as it is when the variable is not set).
#[cfg(any(windows, test))]
fn expand_env(s: &str) -> String {
    let (mut out, mut rest) = (String::new(), s);
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%').filter(|&j| j > 0).and_then(|j| std::env::var(&after[..j]).ok().map(|v| (j, v))) {
            Some((j, value)) => {
                out.push_str(&value);
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The version in a Store package's full name (`Claude_4.23118.0.0_x64__pzs8sxrjxfjjc`) when the package is `pkg`.
fn package_version(full: &str, pkg: &Package) -> Option<Vec<u32>> {
    let parts: Vec<&str> = full.split('_').collect();
    if parts.len() != 5 || !parts[0].eq_ignore_ascii_case(pkg.name) || !parts[4].eq_ignore_ascii_case(pkg.publisher) {
        return None;
    }
    parts[1].split('.').map(|n| n.parse().ok()).collect()
}

/// The folder of the newest registered version of `pkg` (full name, folder) whose program is in place.
#[cfg(any(windows, test))]
pub fn pick_package(found: &[(String, PathBuf)], pkg: &Package) -> Option<PathBuf> {
    found.iter()
        .filter_map(|(full, root)| package_version(full, pkg).map(|v| (v, root)))
        .filter(|(_, root)| root.join(pkg.exe).is_file())
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, root)| root.clone())
}

fn alias_path(pkg: &Package) -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"Microsoft\WindowsApps").join(pkg.alias))
}

/// Discovery and firewall rules use the registered package even if the user disabled the launch alias.
#[cfg(windows)]
fn store_root(known: &Known) -> Option<(&Package, PathBuf)> {
    let pkg = known.package.as_ref()?;
    let root = sys::package_root(pkg)?;
    Some((pkg, root))
}

#[cfg(not(windows))]
fn store_root(_: &Known) -> Option<(&Package, PathBuf)> {
    None
}

/// `exe` lies inside the folder of a Store package of our list (Claude's helpers under app\resources: the ssh broker,
/// the cowork service…): strict mode may close them like the program itself (admin-14, VM: they made the whole
/// card refuse strict).
pub fn in_known_package(exe: &Path) -> bool {
    let Ok(exe) = dunce::canonicalize(exe) else { return false };
    let exe = exe.to_string_lossy().to_lowercase();
    KNOWN.iter().any(|k| store_root(k).and_then(|(_, root)| dunce::canonicalize(root).ok())
        .is_some_and(|root| exe.starts_with(&format!("{}\\", root.to_string_lossy().to_lowercase()))))
}

/// Resolve the same install for launch, shortcuts and strict mode. An explicit selection never
/// silently switches to another copy. Execution aliases cannot themselves be canonicalized.
pub fn resolve_exe(tool: &str, path: Option<&str>) -> Result<PathBuf, String> {
    resolve_with(tool, path, installs)
}

fn resolve_with(tool: &str, path: Option<&str>, scan: impl FnOnce() -> (Vec<crate::installed::Installed>, Hints)) -> Result<PathBuf, String> {
    let known = KNOWN.iter().find(|k| k.id == tool);
    let selected = tool.strip_prefix("app:").filter(|p| !p.is_empty());
    let path = match path.filter(|p| !p.trim().is_empty()).or(selected) {
        Some(path) => {
            if selected.is_some_and(|p| exe_key(Path::new(p)) != exe_key(Path::new(path))) {
                return Err("Путь не соответствует выбранной программе.".into());
            }
            PathBuf::from(path)
        }
        None => {
            let k = known.ok_or("Не указана программа.")?;
            let (installed, hints) = scan();
            let (path, _) = locate(k, &installed, &hints).ok_or_else(|| format!("{} не найден. Проверь установку программы.", k.name))?;
            PathBuf::from(path)
        }
    };
    if !path.is_absolute() { return Err("Укажи полный путь к программе.".into()); }
    let alias = KNOWN.iter().find(|k| k.package.as_ref().and_then(alias_path).is_some_and(|a| exe_key(&a) == exe_key(&path)));
    let path = if let Some(owner) = alias {
        if known.is_some_and(|k| k.id != owner.id) { return Err("Псевдоним принадлежит другой программе.".into()); }
        let (pkg, root) = store_root(owner).ok_or("Не найден установленный пакет Microsoft Store.")?;
        root.join(pkg.exe)
    } else {
        path
    };
    let exe = dunce::canonicalize(&path).map_err(|_| "Программа не найдена. Обнови список программ.")?;
    if is_cockpit_helper(&exe) { return Err("Выбери cockpit-tools.exe, а не вспомогательную программу.".into()); }
    if let Some(k) = known {
        if !k.exe_names().any(|name| file_name_is(&exe.to_string_lossy(), name)) {
            return Err(format!("Это не {}", k.name));
        }
    }
    Ok(exe)
}

/// Never run the package binary directly if the registered version or its alias changed.
pub fn launch_alias(exe: &Path) -> Result<Option<PathBuf>, String> {
    if !windows_apps_path(exe) { return Ok(None); }
    for k in KNOWN.iter().filter(|k| file_name_is(&exe.to_string_lossy(), k.exe)) {
        let Some((pkg, root)) = store_root(k) else { continue };
        let real = dunce::canonicalize(root.join(pkg.exe)).map_err(|_| "Не удалось проверить пакет Microsoft Store.")?;
        if exe_key(&real) != exe_key(exe) { continue; }
        let alias = alias_path(pkg).filter(|path| sys_alias_matches(path, pkg, &real))
            .ok_or_else(|| format!("Включи псевдоним {} для {} в параметрах Windows и повтори запуск.", pkg.alias, k.name))?;
        return Ok(Some(alias));
    }
    Err("Не удалось подтвердить программу Microsoft Store. Обнови список программ.".into())
}

#[cfg(not(windows))]
fn sys_alias_matches(_: &Path, _: &Package, _: &Path) -> bool { false }

#[cfg(windows)]
fn sys_alias_matches(alias: &Path, pkg: &Package, exe: &Path) -> bool {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT, System::IO::DeviceIoControl};
    const FSCTL_GET_REPARSE_POINT: u32 = 0x900a8;
    // Read the alias itself, without following a link in the user-writable WindowsApps directory.
    let Ok(file) = std::fs::File::options().access_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(alias) else {
        return false;
    };
    let mut data = [0u8; 16 * 1024];
    let mut size = 0;
    let ok = unsafe {
        DeviceIoControl(file.as_raw_handle().cast(), FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0,
            data.as_mut_ptr().cast(), data.len() as u32, &mut size, std::ptr::null_mut())
    };
    ok != 0 && alias_matches(&data[..size as usize], pkg, exe)
}

#[cfg(windows)]
fn alias_matches(data: &[u8], pkg: &Package, exe: &Path) -> bool {
    // IO_REPARSE_TAG_APPEXECLINK, header and version, then NUL-terminated UTF-16 strings:
    // package family, application id, executable. An alias can be reassigned to another package.
    if data.len() < 12 || data[..4] != 0x8000001bu32.to_le_bytes() { return false; }
    let len = u16::from_le_bytes([data[4], data[5]]) as usize;
    if len < 4 || len % 2 != 0 || len + 8 != data.len() { return false; }
    let words: Vec<_> = data[12..].chunks_exact(2).map(|w| u16::from_le_bytes([w[0], w[1]])).collect();
    let mut fields = words.split(|w| *w == 0).map(String::from_utf16_lossy);
    let family = format!("{}_{}", pkg.name, pkg.publisher);
    fields.next().is_some_and(|s| s.eq_ignore_ascii_case(&family))
        && fields.nth(1).is_some_and(|s| exe_key(Path::new(&s)) == exe_key(exe))
}

/// A Store package's logo as a PNG data URL: the one the Start Menu shows (unplated, biggest).
fn store_logo(root: &Path) -> Option<String> {
    use base64::Engine;
    let (_, best) = std::fs::read_dir(root.join("assets")).ok()?.filter_map(Result::ok).filter_map(|entry| {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        (name.starts_with("square44x44logo") && name.ends_with(".png")).then(|| {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0).min(1 << 30);
            ((u64::from(name.contains("_altform-unplated")) << 41) | (u64::from(name.contains("targetsize-256")) << 40) | size, entry.path())
        })
    }).max_by_key(|(score, _)| *score)?;
    let bytes = std::fs::read(best).ok()?;
    (bytes.len() < 512 * 1024).then(|| format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes)))
}

fn file_name_is(path: &str, exe: &str) -> bool {
    Path::new(path).file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(exe))
}

/// Which of CLIS are on PATH (.exe, .cmd, .bat, .ps1 on Windows).
pub fn clis_on_path() -> Vec<&'static str> {
    CLIS.iter().copied().filter(|name| cli_on_path(name).is_some()).collect()
}

pub fn cli_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: &[&str] = if cfg!(windows) { &["exe", "cmd", "bat", "ps1"] } else { &[""] };
    std::env::split_paths(&path).filter(|dir| dir.is_absolute()).find_map(|dir| {
        exts.iter().map(|ext| {
            if ext.is_empty() { dir.join(name) } else { dir.join(format!("{name}.{ext}")) }
        }).find(|file| file.is_file())
    })
}

/// JetBrains IDE launchers, for programs installed without `product-info.json` next to them.
const JETBRAINS: &[&str] = &["idea64", "pycharm64", "webstorm64", "goland64", "rider64", "clion64", "phpstorm64",
    "rubymine64", "datagrip64", "studio64"];

/// An installed program that is a code editor: the VS Code family (`resources\app\product.json` next to the exe) or a
/// JetBrains IDE (`product-info.json` above its `bin`, or a known launcher name). Only looks at files.
pub fn is_ide(exe: &Path) -> bool {
    let Some(dir) = exe.parent() else { return false };
    if dir.join("resources").join("app").join("product.json").is_file() {
        return true;
    }
    let stem = exe.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    JETBRAINS.contains(&stem.as_str())
        || (dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("bin"))
            && dir.parent().is_some_and(|root| root.join("product-info.json").is_file()))
}

// ---------- the terminal: a private PowerShell and the console tools its strict mode closes

/// Where the console tools of this computer are (see `terminal_exes`).
#[derive(Default)]
pub struct ConsoleTools {
    /// the terminal's private PowerShell copy (`private_powershell`)
    pub powershell: PathBuf,
    /// the PATH folders, in order
    pub path: Vec<PathBuf>,
    /// the console agents' own exes with their short names (claude, codex, grok)
    pub agents: Vec<(&'static str, PathBuf)>,
    /// True when collecting console agent executables hit an error, limit or ambiguity (#251, #253).
    pub agents_incomplete: bool,
    /// Git install folders to look in besides the ones git.exe on PATH leads to
    pub git_roots: Vec<PathBuf>,
    /// tools known by their place rather than by PATH (opencode from npm)
    pub extra: Vec<(&'static str, PathBuf)>,
    /// %LOCALAPPDATA%\Microsoft\WindowsApps: the Store's `python.exe` there is a stub, never the real program
    pub windows_apps: Option<PathBuf>,
}

/// Git's own programs that open connections, under a Git install folder: the remote helpers, git.exe itself (the
/// git:// protocol), the credential manager (its sign-in), Git LFS, then Git's ssh. Git for Windows keeps them in
/// one of its toolchain folders (`ucrt64` in new versions, `mingw64` in older ones, `clangarm64` on ARM).
fn git_network(root: &Path) -> Vec<(&'static str, PathBuf)> {
    const TOOLCHAINS: &[&str] = &["ucrt64", "mingw64", "clangarm64", "mingw32"];
    const CORE: &[&str] = &["git-remote-https.exe", "git-remote-http.exe", "git-remote-ftps.exe", "git-remote-ftp.exe",
        "git-http-fetch.exe", "git-http-push.exe", "git-imap-send.exe", "git-credential-manager.exe"];
    const BIN: &[&str] = &["git.exe", "git-credential-manager.exe", "git-lfs.exe"];
    let mut out = Vec::new();
    for toolchain in TOOLCHAINS.iter().map(|t| root.join(t)) {
        out.extend(CORE.iter().map(|exe| ("git", toolchain.join("libexec").join("git-core").join(exe))));
        out.extend(BIN.iter().map(|exe| ("git", toolchain.join("bin").join(exe))));
    }
    out.push(("ssh", root.join("usr").join("bin").join("ssh.exe")));
    out
}

/// Every exe the terminal's strict mode closes, with a short name for each: the private PowerShell first, then node,
/// Git's network programs, python, uv, gh, bun, deno, the console agents and opencode. Only real files, as real
/// paths, each once, and only those `allowed` (strict mode never goes on Windows' own programs or on Antidex).
/// Returns `(exes, complete)`: `complete` is `false` when deduplication or agent discovery could not prove the full set (#251).
pub fn terminal_exes_checked(tools: &ConsoleTools, allowed: impl Fn(&Path) -> bool) -> (Vec<(&'static str, PathBuf)>, bool) {
    let mut out: Vec<(&'static str, PathBuf)> = Vec::new();
    let complete = std::cell::Cell::new(!tools.agents_incomplete);
    let mut add = |label: &'static str, path: &Path| {
        if !path.is_file() {
            return;
        }
        let Ok(real) = dunce::canonicalize(path) else {
            complete.set(false);
            return;
        };
        let key = exe_key(&real);
        if allowed(&real) && !out.iter().any(|(_, p)| exe_key(p) == key) {
            out.push((label, real));
        }
    };
    add("PowerShell", &tools.powershell);
    let folder = |dir: &Path| exe_key(dir).trim_end_matches('\\').to_owned();
    let stub_dir = tools.windows_apps.as_deref().map(folder);
    let dirs: Vec<&PathBuf> = tools.path.iter()
        .filter(|dir| dir.is_absolute() && stub_dir.as_ref() != Some(&folder(dir)))
        .collect();
    // Deduplicate canonical paths before applying the per-tool cap so duplicate PATH entries cannot
    // crowd out another installed copy; hitting the cap marks the scan incomplete (#251).
    let on_path = |name: &str| -> Vec<PathBuf> {
        let mut unique: Vec<PathBuf> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for dir in &dirs {
            let candidate = dir.join(name);
            if !candidate.is_file() {
                continue;
            }
            let Ok(real) = dunce::canonicalize(&candidate) else {
                complete.set(false);
                continue;
            };
            if seen.insert(exe_key(&real)) {
                if unique.len() >= 8 {
                    complete.set(false);
                    break;
                }
                unique.push(real);
            }
        }
        unique
    };
    for exe in on_path("node.exe") {
        add("node", &exe);
    }
    let mut git_roots: Vec<PathBuf> = Vec::new();
    for dir in dirs.iter().filter(|dir| dir.join("git.exe").is_file()) {
        // git.exe on PATH is in `<git>\cmd`, `<git>\bin` or `<git>\mingw64\bin`
        git_roots.extend(dir.ancestors().skip(1).take(2).map(Path::to_path_buf));
    }
    git_roots.extend(tools.git_roots.iter().cloned());
    for root in &git_roots {
        for (label, exe) in git_network(root) {
            add(label, &exe);
        }
    }
    for (label, name) in [("python", "python.exe"), ("python", "pythonw.exe"), ("uv", "uv.exe"), ("gh", "gh.exe"),
                          ("bun", "bun.exe"), ("deno", "deno.exe")] {
        for exe in on_path(name) {
            add(label, &exe);
        }
    }
    for (label, exe) in &tools.agents {
        add(label, exe);
    }
    for exe in on_path("opencode.exe") {
        add("opencode", &exe);
    }
    for (label, exe) in &tools.extra {
        add(label, exe);
    }
    (out, complete.get())
}

#[cfg(all(windows, test))]
pub fn terminal_exes(tools: &ConsoleTools, allowed: impl Fn(&Path) -> bool) -> Vec<(&'static str, PathBuf)> {
    terminal_exes_checked(tools, allowed).0
}

/// The short names of a terminal exe set, each once, in order.
pub fn covers(exes: &[(&'static str, PathBuf)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (label, _) in exes {
        if !out.iter().any(|l| l == label) {
            out.push((*label).to_string());
        }
    }
    out
}

/// Copies `source` to `dest` unless `dest` already has its size and modification time. A copy that is in use (an
/// open terminal) cannot be replaced on Windows: then the old one stays and is used until the next start.
fn refresh_copy(source: &Path, dest: &Path) -> std::io::Result<()> {
    let want = std::fs::metadata(source)?;
    let mtime = want.modified()?;
    if std::fs::metadata(dest).is_ok_and(|have| have.len() == want.len() && have.modified().ok() == Some(mtime)) {
        return Ok(());
    }
    let dir = dest.parent().ok_or_else(|| std::io::Error::other("no folder"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let copied = (|| {
        std::fs::copy(source, &tmp)?;
        std::fs::File::options().write(true).open(&tmp)?.set_modified(mtime)?;
        std::fs::rename(&tmp, dest)
    })();
    if let Err(error) = copied {
        let _ = std::fs::remove_file(&tmp);
        if !dest.is_file() {
            return Err(error);
        }
    }
    Ok(())
}

/// The terminal's own copy of Windows PowerShell in `dir`, made or refreshed from `system` (refreshed when its size or
/// time changes, e.g. after a Windows update). A firewall rule on the copy closes PowerShell's own requests
/// (Invoke-WebRequest) without touching the system's PowerShell. It also takes `powershell.exe.config` (without it
/// .NET picks older TLS defaults) and the language resources; `$PSHOME` stays the system folder (read from the
/// registry), so modules and formats load as usual.
pub fn private_powershell(system: &Path, dir: &Path) -> std::io::Result<PathBuf> {
    let exe = dir.join("powershell.exe");
    refresh_copy(system, &exe)?;
    let Some(source_dir) = system.parent() else { return Ok(exe) };
    let _ = refresh_copy(&source_dir.join("powershell.exe.config"), &dir.join("powershell.exe.config"));
    for entry in std::fs::read_dir(source_dir).into_iter().flatten().flatten() {
        let mui = entry.path().join("powershell.exe.mui");
        if mui.is_file() {
            let _ = refresh_copy(&mui, &dir.join(entry.file_name()).join("powershell.exe.mui"));
        }
    }
    Ok(exe)
}

/// Only a configured proxy endpoint with a foreign listener is a local proxy leak.
/// Ordinary Electron IPC and language servers are not identified by port ranges.
#[cfg(test)]
pub fn classify(conns: &[(std::net::SocketAddr, u32, bool)], pids: &std::collections::HashSet<u32>, relay: u16) -> Traffic {
    classify_with_proxy(conns, pids, Some(relay), None)
}

#[cfg(any(windows, test))]
pub fn classify_with_proxy(conns: &[(std::net::SocketAddr, u32, bool)], pids: &std::collections::HashSet<u32>,
    relay: Option<u16>, foreign: Option<std::net::SocketAddr>) -> Traffic {
    let relay = relay.map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    let canonical = |addr: std::net::SocketAddr| std::net::SocketAddr::new(addr.ip().to_canonical(), addr.port());
    let foreign = foreign.map(canonical);
    let mut t = Traffic { alive: !pids.is_empty(), ..Default::default() };
    for (remote, pid, opening) in conns {
        if !pids.contains(pid) {
            continue;
        }
        let remote = canonical(*remote);
        if remote.ip().is_loopback() {
            if Some(remote) == relay {
                if !opening { t.via_proxy += 1; }
            } else if Some(remote) == foreign {
                t.foreign_proxy += 1;
            } else {
                t.local_ipc += 1;
            }
            continue;
        }
        if remote.ip().is_unspecified() {
            continue;
        }
        if *opening {
            t.attempts += 1;
            continue;
        }
        t.direct_count += 1;
        let s = remote.to_string();
        if t.direct.len() < 6 && !t.direct.contains(&s) {
            t.direct.push(s);
        }
    }
    t
}

// ---------- strict mode: Windows Firewall lets the program out only to this computer (the relay)

/// Every strict rule starts with this; one rule per executable.
pub const RULE_PREFIX: &str = "Antidex strict ";
/// Everything except loopback: 127.0.0.0/8, ::1 and IPv4-mapped 127.x stay allowed (the relay lives there).
#[cfg(any(windows, test))]
pub const REMOTE_NOT_LOOPBACK: &str = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::,\
::2-::ffff:7eff:ffff,::ffff:8000:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

/// Stable per-user installation tag derived from `LOCALAPPDATA` (matches `hooks.nsh` pre-uninstall cleanup, #306).
pub fn owner_tag() -> String {
    owner_tag_for(std::env::var("LOCALAPPDATA").ok().as_deref())
}

pub fn owner_tag_for(local_appdata: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let norm = local_appdata
        .map(|s| s.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".into());
    hex::encode(&Sha256::digest(norm.as_bytes())[..4])
}

/// The rule name for a program scoped to this installation's owner tag:
/// `Antidex strict <ownerTag>-<id>`, so another Windows user's uninstall never removes our rules (#306).
pub fn rule_name_for(owner: &str, tool: &str) -> String {
    let id: String = if tool.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && tool.len() <= 32 {
        tool.into()
    } else {
        use sha2::{Digest, Sha256};
        hex::encode(&Sha256::digest(tool.as_bytes())[..6])
    };
    format!("{RULE_PREFIX}{owner}-{id}")
}

pub fn rule_name(tool: &str) -> String {
    rule_name_for(&owner_tag(), tool)
}

/// Derive the pre-#306 unscoped rule name (`Antidex strict <id>`) from an owner-scoped name
/// (`Antidex strict <8hex>-<id>`), so existing Windows upgrades recognize, migrate, and remove
/// their pre-upgrade firewall rules instead of stranding them.
pub fn legacy_name_of(scoped_name: &str) -> Option<String> {
    let rest = scoped_name.strip_prefix(RULE_PREFIX)?;
    let (tag, id) = rest.split_once('-')?;
    if tag.len() == 8 && tag.bytes().all(|b| b.is_ascii_hexdigit()) && !id.is_empty() {
        Some(format!("{RULE_PREFIX}{id}"))
    } else {
        None
    }
}

pub(crate) fn current_user_profile() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
            let appdata = local.parent()?;
            if local.file_name()?.eq_ignore_ascii_case("local")
                && appdata.file_name()?.eq_ignore_ascii_case("appdata")
            {
                appdata.parent().map(Path::to_path_buf)
            } else {
                None
            }
        })
}

/// True when `rule_path` lies strictly inside ANOTHER Windows user's profile directory
/// (e.g. `C:\Users\Bob\...` when the active profile is `C:\Users\Alice`). Shared locations
/// (`C:\Program Files\...`) and paths inside `user_profile` return `false`.
pub fn path_belongs_to_other_user(rule_path: &str, user_profile: Option<&Path>) -> bool {
    let Some(profile) = user_profile else { return false };
    let p = exe_key(Path::new(rule_path.trim()));
    let up_base = exe_key(profile).trim_end_matches('\\').to_owned();
    let Some((ur_base, _)) = up_base.rsplit_once('\\') else { return false };
    // Guard against drive roots like `c:` where `users_root` would match every path on the drive.
    if up_base.len() <= 3 || ur_base.len() <= 3 {
        return false;
    }
    let up = format!("{up_base}\\");
    let ur = format!("{ur_base}\\");
    p.starts_with(&ur) && !p.starts_with(&up)
}

fn squirrel_version(name: &std::ffi::OsStr) -> bool {
    let Some(version) = name.to_str().and_then(|name| name.strip_prefix("app-")) else { return false };
    let version = version.split_once('-').map_or(version, |(version, _)| version);
    let parts = version.split('.');
    parts.clone().count() == 3 && parts.into_iter().all(|part| {
        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn squirrel_exes(root: &Path, exe: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = vec![exe.to_path_buf()];
    let name = exe.file_name().unwrap_or_default();
    let mut add = |candidate: PathBuf| -> std::io::Result<()> {
        if exe_key(&candidate) == exe_key(exe) { return Ok(()); }
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.is_file() => {
                let resolved = dunce::canonicalize(&candidate)?;
                if exe_key(&resolved) == exe_key(&candidate) { out.push(resolved); }
            }
            Ok(_) => {},
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(error),
        }
        Ok(())
    };
    add(root.join(name))?;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if squirrel_version(&entry.file_name()) && entry.file_type()?.is_dir() {
            add(entry.path().join(name))?;
        }
    }
    Ok(out)
}

fn electron_install(dir: &Path) -> bool {
    let resources = dir.join("resources");
    std::fs::symlink_metadata(&resources).is_ok_and(|m| m.is_dir())
        && (std::fs::symlink_metadata(resources.join("app")).is_ok_and(|m| m.is_dir())
            || std::fs::symlink_metadata(resources.join("app.asar")).is_ok_and(|m| m.is_file()))
}

/// A second install can also be selected as an `app:<path>` card. Keep its proxy and helper policy.
pub fn known_for(tool: &str, exe: &Path) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.id == tool).or_else(|| {
        let name = exe.file_name()?;
        let known = KNOWN.iter().find(|k| k.exe_names().any(|alt| name.eq_ignore_ascii_case(alt)))?;
        // A filename alone (especially Code.exe or the nested devin.exe) does not
        // authorize scanning and stopping every executable in the parent folder.
        if matches!(known.id, "cockpit" | "telegram" | "chatgpt") {
            return Some(known);
        }
        let dir = exe.parent()?;
        (electron_install(dir) || helpers(known.id).iter().any(|rel| {
            std::fs::symlink_metadata(dir.join(rel)).is_ok_and(|m| m.is_file())
        })).then_some(known)
    })
}

fn bundled_exes(dir: &Path, exe: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    package_exes(dir, 0, &mut found).map_err(|_| "Не удалось проверить файлы программы.")?;
    if found.len() > 150 { return Err("Не удалось проверить все исполняемые файлы программы.".into()); }
    let mut exes = vec![exe.to_path_buf()];
    let main = exe_key(exe);
    for path in found {
        let real = dunce::canonicalize(&path).map_err(|_| "Не удалось проверить файлы программы.")?;
        if exe_key(&real) != exe_key(&path) { return Err("Файл программы оказался ссылкой.".into()); }
        if exe_key(&real) != main { exes.push(real); }
    }
    exes[1..].sort();
    Ok(exes)
}

/// A selected executable owns only its own path. The known Squirrel installation also has versioned Claude.exe
/// entries at fixed relative paths, which can run after the root launcher has exited.
pub fn verified_exes(exe: &Path, known: Option<&Known>) -> Result<Vec<PathBuf>, String> {
    if let Some(known) = known {
        if !exe.file_name().is_some_and(|name| known.exe_names().any(|alt| name.eq_ignore_ascii_case(alt))) {
            return Err(format!("Это не {}", known.name));
        }
    }
    let standalone = || {
        // a known Electron editor in its own install folder (resources\app or app.asar next to it): every program in
        // that folder (up to the walk's limits, past them strict mode is refused). Bundled agents ignore the proxy settings (admin-14, VM: Windsurf's
        // resources\app\extensions\windsurf\devin\bin\devin.exe went straight out), and so do tunnels, sandboxes, rg…
        if let (Some(_), Some(dir)) = (known.filter(|k| !matches!(k.id, "cockpit" | "telegram")), exe.parent()) {
            if electron_install(dir) {
                return bundled_exes(dir, exe);
            }
        }
        let mut exes = vec![exe.to_path_buf()];
        if let (Some(known), Some(dir)) = (known, exe.parent()) {
            for rel in helpers(known.id) {
                let path = dir.join(rel);
                // Missing optional sidecars are fine. Never follow one outside the installation
                // or silently claim coverage for a file we couldn't inspect.
                let invalid = || format!("Не удалось проверить вспомогательную программу {rel}.");
                match std::fs::symlink_metadata(&path) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Ok(meta) if meta.is_file() => {}
                    _ => return Err(invalid()),
                }
                let real = dunce::canonicalize(&path).map_err(|_| invalid())?;
                if exe_key(&real) != exe_key(&path) { return Err(invalid()); }
                exes.push(real);
            }
        }
        Ok(exes)
    };
    // a Store package of our list (app\Claude.exe, app\ChatGPT.exe): every program in its app folder, at any depth (the
    // ssh broker, the cowork and sandbox services, codex.exe, node…), found again per version since the folder name
    // holds it (admin-14, VM: a helper left open reached the net directly)
    if let Some(app) = exe.parent().filter(|dir| dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("app"))) {
        let package = known.and_then(|k| k.package.as_ref());
        let in_package = app.parent().and_then(|root| root.file_name()).is_some_and(|name| {
            package.is_some_and(|pkg| package_version(&name.to_string_lossy(), pkg).is_some())
        });
        if in_package {
            return bundled_exes(app, exe);
        }
    }
    if !known.is_some_and(|known| known.id == "claude") { return standalone(); }
    let Some(local) = std::env::var_os("LOCALAPPDATA") else { return standalone() };
    let Ok(local) = dunce::canonicalize(local) else { return standalone() };
    let root = local.join("AnthropicClaude");
    let belongs = exe.parent().is_some_and(|dir| exe_key(dir) == exe_key(&root) || (
        dir.file_name().is_some_and(squirrel_version) && dir.parent().is_some_and(|parent| exe_key(parent) == exe_key(&root))));
    if !belongs { return standalone(); }
    let exes = squirrel_exes(&root, exe).map_err(|_| "Не удалось проверить файлы программы.")?;
    if exes.len() > 80 { return Err("Не удалось проверить все исполняемые файлы программы.".into()); }
    Ok(exes)
}

/// Every `*.exe` under `dir` (a package's or an editor's own files; links are not followed). Past 32 folders deep or 200
/// programs it is an error, `out` keeping what was found: the callers refuse strict mode then (or, for Antidex's own
/// Node, keep the partial list), never take a partial list for the whole one.
pub(crate) fn package_exes(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > 32 {
        return Err(std::io::Error::other("folders too deep"));
    }
    for entry in std::fs::read_dir(dir)? {
        if out.len() > 200 {
            return Err(std::io::Error::other("too many programs"));
        }
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            package_exes(&path, depth + 1, out)?;
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
            out.push(path);
        }
    }
    Ok(())
}

/// Strict mode never goes on Antidex itself (it IS the proxy: blocking it cuts every program off) nor on Windows'
/// own programs (they would break the system).
pub fn strict_allowed(exe: &Path, antidex: &Path) -> Result<(), String> {
    // compared as real paths: `C:/Windows/...`, `c:\WINDOWS\...`, 8.3 short names and links all mean the same file
    // (a path too long for the short form keeps its `\\?\` prefix: dropped so the folder checks below still match)
    let lower = |p: &Path| {
        let s = dunce::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().replace('/', "\\").to_lowercase();
        s.strip_prefix(r"\\?\unc\").map(|r| format!(r"\\{r}")).or_else(|| s.strip_prefix(r"\\?\").map(str::to_owned)).unwrap_or(s)
    };
    let (e, a) = (lower(exe), lower(antidex));
    let antidex_dir = antidex.parent().map(lower).unwrap_or_default();
    if e == a || (!antidex_dir.is_empty() && e.starts_with(&format!("{antidex_dir}\\"))) {
        return Err("Для самого Antidex строгий режим нельзя: он и есть прокси.".into());
    }
    let env = |var: &str, default: &str| lower(&std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| default.into()));
    // A Store install of a program from our list (Claude) is an ordinary desktop program inside its package folder:
    // its exe can be closed like any other (a new version means a new path: the rule then shows as stale).
    let store = format!("{}\\windowsapps\\", env("ProgramFiles", r"C:\Program Files"));
    if e.starts_with(&store) && in_known_package(exe) {
        return Ok(());
    }
    // Windows itself, Defender and the other Microsoft parts in ProgramData, Store apps
    let system = [
        env("SystemRoot", r"C:\Windows"),
        format!("{}\\microsoft", env("ProgramData", r"C:\ProgramData")),
        format!("{}\\windowsapps", env("ProgramFiles", r"C:\Program Files")),
    ];
    if system.iter().any(|dir| e.starts_with(&format!("{dir}\\"))) {
        return Err("Системные программы Windows так закрывать нельзя: это может сломать систему.".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictStatus {
    Off,
    On,
    Stale,
    Unknown,
}

#[derive(Default, Clone, serde::Deserialize)]
pub struct Firewall {
    enabled: bool,
    #[serde(default)]
    excluded_active: bool,
    rules: Vec<FirewallRule>,
}

/// Snapshot of a running process bound to a restart confirmation (#370).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg(any(windows, test))]
pub struct ProcessIdentity {
    pub pid: u32,
    pub exe: String,
    pub created: u64,
}

/// Keep the process object even after the child has been reaped. Its exit
/// time bounds which children an already-closed launcher could have started.
#[derive(Clone, Default)]
pub struct LaunchStamp {
    #[cfg(windows)]
    pub created: u64,
    #[cfg(windows)]
    handle: Option<std::sync::Arc<std::os::windows::io::OwnedHandle>>,
}

/// Verify that every currently matching process belongs to the user-confirmed set (#370).
/// Any new instance or recycled PID fails closed without killing unconfirmed processes.
#[cfg(any(windows, test))]
pub fn check_restart_targets(current: &[ProcessIdentity], allowed: &[ProcessIdentity]) -> Result<Vec<ProcessIdentity>, String> {
    if current.iter().any(|proc| !allowed.contains(proc)) {
        return Err("Появился новый экземпляр программы, закрытие которого ты не подтверждал. Перезапуск остановлен — закрой программу вручную и запусти снова.".into());
    }
    Ok(current.to_vec())
}

#[derive(Clone, serde::Deserialize)]
struct FirewallRule {
    name: String,
    path: String,
    blocking: bool,
}

pub fn exe_key(path: &Path) -> String {
    let path = path.to_string_lossy().replace('/', "\\").to_lowercase();
    path.strip_prefix(r"\\?\unc\").map(|rest| format!(r"\\{rest}"))
        .unwrap_or_else(|| path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned())
}

fn rule_matches_name(rule_name: &str, target: &str) -> bool {
    let rn = rule_name.to_ascii_lowercase();
    let t = target.to_ascii_lowercase();
    let prefix = format!("{t} ");
    rn == t || rn.starts_with(&prefix)
}

fn rule_matches_for_user(rule: &FirewallRule, name: &str, user_profile: Option<&Path>) -> bool {
    if rule_matches_name(&rule.name, name) {
        return true;
    }
    if let Some(legacy) = legacy_name_of(name) {
        if rule_matches_name(&rule.name, &legacy) && !path_belongs_to_other_user(&rule.path, user_profile) {
            return true;
        }
    }
    false
}

fn strict_status_for_user(firewall: Option<&Firewall>, name: &str, exes: Option<&[PathBuf]>, user_profile: Option<&Path>) -> StrictStatus {
    let (Some(firewall), Some(exes)) = (firewall, exes.filter(|paths| !paths.is_empty())) else {
        return StrictStatus::Unknown;
    };
    let mut missing: std::collections::HashSet<_> = exes.iter().map(|exe| exe_key(exe)).collect();
    let mut present = false;
    for rule in firewall.rules.iter().filter(|rule| rule_matches_for_user(rule, name, user_profile)) {
        present = true;
        // Exactly one effective rule per exe. A leftover generation can cover the same path.
        if !rule.blocking || !missing.remove(&exe_key(Path::new(&rule.path))) {
            return StrictStatus::Stale;
        }
    }
    if !present {
        return StrictStatus::Off;
    }
    if firewall.enabled && !firewall.excluded_active && missing.is_empty() {
        StrictStatus::On
    } else {
        StrictStatus::Stale
    }
}

pub fn strict_status(firewall: Option<&Firewall>, name: &str, exes: Option<&[PathBuf]>) -> StrictStatus {
    strict_status_for_user(firewall, name, exes, current_user_profile().as_deref())
}

fn rules_present_for_user(firewall: &Firewall, name: &str, user_profile: Option<&Path>) -> bool {
    firewall.rules.iter().any(|rule| rule_matches_for_user(rule, name, user_profile))
}

/// Whether any rule of the set `name` (or its pre-#306 legacy counterpart for this user) is installed.
pub fn rules_present(firewall: &Firewall, name: &str) -> bool {
    rules_present_for_user(firewall, name, current_user_profile().as_deref())
}

/// A rule set's status also when the program's exes are not known (it is gone, or its path is not valid): off
/// without rules, otherwise not what it should be.
pub fn current_status(firewall: Option<&Firewall>, name: &str, exes: Option<&[PathBuf]>) -> StrictStatus {
    match (firewall, exes.filter(|paths| !paths.is_empty())) {
        (None, _) => StrictStatus::Unknown,
        (Some(firewall), Some(exes)) => strict_status(Some(firewall), name, Some(exes)),
        (Some(firewall), None) if rules_present(firewall, name) => StrictStatus::Stale,
        (Some(_), None) => StrictStatus::Off,
    }
}

/// The data for one elevated run of `strict-change.ps1`: every rule set to replace, each with its own generation (an
/// empty exe list removes the set). Rule names must be ours, each set once, and every path an absolute exe.
#[cfg(any(windows, test))]
pub fn change_data(changes: &[(String, Vec<PathBuf>)], generation: impl FnMut() -> String) -> Result<serde_json::Value, String> {
    change_data_for_user(changes, current_user_profile().as_deref(), generation)
}

#[cfg(any(windows, test))]
fn change_data_for_user(
    changes: &[(String, Vec<PathBuf>)],
    user_profile: Option<&Path>,
    mut generation: impl FnMut() -> String,
) -> Result<serde_json::Value, String> {
    let bad = || "Недопустимые параметры правила брандмауэра".to_string();
    if changes.is_empty() {
        return Err(bad());
    }
    let mut names = std::collections::HashSet::new();
    let mut list = Vec::new();
    for (name, exes) in changes {
        let id = name.strip_prefix(RULE_PREFIX).unwrap_or_default();
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || !names.insert(name.to_ascii_lowercase()) {
            return Err(bad());
        }
        let paths = exes.iter().map(|p| {
            let exe = p.is_absolute() && p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
            p.to_str().filter(|_| exe).map(str::to_owned).ok_or_else(bad)
        }).collect::<Result<Vec<_>, _>>()?;
        let legacy_name = legacy_name_of(name);
        list.push(serde_json::json!({
            "name": name,
            "legacy_name": legacy_name,
            "paths": paths,
            "generation": generation(),
        }));
    }
    let (user_profile_val, users_root_val) = user_profile
        .and_then(|p| {
            let up = p.to_str()?.trim().trim_end_matches(['\\', '/']).to_owned();
            let (ur, _) = up.rsplit_once(['\\', '/'])?;
            let ur = ur.trim_end_matches(['\\', '/']).to_owned();
            (up.len() > 3 && ur.len() > 3).then_some((up, ur))
        })
        .map(|(up, ur)| (serde_json::Value::String(up), serde_json::Value::String(ur)))
        .unwrap_or((serde_json::Value::Null, serde_json::Value::Null));
    Ok(serde_json::json!({
        "remote": REMOTE_NOT_LOOPBACK,
        "user_profile": user_profile_val,
        "users_root": users_root_val,
        "changes": list,
    }))
}

/// The PowerShell lines that load the change data into `$data`: inline as base64, or, when it is too long for one
/// command line, from `file`, checked against its SHA-256 (part of the elevated command itself) so nothing can swap
/// the file before the elevated helper reads it. The bytes that are checked are the bytes that are used.
#[cfg(windows)]
pub fn data_loader(data: &[u8], file: Option<&str>) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let Some(file) = file else {
        return format!("$data = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))) -ErrorAction Stop\n",
            STANDARD.encode(data));
    };
    use sha2::{Digest, Sha256};
    format!("$bytes = [IO.File]::ReadAllBytes([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))\n\
             $hash = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object {{ $_.ToString('x2') }})\n\
             if ($hash -ne '{}') {{ exit 3 }}\n\
             $data = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes)) -ErrorAction Stop\n",
        STANDARD.encode(file.as_bytes()), hex::encode(Sha256::digest(data)))
}

#[cfg(windows)]
pub mod sys {
    //! Processes and the TCP table through the Win32 API (no PowerShell, no console windows).
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;

    /// (pid, parent pid) of every process.
    pub fn processes() -> Vec<(u32, u32)> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot.cast()) };
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..unsafe { std::mem::zeroed() } };
        let mut out = Vec::new();
        let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle().cast(), &mut entry) };
        while ok != 0 {
            out.push((entry.th32ProcessID, entry.th32ParentProcessID));
            ok = unsafe { Process32NextW(snapshot.as_raw_handle().cast(), &mut entry) };
        }
        out
    }

    fn image_path(handle: &OwnedHandle) -> Option<PathBuf> {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle.as_raw_handle().cast(), 0, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }

    fn process_times(handle: &OwnedHandle) -> Option<(u64, u64)> {
        use windows_sys::Win32::Foundation::FILETIME;
        let mut created = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let ok = unsafe { GetProcessTimes(handle.as_raw_handle().cast(), &mut created, &mut exit, &mut kernel, &mut user) };
        let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        (ok != 0).then(|| (ticks(created), ticks(exit)))
    }

    fn creation_time(handle: &OwnedHandle) -> Option<u64> {
        process_times(handle).map(|(created, _)| created)
    }

    /// Called while the original Child still holds the process handle.
    pub fn launch_stamp(pid: u32) -> Option<super::LaunchStamp> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() { return None; }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
        let created = creation_time(&handle)?;
        Some(super::LaunchStamp { created, handle: Some(std::sync::Arc::new(handle)) })
    }

    pub fn process_identity(pid: u32) -> Option<super::ProcessIdentity> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() { return None; }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
        let exe = super::exe_key(&image_path(&handle)?);
        let created = creation_time(&handle)?;
        Some(super::ProcessIdentity { pid, exe, created })
    }

    /// Only query a second Cockpit instance when attributing a foreign-proxy
    /// connection. An unreadable command line never exempts a GUI process.
    pub fn cockpit_worker(id: &super::ProcessIdentity) -> bool {
        use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
        #[link(name = "ntdll")]
        extern "system" {
            fn NtQueryInformationProcess(process: HANDLE, class: u32, buffer: *mut std::ffi::c_void,
                length: u32, returned: *mut u32) -> i32;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id.pid) };
        if handle.is_null() { return false; }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        if creation_time(&handle) != Some(id.created) { return false; }
        // ProcessCommandLineInformation returns a UNICODE_STRING and its UTF-16
        // contents in the caller's buffer. Never dereference a foreign pointer.
        let mut bytes = vec![0usize; 65568 / std::mem::size_of::<usize>()];
        let mut used = 0;
        let status = unsafe { NtQueryInformationProcess(handle.as_raw_handle(), 60, bytes.as_mut_ptr().cast(),
            std::mem::size_of_val(bytes.as_slice()) as u32, &mut used) };
        if status < 0 || (used as usize) < std::mem::size_of::<UNICODE_STRING>() { return false; }
        let text = unsafe { &*bytes.as_ptr().cast::<UNICODE_STRING>() };
        let start = (text.Buffer as usize).wrapping_sub(bytes.as_ptr() as usize);
        let len = text.Length as usize;
        if start % 2 != 0 || len % 2 != 0 || start.saturating_add(len) > (used as usize).min(std::mem::size_of_val(bytes.as_slice())) {
            return false;
        }
        let words = unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<u16>().add(start / 2), len / 2) };
        String::from_utf16_lossy(words).split_whitespace().any(|arg| arg.trim_matches('"') == "--antigravity-background-worker")
    }

    pub fn matching_identities(verified: &[String]) -> Result<Vec<super::ProcessIdentity>, String> {
        if verified.is_empty() {
            return Ok(Vec::new());
        }
        let all = processes();
        if all.is_empty() {
            return Err("Не удалось проверить запущенные программы Windows.".into());
        }
        let me = std::process::id();
        Ok(all.into_iter()
            .filter(|(pid, _)| *pid != me)
            .filter_map(|(pid, _)| process_identity(pid))
            .filter(|id| verified.contains(&id.exe))
            .collect())
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() { return None; }
        image_path(&unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
    }

    /// Every process with its exe path (lower case), read once for a whole list.
    pub fn exes() -> Vec<(u32, String)> {
        processes().into_iter().filter_map(|(pid, _)| exe_path(pid).map(|p| (pid, super::exe_key(&p)))).collect()
    }

    pub fn matching_pids(exes: &[(u32, String)], verified: &[String]) -> HashSet<u32> {
        exes.iter().filter(|(_, path)| verified.contains(path)).map(|(pid, _)| *pid).collect()
    }

    /// Never let a verified path reintroduce a recycled root or its descendants.
    pub fn launched_processes(root: u32, stamp: &super::LaunchStamp, verified: &[String]) -> Result<Vec<super::ProcessIdentity>, String> {
        let all = processes();
        if all.is_empty() { return Err("Не удалось проверить запущенные программы Windows.".into()); }
        let ids: HashMap<_, _> = all.iter().filter_map(|&(pid, _)| process_identity(pid).map(|id| (pid, id))).collect();
        let exit = stamp.handle.as_ref().and_then(|handle| process_times(handle)).map(|(_, end)| end).filter(|end| *end != 0);
        let tree = tree_from(root, stamp.created, exit, &all, |pid| ids.get(&pid).map(|id| id.created));
        if tree.is_empty() { return Ok(Vec::new()); }
        Ok(ids.into_values().filter(|id| tree.contains(&id.pid)
            || (tree.contains(&root) && id.created >= stamp.created && verified.contains(&id.exe))).collect())
    }

    pub(super) fn tree_from(root: u32, created: u64, exit: Option<u64>, all: &[(u32, u32)],
        started: impl Fn(u32) -> Option<u64>) -> HashSet<u32> {
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for (pid, parent) in all {
            children.entry(*parent).or_default().push(*pid);
        }
        let mut out = HashSet::new();
        if all.iter().any(|&(pid, _)| pid == root) {
            if started(root) != Some(created) { return out; }
            out.insert(root);
        } else if exit.is_none() {
            return out;
        }
        let mut stack = vec![(root, created)];
        while let Some((parent, since)) = stack.pop() {
            for &pid in children.get(&parent).into_iter().flatten() {
                let Some(birth) = started(pid) else { continue };
                if birth < since || (parent == root && exit.is_some_and(|end| birth > end)) { continue; }
                if out.insert(pid) { stack.push((pid, birth)); }
            }
        }
        out
    }

    /// Windows PowerShell in the real system folder (not `%SystemRoot%`, which a parent process can change).
    pub fn system_powershell() -> Result<PathBuf, String> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buf = [0u16; 260];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return Err("Не найдена системная папка Windows".into());
        }
        Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]))
            .join(r"WindowsPowerShell\v1.0\powershell.exe"))
    }

    pub fn encoded_command(script: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>())
    }

    /// Read the effective profile flags and inspect the owned rules with the Windows Firewall API.
    pub fn strict_rules_now() -> Option<super::Firewall> {
        use std::os::windows::process::CommandExt;
        let script = format!("$remote = '{}'; $prefix = '{}'\n{}", super::REMOTE_NOT_LOOPBACK,
            super::RULE_PREFIX, include_str!("../windows/strict-status.ps1"));
        let mut command = std::process::Command::new(system_powershell().ok()?);
        command.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded_command(&script)])
            .creation_flags(0x08000000);
        let out = crate::process::output_within(&mut command, std::time::Duration::from_secs(30)).ok()?;
        out.status.success().then(|| serde_json::from_slice(&out.stdout).ok()).flatten()
    }

    /// One policy script for service and UAC. Keep the staging file alive until
    /// PowerShell has checked its SHA-256 and consumed those exact bytes.
    pub(crate) fn strict_command(change: &serde_json::Value) -> Result<(String, Option<tempfile::NamedTempFile>), String> {
        use std::io::Write;
        const LIMIT: usize = 30_000;
        let data = serde_json::to_vec(change).map_err(crate::e)?;
        let encode = |file| encoded_command(&(super::data_loader(&data, file) + include_str!("../windows/strict-change.ps1")));
        let inline = encode(None);
        if inline.len() <= LIMIT { return Ok((inline, None)); }
        let mut file = tempfile::NamedTempFile::new().map_err(crate::e)?;
        file.write_all(&data).map_err(crate::e)?;
        let name = file.path().to_str().ok_or("Слишком длинные пути для настройки брандмауэра")?;
        let command = encode(Some(name));
        if command.len() > LIMIT { return Err("Слишком длинные пути для настройки брандмауэра".into()); }
        Ok((command, Some(file)))
    }

    /// An error after submission is final. Only an unavailable helper allows elevation.
    pub fn run_elevated(changes: &[(String, Vec<PathBuf>)]) -> Result<u32, String> {
        if let Some(code) = crate::helper::set_strict_rules(changes)? { return Ok(code); }
        let change = super::change_data(changes, || uuid::Uuid::new_v4().simple().to_string())?;
        let (encoded, _file) = strict_command(&change)?;
        shell_runas(&format!("-WindowStyle Hidden -NoProfile -NonInteractive -EncodedCommand {encoded}"))
    }

    pub fn shell_runas(params: &str) -> Result<u32, String> {
        runas_exe(&system_powershell()?, params)
    }

    pub(crate) fn runas_exe(system: &std::path::Path, params: &str) -> Result<u32, String> {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
        let verb = wide("runas");
        let exe = wide(&system.to_string_lossy());
        let directory = wide(&system.parent().unwrap().to_string_lossy());
        let params = wide(params);
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = params.as_ptr();
        info.lpDirectory = directory.as_ptr();
        info.nShow = SW_HIDE;
        let started = unsafe { ShellExecuteExW(&mut info) } != 0;
        if !started {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            Err(if code == 1223 { "Ты отменил запрос прав администратора.".into() } else { format!("Не удалось запросить права администратора (код {code})") })
        } else if info.hProcess.is_null() {
            Err("Не удалось дождаться настройки брандмауэра".into())
        } else {
            // Hold the change lock until the elevated helper has finished.
            let waited = unsafe { WaitForSingleObject(info.hProcess, 120_000) };
            let mut code = 1u32;
            let exited = unsafe { GetExitCodeProcess(info.hProcess, &mut code) } != 0;
            unsafe { CloseHandle(info.hProcess) };
            if waited != WAIT_OBJECT_0 || !exited { Err("Не удалось проверить результат настройки брандмауэра".into()) }
            else { Ok(code) }
        }
    }

    pub fn strict_helper_result(code: u32) -> Result<(), String> {
        match code {
            0 => Ok(()),
            2 => Err("Не удалось подтвердить полный откат правил брандмауэра Windows. Проверь строгий режим перед запуском программ.".into()),
            3 => Err("Не удалось проверить целостность данных для настройки брандмауэра Windows.".into()),
            code => Err(format!("Брандмауэр Windows не применил все изменения (код {code}).")),
        }
    }

    // ---- registry (read only)

    use windows_sys::Win32::System::Registry::*;

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open(root: HKEY, path: &str, view: u32) -> Option<Key> {
        let mut key: HKEY = std::ptr::null_mut();
        (unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ | view, &mut key) } == 0).then_some(Key(key))
    }

    /// Names of a key's subkeys (at most `limit`).
    fn subkeys(key: &Key, limit: u32) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..limit {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(key.0, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
            };
            if r != 0 {
                break;   // no more items (or the key went away)
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    /// A string value of `key\sub` (`name` "" is the default value), unexpanded.
    fn string(key: &Key, sub: &str, name: &str) -> Option<String> {
        let (sub, name) = (wide(sub), wide(name));
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size = 0u32;
        let r = unsafe { RegGetValueW(key.0, sub.as_ptr(), name.as_ptr(), flags, std::ptr::null_mut(), std::ptr::null_mut(), &mut size) };
        if r != 0 || !(4..=64 * 1024).contains(&size) {
            return None;
        }
        let mut buf = vec![0u16; size as usize / 2];
        let mut size = (buf.len() * 2) as u32;
        let r = unsafe { RegGetValueW(key.0, sub.as_ptr(), name.as_ptr(), flags, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
        if r != 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..(size as usize / 2).min(buf.len())]);
        let s = s.trim_end_matches('\0').trim();
        (!s.is_empty()).then(|| s.to_owned())
    }

    /// Install places Windows records (see `super::Hints`): every «Installed apps» entry of this user and the
    /// computer (64- and 32-bit), and App Paths.
    pub fn hints() -> super::Hints {
        const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
        const APP_PATHS: &str = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
        let mut hints = super::Hints::default();
        for (root, view) in [(HKEY_CURRENT_USER, 0), (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY), (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY)] {
            if let Some(key) = open(root, UNINSTALL, view) {
                for app in subkeys(&key, 4000) {
                    hints.exes.extend(string(&key, &app, "DisplayIcon").and_then(|v| super::icon_exe(&v)));
                    if let Some(dir) = string(&key, &app, "InstallLocation") {
                        hints.dirs.push(PathBuf::from(super::expand_env(dir.trim_matches('"'))));
                    }
                }
            }
            if let Some(key) = open(root, APP_PATHS, view) {
                for exe in subkeys(&key, 4000) {
                    hints.exes.extend(string(&key, &exe, "").and_then(|v| super::icon_exe(&v)));
                }
            }
        }
        hints
    }

    /// The folder of a Store package installed for this user (the newest version when several are registered).
    pub fn package_root(pkg: &super::Package) -> Option<PathBuf> {
        const PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        let key = open(HKEY_CURRENT_USER, PACKAGES, 0)?;
        let found: Vec<(String, PathBuf)> = subkeys(&key, 10_000).into_iter()
            .filter(|full| super::package_version(full, pkg).is_some())
            .filter_map(|full| string(&key, &full, "PackageRootFolder").map(|root| (full, PathBuf::from(root))))
            .collect();
        super::pick_package(&found, pkg)
    }

    pub fn kill(pids: &HashSet<u32>, verified: &[String]) {
        for pid in pids {
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, *pid) };
            if !handle.is_null() {
                let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
                // A PID might have been recycled after the snapshot. Verify the opened process itself.
                // Exit code 0: Windows Terminal keeps the tab of a console program that "failed" open.
                if image_path(&handle).is_some_and(|path| verified.contains(&super::exe_key(&path))) {
                    unsafe { TerminateProcess(handle.as_raw_handle().cast(), 0) };
                }
            }
        }
    }

    /// Terminate only the exact confirmed `(pid, exe, creation_time)` instances verified on a single handle (#370).
    pub fn kill_confirmed(targets: &[super::ProcessIdentity]) {
        for target in targets {
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, target.pid) };
            if !handle.is_null() {
                let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
                let same_exe = image_path(&handle).is_some_and(|path| super::exe_key(&path) == target.exe);
                let same_start = creation_time(&handle) == Some(target.created);
                if same_exe && same_start {
                    unsafe { TerminateProcess(handle.as_raw_handle().cast(), 0) };
                }
            }
        }
    }

    /// One row of the system's TCP table, IPv4 or IPv6, in any state (MIB_TCP_STATE: LISTEN 2, SYN_SENT 3, ESTABLISHED 5).
    pub struct TcpRow {
        pub state: u32,
        pub local: SocketAddr,
        pub remote: SocketAddr,
        pub pid: u32,
    }

    /// Loopback authorization requires all owners. No complete table means no permission.
    pub fn tcp_rows() -> Vec<TcpRow> {
        checked_tcp_rows().unwrap_or_default()
    }

    pub fn checked_tcp_rows() -> std::io::Result<Vec<TcpRow>> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL};
        read_tcp_rows(|af, buf, size| {
            let ptr = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() };
            unsafe { GetExtendedTcpTable(ptr, size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) }
        })
    }

    pub(super) fn read_tcp_rows(mut query: impl FnMut(u32, &mut [u8], &mut u32) -> u32) -> std::io::Result<Vec<TcpRow>> {
        use std::io::{Error, ErrorKind};
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        const AF_INET: u32 = 2;
        const AF_INET6: u32 = 23;
        let mut out = Vec::new();
        for af in [AF_INET, AF_INET6] {
            let mut size = 0u32;
            let mut buf = Vec::new();
            // Initial size query, then at most four reads if sockets appear between calls.
            for attempt in 0..=4 {
                let rc = query(af, &mut buf, &mut size);
                if rc == 0 { break; }
                if rc != ERROR_INSUFFICIENT_BUFFER || attempt == 4 {
                    return Err(Error::from_raw_os_error(rc as i32));
                }
                size = size.checked_add(4096).ok_or(ErrorKind::InvalidData)?;
                buf.resize(size as usize, 0);
            }
            if size < 4 || size as usize > buf.len() {
                return Err(ErrorKind::InvalidData.into());
            }
            buf.truncate(size as usize);
            let u32_at = |b: &[u8], i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            // a port is stored in network order in the low two bytes of a u32
            let port_at = |b: &[u8], i: usize| u16::from_be(u32_at(b, i) as u16);
            let count = u32_at(&buf, 0) as usize;
            // rows: v4 = state, local addr, local port, remote addr, remote port, pid (6 x u32);
            // v6 = local addr[16], scope, local port, remote addr[16], scope, remote port, state, pid
            let (row, base) = if af == AF_INET { (24, 4) } else { (56, 4) };
            if count > (buf.len() - base) / row {
                return Err(ErrorKind::InvalidData.into());
            }
            for i in 0..count {
                let r = base + i * row;
                let b = &buf[r..r + row];
                let (state, local, remote, pid) = if af == AF_INET {
                    let (la, ra) = (&b[4..8], &b[12..16]);
                    (
                        u32_at(b, 0),
                        IpAddr::V4(Ipv4Addr::new(la[0], la[1], la[2], la[3])),
                        IpAddr::V4(Ipv4Addr::new(ra[0], ra[1], ra[2], ra[3])),
                        (port_at(b, 8), port_at(b, 16), u32_at(b, 20)),
                    )
                } else {
                    let (mut la, mut ra) = ([0u8; 16], [0u8; 16]);
                    la.copy_from_slice(&b[0..16]);
                    ra.copy_from_slice(&b[24..40]);
                    (u32_at(b, 48), IpAddr::V6(Ipv6Addr::from(la)), IpAddr::V6(Ipv6Addr::from(ra)),
                        (port_at(b, 20), port_at(b, 44), u32_at(b, 52)))
                };
                // an IPv4-mapped address is the IPv4 one (a local relay shows as ::ffff:127.0.0.1)
                let (local_port, remote_port, pid) = pid;
                out.push(TcpRow {
                    state,
                    local: SocketAddr::new(local.to_canonical(), local_port),
                    remote: SocketAddr::new(remote.to_canonical(), remote_port),
                    pid,
                });
            }
        }
        Ok(out)
    }

    /// Established TCP connections and ones being opened: (remote address, owning pid, still opening), IPv4 and IPv6.
    /// (UDP has no remote address in Windows' tables; strict mode is what covers it.)
    pub fn established(rows: &[TcpRow]) -> Vec<(SocketAddr, u32, bool)> {
        const ESTABLISHED: u32 = 5;
        const SYN_SENT: u32 = 3;
        // a connection still being opened counts too: a short direct attempt is a leak as well
        rows.iter()
            .filter(|row| row.state == ESTABLISHED || row.state == SYN_SENT)
            .map(|row| (row.remote, row.pid, row.state == SYN_SENT))
            .collect()
    }

    /// Keep direct connections and attempts for the whole tree. Attribute only
    /// the foreign-proxy indicator to the GUI when its own relay is verified.
    pub fn cockpit_traffic(rows: &[TcpRow], identities: &[super::ProcessIdentity], root: u32,
        port: u16, proxy: Option<SocketAddr>, worker: impl Fn(&super::ProcessIdentity) -> bool) -> super::Traffic {
        let all = identities.iter().map(|id| id.pid).collect();
        let mut result = traffic(rows, &all, port, proxy);
        if result.foreign_proxy == 0 { return result; }
        let mut primary = HashSet::new();
        let mut without_agy = HashSet::new();
        for id in identities {
            let name = id.exe.rsplit(['\\', '/']).next().unwrap_or_default();
            if name.eq_ignore_ascii_case("agy.exe") && id.pid != root { continue; }
            without_agy.insert(id.pid);
            if id.pid == root || name.eq_ignore_ascii_case("msedgewebview2.exe")
                || (name.eq_ignore_ascii_case("cockpit-tools.exe") && !worker(id)) {
                primary.insert(id.pid);
            }
        }
        let gui = traffic(rows, &primary, port, proxy);
        result.foreign_proxy = if gui.via_proxy > 0 { gui.foreign_proxy }
            else { traffic(rows, &without_agy, port, proxy).foreign_proxy };
        result
    }

    pub fn traffic(rows: &[TcpRow], pids: &HashSet<u32>, port: u16, proxy: Option<SocketAddr>) -> super::Traffic {
        let listeners = rows.iter().filter(|row| row.state == 2);
        let relay = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let own = listeners.clone().any(|row| row.local == relay && row.pid == std::process::id());
        let foreign = proxy.filter(|addr| listeners.clone().any(|row| {
            let local = row.local;
            !pids.contains(&row.pid) && row.pid != std::process::id() && local.port() == addr.port()
                && (local.ip() == addr.ip() || (local.ip().is_unspecified() && local.is_ipv4() == addr.is_ipv4()))
        }));
        super::classify_with_proxy(&established(rows), pids, own.then_some(port), foreign)
    }
}

#[cfg(test)]
mod find_tests {
    use super::*;

    #[test]
    fn cockpit_is_found_by_its_gui_exe_or_install_folder() {
        let known = KNOWN.iter().find(|k| k.id == "cockpit").unwrap();
        assert_eq!((known.name, known.exe), ("Cockpit Tools", "cockpit-tools.exe"));
        assert_eq!(known.paths, [
            r"LOCALAPPDATA\Cockpit Tools\cockpit-tools.exe",
            r"LOCALAPPDATA\Programs\Cockpit Tools\cockpit-tools.exe",
            r"ProgramFiles\Cockpit Tools\cockpit-tools.exe",
            r"ProgramFiles(x86)\Cockpit Tools\cockpit-tools.exe",
        ]);
        assert!(known.package.is_none());

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(known.exe);
        std::fs::write(&exe, []).unwrap();
        let hints = Hints { dirs: vec![dir.path().to_owned()], ..Default::default() };
        assert_eq!(Path::new(&locate(known, &[], &hints).unwrap().0), exe);

        let shortcut = |file: &str| crate::installed::Installed {
            name: "Cockpit Tools".into(), path: dir.path().join(file).display().to_string(), icon: Some(file.into()),
        };
        let apps = [shortcut("cockpit-cli-bundled.exe"), shortcut("cockpit-tools.exe.bak"), shortcut("COCKPIT-TOOLS.EXE")];
        assert_eq!(locate(known, &apps, &hints), Some((apps[2].path.clone(), apps[2].icon.clone())));
    }

    #[test]
    fn windsurf_is_found_by_either_name_outside_the_usual_folder() {
        let known = KNOWN.iter().find(|k| k.id == "windsurf").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("windsurf.exe");
        std::fs::write(&exe, b"x").unwrap();
        let mut hints = Hints { exes: vec![exe.clone()], dirs: Vec::new() };
        assert_eq!(Path::new(&locate(known, &[], &hints).unwrap().0), exe);
        hints.exes.clear();
        hints.dirs.push(dir.path().to_path_buf());
        assert_eq!(Path::new(&locate(known, &[], &hints).unwrap().0), exe);
        let shortcut = |name: &str| crate::installed::Installed {
            name: "Windsurf".into(), path: dir.path().join(name).display().to_string(), icon: Some(name.into()),
        };
        let mut installed = vec![shortcut("Windsurf.exe")];
        assert_eq!(locate(known, &installed, &hints).unwrap().1.as_deref(), Some("Windsurf.exe"));
        std::fs::write(dir.path().join("Devin.exe"), b"x").unwrap();
        installed.push(shortcut("Devin.exe"));
        assert_eq!(locate(known, &installed, &hints).unwrap().1.as_deref(), Some("Devin.exe"));
    }

    #[test]
    fn registry_values_give_the_exe() {
        assert_eq!(icon_exe(r#""C:\Apps\Windsurf\Windsurf.exe",0"#), Some(PathBuf::from(r"C:\Apps\Windsurf\Windsurf.exe")));
        assert_eq!(icon_exe(r"D:\Tools\Zed\zed.exe,-101"), Some(PathBuf::from(r"D:\Tools\Zed\zed.exe")));
        assert_eq!(icon_exe(r"D:\Tools\Zed\zed.exe"), Some(PathBuf::from(r"D:\Tools\Zed\zed.exe")));
        assert_eq!(icon_exe(r"C:\Apps\Some, Inc\app.exe"), Some(PathBuf::from(r"C:\Apps\Some, Inc\app.exe")));
        assert_eq!(icon_exe(r"C:\Apps\Trae\icon.ico"), None);
        assert_eq!(icon_exe(""), None);
        std::env::set_var("ANTIDEX_TEST_DIR", r"E:\Soft");
        assert_eq!(icon_exe(r"%ANTIDEX_TEST_DIR%\Kiro\Kiro.exe"), Some(PathBuf::from(r"E:\Soft\Kiro\Kiro.exe")));
        assert_eq!(expand_env("%NO_SUCH_VAR_HERE%\\a 100% sure"), "%NO_SUCH_VAR_HERE%\\a 100% sure");
    }

    #[test]
    #[cfg(windows)]   // Windows paths: a backslash is no separator elsewhere
    fn a_program_installed_elsewhere_is_found_by_its_install_record() {
        let dir = tempfile::tempdir().unwrap();
        let zed = KNOWN.iter().find(|k| k.id == "zed").unwrap();
        std::fs::create_dir_all(dir.path().join("Zed")).unwrap();
        std::fs::write(dir.path().join("Zed").join("Zed.exe"), b"x").unwrap();
        // by the install folder
        let hints = Hints { exes: Vec::new(), dirs: vec![dir.path().join("Nothing"), dir.path().join("Zed")] };
        let (path, _) = locate(zed, &[], &hints).unwrap();
        assert!(path.to_lowercase().ends_with(r"zed\zed.exe"), "{path}");
        // by the icon's exe; an exe that is not there is no answer
        let hints = Hints { exes: vec![dir.path().join("Gone").join("zed.exe"), dir.path().join("Zed").join("Zed.exe")], dirs: Vec::new() };
        assert!(locate(zed, &[], &hints).unwrap().0.to_lowercase().ends_with(r"zed\zed.exe"));
    }

    #[test]
    fn the_newest_store_package_with_its_program_wins() {
        let pkg = KNOWN.iter().find_map(|k| k.package.as_ref()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let make = |name: &str, with_exe: bool| {
            let root = dir.path().join(name);
            std::fs::create_dir_all(root.join("app")).unwrap();
            if with_exe {
                std::fs::write(root.join(pkg.exe), b"x").unwrap();
            }
            (name.to_string(), root)
        };
        let found = vec![
            make("Claude_4.9.0.0_x64__pzs8sxrjxfjjc", true),
            make("Claude_4.23118.0.0_x64__pzs8sxrjxfjjc", true),
            make("Claude_5.0.0.0_x64__pzs8sxrjxfjjc", false),          // registered, files gone
            make("Claude_9.0.0.0_x64__someoneelse0", true),             // another publisher
            make("ClaudeHelper_9.0.0.0_x64__pzs8sxrjxfjjc", true),      // another package
        ];
        assert_eq!(pick_package(&found, pkg), Some(dir.path().join("Claude_4.23118.0.0_x64__pzs8sxrjxfjjc")));
        assert_eq!(pick_package(&found[2..], pkg), None);
        assert_eq!(package_version("Claude_4.23118.0.0_x64__pzs8sxrjxfjjc", pkg), Some(vec![4, 23118, 0, 0]));
        assert_eq!(package_version("Claude_x_x64__pzs8sxrjxfjjc", pkg), None);
    }

    #[cfg(windows)]
    #[test]
    fn registry_reads_do_not_fail() {
        // every Windows has «Installed apps» entries with an icon exe; a package nobody has is not found
        let hints = sys::hints();
        assert!(!hints.exes.is_empty() || !hints.dirs.is_empty());
        let nobody = Package { name: "NoSuchAntidexPackage", publisher: "zzzzzzzzzzzzz", exe: "x.exe", alias: "x.exe" };
        assert_eq!(sys::package_root(&nobody), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn another_loopback_proxy_on_the_relay_port_is_not_our_relay() {
        let proxy = "127.0.0.2:5000".parse().unwrap();
        let conns = [("127.0.0.1:5000".parse().unwrap(), 1, false), (proxy, 1, false),
            ("[::1]:5000".parse().unwrap(), 1, false)];
        let t = classify_with_proxy(&conns, &[1].into(), Some(5000), Some(proxy));
        assert_eq!((t.via_proxy, t.foreign_proxy, t.local_ipc), (1, 1, 1));
    }

    #[test]
    fn only_a_verified_foreign_endpoint_counts_as_a_local_leak() {
        let proxy = "127.0.0.1:17890".parse().unwrap();
        let conns = [(proxy, 1, false), ("127.0.0.1:5001".parse().unwrap(), 1, false),
            ("127.0.0.1:5000".parse().unwrap(), 1, false), (proxy, 2, false)];
        let t = classify_with_proxy(&conns, &[1].into(), Some(5000), Some(proxy));
        assert_eq!((t.via_proxy, t.local_ipc, t.foreign_proxy, t.direct_count), (1, 1, 1, 0));
        assert_eq!(classify_with_proxy(&conns, &[1].into(), Some(5000), None).foreign_proxy, 0);
    }

    #[test]
    fn traffic_is_split_into_proxy_local_and_direct() {
        let pids: HashSet<u32> = [10, 11].into();
        let conns = vec![
            ("127.0.0.1:5000".parse().unwrap(), 10, false),        // the relay
            ("127.0.0.1:6000".parse().unwrap(), 10, false),        // another local port: ignored
            ("[::ffff:127.0.0.1]:5000".parse().unwrap(), 11, false), // the IPv4 relay on a dual-stack socket
            ("203.0.113.7:443".parse().unwrap(), 11, false),       // past the proxy
            ("203.0.113.7:443".parse().unwrap(), 11, false),       // the same host again: counted, listed once
            ("198.51.100.1:443".parse().unwrap(), 99, false),      // another program
            ("203.0.113.9:443".parse().unwrap(), 10, true),        // past the proxy, still opening: an attempt
            ("127.0.0.1:5000".parse().unwrap(), 10, true),         // the relay, still opening: not yet counted
        ];
        let t = classify(&conns, &pids, 5000);
        assert!(t.alive);
        assert_eq!(t.via_proxy, 2);
        assert_eq!(t.direct_count, 2);
        assert_eq!(t.direct, vec!["203.0.113.7:443".to_string()]);
        assert_eq!(t.attempts, 1);
        assert_eq!(classify(&conns, &HashSet::new(), 5000), Traffic::default());
    }

    #[cfg(windows)]   // Windows paths: a backslash is no separator elsewhere
    #[test]
    fn known_programs_are_found_by_exe_name() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("Cursor.exe");
        std::fs::write(&exe, b"x").unwrap();
        let installed = vec![crate::installed::Installed { name: "Cursor".into(), path: exe.display().to_string(), icon: None }];
        let cursor = KNOWN.iter().find(|k| k.id == "cursor").unwrap();
        assert_eq!(locate(cursor, &installed, &Hints::default()).unwrap().0, installed[0].path);
        assert!(file_name_is(r"C:\x\CODE.EXE", "code.exe"));
        assert!(!file_name_is(r"C:\x\code.exe.bak", "code.exe"));
    }
}

#[cfg(all(test, windows))]
mod sys_tests {
    use super::*;

    #[test]
    fn a_recycled_launch_pid_excludes_even_the_same_exe_and_its_children() {
        let all = [(42, 10), (43, 42), (44, 43)];
        let tree = |created| sys::tree_from(42, 100, None, &all, |pid| Some(created + u64::from(pid - 42)));
        assert_eq!(tree(100), [42, 43, 44].into());
        assert!(tree(200).is_empty());
        assert!(sys::tree_from(42, 100, None, &all, |_| None).is_empty());
        let handoff = [(43, 42), (44, 43), (45, 42)];
        assert_eq!(sys::tree_from(42, 100, Some(101), &handoff, |pid| Some(u64::from(pid) + 58)), [43, 44].into());
    }

    #[test]
    fn tcp_snapshot_retries_growth_but_never_returns_only_ipv4() {
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        let read = |failure: u32| {
            let mut reads = 0;
            let result = sys::read_tcp_rows(|af, buf, size| {
                if buf.is_empty() {
                    *size = 60;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                if af == 23 {
                    reads += 1;
                    assert!(reads <= 5, "unbounded TCP table retries");
                    if reads == 1 || failure != 0 {
                        *size += 8192;
                        return if reads == 1 { ERROR_INSUFFICIENT_BUFFER } else { failure };
                    }
                    assert!(buf.len() >= 8252);
                }
                buf[0] = 1;
                0
            });
            result.map(|rows| rows.len())
        };
        assert_eq!(read(0).unwrap(), 2);
        assert!(read(5).is_err());
        assert!(read(ERROR_INSUFFICIENT_BUFFER).is_err());
    }

    #[test]
    fn only_a_listener_on_the_configured_address_or_its_wildcard_confirms_a_proxy() {
        let own = "127.0.0.1:5000".parse().unwrap();
        let other = "127.0.0.2:5000".parse().unwrap();
        let mut rows = [
            sys::TcpRow { state: 2, local: own, remote: own, pid: std::process::id() },
            sys::TcpRow { state: 2, local: "[::]:5000".parse().unwrap(), remote: own, pid: 7 },
            sys::TcpRow { state: 5, local: own, remote: own, pid: 9 },
            sys::TcpRow { state: 5, local: own, remote: other, pid: 9 },
        ];
        let check = |rows: &[sys::TcpRow]| {
            let t = sys::traffic(rows, &[9].into(), 5000, Some(other));
            (t.via_proxy, t.foreign_proxy)
        };
        assert_eq!(check(&rows), (1, 0));
        rows[1].local = other;
        assert_eq!(check(&rows), (1, 1));
        rows[1].local = "0.0.0.0:5000".parse().unwrap();
        assert_eq!(check(&rows), (1, 1));
        assert_eq!(check(&rows[1..]), (0, 1));
    }

    #[test]
    fn cockpit_exempts_background_proxy_only_with_a_verified_gui_route() {
        let relay = "127.0.0.1:5000".parse().unwrap();
        let other = "127.0.0.1:7890".parse().unwrap();
        let row = |pid, remote| sys::TcpRow { state: 5, local: relay, remote, pid };
        let ids: Vec<_> = ["cockpit-tools.exe", "msedgewebview2.exe", "agy.exe", "cockpit-tools.exe", "service.exe"]
            .iter().enumerate().map(|(i, name)| ProcessIdentity { pid: i as u32 + 10, exe: format!(r"c:\apps\{name}"), created: 1 }).collect();
        let mut rows = vec![
            sys::TcpRow { state: 2, local: relay, remote: relay, pid: std::process::id() },
            sys::TcpRow { state: 2, local: other, remote: other, pid: 80 },
            row(12, other), row(13, other), row(14, other), row(12, "203.0.113.1:443".parse().unwrap()),
        ];
        let check = |rows: &[_]| sys::cockpit_traffic(rows, &ids, 10, 5000, Some(other), |id| id.pid == 13);
        assert_eq!(check(&rows).foreign_proxy, 2);
        rows.push(row(11, relay));
        let routed = check(&rows);
        assert_eq!((routed.via_proxy, routed.foreign_proxy, routed.direct_count), (1, 0, 1));
        rows.extend([row(10, other), row(11, other)]);
        assert_eq!(check(&rows).foreign_proxy, 2);
        rows.remove(6);
        assert_eq!(check(&rows).foreign_proxy, 4);
    }

    #[test]
    fn reads_this_process_connections_from_the_system_table() {
        // a real local connection: the table must show it as ours, and classify must call it the relay
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _server = listener.accept().unwrap();
        let me = std::process::id();
        let conns = sys::established(&sys::tcp_rows());
        assert!(conns.iter().any(|(addr, pid, _)| *pid == me && addr.port() == port && addr.ip().is_loopback()),
                "our connection to {port} is not in the table");
        let stamp = sys::launch_stamp(me).unwrap();
        let pids: std::collections::HashSet<u32> = sys::launched_processes(me, &stamp, &[]).unwrap()
            .into_iter().map(|id| id.pid).collect();
        assert!(pids.contains(&me));
        assert!(classify(&conns, &pids, port).via_proxy >= 1);
        // the process table identifies the selected executable by path
        let exe = std::env::current_exe().unwrap();
        assert!(sys::matching_pids(&sys::exes(), &[exe_key(&exe)]).contains(&me));
    }
}

#[cfg(test)]
mod launcher_tests {
    use super::*;

    fn touch(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }

    #[cfg(windows)]   // Windows paths: the Git layout is written with backslashes
    #[test]
    fn the_terminal_set_finds_console_tools_in_their_folders() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let p = |rel: &str| root.join(rel);
        for rel in [
            r"terminal\powershell.exe",
            r"bin1\node.exe", r"bin1\python.exe", r"bin1\pythonw.exe", r"bin1\uv.exe", r"bin1\gh.exe",
            r"WindowsApps\python.exe", r"WindowsApps\pythonw.exe",
            // a new Git for Windows (ucrt64) found from PATH, an old one (mingw64) at a usual place
            r"Git\cmd\git.exe", r"Git\ucrt64\bin\git.exe", r"Git\ucrt64\bin\git-lfs.exe", r"Git\ucrt64\bin\curl.exe",
            r"Git\ucrt64\libexec\git-core\git-remote-https.exe", r"Git\ucrt64\libexec\git-core\git-remote-http.exe",
            r"Git\usr\bin\ssh.exe",
            r"Git2\mingw64\libexec\git-core\git-remote-https.exe", r"Git2\usr\bin\ssh.exe",
            r"blocked\node.exe", r"tools\opencode.exe",
            r"home\.local\bin\claude.exe", r"npm\codex\vendor\codex.exe",
        ] {
            touch(&p(rel));
        }
        let tools = ConsoleTools {
            powershell: p(r"terminal\powershell.exe"),
            // the same folder twice, with a trailing backslash; a relative entry is never searched
            path: vec![p("bin1"), PathBuf::from(format!(r"{}\", p("bin1").display())), p(r"WindowsApps\"), p(r"Git\cmd"),
                       p("blocked"), p("tools"), PathBuf::from("relative")],
            agents: vec![("claude", p(r"home\.local\bin\claude.exe")), ("codex", p(r"npm\codex\vendor\codex.exe")),
                         ("grok", p(r"nowhere\grok.exe"))],
            agents_incomplete: false,
            git_roots: vec![p("Git2"), p("NoGit")],
            extra: vec![("opencode", p(r"npm\opencode-ai\bin\opencode.exe"))],
            windows_apps: Some(p("WindowsApps")),
        };
        let (exes, complete) = terminal_exes_checked(&tools, |exe| !exe.starts_with(p("blocked")));
        assert!(complete);
        let got: Vec<(&str, PathBuf)> = exes.iter().map(|(label, path)| (*label, path.clone())).collect();
        assert_eq!(got, vec![
            ("PowerShell", p(r"terminal\powershell.exe")),
            ("node", p(r"bin1\node.exe")),
            ("git", p(r"Git\ucrt64\libexec\git-core\git-remote-https.exe")),
            ("git", p(r"Git\ucrt64\libexec\git-core\git-remote-http.exe")),
            ("git", p(r"Git\ucrt64\bin\git.exe")),
            ("git", p(r"Git\ucrt64\bin\git-lfs.exe")),
            ("ssh", p(r"Git\usr\bin\ssh.exe")),
            ("git", p(r"Git2\mingw64\libexec\git-core\git-remote-https.exe")),
            ("ssh", p(r"Git2\usr\bin\ssh.exe")),
            ("python", p(r"bin1\python.exe")),
            ("python", p(r"bin1\pythonw.exe")),
            ("uv", p(r"bin1\uv.exe")),
            ("gh", p(r"bin1\gh.exe")),
            ("claude", p(r"home\.local\bin\claude.exe")),
            ("codex", p(r"npm\codex\vendor\codex.exe")),
            ("opencode", p(r"tools\opencode.exe")),
        ]);
        assert_eq!(covers(&exes), ["PowerShell", "node", "git", "ssh", "python", "uv", "gh", "claude", "codex", "opencode"]);
        // nothing installed: only the PowerShell copy; a copy strict mode may not close is left out too
        let bare = ConsoleTools { powershell: p(r"terminal\powershell.exe"), ..Default::default() };
        assert_eq!(terminal_exes(&bare, |_| true).len(), 1);
        assert!(terminal_exes(&bare, |_| false).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn strict_for_the_claude_store_package_covers_every_program_in_its_resources() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Claude_18.57950.2.0_x64__pzs8sxrjxfjjc").join("app");
        std::fs::create_dir_all(app.join("resources")).unwrap();
        std::fs::create_dir_all(app.join(r"resources\plugins\host")).unwrap();
        for name in ["Claude.exe", r"resources\cowork-svc.exe", r"resources\claude-ssh-proxy.exe", r"resources\app.asar", r"resources\plugins\host\native.exe"] {
            std::fs::write(app.join(name), b"x").unwrap();
        }
        let claude = KNOWN.iter().find(|k| k.id == "claude").unwrap();
        let exes = verified_exes(&dunce::canonicalize(app.join("Claude.exe")).unwrap(), Some(claude)).unwrap();
        let names: Vec<String> = exes.iter().map(|p| p.file_name().unwrap().to_string_lossy().to_lowercase()).collect();
        assert_eq!(names, ["claude.exe", "claude-ssh-proxy.exe", "cowork-svc.exe", "native.exe"], "the app and every helper at any depth, nothing else");
        // ChatGPT for Windows is a package of our list too
        let chatgpt = KNOWN.iter().find(|k| k.id == "chatgpt").and_then(|k| k.package.as_ref()).unwrap();
        assert!(package_version("OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0", chatgpt).is_some());
        assert_eq!(chatgpt.alias, "chatgpt-desktop.exe");
    }

    #[test]
    fn the_private_powershell_is_copied_once_and_refreshed_when_windows_changes_it() {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("v1.0");
        touch(&system.join("powershell.exe"));
        std::fs::write(system.join("powershell.exe.config"), b"<configuration/>").unwrap();
        touch(&system.join("en-US").join("powershell.exe.mui"));
        touch(&system.join("Modules").join("other.psd1"));
        let private = dir.path().join("app").join("terminal");
        let exe = private_powershell(&system.join("powershell.exe"), &private).unwrap();
        assert_eq!(exe, private.join("powershell.exe"));
        assert_eq!(std::fs::read(&exe).unwrap(), b"x");
        assert_eq!(std::fs::read(private.join("powershell.exe.config")).unwrap(), b"<configuration/>");
        assert!(private.join("en-US").join("powershell.exe.mui").is_file());
        assert!(!private.join("Modules").exists(), "only the program, its config and its language files");
        let time = |p: &Path| std::fs::metadata(p).unwrap().modified().unwrap();
        assert_eq!(time(&exe), time(&system.join("powershell.exe")));
        // same size and time: kept as it is (not copied on every start)
        std::fs::write(&exe, b"y").unwrap();
        std::fs::File::options().write(true).open(&exe).unwrap().set_modified(time(&system.join("powershell.exe"))).unwrap();
        private_powershell(&system.join("powershell.exe"), &private).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"y");
        // Windows updated it: copied again
        std::fs::write(system.join("powershell.exe"), b"new build").unwrap();
        private_powershell(&system.join("powershell.exe"), &private).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new build");
        assert!(private_powershell(&dir.path().join("missing.exe"), &dir.path().join("other")).is_err());
        // no stray temporary files
        assert!(std::fs::read_dir(&private).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")));
    }

    #[cfg(windows)]
    #[test]
    fn a_private_powershell_in_use_is_kept_until_it_is_free() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("powershell.exe");
        std::fs::write(&system, b"old").unwrap();
        let private = dir.path().join("terminal");
        let exe = private_powershell(&system, &private).unwrap();
        std::fs::write(&system, b"newer").unwrap();
        {
            // a running program's file: readable, not replaceable
            let _open = std::fs::File::options().read(true).share_mode(1 /* FILE_SHARE_READ */).open(&exe).unwrap();
            assert_eq!(private_powershell(&system, &private).unwrap(), exe);
            assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        }
        private_powershell(&system, &private).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"newer");
    }

    #[test]
    fn editors_are_recognised_by_their_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = |rel: &str| dir.path().join(rel);
        // the VS Code family
        touch(&p("VSCodium/VSCodium.exe"));
        touch(&p("VSCodium/resources/app/product.json"));
        assert!(is_ide(&p("VSCodium/VSCodium.exe")));
        // an Electron app without product.json is not an editor
        touch(&p("Chat/Chat.exe"));
        touch(&p("Chat/resources/app.asar"));
        assert!(!is_ide(&p("Chat/Chat.exe")));
        // JetBrains: product-info.json above bin, or a known launcher
        touch(&p("Fleet IDE/bin/fleet64.exe"));
        touch(&p("Fleet IDE/product-info.json"));
        assert!(is_ide(&p("Fleet IDE/bin/fleet64.exe")));
        touch(&p("Tools/bin/tool.exe"));
        assert!(!is_ide(&p("Tools/bin/tool.exe")));
        assert!(is_ide(&p("Anywhere/PyCharm64.exe")), "known launcher name (not even present)");
        assert!(!is_ide(&p("Anywhere/pycharm.exe")));
        assert!(!is_ide(Path::new("idea")), "no folder");
    }
}

#[cfg(test)]
mod strict_tests {
    use super::*;

    #[test]
    fn cockpit_strict_and_restart_cover_the_gui_and_bundled_cli_only() {
        let known = KNOWN.iter().find(|k| k.id == "cockpit").unwrap();
        assert_eq!(helpers(known.id), ["cockpit-cli-bundled.exe"]);
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let gui = root.join(known.exe);
        let cli = root.join("cockpit-cli-bundled.exe");
        let other = root.join("other.exe");
        for path in [&gui, &other] {
            std::fs::write(path, []).unwrap();
        }
        assert_eq!(verified_exes(&gui, Some(known)).unwrap(), [gui.clone()]);
        std::fs::write(&cli, []).unwrap();
        assert!(verified_exes(&cli, Some(known)).is_err());
        let exes = verified_exes(&gui, Some(known)).unwrap();
        assert_eq!(exes, [gui.clone(), cli.clone()]);
        let name = rule_name(known.id);
        let rule = |path: &Path| FirewallRule { name: name.clone(), path: path.display().to_string(), blocking: true };
        let mut firewall = Firewall { enabled: true, excluded_active: false, rules: vec![rule(&gui)] };
        assert_eq!(strict_status(Some(&firewall), &name, Some(&exes)), StrictStatus::Stale);
        firewall.rules.push(rule(&cli));
        assert_eq!(strict_status(Some(&firewall), &name, Some(&exes)), StrictStatus::On);
        #[cfg(windows)]
        {
            let keys = exes.iter().map(|p| exe_key(p)).collect::<Vec<_>>();
            let processes = [(1, exe_key(&gui)), (2, exe_key(&cli)), (3, exe_key(&other)),
                (4, exe_key(&root.join("elsewhere").join("cockpit-cli-bundled.exe")))];
            assert_eq!(sys::matching_pids(&processes, &keys), std::collections::HashSet::from([1, 2]));
        }
    }

    #[test]
    fn rule_status_requires_every_executable_and_an_enabled_firewall() {
        let tag = owner_tag();
        assert_eq!(rule_name("cursor"), format!("Antidex strict {tag}-cursor"));
        let other = rule_name(r"app:c:\program files\x\x.exe");
        assert!(other.starts_with(&format!("Antidex strict {tag}-")) && other.len() == format!("Antidex strict {tag}-").len() + 12);
        // Two Windows users get disjoint rule prefixes for the same program (#306).
        let alice = rule_name_for(&owner_tag_for(Some(r"C:\Users\Alice\AppData\Local")), "cursor");
        let bob = rule_name_for(&owner_tag_for(Some(r"C:\Users\Bob\AppData\Local")), "cursor");
        assert_ne!(alice, bob);
        assert_eq!(alice, rule_name_for(&owner_tag_for(Some(r"c:\users\alice\appdata\local\")), "cursor"));
        let name = rule_name("claude");
        let paths = [r"C:\Claude\Claude.exe", r"C:\Claude\app-1.2.3\Claude.exe"].map(PathBuf::from);
        let rule = |path: &Path| FirewallRule {
            name: format!("{name} generated"),
            path: path.display().to_string(),
            blocking: true,
        };
        let mut firewall = Firewall { enabled: true, excluded_active: false, rules: vec![] };
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::Off);
        firewall.rules.push(rule(&paths[0]));
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::Stale);
        firewall.rules.push(rule(&paths[1]));
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::On);
        // #357: excluded active interface degrades On -> Stale even with firewall enabled and matching rules.
        firewall.excluded_active = true;
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::Stale);
        firewall.excluded_active = false;
        firewall.rules[1].blocking = false;
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::Stale);
        firewall.rules[1].blocking = true;
        firewall.enabled = false;
        assert_eq!(strict_status(Some(&firewall), &name, Some(&paths)), StrictStatus::Stale);
        assert_eq!(strict_status(Some(&firewall), &name, None), StrictStatus::Unknown);
        assert_eq!(strict_status(None, &name, Some(&paths)), StrictStatus::Unknown);
    }

    #[cfg(windows)]   // Windows paths (a backslash is no separator elsewhere); strict mode is Windows-only
    #[test]
    fn strict_mode_is_refused_for_antidex_and_windows() {
        let antidex = Path::new(r"C:\Users\a\AppData\Local\Antidex\anon-client.exe");
        assert!(strict_allowed(antidex, antidex).is_err());
        assert!(strict_allowed(Path::new(r"C:\Users\a\AppData\Local\Antidex\other.exe"), antidex).is_err());
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(strict_allowed(&Path::new(&windows).join(r"System32\notepad.exe"), antidex).is_err());
        // the same system file written another way
        assert!(strict_allowed(Path::new(&format!("{}/System32/notepad.exe", windows.replace('\\', "/"))), antidex).is_err());
        assert!(strict_allowed(Path::new(&windows.to_uppercase()).join(r"system32\NOTEPAD.EXE").as_path(), antidex).is_err());
        assert!(strict_allowed(Path::new(r"C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe"), antidex).is_ok());
        assert!(strict_allowed(Path::new(r"C:\Users\a\AppData\Local\AntidexOther\x.exe"), antidex).is_ok());
    }

    #[test]
    fn path_cards_keep_editor_companions_only_in_an_install() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let helper = root.join("resources/app/extensions/windsurf/devin/bin/devin.exe");
        std::fs::create_dir_all(helper.parent().unwrap()).unwrap();
        std::fs::write(&helper, b"x").unwrap();
        assert!(known_for("", &helper).is_none());
        for (name, id) in [("Windsurf.exe", "windsurf"), ("DEVIN.EXE", "windsurf"), ("Code.exe", "vscode")] {
            let exe = root.join(name);
            std::fs::write(&exe, b"x").unwrap();
            for card in [format!("app:{}", exe.display()), String::new()] {
                let known = known_for(&card, &exe);
                assert_eq!(known.map(|k| k.id), Some(id));
                assert!(verified_exes(&exe, known).unwrap().contains(&helper));
            }
        }
        let other = root.join("unrelated.exe");
        assert!(known_for("", &other).is_none());
        let loose = root.join("bin/Code.exe");
        std::fs::create_dir_all(loose.parent().unwrap()).unwrap();
        std::fs::write(&loose, b"x").unwrap();
        assert!(known_for(&format!("app:{}", loose.display()), &loose).is_none());
        std::fs::create_dir_all(root.join("bin/resources")).unwrap();
        std::fs::write(root.join("bin/resources/app.asar"), b"x").unwrap();
        assert_eq!(known_for("", &loose).unwrap().id, "vscode");
    }

    #[test]
    fn verified_exes_exclude_unrelated_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        for folder in ["app-1.2.3", "app-other"] {
            std::fs::create_dir(root.join(folder)).unwrap();
        }
        for path in ["Code.exe", "Claude.exe", "other.exe", "app-1.2.3/Claude.exe", "app-1.2.3/other.exe", "app-other/Claude.exe"] {
            std::fs::write(root.join(path), b"x").unwrap();
        }
        let code = root.join("Code.exe");
        let known = KNOWN.iter().find(|app| app.id == "vscode").unwrap();
        assert_eq!(verified_exes(&code, Some(known)).unwrap(), [code.clone()]);
        assert!(verified_exes(&root.join("other.exe"), Some(known)).is_err());
        let claude = root.join("Claude.exe");
        assert_eq!(squirrel_exes(&root, &claude).unwrap(), [claude, root.join("app-1.2.3").join("Claude.exe")]);
        #[cfg(windows)]
        {
            let processes = [(1, exe_key(&code)), (2, exe_key(&root.join("other.exe")))];
            assert_eq!(sys::matching_pids(&processes, &[exe_key(&code)]), std::collections::HashSet::from([1]));
        }
    }

    /// An Electron editor's own folder is covered whole: Windsurf's bundled Devin agent ignored the proxy and went out
    /// directly (admin-14, VM). Without resources\app it stays the program alone (the sibling test above).
    #[cfg(windows)]
    #[test]
    fn electron_editor_takes_every_program_in_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join(r"resources\app\extensions\windsurf\devin\bin")).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        for path in ["Devin.exe", "unins000.exe", r"bin\devin-tunnel.exe", r"resources\app\extensions\windsurf\devin\bin\devin.exe"] {
            std::fs::write(root.join(path), b"x").unwrap();
        }
        let known = KNOWN.iter().find(|app| app.id == "windsurf").unwrap();
        let exes = verified_exes(&root.join("Devin.exe"), Some(known)).unwrap();
        assert_eq!(exes[0], root.join("Devin.exe"));
        assert_eq!(exes.len(), 4, "{exes:?}");
        assert!(exes.contains(&root.join(r"resources\app\extensions\windsurf\devin\bin\devin.exe")), "{exes:?}");
        assert!(verified_exes(&root.join("unins000.exe"), Some(known)).is_err());
    }

    /// Antigravity's language server is a separate exe that opens the sign-in page and takes the callback: strict mode
    /// closes it together with the editor, and it is verified like the editor itself.
    #[cfg(windows)]
    #[test]
    fn antigravity_takes_its_language_server_into_strict_mode() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join(r"resources\bin")).unwrap();
        std::fs::write(root.join("Antigravity.exe"), b"x").unwrap();
        std::fs::write(root.join(r"resources\bin\language_server.exe"), b"x").unwrap();
        let known = KNOWN.iter().find(|app| app.id == "antigravity").unwrap();
        let exes = verified_exes(&root.join("Antigravity.exe"), Some(known)).unwrap();
        assert!(exes.contains(&root.join("Antigravity.exe")), "{exes:?}");
        assert!(exes.contains(&dunce::canonicalize(root.join(r"resources\bin\language_server.exe")).unwrap()), "{exes:?}");
        // without the server on disk there is nothing extra to close
        std::fs::remove_file(root.join(r"resources\bin\language_server.exe")).unwrap();
        assert_eq!(verified_exes(&root.join("Antigravity.exe"), Some(known)).unwrap(), [root.join("Antigravity.exe")]);
    }

    #[test]
    fn batch_change_data_keeps_each_set_with_its_own_generation() {
        let dir = std::env::temp_dir();
        let (a, b) = (dir.join("a.exe"), dir.join("B.EXE"));
        let mut n = 0;
        let data = change_data(&[(rule_name("terminal"), vec![a.clone(), b.clone()]), (rule_name("cursor"), vec![])], || {
            n += 1;
            format!("g{n}")
        }).unwrap();
        assert_eq!(data["remote"], REMOTE_NOT_LOOPBACK);
        let changes = data["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["name"], rule_name("terminal"));
        assert_eq!(changes[0]["legacy_name"], "Antidex strict terminal");
        assert_eq!(changes[0]["paths"], serde_json::json!([a.to_str().unwrap(), b.to_str().unwrap()]));
        assert_eq!(changes[0]["generation"], "g1");
        assert_eq!(changes[1]["name"], rule_name("cursor"));
        assert_eq!(changes[1]["legacy_name"], "Antidex strict cursor");
        assert_eq!(changes[1]["paths"], serde_json::json!([]), "no paths: the set is removed");
        assert_eq!(changes[1]["generation"], "g2");
        let gen = || "g".to_string();
        assert!(change_data(&[], gen).is_err(), "nothing to change");
        assert!(change_data(&[("Other rule".into(), vec![])], gen).is_err(), "not ours");
        assert!(change_data(&[("Antidex strict a b".into(), vec![])], gen).is_err(), "a space would reach other sets");
        assert!(change_data(&[(rule_name("x"), vec![]), (rule_name("X"), vec![])], gen).is_err(), "a set twice");
        assert!(change_data(&[(rule_name("x"), vec![PathBuf::from("a.exe")])], gen).is_err(), "relative");
        assert!(change_data(&[(rule_name("x"), vec![dir.join("a.dll")])], gen).is_err(), "not an exe");
    }

    /// Too much data for one command line goes through a file that the helper reads only with the hash it was given.
    #[cfg(windows)]
    #[test]
    fn change_data_from_a_file_is_used_only_with_its_hash() {
        let data = serde_json::to_vec(&change_data(&[(rule_name("terminal"), vec![std::env::temp_dir().join("о'ка ‘q’.exe")])],
            || "g".into()).unwrap()).unwrap();
        let inline = data_loader(&data, None);
        assert!(!inline.contains("terminal") && inline.contains("FromBase64String"), "only base64 on the command line");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data ‘quoted’ o'k.json");
        std::fs::write(&file, &data).unwrap();
        let loader = data_loader(&data, Some(file.to_str().unwrap()));
        assert!(!loader.contains("terminal") && !loader.contains("quoted"), "names and paths never reach the command as text");
        let run = |loader: &str| {
            let script = format!("{loader}[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $data.changes[0].name; $data.changes[0].paths[0]");
            let out = std::process::Command::new(sys::system_powershell().unwrap())
                .args(["-NoProfile", "-NonInteractive", "-Command", &script]).output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
        };
        for loader in [&inline, &loader] {
            let (code, out) = run(loader);
            assert_eq!(code, Some(0), "{out}");
            assert!(out.contains(&rule_name("terminal")) && out.contains("о'ка ‘q’.exe"), "{out}");
        }
        // swapped after the command was made: refused
        std::fs::write(&file, String::from_utf8(data.clone()).unwrap().replace("terminal", "termina1")).unwrap();
        assert_eq!(run(&loader).0, Some(3));
    }

    #[test]
    fn strict_duplicate_generations_are_stale_even_when_one_covers_every_exe() {
        let name = rule_name("cursor");
        let exes = [PathBuf::from(r"C:\Editor\cursor.exe")];
        let rule = |generation: &str, blocking| FirewallRule {
            name: format!("{name} {generation}-0"),
            path: r"c:/editor/Cursor.exe".into(),
            blocking,
        };
        for blocking in [false, true] {
            let fw = Firewall {
                enabled: true, excluded_active: false,
                rules: vec![rule("old", blocking), rule("new", true)],
            };
            assert_eq!(current_status(Some(&fw), &name, Some(&exes)), StrictStatus::Stale);
        }
    }

    #[test]
    fn current_status_without_known_exes() {
        let name = rule_name("terminal");
        let exes = [std::env::temp_dir().join("a.exe")];
        let mut firewall = Firewall { enabled: true, excluded_active: false, rules: vec![] };
        assert_eq!(current_status(Some(&firewall), &name, None), StrictStatus::Off);
        assert_eq!(current_status(None, &name, None), StrictStatus::Unknown);
        firewall.rules.push(FirewallRule { name: format!("{name} g-0"), path: exes[0].display().to_string(), blocking: true });
        assert_eq!(current_status(Some(&firewall), &name, None), StrictStatus::Stale, "rules for a program that is gone");
        assert_eq!(current_status(Some(&firewall), &name, Some(&exes)), StrictStatus::On);
        assert_eq!(current_status(Some(&firewall), &rule_name("terminal2"), None), StrictStatus::Off, "another set");
    }

    #[cfg(windows)]
    #[test]
    fn duplicate_path_entries_cannot_hide_second_exe_and_overflow_marks_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let ps = root.join(r"terminal\powershell.exe");
        let n1 = root.join(r"bin1\node.exe");
        let n2 = root.join(r"bin2\node.exe");
        for path in [&ps, &n1, &n2] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        // 8 duplicates of bin1 before bin2: both distinct node.exe copies must be included (#251).
        let mut path = vec![root.join("bin1"); 8];
        path.push(root.join("bin2"));
        let tools = ConsoleTools { powershell: ps.clone(), path, ..Default::default() };
        let (exes, complete) = terminal_exes_checked(&tools, |_| true);
        assert!(complete);
        let keys: Vec<_> = exes.iter().map(|(_, p)| exe_key(p)).collect();
        assert!(keys.contains(&exe_key(&n1)) && keys.contains(&exe_key(&n2)), "{keys:?}");
        // Incomplete agents propagate to complete == false.
        let incomplete_agents = ConsoleTools { powershell: ps.clone(), agents_incomplete: true, ..Default::default() };
        assert!(!terminal_exes_checked(&incomplete_agents, |_| true).1);
        // 9 distinct node.exe copies exceed the per-tool cap -> incomplete.
        let mut many_dirs = Vec::new();
        for i in 0..9 {
            let d = root.join(format!("many{i}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("node.exe"), b"x").unwrap();
            many_dirs.push(d);
        }
        let many = ConsoleTools { powershell: ps, path: many_dirs, ..Default::default() };
        assert!(!terminal_exes_checked(&many, |_| true).1);
    }

    #[test]
    fn restart_confirmation_rejects_new_instances_and_recycled_pids() {
        let orig = ProcessIdentity { pid: 100, exe: r"c:\app\tool.exe".into(), created: 1000 };
        assert_eq!(check_restart_targets(&[orig.clone()], &[orig.clone()]).unwrap(), vec![orig.clone()]);
        assert_eq!(check_restart_targets(&[], &[orig.clone()]).unwrap(), Vec::<ProcessIdentity>::new());
        // New instance appears with a new PID (#370).
        let extra = ProcessIdentity { pid: 200, exe: r"c:\app\tool.exe".into(), created: 2000 };
        assert!(check_restart_targets(&[orig.clone(), extra], &[orig.clone()]).is_err());
        // Same PID recycled with a newer creation time (#370).
        let recycled = ProcessIdentity { pid: 100, exe: r"c:\app\tool.exe".into(), created: 9999 };
        assert!(check_restart_targets(&[recycled], &[orig]).is_err());
    }

    #[test]
    fn legacy_rules_upgrade_seamlessly_for_same_user_while_isolating_other_users() {
        let alice_profile = Path::new(r"C:\Users\Alice");
        let bob_profile = Path::new(r"C:\Users\Bob");
        let alice_rule = rule_name_for(&owner_tag_for(Some(r"C:\Users\Alice\AppData\Local")), "cursor");
        let bob_rule = rule_name_for(&owner_tag_for(Some(r"C:\Users\Bob\AppData\Local")), "cursor");
        assert_eq!(legacy_name_of(&alice_rule).as_deref(), Some("Antidex strict cursor"));
        assert_eq!(legacy_name_of("Antidex strict cursor"), None);
        assert_eq!(
            legacy_name_of(&rule_name_for(&owner_tag_for(Some(r"C:\Users\Alice\AppData\Local")), "claude-cli")).as_deref(),
            Some("Antidex strict claude-cli")
        );

        assert!(!path_belongs_to_other_user(r"C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe", Some(alice_profile)));
        assert!(path_belongs_to_other_user(r"C:\Users\Bob\AppData\Local\Programs\cursor\Cursor.exe", Some(alice_profile)));
        assert!(path_belongs_to_other_user(r"C:\Users\Alice2\AppData\Local\Programs\cursor\Cursor.exe", Some(alice_profile)));
        assert!(!path_belongs_to_other_user(r"C:\Program Files\Microsoft VS Code\Code.exe", Some(alice_profile)));
        assert!(!path_belongs_to_other_user(r"C:\Program Files\x.exe", Some(Path::new(r"C:\Alice"))));

        let alice_exe = PathBuf::from(r"C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe");
        let bob_exe = PathBuf::from(r"C:\Users\Bob\AppData\Local\Programs\cursor\Cursor.exe");
        let fw = Firewall {
            enabled: true,
            excluded_active: false,
            rules: vec![FirewallRule {
                name: "Antidex strict cursor legacygen-0".into(),
                path: alice_exe.display().to_string(),
                blocking: true,
            }],
        };
        // Alice upgrading sees her active legacy rule as On (not falsely Off/stranded).
        assert_eq!(strict_status_for_user(Some(&fw), &alice_rule, Some(&[alice_exe.clone()]), Some(alice_profile)), StrictStatus::On);
        assert!(rules_present_for_user(&fw, &alice_rule, Some(alice_profile)));
        // Bob on the same machine does NOT see or claim Alice's per-user legacy rule (#306).
        assert_eq!(strict_status_for_user(Some(&fw), &bob_rule, Some(&[bob_exe]), Some(bob_profile)), StrictStatus::Off);
        assert!(!rules_present_for_user(&fw, &bob_rule, Some(bob_profile)));
        // If Alice's legacy rule points to an old path after update, she sees Stale so re-enabling migrates it.
        let alice_new = PathBuf::from(r"C:\Users\Alice\AppData\Local\Programs\cursor-new\Cursor.exe");
        assert_eq!(strict_status_for_user(Some(&fw), &alice_rule, Some(&[alice_new]), Some(alice_profile)), StrictStatus::Stale);

        let payload = change_data_for_user(&[(alice_rule.clone(), vec![])], Some(alice_profile), || "g1".into()).unwrap();
        assert_eq!(payload["user_profile"], r"C:\Users\Alice");
        assert_eq!(payload["users_root"], r"C:\Users");
        assert_eq!(payload["changes"][0]["legacy_name"], "Antidex strict cursor");
    }

    /// Exercise the bundled helper in a non-elevated PowerShell with only in-memory COM objects.
    #[cfg(windows)]
    fn mock_strict_change(fault: &str, disable: bool) -> (i32, serde_json::Value) {
        let harness = r#"
$ErrorActionPreference = 'Stop'
$rules = [Collections.ArrayList]::new()
function New-Object([string]$ComObject) {
    switch ($ComObject) {
        HNetCfg.FwPolicy2 { return [pscustomobject]@{Rules=$rules} }
        HNetCfg.FwRule {
            return [pscustomobject]@{
                Name=''; ApplicationName=''; Direction=1; Action=1; Profiles=7; Protocol=256
                RemoteAddresses='*'; LocalAddresses='*'; InterfaceTypes='All'; Interfaces=$null
                Enabled=$false; ServiceName=''; Description=''; Grouping=''; EdgeTraversal=$false
                LocalAppPackageId=''; LocalUserAuthorizedList=''; LocalPorts=''; RemotePorts=''
            }
        }
        default { throw 'Unexpected COM class' }
    }
}
$set = 'Antidex strict 12345678-editor'
$other = 'Antidex strict 12345678-other'
$legacy = 'Antidex strict editor'
$data = @{remote='test-range'; user_profile='C:\Users\Alice'; users_root='C:\Users'; changes=@(
    @{name=$other; generation='ok'; paths=@('C:\other.exe')},
    @{name=$set; legacy_name=$legacy; generation='new'; paths=@('C:\one.exe','C:\two.exe','C:\three.exe')}
)}
if ($env:DISABLE_SET) { $data.changes[1].paths = @() }
foreach ($i in 0..2) {
    $oldRule = New-Object -ComObject HNetCfg.FwRule
    $oldRule.Name = if ($i -eq 0) { "$legacy old-$i" } else { "$set old-$i" }
    $oldRule.ApplicationName = "C:\Users\Alice\old$i.exe"
    $oldRule.Description = "old rule $i"
    $oldRule.Direction = 2
    $oldRule.Action = 0
    $oldRule.Profiles = 3
    $oldRule.RemoteAddresses = 'old-range'
    $oldRule.Enabled = $true
    if ($env:FAULT -in 'restore','corrupt' -and $i -lt 2) {
        # Two paths overlap in a different order. Only old-1 survives intact.
        $oldRule.ApplicationName = @('C:\two.exe','c:\ONE.exe')[$i]
        $oldRule.Profiles = 7
        $oldRule.RemoteAddresses = $data.remote
    } elseif ($i -eq 0) {
        $oldRule.Protocol = 6
        $oldRule.RemotePorts = '443'
        $oldRule.LocalUserAuthorizedList = 'original restriction'
        $oldRule.Interfaces = @('first','second')
    }
    [void]$rules.Add($oldRule)
}
$foreign = New-Object -ComObject HNetCfg.FwRule
$foreign.Name = "$legacy foreign"
if ($env:FAULT -eq 'collision') { $foreign.Name = "$legacy old-0" }
$foreign.ApplicationName = 'C:\Users\Bob\other.exe'
[void]$rules.Add($foreign)
$before = @($rules | Sort-Object Name | ForEach-Object { $_.PSObject.Copy() })
Add-Member -InputObject $rules -MemberType ScriptMethod -Name Item -Force -Value {
    param($n)
    if ($env:FAULT -eq 'check' -and $n -like '* new-1') { throw 'read failed' }
    $this | Where-Object Name -eq $n
}
Add-Member -InputObject $rules -MemberType ScriptMethod -Name Add -Force -Value {
    param($r)
    if ($env:FAULT -eq 'cleanup' -and $r.Name -like '* new-2') { throw 'add failed' }
    if ($env:FAULT -eq 'restore' -and $r.Name -like '* old-0') { throw 'restore failed' }
    if ($env:FAULT -eq 'corrupt' -and $r.Name -like '* old-0') { $r.Profiles = 1 }
    if ($env:FAULT -eq 'wrong-action' -and $r.Name -like '* new-1') { $r.Action = 1 }
    [void]$this.psbase.Add($r)
    if ($env:FAULT -eq 'add' -and $r.Name -like '* new-1') { throw 'add failed after write' }
}
Add-Member -InputObject $rules -MemberType ScriptMethod -Name Remove -Force -Value {
    param($n)
    if ($env:FAULT -eq 'ambiguous' -and $n -like '* old-1') {
        [void]$this.psbase.Add($this.Item("$set new-0").PSObject.Copy())
        throw 'cannot uniquely identify one new rule'
    }
    if ($env:FAULT -in 'remove','restore','corrupt' -and $n -like '* old-1') { throw 'remove failed' }
    if ($env:FAULT -eq 'cleanup' -and $n -like '* new-0') { throw 'cleanup failed' }
    if ($env:FAULT -eq 'silent' -and $n -like '* old-1') { return }
    $this.psbase.Remove(($this | Where-Object Name -eq $n))
    if ($env:FAULT -eq 'late' -and $n -like '* old-1') { throw 'remove failed after write' }
}
try { . ([scriptblock]::Create($env:STRICT_CHANGE_SCRIPT)) }
finally {
    $own = @($rules | Where-Object Name -notlike "$other *" | Sort-Object Name)
    ConvertTo-Json -Compress -InputObject @{
        original = $before
        actual = $own
        independent = @($rules | Where-Object Name -like "$other *")
    } -Depth 4
}
"#;
        let output = std::process::Command::new(sys::system_powershell().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &sys::encoded_command(harness)])
            .env("STRICT_CHANGE_SCRIPT", include_str!("../windows/strict-change.ps1"))
            .env("FAULT", fault)
            .env("DISABLE_SET", if disable { "1" } else { "" })
            .output().unwrap();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{fault}: {e}: {}", String::from_utf8_lossy(&output.stderr)));
        assert_eq!(result["independent"][0]["ApplicationName"], r"C:\other.exe", "{fault}: {result}");
        assert_eq!(result["independent"].as_array().unwrap().len(), 1);
        (output.status.code().unwrap(), result)
    }

    #[cfg(windows)]
    #[test]
    fn strict_rolls_back_only_the_failed_set_on_replace_or_disable() {
        for disable in [false, true] {
            for fault in ["remove", "late", "silent"] {
                let (code, result) = mock_strict_change(fault, disable);
                assert_eq!(code, 1, "{fault}, disable={disable}");
                assert_eq!(result["actual"], result["original"], "{fault}, disable={disable}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn strict_preserves_old_rules_on_ambiguous_snapshot_failed_add_or_bad_replacement() {
        for fault in ["collision", "add", "check", "wrong-action"] {
            let (code, result) = mock_strict_change(fault, false);
            assert_eq!(code, 1, "{fault}");
            assert_eq!(result["actual"], result["original"], "{fault}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn strict_detects_missing_or_incorrectly_restored_rules() {
        for fault in ["restore", "corrupt"] {
            let (code, result) = mock_strict_change(fault, false);
            assert_eq!(code, 2, "{fault}");
            assert_ne!(result["actual"], result["original"]);
            let rules = result["actual"].as_array().unwrap();
            let blocking = |rule: &serde_json::Value| {
                rule["Enabled"] == true && rule["Direction"] == 2 && rule["Action"] == 0
                    && rule["Profiles"] == 7 && rule["Protocol"] == 256 && rule["RemoteAddresses"] == "test-range"
            };
            for path in [r"C:\two.exe", r"C:\three.exe"] {
                assert!(rules.iter().any(|rule| rule["ApplicationName"] == path && blocking(rule)
                    && rule["Name"].as_str().unwrap().contains(" new-")), "{fault}: lost protection for {path}");
            }
            let covered: Vec<_> = rules.iter().filter(|rule|
                rule["ApplicationName"].as_str().unwrap().eq_ignore_ascii_case(r"C:\one.exe")).collect();
            assert_eq!(covered.len(), 1, "{fault}: redundant new rule");
            assert!(blocking(covered[0]) && covered[0]["Name"].as_str().unwrap().ends_with(" old-1"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn strict_success_replaces_or_removes_only_the_requested_rules() {
        for disable in [false, true] {
            let (code, result) = mock_strict_change("none", disable);
            assert_eq!(code, 0, "{result}");
            let rules = result["actual"].as_array().unwrap();
            assert_eq!(rules.len(), if disable { 1 } else { 4 });
            assert!(rules.iter().any(|rule| rule["ApplicationName"] == r"C:\Users\Bob\other.exe"));
            if !disable {
                for (i, path) in [r"C:\one.exe", r"C:\two.exe", r"C:\three.exe"].iter().enumerate() {
                    assert_eq!(rules[i]["ApplicationName"], *path);
                    assert_eq!(rules[i]["Action"], 0);
                    assert_eq!(rules[i]["Enabled"], true);
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn strict_uncertain_rollback_does_not_duplicate_unremoved_old_rules() {
        let (code, result) = mock_strict_change("ambiguous", false);
        assert_eq!(code, 2);
        let old: Vec<_> = result["actual"].as_array().unwrap().iter()
            .filter(|rule| !rule["Name"].as_str().unwrap().contains(" new-")).cloned().collect();
        assert_eq!(old, *result["original"].as_array().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn strict_reports_incomplete_cleanup_and_continues_removing_new_rules() {
        let (code, result) = mock_strict_change("cleanup", false);
        assert_eq!(code, 2, "{result}");
        let remaining: Vec<_> = result["actual"].as_array().unwrap().iter()
            .filter(|rule| rule["Name"].as_str().unwrap().contains(" new-")).collect();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["ApplicationName"], r"C:\one.exe");
    }

    #[cfg(windows)]
    #[test]
    fn strict_status_and_change_scripts_parse_cleanly_in_powershell() {
        let check_parse = "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:PS_FILE,[ref]$null,[ref]$e); if ($e) { $e | Out-String | Write-Error; exit 1 }";
        for name in ["strict-status.ps1", "strict-change.ps1", "strict-cleanup.ps1"] {
            let out = std::process::Command::new(sys::system_powershell().unwrap())
                .args(["-NoProfile", "-NonInteractive", "-Command", check_parse])
                .env("PS_FILE", Path::new(env!("CARGO_MANIFEST_DIR")).join("windows").join(name))
                .output().unwrap();
            assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[cfg(windows)]
    #[test]
    fn strict_status_reads_effective_rules_from_mock_policy() {
        let mock = r#"
$remote = 'test-range'
$prefix = 'Antidex strict '
$rule = [pscustomobject]@{
    Name = 'Antidex strict editor gen-0'; ApplicationName = 'C:\editor.exe'
    Enabled = $true; Direction = 2; Action = 0; Profiles = 7; Protocol = 256
    RemoteAddresses = $remote; LocalAddresses = '*'; InterfaceTypes = 'All'; LocalUserAuthorizedList = ''
}
$policy = [pscustomobject]@{ CurrentProfileTypes = 3; LocalPolicyModifyState = 0; Rules = @($rule) }
Add-Member -InputObject $policy -MemberType ScriptMethod -Name FirewallEnabled -Value { $true }
Add-Member -InputObject $policy -MemberType ScriptMethod -Name ExcludedInterfaces -Value { @() }
function New-Object([string]$ComObject) {
    if ($ComObject -eq 'HNetCfg.FwPolicy2') { return $policy }
    if ($ComObject -eq 'HNetCfg.FwRule') { return [pscustomobject]@{ RemoteAddresses = '' } }
    throw 'Unexpected COM class'
}
. ([scriptblock]::Create($env:STATUS_SCRIPT))
$rule.Profiles = 1
. ([scriptblock]::Create($env:STATUS_SCRIPT))
$rule.Profiles = 7
$rule.LocalUserAuthorizedList = 'only some users'
. ([scriptblock]::Create($env:STATUS_SCRIPT))
"#;
        let output = std::process::Command::new(sys::system_powershell().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &sys::encoded_command(mock)])
            .env("STATUS_SCRIPT", include_str!("../windows/strict-status.ps1"))
            .output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let statuses = serde_json::Deserializer::from_slice(&output.stdout).into_iter::<Firewall>()
            .map(|fw| strict_status(Some(&fw.unwrap()), "Antidex strict editor", Some(&[PathBuf::from(r"C:\editor.exe")])))
            .collect::<Vec<_>>();
        assert_eq!(statuses, [StrictStatus::On, StrictStatus::Stale, StrictStatus::Stale]);
    }

    #[test]
    fn strict_refuses_microsoft_parts_outside_windows() {
        let antidex = Path::new(r"C:\Users\a\AppData\Local\Antidex\anon-client.exe");
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        assert!(strict_allowed(Path::new(&format!(r"{pd}\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe")), antidex).is_err());
        assert!(strict_allowed(Path::new(&format!(r"{pf}\WindowsApps\Microsoft.Store_1\WinStore.App.exe")), antidex).is_err());
        assert!(strict_allowed(Path::new(&format!(r"{pf}\Zed\zed.exe")), antidex).is_ok());
    }
}

//! Installed tools and their external Claude connection actions.
use crate::{apps, connect, e, get, program_exit, App, R};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use tauri::State;

const EXTENSION: &str = "anthropic.claude-code";

#[derive(Serialize)]
struct Cli {
    id: &'static str,
    command: &'static str,
}

/// Console agents: they start in their own proxied terminal window. ZCode, Qoder, CodeBuddy and OpenCode are not
/// here: people use their desktop apps, which are in `connect::KNOWN`.
const CLIS: &[Cli] = &[
    Cli {
        id: "claude-cli",
        command: "claude",
    },
    Cli {
        id: "codex",
        command: "codex",
    },
    Cli {
        id: "grok",
        command: "grok",
    },
    Cli {
        id: "agy",
        command: "agy",
    },
    // the tools Antidex installs into its own folder (installs::TOOLS)
    Cli { id: "opencode-cli", command: "opencode" },
    Cli { id: "openclaw", command: "openclaw" },
    Cli { id: "hermes", command: "hermes" },
    Cli { id: "crush", command: "crush" },
    Cli { id: "gemini", command: "gemini" },
    Cli { id: "qwen", command: "qwen" },
    Cli { id: "copilot", command: "copilot" },
    Cli { id: "amp", command: "amp" },
];

/// Where Antidex unpacks Codex CLI's Windows package (OpenAI's GitHub release, its layout kept): `%LOCALAPPDATA%\codex`.
pub(crate) fn codex_dir() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("codex"))
}

/// The package's entrypoint, the CLI itself at its root (the first exe in the archive is its exec server, admin-14).
pub(crate) fn codex_path() -> Option<PathBuf> {
    let arch = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };
    Some(codex_dir()?.join(format!("codex-{arch}-pc-windows-msvc.exe")))
}

/// Where Antigravity CLI's installer puts `agy.exe` (the official one and Antidex's): `%LOCALAPPDATA%\agy\bin`.
pub(crate) fn agy_path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"agy\bin\agy.exe"))
}

/// Where Hermes Agent's official Windows installer publishes `hermes`: `%LOCALAPPDATA%\hermes\bin\hermes.{exe,cmd}`.
pub(crate) fn hermes_path() -> Option<PathBuf> {
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"hermes\bin");
    for name in ["hermes.exe", "hermes.cmd", "hermes.bat"] {
        let p = base.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// PATH for a program that runs the console agents itself (T3 Code finds Claude, Codex, Gemini… on PATH): the folders
/// Antidex installed agents into come first, then the person's own PATH. Codex's CLI has a long file name, so a
/// `codex.cmd` in Antidex's tools calls it (owner, phone: only Claude was offered).
pub(crate) fn agents_path() -> Option<std::ffi::OsString> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let (Some(exe), Some(bin)) = (codex_path().filter(|p| p.is_file()), crate::installs::tools_dir().map(|d| d.join("bin"))) {
        let shim = format!("@\"{}\" %*\r\n", exe.display());
        if std::fs::create_dir_all(&bin).is_ok() && std::fs::write(bin.join("codex.cmd"), shim).is_ok() {
            dirs.push(bin);
        }
    }
    dirs.extend(agy_path().and_then(|p| p.parent().map(Path::to_path_buf)).filter(|d| d.is_dir()));
    dirs.extend(hermes_path().and_then(|p| p.parent().map(Path::to_path_buf)).filter(|d| d.is_dir()));
    dirs.extend(crate::installs::node_dir().filter(|d| d.join("node.exe").is_file()));
    for tool in crate::installs::TOOLS {
        if matches!(tool.kind, crate::installs::ToolKind::Github { .. }) {
            dirs.extend(crate::installs::tool_path(tool).filter(|p| p.is_file()).and_then(|p| p.parent().map(Path::to_path_buf)));
        }
    }
    let own = std::env::var_os("PATH").unwrap_or_default();
    dirs.extend(std::env::split_paths(&own));
    std::env::join_paths(dirs).ok()
}

impl Cli {
    fn name(&self) -> &'static str {
        match self.id {
            // Every console agent ends with «CLI», so it never reads like the desktop app of the same name.
            "claude-cli" => "Claude Code CLI",
            "codex" => "Codex CLI",
            "grok" => "Grok Build CLI",
            "agy" => "Antigravity CLI",
            "opencode-cli" => "OpenCode CLI",
            "openclaw" => "OpenClaw CLI",
            "hermes" => "Hermes Agent CLI",
            "crush" => "Crush CLI",
            "gemini" => "Gemini CLI",
            "qwen" => "Qwen Code CLI",
            "copilot" => "GitHub Copilot CLI",
            "amp" => "Amp CLI",
            id => id,
        }
    }

    fn find(&self) -> Option<Command> {
        if self.command == "claude" {
            #[cfg(target_os = "macos")]
            return crate::macos::cli_command(self.command);
            #[cfg(not(target_os = "macos"))]
            if let Some(path) = crate::claude_cli::find_claude().filter(|path| path.is_absolute()) {
                return Some(Command::new(path));
            }
        }
        // Antigravity CLI: its own folder first (PATH reaches a running Antidex only after a restart)
        if self.command == "agy" {
            if let Some(path) = agy_path().filter(|path| path.is_file()) {
                return Some(Command::new(path));
            }
        }
        // Hermes Agent: its own published bin folder first, then PATH
        if self.command == "hermes" {
            if let Some(path) = hermes_path() {
                return Some(Command::new(path));
            }
        }
        // a tool Antidex installs (installs::TOOLS) counts only from its own folder: a copy elsewhere may be a launcher
        // that fetches the real program somewhere strict doesn't know (admin-14, VM: VS Code's copilot-shim on PATH),
        // or an npm shim on the person's own Node
        if let Some(tool) = crate::installs::tool(self.id) {
            return crate::installs::tool_path(tool).filter(|path| path.is_file()).map(Command::new);
        }
        // Codex CLI installed by Antidex: its own folder first, then PATH (npm and the rest)
        if self.command == "codex" {
            if let Some(path) = codex_path().filter(|path| path.is_file()) {
                return Some(Command::new(path));
            }
        }
        connect::cli_on_path(self.command).map(Command::new)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StrictExe {
    Missing,
    Exact(PathBuf),
    Ambiguous,
}

pub(crate) struct ConsoleAgents {
    pub exes: Vec<(&'static str, PathBuf)>,
    pub incomplete: bool,
}

fn current_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" }
}

fn is_native_exe(path: &Path) -> bool {
    path.is_absolute()
        && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        && !path.file_stem().is_some_and(|stem| stem.eq_ignore_ascii_case("node"))
        && path.is_file()
}

impl Cli {
    fn resolve(&self) -> (Option<Command>, StrictExe) {
        let cmd = self.find();
        let Some(ref found) = cmd else {
            return (None, StrictExe::Missing);
        };
        let program = PathBuf::from(found.get_program());
        let strict = if is_native_exe(&program) {
            match dunce::canonicalize(&program) {
                Ok(real) => StrictExe::Exact(real),
                Err(_) => StrictExe::Ambiguous,
            }
        } else {
            npm_binary_for_launcher(self.command, &program, current_arch())
        };
        (cmd, strict)
    }
}

/// Resolve the native binary relative to the selected npm launcher's prefix and CPU architecture (#253).
/// Never falls back to a different npm prefix (such as `%APPDATA%\npm`), and returns `Ambiguous`
/// whenever multiple matching binaries exist or the package tree cannot be read cleanly.
fn npm_binary_for_launcher(command: &str, launcher: &Path, arch: &str) -> StrictExe {
    if command != "codex" {
        return StrictExe::Missing;
    }
    let Some(launcher_dir) = launcher.parent() else {
        return StrictExe::Ambiguous;
    };
    let mut scope_dirs = Vec::new();
    let direct = launcher_dir.join("node_modules").join("@openai");
    if direct.is_dir() {
        scope_dirs.push(direct);
    } else if launcher_dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("bin")) {
        if let Some(parent) = launcher_dir.parent() {
            for rel in ["node_modules", "lib/node_modules"] {
                let candidate = parent.join(rel).join("@openai");
                if candidate.is_dir() {
                    scope_dirs.push(candidate);
                }
            }
        }
    }
    let want = format!("{command}.exe");
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for scope in scope_dirs {
        let Ok(entries) = std::fs::read_dir(&scope) else {
            return StrictExe::Ambiguous;
        };
        let mut roots = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else { return StrictExe::Ambiguous };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == "codex" || name.starts_with("codex-win32-") || name.starts_with("codex-windows-") {
                let path = entry.path();
                if path.is_dir() {
                    roots.push(path);
                }
            }
        }
        let mut stack: Vec<(PathBuf, usize)> = roots.into_iter().map(|r| (r, 0)).collect();
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                return StrictExe::Ambiguous;
            };
            for entry in entries {
                let Ok(entry) = entry else { return StrictExe::Ambiguous };
                let path = entry.path();
                let Ok(kind) = entry.file_type() else { return StrictExe::Ambiguous };
                if kind.is_file() && entry.file_name().to_string_lossy().eq_ignore_ascii_case(&want) {
                    let Ok(real) = dunce::canonicalize(&path) else { return StrictExe::Ambiguous };
                    if seen.insert(connect::exe_key(&real)) {
                        candidates.push(real);
                        if candidates.len() > 32 {
                            return StrictExe::Ambiguous;
                        }
                    }
                } else if kind.is_dir() && depth < 8 {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    pick_arch_binary(candidates, arch)
}

fn pick_arch_binary(candidates: Vec<PathBuf>, arch: &str) -> StrictExe {
    if candidates.is_empty() {
        // A codex launcher was selected on PATH, yet its prefix contains no native codex.exe:
        // treat as ambiguous so strict mode is never confirmed for an unrelated installation.
        return StrictExe::Ambiguous;
    }
    let is_arm = arch.eq_ignore_ascii_case("aarch64") || arch.eq_ignore_ascii_case("arm64");
    let tag_of = |p: &Path| -> Option<bool> {
        let lower = p.to_string_lossy().to_ascii_lowercase();
        let has_arm = lower.contains("aarch64") || lower.contains("arm64");
        let has_x64 = lower.contains("x86_64") || lower.contains("win32-x64") || lower.contains("x64") || lower.contains("amd64");
        match (has_arm, has_x64) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    };
    let exact_arch: Vec<PathBuf> = candidates.iter().filter(|p| tag_of(p) == Some(is_arm)).cloned().collect();
    if exact_arch.len() == 1 {
        return StrictExe::Exact(exact_arch.into_iter().next().unwrap());
    }
    if exact_arch.len() > 1 {
        return StrictExe::Ambiguous;
    }
    let neutral: Vec<PathBuf> = candidates.into_iter().filter(|p| tag_of(p).is_none()).collect();
    if neutral.len() == 1 {
        StrictExe::Exact(neutral.into_iter().next().unwrap())
    } else {
        StrictExe::Ambiguous
    }
}

/// Resolve the single strict-mode executable for a catalogue CLI card (`#253`).
#[cfg(windows)]
pub(crate) fn cli_strict_exe(id: &str) -> R<Vec<PathBuf>> {
    let cli = CLIS.iter().find(|cli| cli.id == id).ok_or("Неизвестный консольный агент.")?;
    match cli.resolve().1 {
        StrictExe::Exact(exe) => Ok(vec![exe]),
        StrictExe::Ambiguous => Err(format!("Не удалось однозначно определить исполняемый файл {} для строгого режима.", cli.name())),
        StrictExe::Missing => Err(format!("Для {} строгий режим недоступен.", cli.name())),
    }
}

fn collect_node_exes(node_dir: &Path, out: &mut Vec<(&'static str, PathBuf)>) -> bool {
    let mut found = Vec::new();
    let mut incomplete = connect::package_exes(node_dir, 0, &mut found).is_err();
    for path in found {
        match dunce::canonicalize(&path) {
            Ok(exe) => {
                if !out.iter().any(|(_, e)| connect::exe_key(e) == connect::exe_key(&exe)) {
                    out.push(("node", exe));
                }
            }
            Err(_) => incomplete = true,
        }
    }
    incomplete
}

fn collect_codex_exes(codex_dir: &Path, out: &mut Vec<(&'static str, PathBuf)>) -> bool {
    let mut found = Vec::new();
    let walk_err = connect::package_exes(codex_dir, 0, &mut found).is_err();
    let overflow = found.len() > 80;
    let mut incomplete = walk_err || overflow;
    for path in found.into_iter().take(80) {
        match dunce::canonicalize(&path) {
            Ok(exe) => {
                if !out.iter().any(|(_, e)| connect::exe_key(e) == connect::exe_key(&exe)) {
                    out.push(("codex", exe));
                }
            }
            Err(_) => incomplete = true,
        }
    }
    incomplete
}

/// The console agents' own exes on this computer, with short names, for the terminal's strict mode.
pub(crate) fn console_agents() -> ConsoleAgents {
    let mut out: Vec<(&'static str, PathBuf)> = Vec::new();
    let mut incomplete = false;
    for cli in CLIS {
        match cli.resolve().1 {
            StrictExe::Exact(exe) => {
                if !out.iter().any(|(_, e)| connect::exe_key(e) == connect::exe_key(&exe)) {
                    out.push((cli.command, exe));
                }
            }
            StrictExe::Ambiguous => incomplete = true,
            StrictExe::Missing => {}
        }
    }
    // Antidex's own Node and every program under it (an npm agent runs on that node.exe; Amp brings its own amp.exe)
    if let Some(node) = crate::installs::node_dir().filter(|d| d.join("node.exe").is_file()) {
        if collect_node_exes(&node, &mut out) {
            incomplete = true;
        }
    }
    // Codex's package (exec server, sandbox setup, command runner, rg, voice host…) when Antidex unpacked it
    if let (Some(dir), Some(main)) = (codex_dir(), codex_path().filter(|p| p.is_file())) {
        if let Ok(main) = dunce::canonicalize(&main) {
            if out.iter().any(|(_, exe)| connect::exe_key(exe) == connect::exe_key(&main)) {
                if collect_codex_exes(&dir, &mut out) {
                    incomplete = true;
                }
            }
        }
    }
    ConsoleAgents { exes: out, incomplete }
}

/// The catalogue id of a console agent command (`codex` → `codex`, `claude` → `claude-cli`).
pub(crate) fn cli_id(command: &str) -> Option<&'static str> {
    CLIS.iter().find(|cli| cli.command == command).map(|cli| cli.id)
}

/// Every catalogue console agent id.
pub(crate) fn is_cli_id(id: &str) -> bool {
    CLIS.iter().any(|cli| cli.id == id)
}

fn validate_command(terminal: bool, command: Option<&str>) -> R<Option<&'static Cli>> {
    let Some(command) = command else {
        return Ok(None);
    };
    if !terminal {
        return Err("Команда доступна только в терминале.".into());
    }
    CLIS.iter()
        .find(|cli| cli.command == command)
        .map(Some)
        .ok_or_else(|| "Неизвестная команда каталога.".into())
}

pub(crate) fn prepare_terminal(terminal: bool, command: Option<&str>) -> R<Option<Command>> {
    validate_command(terminal, command)?
        .map(|cli| {
            cli.find()
                .ok_or_else(|| format!("{} не найден.", cli.name()))
        })
        .transpose()
}

pub(crate) fn terminal_startup(command: &Command) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    // Keep paths and arguments as data, including apostrophes and PowerShell metacharacters.
    let tokens = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|arg| {
            let encoded = STANDARD.encode(arg.to_string_lossy().as_bytes());
            format!("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))")
        })
        .collect::<Vec<_>>();
    format!("& {}", tokens.join(" "))
}

fn editor_cli_name(id: &str) -> Option<&str> {
    match id {
        "vscode" => Some("code"),
        "cursor" | "windsurf" | "trae" | "kiro" | "antigravity" | "qoder" | "codebuddy" => Some(id),
        _ => None,
    }
}

fn editor_cli(id: &str, exe: &Path) -> Option<PathBuf> {
    let name = editor_cli_name(id)?;
    let root = exe.parent()?;
    // Only use a launcher from this installation. The app executable itself is not a CLI.
    ["bin", "resources/app/bin", ""]
        .into_iter()
        .find_map(|dir| {
            let extensions: &[&str] = if dir.is_empty() {
                &["cmd", "bat"]
            } else {
                &["cmd", "bat", "exe"]
            };
            extensions
                .iter()
                .map(|ext| root.join(dir).join(format!("{name}.{ext}")))
                .find(|path| path.is_file())
        })
}

#[derive(Serialize)]
struct DesktopEntry {
    #[serde(flatten)]
    tool: connect::Tool,
    extension: bool,
}

#[derive(Serialize)]
struct TerminalEntry {
    #[serde(flatten)]
    cli: &'static Cli,
    name: &'static str,
    installed: bool,
    /// the agent's own exe (strict mode closes it wherever it is started from)
    path: Option<String>,
    /// the exe's own icon (a PNG data URL) for the program list, when it has one
    icon: Option<String>,
    can_strict: bool,
    strict: connect::StrictStatus,
}

#[derive(Serialize)]
pub(crate) struct Catalogue {
    tools: Vec<DesktopEntry>,
    clis: Vec<TerminalEntry>,
}

#[tauri::command]
pub(crate) async fn apps_catalogue() -> R<Catalogue> {
    tokio::task::spawn_blocking(catalogue).await.map_err(e)
}

/// The catalogue (blocking: files, the registry, processes and the firewall).
pub(crate) fn catalogue() -> Catalogue {
    let ((installed, hints), rules) = crate::installs_and_rules();
    let tools = crate::known_connect_tools(&installed, &hints, rules.as_ref(), &crate::running_exes());
    let antidex = std::env::current_exe().unwrap_or_default();
    Catalogue {
        tools: tools
            .into_iter()
            .map(|tool| {
                let extension = tool
                    .path
                    .as_deref()
                    .is_some_and(|path| editor_cli(&tool.id, Path::new(path)).is_some());
                DesktopEntry { tool, extension }
            })
            .collect(),
        clis: CLIS
            .iter()
            .map(|cli| {
                let (found, resolved) = cli.resolve();
                let exe = match &resolved {
                    StrictExe::Exact(path) => Some(path.clone()),
                    StrictExe::Missing | StrictExe::Ambiguous => None,
                };
                let can_strict = exe
                    .as_deref()
                    .is_some_and(|exe| connect::strict_allowed(exe, &antidex).is_ok());
                let exes = exe.clone().map(|exe| [exe]);
                let rule = connect::rule_name(cli.id);
                let strict = match resolved {
                    StrictExe::Ambiguous => match rules.as_ref() {
                        Some(fw) if connect::rules_present(fw, &rule) => connect::StrictStatus::Stale,
                        _ => connect::StrictStatus::Unknown,
                    },
                    _ => connect::current_status(
                        rules.as_ref(),
                        &rule,
                        exes.as_ref().map(|exes| exes.as_slice()),
                    ),
                };
                TerminalEntry {
                    cli,
                    name: cli.name(),
                    installed: found.is_some(),
                    icon: exe.as_deref().and_then(crate::installed::exe_icon),
                    path: exe.map(|exe| exe.display().to_string()),
                    can_strict,
                    strict,
                }
            })
            .collect(),
    }
}

fn extension_args(install: bool) -> &'static [&'static str] {
    if install {
        &["--install-extension", EXTENSION]
    } else {
        &["--list-extensions"]
    }
}

fn extension_present(output: &str) -> bool {
    output
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(EXTENSION))
}

fn extension_error(output: &apps::Output) -> String {
    output
        .stderr
        .lines()
        .chain(output.stdout.lines())
        .map(str::trim)
        .find(|line| line.to_ascii_lowercase().contains(EXTENSION))
        .or_else(|| {
            output
                .stderr
                .lines()
                .chain(output.stdout.lines().rev())
                .map(str::trim)
                .find(|line| !line.is_empty())
        })
        .unwrap_or("CLI редактора не ответил.")
        .to_owned()
}

/// Listing extensions is local work. The CLI still gets a proxy address, a closed local port, so it can never
/// reach the network directly; it just does not need the profile's exit to answer.
const NO_NETWORK_PORT: u16 = 9;

async fn run_extension_cli(cli: &Path, port: u16, install: bool) -> R<apps::Output> {
    let mut command = Command::new(cli);
    apps::proxy_env(&mut command, port);
    command
        .env_remove("VSCODE_IPC_HOOK_CLI")
        .args(extension_args(install));
    let limit = std::time::Duration::from_secs(if install { 120 } else { 20 });
    apps::collect_within(apps::spawn(command, true).map_err(e)?, limit)
        .await
        .map_err(|error| {
            if install {
                "Расширение не скачалось через прокси за 2 минуты. Проверь, что прокси подключён, и попробуй ещё раз.".to_string()
            } else {
                error
            }
        })
}

async fn extension_listed(cli: &Path) -> bool {
    matches!(run_extension_cli(cli, NO_NETWORK_PORT, false).await, Ok(result) if result.success && extension_present(&result.stdout))
}

/// With no target, check installed extensions. With a target, install and check it in that editor.
#[tauri::command]
pub(crate) async fn apps_claude_extensions(
    app: State<'_, App>,
    id: String,
    install_for: Option<String>,
) -> R<Vec<&'static str>> {
    apps::require_launch_support()?;
    let profile = get(&app, &id)?;
    let target = install_for
        .as_deref()
        .map(|id| {
            connect::KNOWN
                .iter()
                .find(|tool| tool.id == id && editor_cli_name(id).is_some())
                .map(|tool| tool.id)
                .ok_or("Неизвестный CLI редактора.")
        })
        .transpose()?;
    let editors = tokio::task::spawn_blocking(move || {
        let (installed, hints) = connect::installs();
        connect::KNOWN
            .iter()
            .filter(|tool| {
                editor_cli_name(tool.id).is_some() && target.is_none_or(|id| tool.id == id)
            })
            .filter_map(|tool| {
                let (exe, _) = connect::locate(tool, &installed, &hints)?;
                editor_cli(tool.id, Path::new(&exe)).map(|cli| (tool.id, cli))
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(e)?;
    if editors.is_empty() {
        return if target.is_some() {
            Err("CLI редактора не найден.".into())
        } else {
            Ok(Vec::new())
        };
    }
    let mut connected = Vec::new();
    for (editor, cli) in editors {
        if target.is_some() {
            // Already there (installed by hand or earlier): nothing to download, so the proxy is not needed.
            if extension_listed(&cli).await {
                connected.push(editor);
                continue;
            }
            let (port, _) = program_exit(&app, &profile).await?;
            let result = run_extension_cli(&cli, port, true).await?;
            if !result.success {
                return Err(extension_error(&result));
            }
        }
        match run_extension_cli(&cli, NO_NETWORK_PORT, false).await {
            Ok(result) if result.success && extension_present(&result.stdout) => {
                connected.push(editor)
            }
            Ok(result) if target.is_some() && !result.success => {
                return Err(extension_error(&result))
            }
            Ok(_) if target.is_some() => {
                return Err("CLI не подтвердил установку Claude Code.".into())
            }
            Err(error) if target.is_some() => return Err(error),
            _ => {}
        }
    }
    Ok(connected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_ids_are_unique_and_reuse_known_editors() {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        assert!(connect::KNOWN.iter().all(|tool| ids.insert(tool.id)));
        assert!(CLIS.iter().all(|cli| ids.insert(cli.id)));
        assert!(ids.insert("xcode"));
        assert_eq!(
            CLIS.iter().map(Cli::name).collect::<Vec<_>>(),
            ["Claude Code CLI", "Codex CLI", "Grok Build CLI", "Antigravity CLI", "OpenCode CLI", "OpenClaw CLI", "Hermes Agent CLI", "Crush CLI", "Gemini CLI", "Qwen Code CLI", "GitHub Copilot CLI", "Amp CLI"]
        );
        assert_eq!(
            connect::KNOWN
                .iter()
                .filter_map(|tool| editor_cli_name(tool.id))
                .collect::<Vec<_>>(),
            ["cursor", "code", "windsurf", "trae", "kiro", "antigravity", "qoder", "codebuddy"]
        );
    }

    #[test]
    fn optional_terminal_command_must_be_a_catalogue_command() {
        assert!(validate_command(true, None).unwrap().is_none());
        assert!(validate_command(false, None).unwrap().is_none());
        for cli in CLIS {
            assert_eq!(
                validate_command(true, Some(cli.command))
                    .unwrap()
                    .unwrap()
                    .id,
                cli.id
            );
            assert!(validate_command(false, Some(cli.command)).is_err());
        }
        for unknown in ["", "git", "claude.exe", "codex --help", "grok; whoami"] {
            assert!(validate_command(true, Some(unknown)).is_err());
        }
    }

    #[test]
    fn extension_cli_uses_the_official_extension_and_matches_full_ids() {
        assert_eq!(
            extension_args(true),
            ["--install-extension", "anthropic.claude-code"]
        );
        assert_eq!(extension_args(false), ["--list-extensions"]);
        assert!(extension_present(
            "other.extension\r\nAnthropic.claude-code\r\n"
        ));
        assert!(!extension_present(
            "anthropic.claude-code-preview\nother.claude-code"
        ));
    }

    #[test]
    fn marketplace_error_keeps_the_cli_message() {
        let output = apps::Output {
            success: false,
            code: Some(1),
            stdout: "Installing extensions...\nExtension 'anthropic.claude-code' not found.\n"
                .into(),
            stderr: "Failed Installing Extensions.\n".into(),
            truncated: false,
        };
        assert_eq!(
            extension_error(&output),
            "Extension 'anthropic.claude-code' not found."
        );
    }

    #[test]
    fn codex_npm_binary_follows_selected_launcher_prefix_and_arch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let p1 = root.join("prefix1");
        let p2 = root.join("prefix2");
        let b1_x64 = p1.join("node_modules/@openai/codex/vendor/x86_64-pc-windows-msvc/codex/codex.exe");
        let b1_arm = p1.join("node_modules/@openai/codex/vendor/aarch64-pc-windows-msvc/codex/codex.exe");
        let b2_x64 = p2.join("node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/codex/codex.exe");
        for path in [&b1_x64, &b1_arm, &b2_x64] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        let l1 = p1.join("codex.cmd");
        let l2 = p2.join("codex.cmd");
        std::fs::write(&l1, b"@echo off\n").unwrap();
        std::fs::write(&l2, b"@echo off\n").unwrap();

        assert_eq!(npm_binary_for_launcher("codex", &l1, "x86_64"), StrictExe::Exact(b1_x64.clone()));
        assert_eq!(npm_binary_for_launcher("codex", &l1, "aarch64"), StrictExe::Exact(b1_arm.clone()));
        assert_eq!(npm_binary_for_launcher("codex", &l2, "x86_64"), StrictExe::Exact(b2_x64.clone()));
        assert_eq!(npm_binary_for_launcher("codex", &l2, "aarch64"), StrictExe::Ambiguous);

        // Ambiguous: two distinct x86_64 copies under one prefix must never return Exact (#253).
        let dup = p2.join("node_modules/@openai/codex/vendor/x86_64-pc-windows-msvc/codex/codex.exe");
        std::fs::create_dir_all(dup.parent().unwrap()).unwrap();
        std::fs::write(&dup, b"x").unwrap();
        assert_eq!(npm_binary_for_launcher("codex", &l2, "x86_64"), StrictExe::Ambiguous);
    }

    #[test]
    fn node_walk_error_and_codex_helper_overflow_mark_agents_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        // > 80 helpers under codex dir -> incomplete (#251).
        let codex = dir.path().join("codex");
        std::fs::create_dir_all(&codex).unwrap();
        for i in 0..85 {
            std::fs::write(codex.join(format!("helper-{i}.exe")), b"x").unwrap();
        }
        let mut out = Vec::new();
        assert!(collect_codex_exes(&codex, &mut out));
        // > 200 exes under node dir triggers package_exes error -> incomplete (#251).
        let node = dir.path().join("node");
        std::fs::create_dir_all(&node).unwrap();
        for i in 0..205 {
            std::fs::write(node.join(format!("tool-{i}.exe")), b"x").unwrap();
        }
        let mut out2 = Vec::new();
        assert!(collect_node_exes(&node, &mut out2));
    }
}

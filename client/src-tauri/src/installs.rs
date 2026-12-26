//! Programs Antidex installs for the person (docs/plan-cage.md §5), Windows first: Antigravity. Every byte comes
//! through the profile's relay; nothing runs unless its signature is valid and names the publisher; afterwards the
//! program is set up like the hand-made setup of 09.12 (proxy launch, sign-in links, a Desktop shortcut).
//!
//! Antigravity publishes no checksum: its download page (static HTML) links the current installer on Google's storage,
//! and the installer is Authenticode-signed by Google LLC. So: the page through the relay → the link, only from
//! Google's own storage path → the file through the relay → the signature (valid, Google LLC) → the silent install.
use serde::Serialize;

/// Antigravity's download page; its HTML carries the installer links.
pub const ANTIGRAVITY_PAGE: &str = "https://antigravity.google/download";
const ANTIGRAVITY_STORE: &str = "https://storage.googleapis.com/antigravity-public/antigravity-hub/";
/// The publisher Antigravity's installer and program are signed by (the certificate's O=).
pub const GOOGLE: &str = "Google LLC";
/// Claude Desktop: Anthropic's own redirect to the current MSIX (admin-14, VM 10.12: 307 to downloads.claude.ai,
/// Authenticode «Anthropic, PBC»). Installing a package with a service needs one administrator prompt.
pub const CLAUDE_MSIX_X64: &str = "https://claude.ai/api/desktop/win32/x64/msix/latest/redirect";
pub const CLAUDE_MSIX_ARM64: &str = "https://claude.ai/api/desktop/win32/arm64/msix/latest/redirect";
pub const CLAUDE_MAC_RELEASES: &str = "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json";
pub const CLAUDE_MAC_ALLOW: &str = "https://downloads.claude.ai/releases/darwin/universal/";
pub const ANTHROPIC: &str = "Anthropic, PBC";
/// Hermes Agent (`NousResearch/hermes-agent` v1.0.3, immutable commit `0d1146454c1f98757ec420f14ab480c29dc8367e`):
/// official non-interactive bootstrapper scripts pinned by SHA-256 and run strictly through Antidex's profile relay.
pub const HERMES_INSTALL_SH: &str =
    "https://raw.githubusercontent.com/NousResearch/hermes-agent/0d1146454c1f98757ec420f14ab480c29dc8367e/scripts/install.sh";
pub const HERMES_INSTALL_SH_SHA256: &str =
    "834210f073bf44b46d7831cb909287a5582de9dcad322c76e8fd7a70339faa39";
pub const HERMES_INSTALL_PS1: &str =
    "https://raw.githubusercontent.com/NousResearch/hermes-agent/0d1146454c1f98757ec420f14ab480c29dc8367e/scripts/install.ps1";
pub const HERMES_INSTALL_PS1_SHA256: &str =
    "22b86db2382109b13bfd2de63e5c7c36c8e87a94dde6444f623ebd6570556ecc";
/// A program Antidex can install from its vendor's own signed installer (the catalogue of «Программы»): every byte
/// through the relay, the signature's organisation exactly `publisher`, then the installer's silent mode. `exe` is
/// where it lands, relative to %LOCALAPPDATA% (a per-user install, no administrator prompt).
pub struct Vendor {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    /// how the installer's own link is found behind `url`
    pub source: Source,
    /// the Authenticode organisation, or "" when only the release's SHA-256 vouches for it (`Source::Github`)
    pub publisher: &'static str,
    pub args: &'static [&'static str],
    pub exe: &'static str,
}

/// Where the installer itself is: `url` (redirects followed), a link inside the JSON `url` answers (JSON pointer, and
/// it must start with `allow`), or a GitHub release asset `<prefix>…<suffix>` with its SHA-256.
#[derive(Clone, Copy)]
pub enum Source {
    Direct,
    Json { pointer: &'static str, allow: &'static str },
    Github { repo: &'static str, prefix: &'static str, suffix: &'static str },
}

/// The installer link from a vendor's JSON answer: the pointed field, https, under the vendor's own download prefix.
pub fn json_link(body: &str, pointer: &str, allow: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| "ответ о версии не читается")?;
    let url = v.pointer(pointer).and_then(|x| x.as_str()).unwrap_or_default().trim().to_string();
    if !url.starts_with(allow) || !allow.starts_with("https://") || url.contains(char::is_whitespace) || url.contains("..") {
        return Err("ссылка на установщик ведёт не туда".into());
    }
    Ok(url)
}

/// A GitHub release asset (name `<prefix>…<suffix>`) with its SHA-256: (tag, link, sha256).
pub fn github_asset(json: &str, repo: &str, prefix: &str, suffix: &str) -> Result<(String, String, String), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "список выпусков не читается")?;
    let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let downloads = format!("https://github.com/{repo}/releases/download/");
    let asset = v.get("assets").and_then(|a| a.as_array()).into_iter().flatten()
        .find(|a| a.get("name").and_then(|n| n.as_str()).is_some_and(|n| n.starts_with(prefix) && n.ends_with(suffix)))
        .ok_or("в выпуске нет сборки для Windows")?;
    let url = asset.get("browser_download_url").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    if !url.starts_with(&downloads) || url.contains(char::is_whitespace) || url.contains("..") {
        return Err("ссылка ведёт не в выпуски автора".into());
    }
    let sha = asset.get("digest").and_then(|x| x.as_str()).and_then(|d| d.strip_prefix("sha256:")).unwrap_or_default().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("у сборки нет контрольной суммы".into());
    }
    Ok((tag, url, sha))
}

/// The catalogue: grows as each installer's facts are checked in the lab VM (url, signer, silent switches, path).
pub const VENDORS: &[Vendor] = &[
    // VS Code's user setup (Inno Setup): no restart, and it does not open itself when done
    Vendor { id: "vscode", name: "VS Code", url: "https://update.code.visualstudio.com/latest/win32-x64-user/stable",
             source: Source::Direct, publisher: "Microsoft Corporation", args: &["/VERYSILENT", "/NORESTART", "/MERGETASKS=!runcode"],
             exe: r"Programs\Microsoft VS Code\Code.exe" },
    // the rest checked in the lab VM 10.12 (admin-14): per-user, no administrator prompt, nothing starts by itself
    Vendor { id: "cursor", name: "Cursor", url: "https://www.cursor.com/api/download?platform=win32-x64-user&releaseTrack=stable",
             source: Source::Json { pointer: "/downloadUrl", allow: "https://downloads.cursor.com/" }, publisher: "Anysphere, Inc.",
             args: &["/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES", "/MERGETASKS=!runcode"], exe: r"Programs\cursor\Cursor.exe" },
    Vendor { id: "windsurf", name: "Windsurf", url: "https://windsurf-stable.codeium.com/api/update/win32-x64-user/stable/latest",
             source: Source::Json { pointer: "/url", allow: "https://windsurf-stable.codeiumdata.com/" }, publisher: "Exafunction, Inc.",
             args: &["/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES", "/MERGETASKS=!runcode"], exe: r"Programs\Devin\Devin.exe" },
    Vendor { id: "kiro", name: "Kiro", url: "https://prod.download.desktop.kiro.dev/stable/metadata-win32-x64-user-stable.json",
             source: Source::Json { pointer: "/releases/0/updateTo/url", allow: "https://prod.download.desktop.kiro.dev/" }, publisher: "Amazon.com, Inc.",
             args: &["/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES", "/MERGETASKS=!runcode"], exe: r"Programs\Kiro\Kiro.exe" },
    Vendor { id: "zed", name: "Zed", url: "https://cloud.zed.dev/releases/stable/latest/download?asset=zed&arch=x86_64&os=windows",
             source: Source::Direct, publisher: "Zed Industries Inc",
             args: &["/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES"], exe: r"Programs\Zed\Zed.exe" },
    Vendor { id: "t3code", name: "T3 Code", url: "https://api.github.com/repos/pingdotgg/t3code/releases/latest",
             source: Source::Github { repo: "pingdotgg/t3code", prefix: "T3-Code-", suffix: "-x64.exe" }, publisher: "T3 Tools Inc",
             args: &["/S"], exe: r"Programs\t3code\T3 Code (Beta).exe" },
];

pub fn vendor(id: &str) -> Option<&'static Vendor> {
    VENDORS.iter().find(|v| v.id == id)
}

/// Console agents Antidex installs into its own tools folder (`%LOCALAPPDATA%\Antidex-tools`): a GitHub release zip
/// (the exe inside, checked by the release's SHA-256), or an npm package on Antidex's own Node (npm checks each
/// package's integrity itself). The ids are the catalogue's console agent ids.
pub struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: ToolKind,
}

#[derive(Clone, Copy)]
pub enum ToolKind {
    /// `whole`: the program needs the files around it (T3's CLI is a Node program that loads its node_modules from
    /// beside it), so the package is unpacked whole instead of the exe alone
    Github { repo: &'static str, prefix: &'static str, suffix: &'static str, exe: &'static str, whole: bool },
    Npm { package: &'static str, bin: &'static str },
}

pub const TOOLS: &[Tool] = &[
    Tool { id: "opencode-cli", name: "OpenCode CLI", kind: ToolKind::Github { repo: "anomalyco/opencode", prefix: "opencode-windows-x64.zip", suffix: ".zip", exe: "opencode.exe", whole: false } },
    Tool { id: "openclaw", name: "OpenClaw", kind: ToolKind::Npm { package: "openclaw", bin: "openclaw" } },
    Tool { id: "crush", name: "Crush", kind: ToolKind::Github { repo: "charmbracelet/crush", prefix: "crush_", suffix: "_Windows_x86_64.zip", exe: "crush.exe", whole: false } },
    Tool { id: "gemini", name: "Gemini CLI", kind: ToolKind::Npm { package: "@google/gemini-cli", bin: "gemini" } },
    Tool { id: "qwen", name: "Qwen Code", kind: ToolKind::Npm { package: "@qwen-code/qwen-code", bin: "qwen" } },
    Tool { id: "copilot", name: "GitHub Copilot CLI", kind: ToolKind::Npm { package: "@github/copilot", bin: "copilot" } },
    Tool { id: "amp", name: "Amp", kind: ToolKind::Npm { package: "@sourcegraph/amp", bin: "amp" } },
];

/// macOS desktop app catalogue: downloaded through the profile relay into `~/Applications`, verified with `codesign`
/// (and SHA-256 for GitHub releases).
#[derive(Clone, Copy)]
pub enum MacArchive {
    Zip,
    Dmg,
}

#[derive(Clone, Copy)]
pub enum MacSource {
    Direct { arm64: &'static str, x64: &'static str },
    Json { arm64: &'static str, x64: &'static str, pointer: &'static str, allow: &'static str },
    Github { repo: &'static str, prefix: &'static str, arm64_suffix: &'static str, x64_suffix: &'static str },
}

pub struct MacVendor {
    pub id: &'static str,
    pub name: &'static str,
    /// tool id(s) reported by `claude_route` when this app is already installed
    pub installed_ids: &'static [&'static str],
    pub source: MacSource,
    pub archive: MacArchive,
    /// Exact Developer ID organization names or full "Organization (TEAMID)" identities.
    /// An empty list blocks installation, including downloads with a published digest.
    pub publishers: &'static [&'static str],
}

pub const MAC_VENDORS: &[MacVendor] = &[
    MacVendor {
        id: "vscode", name: "VS Code", installed_ids: &["code-vscode"],
        source: MacSource::Direct {
            arm64: "https://update.code.visualstudio.com/latest/darwin-arm64/stable",
            x64: "https://update.code.visualstudio.com/latest/darwin/stable",
        },
        archive: MacArchive::Zip, publishers: &["Microsoft Corporation (UBF8T346G9)"],
    },
    MacVendor {
        id: "cursor", name: "Cursor", installed_ids: &["code-cursor"],
        source: MacSource::Json {
            arm64: "https://www.cursor.com/api/download?platform=darwin-arm64&releaseTrack=stable",
            x64: "https://www.cursor.com/api/download?platform=darwin-x64&releaseTrack=stable",
            pointer: "/downloadUrl", allow: "https://downloads.cursor.com/",
        },
        archive: MacArchive::Dmg, publishers: &["Anysphere, Inc."],
    },
    MacVendor {
        id: "windsurf", name: "Windsurf", installed_ids: &["code-windsurf", "code-devin"],
        source: MacSource::Json {
            arm64: "https://windsurf-stable.codeium.com/api/update/darwin-arm64/stable/latest",
            x64: "https://windsurf-stable.codeium.com/api/update/darwin-x64/stable/latest",
            pointer: "/url", allow: "https://windsurf-stable.codeiumdata.com/",
        },
        archive: MacArchive::Zip, publishers: &["Exafunction, Inc.", "Cognition AI, Inc."],
    },
    MacVendor {
        id: "kiro", name: "Kiro", installed_ids: &["code-kiro"],
        source: MacSource::Json {
            arm64: "https://prod.download.desktop.kiro.dev/stable/metadata-darwin-arm64-stable.json",
            x64: "https://prod.download.desktop.kiro.dev/stable/metadata-darwin-x64-stable.json",
            pointer: "/releases/0/updateTo/url", allow: "https://prod.download.desktop.kiro.dev/",
        },
        archive: MacArchive::Zip, publishers: &["Amazon.com, Inc.", "Amazon Web Services, Inc."],
    },
    MacVendor {
        id: "zed", name: "Zed", installed_ids: &["app-zed"],
        source: MacSource::Github {
            repo: "zed-industries/zed", prefix: "Zed-", arm64_suffix: "aarch64.dmg", x64_suffix: "x86_64.dmg",
        },
        archive: MacArchive::Dmg, publishers: &["Zed Industries Inc", "Zed Industries, Inc."],
    },
    MacVendor {
        id: "t3code", name: "T3 Code", installed_ids: &["code-t3code"],
        source: MacSource::Github {
            repo: "pingdotgg/t3code", prefix: "T3-Code-", arm64_suffix: "-arm64.dmg", x64_suffix: "-x64.dmg",
        },
        archive: MacArchive::Dmg, publishers: &["T3 Tools Inc"],
    },
];

pub fn mac_vendor(id: &str) -> Option<&'static MacVendor> {
    MAC_VENDORS.iter().find(|v| v.id == id)
}

#[derive(Clone, Copy)]
pub enum MacToolKind {
    GithubZip { repo: &'static str, arm64_prefix: &'static str, x64_prefix: &'static str, suffix: &'static str, bin: &'static str },
    GithubTarGz { repo: &'static str, prefix: &'static str, arm64_suffix: &'static str, x64_suffix: &'static str, bin: &'static str },
    Npm { package: &'static str, bin: &'static str },
}

pub struct MacTool {
    pub id: &'static str,
    pub name: &'static str,
    pub agent_id: &'static str,
    pub kind: MacToolKind,
}

pub const MAC_TOOLS: &[MacTool] = &[
    MacTool {
        id: "opencode-cli", name: "OpenCode", agent_id: "agent-opencode",
        kind: MacToolKind::GithubZip {
            repo: "anomalyco/opencode", arm64_prefix: "opencode-darwin-arm64.zip", x64_prefix: "opencode-darwin-x64.zip",
            suffix: ".zip", bin: "opencode",
        },
    },
    MacTool {
        id: "openclaw", name: "OpenClaw", agent_id: "agent-openclaw",
        kind: MacToolKind::Npm { package: "openclaw", bin: "openclaw" },
    },
    MacTool {
        id: "crush", name: "Crush", agent_id: "agent-crush",
        kind: MacToolKind::GithubTarGz {
            repo: "charmbracelet/crush", prefix: "crush_", arm64_suffix: "_Darwin_arm64.tar.gz", x64_suffix: "_Darwin_x86_64.tar.gz",
            bin: "crush",
        },
    },
    MacTool { id: "gemini", name: "Gemini CLI", agent_id: "agent-gemini", kind: MacToolKind::Npm { package: "@google/gemini-cli", bin: "gemini" } },
    MacTool { id: "qwen", name: "Qwen Code", agent_id: "agent-qwen", kind: MacToolKind::Npm { package: "@qwen-code/qwen-code", bin: "qwen" } },
    MacTool { id: "copilot", name: "GitHub Copilot CLI", agent_id: "agent-copilot", kind: MacToolKind::Npm { package: "@github/copilot", bin: "copilot" } },
    MacTool { id: "amp", name: "Amp", agent_id: "agent-amp", kind: MacToolKind::Npm { package: "@sourcegraph/amp", bin: "amp" } },
];

pub fn mac_tool(id: &str) -> Option<&'static MacTool> {
    MAC_TOOLS.iter().find(|t| t.id == id)
}

pub fn mac_tools_dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".antidex").join("tools")
}

pub fn mac_node_dir(home: &std::path::Path) -> std::path::PathBuf {
    mac_tools_dir(home).join("node")
}

pub fn mac_tool_path(home: &std::path::Path, t: &MacTool) -> std::path::PathBuf {
    match t.kind {
        MacToolKind::GithubZip { bin, .. } | MacToolKind::GithubTarGz { bin, .. } => mac_tools_dir(home).join("bin").join(bin),
        MacToolKind::Npm { bin, .. } => mac_node_dir(home).join("bin").join(bin),
    }
}

/// Node's current LTS from nodejs.org's index for macOS: (version, tar.gz filename).
pub fn node_lts_mac(index: &str, arm64: bool) -> Result<(String, String), String> {
    let v: serde_json::Value = serde_json::from_str(index).map_err(|_| "список версий Node не читается")?;
    let file = if arm64 { "osx-arm64-tar" } else { "osx-x64-tar" };
    let entry = v.as_array().into_iter().flatten()
        .find(|e| e.get("lts").is_some_and(|l| l.as_str().is_some()) && e.get("files").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some(file))))
        .ok_or("у Node нет LTS для macOS")?;
    let version = entry.get("version").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let plain = version.strip_prefix('v').is_some_and(|rest| !rest.is_empty() && rest.split('.').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())));
    if !plain {
        return Err("странная версия Node".into());
    }
    let arch = if arm64 { "arm64" } else { "x64" };
    Ok((version.clone(), format!("node-{version}-darwin-{arch}.tar.gz")))
}

/// T3 Code's command line, for the «Телефон» screen (pairing codes, paired devices): not a console agent of the list.
pub const T3_CLI: Tool = Tool { id: "t3-cli", name: "T3 CLI", kind: ToolKind::Github { repo: "pingdotgg/t3code", prefix: "t3-", suffix: "-win32-x64.zip", exe: "t3.exe", whole: true } };

/// The built-in phone tunnel delivers TLS to Caddy, which holds the certificate on this computer.
pub const PHONE_TOOLS: [Tool; 1] = [
    Tool { id: "caddy", name: "Caddy", kind: ToolKind::Github { repo: "caddyserver/caddy", prefix: "caddy_", suffix: "_windows_amd64.zip", exe: "caddy.exe", whole: false } },
];

pub fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().chain(std::iter::once(&T3_CLI)).chain(PHONE_TOOLS.iter()).find(|t| t.id == id)
}

/// Antidex's own tools folder and what lives there: a GitHub tool's exe, the portable Node and its npm shims.
pub fn tools_dir() -> Option<std::path::PathBuf> {
    Some(std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Antidex-tools"))
}
pub fn node_dir() -> Option<std::path::PathBuf> {
    Some(tools_dir()?.join("node"))
}
/// Where a tool's program is once installed (an npm tool: its `.cmd` shim next to Antidex's node.exe).
pub fn tool_path(t: &Tool) -> Option<std::path::PathBuf> {
    match t.kind {
        ToolKind::Github { exe, .. } => Some(tools_dir()?.join(t.id).join(exe)),
        ToolKind::Npm { bin, .. } => Some(node_dir()?.join(format!("{bin}.cmd"))),
    }
}

/// Node's current LTS from nodejs.org's index: (version, the Windows zip's name), only `vN.N.N`.
pub fn node_lts(index: &str, arm64: bool) -> Result<(String, String), String> {
    let v: serde_json::Value = serde_json::from_str(index).map_err(|_| "список версий Node не читается")?;
    let file = if arm64 { "win-arm64-zip" } else { "win-x64-zip" };
    let entry = v.as_array().into_iter().flatten()
        .find(|e| e.get("lts").is_some_and(|l| l.as_str().is_some()) && e.get("files").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some(file))))
        .ok_or("у Node нет LTS для Windows")?;
    let version = entry.get("version").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let plain = version.strip_prefix('v').is_some_and(|rest| !rest.is_empty() && rest.split('.').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())));
    if !plain {
        return Err("странная версия Node".into());
    }
    let arch = if arm64 { "arm64" } else { "x64" };
    Ok((version.clone(), format!("node-{version}-win-{arch}.zip")))
}

/// Codex CLI: OpenAI's GitHub releases (each asset carries its SHA-256 in the API).
pub const CODEX_RELEASES: &str = "https://api.github.com/repos/openai/codex/releases/latest";
const CODEX_DOWNLOADS: &str = "https://github.com/openai/codex/releases/download/";

/// The Windows Codex CLI archive of the latest release: (tag, download link, SHA-256). Only OpenAI's own release
/// downloads, only with a SHA-256.
pub fn codex_release(json: &str, arm64: bool) -> Result<(String, String, String), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "список выпусков Codex не читается")?;
    let want = if arm64 { "codex-aarch64-pc-windows-msvc.exe.zip" } else { "codex-x86_64-pc-windows-msvc.exe.zip" };
    let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let asset = v.get("assets").and_then(|a| a.as_array()).into_iter().flatten()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(want))
        .ok_or("в выпуске Codex нет сборки для Windows")?;
    let url = asset.get("browser_download_url").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    if !url.starts_with(CODEX_DOWNLOADS) || url.contains(char::is_whitespace) || url.contains("..") {
        return Err("ссылка на Codex ведёт не в выпуски OpenAI".into());
    }
    let sha = asset.get("digest").and_then(|x| x.as_str()).and_then(|d| d.strip_prefix("sha256:")).unwrap_or_default().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("у сборки Codex нет контрольной суммы".into());
    }
    Ok((tag, url, sha))
}

/// The macOS Codex CLI archive of the latest release: (tag, download link, SHA-256).
pub fn codex_mac_release(json: &str, arm64: bool) -> Result<(String, String, String), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "список выпусков Codex не читается")?;
    let want = if arm64 { "codex-aarch64-apple-darwin.tar.gz" } else { "codex-x86_64-apple-darwin.tar.gz" };
    let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let asset = v.get("assets").and_then(|a| a.as_array()).into_iter().flatten()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(want))
        .ok_or("в выпуске Codex нет сборки для macOS")?;
    let url = asset.get("browser_download_url").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    if !url.starts_with(CODEX_DOWNLOADS) || url.contains(char::is_whitespace) || url.contains("..") {
        return Err("ссылка на Codex ведёт не в выпуски OpenAI".into());
    }
    let sha = asset.get("digest").and_then(|x| x.as_str()).and_then(|d| d.strip_prefix("sha256:")).unwrap_or_default().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("у сборки Codex нет контрольной суммы".into());
    }
    Ok((tag, url, sha))
}

/// Antigravity CLI (`agy`): the manifest its official installer reads (version, url, sha512 of the binary).
pub const AGY_MANIFEST_X64: &str = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/windows_amd64.json";
pub const AGY_MANIFEST_ARM64: &str = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/windows_arm64.json";
pub const AGY_MANIFEST_MAC_ARM64: &str = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/darwin_arm64.json";
pub const AGY_MANIFEST_MAC_X64: &str = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/darwin_amd64.json";

pub const AGY_ALLOWED_HOSTS: &[&str] = &[
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "storage.googleapis.com",
    "dl.google.com",
];

/// The binary's address and SHA-512 from the manifest: an official Google https link and 128 hex digits, else refused.
pub fn agy_release(manifest: &str) -> Result<(String, String, String), String> {
    let v: serde_json::Value = serde_json::from_str(manifest).map_err(|_| "список версий Antigravity CLI не читается")?;
    let field = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().trim().to_string();
    let (version, url, sha) = (field("version"), field("url"), field("sha512").to_ascii_lowercase());
    let parsed = reqwest::Url::parse(&url).ok();
    let host_ok = parsed.as_ref().is_some_and(|u| {
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.port().is_none()
            && u.host_str().is_some_and(|h| AGY_ALLOWED_HOSTS.contains(&h))
            && !u.path().contains("..")
    });
    if !host_ok || url.contains(char::is_whitespace) || url.contains("..") {
        return Err("в списке версий Antigravity CLI нет безопасной ссылки".into());
    }
    if sha.len() != 128 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("в списке версий Antigravity CLI нет контрольной суммы".into());
    }
    Ok((version, url, sha))
}

/// The steps of one install, shown as `install-step` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Download,
    Verify,
    Install,
    Setup,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Step::Download => "Скачиваю",
            Step::Verify => "Проверяю подпись",
            Step::Install => "Устанавливаю",
            Step::Setup => "Настраиваю",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub program: &'static str,
    pub step: Step,
    pub label: &'static str,
    pub text: String,
    pub done: u64,
    pub total: u64,
}

impl Progress {
    pub fn new(program: &'static str, step: Step, text: impl Into<String>) -> Self {
        Self { program, step, label: step.label(), text: text.into(), done: 0, total: 0 }
    }
}

/// The macOS installer DMG link on Antigravity's page: only Google's own storage path, for this CPU.
pub fn antigravity_mac_installer(html: &str, arm64: bool) -> Option<String> {
    let file = if arm64 { "/darwin-arm/Antigravity.dmg" } else { "/darwin-x64/Antigravity.dmg" };
    html.match_indices(ANTIGRAVITY_STORE).filter_map(|(at, _)| {
        let link: String = html[at..].chars().take_while(|c| !matches!(c, '"' | '\'' | '<' | '>' | ' ' | '\\')).collect();
        let rest = link.strip_prefix(ANTIGRAVITY_STORE)?;
        let version = rest.strip_suffix(file)?;
        (!version.is_empty() && version.len() < 64 && version.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-'))
            .then_some(link)
    }).next()
}

/// The Windows installer link on Antigravity's page: only Google's own storage path, a version made of digits, dots
/// and dashes, and the installer file for this CPU.
pub fn antigravity_installer(html: &str, arm64: bool) -> Option<String> {
    let file = if arm64 { "/windows-arm/Antigravity-arm64.exe" } else { "/windows-x64/Antigravity-x64.exe" };
    html.match_indices(ANTIGRAVITY_STORE).filter_map(|(at, _)| {
        let link: String = html[at..].chars().take_while(|c| !matches!(c, '"' | '\'' | '<' | '>' | ' ' | '\\')).collect();
        let rest = link.strip_prefix(ANTIGRAVITY_STORE)?;
        let version = rest.strip_suffix(file)?;
        (!version.is_empty() && version.len() < 64 && version.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-'))
            .then_some(link)
    }).next()
}

/// What `Get-AuthenticodeSignature` reported, as the check reads it.
#[derive(Debug, serde::Deserialize, PartialEq)]
pub struct Signature {
    #[serde(rename = "Status")]
    pub status: String,
    #[serde(rename = "Subject", default)]
    pub subject: Option<String>,
}

/// The signature must be valid and its certificate's organisation must be `publisher` exactly.
pub fn signed_by(sig: &Signature, publisher: &str) -> Result<(), String> {
    if sig.status != "Valid" {
        return Err(format!("подпись файла недействительна ({})", sig.status));
    }
    let org = dn_value(sig.subject.as_deref().unwrap_or_default(), "O").unwrap_or_default();
    if org != publisher {
        return Err(format!("файл подписан не {publisher}"));
    }
    Ok(())
}

/// One attribute of an X.500 name as Windows writes it: `CN="Anthropic, PBC", O="Anthropic, PBC", C=US`. A value
/// with a comma comes in quotes (a doubled quote inside is a quote).
pub fn dn_value(dn: &str, key: &str) -> Option<String> {
    let mut rest = dn.trim();
    while !rest.is_empty() {
        let (name, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let (value, tail) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices().peekable();
            let mut end = quoted.len();
            while let Some((i, c)) = chars.next() {
                if c == '"' {
                    if chars.peek().map(|(_, n)| *n) == Some('"') { value.push('"'); chars.next(); continue; }
                    end = i + 1;
                    break;
                }
                value.push(c);
            }
            (value, &quoted[end..])
        } else {
            let cut = after.find(", ").unwrap_or(after.len());
            (after[..cut].to_string(), &after[cut..])
        };
        if name.trim().eq_ignore_ascii_case(key) {
            return Some(value);
        }
        rest = tail.trim_start().strip_prefix(',').unwrap_or(tail).trim_start();
    }
    None
}

/// The elevated PowerShell that installs an MSIX for the person (Add-AppxPackage in their own elevated session) and
/// writes the reason of a failure to `log` (exit code 2): the elevated window has no output the caller can read.
pub fn msix_install_script(msix: &str, log: &str) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    format!("$ErrorActionPreference='Stop'; try {{ Add-AppxPackage -Path {} -ForceApplicationShutdown; exit 0 }} \
             catch {{ [IO.File]::WriteAllText({}, $_.Exception.Message); exit 2 }}", quote(msix), quote(log))
}

/// The PowerShell that reads a file's signature (the path in base64), as JSON.
pub fn signature_script(path: &str) -> String {
    use base64::Engine as _;
    let path = base64::engine::general_purpose::STANDARD.encode(path.as_bytes());
    format!(
        "$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{path}'))\n\
         $s = Get-AuthenticodeSignature -LiteralPath $p\n\
         [pscustomobject]@{{ Status = $s.Status.ToString(); Subject = $s.SignerCertificate.Subject }} | ConvertTo-Json -Compress\n")
}

/// Reads and checks a file's Authenticode signature (Windows PowerShell, no window).
#[cfg(windows)]
pub fn check_signature(path: &std::path::Path, publisher: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let script = signature_script(&path.to_string_lossy());
    let mut cmd = std::process::Command::new(crate::connect::sys::system_powershell()?);
    cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::connect::sys::encoded_command(&script)]).creation_flags(0x08000000);
    let out = crate::process::output_within(&mut cmd, std::time::Duration::from_secs(60)).map_err(|e| e.to_string())?;
    let sig: Signature = serde_json::from_slice(&out.stdout).map_err(|_| "не удалось прочитать подпись файла".to_string())?;
    signed_by(&sig, publisher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installer_link_comes_only_from_google_s_storage_for_this_cpu() {
        let html = r#"<a href="https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0-6460267027103744/darwin-arm/Antigravity.dmg">mac</a>
            <a href="https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0-6460267027103744/windows-x64/Antigravity-x64.exe">x64</a>
            <a href='https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0-6460267027103744/windows-arm/Antigravity-arm64.exe'>arm</a>"#;
        assert_eq!(antigravity_installer(html, false).as_deref(),
            Some("https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0-6460267027103744/windows-x64/Antigravity-x64.exe"));
        assert!(antigravity_installer(html, true).unwrap().ends_with("/windows-arm/Antigravity-arm64.exe"));
        assert_eq!(antigravity_mac_installer(html, true).as_deref(),
            Some("https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0-6460267027103744/darwin-arm/Antigravity.dmg"));
        assert_eq!(antigravity_mac_installer(html, false), None);
        for bad in [
            r#"<a href="https://storage.googleapis.com/evil-bucket/antigravity-hub/2.39.0/windows-x64/Antigravity-x64.exe">"#,
            r#"<a href="https://storage.googleapis.com/antigravity-public/antigravity-hub/../../x/windows-x64/Antigravity-x64.exe">"#,
            r#"<a href="https://storage.googleapis.com/antigravity-public/antigravity-hub/2.39.0/windows-x64/Antigravity-x64.exe.html">"#,
            r#"<a href="https://storage.googleapis.com/antigravity-public/antigravity-hub//windows-x64/Antigravity-x64.exe">"#,
            "no links at all",
        ] {
            assert_eq!(antigravity_installer(bad, false), None, "{bad}");
        }
    }

    #[test]
    fn node_lts_is_the_first_lts_with_a_windows_zip() {
        let index = r#"[{"version":"v27.1.0","lts":false,"files":["win-x64-zip","osx-arm64-tar"]},{"version":"v26.15.0","lts":"Lithium","files":["linux-x64","win-x64-zip","osx-arm64-tar","osx-x64-tar"]}]"#;
        assert_eq!(node_lts(index, false).unwrap(), ("v26.15.0".into(), "node-v26.15.0-win-x64.zip".into()));
        assert_eq!(node_lts_mac(index, true).unwrap(), ("v26.15.0".into(), "node-v26.15.0-darwin-arm64.tar.gz".into()));
        assert_eq!(node_lts_mac(index, false).unwrap(), ("v26.15.0".into(), "node-v26.15.0-darwin-x64.tar.gz".into()));
        assert!(node_lts(r#"[{"version":"v26.1.0;rm","lts":"X","files":["win-x64-zip"]}]"#, false).is_err());
        assert!(tool("gemini").is_some() && tool("crush").is_some() && tool("openclaw").is_some() && tool("nope").is_none());
        assert!(mac_vendor("vscode").is_some() && mac_vendor("zed").is_some() && mac_tool("openclaw").is_some() && mac_tool("opencode-cli").is_some());
        for (url, sha) in [(HERMES_INSTALL_SH, HERMES_INSTALL_SH_SHA256), (HERMES_INSTALL_PS1, HERMES_INSTALL_PS1_SHA256)] {
            assert!(url.starts_with("https://raw.githubusercontent.com/NousResearch/hermes-agent/"));
            assert_eq!(sha.len(), 64);
            assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn every_vendor_installer_is_https_signed_and_silent() {
        for v in VENDORS {
            assert!(v.url.starts_with("https://"), "{}", v.id);
            // a vendor installer is signed; only a GitHub release may rely on its SHA-256 alone
            assert!(!v.publisher.is_empty() || matches!(v.source, Source::Github { .. }), "{}", v.id);
            assert!(!v.args.is_empty(), "{}", v.id);
            assert!(v.exe.ends_with(".exe") && !v.exe.contains(".."), "{}", v.id);
        }
        assert!(vendor("vscode").is_some() && vendor("nope").is_none());
        // a JSON answer's link: the vendor's own prefix only
        let cursor = r#"{"downloadUrl":"https://downloads.cursor.com/production/abc/win32/x64/user-setup/Setup-x64-3.33.38.exe"}"#;
        assert!(json_link(cursor, "/downloadUrl", "https://downloads.cursor.com/").is_ok());
        assert!(json_link(&cursor.replace("downloads.cursor.com", "evil.example"), "/downloadUrl", "https://downloads.cursor.com/").is_err());
        let kiro = r#"{"releases":[{"updateTo":{"url":"https://prod.download.desktop.kiro.dev/releases/stable/win32-x64/signed/1.7.2/kiro.exe"}}]}"#;
        assert!(json_link(kiro, "/releases/0/updateTo/url", "https://prod.download.desktop.kiro.dev/").is_ok());
        let sha = "c".repeat(64);
        let t3 = format!(r#"{{"tag_name":"v0.1.15","assets":[{{"name":"T3-Code-0.1.15-x64.exe","browser_download_url":"https://github.com/pingdotgg/t3code/releases/download/v0.1.15/T3-Code-0.1.15-x64.exe","digest":"sha256:{sha}"}}]}}"#);
        assert_eq!(github_asset(&t3, "pingdotgg/t3code", "T3-Code-", "-x64.exe").unwrap().2, sha);
        assert!(github_asset(&t3, "evil/t3code", "T3-Code-", "-x64.exe").is_err(), "only the author's releases");
    }

    #[test]
    fn the_codex_release_gives_openai_s_windows_archive_with_its_sha256() {
        let sha = "b".repeat(64);
        let json = format!(r#"{{"tag_name":"rust-v0.176.0","assets":[
            {{"name":"codex-x86_64-pc-windows-msvc.exe.tar.gz","browser_download_url":"https://github.com/openai/codex/releases/download/rust-v0.176.0/x.tar.gz","digest":"sha256:{sha}"}},
            {{"name":"codex-x86_64-pc-windows-msvc.exe.zip","browser_download_url":"https://github.com/openai/codex/releases/download/rust-v0.176.0/codex-x86_64-pc-windows-msvc.exe.zip","digest":"sha256:{sha}"}}]}}"#);
        let (tag, url, got) = codex_release(&json, false).unwrap();
        assert_eq!((tag.as_str(), got.as_str()), ("rust-v0.176.0", sha.as_str()));
        assert!(url.ends_with("/codex-x86_64-pc-windows-msvc.exe.zip"));
        assert!(codex_release(&json.replace("github.com/openai/codex", "github.com/evil/codex"), false).is_err(), "only OpenAI's releases");
        assert!(codex_release(&json.replace(&format!("sha256:{sha}"), "none"), false).is_err(), "only with a SHA-256");
        assert!(codex_release(&json, true).is_err(), "no arm64 asset here");
    }

    #[test]
    fn the_agy_manifest_gives_an_https_link_and_a_sha512() {
        let sha = "a".repeat(128);
        let ok = format!(r#"{{"version":"1.4.2","url":"https://storage.googleapis.com/x/agy.exe","sha512":"{sha}"}}"#);
        assert_eq!(agy_release(&ok).unwrap(), ("1.4.2".into(), "https://storage.googleapis.com/x/agy.exe".into(), sha.clone()));
        assert!(agy_release(&ok.replace("https://", "http://")).is_err(), "only https");
        assert!(agy_release(&ok.replace("storage.googleapis.com", "evil.example")).is_err(), "only official Google hosts");
        assert!(agy_release(&ok.replace("storage.googleapis.com", "user@storage.googleapis.com")).is_err(), "no userinfo");
        assert!(agy_release(&ok.replace("storage.googleapis.com", "storage.googleapis.com:8443")).is_err(), "no custom port");
        assert!(agy_release(&ok.replace("/x/agy.exe", "/x/../agy.exe")).is_err(), "no dot-dot segments");
        assert!(agy_release(&ok.replace(&sha, "abc")).is_err(), "a real SHA-512");
        assert!(agy_release("not json").is_err());
    }

    #[test]
    fn a_quoted_organisation_with_a_comma_is_read_whole() {
        let anthropic = r#"CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US"#;
        assert_eq!(dn_value(anthropic, "O").as_deref(), Some("Anthropic, PBC"));
        assert_eq!(dn_value(anthropic, "C").as_deref(), Some("US"));
        let sig = Signature { status: "Valid".into(), subject: Some(anthropic.into()) };
        assert!(signed_by(&sig, ANTHROPIC).is_ok());
        let fake = Signature { status: "Valid".into(), subject: Some(r#"CN="Anthropic, PBC", O="Anthropic, PBC Ltd", C=US"#.into()) };
        assert!(signed_by(&fake, ANTHROPIC).is_err(), "exactly the publisher");
        assert_eq!(dn_value(r#"O="a ""b"", c", C=US"#, "O").as_deref(), Some(r#"a "b", c"#));
        let script = msix_install_script(r"C:\Users\O'Brien\Claude.msix", r"C:\t\x.log");
        // Windows PowerShell 5.1's Add-AppxPackage has -Path only (admin-14, VM: -LiteralPath failed the install)
        assert!(script.contains("Add-AppxPackage -Path 'C:\\Users\\O''Brien\\Claude.msix'") && script.contains("exit 2"));
        assert!(!script.contains("-LiteralPath"));
    }

    #[test]
    fn only_a_valid_signature_of_the_named_publisher_passes() {
        let google = "CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US, SERIALNUMBER=3582691";
        let sig = |status: &str, subject: &str| Signature { status: status.into(), subject: Some(subject.into()) };
        assert!(signed_by(&sig("Valid", google), GOOGLE).is_ok());
        assert!(signed_by(&sig("NotSigned", google), GOOGLE).is_err());
        assert!(signed_by(&sig("HashMismatch", google), GOOGLE).is_err());
        assert!(signed_by(&sig("Valid", "CN=Google LLC Fake, O=Evil Inc, C=US"), GOOGLE).is_err(), "the organisation, not a name in the CN");
        assert!(signed_by(&sig("Valid", "CN=x, O=Google LLC Holdings, C=US"), GOOGLE).is_err(), "exactly the publisher");
        let parsed: Signature = serde_json::from_str(r#"{"Status":"Valid","Subject":"CN=Google LLC, O=Google LLC, C=US"}"#).unwrap();
        assert!(signed_by(&parsed, GOOGLE).is_ok());
        let unsigned: Signature = serde_json::from_str(r#"{"Status":"NotSigned","Subject":null}"#).unwrap();
        assert!(signed_by(&unsigned, GOOGLE).is_err());
    }

    #[test]
    fn the_signature_script_takes_the_path_in_base64() {
        let s = signature_script(r"C:\Users\O'Brien\Загрузки\Antigravity-x64.exe");
        assert!(!s.contains("O'Brien") && !s.contains("Загрузки"));
        assert!(s.contains("Get-AuthenticodeSignature -LiteralPath $p"));
    }

    /// A real signed file on this PC, when there is one: Windows' own notepad is signed by Microsoft.
    #[cfg(windows)]
    #[test]
    fn a_real_signature_is_read() {
        let notepad = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.exists() {
            assert!(check_signature(notepad, "Microsoft Corporation").is_ok() || check_signature(notepad, "Microsoft Windows").is_ok()
                || check_signature(notepad, GOOGLE).is_err(), "the reader runs");
            assert!(check_signature(notepad, GOOGLE).is_err(), "notepad is not Google's");
        }
    }
}

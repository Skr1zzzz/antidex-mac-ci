//! Whether Apple's local Xcode MCP bridge and the agents' CLIs are on this Mac (the «Программы» Xcode card).

#[cfg(target_os = "macos")]
const XCRUN: &str = "/usr/bin/xcrun";

#[cfg(target_os = "macos")]
async fn local_status(cmd: std::process::Command) -> bool {
    use std::process::Stdio;
    use std::time::Duration;

    let mut sandbox = tokio::process::Command::from(crate::macos::without_network(cmd));
    sandbox.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    matches!(tokio::time::timeout(Duration::from_secs(15), sandbox.status()).await, Ok(Ok(status)) if status.success())
}

#[cfg(target_os = "macos")]
async fn bridge_available() -> bool {
    let mut cmd = std::process::Command::new(XCRUN);
    cmd.args(["--find", "mcpbridge"]);
    local_status(cmd).await
}

#[cfg(target_os = "macos")]
#[derive(serde::Serialize)]
pub(crate) struct Availability {
    bridge: bool,
    claude: bool,
    codex: bool,
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn xcode_available() -> Availability {
    Availability {
        bridge: bridge_available().await,
        claude: crate::claude_cli::find_claude().is_some(),
        codex: crate::macos::cli_command("codex").is_some(),
    }
}

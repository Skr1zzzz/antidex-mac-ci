//! Opt-in local checks. Never print account data, CLI output, keys, or the user's TOML.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
#[ignore = "read-only metadata check with installed Cockpit"]
fn live_metadata() {
    let home = home().unwrap();
    let exe = accounts::executable().unwrap();
    let original = config::read(&codex_home(&home).join("config.toml")).unwrap();
    let new = config::render(&original, Some(58270), r"C:\Test\Antidex.exe").unwrap();
    assert!(config::render(&new, Some(58270), r"C:\Test\Antidex.exe").unwrap() == new);
    for line in original.lines().filter(|l| !l.trim_start().starts_with("model_provider ") && !l.is_empty()) {
        assert!(new.lines().any(|l| l == line), "an unrelated setting changed");
    }
    assert!(native(&home).unwrap().key().is_ok());
    let mut accounts = accounts::Accounts::default();
    for p in [Platform::Codex, Platform::Antigravity] {
        let group = accounts.group(&home, &exe, p, None);
        assert!(group.error.is_none() && !group.accounts.is_empty());
        let safe = serde_json::to_value(group).unwrap();
        let rows = safe["accounts"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["active"] == true));
        assert!(rows.iter().any(|r| !r["quota"][if p == Platform::Codex { "hourly" } else { "gemini" }].is_null()));
        println!("{p:?}: {} records, active account and quota verified", rows.len());
    }
}

#[tokio::test]
#[ignore = "uses a local codex.exe and a disposable CODEX_HOME, no remote model"]
async fn live_codex_exec() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let upstream = http::bind(0).await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    std::fs::create_dir_all(home.join(".cockpit_tools")).unwrap();
    std::fs::write(
        home.join(".cockpit_tools/codex_local_access.json"),
        serde_json::json!({"enabled":true,"port":port,"apiKey":"test-upstream"}).to_string(),
    )
    .unwrap();
    let server = http::start(
        http::bind(0).await.unwrap(),
        http::Bridge {
            home: home.into(),
            cli: None,
            token: "test-local".into(),
            accounts: Default::default(),
            auto: Default::default(),
            route: |_| Ok(1),
        },
    )
    .unwrap();
    let code_home = home.join(".codex");
    std::fs::create_dir_all(&code_home).unwrap();
    let file = code_home.join("config.toml");
    std::fs::write(&file, "model = 'gpt-5.4'\nmodel_reasoning_effort = 'high'\n").unwrap();
    config::apply(&file, Some(server.port), Path::new("powershell.exe"), None).unwrap();
    let mut doc = config::read(&file).unwrap().parse::<toml_edit::DocumentMut>().unwrap();
    let args: toml_edit::Array =
        ["-NoProfile", "-NonInteractive", "-Command", "Write-Output 'test-local'"].into_iter().collect();
    doc["model_providers"][config::PROVIDER]["auth"]["args"] = toml_edit::value(args);
    std::fs::write(&file, doc.to_string()).unwrap();
    let cli = std::env::var_os("ANTIDEX_TEST_CODEX_EXE").expect("set ANTIDEX_TEST_CODEX_EXE to codex.exe");
    let mut cmd = std::process::Command::new(cli);
    cmd.current_dir(home)
        .env("CODEX_HOME", &code_home)
        .env_remove("OPENAI_API_KEY")
        .env_remove("CODEX_API_KEY")
        .args(["exec", "--ephemeral", "--skip-git-repo-check", "--color", "never", "Reply OK"]);
    crate::apps::relay_proxy_env(&mut cmd, 0);
    let run = tokio::task::spawn_blocking(move || crate::process::output_within(&mut cmd, Duration::from_secs(30)));
    let mock = tokio::spawn(async move {
        let mut socket = 'requests: loop {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut data = Vec::new();
            loop {
                let mut chunk = [0; 8192];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0 && data.len() < 8 * 1024 * 1024);
                data.extend_from_slice(&chunk[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..pos]).to_ascii_lowercase();
                    assert!(headers.contains("authorization: bearer test-upstream"));
                    if headers.starts_with("get /v1/models") {
                        let body = r#"{"models":[],"data":[]}"#;
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                        continue 'requests;
                    }
                    assert!(headers.starts_with("post /v1/responses"));
                    let length = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    if data.len() >= pos + 4 + length {
                        let body: serde_json::Value = serde_json::from_slice(&data[pos + 4..pos + 4 + length]).unwrap();
                        assert_eq!(body["model"], "gpt-5.4");
                        assert_eq!(body["reasoning"]["effort"], "high");
                        break 'requests socket;
                    }
                }
            }
        };
        let answer = concat!(
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"local-1\"}}\n\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"OK\"}]}}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"local-1\",\"status\":\"completed\"}}\n\n");
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).as_bytes()).await.unwrap();
    });
    let result = run.await.unwrap().expect("Codex did not complete within 30 seconds");
    assert!(result.status.success(), "Codex failed before completion, reached upstream = {}", mock.is_finished());
    mock.await.unwrap();
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "OK");
}

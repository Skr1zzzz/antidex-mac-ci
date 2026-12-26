# `duo` — «Дуэт» in the proxy terminal

`duo.ps1` is built into the app (`include_bytes!` in `lib.rs`) and written to `<app data>\duo\duo.ps1` when
«Терминал через прокси» opens; the terminal defines a `duo` function that runs it. GPT (Codex CLI, read-only)
talks, Claude Code does the work, and each is told what the other said and did since its own last turn.
Both CLIs inherit the terminal's proxy.

Commands inside: `/gpt` (`/chat`), `/claude` (`/do`), `/clear`, `/trust` and `/trust off` (Claude without
confirmations), `/help`, `/exit`. A line ending in ` \` continues the message; Ctrl+C stops the current answer.

Offline test with fake CLIs (Windows PowerShell 5.1):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\test-duo.ps1
```

Keep `duo.ps1` saved as UTF-8 with BOM: Windows PowerShell reads a file without one as ANSI.

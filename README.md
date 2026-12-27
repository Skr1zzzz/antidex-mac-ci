# anon-client (working name)

Desktop client for anonymous browsing: a built-in proxy (by subscription) and an antidetect browser with
profiles, plus Claude Code as a built-in chat. Windows first, then macOS and Linux.

**Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · **Testers:** [docs/testing.md](docs/testing.md) · **Tasks:** [open issues](https://github.com/anon-client-team/anon-client/issues) · **how we work:** [docs/workflow.md](docs/workflow.md) · **what was done:** [docs/journal.md](docs/journal.md)

## Что уже есть (скриншоты)

Скриншоты версии 0.23.2 на демо-данных.

| | |
|---|---|
| ![Подключить](docs/screenshots/v0232-01-connect.png) | **Подключить — главный экран.** Прокси профиля и твои программы: Claude, Cursor, VS Code, Kiro и любые другие установленные запускаются через прокси одной кнопкой. Строгий режим (щит) не даёт программе выйти в интернет мимо прокси. |
| ![Вход](docs/screenshots/v0232-02-login-gate.png) | **Вход через Telegram.** Без входа и подписки профиль из подписки не работает. Бот подтверждает вход, сервер выдаёт место на ISP-прокси (до 10 человек на прокси), пользователь выбирает страну. |
| ![Браузер и прокси](docs/screenshots/v0232-03-profile.png) | **Браузер и прокси.** Каждый профиль — свой антидетект-браузер (Camoufox) и свой выход. WebRTC показывает IP прокси, язык, часовой пояс и геолокация — по стране выхода. Прокси недоступен → нет сети, напрямую не идёт. |
| ![Чат](docs/screenshots/v0232-04-chat.png) | **Claude Code как чат.** Работает на этом компьютере в выбранной папке, весь трафик через прокси профиля. Размышления видны по ходу, команды и правки файлов — одной строкой, по клику видно команду и вывод. |
| ![Разрешения](docs/screenshots/v0232-05-chat-permission.png) | **Каждое действие — с разрешения.** Разрешить или запретить прямо в ленте; режимы «Спрашивать», «Авто», «План», «Принимать правки». |
| ![Пара и Трио](docs/screenshots/v0232-06-trio.png) | **Claude / Пара / Трио.** В одной вкладке: Claude на подписке, GPT для обсуждения и третий агент на своём ключе через «Свой шлюз» (например, DeepSeek). Каждый видит, что сказали и сделали другие; переключение прямо в разговоре. |
| ![Настройки](docs/screenshots/v0232-07-settings.png) | **Настройки.** Модель и усилие Claude Code, «Свой шлюз», Codex (установка кнопкой, свой ключ вместо входа через ChatGPT, экспорт настроек для команды) и CLAUDE.md. |
| ![Общие](docs/screenshots/v0232-08-general.png) | **Общие.** Тема, обои, версии браузера и Claude Code с кнопкой «Обновить», аккаунт и поддержка. |
| ![Палитра команд](docs/screenshots/v0232-09-command-palette.png) | **Палитра команд.** Ctrl+K — поиск по действиям чата и профиля. |
| ![Плагины](docs/screenshots/v0232-10-plugins.png) | **Плагины.** Плагины, навыки и MCP-серверы Claude Code, каталог с установкой. |
| ![Редактор](docs/screenshots/v0232-11-editor.png) | **Редактор (сборка команды).** Дерево проекта, вкладки, подсветка, поиск и замена, Ctrl+S; файл открывается из карточки действия Claude. |
| ![Что нового](docs/screenshots/v0232-12-whats-new.png) | **Версия и «Что нового».** Каждая правка поднимает версию и описывает изменения в [CHANGELOG.md](CHANGELOG.md); программа показывает их после обновления. |

- **client/** - the app (Tauri 2: Rust core + plain HTML/CSS/JS UI). Browser: Camoufox, downloaded on first launch.
- **server/** - gateway and API: login via Telegram, subscriptions, proxy pool (10 users per ISP proxy),
  the tunnel that keeps proxy credentials on the server.
- **docs/** - [architecture](docs/architecture.md), [roadmap](docs/roadmap.md), [journal](docs/journal.md) (what each session/agent did).

## Builds: debug, admin, user

**Make changes in the debug build** (`npx tauri dev`). The **admin** build is for our team and has extra tools
(editor, apps, own proxy, diagnostics, own gateway). The **user** build is the product: fully functional, without
the team tools and without anything for debugging. Details and the command: [docs/editions.md](docs/editions.md).

## Run the client (Windows)

Needs Rust (stable), Node 20+ and the WebView2 runtime.

```
cd client
npm ci                 # installs dependencies and builds the local CodeMirror bundle
cd src-tauri
cargo build            # debug build: target/debug/anon-client.exe
cd ..
npx tauri build        # release + NSIS installer (embeds the WebView2 bootstrapper)
```

## Run the server

See [server/README.md](server/README.md).

## Working together

Humans and AI agents work through branches and pull requests. Agents: read [AGENTS.md](AGENTS.md) first.

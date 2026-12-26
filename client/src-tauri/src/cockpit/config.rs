//! Explicit Codex provider selection. Keep the rest of the user's TOML, including comments.
use crate::{claude_route::write_atomic, R};
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, Item, Table, Value};

pub(super) const PROVIDER: &str = "antidex_gateway";
const BAD: &str = "Не удалось разобрать config.toml Codex. Проверь синтаксис файла.";
const CONFLICT: &str = "Провайдер antidex_gateway уже занят другой настройкой. Проверь config.toml.";
const CHANGED: &str = "Файл изменился в другой программе. Обнови данные и повтори.";

// Inter-process lock for config.toml and its backup so read -> verify -> atomic replace
// cannot interleave with concurrent writers (#116).
struct FileLock {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(unix)]
    file: std::fs::File,
}

impl FileLock {
    fn acquire(path: &Path) -> R<Self> {
        #[cfg(windows)]
        {
            use sha2::{Digest, Sha256};
            use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
            let normalized = path
                .parent()
                .and_then(|p| std::fs::canonicalize(p).ok())
                .map(|p| p.join(path.file_name().unwrap_or_default()))
                .unwrap_or_else(|| path.to_path_buf());
            let id = hex::encode(Sha256::digest(normalized.to_string_lossy().to_lowercase().as_bytes()));
            let name: Vec<u16> = format!("Local\\Antidex.ConfigLock.{id}")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
            if handle.is_null() {
                return Err("Не удалось заблокировать файл настроек.".into());
            }
            let waited = unsafe { WaitForSingleObject(handle, 10_000) };
            if waited == 0 || waited == 0x80 {
                return Ok(Self { handle });
            }
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle); }
            Err(CHANGED.into())
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let mut lock_name = path.as_os_str().to_owned();
            lock_name.push(".antidex.lock");
            let lock_path = PathBuf::from(lock_name);
            if let Some(dir) = lock_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|_| "Не удалось заблокировать файл настроек.")?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(CHANGED.into());
            }
            Ok(Self { file })
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = path;
            Ok(Self {})
        }
    }
}

#[cfg(windows)]
impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.handle);
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn replace_if_unchanged(path: &Path, expected: Option<&str>, written: &str, before_commit: impl FnOnce()) -> R<()> {
    let _lock = FileLock::acquire(path)?;
    if read_existing(path)?.as_deref() != expected {
        return Err(CHANGED.into());
    }
    before_commit();
    // Re-verify right before replacing in case an external editor modified the target without our lock.
    if read_existing(path)?.as_deref() != expected {
        return Err(CHANGED.into());
    }
    write_atomic(path, written, 0o600).map_err(|_| "Не удалось записать файл. Проверь права доступа.".into())
}

fn read_existing(path: &Path) -> R<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("Не удалось прочитать файл настроек. Проверь права доступа.".into()),
    }
}

pub(super) fn read(path: &Path) -> R<String> {
    Ok(read_existing(path)?.unwrap_or_default())
}

fn parse(s: &str) -> R<DocumentMut> {
    s.trim_start_matches('\u{feff}').parse().map_err(|_| BAD.into())
}

pub(super) struct Selection {
    pub provider: String,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub windows_sandbox: Option<String>,
}

fn windows_sandbox(doc: &DocumentMut) -> Option<&str> {
    doc.get("windows")?.get("sandbox")?.as_str()
}

/// Read only global settings. A profile may have its own model and reasoning effort.
pub(super) fn selection(s: &str) -> R<Selection> {
    let doc = parse(s)?;
    let provider = doc.get("model_provider").map(|v| v.as_str().ok_or(BAD)).transpose()?.unwrap_or("openai");
    let string = |key: &str| doc.get(key).and_then(Item::as_str).map(str::to_owned);
    Ok(Selection {
        provider: provider.into(),
        model: string("model"),
        effort: string("model_reasoning_effort"),
        windows_sandbox: windows_sandbox(&doc).map(str::to_owned),
    })
}

pub(super) fn validate_effort(effort: &str) -> R<()> {
    match effort {
        "low" | "medium" | "high" | "xhigh" | "max" => Ok(()),
        _ => Err("Выбери уровень рассуждения low, medium, high, xhigh или max.".into()),
    }
}

/// Detect an externally edited provider or a config left by another installation, without
/// rewriting it on startup. The user can repair the binding explicitly with Apply.
pub(super) fn matches_gateway(s: &str, port: u16, exe: &Path) -> bool {
    let (Ok(doc), Some(exe)) = (parse(s), exe.to_str()) else {
        return false;
    };
    let Some(table) = doc.get("model_providers").and_then(|v| v.get(PROVIDER)) else {
        return false;
    };
    let Some(auth) = table.get("auth") else {
        return false;
    };
    let Some(args) = auth.get("args").and_then(Item::as_array) else {
        return false;
    };
    table.get("base_url").and_then(Item::as_str) == Some(format!("http://127.0.0.1:{port}/v1").as_str())
        && table.get("wire_api").and_then(Item::as_str) == Some("responses")
        && table.get("supports_websockets").and_then(Item::as_bool) == Some(false)
        && auth.get("command").and_then(Item::as_str).is_some_and(|s| s.eq_ignore_ascii_case(exe))
        && args.len() == 2
        && args.get(0).and_then(|v| v.as_str()) == Some(super::AUTH_ARG)
        && args.get(1).and_then(|v| v.as_str()?.parse::<u16>().ok()) == Some(port)
        && auth.get("refresh_interval_ms").and_then(Item::as_integer) == Some(0)
}

/// Replace just the value so the key's spacing and all surrounding comments survive.
fn set_value(item: &mut Item, new: impl Into<Value>) -> R<()> {
    let mut new = new.into();
    if !item.is_none() {
        let old = item.as_value().ok_or(BAD)?;
        if let Some(text) = new.as_str() {
            if old.as_str().ok_or(BAD)? == text {
                return Ok(());
            }
        }
        *new.decor_mut() = old.decor().clone();
    }
    *item = Item::Value(new);
    Ok(())
}

// Apply and launch both stage this edit in Changes::apply, even for an already bound gateway.
// A separate write would replace the original backup if the user also changed their effort.
fn fix_elevated_sandbox(doc: &mut DocumentMut) -> R<()> {
    if cfg!(windows) && windows_sandbox(doc) == Some("elevated") {
        set_value(&mut doc["windows"]["sandbox"], "mxc")?;
    }
    Ok(())
}

fn bind_gateway(doc: &mut DocumentMut, port: u16, exe: &str) -> R<()> {
    if !doc.contains_key("model_providers") {
        let mut table = Table::new();
        table.set_implicit(true);
        doc["model_providers"] = Item::Table(table);
    }
    let providers = doc["model_providers"].as_table_mut().ok_or(CONFLICT)?;
    if let Some(existing) = providers.get(PROVIDER) {
        let owned = existing
            .get("auth")
            .and_then(|a| a.get("args"))
            .and_then(Item::as_array)
            .and_then(|a| a.get(0))
            .and_then(Value::as_str)
            == Some(super::AUTH_ARG);
        if !owned {
            return Err(CONFLICT.into());
        }
    } else {
        // Put both new tables after the user's existing sections, even if other providers occur early.
        let mut table = Table::new();
        let mut auth = Table::new();
        table.set_position(Some(isize::MAX));
        auth.set_position(Some(isize::MAX));
        table["auth"] = Item::Table(auth);
        providers[PROVIDER] = Item::Table(table);
    }

    let table = &mut providers[PROVIDER];
    set_value(&mut table["name"], "Antidex")?;
    set_value(&mut table["base_url"], format!("http://127.0.0.1:{port}/v1"))?;
    set_value(&mut table["wire_api"], "responses")?;
    set_value(&mut table["supports_websockets"], false)?;
    let auth = &mut table["auth"];
    set_value(&mut auth["command"], exe)?;
    let port = port.to_string();
    if let Some(args) = auth["args"].as_array_mut().filter(|a| a.len() == 2) {
        // The ownership check already verified the first argument.
        if args.get(1).and_then(Value::as_str) != Some(&port) {
            args.replace(1, port);
        }
    } else {
        let mut args = Array::new();
        args.push(super::AUTH_ARG);
        args.push(port);
        set_value(&mut auth["args"], args)?;
    }
    set_value(&mut auth["refresh_interval_ms"], 0)
}

#[cfg(test)]
pub(super) fn render(s: &str, port: Option<u16>, exe: &str) -> R<String> {
    render_with_effort(s, port, exe, None)
}

fn render_with_effort(s: &str, port: Option<u16>, exe: &str, effort: Option<&str>) -> R<String> {
    let mut doc = parse(s)?;
    let provider = if port.is_some() { PROVIDER } else { "openai" };
    if port.is_some() || doc.contains_key("model_provider") {
        set_value(&mut doc["model_provider"], provider)?;
    }
    if let Some(effort) = effort {
        validate_effort(effort)?;
        set_value(&mut doc["model_reasoning_effort"], effort)?;
    }
    if let Some(port) = port {
        bind_gateway(&mut doc, port, exe)?;
        fix_elevated_sandbox(&mut doc)?;
    }
    let mut out = doc.to_string();
    if s.contains("\r\n") {
        out = out.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    if s.starts_with('\u{feff}') {
        out.insert(0, '\u{feff}');
    }
    // Never install a document we cannot parse back.
    let saved = selection(&out)?;
    if saved.provider != provider || effort.is_some() && saved.effort.as_deref() != effort {
        return Err(BAD.into());
    }
    Ok(out)
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".antidex.bak");
    PathBuf::from(name)
}

fn checked_backup(path: &Path, original: &str, save: impl FnOnce(&Path) -> R<()>) -> R<()> {
    match read_existing(path)? {
        None if original.is_empty() => Ok(()),
        Some(current) if current == original => save(&backup_path(path)),
        _ => Err(CHANGED.into()),
    }
}

pub(super) fn backup(path: &Path, original: &str) -> R<()> {
    checked_backup(path, original, |bak| {
        write_atomic(bak, original, 0o600).map_err(|_| "Не удалось сохранить резервную копию. Файл не изменён.".into())
    })
}

pub(super) fn replace(path: &Path, original: &str, new: &str) -> R<()> {
    let expected = if original.is_empty() && !path.exists() { None } else { Some(original) };
    replace_if_unchanged(path, expected, new, || {})
}

// Record only our own writes, with their exact contents. Reading the files again after
// configuration could mistake an editor's intervening change for one of ours.
struct Write {
    path: PathBuf,
    previous: Option<String>,
    written: String,
}

impl Write {
    fn restore(&self) -> R<()> {
        let _lock = FileLock::acquire(&self.path)?;
        let current = read_existing(&self.path)?;
        if current == self.previous {
            return Ok(());
        }
        if current.as_ref() != Some(&self.written) {
            return Err(CHANGED.into());
        }
        match &self.previous {
            Some(text) => write_atomic(&self.path, text, 0o600),
            None => std::fs::remove_file(&self.path).map_err(crate::e),
        }
    }
}

#[derive(Default)]
pub(super) struct Changes(Vec<Write>);

impl Changes {
    fn write(&mut self, path: &Path, previous: Option<String>, written: String) -> R<()> {
        if previous.as_ref() == Some(&written) {
            return Ok(());
        }
        replace_if_unchanged(path, previous.as_deref(), &written, || {})?;
        self.0.push(Write { path: path.into(), previous, written });
        Ok(())
    }

    pub(super) fn save(&mut self, path: &Path, text: String) -> R<()> {
        self.write(path, read_existing(path)?, text)
    }

    pub(super) fn apply(&mut self, path: &Path, port: Option<u16>, exe: &Path, effort: Option<&str>) -> R<()> {
        // The Windows mutex is recursive. Hold it across the backup and both checked writes.
        #[cfg(windows)]
        let _lock = FileLock::acquire(path)?;
        let previous = read_existing(path)?;
        let original = previous.as_deref().unwrap_or_default();
        if port.is_none() && effort.is_none() && selection(original)?.provider == "openai" {
            return Ok(());
        }
        let exe = exe.to_str().ok_or("Недопустимый путь к Antidex.")?;
        let new = render_with_effort(original, port, exe, effort)?;
        if new != original {
            if let Some(text) = &previous {
                checked_backup(path, text, |bak| self.save(bak, text.clone()))?;
            }
            // A conflict during the backup must also restore the earlier recovery copy.
            self.write(path, previous, new)?;
        }
        Ok(())
    }

    pub(super) fn rollback(mut self, mut error: String) -> String {
        while let Some(change) = self.0.pop() {
            if let Err(reason) = change.restore() {
                let name = change.path.file_name().unwrap_or_default().to_string_lossy();
                error.push_str(&format!(" Не удалось восстановить {name}. {reason}"));
                // apply records the backup immediately before the config unless it was already identical.
                let bak = backup_path(&change.path);
                if self.0.last().is_some_and(|entry| entry.path == bak) {
                    self.0.pop();
                }
                if let Some(original) = &change.previous {
                    if read_existing(&bak).ok().flatten().as_ref() == Some(original) {
                        error.push_str(&format!(" Резервная копия: {}.", bak.display()));
                    }
                }
            }
        }
        error
    }
}

#[cfg(test)]
pub(super) fn apply(path: &Path, port: Option<u16>, exe: &Path, effort: Option<&str>) -> R<()> {
    let mut changes = Changes::default();
    changes.apply(path, port, exe, effort).map_err(|e| changes.rollback(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXE: &str = r"C:\User's files\Антидекс.exe";
    const SAMPLE: &str = r#"# saved
model_provider = 'local_58269' # keep this
model = "model"
[model_providers.local_58269]
name = 'Local'
[model_providers.local_58269.auth]
command = 'tool'
args = ['--read']
[model_providers.omni_gemini]
name = "Gemini"
[projects.'C:\work']
trust_level = "trusted"
[marketplaces.demo]
source = "keep"
"#;
    #[test]
    fn keeps_unrelated_tables_comments_and_line_endings() {
        for s in [SAMPLE.to_string(), format!("\u{feff}{}", SAMPLE.replace('\n', "\r\n")), String::new()] {
            let out = render(&s, Some(58000), EXE).unwrap();
            assert_eq!(out, render(&out, Some(58000), EXE).unwrap());
            assert!(matches_gateway(&out, 58000, Path::new(EXE)));
            assert!(!matches_gateway(&out, 58001, Path::new(EXE)));
            assert!(!matches_gateway(&out, 58000, Path::new("other.exe")));
            let doc = parse(&out).unwrap();
            let p = &doc["model_providers"][PROVIDER];
            assert_eq!(p["base_url"].as_str(), Some("http://127.0.0.1:58000/v1"));
            assert_eq!(p["supports_websockets"].as_bool(), Some(false));
            assert_eq!(p["auth"]["command"].as_str(), Some(EXE));
            if !s.is_empty() {
                assert!(out.contains("# keep this"));
                assert!(out.contains(s.split_once("[model_providers.local_58269]").unwrap().1));
            }
            let changed = render(&out, Some(58001), EXE).unwrap();
            assert!(!changed.contains("58000"));
            assert_eq!(selection(&render(&changed, None, EXE).unwrap()).unwrap().provider, "openai");
        }
    }

    #[test]
    fn codex_launch_changes_only_provider_and_explicit_effort_with_one_lossless_backup() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let original = concat!(
            "\u{feff}# saved\r\n",
            "model_provider = 'local' # provider\r\n",
            "# model choice\r\n",
            "model  =  'gpt-custom'  # keep model comment\r\n",
            "model_reasoning_effort = 'low' # effort\r\n",
            "[profiles.work]\r\n",
            "model = 'other' # profile model\r\n",
            "model_reasoning_effort = 'medium'\r\n",
        );
        std::fs::write(&file, original).unwrap();
        let exe = Path::new(EXE);
        for _ in 0..2 {
            apply(&file, Some(58270), exe, Some("max")).unwrap();
        }
        let out = read(&file).unwrap();
        let current = selection(&out).unwrap();
        assert_eq!(current.provider, PROVIDER);
        assert_eq!(current.model.as_deref(), Some("gpt-custom"));
        assert_eq!(current.effort.as_deref(), Some("max"));
        assert!(matches_gateway(&out, 58270, exe));
        assert!(out.starts_with("\u{feff}# saved\r\n"));
        assert!(!out.replace("\r\n", "").contains('\n'));
        assert!(out.contains("# provider\r\n# model choice\r\nmodel  =  'gpt-custom'  # keep model comment"));
        assert!(out.contains("model_reasoning_effort = \"max\" # effort"));
        assert!(out.contains("[profiles.work]\r\nmodel = 'other' # profile model\r\nmodel_reasoning_effort = 'medium'"));
        assert_eq!(read(&file.with_extension("toml.antidex.bak")).unwrap(), original);
    }

    #[test]
    fn gateway_repairs_only_explicit_elevated_windows_sandbox_and_keeps_one_backup() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let exe = Path::new(EXE);
        let windows = "[windows] # local\r\n# keep\r\nsandbox  =  'elevated'  # UAC\r\nother = 'elevated'\r\n";
        let original = format!("\u{feff}model = 'gpt-custom'\r\n{windows}");
        std::fs::write(&file, &original).unwrap();
        apply(&file, None, exe, Some("high")).unwrap();
        let account = read(&file).unwrap();
        assert!(account.contains(windows));
        for _ in 0..2 {
            apply(&file, Some(58000), exe, Some("xhigh")).unwrap();
        }
        let out = read(&file).unwrap();
        assert!(out.contains(&windows.replacen("'elevated'", "\"mxc\"", 1)));
        assert!(out.starts_with('\u{feff}'));
        assert_eq!(selection(&out).unwrap().effort.as_deref(), Some("xhigh"));
        assert_eq!(read(&backup_path(&file)).unwrap(), account);
    }

    #[test]
    fn relaunch_repairs_an_existing_gateway_and_rolls_back_if_spawn_fails() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let bak = backup_path(&file);
        let gateway = render(SAMPLE, Some(58000), EXE).unwrap();
        let original = format!("{gateway}[windows]\nsandbox = \"elevated\" # old setting\n");
        std::fs::write(&file, &original).unwrap();
        std::fs::write(&bak, "earlier backup").unwrap();
        assert_eq!(selection(&original).unwrap().windows_sandbox.as_deref(), Some("elevated"));
        let mut changes = Changes::default();
        changes.apply(&file, Some(58000), Path::new(EXE), None).unwrap();
        let out = read(&file).unwrap();
        assert_eq!(out, original.replace("\"elevated\"", "\"mxc\""));
        assert_eq!(selection(&out).unwrap().windows_sandbox.as_deref(), Some("mxc"));
        assert_eq!(read(&bak).unwrap(), original);
        assert_eq!(changes.rollback("spawn failed".into()), "spawn failed");
        assert_eq!(read(&file).unwrap(), original);
        assert_eq!(read(&bak).unwrap(), "earlier backup");
    }

    #[test]
    fn gateway_never_invents_or_overrides_other_sandbox_choices() {
        for source in [
            "[profiles.work.windows]\nsandbox = 'elevated'\n",
            "[windows]\nother = 'elevated'\n",
            "[windows]\nsandbox = 'mxc'\n",
            "[windows]\nsandbox = 'unelevated'\n",
            "[windows]\nsandbox = 'custom'\n",
            "[windows]\nsandbox = false\n",
        ] {
            let out = render(source, Some(58000), EXE).unwrap();
            assert!(out.contains(source));
            let doc = parse(&out).unwrap();
            assert_eq!(doc.contains_key("windows"), source.starts_with("[windows]"));
            if source.contains("other") {
                assert!(doc["windows"].get("sandbox").is_none());
            }
        }
    }

    #[test]
    fn rebinding_keeps_comments_and_unrelated_options_inside_the_gateway() {
        let input = r#"# gateway
[model_providers.antidex_gateway] # managed
base_url = "http://127.0.0.1:58000/v1" # local endpoint
request_max_retries = 4 # custom
[model_providers.antidex_gateway.auth]
command = 'old.exe' # local helper
args = [
    '--codex-gateway-auth', # action
    '58000', # port
]
"#;
        let out = render_with_effort(input, Some(58001), EXE, Some("high")).unwrap();
        assert!(matches_gateway(&out, 58001, Path::new(EXE)));
        assert!(!out.contains("58000"));
        assert!(out.contains("request_max_retries = 4 # custom"));
        for marker in ["# gateway", "# managed", "# local endpoint", "# local helper", "# action", "# port"] {
            assert!(out.contains(marker), "missing {marker}");
        }
        assert_eq!(render(&out, Some(58001), EXE).unwrap(), out);
    }

    #[test]
    fn model_and_effort_are_optional_and_never_read_from_profiles() {
        let profile = "[profiles.work]\nmodel = 'other'\nmodel_reasoning_effort = 'low'\n";
        let current = selection(profile).unwrap();
        assert_eq!((current.model, current.effort), (None, None));
        let mut out = render(profile, Some(58270), EXE).unwrap();
        assert_eq!(selection(&out).unwrap().model, None);
        assert_eq!(selection(&out).unwrap().effort, None);
        for effort in ["low", "medium", "high", "xhigh", "max"] {
            out = render_with_effort(&out, Some(58270), EXE, Some(effort)).unwrap();
            let current = selection(&out).unwrap();
            assert_eq!(current.provider, PROVIDER);
            assert_eq!(current.model, None);
            assert_eq!(current.effort.as_deref(), Some(effort));
            assert!(out.contains(profile));
        }
    }

    #[test]
    fn invalid_effort_leaves_config_and_backup_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let bak = file.with_extension("toml.antidex.bak");
        std::fs::write(&file, SAMPLE).unwrap();
        std::fs::write(&bak, "previous backup").unwrap();
        for effort in ["", "MAX", " high", "low ", "xxhigh", "max\n", "high\"\nother = 1"] {
            assert!(apply(&file, Some(58270), Path::new(EXE), Some(effort)).is_err());
        }
        assert_eq!(read(&file).unwrap(), SAMPLE);
        assert_eq!(read(&bak).unwrap(), "previous backup");
        for input in ["model_reasoning_effort = []", "[model_reasoning_effort]\nkey = true"] {
            assert!(render_with_effort(input, Some(58270), EXE, Some("max")).is_err());
        }
    }

    #[test]
    fn never_clobbers_invalid_or_foreign_settings() {
        for input in ["model_provider = [", "[model_providers.antidex_gateway]\nname='foreign'", "model_providers=42"] {
            assert!(render(input, Some(1), EXE).is_err());
        }
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        std::fs::write(&file, SAMPLE).unwrap();
        for _ in 0..2 {
            apply(&file, Some(58000), Path::new(EXE), None).unwrap();
        }
        assert_eq!(read(&file.with_extension("toml.antidex.bak")).unwrap(), SAMPLE);
        assert!(replace(&file, SAMPLE, "").is_err());
        assert_eq!(selection(&read(&file).unwrap()).unwrap().provider, PROVIDER);
    }

    #[test]
    fn backup_conflict_does_not_clobber_an_earlier_copy() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let backup_file = file.with_extension("toml.antidex.bak");
        std::fs::write(&file, "newer").unwrap();
        std::fs::write(&backup_file, "last-known-good").unwrap();

        assert!(backup(&file, "stale").is_err());
        assert_eq!(read(&file).unwrap(), "newer");
        assert_eq!(read(&backup_file).unwrap(), "last-known-good");
    }

    #[test]
    fn a_conflict_after_backup_restores_the_earlier_copy_and_keeps_the_external_edit() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let bak = backup_path(&file);
        std::fs::write(&file, "original").unwrap();
        std::fs::write(&bak, "earlier backup").unwrap();
        let mut changes = Changes::default();
        checked_backup(&file, "original", |path| changes.save(path, "original".into())).unwrap();
        std::fs::write(&file, "external edit").unwrap();
        let error = changes.write(&file, Some("original".into()), "replacement".into()).unwrap_err();
        assert_eq!(changes.rollback(error), CHANGED);
        assert_eq!(read(&file).unwrap(), "external edit");
        assert_eq!(read(&bak).unwrap(), "earlier backup");
    }

    #[test]
    fn rollback_keeps_concurrent_edits_and_still_restores_the_other_files() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let gateway = temp.path().join("cockpit-gateway.json");
        std::fs::write(&file, SAMPLE).unwrap();
        std::fs::write(&gateway, "").unwrap();
        let mut changes = Changes::default();
        changes.save(&gateway, "{}".into()).unwrap();
        changes.apply(&file, Some(58000), Path::new(EXE), None).unwrap();
        std::fs::write(&file, "external edit").unwrap();
        let message = changes.rollback("launch failed".into());
        assert!(message.contains("config.toml") && message.contains(CHANGED));
        assert_eq!(read(&file).unwrap(), "external edit");
        assert_eq!(std::fs::read_to_string(&gateway).unwrap(), "");
        let bak = backup_path(&file);
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), SAMPLE);
        assert!(message.contains(bak.to_str().unwrap()));
    }

    #[test]
    fn concurrent_external_edit_between_check_and_replace_returns_conflict() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        std::fs::write(&file, "original").unwrap();
        let err = replace_if_unchanged(&file, Some("original"), "stale-write", || {
            std::fs::write(&file, "external-edit").unwrap();
        })
        .unwrap_err();
        assert_eq!(err, CHANGED);
        assert_eq!(read(&file).unwrap(), "external-edit");
    }

    #[test]
    fn matches_gateway_requires_zero_refresh_interval() {
        let base = render("", Some(58270), EXE).unwrap();
        assert!(matches_gateway(&base, 58270, Path::new(EXE)));
        let removed = base.replace("refresh_interval_ms = 0", "");
        assert!(!matches_gateway(&removed, 58270, Path::new(EXE)));
        let nonzero = base.replace("refresh_interval_ms = 0", "refresh_interval_ms = 5000");
        assert!(!matches_gateway(&nonzero, 58270, Path::new(EXE)));
        let wrong_type = base.replace("refresh_interval_ms = 0", "refresh_interval_ms = \"0\"");
        assert!(!matches_gateway(&wrong_type, 58270, Path::new(EXE)));
    }
}

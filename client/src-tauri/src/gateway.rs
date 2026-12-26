//! «Свой шлюз» (#71, experimental): Claude Code in the programs Antidex starts talks to an Anthropic-compatible
//! gateway with the user's own official key (OmniRoute on this PC, OpenRouter, DeepSeek...) instead of the user's Claude account.
//! Anthropic does not support Claude Code with non-Claude models (code.claude.com/docs/en/llm-gateway), so the
//! UI marks it experimental and always names the model.
//!
//! Settings live in `<app data>/gateway.json` without the key; the key lives in the OS credential store under the
//! build's identifier (a test build never reads or replaces the installed app's key).
//! A remote gateway must be https and is reached through the profile's relay, like Claude itself. Plain http is
//! allowed only for loopback (a gateway on this PC). Claude Code itself never sees the key: it talks to the
//! forwarder (forwarder.rs) on 127.0.0.1, which adds the key.

use std::{collections::HashMap, io::Write, path::{Path, PathBuf}, sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};

const KEY_USER: &str = "gateway-key";
const KEY_REQUIRED_FOR_URL: &str = "Введи ключ для нового адреса шлюза.";
const RELAY_REQUIRED: &str = "Нет relay профиля: удалённый шлюз только через прокси профиля.";
/// Windows Credential Manager / macOS Keychain; elsewhere a 0600 file in the app data dir (as account.rs).
const OS_STORE: bool = cfg!(any(windows, target_os = "macos"));

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
}

/// What the UI sees: the settings, whether a key is saved, never the key.
#[derive(Serialize, Debug, PartialEq)]
pub struct View {
    #[serde(flatten)]
    pub settings: Settings,
    pub has_key: bool,
    pub local: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_error: Option<&'static str>,
}

/// What the programs Antidex starts (the terminal, console agents, editors and apps) use for AI. Saved in
/// `<app data>/ai-binding.json`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Binding {
    /// their own Claude / ChatGPT sign-in; only their traffic goes through the relay
    #[default]
    Account,
    /// Claude Code in them talks to the user's gateway through the forwarder (`claude_env`)
    Gateway,
}

impl Binding {
    pub fn parse(mode: &str) -> Result<Self, String> {
        match mode {
            "account" => Ok(Self::Account),
            "gateway" => Ok(Self::Gateway),
            _ => Err("Неизвестный режим ИИ.".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Gateway => "gateway",
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct BindingFile {
    mode: Binding,
}

type Forwarders = HashMap<(String, u16), crate::forwarder::Forwarder>;

pub struct Gateway {
    root: PathBuf,
    /// the credential store's service name: the build's identifier
    service: String,
    // One lock covers credentials, binding and forwarder creation/revocation. A launch using an
    // old snapshot must never publish a new listener after a save has revoked the previous key.
    forwarders: Mutex<Forwarders>,
    #[cfg(test)]
    fail_key_read: bool,
}

/// A gateway address we accept: https anywhere, http only on loopback; no credentials, query or fragment.
/// Returns it without a trailing slash and without a `/v1` that Claude Code would double.
pub fn normalize(url: &str) -> Result<String, String> {
    let s = clean(url)?;
    Ok(s.trim_end_matches("/v1").to_string())
}

/// The same checks, keeping the path as typed (Codex wants its `/v1`); no trailing slash.
pub fn clean(url: &str) -> Result<String, String> {
    let u = reqwest::Url::parse(url.trim()).map_err(|_| "Адрес шлюза не похож на ссылку (нужно https://…)".to_string())?;
    let loopback = matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match u.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => return Err("Удалённый шлюз только по https: ключ и переписка не должны идти открытым текстом.".into()),
        _ => return Err("Адрес шлюза должен начинаться с https:// (или http://127.0.0.1 для шлюза на этом ПК).".into()),
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return Err("Адрес шлюза без логина, пароля и параметров: ключ вводится отдельно.".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

pub fn is_local(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
}

/// The environment for Claude Code in gateway mode (applied after the relay's proxy variables). `local_url` is the
/// forwarder's address; the token is a placeholder, the forwarder adds the real key.
pub fn claude_env(local_url: &str, model: &str) -> Vec<(&'static str, String)> {
    vec![
        ("ANTHROPIC_BASE_URL", local_url.to_string()),
        ("ANTHROPIC_AUTH_TOKEN", crate::forwarder::PLACEHOLDER.to_string()),
        ("ANTHROPIC_API_KEY", String::new()), // OpenRouter's guide: blank, so the token above is used
        ("ANTHROPIC_MODEL", model.to_string()),
        // whatever alias Claude asks for (opus/sonnet/haiku, subagents, background calls) is this model
        ("ANTHROPIC_DEFAULT_OPUS_MODEL", model.to_string()),
        ("ANTHROPIC_DEFAULT_SONNET_MODEL", model.to_string()),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL", model.to_string()),
        ("CLAUDE_CODE_SUBAGENT_MODEL", model.to_string()),
        // no calls to Anthropic's own services from a session that is not using Claude
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1".to_string()),
    ]
}

fn valid_model(model: &str) -> bool {
    !model.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Only enabled gateways may be used for launches. A local gateway without a key gets a placeholder.
fn ready_settings(s: Settings, key: Option<String>) -> Result<(Settings, String), String> {
    if !s.enabled || s.model.is_empty() || normalize(&s.base_url).is_err() || (key.is_none() && !is_local(&s.base_url)) {
        return Err("Настрой свой шлюз в разделе «Настройки».".into());
    }
    Ok((s, key.unwrap_or_else(|| "local".into())))
}

/// One-line Russian reason for a gateway's HTTP status.
pub(crate) fn status_reason(code: u16) -> String {
    match code {
        401 | 403 => "шлюз не принял ключ (401/403): проверь ключ".into(),
        404 => "шлюз ответил 404: проверь адрес (без /v1 в конце) и имя модели".into(),
        402 => "у ключа закончились средства или лимит (402)".into(),
        429 => "лимит запросов у шлюза или бесплатной модели (429): подожди или выбери другую модель".into(),
        500..=599 => format!("ошибка на стороне шлюза ({code})"),
        _ => format!("шлюз ответил {code}"),
    }
}

impl Gateway {
    /// `service`: the credential store's entry name, the build's identifier (as account.rs).
    pub fn new(root: &Path, service: &str) -> Self {
        let service = if service.is_empty() { crate::account::TOKEN_SERVICE } else { service };
        Self {
            root: root.to_path_buf(),
            service: service.to_string(),
            forwarders: Default::default(),
            #[cfg(test)]
            fail_key_read: false,
        }
    }

    /// The address Claude Code talks to for this gateway: the forwarder on this computer that adds `key` (and for a
    /// remote gateway goes through the relay on `relay_port`). Reused while the key stays the same.
    fn local_url(forwarders: &mut Forwarders, s: &Settings, key: String, relay_port: u16) -> Result<String, String> {
        let base = normalize(&s.base_url)?;
        let local = is_local(&base);
        if !local && relay_port == 0 {
            return Err(RELAY_REQUIRED.into());
        }
        let slot = (base.clone(), if local { 0 } else { relay_port });
        // Also notice a credential replaced outside this Gateway instance.
        forwarders.retain(|_, f| f.matches(&base, &key));
        if let Some(f) = forwarders.get(&slot).filter(|f| f.alive()) {
            return Ok(f.url.clone());
        }
        let f = crate::forwarder::start(base, key, (!local).then_some(relay_port))?;
        let url = f.url.clone();
        forwarders.insert(slot, f);
        Ok(url)
    }

    fn path(&self) -> PathBuf {
        self.root.join("gateway.json")
    }

    fn key_file(&self) -> PathBuf {
        self.root.join("gateway.key")
    }

    fn settings(&self) -> Settings {
        std::fs::read(self.path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn stored_key(&self) -> Result<Option<String>, String> {
        #[cfg(test)]
        if self.fail_key_read {
            return Err("Хранилище ключей недоступно.".into());
        }
        let k = if OS_STORE {
            crate::secrets::get(&self.service, KEY_USER)?
        } else {
            match std::fs::read_to_string(self.key_file()) {
                Ok(key) => Some(key),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.to_string()),
            }
        };
        Ok(k.filter(|k| !k.trim().is_empty()))
    }

    fn set_key(&self, key: &str) -> Result<(), String> {
        if OS_STORE {
            if key.is_empty() {
                return crate::secrets::delete(&self.service, KEY_USER);
            }
            return crate::secrets::set(&self.service, KEY_USER, key);
        }
        if key.is_empty() {
            return match std::fs::remove_file(self.key_file()) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            };
        }
        self.replace_key_file(|file| file.write_all(key.as_bytes())).map_err(|e| e.to_string())
    }

    fn replace_key_file(&self, write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        // Never truncate an old, possibly shared inode. Publish only the completed private file.
        let mut file = tempfile::Builder::new().make_in(&self.root, |path| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(path)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let handle = file.as_file();
            handle.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            if handle.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Не удалось ограничить доступ к ключу шлюза."));
            }
        }
        write(file.as_file_mut())?;
        file.as_file().sync_all()?;
        file.persist(self.key_file()).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn view(&self) -> View {
        let _guard = self.forwarders.lock().unwrap();
        let settings = self.settings();
        let local = is_local(&settings.base_url);
        let (has_key, key_error) = match self.key_for(&settings) {
            Ok(key) => (key.is_some(), None),
            Err(_) => (false, Some("Не удалось прочитать ключ из хранилища.")),
        };
        View { has_key, key_error, local, settings }
    }

    // The existing probe IPC takes a tuple. On a store failure give it no target to contact.
    pub fn credentials(&self) -> (Settings, Option<String>) {
        self.try_credentials().unwrap_or_default()
    }

    fn try_credentials(&self) -> Result<(Settings, Option<String>), String> {
        let _guard = self.forwarders.lock().unwrap();
        let settings = self.settings();
        let key = self.key_for(&settings)?;
        Ok((settings, key))
    }

    /// Called under the same lock as saves. Legacy keys can only bind to the already-saved URL.
    fn key_for(&self, settings: &Settings) -> Result<Option<String>, String> {
        let Ok(base) = normalize(&settings.base_url) else { return Ok(None) };
        let Some(stored) = self.stored_key()? else { return Ok(None) };
        let Some(key) = bound_key(&stored, &base, &base) else { return Ok(None) };
        if !stored.contains('\n') {
            self.set_key(&format!("{base}\n{key}"))?;
        }
        Ok(Some(key))
    }

    pub fn models_key(&self, base: &str, typed: Option<&str>) -> Result<Option<String>, String> {
        if let Some(key) = typed.map(str::trim).filter(|key| !key.is_empty()) {
            return Ok(Some(key.to_string()));
        }
        let (settings, key) = self.try_credentials()?;
        if key.is_some() && normalize(&settings.base_url).as_deref() != Ok(base) {
            return Err(KEY_REQUIRED_FOR_URL.into());
        }
        Ok(key)
    }

    /// Save from the settings form. `key`: None keeps the saved key, Some("") deletes it.
    pub fn save(&self, enabled: bool, base_url: &str, model: &str, key: Option<&str>) -> Result<View, String> {
        let base_url = if base_url.trim().is_empty() { String::new() } else { normalize(base_url)? };
        let model = model.trim().to_string();
        if !valid_model(&model) {
            return Err("В имени модели не должно быть пробелов и служебных символов.".into());
        }
        let key = key.map(str::trim);
        if let Some(k) = key {
            if k.chars().any(|c| c.is_control() || c == ' ') {
                return Err("В ключе не должно быть пробелов и переносов строк.".into());
            }
            if !k.is_empty() && base_url.is_empty() {
                return Err("Укажи адрес шлюза для ключа.".into());
            }
        }
        let mut forwarders = self.forwarders.lock().unwrap();
        let previous = self.stored_key()?;
        let saved_url = normalize(&self.settings().base_url).unwrap_or_default();
        if key.is_none() && previous.is_some() && base_url != saved_url {
            return Err(KEY_REQUIRED_FOR_URL.into());
        }
        let kept = previous.as_deref().and_then(|stored| bound_key(stored, &saved_url, &base_url));
        let has_key = key.map_or(kept.is_some(), |key| !key.is_empty());
        let local = is_local(&base_url);
        if enabled {
            if base_url.is_empty() || model.is_empty() {
                return Err("Чтобы включить шлюз, укажи адрес и модель.".into());
            }
            if !has_key && !local {
                return Err("Для удалённого шлюза нужен ключ.".into());
            }
        }
        let s = Settings { enabled, base_url, model };
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let mut file = tempfile::NamedTempFile::new_in(&self.root).map_err(|e| e.to_string())?;
        file.write_all(&serde_json::to_vec_pretty(&s).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let change = key.or(kept.as_deref().filter(|_| previous.as_ref().is_some_and(|p| !p.contains('\n'))));
        if let Some(key) = change {
            let value = if key.is_empty() { String::new() } else { format!("{}\n{key}", s.base_url) };
            self.set_key(&value)?;
        }
        let reset_binding = !enabled && self.binding() == Binding::Gateway;
        let persist = || -> Result<(), String> {
            if reset_binding {
                self.write_binding(Binding::Account)?;
            }
            if let Err(error) = file.persist(self.path()) {
                if reset_binding {
                    self.write_binding(Binding::Gateway)?;
                }
                return Err(error.to_string());
            }
            Ok(())
        };
        if let Err(error) = persist() {
            // A failed rollback may leave a different binding or credential. Revoke conservatively.
            forwarders.clear();
            if change.is_some() {
                self.set_key(previous.as_deref().unwrap_or(""))?;
            }
            return Err(error);
        }
        forwarders.clear();
        Ok(View { has_key, key_error: None, local, settings: s })
    }

    fn binding_path(&self) -> PathBuf {
        self.root.join("ai-binding.json")
    }

    /// What launched programs use for AI (the person's account when nothing is saved).
    pub fn binding(&self) -> Binding {
        std::fs::read(self.binding_path()).ok()
            .and_then(|b| serde_json::from_slice::<BindingFile>(&b).ok())
            .map(|f| f.mode)
            .unwrap_or_default()
    }

    pub fn set_binding(&self, mode: Binding) -> Result<(), String> {
        let mut forwarders = self.forwarders.lock().unwrap();
        if mode == Binding::Gateway && !self.settings().enabled {
            return Err("Сначала подключи шлюз.".into());
        }
        self.write_binding(mode)?;
        if mode == Binding::Account {
            forwarders.clear();
        }
        Ok(())
    }

    fn write_binding(&self, mode: Binding) -> Result<(), String> {
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let mut file = tempfile::NamedTempFile::new_in(&self.root).map_err(|e| e.to_string())?;
        file.write_all(&serde_json::to_vec_pretty(&BindingFile { mode }).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        file.persist(self.binding_path()).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Even a stale binding file cannot enable a disabled gateway.
    pub fn binding_state(&self) -> (Binding, bool, String) {
        let _guard = self.forwarders.lock().unwrap();
        let settings = self.settings();
        if !settings.enabled {
            return (Binding::Account, false, settings.model);
        }
        let model = settings.model.clone();
        let ready = self.key_for(&settings).and_then(|key| ready_settings(settings, key)).is_ok();
        (self.binding(), ready, model)
    }

    /// The environment for a program started through the relay on `relay_port`: in gateway mode with a complete
    /// gateway, Claude Code's variables pointing at the forwarder (the forwarder holds the key, the program gets a
    /// placeholder); otherwise nothing, and the program uses its own sign-in. Returns what was applied.
    pub async fn launch_env(&self, relay_port: u16) -> Result<(Vec<(&'static str, String)>, Binding), String> {
        let mut forwarders = self.forwarders.lock().unwrap();
        let settings = self.settings();
        if !crate::is_admin() || !settings.enabled || self.binding() != Binding::Gateway {
            forwarders.clear();
            return Ok((Vec::new(), Binding::Account));
        }
        let key = self.key_for(&settings)?;
        let Ok((settings, key)) = ready_settings(settings, key) else {
            forwarders.clear();
            return Ok((Vec::new(), Binding::Account));
        };
        let url = Self::local_url(&mut forwarders, &settings, key, relay_port)?;
        Ok((claude_env(&url, &settings.model), Binding::Gateway))
    }
}

/// The key of a `"<url>\n<key>"` record when its URL is `target` (a legacy record with only a key counts as bound to
/// `saved_url`, the address saved with it).
pub(crate) fn bound_key(stored: &str, saved_url: &str, target: &str) -> Option<String> {
    if saved_url.is_empty() || saved_url != target {
        return None;
    }
    let (url, key) = stored.split_once('\n').unwrap_or((saved_url, stored));
    (url == target && !key.trim().is_empty()).then(|| key.trim().to_string())
}

/// An HTTP client for the gateway: through the profile's relay for a remote gateway, direct for loopback.
pub(crate) fn client(base_url: &str, relay_port: Option<u16>, timeout: Duration) -> Result<reqwest::Client, String> {
    let b = reqwest::Client::builder().timeout(timeout).redirect(reqwest::redirect::Policy::none());
    let b = if is_local(base_url) {
        b.no_proxy()
    } else {
        let port = relay_port.ok_or(RELAY_REQUIRED)?;
        b.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|e| e.to_string())?)
    };
    b.build().map_err(|e| e.to_string())
}

fn auth(req: reqwest::RequestBuilder, key: Option<&str>) -> reqwest::RequestBuilder {
    match key {
        Some(k) => req.bearer_auth(k).header("x-api-key", k),
        None => req,
    }
}

/// Model ids the gateway lists (`GET /v1/models`, OpenAI or Anthropic shape), free ones (`:free`) first.
pub async fn models(base_url: &str, key: Option<&str>, relay_port: Option<u16>) -> Result<Vec<String>, String> {
    let base = normalize(base_url)?;
    let r = auth(client(&base, relay_port, Duration::from_secs(20))?.get(format!("{base}/v1/models")), key)
        .header("anthropic-version", "2023-06-01")
        .send().await.map_err(|e| net_reason(&base, e))?;
    if !r.status().is_success() {
        return Err(status_reason(r.status().as_u16()));
    }
    let v: serde_json::Value = r.json().await.map_err(|_| "шлюз вернул не список моделей".to_string())?;
    Ok(model_ids(&v))
}

fn model_ids(v: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = v["data"].as_array().into_iter().flatten()
        .filter_map(|m| m["id"].as_str().map(str::to_owned)).collect();
    ids.sort_by_key(|id| (!id.ends_with(":free"), id.clone()));
    ids.dedup();
    ids
}

pub(crate) fn net_reason(base: &str, e: reqwest::Error) -> String {
    if is_local(base) && e.is_connect() {
        "шлюз на этом ПК не отвечает: запущен ли OmniRoute и тот ли порт?".into()
    } else if e.is_timeout() {
        "шлюз не ответил вовремя".into()
    } else {
        "не удалось связаться со шлюзом через прокси профиля".into()
    }
}

/// «Проверить»: one short message to the chosen model. Returns the model's reply (trimmed).
pub async fn probe(s: &Settings, key: Option<&str>, relay_port: Option<u16>) -> Result<String, String> {
    let base = normalize(&s.base_url)?;
    let body = serde_json::json!({
        "model": s.model, "max_tokens": 32,
        "messages": [{ "role": "user", "content": "Reply with one word: OK" }]
    });
    let r = auth(client(&base, relay_port, Duration::from_secs(60))?.post(format!("{base}/v1/messages")), key)
        .header("anthropic-version", "2023-06-01")
        .json(&body).send().await.map_err(|e| net_reason(&base, e))?;
    if !r.status().is_success() {
        return Err(status_reason(r.status().as_u16()));
    }
    let v: serde_json::Value = r.json().await.map_err(|_| "шлюз ответил не в формате Anthropic Messages".to_string())?;
    let text: String = v["content"].as_array().into_iter().flatten()
        .filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join(" ");
    if v["type"] != "message" {
        return Err("шлюз ответил не в формате Anthropic Messages".into());
    }
    Ok(text.trim().chars().take(80).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn file_key_is_private_on_creation_and_replaces_a_permissive_inode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        let path = g.key_file();
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        g.replace_key_file(|file| {
            assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            file.write_all(b"old")
        }).unwrap();
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let alias = dir.path().join("old-link");
        std::fs::hard_link(&path, &alias).unwrap();
        g.replace_key_file(|file| file.write_all(b"replacement")).unwrap();
        assert_eq!(mode(), 0o600);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "replacement");
        assert_eq!(std::fs::read_to_string(alias).unwrap(), "old");
    }

    #[test]
    fn partial_key_write_preserves_the_previous_key() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        g.replace_key_file(|file| file.write_all(b"original")).unwrap();
        let result = g.replace_key_file(|file| {
            file.write_all(b"partial")?;
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(g.key_file()).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_key_replacement_reports_the_error_and_leaves_no_temporary_key() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        std::fs::create_dir(g.key_file()).unwrap();
        assert!(g.replace_key_file(|file| file.write_all(b"fixture")).is_err());
        assert!(g.key_file().is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn saved_gateway_key_requires_the_same_normalized_address() {
        let base = normalize("https://OLD.example/anthropic/v1/").unwrap();
        let record = format!("{base}\nsample-key");
        assert_eq!(bound_key(&record, &base, &base).as_deref(), Some("sample-key"));
        assert!(bound_key(&record, &base, "https://old.example/other").is_none());
        assert!(bound_key(&record, "https://new.example", "https://new.example").is_none());
        assert_eq!(bound_key("legacy-key", &base, &base).as_deref(), Some("legacy-key"));
        assert!(bound_key("legacy-key", &base, "https://new.example").is_none());
    }

    #[test]
    fn accepts_https_and_loopback_http_only() {
        assert_eq!(normalize("https://openrouter.ai/api/").unwrap(), "https://openrouter.ai/api");
        assert_eq!(normalize(" https://api.deepseek.com/anthropic ").unwrap(), "https://api.deepseek.com/anthropic");
        assert_eq!(normalize("http://127.0.0.1:20128/v1").unwrap(), "http://127.0.0.1:20128", "Claude Code adds /v1 itself");
        assert_eq!(normalize("http://localhost:20128").unwrap(), "http://localhost:20128");
        assert!(normalize("http://example.com").is_err(), "remote plain http would leak the key");
        assert!(normalize("http://127.0.0.1.evil.com").is_err());
        assert!(normalize("https://user:pass@example.com").is_err());
        assert!(normalize("https://example.com/?key=1").is_err());
        assert!(normalize("ftp://example.com").is_err());
        assert!(normalize("openrouter.ai").is_err());
        assert!(is_local("http://127.0.0.1:20128") && !is_local("https://openrouter.ai/api"));
    }

    #[test]
    fn claude_env_points_every_model_alias_at_the_gateway_model_and_never_holds_the_key() {
        let env: std::collections::HashMap<_, _> = claude_env("http://127.0.0.1:5000/abc", "qwen/qwen3-coder:free").into_iter().collect();
        assert_eq!(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:5000/abc");
        assert_eq!(env["ANTHROPIC_AUTH_TOKEN"], crate::forwarder::PLACEHOLDER);
        assert_eq!(env["ANTHROPIC_API_KEY"], "");
        for k in ["ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"] {
            assert_eq!(env[k], "qwen/qwen3-coder:free", "{k}");
        }
        assert_eq!(env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
    }

    #[test]
    fn a_ready_gateway_needs_a_model_and_a_key_unless_it_is_local() {
        let s = Settings { enabled: true, base_url: "https://gateway.example".into(), model: "saved-model".into() };
        assert!(ready_settings(s.clone(), None).is_err());
        assert!(ready_settings(Settings { enabled: false, ..s.clone() }, Some("test-key".into())).is_err());
        let (saved, key) = ready_settings(s.clone(), Some("test-key".into())).unwrap();
        assert_eq!((saved.model.as_str(), key.as_str()), ("saved-model", "test-key"));
        assert!(ready_settings(Settings { model: String::new(), ..s }, Some("test-key".into())).is_err());
        let local = Settings { enabled: true, base_url: "http://127.0.0.1:20128".into(), model: "m".into() };
        assert_eq!(ready_settings(local, None).unwrap().1, "local", "a local gateway may run without a key");
    }

    #[tokio::test]
    async fn a_remote_gateway_rejects_a_zero_relay_before_changing_forwarders() {
        let mut forwarders = Forwarders::default();
        let local = Settings { enabled: true, base_url: "http://127.0.0.1:20128".into(), model: "m".into() };
        let url = Gateway::local_url(&mut forwarders, &local, "local".into(), 0).unwrap();
        let settings = Settings { enabled: true, base_url: "https://gateway.example".into(), model: "m".into() };
        let error = Gateway::local_url(&mut forwarders, &settings, "key".into(), 0).unwrap_err();
        assert_eq!(error, RELAY_REQUIRED);
        assert_eq!(forwarders.len(), 1);
        assert_eq!(Gateway::local_url(&mut forwarders, &local, "local".into(), 0).unwrap(), url);
    }

    async fn launch_url(g: &Gateway, relay: u16) -> String {
        let (env, mode) = g.launch_env(relay).await.unwrap();
        assert_eq!(mode, Binding::Gateway);
        env.into_iter().find(|(k, _)| *k == "ANTHROPIC_BASE_URL").unwrap().1
    }

    /// Claude Code's address is the forwarder: one per gateway while the key stays, a new one for a new key.
    #[tokio::test]
    async fn claude_gets_the_forwarder_and_a_new_key_gets_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        let base = "http://127.0.0.1:20128";
        g.save(true, base, "m", Some("key-1")).unwrap();
        g.set_binding(Binding::Gateway).unwrap();
        let first = launch_url(&g, 0).await;
        assert!(first.starts_with("http://127.0.0.1:") && first.len() > "http://127.0.0.1:1/".len() + 30, "{first}");
        assert_eq!(launch_url(&g, 0).await, first);
        g.save(true, base, "m", Some("key-2")).unwrap();
        let second = launch_url(&g, 0).await;
        assert_ne!(second, first);
        g.save(true, base, "m", Some("")).unwrap();
        assert!(!g.view().has_key);
        assert_ne!(launch_url(&g, 0).await, second);
    }

    #[tokio::test]
    async fn saving_revokes_pending_requests_on_every_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        tokio::time::timeout(Duration::from_secs(10), async {
            let dir = tempfile::tempdir().unwrap();
            let g = Gateway::new(dir.path(), &test_service());
            let base = "https://gateway.example";
            g.save(true, base, "m", Some("first")).unwrap();
            g.set_binding(Binding::Gateway).unwrap();
            for (enabled, model, key) in [(true, "m", Some("second")), (true, "other", None), (false, "other", Some(""))] {
                let mut pending = Vec::new();
                for relay in [50111, 50112] {
                    let url = reqwest::Url::parse(&launch_url(&g, relay).await).unwrap();
                    let mut socket = TcpStream::connect(("127.0.0.1", url.port().unwrap())).await.unwrap();
                    let request = format!("POST {}/v1/messages HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n", url.path());
                    socket.write_all(request.as_bytes()).await.unwrap();
                    let mut head = [0; 25];
                    socket.read_exact(&mut head).await.unwrap();
                    assert_eq!(&head, b"HTTP/1.1 100 Continue\r\n\r\n");
                    pending.push(socket);
                }
                g.save(enabled, base, model, key).unwrap();
                assert!(g.forwarders.lock().unwrap().is_empty());
                for mut socket in pending {
                    assert!(matches!(socket.read(&mut [0]).await, Ok(0) | Err(_)));
                }
            }
            assert_eq!(g.binding(), Binding::Account);
            assert_eq!(g.launch_env(50111).await.unwrap(), (Vec::new(), Binding::Account));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn a_store_error_cannot_erase_or_rebind_a_legacy_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut g = Gateway::new(dir.path(), &test_service());
        let old = "http://127.0.0.1:20128";
        g.save(true, old, "m", None).unwrap();
        g.set_binding(Binding::Gateway).unwrap();
        g.set_key("legacy").unwrap();
        let original = g.settings();
        g.fail_key_read = true;
        for key in [None, Some(""), Some("replacement")] {
            assert!(g.save(false, "http://127.0.0.1:20129", "new", key).is_err());
            assert!(g.save(true, old, "new", key).is_err());
        }
        assert!(g.models_key(old, None).is_err());
        assert!(g.launch_env(0).await.is_err(), "a local placeholder would hide a store failure");
        assert!(g.credentials().0.base_url.is_empty(), "a probe must not run without the key");
        let view = g.view();
        assert!(view.key_error.is_some());
        assert_eq!(view.settings, original);
        assert_eq!(g.settings(), original);
        assert_eq!(g.binding(), Binding::Gateway);
        g.fail_key_read = false;
        assert_eq!(g.stored_key().unwrap().as_deref(), Some("legacy"));
        assert_eq!(g.models_key(old, None).unwrap().as_deref(), Some("legacy"));
        assert_eq!(g.stored_key().unwrap(), Some(format!("{old}\nlegacy")));
    }

    #[test]
    fn failed_settings_commit_restores_the_original_key_and_binding() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        // A directory in place of the destination forces persist() to fail after the key write.
        std::fs::create_dir(g.path()).unwrap();
        g.set_key("https://old.example\noriginal").unwrap();
        g.write_binding(Binding::Gateway).unwrap();
        assert!(g.save(false, "https://new.example", "m", Some("replacement")).is_err());
        assert_eq!(g.stored_key().unwrap().as_deref(), Some("https://old.example\noriginal"));
        assert_eq!(g.binding(), Binding::Gateway);
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(g.key_file()).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// Launched programs get the forwarder's address and the placeholder in gateway mode, never the key; without a
    /// complete gateway, or in account mode, nothing at all.
    #[tokio::test]
    async fn launched_programs_get_the_forwarder_and_never_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let service = test_service();
        let g = Gateway::new(dir.path(), &service);
        assert_eq!(g.binding(), Binding::Account);
        assert_eq!(g.launch_env(0).await.unwrap(), (Vec::new(), Binding::Account));
        assert!(g.set_binding(Binding::Gateway).is_err());
        assert_eq!(g.binding_state(), (Binding::Account, false, String::new()));
        assert_eq!(g.launch_env(0).await.unwrap(), (Vec::new(), Binding::Account), "no gateway saved: the account");
        let secret = "sk-test-launch-0123456789";
        let base = "http://127.0.0.1:20128";
        g.save(true, base, "free-combo", Some(secret)).unwrap();
        g.set_binding(Binding::Gateway).unwrap();
        assert_eq!(g.binding_state(), (Binding::Gateway, true, "free-combo".into()));
        let (env, applied) = g.launch_env(0).await.unwrap();
        assert_eq!(applied, Binding::Gateway);
        assert!(env.iter().all(|(name, value)| !value.contains(secret) && !name.contains(secret)));
        let env: std::collections::HashMap<_, _> = env.into_iter().collect();
        assert!(env["ANTHROPIC_BASE_URL"].starts_with("http://127.0.0.1:"));
        assert_eq!(env["ANTHROPIC_AUTH_TOKEN"], crate::forwarder::PLACEHOLDER);
        assert_eq!(env["ANTHROPIC_MODEL"], "free-combo");
        // kept across restarts; an unknown mode is refused
        assert_eq!(Gateway::new(dir.path(), &service).binding(), Binding::Gateway);
        assert!(Binding::parse("other").is_err());
        assert_eq!(Binding::parse("account").unwrap().as_str(), "account");
        g.set_binding(Binding::Account).unwrap();
        assert_eq!(g.launch_env(0).await.unwrap(), (Vec::new(), Binding::Account));
        g.set_binding(Binding::Gateway).unwrap();
        g.save(false, base, "free-combo", None).unwrap();
        assert_eq!(Gateway::new(dir.path(), &service).binding(), Binding::Account);
        assert!(g.view().has_key, "disabling keeps the saved key");
        // Simulate an old UI whose separate binding update failed.
        g.write_binding(Binding::Gateway).unwrap();
        assert_eq!(g.binding_state(), (Binding::Account, false, "free-combo".into()));
        assert_eq!(g.launch_env(0).await.unwrap(), (Vec::new(), Binding::Account));
        assert!(g.set_binding(Binding::Gateway).is_err());
    }

    /// A credential store entry of its own: the test build's store is in memory (secrets.rs), never the real one.
    fn test_service() -> String {
        format!("app.anonclient.test.{}", uuid::Uuid::new_v4())
    }

    #[test]
    fn settings_round_trip_without_the_key_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let g = Gateway::new(dir.path(), &test_service());
        assert_eq!(g.settings(), Settings::default());
        assert!(!g.binding_state().1);
        // a local gateway can be enabled without a key; the saved file never holds a key
        let v = g.save(true, "http://127.0.0.1:20128/", "free-combo", None).unwrap();
        assert!(v.local && v.settings.enabled);
        assert!(g.binding_state().1);
        assert_eq!(g.credentials().0.base_url, "http://127.0.0.1:20128");
        assert!(!std::fs::read_to_string(dir.path().join("gateway.json")).unwrap().contains("key\":"));
        assert!(g.save(true, "https://openrouter.ai/api", "", None).is_err(), "no model");
        assert!(g.save(false, "http://127.0.0.1:20128", "a\u{0}nul", None).is_err(), "NUL in the model id");
        assert!(g.save(false, "http://127.0.0.1:20128", "two words", None).is_err(), "a space in the model id");
        assert!(g.save(false, "http://example.com", "m", None).is_err(), "bad address even when off");
        g.save(false, "", "", None).unwrap();
        assert!(!g.binding_state().1);
    }

    #[test]
    fn lists_free_models_first() {
        let v = serde_json::json!({ "data": [{ "id": "openai/gpt-x" }, { "id": "qwen/qwen3-coder:free" }, { "id": "a/b:free" }, { "id": "openai/gpt-x" }] });
        assert_eq!(model_ids(&v), vec!["a/b:free", "qwen/qwen3-coder:free", "openai/gpt-x"]);
    }

    /// A one-request HTTP server on loopback: returns what the client sent and answers with `body`.
    async fn one_shot(status: &'static str, body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let mut got = Vec::new();
            loop {
                let n = c.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    if got.len() >= end + 4 + len { break; }
                }
                if n == 0 { break; }
            }
            let resp = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            c.write_all(resp.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        (base, h)
    }

    #[tokio::test]
    async fn lists_models_and_probes_a_local_gateway_with_the_key() {
        let (base, req) = one_shot("200 OK", r#"{"data":[{"id":"x/big"},{"id":"x/coder:free"}]}"#).await;
        assert_eq!(models(&format!("{base}/v1"), Some("k-123"), None).await.unwrap(), vec!["x/coder:free", "x/big"]);
        let req = req.await.unwrap().to_ascii_lowercase();
        assert!(req.starts_with("get /v1/models "), "{req}");
        assert!(req.contains("authorization: bearer k-123") && req.contains("x-api-key: k-123"));

        let (base, req) = one_shot("200 OK", r#"{"type":"message","content":[{"type":"text","text":"OK"}]}"#).await;
        let s = Settings { enabled: true, base_url: base, model: "x/coder:free".into() };
        assert_eq!(probe(&s, None, None).await.unwrap(), "OK");
        let req = req.await.unwrap();
        assert!(req.starts_with("POST /v1/messages "), "{req}");
        assert!(req.contains("\"model\":\"x/coder:free\""));
        assert!(!req.to_ascii_lowercase().contains("authorization:"), "no key saved: none sent");

        let (base, _req) = one_shot("401 Unauthorized", "{}").await;
        let s = Settings { enabled: true, base_url: base, model: "m".into() };
        assert!(probe(&s, Some("bad"), None).await.unwrap_err().contains("ключ"));
    }

    #[tokio::test]
    async fn a_remote_gateway_needs_the_profile_relay() {
        let err = models("https://openrouter.ai/api", Some("k"), None).await.unwrap_err();
        assert!(err.contains("relay"), "{err}");
    }

    #[test]
    fn explains_gateway_statuses() {
        assert!(status_reason(401).contains("ключ"));
        assert!(status_reason(404).contains("/v1"));
        assert!(status_reason(429).contains("лимит"));
    }
}

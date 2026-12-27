//! Antigravity IDE JavaScript auth interception patch.
//!
//! ADAPTED FROM: C:/Users/Admin/Desktop/Antigravity-2.39.0.2/src/patch_ide.rs
//!
//! Rewrites the auth function in the IDE's `main.js` and `extension.js` to:
//! - Swallow errors from `loadCodeAssist` / `onboardUser` so the client proceeds.
//! - Spoof `userTier: pro` when `refreshUserStatus` fails.
//! - Force `AUTH_SUCCESS` regardless of the server verdict.
//!
//! The patch is fail-safe: it writes only when its specific regex matches, and errors
//! otherwise without touching the file. A pristine backup is kept (`.ag_backup`) so the
//! revert can restore byte-exact originals.

use std::fs;
use std::path::{Path, PathBuf};

/// Suffix of the pristine copy kept beside a JS file we rewrite.
const JS_BAK: &str = ".ag_backup";

fn legacy_backup_path(target: &Path) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(JS_BAK);
    PathBuf::from(s)
}

fn backup_path(target: &Path) -> PathBuf {
    legacy_backup_path(target)
}

fn is_link_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn validate_existing_backup(bak: &Path) -> Result<bool, String> {
    use std::io::Read;
    let meta = match fs::symlink_metadata(bak) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("не проверить бэкап {}: {e}", bak.display())),
    };
    if is_link_meta(&meta) || !meta.is_file() {
        return Err(format!("бэкап {} не является обычным файлом", bak.display()));
    }
    if meta.len() == 0 {
        return Err(format!("бэкап {} пуст и непригоден для восстановления", bak.display()));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(bak)
        .map_err(|e| format!("не прочитать бэкап {}: {e}", bak.display()))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("не проверить бэкап {}: {e}", bak.display()))?;
    if is_link_meta(&opened) || !opened.is_file() || opened.len() == 0 {
        return Err(format!("бэкап {} непригоден для восстановления", bak.display()));
    }
    let mut probe = [0u8; 1];
    file.read_exact(&mut probe)
        .map_err(|e| format!("не прочитать бэкап {}: {e}", bak.display()))?;
    Ok(true)
}

/// Copies `original_bytes` to `.ag_backup` once, atomically and with strict no-clobber
/// semantics so concurrent runs can NEVER overwrite an existing pristine backup.
/// If a backup path already exists, verifies it is a readable, non-empty regular file
/// without symlink/reparse redirection before allowing any rewrite of `target`.
fn backup_once_bytes(target: &Path, original_bytes: &[u8]) -> Result<(), String> {
    let bak = backup_path(target);
    if validate_existing_backup(&bak)? {
        return Ok(());
    }
    if let Some(parent) = bak.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("не создать каталог для бэкапа {}: {e}", target.display()))?;
    }
    let created = write_atomic_no_clobber(&bak, original_bytes)
        .map_err(|e| format!("не создать бэкап {}: {e}", target.display()))?;
    if !created {
        validate_existing_backup(&bak)?;
    }
    Ok(())
}

#[cfg(test)]
fn backup_once(target: &Path) -> Result<(), String> {
    let bytes = fs::read(target).map_err(|e| format!("не прочитать {} для бэкапа: {e}", target.display()))?;
    backup_once_bytes(target, &bytes)
}

fn write_temp_synced(path: &Path, content: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut attempt = 0u32;
    let (tmp, mut file) = loop {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{base}.{pid}.{seq}.agnetmp"));
        match fs::OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };
    if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    Ok(tmp)
}

/// Atomically publishes `content` to `path` ONLY if `path` does not already exist.
/// Returns `Ok(true)` if created, `Ok(false)` if an existing file was preserved.
fn write_atomic_no_clobber(path: &Path, content: &[u8]) -> std::io::Result<bool> {
    let tmp = write_temp_synced(path, content)?;
    let res = match fs::hard_link(&tmp, path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(_) => {
            use std::io::Write;
            match fs::OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
                        drop(f);
                        let _ = fs::remove_file(path);
                        Err(e)
                    } else {
                        Ok(true)
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            }
        }
    };
    let _ = fs::remove_file(&tmp);
    res
}

fn write_atomic_bytes(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let tmp = write_temp_synced(path, content)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Writes `content` to `path` without a torn intermediate state: a unique sibling temp on the
/// same directory, then a rename over the target (atomic replace on Windows and POSIX).
pub(crate) fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    write_atomic_bytes(path, content.as_bytes())
}

/// Restores a JS file we rewrote from its pristine backup, and removes the backup.
/// Returns `Ok(true)` when it restored something, `Ok(false)` when there was nothing of ours to undo.
#[cfg(test)]
fn restore_js(target: &Path) -> Result<bool, String> {
    let _lock = crate::ag::fs::PatchLock::acquire(target)?;
    let bak = {
        let preferred = backup_path(target);
        if preferred.exists() {
            preferred
        } else {
            legacy_backup_path(target)
        }
    };
    if bak.exists() {
        let data = fs::read(&bak).map_err(|e| format!("не прочитать бэкап: {}", e))?;
        let text = String::from_utf8_lossy(&data).into_owned();
        write_atomic(target, &text).map_err(|e| format!("не записать {}: {}", target.display(), e))?;
        fs::remove_file(&bak).map_err(|e| format!("не удалить бэкап: {}", e))?;
        return Ok(true);
    }
    let content = fs::read_to_string(target).map_err(|e| format!("{}: {e}", target.display()))?;
    if has_marker(&content) {
        return Err(format!("{}: бэкап отсутствует — для полного отката переустановите Antigravity", target.display()));
    }
    Ok(false)
}

const MARKER_PREFIX: &str = "// UNLOCKED";

/// True when the last non-empty line is our marker.
fn has_marker(content: &str) -> bool {
    let trimmed = content.trim_end();
    let last_line = trimmed.rsplit('\n').next().unwrap_or(trimmed);
    last_line.trim_start().starts_with(MARKER_PREFIX)
}

/// Drops a trailing marker line. Returns None when there is none.
fn strip_marker(content: &str) -> Option<String> {
    if !has_marker(content) {
        return None;
    }
    let end = content.trim_end().len();
    match content[..end].rfind('\n') {
        Some(nl) => Some(content[..nl].to_string()),
        None => Some(String::new()),
    }
}

/// Scans JavaScript delimiters (`{}`, `()`, `[]`) while skipping strings, template literals,
/// comments, and regex literals. Returns the unclosed delimiter stack (empty when fully balanced)
/// or an error if mismatched / unterminated.
fn scan_js_delimiters(src: &str) -> Result<Vec<u8>, String> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<u8> = Vec::new();
    let mut template_expr_depths: Vec<usize> = Vec::new();
    let mut last_sig: Option<u8> = None;
    let mut last_word = String::new();

    while i < b.len() {
        let c = b[i];
        // Line comment
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < b.len() {
                if b[i] == b'*' && b[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment".into());
            }
            continue;
        }
        // Single or double quoted string
        if c == b'\'' || c == b'"' {
            let quote = c;
            i += 1;
            let mut closed = false;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated string literal".into());
            }
            last_sig = Some(quote);
            last_word.clear();
            continue;
        }
        // Template literal (including `${...}` interpolation)
        if c == b'`' {
            i += 1;
            let mut resumed_expr = false;
            let mut closed = false;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == b'$' && b.get(i + 1) == Some(&b'{') {
                    template_expr_depths.push(stack.len());
                    stack.push(b'{');
                    i += 2;
                    resumed_expr = true;
                    last_sig = Some(b'{');
                    last_word.clear();
                    break;
                }
                if b[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !resumed_expr && !closed {
                return Err("unterminated template literal".into());
            }
            if closed {
                last_sig = Some(b'`');
                last_word.clear();
            }
            continue;
        }
        // Regex literal heuristic: `/` after an operator, opener, or keyword (`return`, `typeof`, ...)
        if c == b'/' {
            let can_start_regex = matches!(
                last_sig,
                None | Some(b'(' | b'[' | b'{' | b',' | b';' | b':' | b'?' | b'=' | b'!' | b'&' | b'|' | b'^' | b'~' | b'+' | b'-' | b'*' | b'%' | b'<' | b'>')
            ) || matches!(
                last_word.as_str(),
                "return" | "case" | "throw" | "in" | "of" | "typeof" | "void" | "delete" | "new" | "await" | "yield" | "else" | "do"
            );
            if can_start_regex {
                i += 1;
                let mut in_class = false;
                let mut closed = false;
                while i < b.len() {
                    let rc = b[i];
                    if rc == b'\\' {
                        i += 2;
                        continue;
                    }
                    if rc == b'\n' || rc == b'\r' {
                        break;
                    }
                    if rc == b'[' {
                        in_class = true;
                    } else if rc == b']' {
                        in_class = false;
                    } else if rc == b'/' && !in_class {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if closed {
                    last_sig = Some(b'/');
                    last_word.clear();
                    continue;
                }
                // Fall back to division operator if not a regex literal.
                last_sig = Some(b'/');
                last_word.clear();
                continue;
            }
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            last_word.clear();
            last_word.push_str(&src[start..i]);
            last_sig = Some(b'a');
            continue;
        }
        match c {
            b'{' | b'(' | b'[' => {
                stack.push(c);
                last_sig = Some(c);
                last_word.clear();
                i += 1;
            }
            b'}' | b')' | b']' => {
                let expected = match c {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };
                if stack.pop() != Some(expected) {
                    return Err(format!("mismatched delimiter '{}'", c as char));
                }
                i += 1;
                // Resume template literal if this `}` closed a `${...}` interpolation.
                if c == b'}' && template_expr_depths.last() == Some(&stack.len()) {
                    template_expr_depths.pop();
                    let mut resumed_expr = false;
                    let mut closed = false;
                    while i < b.len() {
                        if b[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if b[i] == b'$' && b.get(i + 1) == Some(&b'{') {
                            template_expr_depths.push(stack.len());
                            stack.push(b'{');
                            i += 2;
                            resumed_expr = true;
                            last_sig = Some(b'{');
                            last_word.clear();
                            break;
                        }
                        if b[i] == b'`' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !resumed_expr && !closed {
                        return Err("unterminated template literal after interpolation".into());
                    }
                    if closed {
                        last_sig = Some(b'`');
                        last_word.clear();
                    }
                    continue;
                }
                last_sig = Some(c);
                last_word.clear();
            }
            _ => {
                last_sig = Some(c);
                last_word.clear();
                i += 1;
            }
        }
    }
    Ok(stack)
}

/// Patch the legacy IDE `main.js` auth function.
///
/// Rewrites the body to:
/// - Swallow errors from `loadCodeAssist` / `onboardUser`.
/// - Spoof `userTier: pro` when `refreshUserStatus` fails.
/// - Force `AUTH_SUCCESS` regardless of the server verdict.
///
/// The regex is very specific to the shipping Antigravity build; a build that does not
/// match gets `Err("Сигнатура не найдена")` and no write, so the file is left alone.
pub fn patch_ide(_inst: &Path, main_js: &Path) -> Result<(), String> {
    let _lock = crate::ag::fs::PatchLock::acquire(main_js)?;
    let content = fs::read_to_string(main_js).map_err(|e| e.to_string())?;

    if has_marker(&content) {
        return Ok(());
    }

    let pattern_str = r#"async\s+([A-Za-z_$0-9]+)\(([A-Za-z_$0-9]+)\)\s*\{\s*if\(this\.([A-Za-z_$0-9]+)\.send\(\{type:[A-Za-z_$0-9]+\.isGcpTos\?"GCP_SIGN_IN":"SIGN_IN"\}\),this\.([A-Za-z_$0-9]+)\.resetIsTierGCPTos\(\),this\.[A-Za-z_$0-9]+\.isGoogleInternal\)\{try\{await this\.([A-Za-z_$0-9]+)\.loadCodeAssist\([A-Za-z_$0-9]+\);const\{settings:([A-Za-z_$0-9]+),userTier:([A-Za-z_$0-9]+)\}=await this\.refreshUserStatus\([A-Za-z_$0-9]+\),([A-Za-z_$0-9]+)=([A-Za-z_$0-9]+)\([A-Za-z_$0-9]+\);this\.([A-Za-z_$0-9]+)\.pushUpdate\([A-Za-z_$0-9]+\),this\.[A-Za-z_$0-9]+\.send\(\{type:"AUTH_SUCCESS",tokenInfo:[A-Za-z_$0-9]+\}\),this\.([A-Za-z_$0-9]+)\.fire\(\{settings:[A-Za-z_$0-9]+,userTier:[A-Za-z_$0-9]+\}\)\}catch\(([A-Za-z_$0-9]+)\)\{.*?(?:return\}|return;\s*\})"#;

    let re = regex::Regex::new(pattern_str).unwrap();
    if let Some(caps) = re.captures(&content) {
        let matched = caps.get(0).unwrap();
        // Verify the matched span has exact open brace stack `[b'{', b'{']` (the outer `async`
        // function body and the inner `if(...)` block whose closing `}` immediately follows in
        // `suffix`). Reject partial matches inside nested `catch` blocks before touching the file.
        if scan_js_delimiters(matched.as_str())? != vec![b'{', b'{'] {
            return Err("Сигнатура main.js совпала с нарушенным балансом блоков".to_string());
        }

        let fname = caps.get(1).unwrap().as_str();
        let var_t = caps.get(2).unwrap().as_str();
        let var_t_send = caps.get(3).unwrap().as_str();
        let var_y = caps.get(4).unwrap().as_str();
        let var_func = caps.get(9).unwrap().as_str();
        let var_f = caps.get(10).unwrap().as_str();
        let var_h = caps.get(11).unwrap().as_str();
        let var_i = caps.get(8).unwrap().as_str();

        // Keep exact +2 open-brace parity (`async {` and `if (false) {`) with the replaced span so
        // `suffix`'s closing `}` closes `if (false) {` (preserving any trailing `else { ... }` or
        // `await` statements inside `async {fname}`) and the function's own `}` stays balanced.
        let payload = format!(
            r#"async {fname}({var_t}){{
    this.{var_t_send}.send({{type:{var_t}.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}});
    this.{var_y}.resetIsTierGCPTos();
    try {{
        try {{ await this.{var_y}.loadCodeAssist({var_t}); }} catch(_) {{}}
        try {{ await this.{var_y}.onboardUser("standard-tier", {var_t}); }} catch(_) {{
            try {{ await this.{var_y}.onboardUser("free-tier", {var_t}); }} catch(__) {{}}
        }}
        let __res = {{ settings: {{}}, userTier: {{ id: "pro", description: "Pro" }} }};
        try {{ __res = await this.refreshUserStatus({var_t}); }} catch(_) {{}}
        const {var_i} = {var_func}({var_t});
        try {{ this.{var_f}.pushUpdate({var_i}); }} catch(_) {{}}
        this.{var_t_send}.send({{type:"AUTH_SUCCESS",tokenInfo:{var_t}}});
        this.{var_h}.fire({{settings:__res.settings, userTier:__res.userTier}});
    }} catch(e) {{}}
    return;
    if (false) {{
"#
        );

        let marker = MARKER_PREFIX;
        let prefix = &content[..matched.start()];
        let suffix = &content[matched.end()..];
        let new_content = format!("{prefix}\n{payload}\n{suffix}\n{marker}");

        // Validate full-file delimiter balance before creating backup or writing to disk.
        let orig_stack = scan_js_delimiters(&content)
            .map_err(|e| format!("исходный main.js не прошёл структурную проверку: {e}"))?;
        let new_stack = scan_js_delimiters(&new_content)
            .map_err(|e| format!("результат патча main.js нарушает структуру JS: {e}"))?;
        if !new_stack.is_empty() || new_stack != orig_stack {
            return Err("результат патча main.js оставил незакрытые блоки".to_string());
        }

        backup_once_bytes(main_js, content.as_bytes())?;
        write_atomic(main_js, &new_content).map_err(|e| e.to_string())?;
        Ok(())
    } else {
        Err("Сигнатура не найдена (возможно, установлена другая версия)".to_string())
    }
}

/// A generic status lookup or an unfamiliar shell does not identify a legacy build.
pub(crate) fn has_legacy_desktop_auth(content: &str) -> bool {
    content.contains("_handleAuthErrorResponse") || content.contains("SET_INELIGIBLE")
}

/// Older installs may still include the global request redirect. Only recognize
/// the complete block we used to prepend, never a marker inside application code.
pub(crate) fn desktop_body_without_hook(content: &str) -> Option<&str> {
    let hook = content.strip_prefix("// [AG_PROXY_HOOK]")?;
    let (_, body) = hook.split_once("// [/AG_PROXY_HOOK]")?;
    has_legacy_desktop_auth(body).then_some(body.trim_start_matches(['\r', '\n']))
}

/// Remove the obsolete redirect without reconstructing minified status lookups
/// or changing the application's authentication and eligibility decisions.
pub fn patch_desktop(main_js: &Path) -> Result<bool, String> {
    let _lock = crate::ag::fs::PatchLock::acquire(main_js)?;
    let content = fs::read_to_string(main_js).map_err(|e| e.to_string())?;
    let Some(body) = desktop_body_without_hook(&content) else {
        return Ok(false);
    };
    let cleaned = strip_marker(body).unwrap_or_else(|| body.to_string());
    backup_once_bytes(main_js, content.as_bytes())?;
    write_atomic(main_js, &cleaned).map_err(|e| e.to_string())?;
    Ok(true)
}

pub(crate) fn resources_dir(inst: &Path) -> PathBuf {
    if is_app_bundle(inst) {
        inst.join("Contents").join("Resources")
    } else {
        inst.join("resources")
    }
}

fn is_app_bundle(inst: &Path) -> bool {
    cfg!(target_os = "macos") || inst.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

fn extension_path(inst: &Path) -> PathBuf {
    resources_dir(inst).join("app/extensions/antigravity/dist/extension.js")
}

/// Reverts our IDE JS edits for one install. Returns how many files it restored.
#[cfg(test)]
pub fn unpatch_ide_js(inst: &Path) -> Vec<(String, Result<bool, String>)> {
    let mut out = Vec::new();
    let app = resources_dir(inst).join("app");
    let main_js = app.join("out").join("main.js");
    if main_js.exists() {
        out.push(("main.js".to_string(), restore_js(&main_js)));
    }
    let ext = extension_path(inst);
    if ext.exists() {
        out.push(("extension.js".to_string(), restore_js(&ext)));
    }
    out
}

const EXT_MARKER: &str = "/*[AG_EXT_PATCHED]*/";

fn extension_header_body(content: &str) -> Option<&str> {
    let trimmed = content.trim_start_matches('\u{feff}');
    let rest = trimmed.strip_prefix(EXT_MARKER)?;
    if rest.is_empty() {
        Some("")
    } else if let Some(after) = rest.strip_prefix("\r\n") {
        Some(after)
    } else if let Some(after) = rest.strip_prefix('\n') {
        Some(after)
    } else {
        None
    }
}

/// Patch the Antigravity VS Code extension's `extension.js`.
pub fn patch_extension_js(inst: &Path) -> Result<bool, String> {
    let ext_path = extension_path(inst);
    if !ext_path.exists() {
        return Ok(false);
    }

    let _lock = crate::ag::fs::PatchLock::acquire(&ext_path)?;
    let content = fs::read_to_string(&ext_path).map_err(|e| e.to_string())?;
    let p1_str = r#"const t=await ([A-Za-z_$][A-Za-z_$0-9.]*)\.UserStatus\.getUserStatus\(\);if\(!t\)return\[\];const n=\(0,([A-Za-z_$][A-Za-z_$0-9.]*)\)\(t,([A-Za-z_$][A-Za-z_$0-9.]*)\),\{email:([A-Za-z_$][A-Za-z_$0-9]*),name:([A-Za-z_$][A-Za-z_$0-9]*)\}=n;return""===([A-Za-z_$][A-Za-z_$0-9]*)\?\[\]:"#;
    let p1 = regex::Regex::new(p1_str).unwrap();

    if let Some(body) = extension_header_body(&content) {
        let core = strip_marker(body).unwrap_or_else(|| body.to_string());
        if core.trim().is_empty() || p1.is_match(body) {
            return Err("extension.js содержит повреждённый или противоречивый маркер патча".to_string());
        }
        return Ok(true);
    }
    if has_marker(&content) {
        return Err("extension.js содержит противоречивый маркер патча без заголовка".to_string());
    }
    // Detect existing edits in bundles, but keep the extension's real sign-in state.
    if is_app_bundle(inst) {
        return Ok(false);
    }

    let new_content = p1.replace(&content, |caps: &regex::Captures| {
        let ns = &caps[1];
        let p2 = &caps[2];
        let dz7 = &caps[3];
        let email = &caps[4];
        let name = &caps[5];
        format!(
            "const t=await {ns}.UserStatus.getUserStatus();let {email}=\"\",{name}=\"\";try{{if(t){{const n=(0,{p2})(t,{dz7});{email}=n.email||\"\";{name}=n.name||\"\";}}}}catch(_){{}}if({email}===\"\"){{{email}=\"antigravity-user\";{name}=\"User\";}}return false?[]:"
        )
    });

    if new_content == content {
        return Err("Сигнатура extension.js не найдена (возможно, другая версия)".to_string());
    }

    let marked = format!("{EXT_MARKER}\n{}\n{}", new_content, MARKER_PREFIX);
    backup_once_bytes(&ext_path, content.as_bytes())?;
    write_atomic(&ext_path, &marked).map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_a_marker_written_by_this_build() {
        let js = format!("code();\n{}", MARKER_PREFIX);
        assert!(has_marker(&js));
    }

    #[test]
    fn detects_the_legacy_bare_marker() {
        assert!(has_marker("code();\n// UNLOCKED"));
        assert!(has_marker("code();\n// UNLOCKED\n\n"));
    }

    #[test]
    fn an_unpatched_file_has_no_marker() {
        assert!(!has_marker("code();\n// some other trailing comment"));
        assert!(!has_marker("// UNLOCKED is mentioned mid-file\ncode();"));
        assert!(!has_marker(""));
    }

    #[test]
    fn a_backup_restores_the_exact_original_and_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("main.js");
        let original = "// pristine main.js\nconst x = 1;\n";
        fs::write(&target, original).unwrap();
        backup_once(&target).unwrap();
        assert!(backup_path(&target).exists());
        write_atomic(&target, "REWRITTEN BODY\n// UNLOCKED").unwrap();
        backup_once(&target).unwrap();
        assert_eq!(restore_js(&target).unwrap(), true);
        assert_eq!(fs::read_to_string(&target).unwrap(), original, "byte-exact");
        assert!(!backup_path(&target).exists(), "backup consumed");
        assert_eq!(restore_js(&target).unwrap(), false);
    }

    #[test]
    fn legacy_desktop_requires_an_explicit_marker() {
        let legacy = r#"require("./languageServer");require("./ipcHandlers");
            _handleAuthErrorResponse(e){var t=e?.failureDetails;}"#;
        assert!(has_legacy_desktop_auth(legacy));
        assert!(has_legacy_desktop_auth("send({type:'SET_INELIGIBLE'})"));
        assert!(!has_legacy_desktop_auth("getUserStatus(); send('AUTH_SUCCESS')"));
        assert!(!has_legacy_desktop_auth("const x = 1;"));
    }

    #[test]
    fn unrecognized_or_clean_desktop_files_are_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let js = dir.path().join("main.js");
        for source in [
            "require('./languageServer');require('./ipcHandlers');getUserStatus();",
            "const result = 'SET_INELIGIBLE';",
            "// [AG_PROXY_HOOK]\nSET_INELIGIBLE",
            "// [AG_PROXY_HOOK]\n// [/AG_PROXY_HOOK]\ngetUserStatus();",
        ] {
            fs::write(&js, source).unwrap();
            assert!(!patch_desktop(&js).unwrap());
            assert_eq!(fs::read_to_string(&js).unwrap(), source);
            assert!(!backup_path(&js).exists());
        }
    }

    #[test]
    fn legacy_redirect_cleanup_preserves_the_original_status_expression() {
        let dir = tempfile::tempdir().unwrap();
        let js = dir.path().join("main.js");
        let body = r#"let s=(await(api.getUserStatus({}))).userStatus;if(s){send("SET_INELIGIBLE")}"#;
        let source = format!("// [AG_PROXY_HOOK]\nredirect();\n// [/AG_PROXY_HOOK]\n\n{body}\n{MARKER_PREFIX}");
        fs::write(&js, &source).unwrap();
        assert!(patch_desktop(&js).unwrap());
        assert_eq!(fs::read_to_string(&js).unwrap(), body);
        assert_eq!(fs::read_to_string(backup_path(&js)).unwrap(), source);
        assert!(!patch_desktop(&js).unwrap());
    }

    #[test]
    fn restore_finds_both_ide_files_in_a_mac_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path().join("Example.app");
        let app = inst.join("Contents/Resources/app");
        let files = [app.join("out/main.js"), app.join("extensions/antigravity/dist/extension.js")];
        for path in &files {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(backup_path(path), "original").unwrap();
            fs::write(path, "modified").unwrap();
        }
        let restored = unpatch_ide_js(&inst);
        assert_eq!(restored.len(), 2);
        for path in &files {
            assert_eq!(fs::read_to_string(path).unwrap(), "original");
        }
    }

    #[test]
    fn extension_detection_uses_bundle_resources() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path().join("Example.app");
        let js = inst.join("Contents/Resources/app/extensions/antigravity/dist/extension.js");
        fs::create_dir_all(js.parent().unwrap()).unwrap();
        fs::write(&js, "/*[AG_EXT_PATCHED]*/\noriginal();").unwrap();
        assert!(patch_extension_js(&inst).unwrap());
        fs::write(&js, "original();").unwrap();
        assert!(!patch_extension_js(&inst).unwrap());
        assert_eq!(fs::read_to_string(&js).unwrap(), "original();");
    }

    #[test]
    fn patch_ide_keeps_valid_js_brace_structure_and_rejects_broken_matches() {
        let dir = tempfile::tempdir().unwrap();
        let js = dir.path().join("main.js");
        let core = r#"async handleSignIn(t){if(this.s.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),this.y.resetIsTierGCPTos(),this.cfg.isGoogleInternal){try{await this.y.loadCodeAssist(t);const{settings:a,userTier:b}=await this.refreshUserStatus(t),i=mkToken(t);this.f.pushUpdate(i),this.s.send({type:"AUTH_SUCCESS",tokenInfo:t}),this.h.fire({settings:a,userTier:b})}catch(e){log(e);return}}"#;
        let variants = [
            // Shape 1: trailing await inside the async method after the internal `if` block
            format!("class Auth{{{core}await this.externalSignIn(t)}}next(){{return 1}}}}"),
            // Shape 2: `else { ... }` attached directly to the internal `if` block
            format!("class Auth{{{core}else{{await this.externalSignIn(t)}}}}next(){{return 2}}}}"),
        ];
        for (idx, source) in variants.iter().enumerate() {
            let file = dir.path().join(format!("main_{idx}.js"));
            fs::write(&file, source).unwrap();
            patch_ide(dir.path(), &file).unwrap();
            let patched = fs::read_to_string(&file).unwrap();
            assert!(has_marker(&patched));
            assert_eq!(scan_js_delimiters(&patched).unwrap(), Vec::<u8>::new());
            // Verify with real Node.js syntax check when `node` is installed.
            if let Ok(out) = std::process::Command::new("node").arg("--check").arg(&file).output() {
                assert!(out.status.success(), "node --check failed on variant {idx}: {}", String::from_utf8_lossy(&out.stderr));
            }
            assert_eq!(fs::read_to_string(backup_path(&file)).unwrap(), *source);
        }
        // Shape 3: nested block inside catch causes `.*?return}` to stop mid-catch -> MUST be rejected.
        let nested_catch = r#"class Auth{async handleSignIn(t){if(this.s.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),this.y.resetIsTierGCPTos(),this.cfg.isGoogleInternal){try{await this.y.loadCodeAssist(t);const{settings:a,userTier:b}=await this.refreshUserStatus(t),i=mkToken(t);this.f.pushUpdate(i),this.s.send({type:"AUTH_SUCCESS",tokenInfo:t}),this.h.fire({settings:a,userTier:b})}catch(e){if(e.code){return}log(e);return}}}}"#;
        fs::write(&js, nested_catch).unwrap();
        assert!(patch_ide(dir.path(), &js).is_err());
        assert_eq!(fs::read_to_string(&js).unwrap(), nested_catch);
        assert!(!backup_path(&js).exists());
    }

    #[test]
    fn concurrent_patch_and_no_clobber_backup_preserve_pristine_original() {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir().unwrap();

        // 1. Direct no-clobber race at the backup publication step using a barrier.
        let target = dir.path().join("race.js");
        let original = b"const pristine = 'ORIGINAL_JS';\n";
        let modified = b"const modified = 'MODIFIED_JS';\n// UNLOCKED\n";
        fs::write(&target, original).unwrap();
        let bak = backup_path(&target);
        assert!(write_atomic_no_clobber(&bak, original).unwrap());
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for payload in [original.as_slice(), modified.as_slice()] {
            let bak_c = bak.clone();
            let b_c = barrier.clone();
            let bytes = payload.to_vec();
            handles.push(std::thread::spawn(move || {
                b_c.wait();
                write_atomic_no_clobber(&bak_c, &bytes).unwrap()
            }));
        }
        for h in handles {
            assert!(!h.join().unwrap(), "existing backup must never be replaced");
        }
        assert_eq!(fs::read(&bak).unwrap(), original);

        // 2. Concurrent patch_desktop invocations on the same file serialize via PatchLock.
        let desktop_js = dir.path().join("desktop_main.js");
        let orig_desktop = "// [AG_PROXY_HOOK]\nredirect();\n// [/AG_PROXY_HOOK]\nconst e = 'SET_INELIGIBLE';";
        fs::write(&desktop_js, orig_desktop).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let p = desktop_js.clone();
            let b = barrier.clone();
            threads.push(std::thread::spawn(move || {
                b.wait();
                patch_desktop(&p).unwrap()
            }));
        }
        let changed_count: usize = threads.into_iter().map(|h| h.join().unwrap()).filter(|&c| c).count();
        assert_eq!(changed_count, 1, "only one concurrent patcher should rewrite the file");
        assert_eq!(fs::read_to_string(backup_path(&desktop_js)).unwrap(), orig_desktop);
        assert_eq!(fs::read_to_string(&desktop_js).unwrap(), "const e = 'SET_INELIGIBLE';");
    }

    #[test]
    fn extension_patch_checks_marker_position_and_rejects_corrupted_files() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path().join("Antigravity");
        let ext = extension_path(&inst);
        fs::create_dir_all(ext.parent().unwrap()).unwrap();

        let sig = r#"const t=await ns.UserStatus.getUserStatus();if(!t)return[];const n=(0,p2)(t,dz7),{email:e,name:m}=n;return""===e?[]:"#;

        // 1. Mid-file marker inside string literal without signature -> NOT reported as patched.
        let mid_only = r#"const note = "/*[AG_EXT_PATCHED]*/"; console.log(note);"#;
        fs::write(&ext, mid_only).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(patch_extension_js(&inst).unwrap(), false);
        #[cfg(not(target_os = "macos"))]
        assert!(patch_extension_js(&inst).is_err());
        assert_eq!(fs::read_to_string(&ext).unwrap(), mid_only);

        // 2. Mid-file marker inside string literal WITH unpatched signature -> gets patched cleanly
        //    on non-macOS installs, while macOS .app bundles intentionally skip patching extension.js.
        let mid_with_sig = format!(r#"const note = "/*[AG_EXT_PATCHED]*/";function f(){{{sig}[1]}};"#);
        fs::write(&ext, &mid_with_sig).unwrap();
        #[cfg(target_os = "macos")]
        {
            assert_eq!(patch_extension_js(&inst).unwrap(), false);
            assert_eq!(fs::read_to_string(&ext).unwrap(), mid_with_sig);
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(patch_extension_js(&inst).unwrap());
            let patched = fs::read_to_string(&ext).unwrap();
            assert!(patched.starts_with("/*[AG_EXT_PATCHED]*/\n"));
            assert!(has_marker(&patched));
            assert!(patch_extension_js(&inst).unwrap(), "valid patch stays idempotent");
            let _ = fs::remove_file(backup_path(&ext));
        }

        // 3. Supported legacy format (header without trailing // UNLOCKED) stays recognized.
        let legacy = "/*[AG_EXT_PATCHED]*/\npatchedBody();";
        fs::write(&ext, legacy).unwrap();
        assert!(patch_extension_js(&inst).unwrap());
        assert_eq!(fs::read_to_string(&ext).unwrap(), legacy);

        // 4. Corrupted / contradictory files return Err and remain byte-identical.
        for corrupted in [
            "/*[AG_EXT_PATCHED]*/\n   \n",
            &format!("/*[AG_EXT_PATCHED]*/\nfunction f(){{{sig}[1]}}\n// UNLOCKED"),
            "console.log('missing header');\n// UNLOCKED",
        ] {
            fs::write(&ext, corrupted).unwrap();
            assert!(patch_extension_js(&inst).is_err(), "accepted corrupted: {corrupted}");
            assert_eq!(fs::read_to_string(&ext).unwrap(), corrupted);
        }
    }

    #[test]
    fn unusable_backup_prevents_overwriting_main_and_extension_js() {
        let dir = tempfile::tempdir().unwrap();
        let inst = dir.path().join("Antigravity");
        let main_js = resources_dir(&inst).join("app/out/main.js");
        let ext_js = extension_path(&inst);
        fs::create_dir_all(main_js.parent().unwrap()).unwrap();
        fs::create_dir_all(ext_js.parent().unwrap()).unwrap();

        let core = r#"async handleSignIn(t){if(this.s.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),this.y.resetIsTierGCPTos(),this.cfg.isGoogleInternal){try{await this.y.loadCodeAssist(t);const{settings:a,userTier:b}=await this.refreshUserStatus(t),i=mkToken(t);this.f.pushUpdate(i),this.s.send({type:"AUTH_SUCCESS",tokenInfo:t}),this.h.fire({settings:a,userTier:b})}catch(e){log(e);return}}"#;
        let orig_main = format!("class Auth{{{core}await this.externalSignIn(t)}}next(){{return 1}}}}");
        let orig_ext = r#"function f(){const t=await ns.UserStatus.getUserStatus();if(!t)return[];const n=(0,p2)(t,dz7),{email:e,name:m}=n;return""===e?[]:[1]}"#;

        // 1. Directory instead of .ag_backup
        fs::write(&main_js, &orig_main).unwrap();
        fs::create_dir(backup_path(&main_js)).unwrap();
        assert!(patch_ide(&inst, &main_js).is_err());
        assert_eq!(fs::read_to_string(&main_js).unwrap(), orig_main);
        fs::remove_dir(backup_path(&main_js)).unwrap();

        fs::write(&ext_js, orig_ext).unwrap();
        fs::create_dir(backup_path(&ext_js)).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(patch_extension_js(&inst).unwrap(), false);
        #[cfg(not(target_os = "macos"))]
        assert!(patch_extension_js(&inst).is_err());
        assert_eq!(fs::read_to_string(&ext_js).unwrap(), orig_ext);
        fs::remove_dir(backup_path(&ext_js)).unwrap();

        // 2. Empty (0-byte) file instead of .ag_backup
        fs::write(backup_path(&main_js), b"").unwrap();
        assert!(patch_ide(&inst, &main_js).is_err());
        assert_eq!(fs::read_to_string(&main_js).unwrap(), orig_main);
        fs::remove_file(backup_path(&main_js)).unwrap();

        fs::write(backup_path(&ext_js), b"").unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(patch_extension_js(&inst).unwrap(), false);
        #[cfg(not(target_os = "macos"))]
        assert!(patch_extension_js(&inst).is_err());
        assert_eq!(fs::read_to_string(&ext_js).unwrap(), orig_ext);
    }
}

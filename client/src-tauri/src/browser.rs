//! The antidetect browser: Camoufox (open-source Firefox build with engine-level fingerprint spoofing).
//! Unpacked into app data from the installer or a verified download through the profile relay.
//! Each profile gets its own folder; locale, timezone, geolocation and the WebRTC address follow the
//! proxy's exit. The browser talks only to the profile's local relay - no direct fallback.
use crate::downloads::Download;
use crate::geo::{locale_of, Geo};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
#[cfg(any(windows, target_os = "macos", test))]
use std::sync::OnceLock;

pub const VERSION: &str = "159.0-beta.43";
// (file name, sha256) of the release asset for this OS/CPU; sha256 = the `digest` of the GitHub release asset
#[cfg(all(windows, target_arch = "x86_64"))]
const ASSET: (&str, &str) = (
    "camoufox-159.0-beta.43-win.x86_64.zip",
    "e9bba4a1057dec1ecb84c40d860529b67ecd18a70a3ad47ad4055522f3b092b4",
);
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const ASSET: (&str, &str) = (
    "camoufox-159.0-beta.43-mac.arm64.zip",
    "7a9e73d261912566ba29170fdaf9d8d98be6b15e228727b3f72ad7a69ef89bdc",
);
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const ASSET: (&str, &str) = (
    "camoufox-159.0-beta.43-mac.x86_64.zip",
    "388ef3c7c36b53f5ec3fdf1ccc60efd1cea1d8b16656ac1e8025fe421256b695",
);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ASSET: (&str, &str) = (
    "camoufox-159.0-beta.43-lin.arm64.zip",
    "4b57cba5ae88388c2440200daf2257be240cf1eac2c2b3adff1e2ecda1900c16",
);
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const ASSET: (&str, &str) = (
    "camoufox-159.0-beta.43-lin.x86_64.zip",
    "9315ff337b730b697a17298b37575945036a2607b888759e900bc31f7f910cb2",
);
#[cfg(not(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))
)))]
const ASSET: (&str, &str) = ("", ""); // no Camoufox build for this system

fn url() -> String {
    format!("https://github.com/daijro/camoufox/releases/download/v{VERSION}/{}", ASSET.0)
}

pub fn bin_dir(root: &Path) -> PathBuf {
    let version = root.join("browser").join(VERSION);
    if cfg!(target_os = "macos") {
        version.join(std::env::consts::ARCH)
    } else {
        version
    }
}

pub fn exe(root: &Path) -> Option<PathBuf> {
    find_exe(&bin_dir(root))
}

/// The browser executable inside an unpacked archive. Windows: `camoufox.exe`; Linux: `camoufox-bin`
/// (or `camoufox`); macOS: `Camoufox.app/Contents/MacOS/camoufox`. The archive may have a top folder,
/// so look a few levels down (breadth first: the shallowest match wins).
fn find_exe(dir: &Path) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) { &["camoufox.exe"] } else if cfg!(target_os = "macos") { &["camoufox"] } else { &["camoufox-bin", "camoufox"] };
    let mut level = vec![dir.to_path_buf()];
    for _ in 0..5 {
        let mut next = Vec::new();
        for d in &level {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            let entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            if !cfg!(target_os = "macos") || d.ends_with("Contents/MacOS") {
                // names are in priority order
                for n in names {
                    if let Some(p) = entries.iter().find(|p| p.is_file() && p.file_name().is_some_and(|f| f == *n)) {
                        return Some(p.clone());
                    }
                }
            }
            next.extend(entries.into_iter().filter(|p| p.is_dir()));
        }
        level = next;
    }
    None
}

/// Unix: the unpacked browser must be executable (zip modes can be lost); no-op on Windows.
fn make_executable(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(p) {
            let mut perm = m.permissions();
            let mode = perm.mode() | if cfg!(target_os = "macos") { 0o100 } else { 0o755 };
            if mode != perm.mode() {
                perm.set_mode(mode);
                let _ = std::fs::set_permissions(p, perm);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = p;
}

// ---------- fonts. A Windows identity on a Windows host is Camoufox's "native" case (python launcher,
// fingerprints.py `_generate_random_font_subset(native=True)` at the pinned version): the real system fonts
// render and font-hijacker keeps the bundled set inactive. The bundle (~2.1 GB, 1513 faces of all three OSes)
// is still opened at every start, which measured ~7 of the ~8.5 s a launch took (29.11), and its macOS/Linux
// faces stay candidates for glyph fallback. So on Windows it is not unpacked (old installs drop it once), and
// the allowlist is the launcher's native Windows list.

/// Firefox's own emoji font lives in the same folder in a stock Windows build: it stays.
const STOCK_FONT: &str = "TwemojiMozilla.ttf";

#[cfg(any(windows, target_os = "macos", test))]
#[derive(serde::Deserialize)]
struct FontData {
    #[cfg(any(target_os = "macos", test))]
    #[serde(rename = "macosNative")]
    macos_native: Vec<String>,
    #[cfg(any(windows, test))]
    #[serde(rename = "windowsNative")]
    native: Vec<String>,
    #[cfg(any(windows, test))]
    #[serde(rename = "windows11Markers")]
    windows_11: Vec<String>,
}

#[cfg(any(windows, target_os = "macos", test))]
fn font_data() -> &'static FontData {
    static DATA: OnceLock<FontData> = OnceLock::new();
    DATA.get_or_init(|| serde_json::from_str(include_str!("camoufox-fonts.json")).expect("camoufox-fonts.json is valid"))
}

#[cfg(any(target_os = "macos", test))]
pub fn macos_fonts() -> Vec<String> {
    font_data().macos_native.clone()
}

/// The fonts a Windows identity reports: the always-present Windows set, without the Windows 11 families on a
/// Windows 10 host (it cannot render them, and a page can measure the fallback).
#[cfg(any(windows, test))]
pub fn windows_fonts(windows_11: bool) -> Vec<String> {
    let d = font_data();
    d.native.iter().filter(|f| windows_11 || !d.windows_11.contains(f)).cloned().collect()
}

/// Segoe UI Variable ships with every Windows 11 and with no Windows 10 (the launcher's own test).
#[cfg(windows)]
fn host_has_windows_11_fonts() -> bool {
    let windir = std::env::var_os("WINDIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    windir.join("Fonts").join("SegUIVar.ttf").is_file()
}

/// A file of the bundled set: directly in `fonts_dir` (the folder next to the browser executable, not an
/// add-on's own `fonts`), and not Firefox's stock emoji font.
fn is_bundled_font(path: &Path, fonts_dir: &Path) -> bool {
    path.parent() == Some(fonts_dir) && path.file_name().is_some_and(|n| n != STOCK_FONT)
}

fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Windows: removes the bundled set from an installed browser (once; a no-op afterwards). Returns how many
/// files went. Only plain files directly in `<browser>/fonts`, never folders or reparse points / junctions.
pub fn drop_bundled_fonts(exe: &Path) -> usize {
    if !cfg!(windows) {
        return 0;
    }
    let Some(parent) = exe.parent() else { return 0 };
    if std::fs::symlink_metadata(parent).is_err_and(|_| true)
        || std::fs::symlink_metadata(parent).is_ok_and(|m| !m.is_dir() || is_reparse_point(&m))
    {
        return 0;
    }
    let dir = parent.join("fonts");
    let Ok(meta) = std::fs::symlink_metadata(&dir) else { return 0 };
    if !meta.is_dir() || is_reparse_point(&meta) {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&dir) else { return 0 };
    entries
        .flatten()
        .filter(|e| {
            std::fs::symlink_metadata(e.path())
                .is_ok_and(|m| m.is_file() && !is_reparse_point(&m))
                && is_bundled_font(&e.path(), &dir)
        })
        .filter(|e| std::fs::remove_file(e.path()).is_ok())
        .count()
}

/// Unpacks the archive into `dest`. On Windows the bundled font set is skipped (the archive has no symlinks
/// there); elsewhere the zip crate's own extraction keeps macOS bundle symlinks intact.
fn unpack(archive: &Path, dest: &Path) -> anyhow::Result<()> {
    let mut zip = zip::ZipArchive::new(std::fs::File::open(archive)?)?;
    if !cfg!(windows) {
        zip.extract(dest)?;
        return Ok(());
    }
    let exe_dir = (0..zip.len())
        .filter_map(|i| zip.by_index(i).ok().and_then(|e| e.enclosed_name()))
        .find(|p| p.file_name().is_some_and(|n| n == "camoufox.exe"))
        .map(|p| p.parent().map(Path::to_path_buf).unwrap_or_default())
        .ok_or_else(|| anyhow::anyhow!("в архиве нет браузера"))?;
    let fonts_dir = exe_dir.join("fonts");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let Some(rel) = entry.enclosed_name() else { continue }; // absolute or `..` paths never leave dest
        if is_bundled_font(&rel, &fonts_dir) {
            continue;
        }
        let out = dest.join(&rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::io::copy(&mut entry, &mut std::fs::File::create(&out)?)?;
    }
    Ok(())
}

pub(crate) fn bundle_archive_name() -> &'static str {
    if cfg!(target_os = "macos") { "camoufox.zip" } else { ASSET.0 }
}

/// Tauri's resource directory is `Contents/Resources` inside the signed app on macOS.
pub fn bundled(resource_dir: &Path) -> Option<PathBuf> {
    if ASSET.0.is_empty() {
        return None;
    }
    Some(resource_dir.join("browser-bundle").join(bundle_archive_name())).filter(|p| p.is_file())
}

/// Once the browser is installed, the full installer's archive (~425 MB in the install folder) is only in the way:
/// removed, best effort. Only the exact file `bundled` names and only a regular file (never a link); never on macOS,
/// where it is sealed into the signed app. True when it was removed.
pub fn drop_bundled(root: &Path, resource_dir: &Path) -> bool {
    if cfg!(target_os = "macos") || exe(root).is_none() {
        return false;
    }
    let Some(archive) = bundled(resource_dir) else { return false };
    let regular = std::fs::symlink_metadata(&archive).is_ok_and(|m| m.file_type().is_file());
    if !regular || std::fs::remove_file(&archive).is_err() {
        return false;
    }
    // the folder only held the archive: an empty one goes too
    if let Some(dir) = archive.parent() {
        std::fs::remove_dir(dir).ok();
    }
    true
}

/// Unpack `archive` into the version folder (through a temporary folder, so a half-unpacked browser never counts
/// as installed).
async fn unpack_into(root: &Path, archive: &Path, download: &Download<'_>) -> anyhow::Result<PathBuf> {
    let target = bin_dir(root);
    let tmp = target.with_extension("tmp");
    let (archive, tmp2) = (archive.to_path_buf(), tmp.clone());
    download.spawn_blocking(move || -> anyhow::Result<()> {
        if tmp2.exists() {
            std::fs::remove_dir_all(&tmp2)?;
        }
        unpack(&archive, &tmp2)?;
        #[cfg(target_os = "macos")]
        anyhow::ensure!(find_exe(&tmp2).is_some(), "в архиве нет Camoufox.app");
        Ok(())
    })
    .await??;
    if target.exists() {
        std::fs::remove_dir_all(&target)?;
    }
    std::fs::rename(&tmp, &target)?;
    let e = exe(root).ok_or_else(|| anyhow::anyhow!("в архиве нет браузера"))?;
    make_executable(&e);
    Ok(e)
}

async fn archive_digest(path: &Path, download: &Download<'_>) -> anyhow::Result<String> {
    let path = path.to_path_buf();
    download.spawn_blocking(move || -> anyhow::Result<String> {
        let mut h = Sha256::new();
        std::io::copy(&mut std::fs::File::open(path)?, &mut h)?;
        Ok(hex::encode(h.finalize()))
    }).await?
}

#[cfg(test)]
use crate::downloads::download_extent;

#[cfg(not(target_os = "macos"))]
fn matches_bundle_digest(digest: &str) -> bool {
    // pack_browser.py strips fonts and stores entries uncompressed. Pin that exact
    // output only for its source release. Downloads still require the upstream hash.
    digest == ASSET.1 || (cfg!(all(windows, target_arch = "x86_64"))
        && ASSET.0 == "camoufox-159.0-beta.43-win.x86_64.zip"
        && digest == "dc9ebcd46a2cd6212f14f65740dab56142bacfeb760c53af0efaf19c18f05a37")
}

/// Install from the installer archive (checked against a pinned SHA-256), or download it through
/// the profile's relay (`relay`; without one nothing is downloaded), resumable, then verify and unpack.
pub async fn install(root: &Path, bundle: Option<&Path>, relay: Option<u16>, progress: impl Fn(&str, u64, u64)) -> anyhow::Result<PathBuf> {
    install_from(root, bundle, relay, progress, &url(), ASSET.1).await
}

async fn install_from(
    root: &Path, bundle: Option<&Path>, relay: Option<u16>, progress: impl Fn(&str, u64, u64),
    download_url: &str, sha256: &str,
) -> anyhow::Result<PathBuf> {
    // Both sources use the same unpack directory. A waiter must see the previous install before starting.
    let part = root.join("browser").join("download").join(format!("{}.part", ASSET.0));
    let mut download = Download::lock(&part).await?;
    if let Some(e) = exe(root) {
        make_executable(&e);
        return Ok(e);
    }
    // Slim macOS updates omit the ZIP. A present, sealed DMG resource must still pass verification.
    #[cfg(target_os = "macos")]
    if let Some(archive) = bundle {
        progress("verify", 0, 0);
        anyhow::ensure!(archive_digest(archive, &download).await? == ASSET.1, "Архив браузера повреждён. Переустанови Antidex из DMG.");
        progress("unpack", 0, 0);
        return unpack_into(root, archive, &download).await;
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(archive) = bundle {
        progress("verify", 0, 0);
        if archive_digest(archive, &download).await.is_ok_and(|digest| matches_bundle_digest(&digest)) {
            progress("unpack", 0, 0);
            match unpack_into(root, archive, &download).await {
                Ok(e) => return Ok(e),
                Err(x) => eprintln!("bundled browser did not unpack ({x}); downloading instead"),
            }
        } else {
            eprintln!("bundled browser archive does not match its checksum; downloading instead");
        }
    }
    if ASSET.0.is_empty() {
        anyhow::bail!("для этой системы нет сборки браузера (поддерживаются Windows x64, macOS и Linux на x64 и arm64)");
    }
    let relay = relay.ok_or_else(|| anyhow::anyhow!("Выбери профиль: браузер скачивается через его прокси."))?;
    let digest = crate::downloads::Digest::Sha256(sha256.to_string());
    let verifying = std::sync::atomic::AtomicBool::new(false);
    download.fetch(relay, download_url, &digest, |done, total| {
        progress("download", done, total);
        // the check starts once the last byte is in
        if total > 0 && done == total && !verifying.swap(true, std::sync::atomic::Ordering::Relaxed) {
            progress("verify", 0, 0);
        }
    }).await?;
    progress("unpack", 0, 0);
    let e = unpack_into(root, &part, &download).await?;
    std::fs::remove_file(&part).ok();
    Ok(e)
}

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// The browser's own start page, in the profile folder (written on every start).
pub const START_PAGE: &str = "antidex-start.html";

/// The start page (direction A, screen 09): the places people sign in to, and that the sign-in stays (the profile keeps
/// its cookies). Plain HTML, no scripts, nothing loaded from the network. `country`: the exit's two-letter code, never
/// the address.
/// The services' own marks on the start page (simple-icons, CC0; each mark belongs to its owner and names only that
/// owner's site here). Antigravity is not in the set: its arch, drawn in its colours.
const CLAUDE_MARK: &str = "m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z";
const OPENAI_MARK: &str = "M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z";

pub fn start_page(country: &str) -> String {
    let code: String = country.chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect::<String>().to_ascii_uppercase();
    let place = if code.len() == 2 { format!("Профиль Antidex · {code}") } else { "Профиль Antidex".to_string() };
    format!(r##"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>Antidex</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<style>
:root {{ color-scheme: dark; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-content: center; gap: 28px; background: #1f1e1d; color: #f2eee7;
  font: 15px/1.45 system-ui, "Segoe UI", sans-serif; text-align: center; }}
.place {{ justify-self: center; padding: 5px 12px; border-radius: 999px; background: #2a2926; color: #b3aca2; font-size: 12.5px; }}
h1 {{ margin: 0; font: 600 44px/1.1 Georgia, "Times New Roman", serif; letter-spacing: -.01em; }}
.tiles {{ display: flex; gap: 16px; justify-content: center; flex-wrap: wrap; }}
a.tile {{ width: 132px; height: 112px; display: grid; place-items: center; align-content: center; gap: 10px; border-radius: 18px;
  background: #2a2926; color: #f2eee7; text-decoration: none; box-shadow: inset 0 0 0 1px #3a3834; transition: background .15s; }}
a.tile:hover, a.tile:focus-visible {{ background: #34322e; outline: none; box-shadow: inset 0 0 0 1px #d38a4f; }}
.mark {{ width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; background: #141312; }}
.mark svg {{ width: 26px; height: 26px; }}
.mark.claude {{ background: #d97757; }}
.note {{ color: #b3aca2; font-size: 13px; }}
.note a {{ color: #d38a4f; }}
</style></head>
<body>
<div class="place">{place}</div>
<h1>Antidex</h1>
<nav class="tiles" aria-label="Куда войти">
<a class="tile" href="https://claude.ai/"><span class="mark claude"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="{CLAUDE_MARK}"/></svg></span>Claude</a>
<a class="tile" href="https://antigravity.google/"><span class="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="ag" x1="0" x2="1" y1="0" y2="0"><stop offset="0" stop-color="#4285f4"/><stop offset=".45" stop-color="#34a853"/><stop offset=".7" stop-color="#fbbc04"/><stop offset="1" stop-color="#ea4335"/></linearGradient></defs><path d="M4 20c2.2 0 3.6-2.6 4.8-6.2C10 10.2 10.8 6 12 6s2 4.2 3.2 7.8C16.4 17.4 17.8 20 20 20" fill="none" stroke="url(#ag)" stroke-width="2.8" stroke-linecap="round"/></svg></span>Antigravity</a>
<a class="tile" href="https://chatgpt.com/"><span class="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="{OPENAI_MARK}"/></svg></span>ChatGPT</a>
</nav>
<p class="note">Вход сохраняется в этом профиле — перелогиниваться не нужно.<br><a href="https://browserleaks.com/ip">Проверить IP и отпечаток</a></p>
</body></html>
"##)
}

/// Whether a Camoufox/Firefox window is currently holding this profile directory open (#270).
/// Windows holds an exclusive lock on `parent.lock`; Unix/macOS creates `.parentlock` / `lock` symlink.
pub fn profile_running(profile_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let lock = profile_dir.join("parent.lock");
        if !lock.exists() {
            return false;
        }
        // Firefox opens parent.lock with exclusive sharing (0). Opening it for write with share_mode(0)
        // fails with ERROR_SHARING_VIOLATION (32) while the browser window is alive.
        match std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&lock) {
            Ok(_) => false,
            Err(e) => e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let lock = profile_dir.join(".parentlock");
        if let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(&lock) {
            let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0;
            if !locked {
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN); }
            }
            if locked {
                return true;
            }
        }
        // Fallback: Firefox also places a `lock` symlink pointing to `ip:+pid` while running.
        if let Ok(target) = std::fs::read_link(profile_dir.join("lock")) {
            if let Some(pid) = target
                .to_string_lossy()
                .rsplit_once(":+")
                .and_then(|(_, p)| p.parse::<i32>().ok())
                .filter(|&p| p > 0)
            {
                return unsafe { libc::kill(pid, 0) } == 0;
            }
        }
        false
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = profile_dir;
        false
    }
}

/// Start the browser for a profile. `relay_port` - the profile's local relay, `geo` - its exit.
/// localhost goes through the proxy too, so pages cannot probe local services.
pub fn launch(exe: &Path, profile_dir: &Path, relay_port: u16, geo: &Geo, url: Option<&str>) -> anyhow::Result<std::process::Child> {
    std::fs::create_dir_all(profile_dir)?;
    drop_bundled_fonts(exe); // installs from before 0.14.1 still carry the bundle
    let start = profile_dir.join(START_PAGE);
    std::fs::write(&start, start_page(&geo.country))?;
    let start_url = reqwest::Url::from_file_path(&start).map(|u| u.to_string()).unwrap_or_else(|_| "about:blank".into());
    let mut cmd = profile_command(exe, profile_dir, relay_port, geo, &start_url, None)?;
    if let Some(u) = url.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
        cmd.arg(u);
    }
    Ok(cmd.spawn()?)
}

/// For Cockpit, HTTP only reaches the callback filter. HTTPS uses a separate
/// relay with no local-program exceptions. Neither mode permits direct fallback.
pub(crate) fn profile_command(
    exe: &Path,
    profile_dir: &Path,
    relay_port: u16,
    geo: &Geo,
    start_url: &str,
    callback_filter: Option<u16>,
) -> anyhow::Result<std::process::Command> {
    let (lang, region) = locale_of(&geo.country);
    let accept = if lang == "en" { format!("en-{region}, en") } else { format!("{lang}-{region}, {lang}, en-US, en") };
    let mut prefs = vec![
        ("network.proxy.type", "1".to_string()),
        ("network.proxy.http", js("127.0.0.1")),
        ("network.proxy.http_port", callback_filter.unwrap_or(relay_port).to_string()),
        ("network.proxy.ssl", js("127.0.0.1")),
        ("network.proxy.ssl_port", relay_port.to_string()),
        ("network.proxy.share_proxy_settings", callback_filter.is_none().to_string()),
        ("network.proxy.no_proxies_on", js("")),
        // nothing bypasses the proxy, localhost included
        ("network.proxy.allow_hijacking_localhost", "true".into()),
        ("network.proxy.failover_direct", "false".into()),
        ("network.trr.mode", "5".into()),
        ("network.dns.disablePrefetch", "true".into()),
        ("network.prefetch-next", "false".into()),
        ("media.peerconnection.ice.proxy_only", "true".into()),
        ("media.peerconnection.ice.default_address_only", "true".into()),
        ("media.peerconnection.ice.no_host", "true".into()),
        ("intl.accept_languages", js(&accept)),
        ("app.update.auto", "false".into()),
        ("browser.shell.checkDefaultBrowser", "false".into()),
        ("browser.sessionstore.resume_from_crash", "false".into()),
        ("browser.startup.homepage", js(start_url)),
    ];
    if callback_filter.is_some() {
        prefs.extend([
            ("browser.startup.page", "0".into()),
            ("browser.privatebrowsing.autostart", "true".into()),
            ("browser.cache.disk.enable", "false".into()),
            ("browser.cache.disk.capacity", "0".into()),
            ("signon.rememberSignons", "false".into()),
            ("browser.formfill.enable", "false".into()),
        ]);
    } else {
        // Keep the normal profile's fixed 50 MB cache.
        prefs.extend([
            ("browser.startup.page", "1".into()),
            ("browser.cache.disk.smart_size.enabled", "false".into()),
            ("browser.cache.disk.capacity", "51200".into()),
        ]);
    }
    #[cfg(windows)]
    let windows_11 = host_has_windows_11_fonts();
    // the launcher pins scrollbars to the Windows version the font list presents: Windows 11 fonts with
    // classic scrollbars is a pair no real machine produces
    #[cfg(windows)]
    prefs.push(("ui.useOverlayScrollbars", (if windows_11 { "1" } else { "0" }).into()));
    #[cfg(target_os = "macos")]
    prefs.extend([
        ("gfx.bundled-fonts.activate", "0".into()),
        ("font.name.serif.x-cyrillic", js("Times New Roman")),
        ("font.name.sans-serif.x-cyrillic", js("Arial")),
        ("font.name.monospace.x-cyrillic", js("Menlo")),
    ]);
    let mut userjs = String::from("// written by the client on every launch: proxy and leak protection\n");
    for (k, v) in prefs {
        userjs.push_str(&format!("user_pref(\"{k}\", {v});\n"));
    }
    write_userjs(profile_dir, &userjs)?;

    let mut cfg = serde_json::json!({
        "locale:language": lang,
        "locale:region": region,
        "webrtc:ipv4": geo.ip,
    });
    if !geo.timezone.is_empty() {
        cfg["timezone"] = serde_json::json!(geo.timezone);
    }
    #[cfg(windows)]
    {
        cfg["fonts"] = serde_json::json!(windows_fonts(windows_11));
    }
    #[cfg(target_os = "macos")]
    {
        cfg["fonts"] = serde_json::json!(macos_fonts());
    }
    if let (Some(la), Some(lo)) = (geo.lat, geo.lon) {
        cfg["geolocation:latitude"] = serde_json::json!(la);
        cfg["geolocation:longitude"] = serde_json::json!(lo);
        cfg["geolocation:accuracy"] = serde_json::json!(50);
    }
    let cfg = cfg.to_string();

    let mut cmd = std::process::Command::new(exe);
    if callback_filter.is_some() {
        // Gecko allocates the port atomically and writes WebDriverBiDiServer.json into this profile.
        cmd.args(["-no-remote", "--remote-debugging-port", "0"]);
        cmd.env("NO_PROXY", "").env("no_proxy", "");
    }
    cmd.arg("-profile").arg(profile_dir);
    if callback_filter.is_some() {
        cmd.arg("about:blank");
    }
    if let Some(d) = exe.parent() {
        cmd.current_dir(d);
    }
    #[cfg(not(target_os = "macos"))]
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        cmd.env_remove(k);
    }
    #[cfg(target_os = "macos")]
    {
        crate::apps::proxy_env(&mut cmd, relay_port);
        cmd.env("NO_PROXY", "").env("no_proxy", "");
    }
    // Windows limits one environment value; Camoufox reads CAMOU_CONFIG_1..N and joins them
    let chunk = if cfg!(windows) { 2047 } else { 32767 };
    let bytes: Vec<char> = cfg.chars().collect();
    for (i, part) in bytes.chunks(chunk).enumerate() {
        cmd.env(format!("CAMOU_CONFIG_{}", i + 1), part.iter().collect::<String>());
    }
    Ok(cmd)
}

fn write_userjs(profile_dir: &Path, contents: &str) -> std::io::Result<()> {
    let mut tmp = tempfile::Builder::new().prefix(".userjs-").tempfile_in(profile_dir)?;
    std::io::Write::write_all(&mut tmp, contents.as_bytes())?;
    tmp.as_file().sync_all()?;
    let target = profile_dir.join("user.js");
    let mut pending = tmp.into_temp_path();
    // Concurrent replacements can briefly lock the destination on Windows. Retry only the atomic rename.
    for delay in [1, 4, 16] {
        match pending.persist(&target) {
            Ok(()) => return Ok(()),
            Err(err) if cfg!(windows) && matches!(err.error.raw_os_error(), Some(5 | 32 | 33)) => {
                pending = err.path;
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            Err(err) => return Err(err.error),
        }
    }
    pending.persist(target).map_err(|err| err.error)
}

/// The caller owns a fresh directory, the child and its kill-on-close process tree.
/// Only the pinned BiDi context receives the validated request, never the command line.
pub(crate) fn launch_cockpit_session(
    exe: &Path,
    session_dir: &Path,
    isolated_https_port: u16,
    geo: &Geo,
    callback_filter: u16,
) -> anyhow::Result<(std::process::Child, crate::process::Tied)> {
    drop_bundled_fonts(exe);
    let mut cmd = profile_command(exe, session_dir, isolated_https_port, geo, "about:blank", Some(callback_filter))?;
    Ok(crate::process::spawn_tied(&mut cmd)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_fonts_are_sorted_unique_and_include_cyrillic_families() {
        let fonts = macos_fonts();
        assert!(!fonts.is_empty());
        assert!(fonts.windows(2).all(|pair| pair[0] < pair[1]));
        for family in ["Times New Roman", "Georgia", "Arial", "Menlo"] {
            assert!(fonts.iter().any(|font| font == family), "missing {family}");
        }
    }

    #[test]
    fn preparing_browser_fonts_preserves_existing_profile_data() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(profile.join("storage/default")).unwrap();
        let files = ["cookies.sqlite", "prefs.js", "storage/default/session"];
        for file in files {
            std::fs::write(profile.join(file), file).unwrap();
        }
        let exe = dir.path().join("Camoufox.app/Contents/MacOS/camoufox");
        let _cmd = profile_command(&exe, &profile, 41001, &Geo::default(), "about:blank", None).unwrap();
        for file in files {
            assert_eq!(std::fs::read_to_string(profile.join(file)).unwrap(), file);
        }
        #[cfg(target_os = "macos")]
        {
            let prefs = std::fs::read_to_string(profile.join("user.js")).unwrap();
            assert!(prefs.contains(r#"user_pref("gfx.bundled-fonts.activate", 0);"#));
            for (kind, family) in [("serif", "Times New Roman"), ("sans-serif", "Arial"), ("monospace", "Menlo")] {
                assert!(prefs.contains(&format!(r#"user_pref("font.name.{kind}.x-cyrillic", "{family}");"#)));
            }
            let (_, value) = _cmd.get_envs().find(|(key, _)| *key == "CAMOU_CONFIG_1").unwrap();
            let config: serde_json::Value = serde_json::from_str(value.unwrap().to_str().unwrap()).unwrap();
            assert_eq!(config["fonts"], serde_json::json!(macos_fonts()));
        }
    }

    #[test]
    fn browser_resume_requires_the_expected_complete_range() {
        use reqwest::StatusCode as Status;
        assert_eq!(download_extent(Status::OK, 40, None, Some(100)), Some((0, Some(100))));
        assert_eq!(download_extent(Status::PARTIAL_CONTENT, 40, Some("bytes 40-99/100"), Some(60)), Some((40, Some(100))));
        for range in ["bytes 0-99/100", "bytes 41-99/100", "bytes 40-90/100", "bytes 40-99/*", "bytes 40-100/100"] {
            assert_eq!(download_extent(Status::PARTIAL_CONTENT, 40, Some(range), None), None);
        }
        assert_eq!(download_extent(Status::PARTIAL_CONTENT, 40, Some("bytes 40-99/100"), Some(59)), None);
        assert_eq!(download_extent(Status::SERVICE_UNAVAILABLE, 40, None, Some(0)), None);
    }

    #[test]
    fn parallel_launches_replace_userjs_without_truncating_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("user.js");
        let previous = root.join("previous");
        let prefs = |port| format!("user_pref(\"network.proxy.type\", 1);\nuser_pref(\"network.proxy.ssl_port\", {port});\n");
        write_userjs(root, &prefs(41001)).unwrap();
        // Keep the original file accessible so an in-place rewrite fails the test deterministically.
        std::fs::hard_link(&path, &previous).unwrap();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for port in [41002, 41003] {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    write_userjs(root, &prefs(port)).unwrap();
                });
            }
        });
        assert_eq!(std::fs::read_to_string(previous).unwrap(), prefs(41001));
        let published = std::fs::read_to_string(path).unwrap();
        assert!(published == prefs(41002) || published == prefs(41003));
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 2, "temporary files must be cleaned up");
    }

    #[test]
    fn failed_userjs_replacement_preserves_the_target_and_removes_the_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("user.js");
        std::fs::create_dir(&target).unwrap();
        assert!(write_userjs(dir.path(), "new").is_err());
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("anon-browser-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The executable is found in the layout of each OS's archive, also under a top folder; other files are ignored.
    #[test]
    fn finds_exe_in_unpacked_archive() {
        let rel: &[&str] = if cfg!(windows) {
            &["camoufox.exe"]
        } else if cfg!(target_os = "macos") {
            &["Camoufox.app", "Contents", "MacOS", "camoufox"]
        } else {
            &["camoufox-bin"]
        };
        for top in [None, Some("camoufox-top")] {
            let root = scratch();
            let mut dir = root.clone();
            if let Some(t) = top {
                dir.push(t);
            }
            assert!(find_exe(&root).is_none());
            let mut file = dir.clone();
            file.extend(rel);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(dir.join("readme.txt"), b"x").unwrap();
            std::fs::write(&file, b"x").unwrap();
            assert_eq!(find_exe(&root), Some(file));
            std::fs::remove_dir_all(&root).ok();
        }
    }

    #[cfg(unix)]
    #[test]
    fn unpacked_browser_becomes_executable() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch();
        let f = root.join("camoufox-bin");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        make_executable(&f);
        let expected_mode = if cfg!(target_os = "macos") { 0o744 } else { 0o755 };
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, expected_mode);
        std::fs::remove_dir_all(&root).ok();
    }

    /// The native Windows list: the core families, and the Windows 11 ones only on a Windows 11 host.
    #[test]
    fn windows_font_list_follows_the_host_version() {
        let win11 = windows_fonts(true);
        let win10 = windows_fonts(false);
        assert_eq!(win11.len(), 125);
        for core in ["Arial", "Segoe UI", "Tahoma", "Times New Roman", "Consolas"] {
            assert!(win11.iter().any(|f| f == core) && win10.iter().any(|f| f == core), "{core}");
        }
        assert!(win11.iter().any(|f| f == "Segoe UI Variable"));
        assert!(!win10.iter().any(|f| f == "Segoe UI Variable" || f == "Segoe Fluent Icons"));
        assert_eq!(win10.len(), 125 - font_data().windows_11.len());
        // nothing of macOS or Linux leaks into a Windows identity
        assert!(!win11.iter().any(|f| ["Apple Color Emoji", "PingFang SC", "Helvetica Neue", "DejaVu Sans", "Ubuntu"].contains(&f.as_str())));
    }

    #[test]
    fn bundled_font_is_only_the_set_next_to_the_browser() {
        let fonts = Path::new("top").join("fonts");
        assert!(is_bundled_font(&fonts.join("0__arial.ttf"), &fonts));
        assert!(is_bundled_font(&fonts.join("openadd-C059-Italic.t1"), &fonts));
        assert!(!is_bundled_font(&fonts.join(STOCK_FONT), &fonts));
        assert!(!is_bundled_font(&Path::new("top").join("addons/UBO/css/fonts/fa.woff2"), &fonts));
        assert!(!is_bundled_font(&Path::new("top").join("xul.dll"), &fonts));
    }

    /// An old install loses the bundle but keeps the stock emoji font, sub-folders and add-on fonts.
    #[test]
    fn old_install_drops_the_bundle_once() {
        let root = scratch();
        let exe = root.join("camoufox.exe");
        std::fs::write(&exe, b"x").unwrap();
        for f in ["fonts/0__arial.ttf", "fonts/82__Apple Color Emoji.ttc", "fonts/TwemojiMozilla.ttf", "addons/UBO/css/fonts/fa.woff2"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        }
        std::fs::create_dir_all(root.join("fonts/sub")).unwrap();
        let removed = drop_bundled_fonts(&exe);
        if cfg!(windows) {
            assert_eq!(removed, 2);
            assert!(!root.join("fonts/0__arial.ttf").exists() && !root.join("fonts/82__Apple Color Emoji.ttc").exists());
            assert_eq!(drop_bundled_fonts(&exe), 0); // nothing left to do
        } else {
            assert_eq!(removed, 0);
        }
        assert!(root.join("fonts/TwemojiMozilla.ttf").exists() && root.join("fonts/sub").is_dir());
        assert!(root.join("addons/UBO/css/fonts/fa.woff2").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_start_page_shows_the_places_and_never_the_address() {
        let page = start_page("es");
        assert!(page.contains("Профиль Antidex · ES"));
        for site in ["https://claude.ai/", "https://antigravity.google/", "https://chatgpt.com/"] {
            assert!(page.contains(&format!("href=\"{site}\"")), "{site}");
        }
        assert!(!page.contains("<script"), "no scripts");
        assert!(page.contains("default-src 'none'"), "nothing loaded from the network");
        assert!(page.contains(CLAUDE_MARK) && page.contains(OPENAI_MARK) && page.contains("stroke=\"url(#ag)\""), "the services' own marks, no letters");
        assert!(!page.contains("<span class=\"mark\">C</span>"));
        assert_eq!(start_page("<b>").matches("Профиль Antidex").count(), 1);
        assert!(!start_page("<b>x").contains("<b>"), "the country code is letters only");
    }

    /// A real zip in the Windows archive layout unpacks without the bundle (and with it elsewhere).
    #[test]
    fn unpack_skips_the_bundle_on_windows() {
        use std::io::Write as _;
        let root = scratch();
        let archive = root.join("camoufox.zip");
        {
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (name, body) in [("top/camoufox.exe", "exe"), ("top/xul.dll", "dll"), ("top/fonts/0__arial.ttf", "font"),
                                 ("top/fonts/TwemojiMozilla.ttf", "emoji"), ("top/addons/UBO/css/fonts/fa.woff2", "addon")] {
                zip.start_file(name, opts).unwrap();
                zip.write_all(body.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        let dest = root.join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(std::fs::read_to_string(dest.join("top/camoufox.exe")).unwrap(), "exe");
        assert!(dest.join("top/xul.dll").exists() && dest.join("top/fonts/TwemojiMozilla.ttf").exists());
        assert!(dest.join("top/addons/UBO/css/fonts/fa.woff2").exists());
        assert_eq!(dest.join("top/fonts/0__arial.ttf").exists(), !cfg!(windows));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn windows_bundle_accepts_both_pinned_archives() {
        assert!(matches_bundle_digest(ASSET.1));
        assert!(matches_bundle_digest("dc9ebcd46a2cd6212f14f65740dab56142bacfeb760c53af0efaf19c18f05a37"));
        assert!(!matches_bundle_digest("dc9ebcd46a2cd6212f14f65740dab56142bacfeb760c53af0efaf19c18f05a36"));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    #[ignore = "requires python scripts/pack_browser.py"]
    fn windows_full_installer_works_offline_and_rejects_modified_zip() {
        use std::io::Write as _;
        let archive = bundled(Path::new(env!("CARGO_MANIFEST_DIR"))).expect("run scripts/pack_browser.py first");
        let root = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let data = root.path().join("clean");
        let installed = rt.block_on(install(&data, Some(&archive), None, |_, _, _| {})).unwrap();
        assert_eq!(exe(&data).as_ref(), Some(&installed));

        // A trailing byte changes the digest while leaving the ZIP readable.
        let altered = root.path().join(ASSET.0);
        std::fs::copy(&archive, &altered).unwrap();
        std::fs::OpenOptions::new().append(true).open(&altered).unwrap().write_all(b"!").unwrap();
        let other = root.path().join("other");
        assert!(rt.block_on(install(&other, Some(&altered), None, |stage, _, _| assert_eq!(stage, "verify"))).is_err());
        assert!(exe(&other).is_none());
    }

    fn test_browser_zip(name: &str) -> Vec<u8> {
        use std::io::Write as _;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(b"new").unwrap();
        zip.finish().unwrap().into_inner()
    }

    fn test_browser_name() -> &'static str {
        if cfg!(target_os = "macos") { "Camoufox.app/Contents/MacOS/camoufox" }
        else if cfg!(windows) { "camoufox.exe" } else { "camoufox-bin" }
    }

    #[tokio::test]
    async fn concurrent_browser_installs_share_one_download_and_unpack() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let body = test_browser_zip(test_browser_name());
        let sha = hex::encode(Sha256::digest(&body));
        let (relay, hits) = crate::downloads::tests::fake_relay(&body, false).await;
        let unpacks = AtomicUsize::new(0);
        let install = || install_from(dir.path(), None, Some(relay), |stage, _, _| {
            if stage == "unpack" {
                unpacks.fetch_add(1, Ordering::SeqCst);
            }
        }, "http://files.test/browser.zip", &sha);
        let (a, b) = tokio::join!(install(), install());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(unpacks.load(Ordering::SeqCst), 1);
        let installed = a.unwrap();
        assert_eq!(b.unwrap(), installed);
        assert_eq!(std::fs::read(installed).unwrap(), b"new");
        assert!(!dir.path().join("browser/download").join(format!("{}.part", ASSET.0)).exists());
    }

    #[tokio::test]
    async fn slim_update_installs_current_browser_through_relay() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let name = test_browser_name();
        let previous = root.join("browser/previous");
        let previous = if cfg!(target_os = "macos") { previous.join(std::env::consts::ARCH) } else { previous };
        let old = previous.join(name);
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"old").unwrap();
        assert!(install(root, None, None, |_, _, _| {}).await.is_err());
        assert!(exe(root).is_none());

        let body = test_browser_zip(name);
        let sha = hex::encode(Sha256::digest(&body));
        let (relay, _) = crate::downloads::tests::fake_relay(&body, false).await;
        let url = "http://files.test/browser.zip";
        assert!(install_from(root, None, Some(relay), |_, _, _| {}, url, ASSET.1).await.is_err());
        assert!(exe(root).is_none());
        let installed = install_from(root, None, Some(relay), |_, _, _| {}, url, &sha).await.unwrap();
        assert_eq!(std::fs::read(&installed).unwrap(), b"new");
        assert_eq!(std::fs::read(old).unwrap(), b"old");
        assert_eq!(install(root, None, None, |_, _, _| {}).await.unwrap(), installed);
    }

    /// The archive the full installer brought is checked against the pinned checksum before it is unpacked (a forged
    /// one is refused, and without a profile nothing is downloaded instead); an archive that passes installs offline.
    #[test]
    fn bundled_archive_installs_without_download() {
        use std::io::Write as _;
        let root = scratch();
        let res = root.join("res");
        assert!(bundled(&res).is_none()); // the update installer has no archive
        if ASSET.0.is_empty() {
            return;
        }
        let archive = res.join("browser-bundle").join(bundle_archive_name());
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        {
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            let exe_name = if cfg!(windows) { "camoufox.exe" } else if cfg!(target_os = "macos") { "Camoufox.app/Contents/MacOS/camoufox" } else { "camoufox-bin" };
            zip.start_file(exe_name, opts.unix_permissions(0o751)).unwrap();
            zip.write_all(b"exe").unwrap();
            #[cfg(target_os = "macos")]
            zip.add_symlink("Camoufox.app/Contents/MacOS/helper", "camoufox", opts).unwrap();
            zip.finish().unwrap();
        }
        assert_eq!(bundled(&res).as_deref(), Some(archive.as_path()));
        let data = root.join("data");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let stages = std::sync::Mutex::new(Vec::<String>::new());
        let result = rt.block_on(install(&data, Some(&archive), None, |s, _, _| stages.lock().unwrap().push(s.into())));
        assert!(exe(&data).is_none(), "a forged archive is never unpacked");
        assert_eq!(*stages.lock().unwrap(), ["verify"]);
        let download = rt.block_on(Download::lock(&archive)).unwrap();
        #[cfg(target_os = "macos")]
        let e = {
            use std::os::unix::fs::PermissionsExt;
            assert!(result.unwrap_err().to_string().contains("Архив браузера повреждён"));
            assert!(rt.block_on(install(&data, None, None, |_, _, _| panic!("no installer archive"))).is_err());
            let e = rt.block_on(unpack_into(&data, &archive, &download)).unwrap();
            assert_eq!(std::fs::metadata(&e).unwrap().permissions().mode() & 0o777, 0o751);
            assert_eq!(std::fs::read_link(e.with_file_name("helper")).unwrap(), Path::new("camoufox"));
            e
        };
        #[cfg(not(target_os = "macos"))]
        let e = {
            assert!(result.unwrap_err().to_string().contains("Выбери профиль"), "no download without the relay");
            rt.block_on(unpack_into(&data, &archive, &download)).unwrap()
        };
        assert_eq!(std::fs::read_to_string(&e).unwrap(), "exe");
        assert!(!bin_dir(&data).with_extension("tmp").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    /// The installer's archive goes only once the browser is installed, and only that file (never on macOS, where it
    /// is sealed into the signed app).
    #[test]
    fn the_installers_archive_goes_once_the_browser_is_installed() {
        if ASSET.0.is_empty() {
            return;
        }
        let root = scratch();
        let (data, res) = (root.join("data"), root.join("res"));
        let archive = res.join("browser-bundle").join(bundle_archive_name());
        let other = res.join("browser-bundle").join("other.txt");
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(&archive, b"zip").unwrap();
        std::fs::write(&other, b"x").unwrap();
        assert!(!drop_bundled(&data, &res), "no browser yet: the archive is still needed");
        assert!(archive.is_file());
        let exe_name = if cfg!(windows) { "camoufox.exe" } else if cfg!(target_os = "macos") { "Camoufox.app/Contents/MacOS/camoufox" } else { "camoufox-bin" };
        let installed = bin_dir(&data).join(exe_name);
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&installed, b"exe").unwrap();
        let mac = cfg!(target_os = "macos");
        assert_eq!(drop_bundled(&data, &res), !mac);
        assert_eq!(archive.exists(), mac);
        assert!(other.is_file(), "nothing else in the folder is touched");
        // the archive gone and nothing else in the folder: the empty folder goes too
        std::fs::remove_file(&other).unwrap();
        if !mac {
            std::fs::write(&archive, b"zip").unwrap();
            assert!(drop_bundled(&data, &res));
            assert!(!res.join("browser-bundle").exists());
        }
        assert!(!drop_bundled(&data, &res), "nothing left to remove");
        std::fs::remove_dir_all(&root).ok();
    }

    /// Every supported target has a pinned asset of the pinned version with a sha256.
    #[test]
    fn pinned_asset_matches_version() {
        if ASSET.0.is_empty() {
            return;
        }
        assert!(ASSET.0.contains(VERSION) && ASSET.0.ends_with(".zip"));
        assert!(ASSET.1.len() == 64 && ASSET.1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(url().ends_with(ASSET.0));
    }
}

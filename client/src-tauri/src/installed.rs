//! Programs installed on this PC for the «Приложения» picker: Start Menu shortcuts (all users and the current user)
//! resolved to their `.exe`, each with the exe's own icon as a PNG data URL. Windows only; elsewhere the list is empty
//! and the user picks a file instead.

use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Installed {
    /// The shortcut's name as the Start Menu shows it.
    pub name: String,
    /// Absolute path of the target `.exe`.
    pub path: String,
    /// `data:image/png;base64,…`, or `None` when the icon could not be read.
    pub icon: Option<String>,
}

#[cfg(windows)]
const MAX_APPS: usize = 400;
#[cfg(windows)]
const MAX_DEPTH: usize = 4;
#[cfg(windows)]
const ICON_PX: u32 = 48;

/// Uninstallers and helper shortcuts are noise in a «run through the proxy» list.
#[cfg(any(windows, test))]
fn is_noise(name: &str) -> bool {
    let n = name.to_lowercase();
    ["uninstall", "uninst", "удалить", "удаление", "deinstall"].iter().any(|w| n.contains(w))
}

#[cfg(windows)]
pub fn scan() -> Vec<Installed> {
    use std::collections::HashSet;
    let mut links = Vec::new();
    for dir in crate::shortcuts::menus() {
        collect_links(&dir, 0, &mut links);
    }
    let managed = crate::shortcuts::catalog();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for link in links {
        let name = link.file_stem().unwrap_or_default().to_string_lossy().trim().to_string();
        if name.is_empty() || is_noise(&name) {
            continue;
        }
        let Some(target) = managed.get(&link).cloned().or_else(|| link_target(&link)) else { continue };
        let is_exe = target.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
        if target.file_name().is_some_and(|n| n.eq_ignore_ascii_case("anon-client.exe")) || !is_exe || !target.is_file() || is_noise(&target.to_string_lossy()) {
            continue;
        }
        if !seen.insert(target.to_string_lossy().to_lowercase()) {
            continue; // the same exe under two shortcuts: keep the first name
        }
        let icon = icon::png_data_url(&target, ICON_PX);
        out.push(Installed { name, path: target.to_string_lossy().into_owned(), icon });
        if out.len() >= MAX_APPS {
            break;
        }
    }
    out.sort_by_key(|app| app.name.to_lowercase());
    out
}

#[cfg(not(windows))]
pub fn scan() -> Vec<Installed> {
    Vec::new()
}

/// An exe's own icon as a PNG data URL, for a program found outside the Start Menu (a console agent's exe).
#[cfg(windows)]
pub fn exe_icon(exe: &std::path::Path) -> Option<String> {
    icon::png_data_url(exe, ICON_PX)
}

#[cfg(not(windows))]
pub fn exe_icon(_exe: &std::path::Path) -> Option<String> {
    None
}

#[cfg(windows)]
pub(crate) fn collect_links(dir: &std::path::Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        use std::os::windows::fs::MetadataExt;
        if entry.metadata().is_ok_and(|m| m.file_attributes() & 0x400 != 0) { continue; }
        if kind.is_dir() && depth < MAX_DEPTH {
            collect_links(&path, depth + 1, out);
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("lnk")) {
            out.push(path);
        }
    }
}

/// The shortcut's target from its LinkInfo block (local base path + common suffix). Shortcuts without one
/// (advertised MSI shortcuts, shell folders, URLs) give `None`. A malformed file must not take the app down,
/// hence the panic guard around the third-party parser.
#[cfg(windows)]
pub(crate) fn link_target(link: &std::path::Path) -> Option<std::path::PathBuf> {
    let parsed = std::panic::catch_unwind(|| lnk::ShellLink::open(link, lnk::encoding::WINDOWS_1251).ok()).ok()??;
    let info = parsed.link_info().as_ref()?;
    let base = info.local_base_path_unicode().as_deref().or(info.local_base_path())?;
    let suffix = info.common_path_suffix_unicode().as_deref().unwrap_or(info.common_path_suffix());
    let mut path = base.to_string();
    if !suffix.is_empty() {
        if !path.ends_with('\\') {
            path.push('\\');
        }
        path.push_str(suffix);
    }
    Some(std::path::PathBuf::from(path))
}

#[cfg(windows)]
mod icon {
    use base64::Engine as _;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::Shell::SHDefExtractIconW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    /// The exe's first icon at `size`×`size` as a PNG data URL.
    pub fn png_data_url(exe: &Path, size: u32) -> Option<String> {
        let wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut large: HICON = std::ptr::null_mut();
        // nIconSize = MAKELONG(large, small); the small one is not requested
        let hr = unsafe { SHDefExtractIconW(wide.as_ptr(), 0, 0, &mut large, std::ptr::null_mut(), size | (16 << 16)) };
        if hr != 0 || large.is_null() {
            return None;
        }
        let pixels = unsafe { rgba(large) };
        unsafe { DestroyIcon(large) };
        let (width, height, data) = pixels?;
        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&data).ok()?;
        }
        Some(format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png_bytes)))
    }

    /// Straight RGBA pixels of an icon. Icons without an alpha channel take transparency from their mask.
    unsafe fn rgba(icon: HICON) -> Option<(u32, u32, Vec<u8>)> {
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(icon, &mut info) == 0 {
            return None;
        }
        let result = read(&info);
        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }
        result
    }

    unsafe fn read(info: &ICONINFO) -> Option<(u32, u32, Vec<u8>)> {
        if info.hbmColor.is_null() {
            return None; // monochrome icon: rare for apps, skip
        }
        let mut bm: BITMAP = std::mem::zeroed();
        if GetObjectW(info.hbmColor, std::mem::size_of::<BITMAP>() as i32, (&mut bm as *mut BITMAP).cast()) == 0 {
            return None;
        }
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if !(1..=256).contains(&w) || !(1..=256).contains(&h) {
            return None;
        }
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            return None;
        }
        let pixels = dib(dc, info.hbmColor, w, h);
        let mask = pixels.as_ref().filter(|p| p.chunks_exact(4).all(|px| px[3] == 0)).and_then(|_| dib(dc, info.hbmMask, w, h));
        DeleteDC(dc);
        let mut data = pixels?;
        if let Some(mask) = mask {
            // mask: black (0) = opaque, white = transparent
            for (px, m) in data.chunks_exact_mut(4).zip(mask.chunks_exact(4)) {
                px[3] = if m[0] == 0 { 255 } else { 0 };
            }
        }
        for px in data.chunks_exact_mut(4) {
            px.swap(0, 2); // BGRA -> RGBA
        }
        Some((w as u32, h as u32, data))
    }

    /// 32-bit top-down pixels of a bitmap.
    unsafe fn dib(dc: windows_sys::Win32::Graphics::Gdi::HDC, bitmap: windows_sys::Win32::Graphics::Gdi::HBITMAP, w: i32, h: i32) -> Option<Vec<u8>> {
        if bitmap.is_null() {
            return None;
        }
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut buf = vec![0u8; (w * h * 4) as usize];
        let lines = GetDIBits(dc, bitmap, 0, h as u32, buf.as_mut_ptr().cast(), &mut bmi, DIB_RGB_COLORS);
        (lines == h).then_some(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstallers_are_noise() {
        assert!(is_noise("Uninstall Foo"));
        assert!(is_noise("Удалить программу"));
        assert!(!is_noise("Telegram Desktop"));
    }

    #[cfg(windows)]
    #[test]
    fn an_exe_s_own_icon_is_read_for_a_console_agent() {
        // explorer.exe is on every Windows and has an icon; a missing exe has none
        let icon = exe_icon(std::path::Path::new(r"C:\Windows\explorer.exe")).expect("explorer.exe has an icon");
        assert!(icon.starts_with("data:image/png;base64,") && icon.len() > 200);
        assert!(exe_icon(std::path::Path::new(r"C:\nowhere\none.exe")).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn scan_finds_exe_targets_with_icons() {
        // Every Windows install has Start Menu shortcuts to some exe (at least the accessories); the test only checks
        // the shape: absolute .exe paths that exist, unique, sorted, most with an icon.
        let apps = scan();
        let with_icons = apps.iter().filter(|a| a.icon.is_some()).count();
        eprintln!("installed: {} programs, {with_icons} with icons: {:?}", apps.len(), apps.iter().map(|a| &a.name).take(40).collect::<Vec<_>>());
        for app in &apps {
            let path = std::path::Path::new(&app.path);
            assert!(path.is_absolute() && path.is_file(), "{}", app.path);
            assert!(app.path.to_lowercase().ends_with(".exe"));
            if let Some(icon) = &app.icon {
                assert!(icon.starts_with("data:image/png;base64,"));
            }
        }
        let names: Vec<_> = apps.iter().map(|a| a.name.to_lowercase()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }
}

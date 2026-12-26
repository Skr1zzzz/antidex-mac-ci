//! Shell links are read without Resolve (no search, installer or UI).
use std::path::{Path, PathBuf};
use windows::{core::{GUID, HSTRING, Interface}, Win32::{System::Com::*, UI::Shell::*}};

pub struct Apartment;
impl Apartment {
    pub fn enter() -> crate::R<Self> {
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().map_err(crate::e)? };
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) { unsafe { CoUninitialize() } }
}

fn known(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let result = path.to_string().ok().map(PathBuf::from);
        CoTaskMemFree(Some(path.0.cast()));
        result
    }
}

pub struct Folders {
    pub desktop: PathBuf,
    pub programs: PathBuf,
    pub shared: Vec<PathBuf>,
    pub root: PathBuf,
}

impl Folders {
    pub fn get() -> crate::R<Self> {
        let required = |id| known(id).ok_or("Не удалось найти папку Windows.");
        Ok(Self {
            desktop: required(&FOLDERID_Desktop)?,
            programs: required(&FOLDERID_Programs)?,
            shared: [known(&FOLDERID_PublicDesktop), known(&FOLDERID_CommonPrograms)].into_iter().flatten().collect(),
            root: required(&FOLDERID_LocalAppData)?.join(r"Antidex\shortcut-backups\v1"),
        })
    }

    pub fn writable(&self, path: &Path) -> bool {
        if !path.extension().is_some_and(|s| s.eq_ignore_ascii_case("lnk")) { return false; }
        let Some(parent) = path.parent().and_then(|p| dunce::canonicalize(p).ok()) else { return false };
        let within = |dir: &Path| dunce::canonicalize(dir).is_ok_and(|base| parent.starts_with(base));
        !self.shared.iter().any(|d| within(d))
            && (within(&self.programs) || dunce::canonicalize(&self.desktop).is_ok_and(|d| parent == d))
            && !path.symlink_metadata().is_ok_and(|m| !m.is_file() || m.is_symlink())
    }

    pub fn links(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        crate::installed::collect_links(&self.desktop, usize::MAX, &mut files);
        crate::installed::collect_links(&self.programs, 0, &mut files);
        for dir in &self.shared { crate::installed::collect_links(dir, 0, &mut files); }
        files
    }
}

pub fn menus() -> impl Iterator<Item = PathBuf> {
    [known(&FOLDERID_Programs), known(&FOLDERID_CommonPrograms)].into_iter().flatten()
}

#[derive(Clone, Debug)]
pub struct Link {
    pub target: PathBuf,
    pub args: String,
    pub icon: PathBuf,
    pub index: i32,
}

fn string(buf: &[u16]) -> String {
    String::from_utf16_lossy(buf.split(|c| *c == 0).next().unwrap_or_default())
}

pub fn inspect(path: &Path) -> windows::core::Result<Link> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistFile>()?.Load(&HSTRING::from(path.as_os_str()), STGM_READ)?;
        let mut buf = vec![0u16; 32768];
        link.GetPath(&mut buf, std::ptr::null_mut(), 0)?;
        let target = PathBuf::from(string(&buf));
        buf.fill(0);
        link.GetArguments(&mut buf)?;
        let args = string(&buf);
        buf.fill(0);
        let mut index = 0;
        link.GetIconLocation(&mut buf, &mut index)?;
        let mut icon = PathBuf::from(string(&buf));
        if icon.as_os_str().is_empty() { icon = target.clone(); index = 0; }
        Ok(Link { target, args, icon, index })
    }
}

pub fn write(path: &Path, spec: &Link) -> windows::core::Result<()> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(spec.target.as_os_str()))?;
        link.SetArguments(&HSTRING::from(&spec.args))?;
        if let Some(dir) = spec.target.parent() {
            link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
        }
        link.SetIconLocation(&HSTRING::from(spec.icon.as_os_str()), spec.index)?;
        link.SetDescription(&HSTRING::from("Запуск через Antidex"))?;
        link.cast::<IPersistFile>()?.Save(&HSTRING::from(path.as_os_str()), true)
    }
}

pub fn replace(path: &Path, temp: &Path, backup: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    let path = HSTRING::from(path.as_os_str());
    let temp = HSTRING::from(temp.as_os_str());
    let backup = HSTRING::from(backup.as_os_str());
    let null = std::ptr::null();
    if unsafe { ReplaceFileW(path.as_ptr(), temp.as_ptr(), backup.as_ptr(), 0, null, null) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// Unlike fs::rename on Windows, MoveFileW never replaces a newly appeared link.
pub fn move_noclobber(from: &Path, to: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileW;
    let from = HSTRING::from(from.as_os_str());
    let to = HSTRING::from(to.as_os_str());
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

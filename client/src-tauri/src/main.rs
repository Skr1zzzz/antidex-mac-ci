// no console window behind the app in release builds
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        use anon_client_lib::helper;
        let mut args = std::env::args_os().skip(1);
        let mode = args.next();
        let success = match mode.as_deref().and_then(std::ffi::OsStr::to_str) {
            Some("--helper-service") => Some(helper::run_service().is_ok()),
            Some("--install-helper") => Some(args.next().is_some_and(|src| {
                args.next().is_none()
                    && helper::install_elevated(std::path::Path::new(&src)).is_ok()
            })),
            Some("--uninstall-helper") => Some(helper::uninstall_elevated().is_ok()),
            Some("--cleanup-strict") => Some(helper::cleanup_current_user_strict().is_ok()),
            _ => None,
        };
        if let Some(ok) = success {
            std::process::exit(if ok { 0 } else { 1 });
        }
    }
    anon_client_lib::run()
}

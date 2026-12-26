//! Read-only OS observations. Only allowlisted labels and counts cross the webview boundary.
use crate::server_connection::is_loopback_host;
use std::net::IpAddr;

#[derive(Default)]
struct Network {
    interfaces: Vec<(u32, String, bool)>,
}

/// Preserve the transport scheme. A Windows `https=` key selects the destination protocol,
/// whereas an explicit `https://` in the address requires TLS to the proxy itself.
fn parse_system_proxy(raw: &str, own_ports: &[u16]) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Windows `ProxyServer` may be either `127.0.0.1:7890` or `http=127.0.0.1:7890;https=127.0.0.1:7890;socks=...`.
    let candidate = if raw.split_once('=').is_some_and(|(key, _)| !key.contains("://")) {
        let mut https = None;
        let mut http = None;
        for part in raw.split(';') {
            let Some((scheme, addr)) = part.trim().split_once('=') else { continue };
            let scheme = scheme.trim().to_ascii_lowercase();
            let addr = addr.trim();
            if addr.is_empty() { continue; }
            if scheme == "https" { https = Some(addr); }
            else if scheme == "http" { http = Some(addr); }
        }
        https.or(http)?.to_string()
    } else {
        raw.to_string()
    };
    let with_scheme = if candidate.contains("://") { candidate } else { format!("http://{candidate}") };
    let url = reqwest::Url::parse(&with_scheme).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    if is_loopback_host(host) && own_ports.contains(&port) {
        return None;
    }
    Some(url.to_string())
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil_proxy(output: &str, own_ports: &[u16]) -> Option<String> {
    let value = |key: &str| -> Option<&str> {
        output.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            (k.trim() == key).then_some(v.trim())
        })
    };
    for (enable, host_k, port_k) in [
        ("HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("HTTPEnable", "HTTPProxy", "HTTPPort"),
    ] {
        if value(enable) == Some("1") {
            if let (Some(host), Some(port)) = (value(host_k), value(port_k)) {
                if let Some(url) = parse_system_proxy(&format!("{host}:{port}"), own_ports) {
                    return Some(url);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn os_system_proxy(own_ports: &[u16]) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_SZ};
    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: Win32 registry read on HKCU with null-terminated UTF-16 subkey.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return None;
    }
    struct Guard(HKEY);
    impl Drop for Guard { fn drop(&mut self) { unsafe { RegCloseKey(self.0); } } }
    let _g = Guard(hkey);

    let enable_name = wide("ProxyEnable");
    let mut ty = 0u32;
    let mut enabled = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(hkey, enable_name.as_ptr(), std::ptr::null(), &mut ty, (&mut enabled as *mut u32).cast(), &mut len)
    };
    if rc != 0 || ty != REG_DWORD || enabled == 0 {
        return None;
    }

    let server_name = wide("ProxyServer");
    let mut ty = 0u32;
    let mut bytes = 0u32;
    let rc = unsafe {
        RegQueryValueExW(hkey, server_name.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut bytes)
    };
    if rc != 0 || ty != REG_SZ || bytes == 0 || bytes > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize + 1) / 2];
    let rc = unsafe {
        RegQueryValueExW(hkey, server_name.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr().cast(), &mut bytes)
    };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..end]);
    parse_system_proxy(&raw, own_ports)
}

#[cfg(target_os = "macos")]
fn os_system_proxy(own_ports: &[u16]) -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
        .and_then(|s| parse_scutil_proxy(&s, own_ports))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn os_system_proxy(_own_ports: &[u16]) -> Option<String> {
    None
}

/// Observe configured proxies for diagnostics only. Never probe or select a VPN listener.
pub(crate) fn system_proxy_url() -> Option<String> {
    let own = crate::server_connection::own_ports();
    for var in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = std::env::var(var) {
            if let Some(url) = parse_system_proxy(&val, &own) {
                return Some(url);
            }
        }
    }
    os_system_proxy(&own)
}

// Called only by the diagnostics command on a blocking worker.
fn snapshot() -> (Option<String>, Network) {
    (system_proxy_url(), read_network())
}

pub fn local_proxy(url: &str) -> Option<std::net::SocketAddr> {
    let url = reqwest::Url::parse(url).ok()?;
    let ip = match url.host_str()?.trim_matches(['[', ']']) {
        "localhost" => IpAddr::from([127, 0, 0, 1]),
        host => host.parse::<IpAddr>().ok()?.to_canonical(),
    };
    ip.is_loopback().then_some(std::net::SocketAddr::new(ip, url.port_or_known_default()?))
}

fn identify(owner: &str, tunnels: &[&str]) -> Option<&'static str> {
    let path = owner.to_lowercase().replace('\\', "/");
    let exe = path.rsplit('/').next()?.trim_end_matches(".exe");
    let tunnel = tunnels.join(" ").to_lowercase();
    let mihomo = matches!(exe, "mihomo" | "verge-mihomo" | "clash-meta" | "clash");
    if mihomo && path.contains("/kirill-vpn/") && tunnel.contains("kirillvpn") {
        Some("DVPN (mihomo)")
    } else if matches!(exe, "clash-verge" | "verge-mihomo") || (mihomo && path.contains("/clash verge/")) {
        Some("Clash Verge")
    } else if matches!(exe, "hiddify" | "hiddify-next" | "hiddify-core") || (exe == "sing-box" && path.contains("/hiddify/")) {
        Some("Hiddify")
    } else if exe == "sing-box" {
        Some("sing-box")
    } else if mihomo {
        Some("mihomo / Clash-совместимый прокси")
    } else if matches!(exe, "wireguard" | "wireguard-go") || tunnel.contains("wireguard") {
        Some("WireGuard")
    } else {
        (!tunnels.is_empty()).then_some("Сетевой туннель")
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

    pub(super) fn read_network() -> Network {
        let mut net = Network::default();
        let wide = |s: &[u16]| String::from_utf16_lossy(s.split(|c| *c == 0).next().unwrap_or_default());
        // IP Helper owns the variable-length tables until FreeMibTable.
        unsafe {
            let mut list = std::ptr::null_mut();
            if GetIfTable2(&mut list) == 0 && !list.is_null() {
                for row in std::slice::from_raw_parts((*list).Table.as_ptr(), (*list).NumEntries as usize) {
                    if row.OperStatus != 1 { continue; }
                    let name = format!("{} {}", wide(&row.Alias), wide(&row.Description)).to_lowercase();
                    let tunnel = matches!(row.Type, 23 | 131) || ["wintun", "wireguard", "tunnel", "tap-windows", "kirillvpn", "tun adapter"]
                        .iter().any(|key| name.contains(key));
                    net.interfaces.push((row.InterfaceIndex, name, tunnel));
                }
                FreeMibTable(list.cast());
            }
        }
        net
    }

    pub(super) fn best_route(dest: IpAddr) -> Option<u32> {
        let mut addr = SOCKADDR_INET::default();
        match dest {
            IpAddr::V4(v) => {
                addr.Ipv4.sin_family = AF_INET;
                addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
            }
            IpAddr::V6(v) => {
                addr.Ipv6.sin6_family = AF_INET6;
                addr.Ipv6.sin6_addr.u.Byte = v.octets();
            }
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        let result = unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &addr, 0, &mut row, &mut source) };
        (result == 0).then_some(row.InterfaceIndex)
    }
}
#[cfg(windows)]
use win::read_network;

#[cfg(target_os = "macos")]
fn read_network() -> Network {
    let mut net = Network::default();
    if let Ok(out) = std::process::Command::new("/usr/sbin/scutil").arg("--nwi").output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((name, _)) = line.split_once(" : flags") {
                let name = name.trim();
                net.interfaces.push((0, name.to_owned(), name.starts_with("utun") || name.starts_with("ppp")));
            }
        }
    }
    net
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read_network() -> Network { Network::default() }

#[derive(serde::Serialize)]
pub struct Context {
    system_proxy: bool,
    vpn: Option<&'static str>,
    tunnels: usize,
    gateway_via_tunnel: Option<bool>,
}

#[tauri::command]
pub async fn network_context(app: tauri::State<'_, crate::App>) -> crate::R<Context> {
    let bases = app.account.server.order();
    let mut addresses = Vec::new();
    #[cfg(windows)]
    for base in bases {
        let Ok(url) = reqwest::Url::parse(&base) else { continue };
        let Some(host) = url.host_str() else { continue };
        if let Ok(Ok(found)) = tokio::time::timeout(std::time::Duration::from_secs(2), tokio::net::lookup_host((host, 443))).await {
            addresses.extend(found.map(|s| s.ip()));
        };
    }
    #[cfg(not(windows))]
    let _ = (bases, &mut addresses as &mut Vec<IpAddr>);
    tokio::task::spawn_blocking(move || {
        let (proxy, net) = snapshot();
        let local = proxy.as_deref().and_then(local_proxy);
        let owner = local.and_then(|addr| {
            let pid = *crate::loopback::listener_pids(addr.port()).first()?;
            #[cfg(windows)]
            return crate::connect::sys::exe_path(pid).map(|p| p.to_string_lossy().into_owned());
            #[cfg(target_os = "macos")]
            return std::process::Command::new("/bin/ps").args(["-p", &pid.to_string(), "-o", "comm="]).output().ok()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned());
            #[cfg(not(any(windows, target_os = "macos")))]
            { let _ = pid; None::<String> }
        }).unwrap_or_default();
        let tunnels: Vec<_> = net.interfaces.iter().filter(|i| i.2).map(|i| i.1.as_str()).collect();
        #[cfg(windows)]
        let gateway_via_tunnel = addresses.into_iter().filter_map(win::best_route)
            .filter_map(|idx| net.interfaces.iter().find(|i| i.0 == idx).map(|i| i.2)).reduce(|a, b| a || b);
        #[cfg(not(windows))]
        let gateway_via_tunnel = None;
        Context { system_proxy: proxy.is_some(), vpn: identify(&owner, &tunnels), tunnels: tunnels.len(), gateway_via_tunnel }
    }).await.map_err(crate::e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_needs_corroborating_evidence() {
        assert_eq!(identify(r"C:\Kirill-VPN\mihomo.exe", &["KirillVPN"]), Some("DVPN (mihomo)"));
        for (path, expected) in [
            ("mihomo.exe", "mihomo / Clash-совместимый прокси"), ("verge-mihomo.exe", "Clash Verge"),
            ("Hiddify.exe", "Hiddify"), ("sing-box.exe", "sing-box"), ("WireGuard.exe", "WireGuard")
        ] { assert_eq!(identify(path, &[]), Some(expected)); }
        assert_eq!(identify("mihomo.exe", &["KirillVPN"]), identify("mihomo.exe", &[]));
        assert_eq!(identify("unknown", &["utun3"]), Some("Сетевой туннель"));
        assert_eq!(identify("unknown", &[]), None);
    }
    #[test]
    fn system_proxy_preserves_explicit_tls_and_credentials() {
        let url = "https://u:p=1@proxy.invalid:8443/";
        for raw in [url, "http=127.0.0.1:8080;https=https://u:p=1@proxy.invalid:8443"] {
            assert_eq!(parse_system_proxy(raw, &[]).as_deref(), Some("https://u:p%3D1@proxy.invalid:8443/"));
        }
        assert_eq!(parse_system_proxy("https://127.0.0.1:7890", &[7890]), None);
    }

    #[test]
    fn system_proxy_parser_handles_win_macos_and_skips_own_relays() {
        assert_eq!(parse_system_proxy("127.0.0.1:7890", &[]), Some("http://127.0.0.1:7890/".into()));
        assert_eq!(
            parse_system_proxy("http=127.0.0.1:8080;https=127.0.0.1:7890;socks=127.0.0.1:1080", &[]),
            Some("http://127.0.0.1:7890/".into())
        );
        // Never loop into one of Antidex's own relay ports
        assert_eq!(parse_system_proxy("http://127.0.0.1:7890", &[7890]), None);
        assert_eq!(parse_system_proxy("socks5://127.0.0.1:1080", &[]), None);
        let scutil = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7891\n  HTTPSProxy : 127.0.0.1\n}\n";
        assert_eq!(parse_scutil_proxy(scutil, &[]), Some("http://127.0.0.1:7891/".into()));
        assert_eq!(parse_scutil_proxy(scutil, &[7891]), Some("http://127.0.0.1:7890/".into()));
    }
}

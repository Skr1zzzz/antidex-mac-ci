//! Exit address and geo through a profile's relay (so the check takes exactly the browser's path).
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Geo {
    #[serde(serialize_with = "serialize_exit_ip")]
    pub ip: String,
    pub country: String,
    pub city: String,
    pub timezone: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

// The WebView checks for a non-empty exit and resyncs the route when it changes.
// A per-process secret keeps the tag stable during this run without exposing a
// reusable hash of the small IPv4 address space. Never write these tags to disk.
pub(crate) fn masked_ip(ip: &str) -> String {
    static SALT: std::sync::LazyLock<uuid::Uuid> = std::sync::LazyLock::new(uuid::Uuid::new_v4);
    if ip.is_empty() || ip.strip_prefix("exit-").is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())) {
        return ip.to_owned();
    }
    let tag = Sha256::new().chain_update(SALT.as_bytes()).chain_update(ip.as_bytes()).finalize();
    format!("exit-{}", hex::encode(&tag[..16]))
}

/// Keep the raw IP in Rust for exit comparisons and the browser. This also covers
/// nested command results whose caller serializes the Geo directly.
pub(crate) fn serialize_exit_ip<S: Serializer>(ip: &str, serializer: S) -> Result<S::Ok, S::Error> {
    if crate::is_admin() {
        serializer.serialize_str(ip)
    } else {
        serializer.serialize_str(&masked_ip(ip))
    }
}

#[cfg(test)]
impl Geo {
    pub fn masked(&self) -> Self {
        Self { ip: masked_ip(&self.ip), ..self.clone() }
    }
}

pub const EXIT_TIMEOUT: Duration = Duration::from_secs(22);

fn client(via: Option<&str>, probe: Option<uuid::Uuid>) -> reqwest::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder().timeout(EXIT_TIMEOUT).user_agent("Mozilla/5.0")
        .https_only(true).redirect(reqwest::redirect::Policy::none());
    b = match via {
        Some(p) => {
            let mut proxy = reqwest::Proxy::all(p)?;
            if let Some(id) = probe {
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert("x-antidex-check", id.to_string().parse().unwrap());
                proxy = proxy.headers(headers);
            }
            b.proxy(proxy)
        }
        None => b.no_proxy(),
    };
    b.build()
}

pub async fn lookup(via: Option<&str>) -> anyhow::Result<Geo> {
    fetch(client(via, None)?).await
}

// Correlate only this local CONNECT with its gateway result. Other browser traffic
// on the same relay must not overwrite the reason for a failed exit check.
type Checks = std::collections::HashMap<uuid::Uuid, Option<crate::NetworkIssue>>;
static CHECKS: std::sync::LazyLock<std::sync::Mutex<Checks>> = std::sync::LazyLock::new(Default::default);
struct Check(uuid::Uuid);
impl Drop for Check {
    fn drop(&mut self) { CHECKS.lock().unwrap().remove(&self.0); }
}

pub fn gateway_result(id: Option<uuid::Uuid>, issue: Option<crate::NetworkIssue>) {
    if let Some(id) = id {
        if let Some(slot) = CHECKS.lock().unwrap().get_mut(&id) { *slot = issue; }
    }
}

pub async fn checked(port: u16) -> Result<Geo, crate::NetworkIssue> {
    let check = Check(uuid::Uuid::new_v4());
    CHECKS.lock().unwrap().insert(check.0, None);
    let proxy = format!("http://127.0.0.1:{port}");
    let c = client(Some(&proxy), Some(check.0)).map_err(|_| crate::NetworkIssue::ExitUnavailable)?;
    fetch(c).await.map_err(|_| CHECKS.lock().unwrap().get(&check.0).copied().flatten()
        .unwrap_or(crate::NetworkIssue::ExitUnavailable))
}

async fn fetch(c: reqwest::Client) -> anyhow::Result<Geo> {
    let v: serde_json::Value = c.get("https://ipinfo.io/json").send().await?.error_for_status()?.json().await?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let ip = s("ip").parse::<std::net::IpAddr>()?.to_string();
    let loc = s("loc");
    let (lat, lon) = loc.split_once(',').map_or((None, None), |(a, b)| (a.parse().ok(), b.parse().ok()));
    Ok(Geo {
        ip,
        country: s("country"),
        city: s("city"),
        timezone: s("timezone"),
        lat,
        lon,
    })
}

/// country -> (language, region) for the browser locale
pub fn locale_of(country: &str) -> (&'static str, String) {
    let lang = match country {
        "UA" => "uk",
        "RU" | "BY" | "KZ" => "ru",
        "DE" | "AT" => "de",
        "FR" => "fr",
        "PL" => "pl",
        "NL" => "nl",
        "TR" => "tr",
        "ES" => "es",
        "IT" => "it",
        "FI" => "fi",
        "PT" | "BR" => "pt",
        "JP" => "ja",
        _ => "en",
    };
    let region = if country.len() == 2 { country.to_string() } else { "US".into() };
    (lang, region)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_exit_preserves_presence_and_changes_without_exposing_the_address() {
        assert!(Geo::default().masked().ip.is_empty());
        let exit = Geo { ip: "203.0.113.24".into(), country: "DE".into(), ..Geo::default() };
        let masked = exit.masked();
        assert_eq!(masked.country, "DE");
        assert!(!masked.ip.is_empty());
        assert_eq!(masked.ip, exit.masked().ip);
        assert_eq!(masked.ip, masked.masked().ip);
        assert_ne!(masked.ip, masked_ip("2001:db8::1"));
        assert!(!serde_json::to_string(&masked).unwrap().contains(&exit.ip));
        assert_eq!(exit.ip, "203.0.113.24");
        let json = serde_json::json!({ "exit": exit });
        let expected = if crate::is_admin() { &exit.ip } else { &masked.ip };
        assert_eq!(json["exit"]["ip"].as_str(), Some(expected.as_str()));
    }
}

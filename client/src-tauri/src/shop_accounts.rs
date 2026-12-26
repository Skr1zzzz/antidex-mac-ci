//! Partner shop drop parser (GradeMarket, Ahlis Shop, Dobrovski's Market, Socrate Store),
//! CDK detector, and local RFC 6238 TOTP (2FA) generator. No reseller API keys live in the client.
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartnerShop {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub note: &'static str,
}

pub const PARTNER_SHOPS: &[PartnerShop] = &[];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ParsedAccount {
    pub email: String,
    pub password: String,
    pub totp_secret: Option<String>,
    pub totp_code: Option<String>,
    pub totp_remaining: Option<u64>,
    pub mail_url: Option<String>,
    pub source: String,
}

impl Drop for ParsedAccount {
    fn drop(&mut self) {
        self.totp_secret.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ParsedCdk {
    pub code: String,
    pub shop: String,
    pub service: String,
    pub activate_url: String,
    pub instructions: String,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ParsedDrop {
    pub accounts: Vec<ParsedAccount>,
    pub cdk_keys: Vec<ParsedCdk>,
    pub partners: Vec<PartnerShop>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u64,
}

fn is_email(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 5 || s.contains(char::is_whitespace) || s.contains("..") {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !domain.contains('@')
        && domain.contains('.')
        && domain.split('.').all(|lbl| !lbl.is_empty())
}

fn clean_base32(raw: &str) -> Option<Zeroizing<String>> {
    let separator = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '-' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    };
    let chars = raw
        .trim_matches(|c| separator(c) || matches!(c, '`' | '\'' | '"' | '‘' | '’' | '“' | '”' | '«' | '»'))
        .chars()
        .filter(|&c| !separator(c))
        .map(|c| c.to_ascii_uppercase());
    let mut cleaned = Zeroizing::new(String::with_capacity(raw.len()));
    cleaned.extend(chars);
    if cleaned.len() < 16 {
        return None;
    }
    let trimmed = cleaned.trim_end_matches('=');
    if trimmed.is_empty()
        || trimmed.contains('=')
        || !trimmed.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
    {
        return None;
    }
    if cleaned.len() != trimmed.len() && cleaned.len() % 8 != 0 {
        return None;
    }
    if !matches!(trimmed.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return None;
    }
    // Require at least 80-bit (10-byte) key material once decoded.
    if (trimmed.len() * 5) / 8 < 10 {
        return None;
    }
    Some(cleaned)
}

fn base32_decode(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let cleaned = clean_base32(input)?;
    let mut out = Zeroizing::new(Vec::with_capacity(cleaned.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for b in cleaned.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => {
                buffer.zeroize();
                bits.zeroize();
                return None;
            }
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    buffer.zeroize();
    bits.zeroize();
    (out.len() >= 10).then_some(out)
}

/// Pure-Rust SHA-1 (RFC 3174) for RFC 6238 TOTP without extra crates.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let padded_len = ((data.len() + 9 + 63) / 64) * 64;
    let mut msg = Zeroizing::new(Vec::with_capacity(padded_len));
    msg.extend_from_slice(data);
    msg.push(0x80);
    msg.resize(padded_len - 8, 0);
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        a.zeroize();
        b.zeroize();
        c.zeroize();
        d.zeroize();
        e.zeroize();
        w.zeroize();
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    h.zeroize();
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut hashed = sha1(key);
        k[..20].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner.extend_from_slice(&ipad[..]);
    inner.extend_from_slice(msg);
    let mut inner_hash = sha1(&inner);
    let mut outer = Zeroizing::new(Vec::with_capacity(64 + 20));
    outer.extend_from_slice(&opad[..]);
    outer.extend_from_slice(&inner_hash);
    let result = sha1(&outer);
    inner_hash.zeroize();
    result
}

pub fn totp_at(secret: &str, unix_secs: u64) -> Option<(String, u64)> {
    let key = base32_decode(secret)?;
    let counter = unix_secs / 30;
    let remaining = 30 - (unix_secs % 30);
    let mut hash = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let mut binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let code = format!("{:06}", binary % 1_000_000);
    binary.zeroize();
    hash.zeroize();
    Some((code, remaining))
}

pub fn totp_now(secret: &str) -> Option<(String, u64)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    totp_at(secret, now)
}

fn push_account(
    out: &mut Vec<ParsedAccount>,
    email: String,
    password: String,
    totp_secret: Option<Zeroizing<String>>,
    mail_url: Option<String>,
    source: &str,
) {
    let email = email.trim().to_string();
    let password = password.trim().to_string();
    if !is_email(&email) || password.is_empty() {
        return;
    }
    let mail_url = mail_url
        .map(|u| u.trim().to_string())
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
    if let Some(existing) = out.iter_mut().find(|a| a.email.eq_ignore_ascii_case(&email)) {
        if existing.password == password {
            if existing.totp_secret.is_none() {
                if let Some(mut sec) = totp_secret {
                    if let Some((c, r)) = totp_now(&sec) {
                        existing.totp_code = Some(c);
                        existing.totp_remaining = Some(r);
                    }
                    existing.totp_secret = Some(std::mem::take(&mut *sec));
                }
            }
            if existing.mail_url.is_none() && mail_url.is_some() {
                existing.mail_url = mail_url;
            }
        }
        return;
    }
    let (totp_code, totp_remaining) = match totp_secret.as_ref().and_then(|s| totp_now(s)) {
        Some((c, r)) => (Some(c), Some(r)),
        None => (None, None),
    };
    out.push(ParsedAccount {
        email,
        password,
        totp_secret: totp_secret.map(|mut s| std::mem::take(&mut *s)),
        totp_code,
        totp_remaining,
        mail_url,
        source: source.to_string(),
    });
}

fn after_label<'a>(line: &'a str, labels: &[&str]) -> Option<&'a str> {
    // Labels contain no internal colons. Bound the work per separator, and slice
    // the value in the original string even when lowercasing changes byte lengths.
    let width = labels.iter().map(|s| s.trim_end_matches(':').chars().count()).max()?;
    let mut start = 0;
    for (colon_idx, _) in line.match_indices(':') {
        let head = &line[start..colon_idx];
        start = colon_idx + 1;
        let Some((offset, _)) = head.char_indices().rev().take(width).last() else { continue };
        let suffix = head[offset..].to_lowercase();
        if labels.iter().any(|label| suffix.ends_with(label.trim_end_matches(':'))) {
            return Some(line[start..].trim());
        }
    }
    None
}

struct CdkRule {
    prefix: &'static str,
    valid_suffix: fn(&str, bool) -> bool,
    shop: &'static str,
    service: &'static str,
    activate_url: &'static str,
    steps: &'static [&'static str],
}

const CDK_RULES: &[CdkRule] = &[
    CdkRule {
        prefix: "GEM-",
        valid_suffix: |suffix, labelled| {
            // Short numeric GEM codes are ambiguous without an explicit CDK label.
            if labelled && suffix.len() == 5 && suffix.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
            let mut groups = suffix.split('-');
            suffix.len() >= 14
                && groups.clone().count() >= 4
                && groups.all(|g| g.len() >= 2 && g.bytes().all(|b| b.is_ascii_alphanumeric()))
        },
        shop: "Ahlis Shop",
        service: "Gemini Pro",
        activate_url: "https://aizugo.com",
        steps: &[
            "Включи Authenticator (32-символьный ключ) в Google",
            "Закрой платёжный профиль pay.google.com",
            "Выйди из семьи",
            "Введи ключ на aizugo.com",
        ],
    },
    CdkRule {
        prefix: "CK-",
        valid_suffix: |suffix, _| suffix.len() >= 5 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()),
        shop: "WeSub",
        service: "Подписка ИИ",
        activate_url: "https://go.wesub.cc/",
        steps: &[
            "Вставь код в поле «卡密» на go.wesub.cc",
            "Проверь код",
            "Во вкладке «任务» укажи свой Gmail",
            "Дождись подключения подписки (3–8 минут)",
        ],
    },
];

impl CdkRule {
    fn parse(&self, code: String) -> ParsedCdk {
        // The text fallback and the interactive checklist share the same instructions.
        let instructions = self.steps.iter().enumerate()
            .map(|(i, step)| format!("{}) {step}", i + 1))
            .collect::<Vec<_>>().join(" ");
        ParsedCdk {
            code,
            shop: self.shop.into(),
            service: self.service.into(),
            activate_url: self.activate_url.into(),
            instructions,
            steps: self.steps.iter().map(|s| (*s).into()).collect(),
        }
    }
}

fn extract_cdks(lines: &[&str]) -> Vec<ParsedCdk> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let separator = |c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | '«' | '»' | '`')
    };
    for line in lines {
        let mut pending_label = false;
        for token in line.split(separator).filter(|s| !s.is_empty()) {
            if token.eq_ignore_ascii_case("CDK:") {
                pending_label = true;
                continue;
            }
            let token = Zeroizing::new(token.trim_matches(['.', '!', '?', ':']).to_ascii_uppercase());
            let adjacent = token.strip_prefix("CDK:");
            let labelled = pending_label || adjacent.is_some();
            pending_label = false;
            let code = adjacent.unwrap_or(&token);
            let Some(rule) = CDK_RULES.iter().find(|rule| {
                code.strip_prefix(rule.prefix).is_some_and(|suffix| (rule.valid_suffix)(suffix, labelled))
            }) else {
                continue;
            };
            if seen.insert(code.to_owned()) {
                out.push(rule.parse(code.to_owned()));
            }
        }
    }
    out
}

fn is_url(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("http://") || t.starts_with("https://")
}

fn is_block_header(line: &str) -> bool {
    line.starts_with('#') && line.len() > 1 && line[1..].chars().all(|c| c.is_ascii_digit())
}

fn is_any_label(line: &str) -> bool {
    after_label(
        line,
        &[
            "почта:", "email:", "логин:", "пароль:", "password:", "pass:",
            "ключ 2fa:", "код 2fa:", "2fa:", "totp:", "secret:",
        ],
    )
    .is_some()
}

struct DelimitedAccount<'a> {
    email: &'a str,
    password: &'a str,
    secret: Option<Zeroizing<String>>,
    mail_url: Option<&'a str>,
    source: &'static str,
    consumed_next: bool,
}

fn is_cdk_candidate(raw: &str) -> bool {
    !extract_cdks(&[raw]).is_empty()
}

fn clean_totp_candidate(raw: &str) -> Option<Zeroizing<String>> {
    if is_cdk_candidate(raw) {
        return None;
    }
    clean_base32(raw)
}

fn standalone_secret(line: &str) -> Option<Zeroizing<String>> {
    let key = clean_totp_candidate(line)?;
    let trimmed = line.trim().trim_matches(|c| matches!(c, '`' | '\'' | '"'));
    let groups: Vec<&str> = trimmed.split_whitespace().collect();
    if groups.len() > 1 {
        let lengths: Vec<usize> = groups
            .iter()
            .map(|group| {
                group
                    .trim_matches(|c| matches!(c, '`' | '\'' | '"'))
                    .split('-')
                    .map(str::len)
                    .sum()
            })
            .collect();
        let groups_are_base32 = groups.iter().all(|group| {
            let group = group.trim_matches(|c| matches!(c, '`' | '\'' | '"'));
            !group.is_empty()
                && group.split('-').all(|part| !part.is_empty())
                && group.bytes().all(|byte| {
                    byte.is_ascii_alphabetic() || (b'2'..=b'7').contains(&byte) || byte == b'-'
                })
        });
        let standard_groups = groups.iter().all(|group| group.len() == 4);
        let has_digit = key.bytes().any(|b| matches!(b, b'2'..=b'7'));
        if !groups_are_base32
            || lengths.windows(2).any(|pair| pair[0] != pair[1])
            || (!standard_groups && !has_digit)
        {
            return None;
        }
    }
    Some(key)
}

/// Parse a delimited record. Only the immediately following line can supply a missing key.
/// Returns `Some(None)` if the line clearly uses delimited syntax around an address/prefix but is malformed
/// (e.g. empty password), so multi-line state is flushed and broken fragments are never leaked.
fn try_parse_delimited<'a>(line: &'a str, next: Option<&str>) -> Option<Option<DelimitedAccount<'a>>> {
    let earliest = [
        ("----", "GradeMarket"),
        ("|", "DobroAI / Socrate"),
        (";", "Socrate Store"),
        (":", "Текст"),
    ]
    .into_iter()
    .filter_map(|(sep, src)| line.find(sep).map(|pos| (pos, sep, src)))
    .min_by_key(|(pos, _, _)| *pos);
    let pipe_spaced = earliest.as_ref().is_some_and(|(pos, sep, _)| {
        *sep == "|"
            && line[..*pos].chars().next_back().is_some_and(char::is_whitespace)
            && line[*pos + 1..].chars().next().is_some_and(char::is_whitespace)
    });
    // Whitespace before an explicit separator is padding. A word before it
    // starts a whitespace-delimited password, which can itself contain pipes.
    let head = earliest.map_or(line, |(pos, ..)| &line[..pos]).trim_end();
    let (prefix, sep_base, after, source) = match head.find(char::is_whitespace) {
        Some(pos) if is_email(&line[..pos]) => (&line[..pos], " ", &line[pos..], "Текст"),
        _ => {
            let (pos, sep, source) = earliest?;
            (&line[..pos], sep, &line[pos + sep.len()..], source)
        }
    };
    let email = prefix.trim();
    if !is_email(email) {
        return email.contains('@').then_some(None);
    }
    if matches!(sep_base, ":" | " ") {
        let rest = after.trim();
        let parts = if sep_base == ":" {
            rest.rsplit_once(':')
        } else {
            rest.split_once(char::is_whitespace)
        };
        let (password, secret) = if let Some((pass, raw)) = parts {
            let raw = raw.trim();
            if sep_base == " " && raw.contains(char::is_whitespace) {
                return Some(None);
            }
            let cdk = is_cdk_candidate(raw);
            let secret = clean_totp_candidate(raw);
            if secret.is_none() && !cdk {
                return Some(None);
            }
            (pass.trim(), secret)
        } else {
            (rest, next.and_then(standalone_secret))
        };
        // Avoid importing an address followed by ordinary prose as a login.
        if password.is_empty() || (secret.is_none() && parts.is_none()) {
            return Some(None);
        }
        return Some(Some(DelimitedAccount {
            email,
            password,
            secret,
            mail_url: None,
            source,
            consumed_next: parts.is_none(),
        }));
    }

    let spaced = sep_base != "|" && prefix.ends_with(' ') && after.starts_with(' ');
    let delim_owned;
    let (delim, rest) = if spaced {
        delim_owned = format!(" {sep_base} ");
        (delim_owned.as_str(), after.strip_prefix(' ').unwrap_or(after))
    } else {
        (sep_base, after)
    };
    let mut fields = rest.split(delim);
    let first = fields.next()?;
    if first.trim().is_empty() {
        return Some(None);
    }
    // Preserve literal pipes up to the first recognized metadata field.
    let mut metadata_start = None;
    let mut secret = None;
    let mut mail_url = None;
    for ((pos, _), field) in rest.match_indices(delim).zip(fields) {
        let value = field.trim();
        if is_url(value) {
            mail_url.get_or_insert(value);
            metadata_start.get_or_insert(pos);
        } else if let Some(key) = clean_totp_candidate(value) {
            secret.get_or_insert(key);
            metadata_start.get_or_insert(pos);
        } else if is_cdk_candidate(value) {
            metadata_start.get_or_insert(pos);
        } else if !value.is_empty() {
            continue;
        } else if !pipe_spaced || rest[pos + delim.len()..].trim().is_empty() {
            metadata_start.get_or_insert(pos);
        }
    }
    let password = match metadata_start {
        Some(pos) if sep_base == "|" => &rest[..pos],
        Some(_) => first,
        None => rest,
    };
    let mut consumed_next = false;
    if sep_base == "|" && metadata_start.is_none() {
        secret = next.and_then(standalone_secret);
        consumed_next = secret.is_some();
    }
    Some(Some(DelimitedAccount {
        email,
        password: password.trim(),
        secret,
        mail_url,
        source,
        consumed_next,
    }))
}

/// Parses account drops from GradeMarket (`----` or Telegram message), Ahlis Shop (`#1..#N`),
/// Dobrovski's Market (`email|pass|2fa`), and partner CDK keys (`GEM-...`, `CK-...`).
pub fn parse_drop(text: &str) -> ParsedDrop {
    let mut accounts = Vec::new();
    let mut cdk_lines = Vec::new();
    let lines: Vec<&str> = text.lines().map(str::trim).collect();

    let mut cur_email: Option<String> = None;
    let mut cur_pass: Option<String> = None;
    let mut cur_secret: Option<Zeroizing<String>> = None;
    let mut is_ahlis = text.contains("Ключ 2FA") || text.contains("Ahlis");

    let flush = |accounts: &mut Vec<ParsedAccount>,
                 email: &mut Option<String>,
                 pass: &mut Option<String>,
                 secret: &mut Option<Zeroizing<String>>,
                 ahlis: bool| {
        if let (Some(e), Some(p)) = (email.take(), pass.take()) {
            push_account(accounts, e, p, secret.take(), None, if ahlis { "Ahlis Shop" } else { "GradeMarket" });
        } else {
            *email = None;
            *pass = None;
            *secret = None;
        }
    };

    let delimited_at = |i: usize| try_parse_delimited(lines[i], lines.get(i + 1).copied());
    let peek_non_blank = |start: usize| -> Option<(usize, &str)> {
        let mut j = start;
        while let Some(&cand) = lines.get(j) {
            if !cand.is_empty() {
                if is_block_header(cand) || is_any_label(cand) || delimited_at(j).is_some() {
                    return None;
                }
                return Some((j, cand));
            }
            j += 1;
        }
        None
    };

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.is_empty() {
            i += 1;
            continue;
        }
        if is_block_header(line) {
            flush(&mut accounts, &mut cur_email, &mut cur_pass, &mut cur_secret, is_ahlis);
            is_ahlis = true;
            i += 1;
            continue;
        }
        if let Some(delim_res) = delimited_at(i) {
            flush(&mut accounts, &mut cur_email, &mut cur_pass, &mut cur_secret, is_ahlis);
            if let Some(record) = delim_res {
                if record.consumed_next {
                    i += 1;
                }
                push_account(
                    &mut accounts,
                    record.email.into(),
                    record.password.into(),
                    record.secret,
                    record.mail_url.map(str::to_owned),
                    record.source,
                );
            }
            i += 1;
            continue;
        }
        // Consume a labelled field even if validation fails. Its value is never a CDK candidate.
        let mut field = |val: &str| {
            if !val.is_empty() {
                return Some(val.to_string());
            }
            let (j, next) = peek_non_blank(i + 1)?;
            i = j;
            Some(next.to_string())
        };
        if let Some(val) = after_label(line, &["почта:", "email:", "логин:"]) {
            flush(&mut accounts, &mut cur_email, &mut cur_pass, &mut cur_secret, is_ahlis);
            cur_email = field(val).filter(|s| is_email(s));
        } else if let Some(val) = after_label(line, &["пароль:", "password:", "pass:"]) {
            cur_pass = field(val);
        } else if let Some(val) = after_label(line, &["ключ 2fa:", "2fa:", "totp:", "secret:"]) {
            // Skip "Код 2FA: 123456" (6-digit live code, not the Base32 secret).
            let value = field(val).map(Zeroizing::new);
            if !Zeroizing::new(line.to_lowercase()).contains("код 2fa") {
                if let Some(secret) = value.as_ref().and_then(|s| clean_base32(s)) {
                    cur_secret = Some(secret);
                }
            }
        } else {
            cdk_lines.push(line);
        }
        i += 1;
    }
    flush(&mut accounts, &mut cur_email, &mut cur_pass, &mut cur_secret, is_ahlis);

    ParsedDrop {
        accounts,
        cdk_keys: extract_cdks(&cdk_lines),
        partners: PARTNER_SHOPS.to_vec(),
    }
}

#[tauri::command]
pub fn parse_shop_drop(text: String) -> ParsedDrop {
    let text = Zeroizing::new(text);
    parse_drop(&text)
}

#[tauri::command]
pub fn shop_totp_code(secret: String) -> Result<TotpCode, String> {
    let secret = Zeroizing::new(secret);
    let (code, remaining) = totp_now(&secret).ok_or_else(|| "Неверный ключ 2FA (нужен Base32).".to_string())?;
    Ok(TotpCode { code, remaining })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "JBSWY3DPEHPK3PXP";
    const KEY32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    #[test]
    fn base32_strips_wrappers_and_invisible_formatting_but_not_inner_quotes() {
        for mark in ('\u{200B}'..='\u{200F}')
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{FEFF}'])
        {
            let raw = format!("{mark}`abcdefgh{mark}ijklmnop-qrstuvwx yz234567`{mark}");
            assert_eq!(clean_base32(&raw).unwrap().as_str(), KEY32);
        }
        for raw in [format!("'{KEY32}'"), format!("\"{KEY32}\""), format!("“{KEY32}”")] {
            assert_eq!(clean_base32(&raw).unwrap().as_str(), KEY32);
        }
        assert!(clean_base32(&format!("{SECRET}`{SECRET}")).is_none());
    }

    #[test]
    fn uneven_pipe_spacing_keeps_password_pipes_and_separates_the_secret() {
        for (fields, password) in [
            (" | pass|", "pass"),
            ("|pass | ", "pass"),
            (" | pa|ss| ", "pa|ss"),
            ("|pa|ss | ", "pa|ss"),
            ("\t| pa | ss\t|", "pa | ss"),
        ] {
            let drop = parse_drop(&format!("user@example.invalid{fields}`{KEY32}\u{200B}`"));
            assert_eq!(drop.accounts.len(), 1, "{fields}");
            let account = &drop.accounts[0];
            assert_eq!(account.password, password, "{fields}");
            assert_eq!(account.totp_secret.as_deref(), Some(KEY32), "{fields}");
        }
        let drop = parse_drop("user@example.invalid | pa|ss|short");
        assert_eq!(drop.accounts[0].password, "pa|ss|short");
        assert!(drop.accounts[0].totp_secret.is_none());
    }

    #[test]
    fn colon_and_whitespace_records_require_a_valid_third_field() {
        for (fields, password) in [
            (":pass:", "pass"),
            (" pass ", "pass"),
            ("\tpass   ", "pass"),
            (":pa:ss|word:", "pa:ss|word"),
            (" pa|ss ", "pa|ss"),
        ] {
            let drop = parse_drop(&format!("user@example.invalid{fields}{KEY32}"));
            assert_eq!(drop.accounts.len(), 1, "{fields}");
            let account = &drop.accounts[0];
            assert_eq!(account.email, "user@example.invalid");
            assert_eq!(account.password, password);
            assert_eq!(account.totp_secret.as_deref(), Some(KEY32));
        }
        let drop = parse_drop(&format!(
            "a@example.invalid pass short\nb@example.invalid pass extra {KEY32}\n\
             c@example.invalid::{KEY32}\nd@example.invalid:pass:short\n\
             e@example.invalid wrote\n\n{KEY32}"
        ));
        assert!(drop.accounts.is_empty());
    }

    #[test]
    fn standalone_secret_must_immediately_follow_its_record() {
        for sep in ["|", ":", " "] {
            let drop = parse_drop(&format!("user@example.invalid{sep}pa|ss\r\n`{KEY32}`"));
            assert_eq!(drop.accounts.len(), 1, "{sep}");
            assert_eq!(drop.accounts[0].password, "pa|ss");
            assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some(KEY32));
        }
        let drop = parse_drop(&format!(
            "a@example.invalid|pass\n\n{KEY32}\nb@example.invalid|pass\n#2\n{KEY32}\n\
             c@example.invalid|pass\nd@example.invalid|pass\n{KEY32}"
        ));
        assert_eq!(drop.accounts.len(), 4);
        assert!(drop.accounts[..3].iter().all(|a| a.totp_secret.is_none()));
        assert_eq!(drop.accounts[3].totp_secret.as_deref(), Some(KEY32));
    }

    #[test]
    fn a_standalone_activation_code_is_not_a_next_line_secret() {
        let code = "GEM-AAAAA-BBBBB-CCCCC-DDDDD";
        assert!(clean_base32(code).is_some());
        let drop = parse_drop(&format!("user@example.invalid|pass\n{code}"));
        assert!(drop.accounts[0].totp_secret.is_none());
        assert_eq!(drop.cdk_keys.len(), 1);
        assert_eq!(drop.cdk_keys[0].code, code);
    }

    #[test]
    fn inline_cdk_is_not_imported_as_totp() {
        let drop = parse_drop("user@example.org:pass:GEM-AAAAA-BBBBB-CCCCC-DDDDD");
        assert_eq!(drop.accounts.len(), 1);
        assert_eq!(drop.accounts[0].password, "pass");
        assert!(drop.accounts[0].totp_secret.is_none());
    }

    #[test]
    fn ordinary_prose_on_the_next_line_is_not_a_totp_secret() {
        let drop = parse_drop("user@example.org|pass\nPlease change your password");
        assert_eq!(drop.accounts.len(), 1);
        assert_eq!(drop.accounts[0].password, "pass");
        assert!(drop.accounts[0].totp_secret.is_none());
    }

    #[test]
    fn standalone_secret_rejects_uppercase_prose_but_accepts_grouped_base32() {
        let drop = parse_drop("user@example.org|pass\nCHANGE ACCESS SECURE");
        assert!(drop.accounts[0].totp_secret.is_none());
        let drop = parse_drop("user@example.org|pass\nJBSW Y3DP EHPK 3PXP");
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some(SECRET));
        assert!(standalone_secret("ABCD EFGH IJKL MNOP").is_some());
        assert!(standalone_secret("JBSWY3DP EHPK3PXP").is_some());
    }

    #[test]
    fn duplicates_only_fill_a_missing_secret_for_the_same_password() {
        let drop = parse_drop(&format!(
            "user@example.invalid|same\nUSER@example.invalid|other|{SECRET}\n\
             user@EXAMPLE.invalid|same|{KEY32}\nuser@example.invalid|same|{SECRET}"
        ));
        assert_eq!(drop.accounts.len(), 1);
        let account = &drop.accounts[0];
        assert_eq!(account.email, "user@example.invalid");
        assert_eq!(account.password, "same");
        assert_eq!(account.totp_secret.as_deref(), Some(KEY32));
        assert!(account.totp_code.as_ref().is_some_and(|code| code.len() == 6));
        assert!(account.totp_remaining.is_some_and(|r| (1..=30).contains(&r)));
    }

    #[test]
    fn after_label_handles_many_separators_and_keeps_the_first_values_colons() {
        let mut line = ":".repeat(100_000);
        assert_eq!(after_label(&line, &["email:", "пароль:"]), None);
        line.push_str("🔑İ🗝ПАРОЛЬ: 🔒a:b: EMAIL: c");
        assert_eq!(after_label(&line, &["email:", "пароль:"]), Some("🔒a:b: EMAIL: c"));
        assert_eq!(after_label(&line, &["email:"]), Some("c"));
    }

    #[test]
    fn after_label_keeps_original_utf8_boundaries_and_value() {
        for prefix in ["İ", "ẞ", "K", "Ⱥ", "İİİ", "🔑 İẞKȺ "] {
            let line = format!("{prefix}ПаРоЛь:🔒SéCrEtİ ");
            assert_eq!(after_label(&line, &["пароль:"]), Some("🔒SéCrEtİ"));
            assert_eq!(after_label(&format!("{prefix}EMAIL:"), &["email:"]), Some(""));
        }
        assert_eq!(after_label("Key:  Я", &["key:"]), Some("Я"));
        assert_eq!(after_label("İ🗝", &["ключ 2fa:"]), None);
        let drop = parse_drop("İПочта:тест@example.org\nKПароль:🔒А\nȺКлюч 2FA: jbsw-y3dp ehpk-3pxp");
        assert_eq!(drop.accounts[0].password, "🔒А");
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some(SECRET));
    }

    #[test]
    fn separator_belongs_to_the_email_and_metadata_can_follow_the_password() {
        let drop = parse_drop("\
            a@example.org ---- q;w|e ---- note ---- JBSWY3DPEHPK3PXP\n\
            b@example.org | a;b----c|d | https://mail.example.org/?a=x&b=y%7Cz | JBSWY3DPEHPK3PXP\n\
            c@example.org ; x|y;z ; JBSW Y3DP-EHPK 3PXP ; https://mail.example.org/?q=a;b&c=d\n\
            d@example.org|ab|cd\n\
            e@example.org;ab;cd\n\
            f@example.org|pw||extra|JBSWY3DPEHPK3PXP");
        let passwords: Vec<_> = drop.accounts.iter().map(|a| a.password.as_str()).collect();
        assert_eq!(passwords, ["q;w|e", "a;b----c|d", "x|y;z", "ab|cd", "ab;cd", "pw"]);
        for i in [0, 1, 2, 5] {
            assert_eq!(drop.accounts[i].totp_secret.as_deref(), Some(SECRET));
        }
        assert_eq!(drop.accounts[1].mail_url.as_deref(), Some("https://mail.example.org/?a=x&b=y%7Cz"));
        assert_eq!(drop.accounts[2].mail_url.as_deref(), Some("https://mail.example.org/?q=a;b&c=d"));
    }

    #[test]
    fn double_pipe_inside_a_spaced_password_is_preserved() {
        let drop = parse_drop("user@example.org | pa||ss | JBSWY3DPEHPK3PXP");
        assert_eq!(drop.accounts.len(), 1);
        assert_eq!(drop.accounts[0].password, "pa||ss");
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some(SECRET));
    }

    #[test]
    fn malformed_accounts_and_empty_passwords_are_not_imported() {
        let drop = parse_drop("\
            a b@example.org|p\n\
            a@exam ple.org;p\n\
            a@@example.org----p\n\
            a@example..org|p\n\
            @example.org|p\n\
            a@example.org||JBSWY3DPEHPK3PXP\n\
            b@example.org ;  ; https://example.org\n\
            c@example.org--------JBSWY3DPEHPK3PXP\n\
            d@example.org----\n\
            Почта: e@example.org\nПароль:\nКлюч 2FA: JBSWY3DPEHPK3PXP\n\
            #2\nПочта: f@example.org\nПароль:\n#3\n");
        assert!(drop.accounts.is_empty());
    }

    #[test]
    fn telegram_blocks_skip_blanks_and_do_not_borrow_fields() {
        let drop = parse_drop("\
            #1\r\n📧 ПОЧТА:\r\n\r\n a@example.org \r\n🔑 Пароль:\n\np;a|ss\n\
            🗝 Ключ 2FA:\n\n jbsw-y3dp ehpk-3pxp \n🔐 Код 2FA: 123456\n\
            #2\nПочта: lost@example.org\nКлюч 2FA: JBSWY3DPEHPK3PXP\nПароль:\n\
            #3\nПочта: b@example.org\nПароль: p2\nКод 2FA: 123456\n\
            Почта: partial@example.org\nКлюч 2FA: JBSWY3DPEHPK3PXP\n\
            Email: c@example.org\nPassword: p3\n");
        assert_eq!(drop.accounts.len(), 3);
        let a = &drop.accounts[0];
        assert_eq!((&*a.email, &*a.password, &*a.source), ("a@example.org", "p;a|ss", "Ahlis Shop"));
        assert_eq!(a.totp_secret.as_deref(), Some(SECRET));
        for (i, email) in [(1, "b@example.org"), (2, "c@example.org")] {
            let a = &drop.accounts[i];
            assert_eq!(a.email, email);
            assert!(a.totp_secret.is_none() && a.totp_code.is_none() && a.totp_remaining.is_none());
        }
    }

    #[test]
    fn mixed_formats_preserve_order_and_only_merge_matching_credentials() {
        let drop = parse_drop("\
            Почта: A@example.org\nПароль: Same\n\
            b@example.org----x\n\
            a@EXAMPLE.ORG|Same|JBSWY3DPEHPK3PXP|https://mail.example.org/?x=1&y=2\n\
            Email: B@EXAMPLE.ORG\nPassword: Other\nTOTP: JBSWY3DPEHPK3PXP\n\
            c@example.org|Pass:abc;123\n\
            Email: orphan@example.org\nd@example.org|last\nПароль: unrelated\n");
        let emails: Vec<_> = drop.accounts.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(emails, ["A@example.org", "b@example.org", "c@example.org", "d@example.org"]);
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some(SECRET));
        assert_eq!(drop.accounts[0].mail_url.as_deref(), Some("https://mail.example.org/?x=1&y=2"));
        assert_eq!(drop.accounts[1].password, "x");
        assert!(drop.accounts[1].totp_secret.is_none());
        assert_eq!(drop.accounts[2].password, "Pass:abc;123");
    }

    #[test]
    fn credential_fields_never_become_activation_codes() {
        let drop = parse_drop("\
            CK-FIRST\nEmail: a@example.org\nПароль: CK-ABCDE\n\
            Ключ 2FA:\nCK-ABCDEFGHIJKLMN\nКод 2FA: CK-LIVEC\n\
            Email: b@example.org\nPassword:\n\nGEM-AAA-BBB-CCC-DD\n\
            c@example.org ; CK-THIRD ; JBSWY3DPEHPK3PXP\n\
            d@example.org | CK-FOURT\ne@example.org ---- CK-FIFTH\n\
            Email: CK-EMAIL\nPass: CK-LOST1\nSecret:\nCK-LOST2\n\
            Логин:\nCK-LOST3\nCK-FINAL CK-FIRST");
        assert_eq!(drop.accounts.len(), 5);
        assert_eq!(drop.accounts[0].password, "CK-ABCDE");
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some("CKABCDEFGHIJKLMN"));
        assert_eq!(drop.accounts[1].password, "GEM-AAA-BBB-CCC-DD");
        let codes: Vec<_> = drop.cdk_keys.iter().map(|k| k.code.as_str()).collect();
        assert_eq!(codes, ["CK-FIRST", "CK-FINAL"]);
    }

    #[test]
    fn every_email_label_starts_a_fresh_block_even_after_an_invalid_address() {
        for label in ["Email: invalid", "Почта:\ninvalid", "Логин:", "Email:\n\n"] {
            let drop = parse_drop(&format!(
                "Email: first@example.org\nPassword: first\n{label}\nPassword: old\nTOTP: {SECRET}\n\
                 Email: valid@example.org\nEmail: last@example.org\nPassword: last"
            ));
            assert_eq!(drop.accounts.len(), 2, "{label}");
            assert_eq!(drop.accounts[0].email, "first@example.org");
            assert_eq!(drop.accounts[1].email, "last@example.org");
            assert_eq!(drop.accounts[1].password, "last");
            assert!(drop.accounts.iter().all(|a| a.totp_secret.is_none()));
        }
        let drop = parse_drop("Email: invalid\nPassword: old\nEmail: valid@example.org");
        assert!(drop.accounts.is_empty());
    }

    #[test]
    fn cdk_labels_allow_adjacent_codes_without_matching_embedded_text() {
        let drop = parse_drop("\
            CDK:CK-12345 (cdk:gem-12345), CDK: CK-12345 CDK: GEM-67890\n\
            CDK:GEM-AAA-BBB-CCC-DD! cdk:ck-a1b2c CDK:gem-12345\n\
            xCDK:CK-54321 other:CK-00000 CDK:CK-1234 CDK:CK-12345_ CDK:GEM-1234\n\
            https://example.org/CDK:CK-54321 CDK:GEM-12345@example.org GEM-00000\n\
            Password: CDK:CK-99999");
        let codes: Vec<_> = drop.cdk_keys.iter().map(|k| k.code.as_str()).collect();
        assert_eq!(codes, ["CK-12345", "GEM-12345", "GEM-67890", "GEM-AAA-BBB-CCC-DD", "CK-A1B2C"]);
    }

    #[test]
    fn cdk_boundaries_case_punctuation_and_duplicates() {
        let drop = parse_drop("\
            CK-1234 CK-12345, (ck-12345678.) CK-12345678.\n\
            GEM-AAA-BBB-CCC-D (gEm-aaa-bbb-ccc-dd),GEM-AAA-BBB-CCC-DD\n\
            [GEM-1234-5678-abcd-efgh-xyz] CK-12345- CK-123!45 GEM-AAA--BBB-CCCC-DDD\n\
            GEM-AAA-BBB-CCC-💬 GEM-aaaaa-bbbbb-ccccc abcCK-12345");
        let codes: Vec<_> = drop.cdk_keys.iter().map(|k| k.code.as_str()).collect();
        assert_eq!(codes, ["CK-12345", "CK-12345678", "GEM-AAA-BBB-CCC-DD", "GEM-1234-5678-ABCD-EFGH-XYZ"]);
    }

    #[test]
    fn cdk_registry_returns_partner_service_and_ordered_steps_over_ipc() {
        let drop = parse_shop_drop("«gem-aaa-bbb-ccc-dd», `ck-a1b2c`".into());
        let json = serde_json::to_value(drop).unwrap();
        let keys = json["cdk_keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        for (key, code, shop, service, url, markers) in [
            (&keys[0], "GEM-AAA-BBB-CCC-DD", "Ahlis Shop", "Gemini Pro", "https://aizugo.com",
                ["Authenticator", "pay.google.com", "семьи", "aizugo.com"]),
            (&keys[1], "CK-A1B2C", "WeSub", "Подписка ИИ", "https://go.wesub.cc/",
                ["卡密", "Проверь", "任务", "3–8"]),
        ] {
            assert_eq!(key["code"], code);
            assert_eq!(key["shop"], shop);
            assert_eq!(key["service"], service);
            assert_eq!(key["activate_url"], url);
            let steps = key["steps"].as_array().unwrap();
            assert_eq!(steps.len(), markers.len());
            for (step, marker) in steps.iter().zip(markers) {
                let step = step.as_str().unwrap();
                assert!(step.contains(marker));
                assert!(key["instructions"].as_str().unwrap().contains(step));
            }
        }
    }

    #[test]
    fn cdk_registry_requires_whole_tokens_and_preserves_first_seen_order() {
        let drop = parse_drop("\
            CK-1234 CK-12345_ CK-АБВГД user@CK-12345.example https://example.org/CK-12345\n\
            GEM-AAA-BBB-CC-DD GEM-ABCDE-ABCDE-ABCDE GEM-AAA-BBB-CCC-1 GEM-AAA-BBB-CCC-DD-\n\
            OTHER-ABCDE xGEM-AAA-BBB-CCC-DD CK-12-345 GEM-AAA-BBB-CCC-DD@x.test\n\
            [cK-x1234];(gem-aaa-bbb-ccc-dd)! CK-X1234 <CK-12345> GEM-AAA-BBB-CCC-DD");
        let codes: Vec<_> = drop.cdk_keys.iter().map(|k| k.code.as_str()).collect();
        assert_eq!(codes, ["CK-X1234", "GEM-AAA-BBB-CCC-DD", "CK-12345"]);
    }

    #[test]
    fn base32_requires_real_key_material_and_valid_padding() {
        assert_eq!(clean_base32(" jbsw-y3dp\tehpk 3pxp ").unwrap().as_str(), SECRET);
        let padded = "NBSWY3DPEB3W64TMMQ======";
        assert_eq!(
            base32_decode(padded).as_deref().map(Vec::as_slice),
            Some(&b"hello world"[..])
        );
        assert_eq!(totp_at(padded, 60), totp_at("nbswy3dp-eb3w64tm mq", 60));
        for invalid in [
            "", "  -  ", "================", "A===============", "NBSWY3DPEB3W64Q=",
            "JBSWY3DPEHPK3PX", "JBSWY3DPEHPK3PX0", "JBSWY3DPEHPK3PX8",
            "JBSWY3DP=EHPK3PXP", "JBSWY3DPEHPK3PXP!", "JBSWY3DPEHPK3PXPЯ",
            "JBSWY3DPEHPK3PXPA", "NBSWY3DPEB3W64TMMQ==", "NBSWY3DPEB3W64TMMQ=======",
        ] {
            assert!(clean_base32(invalid).is_none());
            assert!(totp_at(invalid, 59).is_none());
            assert!(totp_now(invalid).is_none());
            assert!(shop_totp_code(invalid.into()).is_err());
        }
        let live = shop_totp_code(SECRET.into()).unwrap();
        assert_eq!(live.code.len(), 6);
        assert!(live.code.bytes().all(|c| c.is_ascii_digit()));
        assert!((1..=30).contains(&live.remaining));
    }

    #[test]
    fn rfc6238_totp_sha1_test_vector() {
        // RFC 6238 Appendix B: secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ), T=59 -> 287082
        let (code, rem) = totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287082");
        assert_eq!(rem, 1);
    }

    #[test]
    fn parses_grademarket_ahlis_dobroai_and_cdks() {
        let sample = "\
user1@example.com----pass#1----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
user2@example.com|pass2|GEZDGNBVGY3TQOJQ|https://mail.example.com/inbox/123
user3@googlemail.com|Pass7979|JBSWY3DPEHPK3PXP
perplexity@outlook.com ; PerpPass99

#1
📧 Почта: ahlis1@icloud.com
🔑 Пароль: P@ss!1
🔐 Код 2FA: 123456
🗝 Ключ 2FA:
JBSWY3DPEHPK3PXP

Почта:
grade-caption@icloud.com
Пароль: #h#pass
2FA: JBSWY3DPEHPK3PXP

GEM-AAAAA-BBBBB-CCCCC-DDDDD
CK-DRC8XGFT
";
        let drop = parse_drop(sample);
        let emails: Vec<&str> = drop.accounts.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(emails, [
            "user1@example.com",
            "user2@example.com",
            "user3@googlemail.com",
            "perplexity@outlook.com",
            "ahlis1@icloud.com",
            "grade-caption@icloud.com",
        ]);
        assert_eq!(drop.accounts[0].source, "GradeMarket");
        assert_eq!(drop.accounts[1].mail_url.as_deref(), Some("https://mail.example.com/inbox/123"));
        assert_eq!(drop.accounts[2].source, "DobroAI / Socrate");
        assert_eq!(drop.accounts[3].source, "Socrate Store");
        assert_eq!(drop.accounts[4].source, "Ahlis Shop");
        assert!(drop.accounts[4].totp_code.as_ref().is_some_and(|c| c.len() == 6));
        assert_eq!(drop.cdk_keys.len(), 2);
        assert_eq!(drop.cdk_keys[0].activate_url, "https://aizugo.com");
        assert_eq!(drop.cdk_keys[1].activate_url, "https://go.wesub.cc/");
        assert!(drop.partners.is_empty());
    }

    #[test]
    fn after_label_handles_unicode_byte_length_changes_without_panicking() {
        let drop = parse_drop("İ 📧 Почта: uni@icloud.com\nПароль: p1");
        assert_eq!(drop.accounts.len(), 1);
        assert_eq!(drop.accounts[0].email, "uni@icloud.com");
        assert_eq!(drop.accounts[0].password, "p1");
    }

    #[test]
    fn grouped_lowercase_totp_secret_is_imported_without_matching_plain_prose() {
        let sample = "\
lower1@example.com|Pass#1
jbsw y3dp ehpk 3pxp
lower2@example.com:Pass#2
gezd gnbv gy3t qojq
lower3@example.com Pass#3
jbsw-y3dp ehpk-3pxp
prose@example.com|Pass#4
this line says nothing
";
        let drop = parse_drop(sample);
        assert_eq!(drop.accounts.len(), 4);
        assert_eq!(drop.accounts[0].totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(drop.accounts[0].totp_code.as_ref().is_some_and(|c| c.len() == 6));
        assert_eq!(drop.accounts[1].totp_secret.as_deref(), Some("GEZDGNBVGY3TQOJQ"));
        assert_eq!(drop.accounts[2].totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(drop.accounts[3].totp_secret, None);
    }
}

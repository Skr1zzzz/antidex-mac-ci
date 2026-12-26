//! Byte-level signatures and streaming inspection for Antigravity binaries.
//!
//! ADAPTED FROM: AI Unlocker 2.41.1 `src/patch_binary.rs`.
//! Invariants I1 and I2: both renames are strictly same-length and byte-exact reversible.

use std::fs;
use std::io::Read;
use std::path::Path;

/// The eligibility field rename: `ineligible` (10 bytes) → `inexigible` (10 bytes).
/// Same-length rename keeps the PE/Mach-O layout intact; revert is byte-exact.
///
/// The field appears in the protobuf descriptor (JSON the client receives) and in the
/// matching Go struct tag. After this patch the client no longer reads the field.
pub fn eligibility_field_signatures() -> ([u8; 10], [u8; 10]) {
    let mut from = [0u8; 10];
    let mut to = [0u8; 10];
    from.copy_from_slice(b"ineligible");
    to.copy_from_slice(b"inexigible");
    (from, to)
}

/// The proxy variable rename: `https_proxy` (11 bytes) → `AG_LS_PROXY` (11 bytes).
///
/// **Why:** Antidex already sets AG_LS_PROXY in `apps.rs::relay_proxy_env`. The
/// unpatched Go language server reads `HTTPS_PROXY` (case-insensitive on Windows).
/// Renaming the lower-case literal gives a private channel that takes precedence
/// over the user's system `HTTPS_PROXY`, so Antidex's relay route always wins.
///
/// **Measured (AI Unlocker, 2026-09-07):** patched LS reads `AG_LS_PROXY` first;
/// `HTTPS_PROXY` still works if set. No regression, just priority.
pub fn proxy_var_rename() -> (&'static str, [u8; 11]) {
    ("AG_LS_PROXY", {
        let mut p = [0u8; 11];
        p.copy_from_slice(b"AG_LS_PROXY");
        p
    })
}

/// The original proxy variable name in the binary before patching (`https_proxy`, 11 bytes).
pub fn proxy_var_original() -> [u8; 11] {
    let mut bytes = [0u8; 11];
    bytes.copy_from_slice(b"https_proxy");
    bytes
}

/// Replace all non-overlapping occurrences of `from` with `to` in `data` (same length required).
pub(crate) fn replace_all(data: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    debug_assert_eq!(from.len(), to.len());
    if data.len() < from.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + from.len() <= data.len() {
        if &data[i..i + from.len()] == from {
            data[i..i + to.len()].copy_from_slice(to);
            count += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    count
}

/// Count occurrences of `needle` in `data`.
pub(crate) fn count_occurrences(data: &[u8], needle: &[u8]) -> usize {
    if data.len() < needle.len() {
        return 0;
    }
    (0..=data.len() - needle.len())
        .filter(|&i| &data[i..i + needle.len()] == needle)
        .count()
}

/// Inspect one binary: does it already carry the patched eligibility and proxy literals?
///
/// Streams in 128 KB chunks with overlap so 150 MB+ language servers are checked read-only
/// without loading the whole file into memory.
pub fn inspect(bin_path: &Path) -> Result<(bool, bool), String> {
    let mut file = fs::File::open(bin_path).map_err(|e| e.to_string())?;
    let (_, new_field) = eligibility_field_signatures();
    let (_, new_var) = proxy_var_rename();
    let overlap = new_field.len().max(new_var.len()) - 1;
    let mut buf = vec![0; 128 * 1024];
    let (mut kept, mut has_new_field, mut has_new_var) = (0, false, false);
    while !has_new_field || !has_new_var {
        let n = file.read(&mut buf[kept..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let end = kept + n;
        has_new_field = has_new_field || buf[..end].windows(new_field.len()).any(|s| s == new_field);
        has_new_var = has_new_var || buf[..end].windows(new_var.len()).any(|s| s == new_var);
        kept = end.min(overlap);
        buf.copy_within(end - kept..end, 0);
    }
    Ok((has_new_field, has_new_var))
}

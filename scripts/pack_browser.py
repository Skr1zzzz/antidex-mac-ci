#!/usr/bin/env python3
"""Pack the antidetect browser for the full installer.

    python scripts/pack_browser.py [--target win.x86_64|mac.arm64|mac.x86_64] [--from release.zip]

Checks the Camoufox release sha256 against browser.rs. For Windows, writes browser-bundle/<asset> without the
bundled fonts and compression so NSIS can pack it. On macOS, stages the original ZIP in macos-resources/
for Tauri, preserving the .app contents, fonts, Unix modes and symlinks.
"""
import argparse
import hashlib
import os
import platform
import re
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAURI = ROOT / "client" / "src-tauri"
OUT_DIR = TAURI / "browser-bundle"
MAC_ARCHIVE = TAURI / "macos-resources" / "camoufox.zip"
STOCK_FONT = "TwemojiMozilla.ttf"   # Firefox's own emoji font stays (browser.rs STOCK_FONT)
TARGETS = ("win.x86_64", "mac.arm64", "mac.x86_64")


def pinned(target: str = "win.x86_64") -> tuple[str, str, str]:
    """(version, asset file name, sha256) pinned in browser.rs."""
    src = (TAURI / "src" / "browser.rs").read_text(encoding="utf-8")
    version = re.search(r'pub const VERSION: &str = "([^"]+)"', src).group(1)
    asset = f"camoufox-{version}-{target}.zip"
    m = re.search(rf'"{re.escape(asset)}",\s*"([0-9a-f]{{64}})"', src)
    if not m:
        sys.exit(f"no sha256 for {asset} in browser.rs")
    return version, asset, m.group(1)


def default_target() -> str:
    if sys.platform != "darwin":
        return "win.x86_64"
    arch = os.environ.get("TAURI_ENV_ARCH") or platform.machine()
    if arch in ("arm64", "aarch64"):
        return "mac.arm64"
    if arch == "x86_64":
        return "mac.x86_64"
    sys.exit(f"unsupported macOS target {arch}: build one DMG per architecture")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_bundled_font(name: str) -> bool:
    """A face of the bundled set: a file directly in the top `fonts/` folder, not the stock emoji font."""
    parts = name.split("/")
    return len(parts) == 2 and parts[0] == "fonts" and parts[1] not in ("", STOCK_FONT)


def source_archive(src: Path | None, version: str, asset: str, want: str) -> Path:
    download = OUT_DIR / f"{asset}.download"
    if src is None and not download.is_file():
        url = f"https://github.com/daijro/camoufox/releases/download/v{version}/{asset}"
        print(f"downloading {url}")
        part = download.with_suffix(".part")
        urllib.request.urlretrieve(url, part)
        part.replace(download)
    src = src if src is not None else download
    if not src.is_file():
        sys.exit(f"archive not found: {src}")
    if sha256(src) != want:
        if src == download:
            download.unlink()   # a broken download must not block the next run
        sys.exit(f"{src} does not match the pinned sha256 in browser.rs")
    return src


def pack_windows(src: Path, out: Path, source_sha: str) -> None:
    tmp = out.with_suffix(".tmp")
    kept = dropped = 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zout:
        for info in zin.infolist():
            if is_bundled_font(info.filename):
                dropped += 1
                continue
            zout.writestr(info, zin.read(info), compress_type=zipfile.ZIP_STORED)
            kept += 1
    tmp.replace(out)
    stamp = out.with_name(out.name + ".source-sha256")
    stamp.write_text(f"{source_sha}\n", encoding="ascii")
    print(f"packed {out} ({out.stat().st_size >> 20} MB, {kept} entries, {dropped} bundled fonts dropped)")


def valid_windows_pack(out: Path, want: str) -> bool:
    stamp = out.with_name(out.name + ".source-sha256")
    if not stamp.is_file() or stamp.read_text(encoding="ascii", errors="ignore").strip() != want:
        return False
    try:
        with zipfile.ZipFile(out) as zf:
            return zf.testzip() is None and bool(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return False


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=TARGETS, help="defaults to the Tauri target on macOS, or Windows x64")
    ap.add_argument("--from", dest="src", type=Path, help="a downloaded release zip instead of downloading")
    a = ap.parse_args()
    target = a.target or default_target()
    version, asset, want = pinned(target)
    mac = target.startswith("mac.")
    out = MAC_ARCHIVE if mac else OUT_DIR / asset
    if out.is_file() and (sha256(out) == want if mac else valid_windows_pack(out, want)):
        print(f"already packed: {out}")
        return
    OUT_DIR.mkdir(exist_ok=True)
    src = source_archive(a.src, version, asset, want)
    if mac:
        tmp = OUT_DIR / f"{asset}.tmp"
        shutil.copyfile(src, tmp)
        tmp.replace(out)
        print(f"staged {out} ({out.stat().st_size >> 20} MB)")
    else:
        pack_windows(src, out, want)
    if a.src is None:
        src.unlink()


if __name__ == "__main__":
    main()

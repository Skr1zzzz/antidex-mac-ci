#!/usr/bin/env python3
"""Package a built macOS bundle into the updater layout.

Reads client/src-tauri/tauri.conf.json for the product name and version, checks the
bundle, writes `dist-mac/antidex-mac-<edition>-<arch>/` with the full DMG (including
Camoufox for first-time installs), a slim re-signed updater archive (`<Product>.app`
at the top level without `browser-bundle`), and `mac-bundle.json`.

Environment (set by the workflow):
    EDITION                 user | admin
    ARCH                    aarch64 | x86_64
    TRIPLE                  aarch64-apple-darwin | x86_64-apple-darwin
    APPLE_SIGNING_IDENTITY  optional, defaults to '-' (ad-hoc)

    python3 scripts/mac_package.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def codesign_cmd(app: Path, signing_identity: str) -> list[str]:
    cmd = ["codesign", "--force", "--deep"]
    if signing_identity != "-":
        cmd.extend(["--timestamp", "--options", "runtime"])
    cmd.extend(["--sign", signing_identity, str(app)])
    return cmd


def package_updater_app(app: Path, archive_out: Path, signing_identity: str = "-") -> None:
    """Copy `app` to a staging directory, strip `browser-bundle`, re-sign, verify, and pack `.app.tar.gz`.

    `browser-bundle/camoufox.zip` is sealed into `Contents/_CodeSignature/CodeResources` by `codesign`.
    Simply excluding it with `tar --exclude` would leave a broken signature (`a sealed resource is missing
    or invalid`), which macOS rejects on Apple Silicon and under Gatekeeper. Staging, stripping, re-signing,
    and re-verifying keeps the original `.app`/DMG untouched while producing a valid slim updater archive.
    """
    tar_env = dict(os.environ, COPYFILE_DISABLE="1")
    with tempfile.TemporaryDirectory(prefix="antidex-mac-stage-") as td:
        stage_root = Path(td)
        staged_app = stage_root / app.name
        shutil.copytree(app, staged_app, symlinks=True)

        bundle_dir = staged_app / "Contents" / "Resources" / "browser-bundle"
        if bundle_dir.exists():
            shutil.rmtree(bundle_dir)

        subprocess.run(codesign_cmd(staged_app, signing_identity), check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(staged_app)], check=True)
        subprocess.run(
            ["tar", "-czf", str(archive_out), "-C", str(stage_root), staged_app.name],
            env=tar_env,
            check=True,
        )


def main() -> int:
    conf = json.loads((ROOT / "client/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    product = conf["productName"]
    version = conf["version"]
    edition = os.environ["EDITION"]
    arch = os.environ["ARCH"]
    triple = os.environ["TRIPLE"]
    if edition not in ("user", "admin"):
        sys.exit(f"unsupported EDITION: {edition!r}")
    if arch not in ("aarch64", "x86_64") or triple != f"{arch}-apple-darwin":
        sys.exit(f"arch/triple mismatch: ARCH={arch!r}, TRIPLE={triple!r}")
    signing_identity = os.environ.get("APPLE_SIGNING_IDENTITY") or "-"
    platform = f"darwin-{arch}"
    stem = f"{product}_{version}_{platform}"

    bundle_dir = ROOT / "client/src-tauri/target" / triple / "release" / "bundle"
    app = bundle_dir / "macos" / f"{product}.app"
    camoufox = app / "Contents" / "Resources" / "browser-bundle" / "camoufox.zip"
    if not camoufox.is_file() or camoufox.stat().st_size == 0:
        sys.exit(f"missing or empty browser bundle: {camoufox}")

    # Verify the actual Mach-O binary architecture matches ARCH.
    expected_macho = "arm64" if arch == "aarch64" else "x86_64"
    bins = [p for p in (app / "Contents" / "MacOS").iterdir() if p.is_file() and not p.is_symlink()]
    if not bins:
        sys.exit(f"no Mach-O executable found under {app / 'Contents' / 'MacOS'}")
    lipo = subprocess.run(["lipo", "-archs", str(bins[0])], capture_output=True, text=True, check=True)
    if expected_macho not in lipo.stdout.split():
        sys.exit(f"binary arch mismatch for {bins[0].name}: got {lipo.stdout.strip()!r}, expected {expected_macho!r}")

    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)

    dmgs = sorted((bundle_dir / "dmg").glob(f"{product}_{version}_*.dmg"))
    if len(dmgs) != 1:
        sys.exit(f"expected one DMG under {bundle_dir / 'dmg'}, got {dmgs}")

    out_dir = ROOT / "dist-mac" / f"antidex-mac-{edition}-{arch}"
    out_dir.mkdir(parents=True, exist_ok=True)
    dmg_out = out_dir / f"{stem}.dmg"
    archive_out = out_dir / f"{stem}.app.tar.gz"
    shutil.copy2(dmgs[0], dmg_out)

    package_updater_app(app, archive_out, signing_identity=signing_identity)

    def sha256_hex(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    meta = {
        "edition": edition,
        "version": version,
        "platform": platform,
        "dmg": dmg_out.name,
        "archive": archive_out.name,
        "sha256": {
            dmg_out.name: sha256_hex(dmg_out),
            archive_out.name: sha256_hex(archive_out),
        },
    }
    (out_dir / "mac-bundle.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(
        f"packaged {platform}: {dmg_out.name} ({dmg_out.stat().st_size} B), "
        f"{archive_out.name} ({archive_out.stat().st_size} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""The update as it runs in the terminal: look up, download, verify, check with aur-scan, ask, install, and say what
happens at every step.

The tray app only announces a new version and opens this (updater.terminal_command). Nothing is installed here
either: that is `sudo install-update`, which checks the package again as root, and pacman asks before it installs.
Before that the user sees a report of aur-scan on the new package and answers yes, no (default) or open.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path

from . import opener, settings, update_check, updater

LINE = "-" * 60
CANCELLED = 130


def _step(text: str) -> None:
    print(f" {text}", end=" ", flush=True)


def _open_files(directory: Path) -> str:
    """Show the checked folder in the editor of the settings (like "Open files" of the findings window)."""
    loaded = settings.Settings.load_existing()
    ok, message = opener.open_directory(directory, loaded.editor_command if loaded else "")
    return message or ("Opened. Look at it, then answer again." if ok else "Could not open it.")


def update(prereleases: bool = False) -> int:
    print(f"{LINE}\n AUR Auto Scanner - update\n{LINE}")
    print(f" Installed version : {updater.__version__}")
    print()
    _step("[1/5] Looking up the newest release ...")
    release = updater.latest_release(prereleases)
    if release is None or not updater.is_newer(release.version):
        print("nothing newer found")
        return 0
    print(f"version {release.version}")
    _step("[2/5] Downloading package, signature and PKGBUILD ...")
    package, signature = updater.fetch(release)
    try:
        pkgbuild = updater.fetch_pkgbuild(release)
    except updater.UpdateError:
        pkgbuild = None
    print(f"{len(package) / 1_000_000:.1f} MB")
    _step("[3/5] Checking the signature ...")
    package_file, signature_file = updater.store(release.version, package, signature)
    print("valid")
    _step("[4/5] Unpacking and scanning the new version ...")
    checked = update_check.prepare(package_file.parent, package_file, pkgbuild)
    update_check.scan(checked)
    print("done")
    try:
        print(f"\n{LINE}\n{update_check.report(checked, release.version)}\n{LINE}")
        install = update_check.ask(lambda: _open_files(checked.directory))
    finally:
        update_check.remove(checked.directory)
    if not install:
        print("\n Not installed: you did not answer yes. Nothing was changed.")
        shutil.rmtree(package_file.parent, ignore_errors=True)
        return 0
    command = updater.install_command(package_file, signature_file)
    print("\n [5/5] Installing. Command:")
    print(f"   {shlex.join(command)}")
    print(f"""{LINE}
 Next: your password for sudo. The package is then checked once
 more as root, and pacman asks before it installs anything.
 To cancel, press Ctrl+C or close this window.
{LINE}
""", flush=True)
    code = subprocess.run(command).returncode
    print()
    if code == 0:
        print(f" Done: version {release.version} is installed. The app restarts by itself.")
    else:
        print(f" NOT installed (exit {code}). If packages could not be downloaded, update the system first:\n"
              "   sudo pacman -Syu")
    return code


def main(argv: list[str]) -> int:
    try:
        return update(prereleases="--prereleases" in argv)
    except KeyboardInterrupt:
        print("\n Cancelled. Nothing was installed.")
        return CANCELLED
    except (updater.UpdateError, ValueError, KeyError, OSError, subprocess.SubprocessError) as e:
        print(f"FAILED\n\n NOT installed: {e}")
        if isinstance(e, updater.UpdateError) and "signature" in str(e):
            print(f" Do not install this file by hand. Please report it: https://github.com/{updater.GITHUB_REPO}/issues")
        return 1

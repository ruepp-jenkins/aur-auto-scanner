"""The update as it runs in the terminal: look up, download, check, install, and say what happens at every step.

The tray app only announces a new version and opens this (updater.terminal_command). Nothing is installed here
either: that is `sudo install-update`, which checks the package again as root, and pacman asks before it installs.
"""
from __future__ import annotations

import shlex
import subprocess

from . import bridge, install_update, updater

LINE = "-" * 60
CANCELLED = 130
RENAMED = f"""
 With this version the app is called AUR Auto Scanner (package {install_update.SUCCESSOR}).
 It replaces {install_update.PKGNAME}, which is removed.
 Typing your password confirms that; there is no further question.
 To cancel, close this window instead.
"""


def shown_command(command: list[str]) -> str:
    """The command as one could type it. The program text that the migration from old versions hands to `python -c`
    is hundreds of lines: it is named instead of printed."""
    parts = [shlex.quote(a) for a in command]
    for i in range(1, len(command)):
        if command[i - 1] == "-c" and "\n" in command[i]:
            parts[i] = '"<text of install_update.py>"'
    return " ".join(parts)


def _step(text: str) -> None:
    print(f" {text}", end=" ", flush=True)


def update(prereleases: bool = False) -> int:
    print(f"{LINE}\n CachyOS Security Scanner - update\n{LINE}")
    installed = updater.current_version()
    print(f" Installed version : {installed}")
    if updater.mode() == "bridge":
        print()
        print(bridge.EXPLANATION)
    print()
    _step("[1/4] Looking up the newest release ...")
    release = updater.latest_release(prereleases)
    if release is None or not updater.is_newer(release.version):
        print("nothing newer found")
        return 0
    print(f"version {release.version}")
    if release.package == updater.SUCCESSOR_ASSET:
        print(RENAMED)
    _step("[2/4] Downloading package and signature ...")
    package, signature = updater.fetch(release)
    print(f"{len(package) / 1_000_000:.1f} MB")
    _step("[3/4] Checking the signature ...")
    package_file, signature_file = updater.store(release.version, package, signature, asset=release.package)
    print("valid")
    command = updater.install_command(package_file, signature_file)
    print(" [4/4] Installing. Command:")
    print(f"   {shown_command(command)}")
    print(f"""{LINE}
 Next: your password for sudo. The package is then checked once
 more as root, {"and installed (see above)." if release.package == updater.SUCCESSOR_ASSET else "and pacman asks before it installs anything."}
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

"""Delete everything the app itself keeps in the user's home ("Reset everything…" in the settings). No Qt.

Only the app's own folders and files: nothing of the package installation, of the AUR helpers or of the scanners'
own data elsewhere. It runs after the event loop has ended (app.main), so that nothing writes the files again and no
code is removed from under a running window (in bridge mode the running code lives in one of these folders).
"""
from __future__ import annotations

import os
import shlex
import shutil
from pathlib import Path

from . import autostart, clamd_schedule, history, settings, signedlist

APP_DIR = "cachy-security-scanner"


def folders() -> list[Path]:
    """Settings, data (history, scanners) and cache (lists, fetched packages, update downloads)."""
    return [settings.config_path().parent, history.history_dir().parent, signedlist._dir()]


def _old_timer_files() -> list[Path]:
    return [clamd_schedule.unit_dir() / f"{clamd_schedule.UNIT}.{ext}" for ext in ("service", "timer")]


def commands() -> str:
    """The same deletion as shell commands, for users who rather do it themselves. Keep in step with perform()."""
    config, data, cache = (shlex.quote(str(f)) for f in folders())
    lines = ["# Quit the app first (tray -> Quit), otherwise it writes its files again."]
    timer = [f for f in _old_timer_files() if f.exists()]
    if timer:
        lines += [f"systemctl --user disable --now {clamd_schedule.UNIT}.timer",
                  "rm -f -- " + " ".join(shlex.quote(str(f)) for f in timer),
                  "systemctl --user daemon-reload"]
    lines += [f"rm -f -- {shlex.quote(str(autostart.user_file()))}",
              "# unpacked sources can contain read-only folders",
              f"chmod -R u+rwX -- {cache} 2>/dev/null",
              f"rm -rf -- {config}",
              f"rm -rf -- {data}",
              f"rm -rf -- {cache}"]
    return "\n".join(lines) + "\n"


def _remove_tree(folder: Path) -> None:
    # unpacked package sources can contain read-only folders; os.walk does not follow links
    for current, _, _ in os.walk(folder):
        try:
            os.chmod(current, os.stat(current).st_mode | 0o700)
        except OSError:
            pass
    shutil.rmtree(folder)  # removes links inside, never what they point to


def perform() -> list[str]:
    """Delete it all; returns what could not be deleted. One failure does not stop the rest."""
    problems: list[str] = []
    try:
        if any(f.exists() for f in _old_timer_files()):  # timer of earlier versions: stop it, then delete it
            clamd_schedule.disable()
    except OSError as e:
        problems.append(f"old ClamAV timer: {e}")
    try:
        autostart.user_file().unlink(missing_ok=True)
    except OSError as e:
        problems.append(f"{autostart.user_file()}: {e}")
    for folder in folders():
        try:
            if folder.name != APP_DIR:
                problems.append(f"{folder}: not a folder of this app, left alone")
            elif folder.is_symlink():
                problems.append(f"{folder}: is a link, its target was left alone")
            elif folder.is_dir():
                _remove_tree(folder)
        except OSError as e:
            problems.append(f"{folder}: {e}")
    return problems

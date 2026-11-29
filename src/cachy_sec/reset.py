"""Delete everything the app itself keeps in the user's home ("Reset everything…" in the settings). No Qt.

Only the app's own folders and files: nothing of the package installation, of the AUR helpers or of the scanners'
own data elsewhere. It runs after the event loop has ended (app.main), so that nothing writes the files again and no
code is removed from under a running window (a downloaded update lives in one of these folders).
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from . import autostart, clamd_schedule, history, settings, signedlist

APP_DIR = "cachy-security-scanner"


def folders() -> list[Path]:
    """Settings, data (history, scanners, updates) and cache (lists, fetched packages)."""
    return [settings.config_path().parent, history.history_dir().parent, signedlist._dir()]


def _old_timer_files() -> list[Path]:
    return [clamd_schedule.unit_dir() / f"{clamd_schedule.UNIT}.{ext}" for ext in ("service", "timer")]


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

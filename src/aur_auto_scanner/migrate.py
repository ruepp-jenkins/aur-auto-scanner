"""Take over what the app kept in the home folder under its old name (versions before 0.3.0). No Qt.

Runs at every start of the installed package and does nothing once the old folders are gone. What exists under the new
name is never overwritten.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from . import autostart

OLD = "cachy-security-scanner"


def old_folders() -> list[Path]:
    """Settings, data and cache of the old name."""
    home = Path.home()
    return [Path(os.environ.get(variable) or home / default) / OLD for variable, default in
            (("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"), ("XDG_CACHE_HOME", ".cache"))]


def old_autostart() -> Path:
    return autostart.user_file().with_name(f"{OLD}.desktop")


def _move(old: Path, new: Path) -> None:
    if not new.exists() and not new.is_symlink():
        new.parent.mkdir(parents=True, exist_ok=True)
        old.rename(new)
    elif old.is_dir() and not old.is_symlink():
        # the new folder is there already (e.g. for the lock file): move what it does not have yet
        for entry in list(old.iterdir()):
            target = new / entry.name
            if not target.exists() and not target.is_symlink():
                entry.rename(target)
        if not any(old.iterdir()):
            old.rmdir()


def migrate() -> list[str]:
    """Returns what could not be taken over. One failure does not stop the rest."""
    problems: list[str] = []
    config, data, cache = old_folders()
    downloaded_code = data / "updates"  # where versions before 0.2.0 put it: not to be kept
    if downloaded_code.is_dir() and not downloaded_code.is_symlink() and not data.is_symlink():
        shutil.rmtree(downloaded_code, ignore_errors=True)
    for old in (config, data, cache):
        try:
            if old.exists():
                _move(old, old.with_name("aur-auto-scanner"))
        except OSError as e:
            problems.append(f"{old}: {e}")
    try:
        previous = old_autostart()
        if previous.is_file():
            if not autostart.user_file().exists():  # keep the choice, switched off included
                autostart.set_enabled("Hidden=true" not in previous.read_text())
            previous.unlink()
    except OSError as e:
        problems.append(f"{old_autostart()}: {e}")
    return problems

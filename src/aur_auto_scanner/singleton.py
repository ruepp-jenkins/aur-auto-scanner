"""Only one instance of the tray app per user session.

Two instances each keep their own in-memory settings: a scanner switched off in one window would still run from the
other instance's timer, and every instance shows its own tray icon. The lock is an flock, released by the kernel when the
process ends, so a crash never leaves a stale lock behind.
"""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
from typing import IO

_held: IO | None = None  # keeps the lock for the lifetime of the process
_held_old: IO | None = None


def lock_path() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and Path(runtime).is_dir():
        return Path(runtime) / "aur-auto-scanner.lock"
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "aur-auto-scanner" / "instance.lock"


def _old_lock_path() -> Path:
    """The lock of versions before 0.3.0, which had another name."""
    new = lock_path()
    if new.name == "instance.lock":
        return new.parent.with_name("cachy-security-scanner") / new.name
    return new.with_name("cachy-security-scanner.lock")


def acquire(path: Path | None = None) -> IO | None:
    """The lock file object, or None if another instance already holds it. Without `path` also the old version's lock
    is taken (if there is one): the two must never run at the same time, their data is moved."""
    global _held, _held_old
    if path is None and _old_lock_path().exists():
        _held_old = acquire(_old_lock_path())
        if _held_old is None:
            return None
    p = path or lock_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    f = open(p, "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    f.seek(0)
    f.truncate()
    f.write(str(os.getpid()))
    f.flush()
    if path is None:
        _held = f
    return f


def release() -> None:
    """Before a new instance is started while this one is still ending."""
    global _held, _held_old
    for f in (_held, _held_old):
        if f is not None:
            f.close()
    _held = _held_old = None

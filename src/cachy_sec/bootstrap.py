"""Entry point / supervisor: runs the app as a child and restarts it on request (after an update).

Standard library only, and nothing of the app is imported here, so that it still works when the app does not start.
The installed package starts everything with `python -I`: no environment variable, user site-packages folder or
current directory can put other code in place of the app.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

CODE_DIR = "/usr/lib/cachy-security-scanner"
LAUNCHER = "/usr/bin/cachy-security-scanner"
RELEASES = "https://github.com/ruepp-jenkins/cachyos-security-scanner/releases"
RESTART_EXIT_CODE = 75  # "restart me"
NO_TRAY_EXIT_CODE = 3
SUPERVISED_ENV = "CACHY_SEC_SUPERVISED"
CRASH_WINDOW_S = 30
ENDED_ON_PURPOSE = (-signal.SIGHUP, -signal.SIGINT, -signal.SIGTERM)  # logout, Ctrl+C, kill
CHILD = "import sys; sys.path.insert(0, sys.argv.pop(1)); from cachy_sec.app import main; sys.exit(main())"


def command(code_dir: str) -> list[str]:
    flags = ["-I"] if code_dir == CODE_DIR else []  # a source checkout may rely on the user's own PySide6
    return [sys.executable, *flags, "-c", CHILD, code_dir]


def _report_crash(code: int) -> None:
    """There is no older version to fall back to: say where to get another one."""
    try:
        subprocess.run(["notify-send", "-u", "critical", "CachyOS Security Scanner did not start",
                        f"It ended with {'signal ' + str(-code) if code < 0 else 'error ' + str(code)}; nothing is being "
                        f"scanned. Other versions: {RELEASES}"], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def main() -> int:
    code_dir = str(Path(__file__).resolve().parent.parent)
    while True:
        env = dict(os.environ, **{SUPERVISED_ENV: "2"})  # tells the app it may exit with 75 to be restarted
        started = time.monotonic()
        rc = subprocess.run(command(code_dir), env=env).returncode
        if rc == RESTART_EXIT_CODE:
            if code_dir == CODE_DIR and os.path.exists(LAUNCHER):
                os.execv(LAUNCHER, [LAUNCHER])  # also replaces this supervisor with the new one
            continue
        # a negative code is a signal: an abort or segmentation fault (e.g. from Qt) is a crash like any other
        if (rc not in (0, NO_TRAY_EXIT_CODE, *ENDED_ON_PURPOSE) and time.monotonic() - started < CRASH_WINDOW_S):
            _report_crash(rc)
        return rc


if __name__ == "__main__":
    sys.exit(main())

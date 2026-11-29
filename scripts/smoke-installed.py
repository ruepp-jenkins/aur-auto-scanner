"""Release check of the *installed* package: import every module, build the tray and open its main windows.

    python -I scripts/smoke-installed.py

There is no fallback to an older version, and without a system tray the program ends before it builds the tray, so a
crash in there would otherwise reach every user. Needs PySide6; runs offscreen and in a throw-away home folder.
"""
import importlib
import os
import pkgutil
import sys
import tempfile
import threading
import traceback

CODE_DIR = "/usr/lib/aur-auto-scanner"

home = tempfile.mkdtemp()
os.environ.update(HOME=home, XDG_CONFIG_HOME=f"{home}/config", XDG_DATA_HOME=f"{home}/data",
                  XDG_CACHE_HOME=f"{home}/cache", XDG_RUNTIME_DIR=home, QT_QPA_PLATFORM="offscreen")
sys.path.insert(0, CODE_DIR)

errors: list[str] = []


def record(kind, value, tb) -> None:
    # printed at once: an exception outside the event loop ends the script before the summary below
    errors.append(kind.__name__)
    traceback.print_exception(kind, value, tb)


# Qt only prints an exception that happens in a slot or timer and carries on: collect them
sys.excepthook = record
threading.excepthook = lambda args: record(args.exc_type, args.exc_value, args.exc_traceback)

import aur_auto_scanner  # noqa: E402

for module in pkgutil.walk_packages(aur_auto_scanner.__path__, "aur_auto_scanner."):
    if module.name != "aur_auto_scanner.__main__":
        importlib.import_module(module.name)

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from aur_auto_scanner import app, updater  # noqa: E402

assert aur_auto_scanner.__file__.startswith(CODE_DIR), aur_auto_scanner.__file__
assert updater.mode() == "package", updater.mode()
assert updater.installed_package_version() == aur_auto_scanner.__version__, updater.installed_package_version()

qt = QApplication([])
qt.setQuitOnLastWindowClosed(False)
tray = app.Tray(qt)  # a new installation: opens the welcome tour, too


def windows() -> None:
    tray.tour_dlg.reject()
    for open_window in (tray.open_settings, tray.open_history, tray.open_report, tray.open_about):
        open_window()
    tray._offer_update("999.0.0")


QTimer.singleShot(1000, windows)
QTimer.singleShot(8000, qt.quit)  # long enough for the start-up timers of a few seconds
qt.exec()
if errors:
    print(f"FAILED: {len(errors)} error(s), see above", file=sys.stderr)
else:
    print("installed package: tray and windows ok")
sys.stdout.flush()
sys.stderr.flush()
os._exit(1 if errors else 0)  # do not wait for helper threads

#!/usr/bin/env python3
"""Can installations older than 0.2.0 take over the current code?

Runs the real updater of old releases (from their git tags) on an archive built from the working tree, signed with a
throw-away key, and then starts the result the way their supervisor does. Only needed while releases carry the archive
(0.2.x); remove with bridge.py in 0.3.0. Needs the full git history (tags), ssh-keygen and, to start the tray, PySide6.
"""
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD = ("v0.0.2", "v0.1.20")
VERSION = "99.0.0"

INSTALL = r'''
import hashlib, sys
from pathlib import Path
from cachy_sec import updater
dist, pubkey, version = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
names = [f"cachy-security-scanner-{version}.tar.gz", "SHA256SUMS", "SHA256SUMS.sig"]
urls = {n: "https://github.com/x/" + n for n in names}
updater._get = lambda url, limit=0, **kw: (dist / url.rsplit("/", 1)[1]).read_bytes()
updater.install(updater.Release(version, urls), pubkey)
found = updater.installed_overlay()
assert found and found[0] == version, found
print(found[1])
'''

START = r'''
import os, sys
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
import cachy_sec
from cachy_sec import app, updater
assert cachy_sec.__version__ == sys.argv[1] and updater.mode() == "bridge", (cachy_sec.__file__, updater.mode())
qt = QApplication([])
tray = app.Tray(qt)
tray._offer_update(sys.argv[1])
QTimer.singleShot(1500, qt.quit)
qt.exec()
os._exit(0)
'''


def run(args, **kwargs):
    p = subprocess.run(args, capture_output=True, text=True, timeout=120, **kwargs)
    if p.returncode != 0:
        sys.exit(f"FAILED: {' '.join(map(str, args[:3]))}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def build(dist: Path) -> str:
    """The archive exactly as release.yml builds it, stamped with a version newer than every old one."""
    name = f"cachy-security-scanner-{VERSION}.tar.gz"
    with tarfile.open(dist / name, "w:gz") as tar:
        for path in sorted((ROOT / "src" / "cachy_sec").rglob("*")):
            if "__pycache__" in path.parts:
                continue
            arcname = str(path.relative_to(ROOT / "src"))
            if arcname == "cachy_sec/__init__.py":
                data = path.read_text().replace('__version__ = "0.0.0"', f'__version__ = "{VERSION}"').encode()
                info = tarfile.TarInfo(arcname)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.add(path, arcname, recursive=False)
        tar.add(ROOT / "src" / "cachy_sec", "cachy_sec", recursive=False)
    run(["sh", "-c", f'cd "{dist}" && sha256sum {name} > SHA256SUMS'])
    key = dist / "key"
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
    run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "cachy-security-scanner", str(dist / "SHA256SUMS")])
    return (dist / "key.pub").read_text().strip()


def main() -> None:
    try:
        import PySide6  # noqa: F401
        gui = True
    except ImportError:
        gui = False
        print("PySide6 missing: the new code is installed by the old updaters but not started")
    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(tmp) / "dist"
        dist.mkdir()
        pubkey = build(dist)
        for tag in OLD:
            old, home = Path(tmp) / tag, Path(tmp) / f"home-{tag}"
            old.mkdir()
            home.mkdir()
            archive = subprocess.run(["git", "-C", str(ROOT), "archive", tag, "src/cachy_sec"], capture_output=True, check=True)
            with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
                tar.extractall(old, filter="data")
            env = {**os.environ, "HOME": str(home), "XDG_DATA_HOME": str(home / "data"),
                   "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache"),
                   "XDG_RUNTIME_DIR": str(home), "QT_QPA_PLATFORM": "offscreen", "PYTHONDONTWRITEBYTECODE": "1",
                   "PYTHONPATH": str(old / "src")}
            overlay = run([sys.executable, "-c", INSTALL, str(dist), pubkey, VERSION], env=env, cwd=tmp)
            if gui:  # as the old supervisor does it: the download first, the old package behind it
                env["PYTHONPATH"] = os.pathsep.join([overlay, str(old / "src")])
                run([sys.executable, "-c", START, VERSION], env=env, cwd=tmp)
            print(f"{tag}: ok")


if __name__ == "__main__":
    main()

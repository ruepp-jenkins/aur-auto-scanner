"""App updates: only the pacman package of a GitHub release.

The app only looks for a newer release and announces it. On request it opens a terminal running update_cli, which
downloads the package and its SSH signature and hands both to `install_update.py` (as root, with the user's password);
that checks them again and runs `pacman -U`.

A release counts when it has the package and its signature.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import __version__, install_update
from .bootstrap import CODE_DIR, LAUNCHER, RESTART_EXIT_CODE, SUPERVISED_ENV

GITHUB_REPO = "ruepp-jenkins/aur-auto-scanner"
# Public half of the release signing key (`ssh-keygen -t ed25519`), e.g. "ssh-ed25519 AAAA...".
SIGNER_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBFjDF4EBdmz4aD/d6wwcqsdw7oXU2KDGaVbDT4iFVjg aur-auto-scanner release"
PACKAGE_NAME = install_update.PKGNAME
PACKAGE_ASSET = f"{PACKAGE_NAME}.pkg.tar.zst"
SIGNATURE_ASSET = f"{PACKAGE_ASSET}.sshsig"  # not ".sig": pacman would take that for a PGP signature
PKGBUILD_ASSET = "PKGBUILD"  # attached to the release for review; not signed, the installed file is the package
MAX_PKGBUILD = 256 * 1024
HELPER = f"{CODE_DIR}/install-update"
SUDO, PACMAN = "/usr/bin/sudo", "/usr/bin/pacman"
PAGE_SIZE, MAX_PAGES = 30, 20  # of the release list
DB_LOCK = Path("/var/lib/pacman/db.lck")
ALLOWED_HOST_SUFFIXES = ("github.com", "githubusercontent.com")
MAX_DOWNLOAD = 20 * 1024 * 1024
# what a restarted app needs from this session; systemd would start it with the user manager's environment only
KEPT_VARIABLES = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE",
                  "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
                  "XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "PATH", "LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES",
                  "http_proxy", "https_proxy", "ftp_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY",
                  "NO_PROXY")


class UpdateError(Exception):
    pass


@dataclass
class Release:
    version: str
    assets: dict[str, str]  # asset name -> download URL


def parse_version(v: str) -> tuple[int, ...] | None:
    m = re.fullmatch(r"v?(\d+(?:\.\d+){0,3})", v.strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def download_dir() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "aur-auto-scanner" / "update"


def mode() -> str:
    """"package" (installed by pacman) or "source" (a checkout or development build)."""
    return "package" if __version__ != "0.0.0" and Path(CODE_DIR) in Path(__file__).resolve().parents else "source"


def _host_ok(url: str) -> bool:
    u = urllib.parse.urlparse(url)
    h = (u.hostname or "").lower()
    return u.scheme == "https" and any(h == s or h.endswith("." + s) for s in ALLOWED_HOST_SUFFIXES)


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not _host_ok(newurl):
            raise UpdateError(f"redirect to non-GitHub host refused: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str, limit: int = MAX_DOWNLOAD, etag: str = "", meta: dict | None = None) -> bytes | None:
    """Download from GitHub. With `etag` the server is asked to send the file only if it changed: None means it did
    not (HTTP 304). `meta`, if given, receives the new "etag"."""
    if not _host_ok(url):
        raise UpdateError(f"refusing non-GitHub URL: {url}")
    headers = {"User-Agent": "aur-auto-scanner", "Accept": "application/vnd.github+json"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.build_opener(_Redirects).open(req, timeout=30) as r:
            data = r.read(limit + 1)
            if meta is not None:
                meta["etag"] = r.headers.get("ETag", "")
    except urllib.error.HTTPError as e:
        if e.code == 304 and etag:
            return None
        raise UpdateError(f"download failed: {e}") from e
    except (urllib.error.URLError, OSError) as e:
        raise UpdateError(f"download failed: {e}") from e
    if len(data) > limit:
        raise UpdateError("download too large")
    return data


def latest_release(prereleases: bool = False) -> Release | None:
    """Newest published release that carries the package and its signature and belongs to a version line this version
    may update to (install_update.MAX_LINE). Pre-releases only on request (the setting `update_prereleases`); drafts
    never. Reads on through older pages: after many releases of a newer line, the one to take next is not on the first.
    """
    for page in range(1, MAX_PAGES + 1):
        url = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page={PAGE_SIZE}&page={page}"
        data = json.loads(_get(url, 4_000_000))
        if not isinstance(data, list):
            return None
        best: Release | None = None
        for r in data:
            if r.get("draft") or (r.get("prerelease") and not prereleases):
                continue
            v = str(r.get("tag_name", "")).lstrip("v")
            pv = parse_version(v)
            if pv is None or not install_update.line_allowed(v):
                continue
            assets = {a["name"]: a["browser_download_url"] for a in r.get("assets", []) if "browser_download_url" in a}
            if (PACKAGE_ASSET in assets and SIGNATURE_ASSET in assets
                    and (best is None or pv > (parse_version(best.version) or ()))):
                best = Release(v, assets)
        if best is not None or len(data) < PAGE_SIZE:
            return best
    return None


def installed_package_version(name: str = PACKAGE_NAME) -> str | None:
    """What pacman has installed, without the package release number; None if it is no pacman package."""
    try:
        p = subprocess.run([PACMAN, "-Q", name], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    parts = p.stdout.split()
    return parts[1].rsplit("-", 1)[0] if p.returncode == 0 and len(parts) == 2 else None


def is_newer(candidate: str, than: str | None = None) -> bool:
    return (parse_version(candidate) or ()) > (parse_version(than or __version__) or ())


def installed_changed(baseline: str | None) -> str | None:
    """The version to restart into after pacman replaced the package, or None. `baseline`: installed at app start.
    Nothing while a pacman transaction still runs."""
    if mode() == "source" or DB_LOCK.exists():
        return None
    version = installed_package_version()
    return version if version != baseline else None


def verify_signature(signed: bytes, signature: bytes, pubkey: str | None = None, *, namespace: str) -> None:
    pubkey = SIGNER_PUBKEY if pubkey is None else pubkey
    if not pubkey.strip():
        raise UpdateError("no release signing key configured; refusing to update")
    if not shutil.which("ssh-keygen"):
        raise UpdateError("ssh-keygen (openssh) not found; cannot verify the update")
    with tempfile.TemporaryDirectory() as d:
        sig, signers = Path(d, "sums.sig"), Path(d, "allowed")
        sig.write_bytes(signature)
        signers.write_text(f'release namespaces="{namespace}" {pubkey.strip()}\n')
        p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "release", "-n", namespace,
                            "-s", str(sig)], input=signed, capture_output=True, timeout=30)
    if p.returncode != 0:
        raise UpdateError("signature verification failed")


_ERRORS = (UpdateError, ValueError, KeyError, OSError, subprocess.SubprocessError)


def check_available(prereleases: bool = False) -> tuple[str, str]:
    """Look for a newer release. Returns ('available', version), ('current', msg) or ('error', msg). Never raises."""
    if mode() == "source":
        return "current", "Development build: no updates"
    try:
        rel = latest_release(prereleases)
        if rel is None or not is_newer(rel.version):
            return "current", f"Up to date ({__version__})"
        return "available", rel.version
    except _ERRORS as e:
        return "error", str(e)


def fetch(release: Release) -> tuple[bytes, bytes]:
    """(package, signature) of a release, not checked yet."""
    signature = _get(release.assets[SIGNATURE_ASSET], install_update.MAX_SIGNATURE)
    return _get(release.assets[PACKAGE_ASSET], install_update.MAX_PACKAGE), signature


def fetch_pkgbuild(release: Release) -> bytes | None:
    """The PKGBUILD attached to the release, or None if there is none. It is only shown to the scanners and the user."""
    url = release.assets.get(PKGBUILD_ASSET)
    return _get(url, MAX_PKGBUILD) if url else None


def store(version: str, package: bytes, signature: bytes, pubkey: str | None = None) -> tuple[Path, Path]:
    """Check the signature, then save both for the root helper (which checks them again)."""
    verify_signature(package, signature, pubkey, namespace=install_update.NAMESPACE)
    # A folder of its own: a terminal of an earlier attempt may still wait for the password and read its files.
    download_dir().mkdir(parents=True, exist_ok=True)
    _remove_old_downloads()
    folder = Path(tempfile.mkdtemp(prefix=f"{version}-", dir=download_dir()))
    package_file, signature_file = folder / PACKAGE_ASSET, folder / SIGNATURE_ASSET
    package_file.write_bytes(package)
    signature_file.write_bytes(signature)
    return package_file, signature_file


def _remove_old_downloads(older_than_s: float = 24 * 3600) -> None:
    for entry in download_dir().iterdir():
        try:
            if time.time() - entry.lstat().st_mtime > older_than_s:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink()
        except OSError:
            continue


TERMINAL_PROGRAM = ("import sys; sys.path.insert(0, sys.argv[1]); from aur_auto_scanner.update_cli import main; "
                    "sys.exit(main(sys.argv[2:]))")


def terminal_command(prereleases: bool) -> list[str]:
    """What the app runs in the terminal: update_cli of the running code, isolated from the user's Python setup."""
    code_dir = str(Path(__file__).resolve().parent.parent)
    return [sys.executable, "-I", "-c", TERMINAL_PROGRAM, code_dir, *(["--prereleases"] if prereleases else [])]


def install_command(package: Path, signature: Path) -> list[str]:
    """What installs a downloaded package."""
    return [SUDO, HELPER, str(package), str(signature)]


def manual_command(version: str = "") -> str:
    """For doing it by hand (without the signature check of the app). With the offered version: "latest" could
    already be of a later version line."""
    release = f"download/v{version}" if version else "latest/download"
    url = f"https://github.com/{GITHUB_REPO}/releases/{release}/{PACKAGE_ASSET}"
    return f"cd /tmp && curl -LO {url} && sudo pacman -U {PACKAGE_ASSET}"


def supervised() -> bool:
    """True under the supervisor of this package (it restarts the app on exit 75). The supervisor of an older package
    does not count: it stays in memory with its old code, so a new launcher has to be started instead."""
    return os.environ.get(SUPERVISED_ENV) == "2"


def relaunch() -> bool:
    """Start the installed launcher independently of this process and its supervisor."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", SUPERVISED_ENV)}
    if shutil.which("systemd-run"):  # its own unit: the end of the old one must not take the new app with it
        # names only: systemd-run takes the values from its environment, so a proxy password is on no command line
        setenv = [f"--setenv={k}" for k in KEPT_VARIABLES if k in env]
        try:
            if subprocess.run(["systemd-run", "--user", "--collect", "--quiet", *setenv, LAUNCHER], env=env,
                              capture_output=True, timeout=30).returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        subprocess.Popen([LAUNCHER], env=env, start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


def describe_version() -> str:
    return "development build" if __version__ == "0.0.0" else __version__


def _blob_url(path: str) -> str:
    """A repository file on GitHub, for the tag of the running version (master for development builds)."""
    ref = "master" if __version__ == "0.0.0" else f"v{__version__}"
    return f"https://github.com/{GITHUB_REPO}/blob/{ref}/{path}"


def docs_url(page: str = "README.md") -> str:
    """GitHub page of a help file."""
    return _blob_url(f"docs/{page}")


def license_url() -> str:
    return _blob_url("LICENSE")

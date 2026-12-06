"""Look at a new version before it is installed: unpack the signed package next to the PKGBUILD of the release, let
aur-scan read both, show its output unchanged and ask. No Qt; used by update_cli in the terminal.

Layout of the folder that is checked (and shown by "open"):

    check/PKGBUILD             attached to the release (not signed; the installed file is the package)
    check/aur-auto-scanner/    what the package installs, unpacked (never executed)

The package was verified against the release key before it gets here. The checks are an additional look for the
user; they decide nothing: the user answers, and the root helper verifies the package again.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .scanners import aur_scan
from .scanners.base import run

FOLDER = "check"
UNPACKED = "aur-auto-scanner"
MAX_FILES = 20_000
MAX_BYTES = 400 * 1024 * 1024  # unpacked size; the package itself is limited to 50 MB
UNPACK_TIMEOUT = 120
SCAN_TIMEOUT = 600
NOT_USED = ("aur-malware-check: not used. It checks the system for known attack campaigns and cannot look into a "
            "package folder.")


class CheckError(Exception):
    pass


@dataclass
class Result:
    directory: Path
    output: str | None = None  # what aur-scan printed, unchanged; None: aur-scan did not run
    notes: list[str] = field(default_factory=list)


def remove(directory: Path) -> None:
    """Delete a folder that may hold read-only files and directories."""
    def fix(function, path, _error):
        try:
            os.chmod(path, 0o700)
            function(path)
        except OSError:
            pass
    shutil.rmtree(directory, onerror=fix)


def _unpack(package: Path, target: Path) -> None:
    program = shutil.which("bsdtar") or shutil.which("tar")
    if not program:
        raise CheckError("neither bsdtar nor tar is installed")
    target.mkdir()
    try:
        done = subprocess.run([program, "-xf", str(package), "-C", str(target), "--no-same-owner",
                               "--no-same-permissions"], capture_output=True, text=True, timeout=UNPACK_TIMEOUT,
                              stdin=subprocess.DEVNULL, env={"PATH": os.environ.get("PATH", "/usr/bin")})
    except (OSError, subprocess.SubprocessError) as e:
        raise CheckError(f"unpacking failed: {e}") from e
    if done.returncode != 0:
        raise CheckError("unpacking failed: " + ((done.stderr or "").strip().splitlines() or ["no message"])[-1][:200])
    files = size = 0
    for _, _, names in os.walk(target):  # links are not followed
        files += len(names)
        if files > MAX_FILES:
            raise CheckError(f"the package holds more than {MAX_FILES} files")
    for root, _, names in os.walk(target):
        for name in names:
            try:
                size += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
        if size > MAX_BYTES:
            raise CheckError("the unpacked package is too large")


def prepare(folder: Path, package: Path, pkgbuild: bytes | None) -> Result:
    """Create `folder/check` with the PKGBUILD and the unpacked package. Problems become notes, not exceptions."""
    directory = folder / FOLDER
    directory.mkdir()
    result = Result(directory)
    if pkgbuild is None:
        result.notes.append("The release has no PKGBUILD attached; only the package contents were looked at.")
    else:
        (directory / "PKGBUILD").write_bytes(pkgbuild)
    try:
        _unpack(package, directory / UNPACKED)
    except CheckError as e:
        result.notes.append(f"The package could not be unpacked, so its contents were NOT looked at: {e}")
    return result


def scan(result: Result, binary: str | None = None) -> None:
    """Let aur-scan read the folder (PKGBUILD and unpacked package). Nothing is built or installed for this."""
    binary = binary or aur_scan.find_binary()
    if binary is None:
        result.notes.append("aur-scan is not installed or built yet (the app builds it for its package scans), so "
                            "nothing was scanned.")
        return
    code, out = run([binary, "--no-color", "scan", str(result.directory)], SCAN_TIMEOUT, low_priority=True)
    result.output = out.strip("\n")
    if code != 0:
        result.notes.append(f"aur-scan ended with exit code {code}; read its output above with care.")
    if not result.output.strip():
        result.output = None
        result.notes.append(f"aur-scan ran (exit {code}) but printed nothing, so nothing is known about this version.")


def report(result: Result, version: str) -> str:
    """Our lines around the output of aur-scan; its output is shown as it is, nothing is summarized or left out."""
    lines = [f" Check of version {version} before it is installed", ""]
    if result.output is None:
        lines.append(" aur-scan : no result")
    else:
        lines += [" aur-scan output, unchanged:", "", result.output]
    lines += ["", f" {NOT_USED}", *(f" Note: {n}" for n in result.notes), "",
              f" Files that were looked at: {result.directory}"]
    return "\n".join(lines)


def ask(open_files: Callable[[], str], read: Callable[[str], str] | None = None,
        write: Callable[[str], None] | None = None) -> bool:
    """True only for "yes". Enter, "no" and a closed input mean no. "open" shows the files and asks again."""
    read, write = read or input, write or print  # looked up now, not when the module was loaded
    while True:
        try:
            answer = read(" Install this version?  [y] yes   [N] no (default)   [o] open the files in an editor: ")
        except EOFError:
            return False
        answer = answer.strip().lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("", "n", "no"):
            return False
        if answer in ("o", "open"):
            write(" " + open_files())
        else:
            write(" Please answer y, n or o.")

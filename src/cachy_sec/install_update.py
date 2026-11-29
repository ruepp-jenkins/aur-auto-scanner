#!/usr/bin/python -I
"""Install a downloaded package of this app, after checking it. This is the only part that runs as root.

    sudo /usr/lib/cachy-security-scanner/install-update <package> <signature>

Everything is checked on a copy that only root can change, and exactly that copy is installed, so nothing can be
swapped between the check and the installation. Refused: a file that is not signed with the release key for packages,
another package, a version that is not newer than the installed one. pacman then asks for its usual confirmation.
The project's new name (SUCCESSOR) is accepted too: it replaces this package. For that one step pacman asks nothing
(its question did not reach the user on some systems, and "no" is its default): starting it and typing the password is
the confirmation, and the update terminal says so beforehand.

Standard library only and no imports from the app: the file is also run on its own (`python -I -c <this source>`)
while an older package without it is still installed. No settings of this script come from the environment or the arguments.
"""
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

# the public half of the release signing key (the same as updater.SIGNER_PUBKEY; a test compares them)
PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBFjDF4EBdmz4aD/d6wwcqsdw7oXU2KDGaVbDT4iFVjg cachy-sec release"
NAMESPACE = "cachy-security-scanner-package"  # a signature of the lists or of other files is not accepted
PKGNAME = "cachy-security-scanner"
# What the app is called from 0.3.0 on, signed in a namespace of its own: a signature stands for one package name.
SUCCESSOR, SUCCESSOR_NAMESPACE = "aur-auto-scanner", "aur-auto-scanner-package"
# pacman answers the question "Remove the conflicting package?" (bit 4) with yes instead of waiting for it
ASK_REPLACE = ("--ask", "4")
# The newest version line (major, minor) this version may update to; releases of later lines are ignored. To move on,
# the last release of a line raises it: see "Version lines" in docs/maintainers.md before changing it.
MAX_LINE = (0, 3)
SSH_KEYGEN, PACMAN, VERCMP = "/usr/bin/ssh-keygen", "/usr/bin/pacman", "/usr/bin/vercmp"
WORK_ROOT = "/run"
MAX_PACKAGE, MAX_SIGNATURE = 50 * 1024 * 1024, 100 * 1024
ENV = {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
# also given to pacman -U, which may have to download new dependencies; only what sudo itself let through
PACMAN_KEEPS = ("TERM", "http_proxy", "https_proxy", "ftp_proxy", "no_proxy",
                "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY")


class Refused(Exception):
    pass


def read_once(path: str, limit: int) -> bytes:
    """The content of a regular file; links, pipes and oversized files are refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise Refused(f"cannot open {path}: {e.strerror}") from e
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Refused(f"{path} is not a regular file")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Refused(f"{path} is too large")
    return data


def _write(path: str, data: bytes) -> None:
    with open(path, "xb") as f:
        f.write(data)
    os.chmod(path, 0o644)


def _output(*cmd: str) -> str:
    p = subprocess.run(cmd, env=ENV, cwd="/", capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise Refused(f"{os.path.basename(cmd[0])} failed: {(p.stderr or p.stdout).strip()[:200]}")
    return p.stdout.strip()


def verify(package: str, signature: str, signers: str) -> str:
    """The name of the package that this signature stands for."""
    names = {NAMESPACE: PKGNAME, SUCCESSOR_NAMESPACE: SUCCESSOR}
    _write(signers, f'release namespaces="{",".join(names)}" {PUBKEY}\n'.encode())
    for namespace, name in names.items():
        with open(package, "rb") as data:
            p = subprocess.run([SSH_KEYGEN, "-Y", "verify", "-f", signers, "-I", "release", "-n", namespace, "-s",
                                signature], stdin=data, env=ENV, cwd="/", capture_output=True, timeout=120)
        if p.returncode == 0:
            return name
    raise Refused("the signature of the package is not valid")


def line_allowed(version: str) -> bool:
    """Whether `version` ("0.2.4", also with "-1") belongs to a line this version may update to."""
    m = re.match(r"(\d+)\.(\d+)(?:[.-]|$)", version)
    return bool(m) and (int(m.group(1)), int(m.group(2))) <= MAX_LINE


def check(package: str, expected: str) -> str:
    """Name and version of the (already verified) package; returns the version."""
    name, _, version = _output(PACMAN, "-Qp", package).partition(" ")
    if name != expected or not version:
        raise Refused(f"this is not the package {expected}")
    installed = _output(PACMAN, "-Q", PKGNAME).partition(" ")[2]
    if _output(VERCMP, version, installed) != "1":
        raise Refused(f"version {version} is not newer than the installed {installed}")
    if not line_allowed(version):
        raise Refused(f"version {version} is beyond {MAX_LINE[0]}.{MAX_LINE[1]}.*: install the newest "
                      f"{MAX_LINE[0]}.{MAX_LINE[1]} version first")
    return version


def _pacman(package: str, replaces: bool = False) -> int:
    # While pacman runs, a closed terminal or Ctrl+C must not make this script kill it in the middle of a
    # transaction; pacman reacts to these signals itself. (A Python handler, unlike SIG_IGN, is not inherited.)
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: None)
    env = dict(ENV, **{name: os.environ[name] for name in PACMAN_KEEPS if name in os.environ})
    return subprocess.run([PACMAN, "-U", *(ASK_REPLACE if replaces else ()), "--", package], env=env, cwd="/").returncode


def install(package: str, signature: str) -> int:
    data, sig = read_once(package, MAX_PACKAGE), read_once(signature, MAX_SIGNATURE)
    work = tempfile.mkdtemp(prefix="cachy-sec-update-", dir=WORK_ROOT)  # dir= explicit: TMPDIR has no say
    try:
        os.chmod(work, 0o755)  # readable for pacman's helpers, writable only for the owner (root)
        copy = os.path.join(work, "package.pkg.tar.zst")
        sig_copy = os.path.join(work, "package.sshsig")  # not "<package>.sig": pacman would read that as PGP
        _write(copy, data)
        _write(sig_copy, sig)
        name = verify(copy, sig_copy, os.path.join(work, "signers"))
        version = check(copy, name)
        print(f"Signature valid. Installing {name} {version} with this command:")
        replaces = name == SUCCESSOR
        options = " ".join(ASK_REPLACE) + " " if replaces else ""
        print(f"  {PACMAN} -U {options}-- {copy}   (a copy only root can change)", flush=True)
        if replaces:
            print(f"{PKGNAME} is now called {SUCCESSOR}: {PKGNAME} is removed and replaced without a further question.",
                  flush=True)
        return _pacman(copy, replaces)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _stop(*_) -> None:
    raise SystemExit(130)  # before pacman runs: end, so that the temporary copy is removed


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: install-update <package> <signature>", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("install-update must run as root (sudo)", file=sys.stderr)
        return 2
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, _stop)
    try:
        return install(argv[0], argv[1])
    except (Refused, OSError, subprocess.SubprocessError) as e:
        print(f"NOT installed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

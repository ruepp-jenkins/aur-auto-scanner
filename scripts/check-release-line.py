#!/usr/bin/env python3
"""Guard for the release workflow: can installations get to this version? ("Version lines" in docs/maintainers.md)

    check-release-line.py vX.Y.Z [--published]

Fails when the release could not update within its own line, or when it opens a new line and the last release of the
line before does not allow that line yet: nobody would ever be offered the new one. Prints the tag of that stepping
release when there is one. With --published (the workflow; needs `gh`) that release must also reach everybody: not a
draft or pre-release, and with the package and its signature. Needs the git history (tags).
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ("aur-auto-scanner.pkg.tar.zst", "aur-auto-scanner.pkg.tar.zst.sshsig")  # what the app needs
OLD_NAME_ASSETS = ("cachy-security-scanner.pkg.tar.zst", "cachy-security-scanner.pkg.tar.zst.sshsig")  # before 0.3.0
RENAMED = (0, 3)
FIRST_LINE = (0, 2)  # earlier versions had no lines
HELPER = "src/aur_auto_scanner/install_update.py"
OLD_HELPER = "src/cachy_sec/install_update.py"  # in tags before 0.3.0


def version(tag: str) -> tuple[int, ...] | None:
    return tuple(int(x) for x in tag[1:].split(".")) if re.fullmatch(r"v\d+\.\d+(\.\d+)*", tag) else None


def max_line(source: str) -> tuple[int, int] | None:
    m = re.search(r"^MAX_LINE = \((\d+), (\d+)\)", source, re.M)
    return (int(m.group(1)), int(m.group(2))) if m else None


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout


def problem(tag: str, source: str, tags: list[str], source_of) -> tuple[str, str]:
    """(why the release must not be built or "", tag of the stepping release or "")."""
    this = version(tag)
    if this is None:
        return f"{tag} is no version tag like v0.2.0", ""
    line, own = this[:2], max_line(source)
    if own is None or own < line:
        return f"MAX_LINE in {HELPER} is {own}: {tag} could not even update within its own line", ""
    if line <= FIRST_LINE:
        return "", ""
    earlier = [t for t in tags if (v := version(t)) and v[:2] < line]
    if not earlier:
        return f"no release before line {line[0]}.{line[1]} found (git fetch --tags)", ""
    step = max(earlier, key=version)
    allowed = max_line(source_of(step))
    if allowed is None or allowed < line:
        return (f"{step}, the newest release before this line, only allows {allowed}: first publish a normal release of "
                f"that line with MAX_LINE = ({line[0]}, {line[1]})"), step
    return "", step


def unpublished(step: str, info: dict) -> str:
    """Why installations would not be offered the stepping release, or "". `info`: gh release view --json."""
    if info.get("isDraft") or info.get("isPrerelease"):
        return f"{step} is a draft or pre-release: not everybody would get it"
    wanted = OLD_NAME_ASSETS if (version(step) or ())[:2] < RENAMED else ASSETS
    missing = [n for n in wanted if n not in [a.get("name") for a in info.get("assets", [])]]
    return f"the release {step} has no {' and no '.join(missing)}: its release workflow did not finish" if missing else ""


def release_info(tag: str) -> dict:
    p = subprocess.run(["gh", "release", "view", tag, "--json", "isDraft,isPrerelease,assets"], capture_output=True,
                       text=True, cwd=ROOT)
    if p.returncode != 0:
        sys.exit(f"error: no release for {tag}: {p.stderr.strip()}")
    return json.loads(p.stdout)


def main() -> None:
    published = "--published" in sys.argv[2:]
    if len(sys.argv) != (3 if published else 2):
        sys.exit(__doc__)
    why, step = problem(sys.argv[1], (ROOT / HELPER).read_text(), git("tag").split(),
                        lambda t: git("show", f"{t}:{OLD_HELPER if version(t)[:2] < RENAMED else HELPER}"))
    if not why and step and published:
        why = unpublished(step, release_info(step))
    if why:
        sys.exit(f"error: {why}")
    print(step)


if __name__ == "__main__":
    main()

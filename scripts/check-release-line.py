#!/usr/bin/env python3
"""Guard for the release workflow: can installations get to this version? ("Version lines" in docs/maintainers.md)

    check-release-line.py vX.Y.Z

Fails when the release could not update within its own line, or when it opens a new line and the last release of the
line before does not allow that line yet: nobody would ever be offered the new one. Prints the tag of that stepping
release when there is one, so that the workflow can make sure it is no pre-release. Needs the git history (tags).
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRST_LINE = (0, 2)  # earlier versions had no lines
HELPER = "src/cachy_sec/install_update.py"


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


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    why, step = problem(sys.argv[1], (ROOT / HELPER).read_text(), git("tag").split(),
                        lambda t: git("show", f"{t}:{HELPER}"))
    if why:
        sys.exit(f"error: {why}")
    print(step)


if __name__ == "__main__":
    main()

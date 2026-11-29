"""The way from versions before 0.2.0 to the pacman-only updates. Goes away with 0.3.0.

Such a version downloaded this code into the home folder and runs it on top of its old package. All it can do from here
is install the new package; nothing is downloaded into the home folder as code any more.
"""
from __future__ import annotations

from pathlib import Path

from . import install_update

SUDO, PYTHON = "/usr/bin/sudo", "/usr/bin/python"
EXPLANATION = ("Updates now come as a normal pacman package. Your installed package is older than this program, which "
               "your old version downloaded into your home folder. Install the new package once; from then on only "
               "pacman holds the program. Until then it keeps scanning, but gets no further updates.")


def install_command(package: Path, signature: Path) -> list[str]:
    """The old package has no install-update yet: root runs the same source. It checks its own copy of the package, so
    the file cannot be swapped between check and installation. (The source comes from the home folder this one time,
    like everything this version runs.)"""
    source = Path(install_update.__file__).read_text()
    return [SUDO, PYTHON, "-I", "-c", source, str(package), str(signature)]

"""Open a terminal window for something the user has to watch (a scan, or the installation of an update)."""
from __future__ import annotations

import os
import shutil
import subprocess

# (terminal, arguments that precede the command)
TERMINALS: list[tuple[str, list[str]]] = [
    ("xdg-terminal-exec", []),
    ("konsole", ["-e"]),
    ("gnome-terminal", ["--"]),
    ("xfce4-terminal", ["-x"]),
    ("kitty", []),
    ("alacritty", ["-e"]),
    ("foot", []),
    ("wezterm", ["start", "--"]),
    ("xterm", ["-e"]),
]

# Arguments: installed version, new version, then the command to run. The header says what asks for the password.
UPDATE_SCRIPT = r'''old=$1 new=$2
shift 2
line='------------------------------------------------------------'
echo "$line"
echo " CachyOS Security Scanner - update"
echo "$line"
echo " Installed version : $old"
echo " New version       : $new"
echo " Source            : GitHub release v$new of this project"
echo " Signature         : valid (checked after the download)"
echo "$line"
echo " Next: your password for sudo. The package is then checked once"
echo " more as root, and pacman asks before it installs anything."
echo " To cancel, press Ctrl+C or close this window."
echo "$line"
echo
"$@"
rc=$?
echo
if [ "$rc" = 0 ]; then
    echo "Done. The app restarts by itself."
else
    echo "NOT installed (exit $rc). If packages could not be downloaded, update the system first: sudo pacman -Syu"
fi
read -r -p "Press Enter to close."
'''


def find_terminal() -> tuple[str, list[str]] | None:
    for name, args in TERMINALS:
        path = shutil.which(name)
        if path:
            return path, args
    return None


def update_command(command: list[str], old: str, new: str) -> list[str] | None:
    term = find_terminal()
    if term is None:
        return None
    binary, pre = term
    return [binary, *pre, "bash", "-c", UPDATE_SCRIPT, "update", old, new, *command]


def run_update(command: list[str], old: str, new: str) -> bool:
    """Run the installation in a new terminal window; False if none could be opened. Only for a package whose
    signature was just verified (updater.download): the header says so."""
    argv = update_command(command, old, new)
    if argv is None:
        return False
    # its own scope: restarting the app after the installation must not close the terminal
    if shutil.which("systemd-run") and os.environ.get("XDG_RUNTIME_DIR"):
        argv = ["systemd-run", "--user", "--scope", "--collect", "--quiet", "--", *argv]
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "CACHY_SEC_SUPERVISED")}
    try:
        subprocess.Popen(argv, env=env, start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, cwd=os.path.expanduser("~"))
    except OSError:
        return False
    return True

"""Heuristics for "the user is gaming right now" and "running on battery"."""
from __future__ import annotations

from pathlib import Path

from .scanners.base import run

# Process names (comm, max 15 chars) that indicate an active gaming session.
GAMING_PROCS = {"gamescope", "gamescope-wl", "gamescopereaper"}
LUTRIS_PREFIX = "lutris-wrapper"  # may carry a suffix: Lutris can rename the process to "lutris-wrapper: <game>"
# Steam starts every game as `reaper SteamLaunch AppId=... -- game`. The name alone is not enough: other programs are
# called reaper, too (e.g. the REAPER audio workstation, which would count as a game all day).
STEAM_REAPER, STEAM_LAUNCH = "reaper", b"SteamLaunch"
# The GameMode daemon is not in that set: once started it stays until logout, so it is asked whether it is in use.
GAMEMODE_DAEMON = "gamemoded"


def _comms(proc: Path = Path("/proc")) -> set[str]:
    names: set[str] = set()
    for d in proc.iterdir():
        if d.name.isdigit():
            try:
                names.add((d / "comm").read_text(errors="replace").strip())
            except OSError:
                continue
    return names


def _steam_game_running(proc: Path) -> bool:
    for d in proc.iterdir():
        if d.name.isdigit():
            try:
                if ((d / "comm").read_text(errors="replace").strip() == STEAM_REAPER
                        and STEAM_LAUNCH in (d / "cmdline").read_bytes().split(b"\0")):
                    return True
            except OSError:
                continue
    return False


def gamemode_in_use() -> bool:
    """`gamemoded -s` says "gamemode is active" while a game has GameMode requested. No answer counts as not gaming,
    so that a broken GameMode can never stop the scans."""
    code, out = run([GAMEMODE_DAEMON, "-s"], 2)  # short: it is also asked on the GUI thread
    return code == 0 and "gamemode is active" in out


def gaming_active(proc: Path = Path("/proc")) -> bool:
    try:
        names = _comms(proc)
        if names & GAMING_PROCS or any(n.startswith(LUTRIS_PREFIX) for n in names) or (STEAM_REAPER in names and _steam_game_running(proc)):
            return True
    except OSError:
        return False
    return GAMEMODE_DAEMON in names and gamemode_in_use()


def on_battery(supply: Path = Path("/sys/class/power_supply")) -> bool:
    try:
        mains = [p for p in supply.iterdir() if (p / "type").read_text().strip() == "Mains"]
        if not mains:
            return False
        return all((p / "online").read_text().strip() == "0" for p in mains)
    except OSError:
        return False

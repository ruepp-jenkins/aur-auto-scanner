"""Automatic scans that gaming mode holds back: remembered until they ran, and only for a limited time. No Qt.

Gaming mode is recognised by process names, which anything can imitate. So it may only postpone a scan, never drop it:
after MAX_WAIT_S the scan runs although a game still seems to be running. Kept in a file, so that quitting the app or
shutting down after playing does not lose it.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

PACKAGES, BINARIES = "packages", "binaries"
MAX_WAIT_S = 6 * 3600


def _path() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "cachy-security-scanner" / "deferred-scans.json"


class Deferred:
    def __init__(self) -> None:
        self.items: dict[str, dict] = {}  # kind -> {"since": time of the oldest waiting trigger, "triggers": [...]}
        try:
            data = json.loads(_path().read_text())
            for kind in (PACKAGES, BINARIES):
                if kind in data:
                    since, triggers = float(data[kind]["since"]), [str(t) for t in data[kind]["triggers"]]
                    self.items[kind] = {"since": since, "triggers": triggers, "adds": 0}
        except (OSError, ValueError, TypeError, KeyError):
            pass  # missing or broken: nothing is waiting

    def add(self, kind: str, trigger: str) -> None:
        """A later trigger does not restart the clock: the first one that waits decides when the limit is reached."""
        item = self.items.setdefault(kind, {"since": time.time(), "triggers": [], "adds": 0})
        item["adds"] += 1
        if trigger not in item["triggers"]:
            item["triggers"].append(trigger)
        self._save()

    def mark(self, kind: str) -> int:
        """What is waiting right now; hand it to drop() when a scan started now has succeeded."""
        return self.items.get(kind, {}).get("adds", 0)

    def drop(self, kind: str, mark: int | None = None) -> None:
        """With a mark: keep the entry if something was added since then (that scan does not cover it)."""
        if mark is not None and self.mark(kind) != mark:
            return
        if self.items.pop(kind, None) is not None:
            self._save()

    def triggers(self, kind: str) -> list[str]:
        return list(self.items.get(kind, {}).get("triggers", []))

    def overdue(self, kind: str) -> bool:
        if kind not in self.items:
            return False
        waited = time.time() - self.items[kind]["since"]
        return not 0 <= waited < MAX_WAIT_S  # a time in the future (clock set back) must not extend the wait

    def _save(self) -> None:
        try:
            p = _path()
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.items))
            tmp.replace(p)
        except OSError:
            pass  # still remembered while the app runs

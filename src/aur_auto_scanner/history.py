"""Scan history: one JSON file per package scan, one text log per binary (clamd) scan.

Plain files in the user's data directory so they can be read, copied or deleted without the app.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .scanners.base import CLEAN, CRITICAL, ERROR, WARNING, Finding, ScanResult

LOG_CAP = 200_000
SKIPPED = "skipped"
UNKNOWN = "unknown"


def history_dir() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "aur-auto-scanner" / "history"


@dataclass
class Entry:
    path: Path
    started: str
    kind: str  # "packages" | "binaries"
    trigger: str
    status: str
    summary: str
    duration_s: float = 0.0

    def first_package(self) -> tuple[str, str, list[str]]:
        """(package, version, rule codes) of the first finding that names a package; empty values if there is none.

        Used to prefill the report forms. Package scan entries only (binary logs are plain text)."""
        try:
            data = json.loads(_read(self.path)) if self.path.suffix == ".json" else {}
        except ValueError:
            return "", "", []
        for r in data.get("results", []) if isinstance(data, dict) else []:
            for f in r.get("findings", []):
                if isinstance(f, dict) and isinstance(f.get("package"), str) and f["package"]:
                    codes = [str(x[0]) for x in f.get("rules", []) if isinstance(x, list) and x]
                    return f["package"], str(f.get("version") or ""), codes
        return "", "", []

    def log_text(self) -> str:
        """Everything worth showing in the viewer for this entry."""
        if self.path.suffix == ".log":
            return _read(self.path)
        try:
            data = json.loads(_read(self.path))
        except ValueError:
            return "(unreadable history file)"
        out = [f"Started:  {data.get('started')}", f"Trigger:  {data.get('trigger')}", f"Process:  {data.get('pid', '?')}",
               f"Duration: {data.get('duration_s')}s", f"Status:   {data.get('status')}", f"Summary:  {data.get('summary')}", ""]
        for r in data.get("results", []):
            out.append(f"===== {r.get('backend')} – {r.get('status')} =====")
            for f in r.get("findings", []):
                out.append(f"[{f.get('severity')}] {f.get('title')}")
                for ln in (f.get("detail") or "").splitlines():
                    out.append(f"    {ln}")
            if r.get("message"):
                out.append(r["message"])
            if r.get("update_log"):
                out += ["", "--- update ---", r["update_log"]]
            if r.get("log"):
                out += ["", "--- output ---", r["log"]]
            out.append("")
        return "\n".join(out)


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except OSError as e:
        return f"(cannot read {p}: {e})"


def _stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%S")


def _result_dict(r: ScanResult) -> dict:
    return {"backend": r.backend, "status": r.status, "message": r.message[-LOG_CAP:], "log": r.log[-LOG_CAP:],
            "update_log": r.update_log[-LOG_CAP:],
            "findings": [{"severity": f.severity, "title": f.title, "source": f.source, "package": f.package,
                          "detail": f.detail, "files": f.files,
                          "version": f.version, "codes": f.codes,
                          "rules": [list(r) for r in f.rules], "rule_files": f.rule_files}
                         for f in r.findings]}


def _result_summary(r: ScanResult) -> str:
    if r.status == CLEAN:
        return "No threats found"
    if r.findings:
        n = len(r.findings)
        return f"{n} finding{'s' if n != 1 else ''}"
    return (r.message or r.status).splitlines()[0][:200] if (r.message or r.status) else r.status


def _write(d: Path, name: str, data: dict) -> Path:
    p = d / name
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1))
    tmp.replace(p)
    return p


def record(report, trigger: str, started: float, duration_s: float, keep: int = 200) -> list[Path]:
    """Persist a package scan: one entry per scanner (plus one for a skipped scan).

    Never raises: history must not break scanning.
    """
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started))
    stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime(started))
    base = {"started": when, "trigger": trigger, "pid": os.getpid()}  # pid: two different pids = two running instances
    paths: list[Path] = []
    try:
        d = history_dir()
        d.mkdir(parents=True, exist_ok=True)
        if report.skipped:
            paths.append(_write(d, f"{stamp}-skipped.json", {**base, "kind": "packages", "status": SKIPPED,
                                                              "summary": report.summary(),
                                                              "duration_s": round(duration_s, 1), "results": []}))
        for r in report.results:
            paths.append(_write(d, f"{stamp}-{r.backend}.json", {**base, "kind": r.backend, "status": r.status,
                                                                 "summary": _result_summary(r),
                                                                 "duration_s": round(r.duration_s, 1),
                                                                 "results": [_result_dict(r)]}))
        prune(keep)
    except OSError:
        pass
    return paths


def new_binary_log_path() -> Path:
    d = history_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{_stamp()}-binaries.log"


def _binary_status(text: str) -> tuple[str, str]:
    m = re.search(r"Result: no threats found(?: \((\d+) file\(s\))?", text)
    if m:
        return CLEAN, "No threats found" + (f" ({m.group(1)} unreadable file(s) skipped)" if m.group(1) else "")
    if "Result: THREATS FOUND" in text:
        return CRITICAL, "Threats found – see log"
    if "Result: cancelled" in text:
        return SKIPPED, "Cancelled – replaced by a newer scan"
    if "Result: scan failed" in text:
        return ERROR, "Scan failed – see log"
    return UNKNOWN, "No result yet (still running, or the window was closed early)"


def _stamp_to_display(name: str) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.strptime(name[:15], "%Y%m%dT%H%M%S"))
    except ValueError:
        return name


_cache: dict[tuple[str, int, int], Entry] = {}  # (path, mtime_ns, size) -> parsed entry; keeps polling cheap


def list_entries() -> list[Entry]:
    """Newest first. Unchanged files are served from a cache so the viewer can poll often."""
    d = history_dir()
    entries: list[Entry] = []
    try:
        files = sorted(d.iterdir(), reverse=True)
    except OSError:
        return []
    live: set[tuple[str, int, int]] = set()
    for p in files:
        if p.suffix not in (".json", ".log"):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        key = (str(p), st.st_mtime_ns, st.st_size)
        live.add(key)
        if key not in _cache:
            _cache[key] = _parse(p)
        entries.append(_cache[key])
    for k in [k for k in _cache if k not in live]:
        del _cache[k]
    return entries


def _parse(p: Path) -> Entry:
    if p.suffix == ".json":
        try:
            data = json.loads(_read(p))
            return Entry(p, data.get("started", _stamp_to_display(p.name)), data.get("kind", "packages"),
                         data.get("trigger", ""), data.get("status", UNKNOWN), data.get("summary", ""),
                         float(data.get("duration_s", 0)))
        except (ValueError, TypeError):
            return Entry(p, _stamp_to_display(p.name), "packages", "", UNKNOWN, "(unreadable)")
    text = _read(p)
    status, summary = _binary_status(text)
    m = re.search(r"\[trigger: ([^\]\n]+)\]", text[:300])  # scheduled scans name their trigger; terminal scans are manual
    return Entry(p, _stamp_to_display(p.name), "binaries", m.group(1) if m else "manual", status, summary)


def prune(keep: int) -> None:
    keep = max(10, keep)
    files = sorted((p for p in history_dir().iterdir() if p.suffix in (".json", ".log")), reverse=True)
    for p in files[keep:]:
        p.unlink(missing_ok=True)


def clear() -> int:
    n = 0
    try:
        for p in history_dir().iterdir():
            if p.suffix in (".json", ".log", ".tmp"):
                p.unlink(missing_ok=True)
                n += 1
    except OSError:
        pass
    return n

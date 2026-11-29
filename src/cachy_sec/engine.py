"""Orchestration: pick backends, honour skip rules, run scans, summarise. No Qt in here."""
from __future__ import annotations

import time
from dataclasses import dataclass

from . import gaming
from .scanners.aur_malware_check import AurMalwareCheck
from .scanners.aur_scan import AurScan
from .scanners.base import CLEAN, CRITICAL, ERROR, USABLE, Finding, ScanResult, Scanner, set_low_priority, worst
from .scanners.blocklist import CommunityBlocklist
from .settings import Settings


def enabled_scanners(s: Settings) -> list[Scanner]:
    pairs = [(s.use_aur_malware_check, lambda: AurMalwareCheck(s)),
             (s.use_aur_scan, lambda: AurScan(s.ignored_findings, s.use_false_positive_list, s)),
             (s.use_community_blocklist, CommunityBlocklist)]
    return [make() for on, make in pairs if on]


GAMING = "gaming mode active"


def skip_reason(s: Settings, *, manual: bool, ignore_gaming: bool = False) -> str | None:
    """Why an automatic scan must not run now; manual scans are never skipped. `ignore_gaming`: the scan has waited
    for the end of a game as long as it may (see deferred.py)."""
    if manual:
        return None
    if not ignore_gaming and s.skip_in_gaming_mode and gaming.gaming_active():
        return GAMING
    if s.skip_on_battery and gaming.on_battery():
        return "running on battery"
    return None


@dataclass
class Report:
    results: list[ScanResult]
    skipped: str | None = None

    @property
    def status(self) -> str:
        return worst(self.results)

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.results for f in r.findings]

    @property
    def notes(self) -> list[str]:
        return [n for r in self.results for n in r.notes]

    @property
    def kind(self) -> str:
        """Notification/icon class: "bad" (findings, or any enabled scanner failed to run), "info" (skipped), else "good"."""
        if self.skipped:
            return "info"
        if self.findings or not self.results or any(r.status not in USABLE for r in self.results):
            return "bad"
        return "good"

    @property
    def icon_status(self) -> str | None:
        """History status that represents this report (tray icon); None for a skipped scan, which changes nothing."""
        if self.skipped:
            return None
        if self.findings:
            crit = any(f.severity == CRITICAL for f in self.findings) or any(r.status == CRITICAL for r in self.results)
            return "critical" if crit else "warning"
        if not self.results or any(r.status not in USABLE for r in self.results):
            return "error"
        return "clean"

    def summary(self) -> str:
        if self.skipped:
            later = " – it is caught up later" if self.skipped == GAMING else ""
            return f"Scan skipped: {self.skipped}{later}"
        if not self.results:
            return "No AUR scanner enabled. Enable one in Settings."
        if self.findings:
            n = len(self.findings)
            who = ", ".join(r.backend for r in self.results if r.findings)  # which scanner(s) reported it
            return f"{n} finding{'s' if n != 1 else ''} from {who} – review before using the affected software"
        ran = [r for r in self.results if r.status in USABLE]
        problems = [r for r in self.results if r.status not in USABLE]
        if not problems:
            return "No threats found (" + ", ".join(r.backend for r in ran) + ")"
        # an enabled scanner that could not run means incomplete protection: report it as an error
        head = "Scan incomplete" if ran else "Scan failed"
        return f"{head}: " + "; ".join(f"{r.backend}: {r.message}" for r in problems)[:300]


def finding_key(f: Finding) -> tuple:
    """What makes two findings of consecutive scans the same one (the order of the detail lines does not matter)."""
    return (f.source, f.package, f.version, f.severity, f.title, tuple(sorted(f.detail.splitlines())))


def merge_findings(previous: dict[str, list[Finding]], report: Report) -> tuple[dict[str, list[Finding]], list[str]]:
    """(current findings per scanner, scanners whose findings are carried over from an earlier scan).

    A scanner that failed says nothing about its earlier findings, so they stay: an error must never look like
    "clean". The same holds for a skipped scan and for an internal error, which cover every scanner.
    """
    if report.skipped or any(r.backend == "internal" for r in report.results):
        return dict(previous), [] if report.skipped else sorted(previous)
    current: dict[str, list[Finding]] = {}
    carried: list[str] = []
    for r in report.results:
        if r.findings:
            current[r.backend] = r.findings
        elif r.status not in USABLE and previous.get(r.backend):
            current[r.backend] = previous[r.backend]
            carried.append(r.backend)
    return current, carried


def refresh_lists(s: Settings, force: bool = False) -> dict[str, str]:
    """Download the community lists the settings use (skipped while the cached copy is fresh). Never raises."""
    from . import blocklist, fplist  # local: keeps engine importable without the list modules during tests

    out: dict[str, str] = {}
    try:
        if s.use_community_blocklist:
            out["blocklist"] = blocklist.refresh(force)[1]
        if s.use_aur_scan and s.use_false_positive_list:
            out["false-positives"] = fplist.refresh(force)[1]
    except Exception as e:  # noqa: BLE001 - a failed download must never break the app
        out["error"] = str(e)
    return out


def refresh_all_lists() -> dict[str, tuple[bool, str]]:
    """Download both community lists right now (the settings dialog's button): forced, whatever the switches say."""
    from . import blocklist, fplist

    out: dict[str, tuple[bool, str]] = {}
    for name, mod in (("community blocklist", blocklist), ("false-positive list", fplist)):
        try:
            out[name] = mod.refresh(True)
        except Exception as e:  # noqa: BLE001 - a failed download must never break the dialog
            out[name] = (False, str(e))
    return out


def run_scan(s: Settings, *, manual: bool = False, ignore_gaming: bool = False) -> Report:
    reason = skip_reason(s, manual=manual, ignore_gaming=ignore_gaming)
    if reason:
        return Report([], skipped=reason)
    set_low_priority(s.low_priority_scans)
    results: list[ScanResult] = []
    for sc in enabled_scanners(s):  # every enabled scanner gets its own result, even when it cannot run
        t0 = time.monotonic()
        if not sc.available():
            reason = sc.unavailable_reason()
            results.append(ScanResult(sc.name, ERROR, [], f"not available: {reason}", log=f"Not run: {reason}"))
            continue
        if s.update_sources_before_scan:
            try:
                sc.update()
            except Exception as e:  # noqa: BLE001 - a failed update must never block the scan
                Scanner.log_update(sc, f"update failed: {e}")
        else:
            Scanner.log_update(sc, "Update scanner sources before each scan: off (settings)")
        try:
            r = sc.scan()
        except Exception as e:  # noqa: BLE001
            r = ScanResult(sc.name, ERROR, [], str(e), log=f"Scanner crashed: {e}")
        r.duration_s = time.monotonic() - t0
        r.update_log = "\n".join(Scanner.update_lines(sc))
        results.append(r)
    return Report(results)


def infected_packages(report: Report) -> list[str]:
    return sorted({f.package for f in report.findings if f.package and f.severity == CRITICAL})

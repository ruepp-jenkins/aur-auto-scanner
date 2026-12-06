"""Welcome tour: shown at the first start and on request from the settings.

It introduces the independent projects that do the scanning and lets the user choose the basics. The choices are only
taken over with one of the two buttons of the last page; leaving the tour earlier keeps the current settings.
"""
from __future__ import annotations

import copy

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QCheckBox, QDialog, QFrame, QHBoxLayout, QLabel, QMessageBox, QPushButton, QScrollArea,
                               QStackedWidget, QVBoxLayout, QWidget)

from . import fetch_confirm, icons, updater
from .scanners import clamd
from .settings import WEEK_MINUTES, Settings
from .settings_dialog import IntervalEdit

AMC_URL = "https://github.com/lenucksi/aur-malware-check"
AUR_SCAN_URL = "https://github.com/KiefStudioMA/ks-aur-scanner"
CLAMAV_URL = "https://www.clamav.net/"
PROJECT_URL = f"https://github.com/{updater.GITHUB_REPO}"

# "Recommended settings" per scanner: what is changed, and what the popup says about it.
RECOMMENDED: dict[str, dict] = {
    "amc": {
        "title": "aur-malware-check",
        "values": {"amc_check_ioc_files": True, "amc_check_caches": True, "amc_all_time": False,
                   "amc_check_systemd": False, "amc_check_ebpf": False},
        "changes": [
            ("Scanner on", "Finds installed packages that are known to be part of an attack campaign."),
            ("Check for known malware files: on", "Notices files such a campaign left behind. Takes a little longer."),
            ("Check npm, bun, yarn and pnpm caches: on", "Finds the malicious JavaScript packages these attacks "
                                                         "installed. Takes a little longer."),
            ("systemd, eBPF and \"all time\" checks: off", "They raise more false alarms or need root rights to be "
                                                           "useful."),
        ],
        "effects": "Reads more files during a scan. Nothing is changed or removed.",
    },
    "aur_scan": {
        "title": "aur-scan",
        "values": {"use_false_positive_list": True, "aur_scan_fail_on": "high", "aur_scan_min_severity": "all",
                   "aur_scan_rescan": False},
        "changes": [
            ("Scanner on", "Reads the build and install scripts of your AUR packages and looks for suspicious code."),
            ("Community false-positive list: on", "Hides findings that were checked and found harmless."),
            ("Alert from severity \"high\", report all severities", "The balance the app is made for."),
            ("Fetch PKGBUILDs again at every scan: off", "Uses the files your AUR helper already has."),
        ],
        "effects": "This is a heuristic scanner: expect findings that turn out to be harmless. The first scan builds "
                   "the program with Rust, which takes a few minutes (not needed if the AUR package aur-scanner is "
                   "installed).<br><b>Not changed:</b> \"Download and unpack missing packages\". Without it, packages that "
                   "no helper cache holds are not checked. It is your own choice (next page, or the settings): consider it "
                   "when the scan history names skipped packages.",
    },
    "clamd": {
        "title": "ClamAV",
        "values": {"binary_periodic": True, "binary_interval_minutes": WEEK_MINUTES, "binary_low_priority": True,
                   "binary_multiscan": False, "binary_allmatch": False},
        "changes": [
            ("Scan binaries once a week: on", "Finds known malware in installed programs without you having to think "
                                              "of it. If no scan ever ran, the first one starts soon."),
            ("Low priority: on, several threads: off", "The scan stays in the background and does not slow you down."),
        ],
        "effects": "A scan can take a long time and reads many files. The ClamAV daemon (clamav-daemon) has to run and "
                   "uses a lot of memory. The paths to scan stay as they are.",
    },
}


def recommendation_text(which: str) -> str:
    r = RECOMMENDED[which]
    items = "".join(f"<li><b>{what}</b><br>{why}</li>" for what, why in r["changes"])
    return (f"<p>These settings will be made for <b>{r['title']}</b>:</p><ul>{items}</ul>"
            f"<p><b>Effects:</b> {r['effects']}</p>")


def _text(html: str, indent: int = 0) -> QLabel:
    label = QLabel(html)
    label.setTextFormat(Qt.RichText)
    label.setWordWrap(True)
    label.setOpenExternalLinks(True)
    label.setContentsMargins(indent, 0, 0, 0)
    return label


class TourDialog(QDialog):
    def __init__(self, s: Settings, *, scans_wait: bool = False) -> None:
        """scans_wait: first start on a new installation, automatic scans begin when this window is closed."""
        super().__init__()
        self.setWindowTitle("Welcome to AUR Auto Scanner")
        self.setWindowIcon(QIcon(icons.path(icons.APP)))
        self.s = copy.deepcopy(s)
        self.scans_wait = scans_wait
        self.wants_settings = False

        root = QVBoxLayout(self)
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self._page_welcome()
        self._page_role()
        self._page_scanners()
        self._page_lists()
        self._page_when()
        self._page_done()

        if scans_wait:
            note = _text("<i>Automatic scans start after you close this tour.</i>")
            root.addWidget(note)
        row = QHBoxLayout()
        # "Skip tour" sits alone on the left, far from Back and Next, so it is not hit by accident
        self.skip_btn = self._button(row, "Skip tour", self.reject)
        self.skip_btn.setToolTip("Closes the tour and keeps the current settings. You can open it again from the settings.")
        row.addStretch()
        self.step = QLabel()
        self.step.setEnabled(False)
        row.addWidget(self.step)
        row.addSpacing(12)
        self.back_btn = self._button(row, "Back", lambda: self.go(-1))
        self.next_btn = self._button(row, "Next", lambda: self.go(1))
        self.close_btn = self._button(row, "Save and close", self.accept)
        self.settings_btn = self._button(row, "Save and open settings", self._finish_with_settings)
        root.addLayout(row)
        self._update_buttons()
        self.resize(660, 580)

    @staticmethod
    def _button(row: QHBoxLayout, text: str, slot) -> QPushButton:
        b = QPushButton(text)
        b.setAutoDefault(False)
        b.clicked.connect(lambda _=False: slot())
        row.addWidget(b)
        return b

    def _page(self, title: str) -> QVBoxLayout:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setSpacing(10)
        lay.addWidget(_text(f"<h2>{title}</h2>"))
        area.setWidget(inner)
        self.stack.addWidget(area)
        return lay

    def _page_welcome(self) -> None:
        lay = self._page("Welcome")
        lay.addWidget(_text(
            "<p>This app is a tray program around scanners made by <b>independent projects</b>. "
            "They are <b>not part of this project</b>, and all credit for the detection belongs to their authors:</p>"))
        lay.addWidget(_text(
            f"<p><b><a href=\"{AMC_URL}\">aur-malware-check</a></b> by lenucksi<br>"
            "Checks your AUR packages against known attack campaigns.</p>"
            f"<p><b><a href=\"{AUR_SCAN_URL}\">ks-aur-scanner</a></b> (aur-scan) by KiefStudioMA<br>"
            "Analyses build and install scripts for suspicious code.</p>"
            f"<p><b><a href=\"{CLAMAV_URL}\">ClamAV</a></b> by Cisco Talos<br>"
            "Antivirus scanner for installed programs.</p>", indent=12))
        lay.addWidget(_text("<p><b>Thank you</b> to these projects and their contributors for making their tools "
                            "available to everyone.</p>"))
        warning = _text(
            "<p><b>⚠ Use at your own risk.</b> This app is free software under the "
            f"<a href=\"{updater.license_url()}\">MIT License</a>: it comes <b>without any warranty and without "
            "liability</b>. It cannot guarantee that threats are found.<br>"
            f"<a href=\"{PROJECT_URL}\">Project page on GitHub</a></p>")
        warning.setObjectName("warning")
        warning.setStyleSheet("QLabel#warning { background: rgba(210, 153, 34, 40); "
                              "border: 1px solid rgba(210, 153, 34, 150); border-radius: 4px; padding: 4px 8px; }")
        lay.addWidget(warning)
        lay.addStretch()

    def _page_role(self) -> None:
        lay = self._page("What this app does")
        lay.addWidget(_text(
            "<p>It runs the scanners on a schedule and <b>notifies you</b> when they find something.</p>"
            "<p>It <b>does not change your system</b> on its own. A package is only removed when you click the button "
            "and confirm. The app keeps its own files (scanners, history, settings) in your home folder. New versions of the app "
            "are announced; installing one is your decision and asks for your password.</p>"))
        lay.addWidget(_text(
            "<h3>The one exception: our own list</h3>"
            "<p>The app compares your installed packages itself with a <b>blocklist maintained in this project's "
            "repository</b>. It is meant for <b>emergencies</b>: to react quickly when a new list of compromised "
            "packages appears, before the scanners know it. It does not replace them.</p>"))
        lay.addWidget(_text("<p>A clean result is never a guarantee.</p>"))
        lay.addStretch()

    def _scanner_choice(self, lay: QVBoxLayout, which: str, label: str, checked: bool, about: str) -> QCheckBox:
        row = QHBoxLayout()
        box = QCheckBox(label)
        box.setChecked(checked)
        row.addWidget(box, 1)
        button = QPushButton("Recommended settings…")
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False: self.recommend(which))
        row.addWidget(button)
        lay.addLayout(row)
        lay.addWidget(_text(about, indent=24))
        self.recommend_buttons[which] = button
        return box

    def _page_scanners(self) -> None:
        lay = self._page("Which scanners?")
        self.recommend_buttons: dict[str, QPushButton] = {}
        self.use_amc = self._scanner_choice(
            lay, "amc", "aur-malware-check", self.s.use_aur_malware_check,
            "Known attack campaigns. Few false alarms. A good choice for everyone.")
        self.use_aur_scan = self._scanner_choice(
            lay, "aur_scan", "aur-scan (ks-aur-scanner)", self.s.use_aur_scan,
            "Looks deeper, but <b>reports harmless things too</b>. For users who can judge a build script.")
        ok = clamd.available()
        self.use_clamav = self._scanner_choice(
            lay, "clamd", "ClamAV: scan binaries automatically at regular intervals", self.s.binary_periodic,
            "A scan on request is always available in the tray menu." if ok else
            "<b>ClamAV is not installed.</b> <tt>sudo pacman -S clamav</tt>, then "
            f"<a href=\"{updater.docs_url('setup-clamav.md')}\">set it up</a>.")
        if not ok:
            self.use_clamav.setEnabled(False)
            self.recommend_buttons["clamd"].setEnabled(False)
        lay.addStretch()

    def _page_lists(self) -> None:
        lay = self._page("Community lists and missing packages")
        lay.addWidget(_text("<p>Both lists are maintained in this project's repository, signed, and downloaded from "
                            "GitHub. Using them means trusting the people who maintain them.</p>"))
        self.use_blocklist = QCheckBox("Community blocklist (known malicious AUR packages)")
        self.use_blocklist.setChecked(self.s.use_community_blocklist)
        lay.addWidget(self.use_blocklist)
        lay.addWidget(_text("It only adds warnings. <b>Risk:</b> a wrong entry raises a false alarm, and the list is "
                            "not complete.", indent=24))
        self.use_fp = QCheckBox("Community false-positive list (for aur-scan)")
        self.use_fp.setChecked(self.s.use_false_positive_list)
        lay.addWidget(self.use_fp)
        lay.addWidget(_text("Hides aur-scan findings that were checked and found harmless, for exactly that package "
                            "version. <b>Risk:</b> a wrong or abused entry can <b>hide a real threat</b> (for "
                            "<tt>-git</tt> packages also in newer code with the same version). Every hidden finding is "
                            "noted in the scan log.", indent=24))
        self.fetch_missing = QCheckBox("Download and unpack missing AUR packages (for aur-scan)")
        self.fetch_missing.setChecked(self.s.aur_scan_fetch_missing)
        fetch_confirm.guard(self.fetch_missing)
        lay.addWidget(self.fetch_missing)
        lay.addWidget(_text("<b>Why:</b> aur-scan can only check packages whose build files are still in your AUR "
                            "helper's cache. All others are <b>not scanned</b>. With this option the app downloads and "
                            "unpacks them.<br><b>Risk:</b> this runs the package's PKGBUILD script, inside a sandbox "
                            "without access to your home but with network access. It can download a lot. "
                            f"<a href=\"{updater.docs_url('scanner-lifecycle.md')}\">Details</a>", indent=24))
        self.aur_scan_note = _text("<i>The last two need aur-scan, which is not selected.</i>")
        lay.addWidget(self.aur_scan_note)
        lay.addStretch()
        self.use_aur_scan.toggled.connect(self._aur_scan_toggled)
        self._aur_scan_toggled(self.use_aur_scan.isChecked())

    def _aur_scan_toggled(self, on: bool) -> None:
        self.use_fp.setEnabled(on)
        self.fetch_missing.setEnabled(on)
        self.aur_scan_note.setVisible(not on)

    def _page_when(self) -> None:
        lay = self._page("When to scan?")
        self.on_start = QCheckBox("Scan at start")
        self.on_start.setChecked(self.s.scan_on_start)
        lay.addWidget(self.on_start)
        self.after_pkg = QCheckBox("Scan after package installs and updates (recommended)")
        self.after_pkg.setChecked(self.s.scan_after_pkg_changes)
        lay.addWidget(self.after_pkg)
        row = QHBoxLayout()
        self.periodic = QCheckBox("Scan at regular intervals, every")
        self.periodic.setChecked(self.s.scan_periodic)
        self.interval = IntervalEdit(self.s.interval_minutes, 15, 52 * WEEK_MINUTES)
        self.interval.setEnabled(self.s.scan_periodic)
        self.periodic.toggled.connect(self.interval.setEnabled)
        row.addWidget(self.periodic)
        row.addWidget(self.interval, 1)
        lay.addLayout(row)
        lay.addWidget(_text("<hr><p>Automatic scans can be held back. Scans you start yourself always run.</p>"))
        self.battery = QCheckBox("Skip on battery")
        self.battery.setChecked(self.s.skip_on_battery)
        lay.addWidget(self.battery)
        self.gaming = QCheckBox("Postpone in gaming mode")
        self.gaming.setChecked(self.s.skip_in_gaming_mode)
        lay.addWidget(self.gaming)
        lay.addWidget(_text("<b>Active</b> while a game runs through Steam, Lutris, gamescope or GameMode.<br>"
                            "<b>Not active</b> when only Steam or Lutris is open, and games started in other ways are "
                            "not noticed.<br>A postponed scan runs when the game has ended, after 6 hours at the "
                            "latest. A scan skipped on battery is not caught up.", indent=24))
        lay.addWidget(_text("<hr>"))
        self.autostart = QCheckBox("Start the app at login")
        self.autostart.setChecked(self.s.autostart)
        lay.addWidget(self.autostart)
        lay.addWidget(_text("Nothing starts by itself after the installation. Without this, nothing is scanned after a "
                            "restart until you start the app yourself.", indent=24))
        lay.addStretch()

    def _page_done(self) -> None:
        lay = self._page("Ready")
        self.summary = _text("")
        lay.addWidget(self.summary)
        lay.addWidget(_text(
            "<p>The app now sits in the system tray: right-click the icon to scan, left-click it to see the history.</p>"
            "<p>All options, and a button to show this tour again, are in the settings. "
            f"<a href=\"{updater.docs_url()}\">Help pages</a></p>"))
        lay.addStretch()

    def summary_text(self) -> str:
        s = self.result_settings()
        scanners = [n for on, n in ((s.use_aur_malware_check, "aur-malware-check"), (s.use_aur_scan, "aur-scan"),
                                    (s.use_community_blocklist, "community blocklist")) if on]
        when = [n for on, n in ((s.scan_on_start, "at start"), (s.scan_after_pkg_changes, "after package changes"),
                                (s.scan_periodic, "at regular intervals")) if on]
        binaries = "automatically" if (s.binary_on_start or s.binary_after_pkg_changes or s.binary_with_aur_scans
                                       or s.binary_periodic) else "only on request"
        none = "<p><b>Without a scanner the app cannot find anything.</b></p>" if not scanners else ""
        return (f"<p><b>Package scanners:</b> {', '.join(scanners) or 'none'}<br>"
                f"<b>Automatic package scans:</b> {', '.join(when) or 'none, only on request'}<br>"
                f"<b>Binary scan (ClamAV):</b> {binaries}<br>"
                f"<b>Start at login:</b> {'yes' if s.autostart else 'no, start the app yourself'}</p>{none}")

    def recommend(self, which: str) -> None:
        """Show what the recommendation changes; apply it only when the user agrees."""
        if not self._confirm(f"Recommended settings: {RECOMMENDED[which]['title']}", recommendation_text(which)):
            return
        for key, value in RECOMMENDED[which]["values"].items():
            setattr(self.s, key, value)
        if which == "amc":
            self.use_amc.setChecked(True)
        elif which == "aur_scan":
            self.use_aur_scan.setChecked(True)
            self.use_fp.setChecked(True)
        else:
            self.use_clamav.setChecked(True)

    def _confirm(self, title: str, html: str) -> bool:
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Information)
        box.setTextFormat(Qt.RichText)
        box.setText(html)
        apply_button = box.addButton("Apply", QMessageBox.AcceptRole)
        box.addButton(QMessageBox.Cancel)
        box.setDefaultButton(apply_button)
        box.exec()
        return box.clickedButton() is apply_button

    def go(self, delta: int) -> None:
        self.stack.setCurrentIndex(max(0, min(self.stack.count() - 1, self.stack.currentIndex() + delta)))
        self._update_buttons()

    def _update_buttons(self) -> None:
        i, last = self.stack.currentIndex(), self.stack.count() - 1
        self.step.setText(f"Step {i + 1} of {last + 1}")
        self.back_btn.setVisible(i > 0)
        self.next_btn.setVisible(i < last)
        self.skip_btn.setVisible(i < last)
        self.close_btn.setVisible(i == last)
        self.settings_btn.setVisible(i == last)
        if i == last:
            self.summary.setText(self.summary_text())
        (self.close_btn if i == last else self.next_btn).setDefault(True)

    def _finish_with_settings(self) -> None:
        self.wants_settings = True
        self.accept()

    def result_settings(self) -> Settings:
        s = self.s
        s.use_aur_malware_check = self.use_amc.isChecked()
        s.use_aur_scan = self.use_aur_scan.isChecked()
        if self.use_clamav.isEnabled():
            s.binary_periodic = self.use_clamav.isChecked()
        s.use_community_blocklist = self.use_blocklist.isChecked()
        s.use_false_positive_list = self.use_fp.isChecked()
        s.aur_scan_fetch_missing = self.fetch_missing.isChecked()
        s.scan_on_start = self.on_start.isChecked()
        s.scan_after_pkg_changes = self.after_pkg.isChecked()
        s.scan_periodic = self.periodic.isChecked()
        s.interval_minutes = self.interval.minutes()
        s.skip_on_battery = self.battery.isChecked()
        s.skip_in_gaming_mode = self.gaming.isChecked()
        s.autostart = self.autostart.isChecked()
        s.validate()
        return s

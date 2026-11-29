"""Qt tray application."""
from __future__ import annotations

import sys
import threading
from pathlib import Path

from PySide6.QtCore import Qt, QFileSystemWatcher, QObject, QRunnable, QThreadPool, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QSystemTrayIcon

import time

from . import (about, autostart, bridge, deferred, engine, helpers, history, icons, ignores, notify, remove, report as reports, reset,
               scheduler, singleton, terminal, updater)
from .scanners import clamd
from .scanners.base import ERROR, USABLE, ScanResult
from .settings import Settings, config_path
from .about_dialog import AboutDialog
from .bootstrap import NO_TRAY_EXIT_CODE
from .findings_dialog import FindingsDialog
from .helper_dialog import HelperDialog
from .history_dialog import HistoryDialog
from .report_dialog import ReportDialog
from .settings_dialog import SettingsDialog
from .tour_dialog import TourDialog

TRIGGER = Path("/var/lib/cachy-security-scanner/trigger")  # touched by the pacman hook
RESTART_POLL_MS = 5_000
LISTS_POLL_MS = 10 * 60_000  # how often the age of the community lists is checked
DEFERRED_POLL_MS = 60_000  # how often a scan that waits for the end of a game looks whether it may run
INSTALL_POLL_MS = 5_000  # after an installation was started: has pacman replaced the package?
INSTALL_WATCH_S = 30 * 60
INSTALLED_POLL_MS = 10 * 60_000  # and now and then, for an installation the app did not start


class _Job(QRunnable):
    def __init__(self, fn, done, on_error=None) -> None:
        super().__init__()
        self.fn, self.done, self.on_error = fn, done, on_error

    def run(self) -> None:
        try:
            payload = self.fn()
        except Exception as e:  # noqa: BLE001 - without a result the app would stay "busy" and never restart
            if self.on_error is None:
                raise
            payload = self.on_error(e)
        self.done.emit(payload)


class _Done(QObject):
    emit_report = Signal(object, bool)

    def emit(self, payload) -> None:  # noqa: A003
        self.emit_report.emit(*payload)


class _UpdateJob(QRunnable):
    def __init__(self, sig, prereleases: bool) -> None:
        super().__init__()
        self.sig, self.prereleases = sig, prereleases

    def run(self) -> None:
        self.sig.emit(*updater.check_available(self.prereleases))


class _DownloadSignal(QObject):
    done = Signal(object, str)  # (version, package, signature) or None, and why not
    changed = Signal(str)  # a different version is the newest one now


class _DownloadJob(QRunnable):
    def __init__(self, sig, prereleases: bool, expected: str) -> None:
        super().__init__()
        self.sig, self.prereleases, self.expected = sig, prereleases, expected

    def run(self) -> None:
        try:
            self.sig.done.emit(updater.download(prereleases=self.prereleases, expected=self.expected), "")
        except updater.VersionChanged as e:
            self.sig.changed.emit(e.version)
        except Exception as e:  # noqa: BLE001 - every failure is shown to the user
            self.sig.done.emit(None, str(e))


class _ClickSignal(QObject):
    clicked = Signal(str)  # which history entry to select; emitted from the notification helper thread


# What a click on a notification selects in the scan history: (entry kind or None for any, accepted statuses)
SELECTORS = {"threat": (None, ("warning", "critical")), "error": (None, ("error",)),
             "binary-threat": ("binaries", ("critical",)), "binary-error": ("binaries", ("error",))}


class _BinaryDone(QObject):
    finished = Signal(str, str)

    def emit(self, payload) -> None:  # noqa: A003
        self.finished.emit(*payload)


class _ListsJob(QRunnable):
    def __init__(self, settings, then_scan: bool, sig, force: bool = False) -> None:
        super().__init__()
        self.settings, self.then_scan, self.sig, self.force = settings, then_scan, sig, force

    def run(self) -> None:
        engine.refresh_lists(self.settings, self.force)
        self.sig.done.emit(self.then_scan)


class _ListsSignal(QObject):
    done = Signal(bool)


class _AboutSignal(QObject):
    result = Signal(object, object)  # (the dialog that asked, sections)


class _HelperSignal(QObject):
    result = Signal(object)


class _UpdateSignal(QObject):
    result = Signal(str, str)

    def emit(self, state: str, msg: str) -> None:  # noqa: A003
        self.result.emit(state, msg)


class Tray(QObject):
    def __init__(self, app: QApplication) -> None:
        super().__init__()
        self.settings = Settings.load()
        self.busy = False
        self.binary_busy = False
        self._binary_next: tuple[str, bool, bool] | None = None  # (trigger, manual, ignore_gaming) during a binary scan
        self.deferred = deferred.Deferred()  # automatic scans that wait for the end of a game
        self._scan_trigger, self._scan_ignores_gaming = "", False  # of the package scan that runs
        self._binary_mark = 0  # what was waiting when the running binary scan started
        self._binary_retry_at = 0.0  # a waiting binary scan that failed is not retried before this (monotonic)
        self._last_binary_error = ""
        self.rescan_pending = False
        self._unsaved = False  # True while the last settings save failed
        self.pending_version, self._restart_waited, self._restart_hinted = "", 0, False
        self.relaunch_requested = False  # main() starts the new launcher after the event loop has ended
        self.update_version = ""  # newer release that is offered
        self.update_tray: QSystemTrayIcon | None = None  # second icon while one is offered
        self.update_box = None  # the open "install now?" question
        self._installing = False  # the package is being downloaded
        self._recheck = False  # what the running update check looks for has changed: ask again
        self._watch_until = 0.0
        self._installed_at_start = updater.installed_package_version() if updater.mode() != "source" else None
        self.reset_requested = False  # "Reset everything": main() deletes after the event loop has ended
        self.last_report: engine.Report | None = None
        self.pool = QThreadPool.globalInstance()
        self.done = _Done()
        self.done.emit_report.connect(self._finished)
        self.rm_done = _Done()
        self.rm_done.emit_report.connect(self._removed)
        self._dialogs: list = []
        self.findings_box: FindingsDialog | None = None  # the one findings window; later scans update it
        self.findings: dict[str, list] = {}  # current findings per scanner, to notice what changed
        self._remove_question = None  # an open "remove packages?" question holds back updates of the window
        self._window_update = None
        self.history_dlg = None  # single-instance windows; findings dialogs may be many
        self.settings_dlg = None
        self.report_dlg = None
        self.about_dlg = None
        self.tour_dlg = None
        # A new installation (nothing saved, nothing ever scanned): automatic scans wait for the welcome tour, so that
        # only what the user chose there runs. Existing installations keep scanning while the tour is shown.
        # The marker keeps this so over a restart: a manual scan or a saved setting must not end the waiting.
        self._tour_marker = config_path().with_name("tour-pending")
        self._holding = not self.settings.tour_done and (
            self._tour_marker.is_file() or (not config_path().is_file() and not history.list_entries()))
        if self._holding:
            try:
                self._tour_marker.parent.mkdir(parents=True, exist_ok=True)
                self._tour_marker.touch()
            except OSError:
                pass
        self._held_scans: set[str] = set()  # triggers that arrived meanwhile; they are caught up
        self._held_binary: set[str] = set()

        app.setWindowIcon(QIcon(icons.path(icons.APP)))
        self.tray = QSystemTrayIcon(QIcon(icons.path(icons.APP)), app)
        self.tray.setToolTip("CachyOS Security Scanner")
        self._result_icon = icons.path(icons.APP)  # icon of the last result; shown while no scan runs
        self._idle_tip = "CachyOS Security Scanner"
        self.menu = QMenu()
        def entry(text, slot, theme):  # theme icons follow the desktop style; a missing one just leaves no icon
            act = self.menu.addAction(QIcon.fromTheme(theme), text)
            act.triggered.connect(lambda _checked=False: slot())
            return act

        self.act_scan = entry("Check for compromised packages now", lambda: self.scan(manual=True), "system-search")
        self.act_clam = entry("Scan binaries with ClamAV (clamd)", self.scan_binaries, "security-medium")
        self.act_history = entry("Scan history…", self.open_history, "document-open-recent")
        self.menu.addSeparator()
        self.act_update = entry("Check for app updates", lambda: self.check_update(manual=True), "view-refresh")
        self.act_restart = entry("Restart to apply update", self._restart, "system-reboot")
        self.act_restart.setVisible(False)
        self.act_install = entry("Install update…", self.ask_install, "system-software-update")
        self.act_install.setVisible(False)
        entry("Settings…", self.open_settings, "configure")
        entry("Report a problem…", self.open_report, "tools-report-bug")
        entry("Help", self.open_help, "help-contents")
        entry("About", self.open_about, "help-about")
        entry("Quit", app.quit, "application-exit")
        self.menu.aboutToShow.connect(self._refresh_menu)
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self._tray_activated)
        self.tray.show()

        self.timer = QTimer(self)
        self.timer.timeout.connect(lambda: self.scan(manual=False, trigger="interval"))
        self.debounce = QTimer(self)
        self.debounce.setSingleShot(True)
        self.debounce.timeout.connect(self._pkg_scan_due)
        self.watcher = QFileSystemWatcher(self)
        self.watcher.fileChanged.connect(self._pkg_changed)
        self.watcher.directoryChanged.connect(self._pkg_changed)
        self.upd_sig = _UpdateSignal()
        self.upd_sig.result.connect(self._update_done)
        self.upd_manual = False
        self._update_running = False  # one update job at a time: two installs would write the same folder
        self.restart_timer = QTimer(self)
        self.restart_timer.timeout.connect(self._restart_if_idle)
        self.upd_timer = QTimer(self)
        self.upd_timer.timeout.connect(lambda: self.check_update(manual=False))
        self.upd_timer.start(24 * 3600 * 1000)
        QTimer.singleShot(5_000 if updater.mode() == "bridge" else 30_000, lambda: self.check_update(manual=False))
        self.download_sig = _DownloadSignal()
        self.download_sig.done.connect(self._downloaded)
        self.download_sig.changed.connect(self._version_changed)
        self.install_watch = QTimer(self)
        self.install_watch.timeout.connect(self._watch_installation)
        self.installed_timer = QTimer(self)
        self.installed_timer.timeout.connect(self._check_installed)
        self.installed_timer.start(INSTALLED_POLL_MS)
        self.helper_sig = _HelperSignal()
        self.helper_sig.result.connect(self._helpers_checked)
        self.helper_dlg = None
        if self.settings.tour_done:
            QTimer.singleShot(5_000, self.check_helpers)
        else:  # the AUR helper hint then follows when the tour is closed
            QTimer.singleShot(0, self.open_tour)
        self.about_sig = _AboutSignal()
        self.about_sig.result.connect(self._about_collected)
        self.click_sig = _ClickSignal()
        self.click_sig.clicked.connect(lambda target: self.open_history(select=target))
        self.bin_done = _BinaryDone()
        self.bin_done.finished.connect(self._binary_finished)
        self.bin_timer = QTimer(self)  # periodic binary scans: polled, so a weekly interval survives restarts
        self.bin_timer.timeout.connect(self._binary_poll)
        self.bin_timer.start(10 * 60_000)
        QTimer.singleShot((self.settings.startup_delay_minutes + 5) * 60_000, self._binary_poll)  # not before the start scans
        self._apply_settings()
        autostart.apply(self.settings.autostart)
        # Community lists: always downloaded at start (the startup scan waits for them) and again once they are older
        # than signedlist.STALE_AFTER_S; scans check them too. The timer ticks more often than that because Qt timers
        # stand still while the machine sleeps, and so a failed download is retried soon.
        self.lists_sig = _ListsSignal()
        self.lists_sig.done.connect(self._lists_done)
        self.lists_timer = QTimer(self)
        self.lists_timer.timeout.connect(lambda: self.refresh_lists(False))
        self.lists_timer.start(LISTS_POLL_MS)
        self.deferred_timer = QTimer(self)
        self.deferred_timer.timeout.connect(self._run_deferred)  # started with the start-up scans
        QTimer.singleShot(3000, lambda: self.refresh_lists(True, force=True))

    def _reload_settings(self) -> None:
        """The saved file is the source of truth (another instance or an earlier run may have changed it),
        unless the last save failed: then the in-memory settings are what the user chose."""
        if not self._unsaved:
            fresh = Settings.load_existing()
            if fresh is not None:
                self.settings = fresh

    def refresh_lists(self, then_scan: bool = False, force: bool = False) -> None:
        self.pool.start(_ListsJob(self.settings, then_scan, self.lists_sig, force))

    def _refresh_report_info(self) -> None:
        """Collect the versions that the report links carry. In a thread: it starts other programs."""
        settings = self.settings

        def collect():
            try:
                reports.set_environment(about.report_summary(about.collect(settings)))
            except Exception:  # noqa: BLE001 - the reports then carry only the basics
                pass

        threading.Thread(target=collect, daemon=True).start()

    def _lists_done(self, then_scan: bool) -> None:
        self._refresh_report_info()
        if then_scan:  # the lists are fresh now; give the desktop a moment to finish starting before the load begins
            QTimer.singleShot(self.settings.startup_delay_minutes * 60_000, self._startup_scans)

    def _startup_scans(self) -> None:
        """After the lists are fresh and the start-up delay has passed; also for what waited since an earlier run."""
        self.deferred_timer.start(DEFERRED_POLL_MS)
        self._reload_settings()
        if scheduler.scan_at_startup(self.settings):
            self.scan(manual=False, trigger="startup")
        if scheduler.binary_at_startup(self.settings):
            self.auto_binary_scan("startup")

    def _pkg_scan_due(self) -> None:
        self._reload_settings()
        if scheduler.scan_after_pkg_change(self.settings):
            self.scan(manual=False, trigger="package change")
        if self.settings.binary_after_pkg_changes:
            self.auto_binary_scan("package change")

    def _binary_poll(self) -> None:
        self._reload_settings()
        if scheduler.binary_due(self.settings, clamd.seconds_since_last_success(), clamd.seconds_since_last_scan()):
            self.auto_binary_scan("interval", periodic=True)

    def auto_binary_scan(self, trigger: str, periodic: bool = False, manual: bool = False,
                         ignore_gaming: bool = False) -> None:
        """Scheduled binary scan in the background; the log goes to the history. Respects the gaming/battery skips
        (not when `manual`: the user asked for the package scan that triggers this one); gaming only postpones it. There is no limit on how often
        it runs: a package installed right after a scan must be scanned, too. If a scan is still running, an event
        trigger (package change, start, with a package scan) cancels it and starts a fresh one; the interval trigger
        just waits for it."""
        s = self.settings
        if self._holding and not manual:
            self._held_binary.add(trigger)
            return
        if not clamd.available():
            return
        reason = engine.skip_reason(s, manual=manual, ignore_gaming=ignore_gaming)
        if reason:
            if reason == engine.GAMING:
                self.deferred.add(deferred.BINARIES, trigger)
            return
        if self.binary_busy:
            if not periodic:
                self._binary_next = (trigger, manual, ignore_gaming)
                clamd.cancel_background()  # if it cannot be cancelled (just ending), the new one starts when it ends
            return
        self._binary_mark = self.deferred.mark(deferred.BINARIES)  # covered, but only once the scan has succeeded
        self.binary_busy = True
        self._refresh_tray()
        paths, low = list(s.binary_scan_paths), s.binary_low_priority
        self.pool.start(_Job(lambda: clamd.run_background(paths, low, trigger, self.settings), self.bin_done,
                             lambda e: ("error", f"internal error: {e}")))

    def _refresh_tray(self) -> None:
        """While any scan runs the tray shows the blue app icon (with the magnifier); otherwise the last result."""
        if self.busy or self.binary_busy:
            self.tray.setIcon(QIcon(icons.path(icons.APP)))
            self.tray.setToolTip("CachyOS Security Scanner – scanning…" if self.busy else "CachyOS Security Scanner – binary scan running…")
        else:
            self.tray.setIcon(QIcon(self._result_icon))
            self.tray.setToolTip(self._idle_tip)

    def _binary_finished(self, state: str, msg: str) -> None:
        self.binary_busy = False
        if state in ("clean", "threats"):
            self.deferred.drop(deferred.BINARIES, self._binary_mark)
        elif state != "cancelled":
            self._binary_retry_at = time.monotonic() + scheduler.RETRY_AFTER_FAILURE_S
        nxt, self._binary_next = self._binary_next, None
        if nxt:  # a newer trigger arrived while this scan ran: its result is outdated, scan again
            if state != "cancelled":  # it was finishing anyway; still report what it found
                self._report_binary(state, msg)
            self.auto_binary_scan(nxt[0], manual=nxt[1], ignore_gaming=nxt[2])
            self._refresh_tray()  # the new scan may not have started (skip rules)
            return
        self._report_binary(state, msg)
        self._refresh_tray()

    def _report_binary(self, state: str, msg: str) -> None:
        if state == "cancelled":
            return
        if state in ("clean", "threats"):
            self._last_binary_error = ""
        if state == "threats":
            self._result_icon = icons.for_status("critical")
            self._idle_tip = f"CachyOS Security Scanner – {msg}"
            notify.notify("Binary scan: threats found", msg, kind="bad", urgent=True, on_click=self._click_to("binary-threat"))
        elif state in ("error", "unavailable"):
            if msg != self._last_binary_error:  # the same failure is reported once, not at every retry
                notify.notify("Binary scan did not run", msg, kind="bad", on_click=self._click_to("binary-error"))
            self._last_binary_error = msg
        elif self.settings.notify_when_clean:
            notify.notify("Binary scan finished", msg, kind="good")

    def _apply_settings(self) -> None:
        ms = scheduler.interval_ms(self.settings)
        self.timer.stop()
        if ms:
            self.timer.start(ms)
        for p in (TRIGGER, TRIGGER.parent):
            if p.exists() and str(p) not in self.watcher.files() + self.watcher.directories():
                self.watcher.addPath(str(p))

    def check_update(self, manual: bool, force: bool = False) -> None:
        # in bridge mode nothing can be updated any more without the new package: always look
        if not (manual or force or self.settings.auto_update or updater.mode() == "bridge"):
            return
        if self._update_running:
            return
        self._update_running = True
        self.upd_manual = manual
        self.pool.start(_UpdateJob(self.upd_sig, self.settings.update_prereleases))

    def _update_done(self, state: str, msg: str) -> None:
        self._update_running = False
        if self.pending_version:
            return  # already installed, waiting for the restart
        if self._recheck:  # this answer is for the old settings
            self._recheck = False
            self.check_update(manual=self.upd_manual, force=True)
            return
        if state == "available":
            self._offer_update(msg)
            if self.upd_manual:
                self.ask_install()
            return
        if state == "current":
            self._withdraw_update()
        if self.upd_manual:
            notify.notify("Update check", msg if state == "current" else f"Update check failed: {msg}",
                          kind="good" if state == "current" else "bad")

    def _prereleases_changed(self) -> None:
        """What is offered, or about to be, may be wrong now. A shown offer is replaced by a fresh answer, also with
        automatic checks off; otherwise it would just be gone."""
        offered = bool(self.update_version)
        self._withdraw_update()
        if self._update_running:
            self._recheck = True
        else:
            QTimer.singleShot(0, lambda: self.check_update(manual=False, force=offered))

    def _offer_update(self, version: str) -> None:
        """Menu entry, second tray icon and one notification per version."""
        known = version == self.update_version
        self.update_version = version
        label = "Install the new package" if updater.mode() == "bridge" else "Install update"
        self.act_install.setText(f"{label} {version}…")
        self.act_install.setVisible(True)
        if self.update_tray is None:
            self.update_tray = QSystemTrayIcon(QIcon(icons.path(icons.UPDATE)), self)
            menu = QMenu()
            menu.addAction("Install…").triggered.connect(lambda _checked=False: self.ask_install())
            self.update_tray.setContextMenu(menu)
            self.update_menu = menu  # the tray icon does not own its menu
            self.update_tray.activated.connect(
                lambda reason: self.ask_install() if reason == QSystemTrayIcon.Trigger else None)
        self.update_tray.setToolTip(f"CachyOS Security Scanner – version {version} is available")
        self.update_tray.show()
        if known:
            return
        if updater.mode() == "bridge":
            notify.notify("New package needed", f"Install version {version} with the second tray icon. Until then "
                          "there are no further updates.", kind="info")
        else:
            notify.notify("Update available", f"Version {version} can be installed with the second tray icon or the "
                          "tray menu.", kind="info")

    def _withdraw_update(self) -> None:
        self.update_version = ""
        self.act_install.setVisible(False)
        if self.update_tray is not None:
            self.update_tray.hide()

    def ask_install(self) -> None:
        if not self.update_version or self._installing:
            return
        if self.update_box is not None:
            self._focus(self.update_box)
            return
        text = f"Version {self.update_version} is available (installed: {updater.current_version()})."
        if updater.mode() == "bridge":
            text += "\n\n" + bridge.EXPLANATION
        box = QMessageBox(QMessageBox.Question, "Install update?",
                          text + "\n\nInstall it now? A terminal opens and asks for your password.",
                          QMessageBox.Yes | QMessageBox.No)
        box.setWindowIcon(QIcon(icons.path(icons.APP)))
        box.setInformativeText(f"Or do it yourself in a terminal:\n{updater.manual_command(self.update_version)}")
        box.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        box.setDefaultButton(QMessageBox.Yes)  # the password prompt is the real confirmation

        asked = self.update_version  # exactly this one is installed, even if the offer changes while the box is open

        def answered(result: int) -> None:
            self.update_box = None
            box.deleteLater()
            if result == QMessageBox.Yes.value:
                self._install_update(asked)

        box.finished.connect(answered)
        self.update_box = box
        self._track_dialog(box)
        box.show()

    def _install_update(self, version: str) -> None:
        if self._installing:
            return
        self._installing = True
        notify.notify("Update", "Downloading and checking the package…", kind="info")
        self.pool.start(_DownloadJob(self.download_sig, self.settings.update_prereleases, version))

    def _version_changed(self, version: str) -> None:
        self._installing = False
        self._offer_update(version)
        self.ask_install()  # ask again, for what is there now

    def _downloaded(self, result, error: str) -> None:
        self._installing = False
        if result is None:
            notify.notify("Update failed", error, kind="bad")
            return
        version, package, signature = result
        command = updater.install_command(package, signature)
        if not terminal.run_update(command, updater.current_version(), version):
            self._show_manual_command()
            return
        self._watch_until = time.monotonic() + INSTALL_WATCH_S
        self.install_watch.start(INSTALL_POLL_MS)

    def _show_manual_command(self) -> None:
        box = QMessageBox(QMessageBox.Information, "No terminal found",
                          f"Run this in a terminal to install the update:\n\n{updater.manual_command(self.update_version)}")
        box.setWindowIcon(QIcon(icons.path(icons.APP)))
        box.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        box.setAttribute(Qt.WA_DeleteOnClose)
        self._track_dialog(box)
        box.show()

    def _watch_installation(self) -> None:
        if time.monotonic() > self._watch_until:
            self.install_watch.stop()
        self._check_installed()

    def _check_installed(self) -> None:
        """Did pacman replace the package (by this app or by hand)? Then restart into it once nothing runs."""
        if self.pending_version:
            return
        version = updater.installed_changed(self._installed_at_start)
        if not version:
            return
        self.install_watch.stop()
        self._withdraw_update()
        self.pending_version, self._restart_waited, self._restart_hinted = version, 0, False
        self.act_restart.setText(f"Restart to apply update {version}")
        self.act_restart.setVisible(True)
        notify.notify("Security scanner updated", f"Version {version} was installed and is applied automatically as "
                      "soon as nothing is running.", kind="good")
        self.restart_timer.start(RESTART_POLL_MS)

    def _track_dialog(self, dlg) -> None:
        """Remember an open window (it delays an automatic restart) and forget it when it is gone."""
        self._dialogs.append(dlg)
        dlg.destroyed.connect(lambda *_: dlg in self._dialogs and self._dialogs.remove(dlg))

    def _restart_blocker(self) -> str | None:
        """Why an automatic restart must wait right now, or None if nothing would be interrupted."""
        if self.busy or self.binary_busy:
            return "a scan is running"
        for d in [self.settings_dlg, *self._dialogs]:
            try:
                if d is not None and d.isVisible():
                    return f"the window \"{d.windowTitle()}\" is open"
            except RuntimeError:  # the C++ window is already gone
                continue
        return None

    def _restart_if_idle(self) -> None:
        """Apply a pending update once no package scan or open window would be interrupted."""
        reason = self._restart_blocker()
        label = f"Restart to apply update {self.pending_version}"
        if reason:
            self.act_restart.setText(f"{label} (waiting: {reason})")
            self._restart_waited += RESTART_POLL_MS
            if not self._restart_hinted and self._restart_waited >= 60_000:
                self._restart_hinted = True  # say once why nothing happens
                notify.notify("Update waiting", f"The update is installed but the restart waits because {reason}. "
                              "Close it, or use \"Restart to apply update\" in the tray menu.", kind="info")
            return
        self.restart_timer.stop()
        self._restart()

    def _restart(self) -> None:
        if updater.supervised():
            QApplication.exit(updater.RESTART_EXIT_CODE)
        else:  # e.g. the supervisor of the old package: start the new launcher ourselves
            self.relaunch_requested = True
            QApplication.exit(0)

    def _tray_activated(self, reason) -> None:
        if reason == QSystemTrayIcon.Trigger:  # plain left click
            self.open_history()

    def _refresh_menu(self) -> None:
        ok = clamd.available()
        self.act_clam.setEnabled(ok)
        self.act_clam.setText("Scan binaries with ClamAV (clamd)" if ok else "Scan binaries with ClamAV (clamdscan not installed)")

    def _pkg_changed(self, _path: str) -> None:
        QTimer.singleShot(INSTALL_POLL_MS, self._check_installed)  # the transaction may have updated this app
        if scheduler.anything_after_pkg_change(self.settings):
            self.debounce.start(scheduler.pkg_delay_ms(self.settings))  # coalesce multi-step upgrades
        if TRIGGER.exists() and str(TRIGGER) not in self.watcher.files():
            self.watcher.addPath(str(TRIGGER))

    def _run_deferred(self) -> None:
        """Run what waited for the end of a game: as soon as nothing speaks against it, or although a game still seems
        to run once it has waited deferred.MAX_WAIT_S. Other reasons to wait (battery) still apply."""
        if self._holding or not self.deferred.items:
            return
        self._reload_settings()
        s = self.settings
        for kind, busy, wanted, start in (
                (deferred.PACKAGES, lambda: self.busy,
                 {"package change": s.scan_after_pkg_changes, "startup": s.scan_on_start, "interval": s.scan_periodic},
                 lambda t, late: self.scan(manual=False, trigger=t, ignore_gaming=late)),
                (deferred.BINARIES, lambda: self.binary_busy,
                 {"package change": s.binary_after_pkg_changes, "startup": s.binary_on_start,
                  "interval": s.binary_periodic, "with package scan": s.binary_with_aur_scans},
                 lambda t, late: self.auto_binary_scan(t, periodic=t == "interval", ignore_gaming=late))):
            waiting = self.deferred.triggers(kind)
            if not waiting:
                continue
            trigger = next((t for t, on in wanted.items() if on and t in waiting), None)
            if trigger is None:  # switched off meanwhile
                self.deferred.drop(kind)
                continue
            late = self.deferred.overdue(kind)
            if kind == deferred.BINARIES and time.monotonic() < self._binary_retry_at:
                continue
            if not busy() and not engine.skip_reason(s, manual=False, ignore_gaming=late):
                start(trigger, late)

    def scan(self, manual: bool, trigger: str = "manual", ignore_gaming: bool = False) -> None:
        if self._holding and not manual:
            self._held_scans.add(trigger)
            return
        if self.busy:  # only the package scan itself is serialised; binary scans and updates run independently
            if manual:
                notify.notify("Security scan", "A package scan is already running; the result will follow.")
            elif trigger == "package change":
                self.rescan_pending = True  # packages changed mid-scan: scan again afterwards instead of dropping it
            return
        self.busy = True
        self._scan_trigger, self._scan_ignores_gaming = trigger, ignore_gaming
        self._refresh_tray()
        self._reload_settings()
        s = self.settings

        def job():
            started = time.time()
            report = engine.run_scan(s, manual=manual, ignore_gaming=ignore_gaming)
            history.record(report, trigger, started, time.time() - started, s.history_keep)
            return report, manual

        def failed(e: Exception):
            import traceback
            r = ScanResult("internal", ERROR, [], f"internal error: {e}", log=traceback.format_exc())
            return engine.Report([r]), manual

        self.pool.start(_Job(job, self.done, failed))

    def scan_binaries(self) -> None:
        """Open a terminal showing the live clamdscan output; everything else is up to the user."""
        ok, msg = clamd.launch(self.settings.binary_scan_paths, self.settings)
        if not ok:
            notify.notify("Binary scan not started", msg, kind="bad")

    def _finished(self, report: engine.Report, manual: bool) -> None:
        self.busy = False
        self.last_report = report
        if report.skipped == engine.GAMING:
            self.deferred.add(deferred.PACKAGES, self._scan_trigger)
        if not report.skipped:
            self.deferred.drop(deferred.PACKAGES)  # this scan covers whatever waited
            self._refresh_report_info()  # a scan may have updated scanners and lists
            if self.settings.binary_with_aur_scans:
                self.auto_binary_scan("with package scan", manual=manual, ignore_gaming=self._scan_ignores_gaming)
        if self.rescan_pending:
            self.rescan_pending = False
            if scheduler.anything_after_pkg_change(self.settings):  # same wait as any package-change scan
                self.debounce.start(scheduler.pkg_delay_ms(self.settings))
        text = report.summary()
        self._idle_tip = f"CachyOS Security Scanner – {text}"
        st = report.icon_status
        if st:  # a skipped scan leaves the previous icon, so an earlier finding stays visible
            self._result_icon = icons.for_status(st)
            self.act_history.setIcon(QIcon(icons.for_status(st)))  # the menu shows the last result, too
        self._refresh_tray()
        # Automatic scans repeat what is already known quietly: only new or changed findings, or a scan the user
        # started, notify and bring up the window. An open window is always brought up to date.
        known = {engine.finding_key(f) for fs in self.findings.values() for f in fs}
        self.findings, carried = engine.merge_findings(self.findings, report)
        added = any(engine.finding_key(f) not in known for f in report.findings)
        announce = bool(report.findings) and (manual or added)
        if announce:
            notify.notify("Security scanner: possible compromise", text, kind="bad", urgent=True, on_click=self._click_to("threat"))
        failed = report.kind == "bad" and any(r.status not in USABLE for r in report.results)
        if not announce and (failed or (not report.findings and (manual or self.settings.notify_when_clean
                                                                   or report.kind == "bad"))):
            notify.notify("Security scan finished", text, kind=report.kind, urgent=report.kind == "bad",
                          on_click=self._click_to("error") if report.kind == "bad" else None)
        if not report.skipped:
            self._window_update = (report, f"{time.strftime('%H:%M')}, {'manual' if manual else 'automatic'} scan",
                                   carried, announce)
            self._update_findings_window()

    def _open_findings_box(self) -> FindingsDialog | None:
        try:
            return self.findings_box if self.findings_box is not None and self.findings_box.isVisible() else None
        except RuntimeError:  # the C++ window is already gone
            return None

    def _update_findings_window(self) -> None:
        if self._window_update is None or self._remove_question is not None:
            return  # never change the list under an open question; applied when it is answered
        report, scan_info, carried, announce = self._window_update
        self._window_update = None
        findings = [f for fs in self.findings.values() for f in fs]
        pkgs = engine.infected_packages(engine.Report([ScanResult("all", findings=findings)]))
        box = self._open_findings_box()
        if box is not None:
            box.update_findings(report.summary(), findings, pkgs, scan_info, report.notes, carried)
        elif announce:
            box = FindingsDialog(report.summary(), findings, pkgs, self._remove_clicked, self.settings.editor_command,
                                 self._ignore_finding, lambda: self.scan(manual=True, trigger="after ignore"),
                                 scan_info, report.notes)
            box.setAttribute(Qt.WA_DeleteOnClose)
            self._track_dialog(box)  # keeps a reference while open and delays an automatic restart
            self.findings_box = box
            box.destroyed.connect(lambda *_, b=box: self._findings_closed(b))
            box.show()
        if box is not None and announce:
            self._focus(box)

    def _findings_closed(self, box) -> None:
        if self.findings_box is box:
            self.findings_box = None

    def _ignore_finding(self, package: str, version: str, codes: list[str]) -> None:
        try:
            ignores.add(package, version, codes)
        except (ValueError, OSError) as e:
            notify.notify("Ignore failed", str(e), kind="bad")
            return
        notify.notify("Finding ignored", f"{package} {version}: {', '.join(codes)} – reported again after an update.", kind="info")
        # the re-scan (tray state, history) runs once when the findings window is closed

    def _remove_clicked(self, pkgs: list[str]) -> None:
        if self.settings.confirm_before_remove:
            q = QMessageBox(QMessageBox.Question, "Remove packages", "Remove with pacman -Rns?\n\n" + "\n".join(pkgs),
                            QMessageBox.Yes | QMessageBox.No)
            q.setAttribute(Qt.WA_DeleteOnClose)
            q.finished.connect(lambda r: self._remove_answered(pkgs, r == QMessageBox.Yes))
            self._track_dialog(q)
            self._remove_question = q
            q.open()
        else:
            self._do_remove(pkgs)

    def _remove_answered(self, pkgs: list[str], yes: bool) -> None:
        self._remove_question = None
        if yes:
            self._do_remove(pkgs)
        self._update_findings_window()

    def _do_remove(self, pkgs: list[str]) -> None:
        self.pool.start(_Job(lambda: (remove.remove_packages(pkgs), False), self.rm_done,
                             lambda e: ((False, f"internal error: {e}"), False)))

    def _removed(self, result, _manual) -> None:
        done, out = result
        notify.notify("Package removal", "Done." if done else f"Failed: {out}", kind="good" if done else "bad", urgent=not done)
        if done:  # re-check right away so the tray reflects the fix instead of staying red
            self.scan(manual=True, trigger="after removal")

    @staticmethod
    def _focus(dlg) -> None:
        dlg.showNormal()  # un-minimise
        dlg.raise_()
        dlg.activateWindow()

    def _click_to(self, target: str):
        """Callback for notify(): a click opens the scan history with the newest matching entry selected."""
        return lambda: self.click_sig.clicked.emit(target)

    def open_history(self, select: str | None = None) -> None:
        """At most one history window: a second request just brings the existing one to the front.

        select: a key of SELECTORS; the newest matching entry is selected so the cause is visible at once."""
        if self.history_dlg is not None:
            self._focus(self.history_dlg)
        else:
            dlg = self.history_dlg = HistoryDialog()
            dlg.setAttribute(Qt.WA_DeleteOnClose)
            self._track_dialog(dlg)
            dlg.destroyed.connect(lambda *_: setattr(self, "history_dlg", None))
            dlg.show()
        if select in SELECTORS:
            self.history_dlg.select_latest(*SELECTORS[select])

    def open_help(self) -> None:
        QDesktopServices.openUrl(QUrl(updater.docs_url()))  # help of this version's tag on GitHub

    def open_about(self) -> None:
        """Versions and links; one window at a time. The versions are read in a thread (they start other programs)."""
        if self.about_dlg is not None:
            self._focus(self.about_dlg)
            return
        self._reload_settings()
        dlg = AboutDialog()
        dlg.finished.connect(lambda _: (setattr(self, "about_dlg", None), dlg.deleteLater()))
        self.about_dlg = dlg
        self._track_dialog(dlg)
        dlg.show()
        sig, settings = self.about_sig.result, self.settings
        threading.Thread(target=lambda: sig.emit(dlg, about.collect(settings)), daemon=True).start()

    def _about_collected(self, dlg, sections) -> None:
        if dlg is self.about_dlg:  # not closed (or reopened) in the meantime
            dlg.show_info(sections)

    def check_helpers(self) -> None:
        """At start: hint when an AUR helper other than paru is installed (unless switched off). Detection runs in a thread."""
        self._reload_settings()
        if self.tour_dlg is not None or not self.settings.warn_other_aur_helper or self.helper_dlg is not None:
            return  # while the tour is open the hint waits; closing the tour checks again
        sig = self.helper_sig.result
        threading.Thread(target=lambda: sig.emit(helpers.inspect()), daemon=True).start()

    def _helpers_checked(self, info: helpers.Info) -> None:
        if (not info.others or self.helper_dlg is not None or self.tour_dlg is not None
                or not self.settings.warn_other_aur_helper):
            return
        dlg = HelperDialog(info, self._helper_hint_off)
        dlg.finished.connect(lambda _: (setattr(self, "helper_dlg", None), dlg.deleteLater()))
        self.helper_dlg = dlg
        self._track_dialog(dlg)
        dlg.show()

    def open_tour(self) -> None:
        """The welcome tour; never together with the settings window (both write the same settings)."""
        if self.tour_dlg is not None:
            self._focus(self.tour_dlg)
            return
        self._reload_settings()
        dlg = TourDialog(self.settings, scans_wait=self._holding)
        dlg.finished.connect(lambda result: self._tour_closed(dlg, result == TourDialog.Accepted.value))
        self.tour_dlg = dlg
        self._track_dialog(dlg)
        dlg.show()

    def _tour_closed(self, dlg, save_choices: bool) -> None:
        self.tour_dlg = None
        dlg.deleteLater()
        self._reload_settings()
        first_time = not self.settings.tour_done
        if save_choices:
            chosen = dlg.result_settings()
            chosen.warn_other_aur_helper = self.settings.warn_other_aur_helper  # a hint window may have changed it
            self.settings = chosen
        self.settings.tour_done = True
        self._save_settings()
        try:
            self._tour_marker.unlink(missing_ok=True)
        except OSError:
            pass
        self._apply_settings()
        self.refresh_lists(False)
        self._release_held()
        if save_choices and dlg.wants_settings:
            self.open_settings()
            if first_time:
                self.settings_dlg.finished.connect(lambda _: QTimer.singleShot(0, self.check_helpers))
        elif first_time:  # shown again later: the hint had its turn at start
            self.check_helpers()  # the AUR helper hint comes after the tour

    def _release_held(self) -> None:
        """Catch up on the automatic scans that waited for the tour, as far as the chosen settings still want them."""
        self._holding = False
        s = self.settings
        for held, wanted, start in (
                (self._held_scans, {"package change": s.scan_after_pkg_changes, "startup": s.scan_on_start,
                                    "interval": s.scan_periodic},
                 lambda t: self.scan(manual=False, trigger=t)),
                (self._held_binary, {"package change": s.binary_after_pkg_changes, "startup": s.binary_on_start,
                                     "interval": s.binary_periodic},
                 lambda t: self.auto_binary_scan(t, periodic=t == "interval"))):
            trigger = next((t for t, on in wanted.items() if on and t in held), None)
            held.clear()
            if trigger:
                start(trigger)

    def _helper_hint_off(self) -> None:
        self._reload_settings()
        self.settings.warn_other_aur_helper = False
        try:
            self.settings.save()
        except OSError as e:
            notify.notify("Settings could not be saved", str(e), kind="bad")

    def open_report(self) -> None:
        """Choose what to report (false positive, malicious package, program error); one window at a time."""
        if self.report_dlg is not None:
            self._focus(self.report_dlg)
            return
        dlg = ReportDialog()
        dlg.finished.connect(lambda _: (setattr(self, "report_dlg", None), dlg.deleteLater()))
        self.report_dlg = dlg
        self._track_dialog(dlg)
        dlg.show()

    def open_settings(self) -> None:
        """At most one settings window (non-modal, so the tray stays usable). Not while the welcome tour is open."""
        if self.tour_dlg is not None:
            self._focus(self.tour_dlg)
            return
        if self.settings_dlg is not None:
            self._focus(self.settings_dlg)
            return
        self._reload_settings()  # never show (and then re-save) a stale in-memory state
        dlg = SettingsDialog(self.settings)
        dlg.accepted.connect(lambda: self._settings_saved(dlg))  # read the values before the dialog is deleted
        dlg.finished.connect(lambda _: self._settings_closed(dlg))
        dlg.reset_blocker = self._reset_blocker
        self.settings_dlg = dlg  # only after the wiring worked: a half-built window must never be "the" settings window
        dlg.show()

    def _settings_closed(self, dlg) -> None:
        self.settings_dlg = None
        dlg.deleteLater()
        if dlg.wants_reset:
            self._quit_for_reset()
        elif dlg.wants_tour:
            QTimer.singleShot(0, self.open_tour)

    def _reset_blocker(self) -> str | None:
        """A running job would write its files again after they were deleted."""
        if self.busy or self.binary_busy:
            return "A scan is running."
        # not while `install_watch` runs: a closed or cancelled terminal is never reported, and a reset does no harm
        # to an installation (install-update has its own copy once it runs)
        if self._update_running or self._installing:
            return "An app update is being checked or installed."
        return None

    def _quit_for_reset(self) -> None:
        self.reset_requested = True
        for timer in (self.timer, self.debounce, self.restart_timer, self.upd_timer, self.bin_timer,
                      self.lists_timer, self.deferred_timer, self.install_watch, self.installed_timer):
            timer.stop()
        self._withdraw_update()
        self.watcher.blockSignals(True)
        self.tray.hide()
        QApplication.exit(0)  # not quit(): that would first close windows, whose handlers may write files

    def _save_settings(self) -> None:
        try:
            self.settings.save()
            self._unsaved = False
        except OSError as e:  # e.g. read-only or foreign-owned config dir: say so instead of failing silently
            self._unsaved = True
            notify.notify("Settings could not be saved", f"{e}\nThe changes only apply until the app is restarted.",
                          kind="bad", urgent=True)

    def _settings_saved(self, dlg) -> None:
        had_prereleases = self.settings.update_prereleases
        self.settings = dlg.result_settings()
        if self.settings.update_prereleases != had_prereleases:
            self._prereleases_changed()
        self._save_settings()
        self._apply_settings()
        autostart.apply(self.settings.autostart)
        self.refresh_lists(False)  # e.g. a list was just switched on: fetch it now (no-op while the cache is fresh)


def main() -> int:
    if singleton.acquire() is None:
        print("CachyOS Security Scanner is already running.", file=sys.stderr)
        notify.notify("Security scanner", "Already running – look for its icon in the system tray.", kind="info")
        return 0
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("cachy-security-scanner")
    for _ in range(60):  # right after login the panel may not be up yet: wait up to ~60 s
        if QSystemTrayIcon.isSystemTrayAvailable():
            break
        time.sleep(1)
        app.processEvents()
    else:
        print("No system tray available", file=sys.stderr)
        return NO_TRAY_EXIT_CODE
    updater.cleanup_leftover()  # after the lock: no other instance can be running from there
    tray = Tray(app)  # keep the reference
    code = app.exec()
    if tray.reset_requested:
        _finish_reset(tray)
    if tray.relaunch_requested:
        singleton.release()
        if not updater.relaunch():
            notify.notify("Restart needed", "Please start the app again to use the new version.", kind="info")
    return code


def _finish_reset(tray: Tray) -> None:
    """Delete once nothing runs any more; the single-instance lock is still held, so no second app interferes."""
    tray.pool.waitForDone(60_000)  # e.g. a list download that would write its file again
    problems = reset.perform()
    for problem in problems:
        print(f"reset: {problem}", file=sys.stderr)
    if problems:
        notify.notify("Reset incomplete", "\n".join(problems)[:600], kind="bad", urgent=True)
    else:
        notify.notify("Security scanner reset", "Everything was deleted. Start the app again from the application menu.",
                      kind="good")


if __name__ == "__main__":
    sys.exit(main())

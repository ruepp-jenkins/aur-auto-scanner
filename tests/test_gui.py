"""Qt smoke tests, run headless (QT_QPA_PLATFORM=offscreen). Skipped when PySide6 or its system libraries are missing.

They exist because pure-logic tests cannot see wiring bugs, e.g. a widget attribute that shadows a Qt signal.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QCoreApplication, QEvent, QThreadPool, Qt
    from PySide6.QtWidgets import (QAbstractItemView, QApplication, QDialog, QDialogButtonBox, QLabel,
                                   QPushButton)
    HAVE_QT = True
except ImportError:
    HAVE_QT = False

if HAVE_QT:
    from aur_auto_scanner import app as appmod, engine, helpers, history, ignores, notify, settings as st
    from aur_auto_scanner.findings_dialog import FindingsDialog
    from aur_auto_scanner.history_dialog import HistoryDialog
    from aur_auto_scanner.options_dialog import OptionsDialog
    from aur_auto_scanner.settings_dialog import SettingsDialog
    from aur_auto_scanner.scanners import aur_malware_check, aur_scan, blocklist
    from aur_auto_scanner.scanners.base import CLEAN, WARNING, Finding, ScanResult


def pump(until, limit=10.0):
    end = time.time() + limit
    while not until() and time.time() < end:
        QCoreApplication.processEvents()
        time.sleep(0.01)


@unittest.skipUnless(HAVE_QT, "PySide6 (and its system libraries) not available")
class GuiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qapp = QApplication.instance() or QApplication([])

    @classmethod
    def tearDownClass(cls):
        cls.qapp.processEvents()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": t + "/cfg", "XDG_DATA_HOME": t + "/data",
                                           "XDG_CACHE_HOME": t + "/cache", "XDG_RUNTIME_DIR": t, "HOME": t})
        env.start()
        self._trays = []
        self._loose = []
        self.addCleanup(self._cleanup_qt)
        self.ran = []
        ran = self.ran

        class FakeAur(aur_scan.AurScan):
            def available(self): return True
            def update(self): pass
            def scan(self): ran.append("aur_scan"); return ScanResult("aur_scan", CLEAN)

        class FakeAmc(aur_malware_check.AurMalwareCheck):
            def available(self): return True
            def update(self): pass
            def scan(self): ran.append("aur_malware_check"); return ScanResult("aur_malware_check", CLEAN)

        class FakeBl(blocklist.CommunityBlocklist):
            def scan(self): ran.append("blocklist"); return ScanResult("blocklist", CLEAN)

        for p in (env,
                  mock.patch.object(engine, "AurScan", FakeAur), mock.patch.object(engine, "AurMalwareCheck", FakeAmc),
                  mock.patch.object(engine, "CommunityBlocklist", FakeBl),
                  mock.patch.object(notify, "notify"), mock.patch.object(appmod.Tray, "refresh_lists"),
                  mock.patch.object(appmod.Tray, "_refresh_report_info")):
            if p is not env:
                p.start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.tmp.cleanup)

    def test_scan_postponed_by_gaming_is_caught_up(self):
        tray = self._tray()
        gaming = mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=True)
        gaming.start()
        tray.scan(manual=False, trigger="package change")
        pump(lambda: not tray.busy)
        self.assertEqual(self.ran, [])
        self.assertEqual(tray.deferred.triggers("packages"), ["package change"])
        tray._run_deferred()  # still playing: it keeps waiting
        self.assertFalse(tray.busy)
        gaming.stop()
        with mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=False):
            tray._run_deferred()
            pump(lambda: not tray.busy and not tray.deferred.items)
        self.assertIn("aur_malware_check", self.ran)
        self.assertEqual(tray.deferred.items, {})

    def test_scan_runs_during_a_game_after_the_limit(self):
        tray = self._tray()
        with mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=True):
            tray.scan(manual=False, trigger="package change")
            pump(lambda: not tray.busy)
            tray.deferred.items["packages"]["since"] -= appmod.deferred.MAX_WAIT_S
            tray._run_deferred()
            pump(lambda: not tray.busy and not tray.deferred.items)
        self.assertIn("aur_malware_check", self.ran)
        self.assertEqual(tray.deferred.items, {})

    def test_downloading_missing_packages_asks_first(self):
        from aur_auto_scanner import fetch_confirm
        from aur_auto_scanner.tour_dialog import TourDialog
        s = st.Settings(use_aur_scan=True)
        for box_of in (lambda: self._track(SettingsDialog(s)).b_fetch,
                       lambda: self._track(TourDialog(s)).fetch_missing):
            box = box_of()
            with mock.patch.object(fetch_confirm, "confirm", return_value=False) as ask:
                box.click()
                self.assertFalse(box.isChecked())
                ask.assert_called_once()
            with mock.patch.object(fetch_confirm, "confirm", return_value=True) as ask:
                box.click()
                self.assertTrue(box.isChecked())
                box.click()  # switching it off needs no question
                self.assertFalse(box.isChecked())
                ask.assert_called_once()
        self.assertIn("prepare()", fetch_confirm.text())
        self.assertIn("scanner-lifecycle.md#-packages", fetch_confirm.text())

    def test_waiting_binary_scan_stays_until_one_succeeded(self):
        tray = self._tray()
        tray.deferred.add("binaries", "package change")
        tray._binary_mark = tray.deferred.mark("binaries")
        for state in ("cancelled", "error", "unavailable"):
            tray._binary_finished(state, "x")
            self.assertEqual(tray.deferred.triggers("binaries"), ["package change"], state)
        self.assertGreater(tray._binary_retry_at, time.monotonic())
        tray.deferred.add("binaries", "package change")  # arrived while the next scan ran: not covered by it
        tray._binary_finished("clean", "ok")
        self.assertTrue(tray.deferred.triggers("binaries"))
        tray._binary_mark = tray.deferred.mark("binaries")
        tray._binary_finished("clean", "ok")
        self.assertEqual(tray.deferred.items, {})

    def test_unclosed_tour_still_holds_scans_after_a_restart(self):
        tray, tour = self._open_tour()
        tray.scan(manual=True)  # leaves a history entry
        pump(lambda: not tray.busy and tray.last_report is not None)
        again = self._tray(tour=True)
        self.assertTrue(again._holding)
        pump(lambda: again.tour_dlg is not None, 3)
        again.tour_dlg.reject()
        pump(lambda: again.tour_dlg is None, 3)
        self.assertFalse(again._tour_marker.exists())

    def test_tour_shown_again_does_not_bring_the_helper_hint_back(self):
        tray = self._tray()
        with mock.patch.object(tray, "check_helpers") as check:
            tray.open_tour()
            tray.tour_dlg.reject()
            pump(lambda: tray.tour_dlg is None, 3)
        check.assert_not_called()

    def test_reset_asks_and_quits_only_when_confirmed_and_idle(self):
        from PySide6.QtWidgets import QMessageBox
        from aur_auto_scanner import reset_confirm
        tray = self._tray()
        with mock.patch.object(appmod.QApplication, "exit") as leave:
            tray.open_settings()
            with mock.patch.object(reset_confirm, "confirm", return_value=False):
                tray.settings_dlg.reset_button.click()
            self.assertIsNotNone(tray.settings_dlg)
            tray.busy = True
            with mock.patch.object(reset_confirm, "confirm") as ask, mock.patch.object(QMessageBox, "information") as info:
                tray.settings_dlg.reset_button.click()
            ask.assert_not_called()
            info.assert_called_once()
            self.assertFalse(tray.reset_requested)
            tray.busy = False
            with mock.patch.object(reset_confirm, "confirm", return_value=True):
                tray.settings_dlg.reset_button.click()
            pump(lambda: tray.reset_requested, 3)
        leave.assert_called_once_with(0)
        self.assertFalse(tray.deferred_timer.isActive() or tray.upd_timer.isActive())
        self.assertTrue(st.config_path().is_file())  # deleted only after the event loop has ended
        appmod._finish_reset(tray)
        self.assertFalse(st.config_path().parent.exists())
        self.assertIn("Start the app again", appmod.notify.notify.call_args[0][1])
        self.assertIn("Start it again yourself", reset_confirm.text())

    def test_reset_dialog_offers_the_commands_and_deletes_only_on_its_button(self):
        from PySide6.QtGui import QGuiApplication
        from aur_auto_scanner import reset, reset_confirm
        d = self._track(reset_confirm.ResetDialog())
        self.assertTrue(d.commands.isReadOnly())
        self.assertIn("rm -rf -- ", d.commands.toPlainText())
        d.copy_button.click()
        self.assertEqual(QGuiApplication.clipboard().text(), reset.commands())
        self.assertEqual(d.result(), 0)  # copying neither closes nor deletes
        self.assertFalse(d.delete_button.isDefault() or d.delete_button.autoDefault())
        d.delete_button.click()
        self.assertEqual(d.result(), 1)

    def _tray(self, tour: bool = False):
        if not tour:  # most tests are about an installation whose welcome tour is long done
            s = st.Settings.load()
            s.tour_done = True
            s.save()
        tray = appmod.Tray(self.qapp)
        self._trays.append(tray)
        return tray

    def _track(self, dlg):
        """Register a dialog the test created itself, so it is torn down in order."""
        self._loose.append(dlg)
        return dlg

    def _cleanup_qt(self):
        """Tear Qt objects down in order; leaving them to interpreter shutdown can crash the process at exit."""
        QThreadPool.globalInstance().waitForDone(3000)
        for dlg in self._loose:
            if getattr(dlg, "interval_clock", None) is not None:  # HistoryDialog polls
                dlg.interval_clock.stop()
            dlg.close()
            dlg.deleteLater()
        self._loose.clear()
        for tray in self._trays:
            for name in ("interval_clock", "debounce", "upd_timer", "restart_timer", "lists_timer"):
                getattr(tray, name).stop()
            for dlg in (tray.settings_dlg, tray.history_dlg, *tray._dialogs):
                if dlg is not None:
                    dlg.close()
                    dlg.deleteLater()
            tray.tray.hide()
            tray.tray.deleteLater()
            tray.menu.deleteLater()
            tray.deleteLater()
        self._trays.clear()
        for _ in range(3):
            QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
            QCoreApplication.processEvents()

    def test_unticking_a_scanner_is_saved_applied_and_survives_a_restart(self):
        st.Settings(scan_periodic=False, scan_on_start=False, scan_after_pkg_changes=False, use_aur_scan=True).save()
        tray = self._tray()
        tray.open_settings()
        dlg = tray.settings_dlg
        self.assertTrue(dlg.b_scan.isChecked())
        dlg.b_scan.setChecked(False)
        dlg.findChild(QDialogButtonBox).button(QDialogButtonBox.Save).click()
        pump(lambda: tray.settings_dlg is None, 3)
        self.assertFalse(tray.settings.use_aur_scan)  # applied in memory
        self.assertFalse(json.loads(Path(st.config_path()).read_text())["use_aur_scan"])  # and on disk
        tray.scan(manual=True)
        pump(lambda: not tray.busy and tray.last_report is not None)
        self.assertNotIn("aur_scan", self.ran)  # the disabled scanner does not run
        tray2 = self._tray()  # "restart"
        self.assertFalse(tray2.settings.use_aur_scan)
        tray2.open_settings()
        self.assertFalse(tray2.settings_dlg.b_scan.isChecked())
        tray2.settings_dlg.reject()

    def test_settings_window_opens_once_and_cancel_saves_nothing(self):
        st.Settings(scan_periodic=False, scan_on_start=False, scan_after_pkg_changes=False, use_aur_scan=True).save()
        tray = self._tray()
        tray.open_settings()
        first = tray.settings_dlg
        tray.open_settings()  # second request: same window
        self.assertIs(tray.settings_dlg, first)
        first.b_scan.setChecked(False)
        first.reject()
        pump(lambda: tray.settings_dlg is None, 3)
        self.assertTrue(tray.settings.use_aur_scan)
        self.assertTrue(json.loads(Path(st.config_path()).read_text())["use_aur_scan"])

    def test_pending_restart_waits_only_for_visible_windows_and_scans(self):
        tray = self._tray()
        exits = []
        with mock.patch.object(appmod.QApplication, "exit", side_effect=exits.append), \
             mock.patch.object(appmod.updater, "supervised", return_value=True):
            tray.pending_version = "9.9.9"
            # a settings window that was created but never shown (or already closed) must not block the restart
            tray.settings_dlg = self._track(SettingsDialog(st.Settings()))
            self.assertIsNone(tray._restart_blocker())
            # a visible window does
            tray.settings_dlg.show()
            self.assertIn("window", tray._restart_blocker())
            tray._restart_if_idle()
            self.assertEqual(exits, [])
            self.assertIn("waiting", tray.act_restart.text())  # the tray entry says why
            tray.settings_dlg.hide()
            # a running scan does too
            tray.busy = True
            self.assertEqual(tray._restart_blocker(), "a scan is running")
            tray._restart_if_idle()
            self.assertEqual(exits, [])
            tray.busy = False
            tray._restart_if_idle()
            self.assertEqual(exits, [75])  # idle: restart requested
            tray.settings_dlg = None

    def test_a_new_version_is_notified_without_a_window_and_one_click_opens_the_terminal(self):
        from PySide6.QtWidgets import QMessageBox, QSystemTrayIcon
        tray = self._tray()
        with mock.patch.object(appmod.terminal, "run_update", return_value=True) as run, \
             mock.patch.object(QMessageBox, "show") as popup:
            tray.upd_manual = False
            tray._update_done("available", "0.3.0")
            tray._update_done("available", "0.3.0")  # the daily check again: no second notification
            self.assertEqual([c.args[0] for c in appmod.notify.notify.call_args_list], ["Update available"])
            tray.upd_manual = True  # asked with "Check for app updates": say it again
            tray._update_done("available", "0.3.0")
            self.assertEqual(appmod.notify.notify.call_count, 2)
            self.assertTrue(tray.update_tray.isVisible() and tray.act_install.isVisible())
            self.assertIn("0.3.0", tray.act_install.text())
            run.assert_not_called()  # nothing starts by itself
            tray.update_tray.activated.emit(QSystemTrayIcon.Trigger)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], appmod.updater.terminal_command(False))
            tray.update_tray.activated.emit(QSystemTrayIcon.Trigger)  # a double click opens one window
            run.assert_called_once()
            popup.assert_not_called()
        self.assertTrue(tray.install_watch.isActive())
        self.assertIsNone(tray._reset_blocker())
        for open_it in (tray.act_install.trigger, tray.update_menu_entry.trigger):  # both menus, too
            tray._update_started = 0.0
            with mock.patch.object(appmod.terminal, "run_update", return_value=True) as run:
                open_it()
            run.assert_called_once()
        with mock.patch.object(appmod.updater, "installed_changed", return_value="0.3.0"):
            tray._check_installed()
        self.assertEqual(tray.pending_version, "0.3.0")
        self.assertFalse(tray.install_watch.isActive() or tray.update_tray.isVisible() or tray.act_install.isVisible())
        self.assertTrue(tray.restart_timer.isActive() and tray.act_restart.isVisible())
        tray.restart_timer.stop()

    def test_without_a_terminal_the_command_to_run_by_hand_is_shown(self):
        from PySide6.QtWidgets import QMessageBox
        tray = self._tray()
        tray._offer_update("0.3.0")
        with mock.patch.object(appmod.terminal, "run_update", return_value=False):
            tray.start_update()
        boxes = [d for d in tray._dialogs if isinstance(d, QMessageBox)]
        self.assertEqual(len(boxes), 1)
        self.assertIn("sudo pacman -U", boxes[0].text())
        self.assertFalse(boxes[0].isModal())  # it must never block the other windows
        self.assertFalse(tray.install_watch.isActive())
        boxes[0].close()

    def test_the_update_can_be_started_while_a_scan_runs(self):
        tray = self._tray()
        tray._offer_update("0.3.0")
        tray.busy = tray.binary_busy = True
        with mock.patch.object(appmod.terminal, "run_update", return_value=True) as run:
            tray.act_install.trigger()
        run.assert_called_once()
        tray.install_watch.stop()
        tray.busy = tray.binary_busy = False

    def test_restart_without_the_new_supervisor_starts_the_launcher_itself(self):
        tray = self._tray()
        with mock.patch.object(appmod.updater, "supervised", return_value=False), \
             mock.patch.object(appmod.QApplication, "exit") as leave:
            tray._restart()
        leave.assert_called_once_with(0)
        self.assertTrue(tray.relaunch_requested)

    def test_pre_releases_are_offered_only_after_opting_in(self):
        tray = self._tray()
        with mock.patch.object(appmod.updater, "check_available", return_value=("current", "x")) as check:
            tray.check_update(manual=True)
            pump(lambda: not tray._update_running, 5)
            check.assert_called_with(False)
            tray.open_settings()
            tray.settings_dlg.prereleases.setChecked(True)
            tray.settings_dlg.accept()
            pump(lambda: check.call_count == 2 and not tray._update_running, 5)
            check.assert_called_with(True)
        self.assertTrue(json.loads(Path(st.config_path()).read_text())["update_prereleases"])

    def test_changing_the_pre_release_choice_keeps_the_offer_correct(self):
        tray = self._tray()
        tray.settings.auto_update = False
        with mock.patch.object(appmod.updater, "check_available", return_value=("available", "0.2.1")) as check:
            tray._update_done("available", "0.2.3")  # found by a manual check
            tray._prereleases_changed()
            pump(lambda: check.called and not tray._update_running, 5)
            self.assertEqual(tray.update_version, "0.2.1")  # looked again although automatic checks are off
            # an answer that was on its way while the choice changed is not used
            check.reset_mock()
            tray._withdraw_update()
            tray._update_running = True
            tray._prereleases_changed()
            tray._update_done("available", "0.2.9")  # the old question
            self.assertNotEqual(tray.update_version, "0.2.9")
            pump(lambda: check.called and not tray._update_running, 5)
            self.assertEqual(tray.update_version, "0.2.1")

    def _open_tour(self):
        tray = self._tray(tour=True)
        pump(lambda: tray.tour_dlg is not None, 3)
        return tray, tray.tour_dlg

    def test_new_installation_automatic_scans_wait_for_the_tour_and_run_with_its_choices(self):
        tray, tour = self._open_tour()
        tray._startup_scans()
        tray._pkg_scan_due()
        self.assertFalse(tray.busy)
        self.assertEqual(self.ran, [])
        tour.use_amc.setChecked(False)
        tour.accept()
        pump(lambda: tray.tour_dlg is None and not tray.busy and tray.last_report is not None)
        self.assertEqual(self.ran, ["blocklist"])  # one catch-up scan, only what was chosen
        saved = json.loads(Path(st.config_path()).read_text())
        self.assertTrue(saved["tour_done"])
        self.assertFalse(saved["use_aur_malware_check"])
        self.assertIsNone(self._tray(tour=True).tour_dlg)  # not again after a restart

    def test_the_tour_offers_the_start_at_login_and_it_is_off_until_chosen(self):
        from aur_auto_scanner.tour_dialog import TourDialog
        d = self._track(TourDialog(st.Settings()))
        self.assertFalse(d.autostart.isChecked())
        self.assertFalse(d.result_settings().autostart)
        d.autostart.setChecked(True)
        self.assertTrue(d.result_settings().autostart)
        self.assertIn("Start at login:</b> yes", d.summary_text())

    def test_skipping_the_tour_keeps_the_settings(self):
        tray, tour = self._open_tour()
        tour.use_amc.setChecked(False)
        tour.reject()
        pump(lambda: tray.tour_dlg is None, 3)
        self.assertTrue(tray.settings.use_aur_malware_check)
        self.assertTrue(tray.settings.tour_done)
        self.assertEqual(self.ran, [])  # nothing was held back, so nothing is caught up

    def test_existing_installation_keeps_scanning_while_the_tour_is_open(self):
        st.Settings(scan_periodic=False).save()  # saved by an earlier version: no tour yet
        tray, tour = self._open_tour()
        tray.scan(manual=False, trigger="package change")
        pump(lambda: not tray.busy and tray.last_report is not None)
        self.assertTrue(self.ran)

    def test_tour_and_settings_are_never_open_together(self):
        tray, tour = self._open_tour()
        tray.open_settings()
        self.assertIsNone(tray.settings_dlg)
        tour._finish_with_settings()
        pump(lambda: tray.settings_dlg is not None, 3)
        self.assertIsNone(tray.tour_dlg)
        tray.settings_dlg.show_tour()  # nothing changed: no question
        pump(lambda: tray.tour_dlg is not None, 3)
        self.assertIsNone(tray.settings_dlg)

    def test_tour_button_asks_about_unsaved_changes(self):
        from PySide6.QtWidgets import QMessageBox
        tray = self._tray()
        for answer, opens, saved in ((QMessageBox.Cancel, False, True), (QMessageBox.Discard, True, True),
                                     (QMessageBox.Save, True, False)):
            tray.open_settings()
            dlg = tray.settings_dlg
            dlg.b_amc.setChecked(False)
            with mock.patch.object(dlg, "_ask_unsaved", return_value=answer):
                dlg.show_tour()
            if opens:
                pump(lambda: tray.tour_dlg is not None, 3)
                self.assertIsNone(tray.settings_dlg)
                tray.tour_dlg.reject()
                pump(lambda: tray.tour_dlg is None, 3)
            else:
                self.assertIs(tray.settings_dlg, dlg)
                self.assertIsNone(tray.tour_dlg)
                dlg.reject()
                pump(lambda: tray.settings_dlg is None, 3)
            self.assertEqual(tray.settings.use_aur_malware_check, saved, answer)

    def test_aur_helper_hint_comes_after_the_tour(self):
        with mock.patch.object(appmod.helpers, "inspect", return_value=helpers.Info(["pikaur"], True)) as inspect:
            tray, tour = self._open_tour()
            tray.check_helpers()
            inspect.assert_not_called()
            tour.reject()
            pump(lambda: tray.helper_dlg is not None, 3)
        self.assertIsNotNone(tray.helper_dlg)

    def test_tour_recommendations_apply_only_when_confirmed(self):
        from aur_auto_scanner import tour_dialog
        d = self._track(tour_dialog.TourDialog(st.Settings(use_aur_scan=False, use_false_positive_list=False)))
        with mock.patch.object(d, "_confirm", return_value=False):
            d.recommend("aur_scan")
        self.assertFalse(d.result_settings().use_aur_scan)
        self.assertFalse(d.fetch_missing.isEnabled())
        with mock.patch.object(d, "_confirm", return_value=True) as confirm:
            d.recommend("aur_scan")
            d.recommend("amc")
        self.assertIn("Effects", confirm.call_args.args[1])
        s = d.result_settings()
        self.assertTrue(s.use_aur_scan and s.use_false_positive_list and s.amc_check_ioc_files)
        self.assertFalse(s.aur_scan_fetch_missing)  # never switched on by a recommendation
        for which, rec in tour_dialog.RECOMMENDED.items():
            for key, value in rec["values"].items():
                self.assertIsInstance(value, type(getattr(st.Settings(), key)), f"{which}: {key}")

    def test_tour_pages_and_buttons(self):
        from aur_auto_scanner import tour_dialog
        d = self._track(tour_dialog.TourDialog(st.Settings(), scans_wait=True))
        d.show()
        self.assertFalse(d.close_btn.isVisible())
        self.qapp.processEvents()
        self.assertGreater(d.next_btn.x() - d.skip_btn.geometry().right(), 200)  # not next to each other
        for _ in range(d.stack.count()):
            d.next_btn.click()
        self.assertTrue(d.close_btn.isVisible() and d.settings_btn.isVisible())
        self.assertFalse(d.next_btn.isVisible() or d.skip_btn.isVisible())
        self.assertIn("aur-malware-check", d.summary.text())
        first = " ".join(label.text() for label in d.stack.widget(0).findChildren(QLabel))
        self.assertIn("own risk", first)
        self.assertIn("/LICENSE", first)

    def test_a_failing_scan_does_not_leave_the_app_busy(self):
        tray = self._tray()
        with mock.patch.object(engine, "run_scan", side_effect=RuntimeError("boom")):
            tray.scan(manual=True)
            pump(lambda: not tray.busy, 5)
        self.assertFalse(tray.busy)  # otherwise no scan could ever run again and no restart could happen
        self.assertIn("internal error", tray.last_report.summary())

    def test_closed_windows_are_forgotten(self):
        from PySide6.QtWidgets import QMessageBox
        tray = self._tray()
        box = QMessageBox()
        box.setAttribute(appmod.Qt.WA_DeleteOnClose)
        tray._track_dialog(box)
        box.show()  # windows the user can see are the ones that matter
        self.assertEqual(len(tray._dialogs), 1)
        box.close()
        pump(lambda: not tray._dialogs, 3)
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        pump(lambda: not tray._dialogs, 3)
        self.assertEqual(tray._dialogs, [])

    def test_settings_window_fits_the_screen_and_scrolls(self):
        from PySide6.QtGui import QGuiApplication
        from PySide6.QtWidgets import QScrollArea
        d = self._track(SettingsDialog(st.Settings()))
        d.show()
        QCoreApplication.processEvents()
        avail = QGuiApplication.primaryScreen().availableGeometry()
        self.assertLessEqual(d.height(), avail.height())  # not taller than the screen (e.g. a Full-HD laptop)
        self.assertLessEqual(d.width(), avail.width())
        scroll = d.findChild(QScrollArea)
        self.assertIsNotNone(scroll)
        self.assertGreater(scroll.verticalScrollBar().maximum(), 0)  # the options really are reachable by scrolling
        buttons = d.findChild(QDialogButtonBox)
        self.assertFalse(scroll.isAncestorOf(buttons))  # Save/Cancel/Help stay visible outside the scroll area
        self.assertTrue(buttons.isVisible())

    def test_help_button_opens_the_settings_reference(self):
        d = self._track(SettingsDialog(st.Settings()))
        help_btn = d.findChild(QDialogButtonBox).button(QDialogButtonBox.Help)
        self.assertIsNotNone(help_btn)
        with mock.patch("aur_auto_scanner.settings_dialog.QDesktopServices.openUrl") as open_url:
            help_btn.click()
        url = open_url.call_args[0][0].toString()
        self.assertTrue(url.startswith("https://github.com/ruepp-jenkins/aur-auto-scanner/"))
        self.assertTrue(url.endswith("/docs/settings.md"))

    def test_scanner_options_dialog_validates_and_returns_the_values(self):
        for which in ("amc", "aur_scan", "clamd"):
            d = OptionsDialog(which, st.Settings())
            self.assertEqual(d.error.text(), "")
            self.assertTrue(d.preview.text())
        d = OptionsDialog("clamd", st.Settings())
        d.extra.setText("--remove")
        self.assertNotEqual(d.error.text(), "")
        d._ok()
        self.assertEqual(d.result(), 0)  # stays open, nothing accepted
        d.paths_edit.setPlainText("/usr/bin\n\n  ~/bin  \n")
        d.extra.setText("--config-file=/etc/clamav/clamd.conf")
        d.widgets["binary_multiscan"].setChecked(True)
        self.assertEqual(d.error.text(), "")
        d._ok()
        r = d.result_settings()
        self.assertTrue(r.binary_multiscan)
        self.assertEqual(r.binary_extra_args, "--config-file=/etc/clamav/clamd.conf")
        self.assertEqual(r.binary_scan_paths, ["/usr/bin", "~/bin"])  # blank lines and spaces dropped
        d._reset()
        self.assertEqual(d.paths_edit.toPlainText().splitlines(), st.DEFAULT_BINARY_PATHS)
        a = OptionsDialog("aur_scan", st.Settings())
        a.widgets["aur_scan_fail_on"].setCurrentText("low")
        a._ok()
        self.assertEqual(a.result_settings().aur_scan_fail_on, "low")
        a._reset()
        self.assertEqual(a.widgets["aur_scan_fail_on"].currentText(), "high")

    def test_a_newer_trigger_cancels_the_running_binary_scan_and_restarts_it(self):
        from aur_auto_scanner.scanners import clamd
        tray = self._tray()
        started = []
        with mock.patch.object(clamd, "available", return_value=True), \
                mock.patch.object(clamd, "cancel_background", return_value=True) as cancel, \
                mock.patch.object(clamd, "run_background", side_effect=lambda *a: started.append(a[2]) or ("clean", "ok")):
            tray.binary_busy = True  # a scan is running
            tray.auto_binary_scan("interval", periodic=True)  # the interval trigger just waits
            cancel.assert_not_called()
            tray.auto_binary_scan("package change")  # an event trigger cancels it
            cancel.assert_called_once()
            self.assertEqual(tray._binary_next, ("package change", False, False))
            tray._binary_finished("cancelled", "cancelled")  # the cancelled scan ends -> the new one starts
            self.assertTrue(tray.binary_busy)
            pump(lambda: bool(started))
            self.assertEqual(started, ["package change"])
            QThreadPool.globalInstance().waitForDone(3000)

    def test_tray_shows_the_scanning_icon_while_any_scan_runs(self):
        tray = self._tray()
        tray._idle_tip = "AUR Auto Scanner – all clear"
        tray._refresh_tray()
        self.assertEqual(tray.tray.toolTip(), "AUR Auto Scanner – all clear")
        tray.busy = True
        tray._refresh_tray()
        self.assertIn("scanning", tray.tray.toolTip())
        tray.busy = False
        tray.binary_busy = True
        tray._refresh_tray()
        self.assertIn("binary scan running", tray.tray.toolTip())
        tray.binary_busy = False
        tray._refresh_tray()
        self.assertEqual(tray.tray.toolTip(), "AUR Auto Scanner – all clear")

    def test_dialogs_do_not_shadow_qt_attributes(self):
        finding = Finding(WARNING, "t", "s", package="p", version="1-1", rules=[("X-1", "title", 1)])
        dialogs = [self._track(SettingsDialog(st.Settings())), self._track(HistoryDialog()), self._track(OptionsDialog("clamd", st.Settings())),
                   self._track(FindingsDialog("sum", [finding], [], lambda p: None, "", lambda *a: None))]
        for d in dialogs:
            # PySide caches accessed signals in the instance dict; only our own attributes count
            shadowed = [k for k, v in vars(d).items() if hasattr(QDialog, k) and type(v).__name__ != "SignalInstance"]
            self.assertEqual(shadowed, [], f"{type(d).__name__} overrides Qt attributes {shadowed}")

    def test_findings_dialog_has_an_ignore_button_per_entry(self):
        f = Finding(WARNING, "p 1-1: 2 issues", "aur-scan", package="p", version="1-1",
                    rules=[("DEEP-001", "Decode", 1), ("DEEP-003", "Bidi", 1)], codes=["DEEP-001", "DEEP-003"])
        calls, changed = [], []
        d = self._track(FindingsDialog("2 findings", [f], [], lambda p: None, "", lambda *a: calls.append(a),
                                       lambda: changed.append(1)))
        buttons = [b for b in d.findChildren(QPushButton) if b.text() == "Ignore"]
        self.assertEqual(len(buttons), 2)
        buttons[0].click()
        self.assertEqual(calls, [("p", "1-1", ["DEEP-001"])])  # only that entry
        self.assertFalse(buttons[0].isEnabled())
        self.assertTrue(buttons[1].isEnabled())
        d.close()
        self.assertEqual(changed, [1])  # one re-scan, after closing

    def test_there_is_one_findings_window_which_later_scans_update(self):
        st.Settings(scan_periodic=False, scan_on_start=False, scan_after_pkg_changes=False).save()
        tray = self._tray()

        def finding(name):
            return Finding(WARNING, f"{name} 1-1: 1 issue", "aur-scan", package=name, version="1-1",
                           codes=["X-1"], rules=[("X-1", "T", 1)])

        def finish(*names, manual=False, status=None):
            status = status or (WARNING if names else CLEAN)
            result = ScanResult("aur_scan", status, [finding(n) for n in names])
            tray._finished(engine.Report([result]), manual)

        def alerts():
            return sum(c.args[0].endswith("possible compromise") for c in notify.notify.call_args_list)

        def rows():
            return [w.text() for w in tray.findings_box.area.widget().findChildren(QLabel)]

        finish("one")
        box = tray.findings_box
        self.assertEqual((alerts(), box.banner.isHidden()), (1, True))
        shown = box.area.widget()
        finish("one")  # an automatic scan with the same result: no new notification, the list stays untouched
        self.assertIs(tray.findings_box, box)
        self.assertEqual(alerts(), 1)
        self.assertIs(box.area.widget(), shown)
        self.assertIn("no change", box.banner.text())
        finish("one", "two")
        self.assertIs(tray.findings_box, box)
        self.assertEqual(alerts(), 2)
        self.assertIn("1 new", box.banner.text())
        self.assertEqual([t.split()[0] for t in rows()], ["one", "NEW"])
        finish(status="error")  # a failed scanner does not make its findings disappear
        self.assertEqual(len(rows()), 2)
        self.assertIn("did not finish", box.banner.text())
        tray._remove_question = object()  # never change the list under an open question
        finish("two")
        self.assertEqual(len(rows()), 2)
        tray._remove_answered([], False)
        self.assertEqual(len(rows()), 1)
        self.assertIn("1 gone", box.banner.text())
        finish()
        self.assertIn("No findings any more", box.windowTitle())
        finish("two")
        self.assertEqual(alerts(), 3)  # back after being gone: new again
        box.close()
        pump(lambda: tray.findings_box is None, 3)
        finish("two")  # closed by the user, nothing new: stays closed and quiet
        self.assertEqual((tray.findings_box, alerts()), (None, 3))
        finish("two", manual=True)  # asked for by the user: shown again
        self.assertEqual((tray.findings_box is not None, alerts()), (True, 4))

    def test_about_window_opens_once_and_shows_the_collected_versions(self):
        st.Settings(scan_periodic=False, scan_on_start=False, scan_after_pkg_changes=False).save()
        tray = self._tray()
        self.assertIn("About", [a.text() for a in tray.menu.actions()])
        info = [("ClamAV", [("Engine", "ClamAV <b>1</b>")]), (appmod.about.PROGRAM, [("Python", "3")])]
        with mock.patch.object(appmod.about, "collect", return_value=info):
            tray.open_about()
            dlg = tray.about_dlg
            tray.open_about()
            self.assertIs(tray.about_dlg, dlg)
            pump(lambda: dlg.loaded, 5)
        text = dlg.view.toPlainText()
        self.assertIn("ClamAV\nEngine:\tClamAV <b>1</b>", text)  # copies as text; markup stays plain text
        self.assertIn(f"Qt / PySide6:\t", text)
        self.assertTrue(dlg.view.isReadOnly())
        dlg.view.selectAll()
        self.assertIn("Python:", dlg.view.textCursor().selectedText())
        labels = [w.text() for w in dlg.findChildren(QLabel)]
        self.assertTrue(any("docs/README.md" in t for t in labels))
        self.assertIn(appmod.about.COPYRIGHT, labels)
        dlg.close()
        pump(lambda: tray.about_dlg is None, 3)
        self.assertIsNone(tray.about_dlg)

    def test_fetching_missing_packages_is_opt_in_and_belongs_to_aur_scan(self):
        d = self._track(SettingsDialog(st.Settings(use_aur_scan=False)))
        self.assertEqual((d.b_fetch.isChecked(), d.b_fetch.isEnabled()), (False, False))
        d.b_scan.setChecked(True)
        self.assertTrue(d.b_fetch.isEnabled())
        d.b_fetch.setChecked(True)
        self.assertTrue(d.result_settings().aur_scan_fetch_missing)

    def test_about_paths_open_a_folder_never_a_file(self):
        from PySide6.QtCore import QUrl
        from aur_auto_scanner import about_dialog
        with tempfile.TemporaryDirectory() as t:
            data = Path(t) / "data dir"
            (data / "campaigns").mkdir(parents=True)
            (data / "campaigns.json").write_text("{}")
            program = Path(t) / "aur-scan"
            program.write_text("x")
            view = self._track(about_dialog.AboutDialog()).view
            view.show_sections([("s", [("Path", str(program)), ("Definition files", str(data)),
                                       ("campaigns.json", "file of today"),
                                       ("Source", f"built in {t}, commit abc"), ("Version", "1/2")])])
            hrefs, block = [], view.document().begin()
            while block.isValid():
                it = block.begin()
                while not it.atEnd():
                    fmt = it.fragment().charFormat()
                    if fmt.isAnchor():
                        hrefs.append(QUrl(fmt.anchorHref()).toLocalFile())
                    it += 1
                block = block.next()
            self.assertEqual(hrefs, [str(program), str(data), str(data / "campaigns.json"), t])
            self.assertIn(f"Path:\t{program}", view.toPlainText())  # the path itself stays readable and copyable
            with mock.patch.object(about_dialog.QDesktopServices, "openUrl") as opened:
                for href in hrefs + [t + "/gone"]:
                    view.open_link(QUrl.fromLocalFile(href))
            self.assertEqual([c.args[0].toLocalFile() for c in opened.call_args_list],
                             [t, str(data), str(data), t])

    def test_about_values_form_a_column_and_wrapped_lines_are_indented_further(self):
        from PySide6.QtGui import QFont
        from aur_auto_scanner import about_dialog
        long = "/very/long/path/to/somewhere/" * 5

        def positions(view):
            rows, block = [], view.document().begin()
            while block.isValid():
                if "\t" in block.text():
                    layout = block.layout()
                    line = layout.lineAt(0)
                    x = line.cursorToX(block.text().index("\t") + 1)
                    value = (x[0] if isinstance(x, tuple) else x) + layout.position().x()
                    wrapped = [layout.lineAt(i).x() + layout.position().x() for i in range(1, layout.lineCount())]
                    rows.append((value, wrapped))
                block = block.next()
            return rows

        def check(view):
            rows = positions(view)
            values = [value for value, _ in rows]
            self.assertLess(max(values) - min(values), 1.5, rows)  # one column
            self.assertTrue(rows[0][1], "the long value should wrap")
            for value, wrapped in rows:
                for start in wrapped:
                    self.assertGreater(start, value + 4, rows)  # recognisable as a continuation
                    self.assertLess(start, value + 30, rows)  # but only slightly

        d = self._track(about_dialog.AboutDialog())
        d.resize(520, 600)
        d.show()
        d.show_info([("section", [("Path", long), ("Additional indicator file", long), ("Version", "1")])])
        QCoreApplication.processEvents()
        check(d.view)
        before = positions(d.view)[0][0]
        d.view.setFont(QFont(d.view.font().family(), d.view.font().pointSize() + 6))  # a font that arrives later
        QCoreApplication.processEvents()
        check(d.view)
        self.assertGreater(positions(d.view)[0][0], before)

    def test_every_entry_has_its_own_open_files_button_and_there_is_no_global_one(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            (Path(a) / "PKGBUILD").write_text("x")
            (Path(b) / "PKGBUILD").write_text("x")
            f1 = Finding(WARNING, "one 1-1: 1 issue", "aur-scan", package="one", version="1-1", codes=["DEEP-001"],
                         rules=[("DEEP-001", "Decode", 1)], files=[f"{a}/PKGBUILD"], rule_files={"DEEP-001": [f"{a}/PKGBUILD"]})
            f2 = Finding(WARNING, "two 2-2: 1 issue", "aur-scan", package="two", version="", codes=["DEEP-003"],
                         rules=[("DEEP-003", "Bidi", 1)], files=[f"{b}/PKGBUILD"], rule_files={"DEEP-003": [f"{b}/PKGBUILD"]})
            f3 = Finding(WARNING, "gone 1-1: 1 issue", "aur-scan", package="gone", version="1-1", codes=["X-1"],
                         rules=[("X-1", "T", 1)], files=["/does/not/exist/PKGBUILD"], rule_files={"X-1": ["/does/not/exist/PKGBUILD"]})
            d = self._track(FindingsDialog("3 findings", [f1, f2, f3], [], lambda p: None, "codium", lambda *x: None))
            opens = [x for x in d.findChildren(QPushButton) if x.text() in ("Open files", "Open files…")]
            self.assertEqual([x.text() for x in opens], ["Open files"] * 3)  # one per entry, no global "Open files…"
            self.assertEqual([x.isEnabled() for x in opens], [True, True, False])  # a vanished folder disables its button
            ignores_ = [x for x in d.findChildren(QPushButton) if x.text() == "Ignore"]
            self.assertEqual([x.isEnabled() for x in ignores_], [True, False, True])  # unknown version: cannot be ignored
            with mock.patch("aur_auto_scanner.findings_dialog.opener.open_directory", return_value=(True, "codium")) as op:
                opens[1].click()
                opens[0].click()
            self.assertEqual([c.args for c in op.call_args_list], [(Path(b), "codium"), (Path(a), "codium")])

    def test_history_viewer_keeps_the_selection_when_new_entries_arrive(self):
        for i, name in enumerate(("a", "b")):
            history.record(engine.Report([ScanResult(name, CLEAN)]), "manual", time.time() - 100 + i * 10, 1)
        d = self._track(HistoryDialog())
        d.table.selectRow(1)
        QCoreApplication.processEvents()
        chosen = d.selected
        history.record(engine.Report([ScanResult("c", CLEAN)]), "manual", time.time(), 1)
        d.reload()
        self.assertEqual(d.selected, chosen)
        row = d.table.selectionModel().selectedRows()[0].row()
        self.assertEqual(Path(d.table.item(row, 0).data(Qt.UserRole)), chosen)

    def test_history_viewer_filter_threat_checkbox_and_single_selection(self):
        from aur_auto_scanner.scanners.base import CRITICAL, Finding
        history.record(engine.Report([ScanResult("alpha", CLEAN)]), "manual", time.time() - 50, 1)
        bad = ScanResult("beta", CRITICAL, findings=[Finding(CRITICAL, "evil", "beta", package="superpkg", detail="superpkg")])
        history.record(engine.Report([bad]), "manual", time.time(), 1)
        d = self._track(HistoryDialog())
        self.assertEqual(d.table.rowCount(), 2)
        self.assertEqual(d.table.selectionMode(), QAbstractItemView.SingleSelection)
        d.filter_edit.setText("superpkg")  # only present in the scan details
        self.assertEqual(d.table.rowCount(), 1)
        d.filter_edit.setText("")
        d.only_threats.setChecked(True)
        self.assertEqual(d.table.rowCount(), 1)
        self.assertEqual(d.table.item(0, 0).toolTip(), "critical")


    def test_interval_edit_round_trips_and_picks_the_largest_exact_unit(self):
        from aur_auto_scanner.settings_dialog import IntervalEdit
        for minutes, shown in ((360, (6, "hours")), (7 * 24 * 60, (1, "weeks")), (90, (90, "minutes")), (2 * 1440, (2, "days"))):
            w = IntervalEdit(minutes, 15, 52 * 7 * 24 * 60)
            self.assertEqual((w.amount.value(), w.unit.currentText()), shown)
            self.assertEqual(w.minutes(), minutes)
            w.deleteLater()

    def test_refresh_lists_button_updates_the_status_lines(self):
        d = self._track(SettingsDialog(st.Settings()))
        d._lists_refreshed({"community blocklist": (True, "updated"), "false-positive list": (False, "HTTP Error 404")})
        self.assertTrue(d.refresh_btn.isEnabled())
        self.assertIn("community blocklist: updated", d.refresh_result.text())
        self.assertIn("false-positive list: FAILED – HTTP Error 404", d.refresh_result.text())

    def test_tray_report_window_opens_once_stays_open_and_opens_the_form(self):
        tray = self._tray()
        tray.open_report()
        first = tray.report_dlg
        self.assertIsNotNone(first)
        tray.open_report()
        self.assertIs(tray.report_dlg, first)  # one window at a time
        with mock.patch("aur_auto_scanner.report_dialog.QDesktopServices.openUrl", return_value=True) as op:
            for b in first.buttons:
                b.click()
        self.assertEqual(op.call_count, 3)  # every choice opens its form
        self.assertTrue(first.isVisible())  # and the window stays open, like the history window
        first.reject()
        self.assertIsNone(tray.report_dlg)

    def test_helper_dialog_offers_the_yay_setting_and_can_be_silenced(self):
        from aur_auto_scanner import helpers
        from aur_auto_scanner.helper_dialog import HelperDialog
        silenced = []
        d = self._track(HelperDialog(helpers.Info(["yay"], False), lambda: silenced.append(1),
                                     lambda: (True, "keepSrc is now on.")))
        d.show()
        self.assertTrue(d.enable_btn.isVisible())
        self.assertIn("experimental", d.enable_btn.text().lower())
        d._enabled(True, "keepSrc is now on.")  # what the worker thread reports
        self.assertFalse(d.enable_btn.isEnabled())
        self.assertTrue(d.info.yay_keepsrc)
        d.never_btn.click()
        self.assertEqual(silenced, [1])
        # yay already set up, or a different helper: no button
        d2 = self._track(HelperDialog(helpers.Info(["yay"], True), lambda: None))
        d2.show()
        self.assertFalse(d2.enable_btn.isVisible())
        d3 = self._track(HelperDialog(helpers.Info(["pikaur"], None), lambda: None))
        d3.show()
        self.assertFalse(d3.enable_btn.isVisible())

    def test_tray_shows_the_helper_hint_only_for_other_helpers(self):
        from aur_auto_scanner import helpers
        tray = self._tray()
        tray._helpers_checked(helpers.Info(["paru"], None))
        self.assertIsNone(tray.helper_dlg)  # paru only: nothing to say
        tray._helpers_checked(helpers.Info(["paru", "yay"], False))
        self.assertIsNotNone(tray.helper_dlg)
        tray.helper_dlg.reject()
        self.assertIsNone(tray.helper_dlg)  # closing keeps the hint for the next start

    def test_report_buttons_are_tinted(self):
        from aur_auto_scanner.report_dialog import ReportDialog
        d = self._track(ReportDialog())
        self.assertIn("46, 160, 67", d.buttons[0].styleSheet())
        self.assertIn("218, 54, 51", d.buttons[1].styleSheet())
        self.assertEqual(d.buttons[2].styleSheet(), "")

    def test_report_dialog_offers_three_reports(self):
        from aur_auto_scanner.report_dialog import ReportDialog
        d = self._track(ReportDialog())
        self.assertEqual([b.text() for b in d.buttons], ["False positive", "Malicious package", "Program error"])
        d.show()
        with mock.patch("aur_auto_scanner.report_dialog.QDesktopServices.openUrl", return_value=True) as op:
            d.buttons[2].click()
        self.assertIn("template=bug.yml", op.call_args[0][0].toString())
        self.assertTrue(d.isVisible(), "the window stays open after opening the form")
        with mock.patch("aur_auto_scanner.report_dialog.QDesktopServices.openUrl", return_value=False):
            d.buttons[0].click()
        self.assertIn("template=false-positive.yml", d.status.text())  # no browser: the link is shown instead
        self.assertGreaterEqual(d.width(), 600)

    def test_settings_dialog_saves_the_schedule_options(self):
        d = self._track(SettingsDialog(st.Settings()))
        d.periodic.setChecked(True)
        d.interval.amount.setValue(2)
        d.interval.unit.setCurrentIndex(d.interval.unit.findText("days"))
        d.b_with.setChecked(True)
        d.b_periodic.setChecked(True)
        d.b_interval.amount.setValue(3)
        d.b_interval.unit.setCurrentIndex(d.b_interval.unit.findText("days"))
        d.start_delay.setValue(5)
        d.b_low.setChecked(False)
        r = d.result_settings()
        self.assertEqual((r.interval_minutes, r.binary_interval_minutes), (2880, 4320))
        self.assertTrue(r.binary_with_aur_scans and r.binary_periodic and not r.binary_low_priority)
        self.assertEqual(r.startup_delay_minutes, 5)

    def test_binary_options_are_disabled_without_clamdscan(self):
        from unittest import mock as m
        with m.patch("aur_auto_scanner.settings_dialog.clamd.available", return_value=False):
            d = self._track(SettingsDialog(st.Settings(binary_on_start=True)))
        for w in (d.b_options, d.b_start, d.b_pkg, d.b_with, d.b_periodic, d.b_interval, d.b_low):
            self.assertFalse(w.isEnabled())
        self.assertTrue(d.result_settings().binary_on_start)  # the saved value survives

    def test_select_latest_jumps_to_the_matching_entry_and_clears_filters(self):
        from aur_auto_scanner.scanners.base import CRITICAL, Finding
        bad = ScanResult("beta", CRITICAL, findings=[Finding(CRITICAL, "evil", "beta", package="p")])
        history.record(engine.Report([bad]), "manual", time.time() - 100, 1)
        history.record(engine.Report([ScanResult("alpha", CLEAN)]), "manual", time.time(), 1)  # newer, clean
        d = self._track(HistoryDialog())
        d.filter_edit.setText("zzz-nothing")
        self.assertEqual(d.table.rowCount(), 0)
        d.select_latest(None, ("warning", "critical"))
        self.assertEqual(d.filter_edit.text(), "")
        sel = d.table.selectionModel().selectedRows()
        self.assertEqual(len(sel), 1)
        self.assertEqual(d.table.item(sel[0].row(), 0).toolTip(), "critical")
        self.assertIn("evil", d.log.toPlainText())

if __name__ == "__main__":
    unittest.main()

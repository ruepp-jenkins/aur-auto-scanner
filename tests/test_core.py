import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aur_auto_scanner import engine, scheduler, updater  # noqa: E402
from aur_auto_scanner.scanners import aur_malware_check as amc  # noqa: E402
from aur_auto_scanner import autostart, blocklist, bootstrap, deferred, fetch_missing, gaming, migrate, reset, signedlist, singleton, terminal, update_check, update_cli  # noqa: E402
from aur_auto_scanner.scanners.aur_scan import AurScan  # noqa: E402
from aur_auto_scanner.scanners.base import CLEAN, CRITICAL, WARNING, Scanner, ScanResult  # noqa: E402
from aur_auto_scanner.settings import Settings  # noqa: E402


class SettingsTest(unittest.TestCase):
    def test_defaults_enable_both_aur_scanners(self):
        s = Settings()
        self.assertTrue(s.use_aur_malware_check)
        self.assertFalse(s.use_aur_scan)  # heuristic, opt-in
        self.assertTrue(s.use_false_positive_list)  # on by default (only effective while aur-scan is on)
        self.assertTrue(s.use_community_blocklist)  # on by default
        self.assertEqual(s.ignored_findings, ["SCAN-001"])

    def test_old_settings_file_migrates(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"use_builtin_list": True, "use_aur_scan": True, "use_aur_malware_check": False}))
            s = Settings.load(p)
            self.assertFalse(s.use_aur_scan)  # became opt-in
            self.assertFalse(s.use_aur_malware_check)  # other choices are kept
            self.assertTrue(s.use_community_blocklist)  # the old built-in list setting is gone; the new list is on
            self.assertEqual(s.ignored_findings, ["SCAN-001"])
            s.use_aur_scan = True
            s.save(p)
            self.assertTrue(Settings.load(p).use_aur_scan)  # a deliberate opt-in after migration sticks

    def test_bad_types_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"use_aur_malware_check": "no"}))
            self.assertTrue(Settings.load(p).use_aur_malware_check)


class SchedulerTest(unittest.TestCase):
    def test_triggers_are_independent(self):
        self.assertIsNone(scheduler.interval_ms(Settings(scan_periodic=False)))
        self.assertEqual(scheduler.interval_ms(Settings(scan_periodic=True, interval_minutes=30)), 1_800_000)
        self.assertFalse(scheduler.scan_at_startup(Settings(scan_on_start=False)))
        self.assertFalse(scheduler.binary_at_startup(Settings()))  # binary scans are opt-in
        self.assertTrue(scheduler.anything_after_pkg_change(Settings(scan_after_pkg_changes=False, binary_after_pkg_changes=True)))
        self.assertFalse(scheduler.anything_after_pkg_change(Settings(scan_after_pkg_changes=False)))

    def test_package_scans_have_a_short_wait_and_no_minimum_gap(self):
        self.assertEqual(Settings().pkg_change_delay_seconds, 20)
        self.assertEqual(scheduler.pkg_delay_ms(Settings(pkg_change_delay_seconds=45)), 45_000)
        self.assertFalse(hasattr(Settings(), "pkg_scan_min_gap_minutes"))

    def test_opt_left_the_default_binary_paths(self):
        import json, tempfile
        from aur_auto_scanner import settings as st
        self.assertNotIn("/opt", Settings().binary_scan_paths)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"schema": 6, "binary_scan_paths": st.OLD_DEFAULT_BINARY_PATHS}))
            self.assertEqual(Settings.load(p).binary_scan_paths, st.DEFAULT_BINARY_PATHS)
            p.write_text(json.dumps({"schema": 6, "binary_scan_paths": ["/opt", "/srv"]}))
            self.assertEqual(Settings.load(p).binary_scan_paths, ["/opt", "/srv", bootstrap.CODE_DIR])  # own lists stay
            self.assertNotIn("/usr/lib", Settings().binary_scan_paths)  # too large: the scan has to stay quick
            p.write_text(json.dumps({"schema": 9, "binary_scan_paths": st.LIB_DEFAULT_BINARY_PATHS}))
            self.assertEqual(Settings.load(p).binary_scan_paths, st.DEFAULT_BINARY_PATHS)
            p.write_text(json.dumps({"schema": 9, "binary_scan_paths": ["/usr/lib", "/srv"]}))
            self.assertEqual(Settings.load(p).binary_scan_paths, ["/usr/lib", "/srv"])  # a list the user made stays
            # the scanner's own files: in the defaults, added once to saved lists, and gone again if removed
            self.assertIn("/usr/lib/aur-auto-scanner", Settings().binary_scan_paths)
            p.write_text(json.dumps({"schema": 10, "binary_scan_paths": ["/usr/bin"]}))
            self.assertEqual(Settings.load(p).binary_scan_paths, ["/usr/bin", bootstrap.CODE_DIR])
            for kept in (["/usr/bin", bootstrap.CODE_DIR], ["/usr"]):  # there already, or covered
                p.write_text(json.dumps({"schema": 10, "binary_scan_paths": kept}))
                self.assertEqual(Settings.load(p).binary_scan_paths, kept)
            p.write_text(json.dumps({"schema": 11, "binary_scan_paths": ["/usr/bin"]}))
            self.assertEqual(Settings.load(p).binary_scan_paths, ["/usr/bin"])  # removed by the user
            p.write_text(json.dumps({"schema": 10, "binary_scan_paths": st.LIB_DEFAULT_BINARY_PATHS}))
            self.assertEqual(Settings.load(p).binary_scan_paths, st.LIB_DEFAULT_BINARY_PATHS)  # added on purpose

    def test_multiscan_is_off_by_default_and_migrated(self):
        import json, tempfile
        self.assertFalse(Settings().binary_multiscan)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"schema": 5, "binary_multiscan": True}))
            self.assertFalse(Settings.load(p).binary_multiscan)
            p.write_text(json.dumps({"schema": 6, "binary_multiscan": True}))
            self.assertTrue(Settings.load(p).binary_multiscan)  # chosen after the change: stays

    def test_old_package_wait_default_is_migrated(self):
        import json, tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"schema": 4, "pkg_change_delay_seconds": 30, "pkg_scan_min_gap_minutes": 10}))
            self.assertEqual(Settings.load(p).pkg_change_delay_seconds, 20)
            p.write_text(json.dumps({"schema": 4, "pkg_change_delay_seconds": 45}))
            self.assertEqual(Settings.load(p).pkg_change_delay_seconds, 45)  # a value the user chose stays
            for saved, loaded in ((10, 20), (11, 11), (5, 10), (3600, 600)):  # old default, own value, new limits
                p.write_text(json.dumps({"schema": 7, "pkg_change_delay_seconds": saved}))
                self.assertEqual(Settings.load(p).pkg_change_delay_seconds, loaded, saved)
            p.write_text(json.dumps({"schema": 8, "pkg_change_delay_seconds": 10}))
            self.assertEqual(Settings.load(p).pkg_change_delay_seconds, 10)  # chosen after the change

    def test_binary_schedule_decisions(self):
        s = Settings(binary_periodic=True, binary_interval_minutes=7 * 1440)
        self.assertTrue(scheduler.binary_due(s, None))
        self.assertFalse(scheduler.binary_due(s, 3 * 86400))
        self.assertTrue(scheduler.binary_due(s, 8 * 86400))
        self.assertFalse(scheduler.binary_due(Settings(binary_periodic=False), None))
        self.assertFalse(scheduler.binary_due(s, 8 * 86400, 600))  # failed 10 min ago: retry only after an hour
        self.assertTrue(scheduler.binary_due(s, None, 7200))
        self.assertTrue(scheduler.binary_due(s, 8 * 86400, 7200))

    def test_old_mode_setting_is_migrated(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps({"schema": 3, "mode": "manual"}))
            s = Settings.load(p)
            self.assertFalse(s.scan_periodic or s.scan_on_start or s.scan_after_pkg_changes)
            p.write_text(json.dumps({"schema": 3, "mode": "startup"}))
            s = Settings.load(p)
            self.assertTrue(s.scan_on_start and s.scan_after_pkg_changes and not s.scan_periodic)
            p.write_text(json.dumps({"schema": 3, "mode": "interval"}))
            self.assertTrue(Settings.load(p).scan_periodic)

    def test_gaming_skip_only_for_automatic(self):
        with mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=True):
            self.assertEqual(engine.skip_reason(Settings(), manual=False), "gaming mode active")
            self.assertIsNone(engine.skip_reason(Settings(), manual=True))
            self.assertIsNone(engine.skip_reason(Settings(skip_in_gaming_mode=False), manual=False))


class AdapterTest(unittest.TestCase):
    def test_extract_findings(self):
        data = {"infected_packages": ["evil-bin", {"name": "x"}], "warnings": ["odd"], "ok": ["fine"]}
        f = amc.extract_findings(data, "t")
        self.assertEqual({(x.severity, x.package) for x in f},
                         {(CRITICAL, "evil-bin"), (CRITICAL, "x"), (WARNING, "odd")})

    def test_exit_codes(self):
        sc = amc.AurMalwareCheck()
        mock.patch.object(sc, "_command", return_value=["x"]).start()
        self.addCleanup(mock.patch.stopall)
        with mock.patch.object(sc, "_cwd_cmd", return_value=(2, '{"compromised": ["bad"]}')):
            r = sc.scan()
            self.assertEqual((r.status, r.findings[0].package), (CRITICAL, "bad"))
        with mock.patch.object(sc, "_cwd_cmd", return_value=(0, "{}")):
            self.assertEqual(sc.scan().status, CLEAN)
        with mock.patch.object(sc, "_cwd_cmd", return_value=(3, "boom")):
            self.assertFalse(sc.scan().ok)

    def test_aur_scan_parses_one_finding_per_package_without_summary_noise(self):
        from aur_auto_scanner.scanners.aur_scan import parse_output
        f = parse_output('AUR Security Scanner | System Audit\n============================================================\n\nGetting installed AUR packages...\nFound 10 AUR packages installed\n\nIOC name check: no installed package matches a known-malicious name indicator.\n\nScanning: chkrootkit OK\nScanning: heidisql ISSUES: 1 critical \n    DEEP-001 Decode-and-execute flow - /home/u/.cache/yay/heidisql/PKGBUILD\nScanning: multitail OK\nScanning: remote-desktop-manager ISSUES: 10 critical \n    SCAN-001 Package file could not be analyzed: rdm-1.pkg.tar.zst - /home/u/.cache/yay/rdm/rdm-1.pkg.tar.zst\n    SCAN-001 Package file could not be analyzed: rdm-2.pkg.tar.zst - /home/u/.cache/yay/rdm/rdm-2.pkg.tar.zst\n    CRYPTO-003 Monero/Bitcoin wallet address (source sidecar) - /home/u/.cache/yay/rdm/rdm-1.pkg.tar.zst\n    DEEP-001 Decode-and-execute flow - /home/u/.cache/yay/rdm/PKGBUILD\n\n============================================================\nSystem Scan Summary\n\n  Total: 5 packages scanned\n  Issues: 2 packages with issues\n  Severity: 11 critical, 0 high severity findings\n\n  Skipped: 5 packages not found in cache (use --rescan to fetch from AUR):\n    - synergy\n', "aur-scan")
        self.assertEqual([x.package for x in f], ["heidisql", "remote-desktop-manager"])
        self.assertNotIn("Severity", " ".join(x.title for x in f))
        self.assertIn("SCAN-001 Package file could not be analyzed ×2", f[1].title)  # no ignore list here
        self.assertEqual(len(f[1].detail.splitlines()), 4)
        self.assertIn("[/home/u/.cache/yay/heidisql/PKGBUILD]", f[0].detail)
        self.assertEqual(parse_output("Scanning: a OK\nScanning: b OK\n", "x"), [])

    def test_findings_carry_files_and_opener_finds_dirs(self):
        from aur_auto_scanner import opener
        from aur_auto_scanner.scanners.aur_scan import parse_output
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "PKGBUILD").write_text("x")
            out = f"Scanning: demo ISSUES: 1 critical\n    DEEP-001 Decode-and-execute flow - {d}/PKGBUILD\n"
            [f] = parse_output(out, "x")
            self.assertEqual(f.files, [f"{d}/PKGBUILD"])
            self.assertEqual(opener.finding_dirs([f]), {"demo": Path(d)})
            f.files = ["/does/not/exist/PKGBUILD", "relative/path"]
            self.assertEqual(opener.finding_dirs([f]), {})
            with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/codium" if n == "codium" else None):
                self.assertEqual(opener.build_command(Path(d)), ["/usr/bin/codium", d])
                self.assertIsNone(opener.build_command(Path(d), "nonexistent-editor"))
            with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n in ("kate", "xdg-open") else None):
                self.assertEqual(opener.build_command(Path(d), "kate --new"), ["kate", "--new", d])
                self.assertEqual(opener.build_command(Path(d)), ["/usr/bin/xdg-open", d])  # no folder editor: file manager
            self.assertIsNone(opener.build_command(Path(d) / "missing"))

    def test_directory_of_finds_the_folder_of_the_first_existing_file(self):
        from aur_auto_scanner import opener
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "PKGBUILD").write_text("x")
            self.assertEqual(opener.directory_of(["/nope/PKGBUILD", f"{d}/PKGBUILD"]), Path(d))
            self.assertIsNone(opener.directory_of(["/nope/PKGBUILD", "relative/x"]))
            self.assertIsNone(opener.directory_of([]))

    def test_aur_scan_ignore_list(self):
        from aur_auto_scanner.scanners.aur_scan import parse_output
        sample = "Scanning: heidisql ISSUES: 1 critical\n    DEEP-001 Decode - /p/PKGBUILD\nScanning: rdm ISSUES: 2 critical\n    SCAN-001 Package file could not be analyzed: a.zst - /p/a.zst\n    CRYPTO-003 Wallet - /p/a.zst\n"
        self.assertEqual([f.package for f in parse_output(sample, "x", {"SCAN-001"})], ["heidisql", "rdm"])
        rdm = parse_output(sample, "x", {"SCAN-001"})[1]
        self.assertIn("1 issue –", rdm.title)
        self.assertNotIn("SCAN-001", rdm.title)
        self.assertEqual([f.package for f in parse_output(sample, "x", {"heidisql"})], ["rdm"])
        self.assertEqual([f.package for f in parse_output(sample, "x", {"rdm:CRYPTO-003", "SCAN-001"})], ["heidisql"])
        only_ignored = "Scanning: rdm ISSUES: 1 critical\n    SCAN-001 Package file could not be analyzed: a.zst - /p/a.zst\n"
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, only_ignored)), \
             mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"):
            self.assertEqual(AurScan(["SCAN-001"]).scan().status, CLEAN)  # nothing left to report
            self.assertEqual(AurScan([]).scan().status, WARNING)

    def test_aur_scan(self):
        p = mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan")
        p.start()
        self.addCleanup(p.stop)
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, "unexpected output format")):
            r = AurScan().scan()
            self.assertEqual(r.status, WARNING)
            self.assertEqual(len(r.findings), 1)  # unparseable output still must not be lost
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, 'AUR Security Scanner | System Audit\n============================================================\n\nGetting installed AUR packages...\nFound 10 AUR packages installed\n\nIOC name check: no installed package matches a known-malicious name indicator.\n\nScanning: chkrootkit OK\nScanning: heidisql ISSUES: 1 critical \n    DEEP-001 Decode-and-execute flow - /home/u/.cache/yay/heidisql/PKGBUILD\nScanning: multitail OK\nScanning: remote-desktop-manager ISSUES: 10 critical \n    SCAN-001 Package file could not be analyzed: rdm-1.pkg.tar.zst - /home/u/.cache/yay/rdm/rdm-1.pkg.tar.zst\n    SCAN-001 Package file could not be analyzed: rdm-2.pkg.tar.zst - /home/u/.cache/yay/rdm/rdm-2.pkg.tar.zst\n    CRYPTO-003 Monero/Bitcoin wallet address (source sidecar) - /home/u/.cache/yay/rdm/rdm-1.pkg.tar.zst\n    DEEP-001 Decode-and-execute flow - /home/u/.cache/yay/rdm/PKGBUILD\n\n============================================================\nSystem Scan Summary\n\n  Total: 5 packages scanned\n  Issues: 2 packages with issues\n  Severity: 11 critical, 0 high severity findings\n\n  Skipped: 5 packages not found in cache (use --rescan to fetch from AUR):\n    - synergy\n')):
            r = AurScan().scan()
            self.assertEqual(len(r.findings), 2)
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(127, "nope")):
            self.assertFalse(AurScan().scan().ok)

    def _scan(self, out, code=1, **settings):
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(code, out)), \
                mock.patch.object(AurScan, "_binary", return_value="aur-scan"), \
                mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={}), \
                mock.patch("aur_auto_scanner.ignores.load", return_value=[]):
            return AurScan(settings=Settings(**settings)).scan()

    def test_aur_scan_high_findings_without_detail_lines_are_not_clean(self):
        r = self._scan("Scanning: a ISSUES: 2 high \nScanning: b OK\n")
        self.assertEqual((r.status, [f.package for f in r.findings]), ("warning", ["a"]))
        self.assertEqual(r.findings[0].codes, ["UNLISTED-HIGH"])
        self.assertIn("2 issues", r.findings[0].title)
        mixed = self._scan("Scanning: a ISSUES: 1 critical 3 high \n    DEEP-001 X - /c/a/PKGBUILD\n")
        self.assertEqual(mixed.findings[0].codes, ["UNLISTED-HIGH", "DEEP-001"])

    def test_aur_scan_reads_the_high_findings_from_a_json_scan_of_the_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "paru" / "clone" / "a"
            d.mkdir(parents=True)
            (d / "PKGBUILD").write_text("")
            (d / ".SRCINFO").write_text("pkgbase = a\n\tpkgver = 2\n\tpkgrel = 1\n")
            finding = {"severity": "high", "id": "URL-001", "title": "Raw IP\nin URL",
                       "location": {"file": str(d / "src" / "x.dll"), "line": 7}}
            report = json.dumps({"findings": [finding, dict(finding, severity="low", id="META-001")]}, indent=2)
            calls = []

            def fake_run(cmd, *args, **kwargs):
                calls.append(cmd)
                if "scan" in cmd:
                    return 0, report + "\n\n=====\nPackage: a v2-1\n"  # the summary arrives on stderr
                return 1, "Scanning: a ISSUES: 2 high \n"

            def scan(**settings):
                with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                        mock.patch("aur_auto_scanner.scanners.aur_scan.run", side_effect=fake_run), \
                        mock.patch.object(AurScan, "_binary", return_value="aur-scan"), \
                        mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={}), \
                        mock.patch("aur_auto_scanner.ignores.load", return_value=[]):
                    return AurScan(settings=Settings(**settings)).scan()

            r = scan()
            self.assertIn(["aur-scan", "--no-color", "scan", str(d), "--format", "json"], calls)
            f = r.findings[0]
            self.assertEqual(f.codes, ["URL-001", "UNLISTED-HIGH"])  # one of the two is only counted by "system"
            self.assertEqual((f.version, f.files), ("2-1", [str(d / "src" / "x.dll")]))
            self.assertIn("Raw IP in URL", f.title)
            self.assertIn("x.dll:7", r.log)
            self.assertNotIn("META-001", r.log + f.detail)
            ignored = scan(aur_scan_extra_args="--config /etc/x.toml")
            self.assertIn(["aur-scan", "--no-color", "--config", "/etc/x.toml", "scan", str(d), "--format", "json"],
                          calls)
            self.assertEqual(ignored.status, "warning")
            report = "error: broken"  # unreadable: the count must stay visible
            self.assertEqual(scan().findings[0].codes, ["UNLISTED-HIGH"])

    def test_aur_scan_rule_ids_without_digits_are_kept(self):
        r = self._scan("Scanning: a ISSUES: 2 critical \n    EXEC-REMOTE Runs remote code - /c/a/x.install\n"
                       "    TI-UNCHECKED-001 Not checked - /c/a/PKGBUILD\n")
        self.assertEqual(r.findings[0].codes, ["EXEC-REMOTE", "TI-UNCHECKED-001"])

    def test_aur_scan_ioc_alert_is_critical(self):
        r = self._scan("IOC ALERT: 1 installed package(s) match known-malicious indicators:\n  bad -> Campaign (c1)\n"
                       "  Remove these immediately and treat the host as compromised.\n\nScanning: ok OK\n")
        self.assertEqual((r.status, [(f.package, f.severity) for f in r.findings]), ("critical", [("bad", "critical")]))

    def test_aur_scan_unchecked_and_skipped_packages_are_visible(self):
        out = ("Scanning: a error: boom\nScanning: b OK\n\n  Errors: 1 package(s) could not be fetched or scanned and "
               "were NOT reviewed:\n    - a: scan error: boom\n")
        r = self._scan(out)
        self.assertEqual(r.status, "error")
        self.assertIn("a: scan error", r.message)
        r = self._scan("Scanning: b OK\n\n  Skipped: 2 packages not found in cache (use --rescan):\n    - x\n    - y\n", 0)
        self.assertEqual(r.status, "clean")
        self.assertIn("x, y", r.notes[0])

    def test_aur_scan_packages_that_are_not_in_the_aur_are_a_note_not_an_error(self):
        gone = ("Fetching: a OK\nFetching: mine fetch error: Not found: Package 'mine' not found in AUR\n\n"
                "  No security issues found in installed AUR packages.\n\n  Errors: 1 package(s) could not be fetched "
                "or scanned and were NOT reviewed:\n    - mine: fetch error: Not found: Package 'mine' not found in AUR\n")
        r = self._scan(gone)
        self.assertEqual(r.status, "clean")
        self.assertIn("mine", r.notes[0])
        self.assertIn("not in the AUR", r.notes[0])
        other = gone + "    - b: fetch error: network down\n"  # a real failure still is an error
        self.assertEqual(self._scan(other).status, "error")
        no_summary = gone.replace("No security issues found in installed AUR packages.", "?")  # unknown reason for the exit code
        self.assertNotEqual(self._scan(no_summary).status, "clean")

    def test_aur_scan_rescan_output_and_unlisted_lower_findings(self):
        r = self._scan("Fetching: a ISSUES: 1 critical \n    DEEP-001 X - /c/a/PKGBUILD\n")
        self.assertEqual([f.package for f in r.findings], ["a"])
        r = self._scan("Scanning: a OK\n", aur_scan_fail_on="medium")  # gate tripped, nothing listed
        self.assertEqual((r.status, len(r.findings)), ("warning", 1))

    def test_ensure_release_stays_on_the_newest_stable_tag(self):
        from aur_auto_scanner import vendor
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_DATA_HOME": tmp}):
            up = Path(tmp) / "up"
            def git(*a):
                subprocess.run(["git", "-C", str(up), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                *a], check=True, capture_output=True)
            def commit(text, tag=""):
                (up / "f").write_text(text)
                git("add", "f")
                git("commit", "-qm", text)
                if tag:
                    git("tag", "-a", tag, "-m", tag)
            up.mkdir()
            git("init", "-q")
            commit("one", "v2.0.0")
            url, d = up.as_uri(), vendor.vendor_root() / "demo"
            self.assertEqual(vendor.ensure_repo(url, d)[0], True)  # an old checkout of the default branch
            commit("two", "v10.0.0")
            commit("candidate", "v11.0.0-rc.1")
            self.assertEqual(vendor.ensure_release(url, d), (True, "v10.0.0"))
            self.assertEqual((d / "f").read_text(), "two")
            self.assertEqual(vendor.ensure_release(url, d), (True, "v10.0.0"))
            shutil.rmtree(d)
            self.assertEqual(vendor.ensure_release(url, d), (True, "v10.0.0"))
            self.assertEqual(vendor.ensure_release((Path(tmp) / "gone").as_uri(), d)[0], True)  # offline: keep it

    def test_offline_update_keeps_the_checkout(self):
        from aur_auto_scanner import vendor
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_DATA_HOME": tmp}):
            d = vendor.vendor_root() / "demo"
            up = Path(tmp) / "up"
            subprocess.run(["git", "init", "-q", str(up)], check=True)
            subprocess.run(["git", "-C", str(up), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "commit", "-qm", "one", "--allow-empty"], check=True)
            self.assertEqual(vendor.ensure_repo(up.as_uri(), d), (True, "cloned"))
            self.assertEqual(vendor.ensure_repo(up.as_uri(), d), (True, "already up to date"))
            shutil.rmtree(up)  # like no network
            ok, msg = vendor.ensure_repo(up.as_uri(), d)
            self.assertTrue(ok and msg.startswith("stale:"), msg)
            self.assertTrue((d / ".git").is_dir())

    def test_update_log_reaches_the_history(self):
        from aur_auto_scanner import history

        class Fake(Scanner):
            name = "fake"

            def available(self):
                return True

            def update(self):
                self.log_update("database: 42 entries")

            def scan(self):
                return ScanResult("fake", CLEAN, log="scan output")

        fake = Fake()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_STATE_HOME": tmp, "XDG_DATA_HOME": tmp}), \
                mock.patch.object(engine, "enabled_scanners", return_value=[fake]):
            report = engine.run_scan(Settings(), manual=True)
            [path] = history.record(report, "test", 0.0, 0.0)
            text = history.Entry.log_text(type("E", (), {"path": path})())
        self.assertLess(text.index("--- update ---\ndatabase: 42 entries"), text.index("--- output ---"))

    def test_amc_refresh_does_not_run_a_second_scan_and_is_logged(self):
        sc = amc.AurMalwareCheck()
        out = "--- campaigns.json refresh ---\n  = aur-infected (unchanged)\n-----------------------------\nlist\n"
        with mock.patch.object(amc.AurMalwareCheck, "_cwd_cmd", return_value=(0, out)) as cmd:
            sc._refresh_campaigns()
        cmd.assert_called_once_with(["--refresh-campaigns", "--list-campaigns"], 120)
        self.assertEqual(sc.update_lines(), ["campaign definitions: refreshed from upstream", "  = aur-infected (unchanged)"])

    def test_aur_scan_keeps_the_old_build_and_retries_when_a_build_fails(self):
        from aur_auto_scanner import vendor
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_DATA_HOME": tmp}), \
                mock.patch("aur_auto_scanner.scanners.aur_scan.which", side_effect=lambda n: None if n == "aur-scan" else n), \
                mock.patch.object(vendor, "ensure_release", return_value=(True, "v2.0.0")), \
                mock.patch.object(vendor, "head", return_value="new"), mock.patch.object(vendor, "version", return_value="new"), \
                mock.patch.object(AurScan, "_build", return_value=(False, "error: boom")) as build:
            binary = vendor.vendor_root() / "ks-aur-scanner" / "target" / "release" / "aur-scan"
            binary.parent.mkdir(parents=True)
            binary.write_text("old")
            for _ in range(2):
                sc = AurScan()
                sc._update_program()
            self.assertEqual(build.call_count, 2)  # tried again next time
            self.assertTrue(binary.exists())
            self.assertIn("build: FAILED, the previous build is still used", sc.update_lines())

    def test_aur_scan_build_failure_is_reported_with_log(self):
        sc = AurScan()
        with mock.patch.object(AurScan, "_binary", return_value=None), \
             mock.patch.object(AurScan, "update", autospec=True, side_effect=lambda self: (setattr(self, "_build_log", "error: linker `cc` not found"), setattr(self, "_prepared", True))) as up:
            r = sc.scan()
            sc.scan()
        self.assertEqual(r.status, "error")
        self.assertIn("linker `cc` not found", r.message)
        self.assertIn("linker", r.log)
        self.assertEqual(up.call_count, 1)  # a failed build is not retried within the same scan

    def test_amc_python_version_check(self):
        sc = amc.AurMalwareCheck()
        with mock.patch("aur_auto_scanner.scanners.aur_malware_check.which", side_effect=lambda n: "/usr/bin/python3" if n == "python3" else None), \
             mock.patch("aur_auto_scanner.scanners.aur_malware_check.run", return_value=(0, "3 12\n")):
            self.assertIsNone(amc._python())
            self.assertFalse(sc.available())
            self.assertIn("Python 3.14+", sc.unavailable_reason())
        with mock.patch("aur_auto_scanner.scanners.aur_malware_check.which", side_effect=lambda n: "/usr/bin/python3" if n in ("python3", "git") else None), \
             mock.patch("aur_auto_scanner.scanners.aur_malware_check.run", return_value=(0, "3 14\n")):
            self.assertEqual(amc._python(), "/usr/bin/python3")
            self.assertTrue(sc.available())


class ReportTest(unittest.TestCase):
    def test_clean_feedback(self):
        self.assertIn("No threats found", engine.Report([ScanResult("a", CLEAN)]).summary())
        self.assertIn("skipped", engine.Report([], skipped="gaming mode active").summary())

    def test_every_enabled_scanner_gets_a_result(self):
        class Gone:
            name = "gone"
            def available(self): return False
            def unavailable_reason(self): return "not installed"
        class Fine:
            name = "fine"
            def available(self): return True
            def update(self): pass
            def scan(self): return ScanResult("fine", CLEAN)
        with mock.patch.object(engine, "enabled_scanners", return_value=[Gone(), Fine()]), \
             mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=False):
            r = engine.run_scan(Settings(update_sources_before_scan=False), manual=True)
        self.assertEqual([x.backend for x in r.results], ["gone", "fine"])
        self.assertEqual(r.results[0].status, "error")
        self.assertIn("not available: not installed", r.results[0].message)

    def test_run_scan_skips_missing_and_survives_errors(self):
        class Boom:
            name = "boom"
            def available(self): return True
            def update(self): raise RuntimeError
            def scan(self): raise RuntimeError("x")
        with mock.patch.object(engine, "enabled_scanners", return_value=[Boom()]), \
             mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=False):
            r = engine.run_scan(Settings(), manual=True)
        self.assertEqual(r.results[0].status, "error")


class MergeFindingsTest(unittest.TestCase):
    def _finding(self, title, detail=""):
        from aur_auto_scanner.scanners.base import Finding
        return Finding(WARNING, title, "aur_scan", package="a", detail=detail)

    def test_a_failed_or_skipped_scan_keeps_the_earlier_findings(self):
        old = {"aur_scan": [self._finding("x")]}
        failed = engine.Report([ScanResult("aur_scan", "error", message="boom"), ScanResult("blocklist", CLEAN)])
        self.assertEqual(engine.merge_findings(old, failed), (old, ["aur_scan"]))
        self.assertEqual(engine.merge_findings(old, engine.Report([], skipped="battery")), (old, []))
        internal = engine.Report([ScanResult("internal", "error", message="boom")])
        self.assertEqual(engine.merge_findings(old, internal), (old, ["aur_scan"]))
        clean = engine.Report([ScanResult("aur_scan", CLEAN)])
        self.assertEqual(engine.merge_findings(old, clean), ({}, []))

    def test_the_order_of_detail_lines_does_not_make_a_finding_new(self):
        a, b = self._finding("x", "one\ntwo"), self._finding("x", "two\none")
        self.assertEqual(engine.finding_key(a), engine.finding_key(b))
        self.assertNotEqual(engine.finding_key(a), engine.finding_key(self._finding("x", "one\nthree")))


class AboutTest(unittest.TestCase):
    def test_clamav_version_line_is_split_into_engine_and_signatures(self):
        from aur_auto_scanner import about
        rows = dict(about.parse_clamav_version("ClamAV 1.5.1/27800/Wed Nov 25 09:00:00 2026"))
        self.assertEqual(rows, {"Engine": "ClamAV 1.5.1", "Signatures": "version 27800 of Wed Nov 25 09:00:00 2026"})
        self.assertIn("unknown", dict(about.parse_clamav_version("ClamAV 1.5.1"))["Signatures"])

    def test_about_works_without_any_scanner_and_never_downloads_or_builds(self):
        from aur_auto_scanner import about
        calls = []
        with tempfile.TemporaryDirectory() as t, \
                mock.patch.dict(os.environ, {"XDG_DATA_HOME": t, "XDG_CACHE_HOME": t, "PATH": t}), \
                mock.patch("subprocess.run", side_effect=lambda cmd, **k: calls.append(cmd)):
            sections = dict(about.collect(Settings()))
        self.assertIn("not downloaded yet", dict(sections["aur-malware-check"])["Program"])
        for name in ("aur-malware-check", "aur-scan (ks-aur-scanner) (switched off)"):
            self.assertTrue(dict(sections[name])["Path"], name)  # the path is always shown
        self.assertIn("not built yet", dict(sections["aur-scan (ks-aur-scanner) (switched off)"])["Program"])
        self.assertIn("not installed", dict(sections["ClamAV"])["Status"])
        self.assertEqual(list(sections)[0], about.PROGRAM)
        self.assertEqual({"Version", "Commit", "Installation", "Location", "Python"}, set(dict(sections[about.PROGRAM])))
        self.assertEqual(dict(sections["Community blocklist"])["Status"], "no verified copy yet")
        self.assertEqual(dict(sections["False-positive list (switched off)"])["Status"], "not used")  # aur-scan is off
        self.assertEqual(calls, [])
        self.assertTrue(all(url.startswith("https://") for _, url in about.links() + about.UPSTREAM))


class AboutPathsTest(unittest.TestCase):
    def test_paths_and_definition_files_of_the_aur_scanners(self):
        from aur_auto_scanner import about
        with tempfile.TemporaryDirectory() as t, \
                mock.patch.dict(os.environ, {"HOME": t, "XDG_DATA_HOME": t + "/.local/share"}):
            checkout = Path(t) / ".local/share/aur-auto-scanner/vendor/aur-malware-check"
            (checkout / "data/campaigns/demo").mkdir(parents=True)
            for name in ("campaigns.json", "campaigns/demo/packages.txt", "campaigns/demo/SOURCES.md"):
                (checkout / "data" / name).write_text("a\n")
            extra = Path(t) / ".local/share/aur-scanner/ioc.toml"
            extra.parent.mkdir(parents=True)
            extra.write_text("")
            with mock.patch.object(about, "which", return_value=None), \
                    mock.patch.object(about.vendor, "version", return_value="abc of 2026-01-01"), \
                    mock.patch.object(about.aur_scan, "built_binary", return_value=t + "/bin/aur-scan"), \
                    mock.patch.object(about.aur_scan, "indicator_info", return_value="Last updated : x; Override file : (none); Indicators : 7"), \
                    mock.patch.object(about, "run", return_value=(0, "aur-scan 3.0.0\n")):
                amc_rows = dict(about._aur_malware_check())
                scan_rows = dict(about._aur_scan())
        self.assertEqual(amc_rows["Path"], "~/.local/share/aur-auto-scanner/vendor/aur-malware-check")
        self.assertIn("campaigns.json", amc_rows)
        self.assertTrue(amc_rows["campaigns/demo/packages.txt"].startswith("file of "))
        self.assertNotIn("campaigns/demo/SOURCES.md", amc_rows)
        self.assertEqual(scan_rows["Path"], "~/bin/aur-scan")
        self.assertIn("~/.local/share/aur-scanner/ioc.toml", scan_rows["Additional indicator file"])
        self.assertEqual(scan_rows["Threat indicators"], "7, last updated x")
        self.assertNotIn("Rules and indicators", scan_rows)
        with mock.patch.object(about, "which", return_value=None), \
                mock.patch.object(about.aur_scan, "built_binary", return_value="/x/aur-scan"), \
                mock.patch.object(about.aur_scan, "indicator_info", return_value=""), \
                mock.patch.object(about, "indicator_files", return_value=[]), \
                mock.patch.object(about, "run", return_value=(1, "")):
            unknown = dict(about._aur_scan())
        self.assertNotIn("Threat indicators", unknown)  # nothing determined: no row at all
        self.assertNotIn("Additional indicator file", unknown)


class AutostartDefaultTest(unittest.TestCase):
    def test_a_new_installation_does_not_start_at_login_but_a_saved_choice_stays(self):
        from aur_auto_scanner import settings as st
        self.assertFalse(st.Settings().autostart)
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "settings.json"
            path.write_text('{"schema": 12, "autostart": true}')
            self.assertTrue(st.Settings.load(path).autostart)  # earlier installations keep what they had

    def test_the_package_ships_no_autostart_entry(self):
        root = Path(__file__).resolve().parents[1]
        self.assertNotIn("xdg/autostart", (root / "PKGBUILD").read_text())


class ReleaseStampTest(unittest.TestCase):
    @staticmethod
    def _pkgbuild_as_in_git(root: Path, target: Path) -> None:
        """The release workflow stamps the checkout before it runs the tests: start from the tag form of git."""
        text = re.sub(r'#commit=[0-9a-f]+"', '#tag=v$pkgver"', (root / "PKGBUILD").read_text())
        (target / "PKGBUILD").write_text(text)

    def test_set_version_stamps_version_and_commit(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "src" / "aur_auto_scanner").mkdir(parents=True)
            (Path(t) / "scripts").mkdir()
            for name in ("scripts/set-version.sh", "src/aur_auto_scanner/__init__.py", "pyproject.toml"):
                shutil.copy(root / name, Path(t) / name)
            self._pkgbuild_as_in_git(root, Path(t))
            sha = "0123456789abcdef0123456789abcdef01234567"
            subprocess.run(["sh", "scripts/set-version.sh", "v1.2.3"], cwd=t, check=True, capture_output=True,
                           env=dict(os.environ, GITHUB_SHA=sha))
            text = (Path(t) / "src" / "aur_auto_scanner" / "__init__.py").read_text()
            self.assertIn('__version__ = "1.2.3"', text)
            self.assertIn(f'__commit__ = "{sha}"', text)
            pkgbuild = (Path(t) / "PKGBUILD").read_text()
            self.assertIn(f'#commit={sha}")', pkgbuild)
            self.assertNotIn("#tag=", pkgbuild)
            self.assertIn("pkgver=1.2.3", pkgbuild)
            subprocess.run(["sh", "scripts/set-version.sh", "v1.2.3"], cwd=t, check=True, capture_output=True,
                           env=dict(os.environ, GITHUB_SHA="f" * 40))  # stamping again replaces the commit
            self.assertIn(f'#commit={"f" * 40}")', (Path(t) / "PKGBUILD").read_text())

    def test_without_a_commit_the_tag_stays(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "src" / "aur_auto_scanner").mkdir(parents=True)
            (Path(t) / "scripts").mkdir()
            for name in ("scripts/set-version.sh", "src/aur_auto_scanner/__init__.py", "pyproject.toml"):
                shutil.copy(root / name, Path(t) / name)
            self._pkgbuild_as_in_git(root, Path(t))
            env = {k: v for k, v in os.environ.items() if k != "GITHUB_SHA"}
            subprocess.run(["sh", "scripts/set-version.sh", "v1.2.3"], cwd=t, check=True, capture_output=True, env=env)
            self.assertIn("#tag=v$pkgver", (Path(t) / "PKGBUILD").read_text())


class FetchMissingTest(unittest.TestCase):
    """Packages no helper cache holds: fetched from a local stand-in for the AUR; makepkg is never really run."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(t / "cache"), "XDG_CONFIG_HOME": str(t / "cfg"),
                                           "XDG_DATA_HOME": str(t / "data")})
        env.start()
        self.addCleanup(env.stop)
        up = t / "demo.git"
        up.mkdir()

        def git(*a):
            subprocess.run(["git", "-C", str(up), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a],
                           check=True, capture_output=True)

        git("init", "-q")
        for version in ("1.0", "2.0"):
            (up / "PKGBUILD").write_text(f"pkgname=demo\npkgver={version}\n")
            (up / ".SRCINFO").write_text(f"pkgbase = demo\n\tpkgver = {version}\n\tpkgrel = 1\n\npkgname = demo\n")
            git("add", "-A")
            git("commit", "-qm", version)
        url = mock.patch.object(fetch_missing, "AUR_URL", t.as_uri() + "/{}.git")
        url.start()
        self.addCleanup(url.stop)
        self.unpacked = []

        def unpack(work):
            self.unpacked.append(work)
            (work / "src").mkdir()
            return True, ""

        patch = mock.patch.object(fetch_missing, "_unpack", side_effect=unpack)
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def finding(code, severity, path=""):
        return {"severity": severity, "code": code, "title": "t", "path": path, "line": None}

    def test_the_installed_version_is_fetched_unpacked_once_and_reused(self):
        scans = []

        def scan(directory):
            scans.append((directory / "src").is_dir())
            return [self.finding("A-1", "high")] if not scans[-1] else [self.finding("B-1", "high")]

        r = fetch_missing.prepare("demo", "1.0-1", scan, lambda f, v: False)
        self.assertEqual((r.version, r.installed_match, r.unpacked, r.problem), ("1.0-1", True, True, ""))
        self.assertIn("pkgver=1.0", (r.directory / "PKGBUILD").read_text())
        self.assertFalse((r.directory / ".git").exists())  # the sandbox never gets a repository
        self.assertEqual(scans, [False, True])  # repository files first, then the unpacked tree
        # what the repository files showed stays, whatever happened in the work folder afterwards
        self.assertEqual([f["code"] for f in r.findings], ["A-1", "B-1"])
        log = "\n".join(r.log)
        for expected in ("downloaded from file:", "version 1.0-1 (the installed one)", "downloaded and unpacked"):
            self.assertIn(expected, log)
        again = fetch_missing.prepare("demo", "1.0-1", scan, lambda f, v: False)
        self.assertIn("nothing downloaded again", "\n".join(again.log))
        self.assertEqual((len(self.unpacked), [f["code"] for f in again.findings]), (1, ["A-1", "B-1"]))
        newer = fetch_missing.prepare("demo", "9.9-1", scan, lambda f, v: False)  # not in the history: newest
        self.assertEqual((newer.version, newer.installed_match, len(self.unpacked)), ("2.0-1", False, 2))
        self.assertEqual(fetch_missing.clean_up(set()), ["demo"])
        self.assertFalse(newer.directory.exists())

    def test_a_critical_finding_or_an_unreadable_scan_stops_before_makepkg(self):
        critical = [self.finding("X-1", "critical")]
        r = fetch_missing.prepare("demo", "2.0-1", lambda d: critical, lambda f, v: True)
        self.assertEqual((r.unpacked, r.findings, self.unpacked), (False, critical, []))
        self.assertIn("critical", r.problem)
        fetch_missing.clean_up(set())
        r = fetch_missing.prepare("demo", "2.0-1", lambda d: None, lambda f, v: False)
        self.assertEqual((r.directory, self.unpacked), (None, []))

    def test_unknown_packages_and_odd_names_are_reported_not_guessed(self):
        self.assertTrue(fetch_missing.prepare("nothing", "1-1", lambda d: [], lambda f, v: False).problem)
        self.assertTrue(fetch_missing.prepare("../etc", "1-1", lambda d: [], lambda f, v: False).problem)

    def test_makepkg_only_runs_sandboxed_and_never_builds(self):
        work = Path("/tmp/work/demo")
        cmd = fetch_missing.sandbox_command(work)
        self.assertEqual(cmd[0], "bwrap")
        self.assertEqual([cmd[i + 1] for i, c in enumerate(cmd) if c == "--bind"], [str(work)])  # only writable place
        self.assertNotIn(str(Path.home()), cmd)
        for option in ("--unshare-all", "--clearenv", "--new-session", "--die-with-parent"):
            self.assertIn(option, cmd)
        self.assertLess(cmd.index("makepkg"), cmd.index("--nobuild"))
        self.assertNotIn("--noprepare", cmd)

    def test_without_bubblewrap_nothing_is_run(self):
        mock.patch.stopall()
        with mock.patch.object(fetch_missing, "which", return_value=None), \
                mock.patch.object(fetch_missing, "run") as run:
            self.assertIn("bwrap", fetch_missing._unpack(Path("/tmp/x"))[1])
        run.assert_not_called()

    def test_a_failing_prepare_falls_back_to_extracting_only(self):
        mock.patch.stopall()
        results = iter([(4, "==> ERROR: A failure occurred in prepare()."), (0, "")])
        with mock.patch.object(fetch_missing, "which", return_value="/usr/bin/x"), \
                mock.patch.object(fetch_missing, "run", side_effect=lambda *a, **k: next(results)) as run:
            ok, problem = fetch_missing._unpack(Path("/tmp/x"))
        self.assertTrue(ok)
        self.assertIn("only extracted", problem)
        self.assertIn("--noprepare", run.call_args_list[1].args[0])
        self.assertTrue(all(c.args[0][0] == "bwrap" for c in run.call_args_list))

    def test_aur_scan_reports_the_findings_of_fetched_packages(self):
        report = json.dumps({"findings": [{"severity": "critical", "id": "X-1", "title": "Bad thing", "location": {}},
                                          {"severity": "high", "id": "Y-1", "title": "Odd", "location": {}}]})
        system = "Scanning: other OK\n\n  Skipped: 1 packages not found in cache (use --rescan):\n    - demo\n"

        def fake_run(cmd, *args, **kwargs):
            return (0, report) if "scan" in cmd else (0, system)

        def scan(ignore=(), **settings):
            with mock.patch("aur_auto_scanner.scanners.aur_scan.run", side_effect=fake_run), \
                    mock.patch.object(AurScan, "_binary", return_value="aur-scan"), \
                    mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"demo": "1.0-1"}), \
                    mock.patch("aur_auto_scanner.ignores.load", return_value=[]):
                return AurScan(list(ignore), settings=Settings(**settings)).scan()

        off = scan()
        self.assertEqual(off.status, "clean")
        self.assertIn("did not check 1 package", off.notes[0])
        on = scan(aur_scan_fetch_missing=True)
        self.assertEqual((on.status, [f.package for f in on.findings]), ("warning", ["demo"]))
        self.assertEqual((on.findings[0].codes, on.findings[0].version), (["Y-1", "X-1"], "1.0-1"))
        self.assertTrue(any("only partly checked" in n and "critical" in n for n in on.notes), on.notes)
        self.assertEqual(self.unpacked, [])
        accepted = scan(["X-1", "Y-1"], aur_scan_fetch_missing=True)  # accepted: unpacking allowed
        self.assertEqual((accepted.status, len(self.unpacked)), ("clean", 1))
        self.assertIn("fetched and unpacked", accepted.notes[0])
        scanner = AurScan(["X-1", "Y-1"], settings=Settings(aur_scan_fetch_missing=True))
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", side_effect=fake_run), \
                mock.patch.object(AurScan, "_binary", return_value="aur-scan"), \
                mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"demo": "1.0-1"}), \
                mock.patch("aur_auto_scanner.ignores.load", return_value=[]):
            scanner.scan()
        self.assertTrue(any(line.startswith("missing package demo: ") for line in scanner.update_lines()))

    def test_rescan_findings_are_not_hidden_by_rules_for_another_version(self):
        out = "Fetching: demo ISSUES: 1 critical \n    X-1 Bad - /tmp/x/PKGBUILD\n"
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, out)), \
                mock.patch.object(AurScan, "_binary", return_value="aur-scan"), \
                mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"demo": "1.0-1"}), \
                mock.patch("aur_auto_scanner.ignores.matcher", side_effect=lambda v: lambda pkg, rule: pkg in v):
            r = AurScan(settings=Settings(aur_scan_rescan=True)).scan()
        self.assertEqual([(f.package, f.version) for f in r.findings], [("demo", "")])


class GamingTest(unittest.TestCase):
    def _proc(self, *names, cmdline=()):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for pid, name in enumerate(names, 100):
            d = Path(tmp.name) / str(pid)
            d.mkdir()
            (d / "comm").write_text(name + "\n")
            (d / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in cmdline))
        return Path(tmp.name)

    def test_idle_gamemode_daemon_is_not_gaming(self):
        """The daemon stays running after the first game; that must not stop all later scans."""
        proc = self._proc("bash", "gamemoded")
        for code, out, expected in ((0, "gamemode is inactive\n", False), (0, "gamemode is active\n", True),
                                    (1, "failed\n", False)):
            with mock.patch("aur_auto_scanner.gaming.run", return_value=(code, out)):
                self.assertEqual(gaming.gaming_active(proc), expected, out)

    def test_game_processes_count_without_asking_gamemode(self):
        with mock.patch("aur_auto_scanner.gaming.run") as run:
            self.assertTrue(gaming.gaming_active(self._proc("gamescope")))
            game = self._proc("reaper", cmdline=("/steam/reaper", "SteamLaunch", "AppId=620", "--", "game"))
            self.assertTrue(gaming.gaming_active(game))
            self.assertTrue(gaming.gaming_active(self._proc("lutris-wrapper:")))
            odd = self._proc("bash")
            (odd / "100" / "comm").write_bytes(b"Spiel \xc3\n")  # a name cut in the middle of a character
            self.assertFalse(gaming.gaming_active(odd))
            # the REAPER audio workstation is not a game
            self.assertFalse(gaming.gaming_active(self._proc("reaper", cmdline=("/opt/REAPER/reaper", "song.rpp"))))
            self.assertFalse(gaming.gaming_active(self._proc("steam", "bash")))
            run.assert_not_called()


class ResetTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.t / "cfg"), "XDG_DATA_HOME": str(self.t / "data"),
                                           "XDG_CACHE_HOME": str(self.t / "cache")})
        env.start()
        self.addCleanup(env.stop)

    def test_deletes_the_apps_folders_and_nothing_else(self):
        keep = self.t / "precious"
        keep.mkdir()
        (keep / "file").write_text("x")
        for folder in reset.folders():
            (folder / "sub").mkdir(parents=True)
            (folder / "sub" / "f").write_text("x")
            (folder / "link").symlink_to(keep)  # removed, its target is not
        locked = reset.folders()[2] / "aur" / "work"  # as unpacked package sources can be
        locked.mkdir(parents=True)
        (locked / "f").write_text("x")
        locked.chmod(0o500)
        autostart.user_file().parent.mkdir(parents=True)
        autostart.user_file().write_text("x")
        other = self.t / "cfg" / "other.conf"
        other.write_text("x")
        self.assertEqual(reset.perform(), [])
        self.assertFalse(any(f.exists() for f in reset.folders()))
        self.assertFalse(autostart.user_file().exists())
        self.assertTrue(other.exists() and (keep / "file").exists())
        self.assertEqual(reset.perform(), [])  # nothing there: nothing to complain about

    def test_the_shown_commands_delete_the_same(self):
        keep = self.t / "cfg" / "other.conf"
        for folder in reset.folders():
            folder.mkdir(parents=True)
            (folder / "f").write_text("x")
        keep.write_text("x")
        locked = reset.folders()[2] / "locked"
        locked.mkdir()
        (locked / "f").write_text("x")
        locked.chmod(0o500)
        autostart.user_file().parent.mkdir(parents=True)
        autostart.user_file().write_text("x")
        script = reset.commands()
        self.assertNotIn("systemctl", script)  # no timer of an earlier version here
        subprocess.run(["sh", "-e", "-c", script], check=True)
        self.assertFalse(any(f.exists() for f in reset.folders()))
        self.assertFalse(autostart.user_file().exists())
        self.assertTrue(keep.exists())

    def test_a_linked_folder_is_left_alone_and_named(self):
        target = self.t / "elsewhere"
        target.mkdir()
        (target / "file").write_text("x")
        config = reset.folders()[0]
        config.parent.mkdir(parents=True)
        config.symlink_to(target)
        problems = reset.perform()
        self.assertEqual(len(problems), 1)
        self.assertIn(str(config), problems[0])
        self.assertTrue((target / "file").exists())


class DeferredTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"XDG_DATA_HOME": tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def test_waiting_scans_survive_a_restart_and_the_limit_counts_from_the_first(self):
        with mock.patch("aur_auto_scanner.deferred.time.time", return_value=1000.0):
            deferred.Deferred().add(deferred.PACKAGES, "package change")
        later = deferred.Deferred()
        with mock.patch("aur_auto_scanner.deferred.time.time", return_value=1000.0 + deferred.MAX_WAIT_S - 1):
            later.add(deferred.PACKAGES, "interval")  # does not restart the clock
            self.assertFalse(later.overdue(deferred.PACKAGES))
        self.assertEqual(later.triggers(deferred.PACKAGES), ["package change", "interval"])
        for now in (1000.0 + deferred.MAX_WAIT_S, 10.0):  # waited long enough; clock set back
            with mock.patch("aur_auto_scanner.deferred.time.time", return_value=now):
                self.assertTrue(later.overdue(deferred.PACKAGES), now)
        later.drop(deferred.PACKAGES)
        self.assertEqual(deferred.Deferred().items, {})

    def test_broken_file_means_nothing_is_waiting(self):
        d = deferred.Deferred()
        d.add(deferred.BINARIES, "startup")
        for text in ("nonsense", "[]", '{"binaries": 3}', "null"):
            deferred._path().write_text(text)
            self.assertEqual(deferred.Deferred().items, {}, text)

    def test_only_gaming_can_be_overridden(self):
        s = Settings(skip_on_battery=True)
        with mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=True), \
             mock.patch("aur_auto_scanner.gaming.on_battery", return_value=True):
            self.assertEqual(engine.skip_reason(s, manual=False), engine.GAMING)
            self.assertEqual(engine.skip_reason(s, manual=False, ignore_gaming=True), "running on battery")


class IconsTest(unittest.TestCase):
    def test_bundled_icons_exist_and_map_to_kinds(self):
        import xml.dom.minidom
        from aur_auto_scanner import icons
        for name in (icons.APP, icons.GOOD, icons.BAD):
            xml.dom.minidom.parse(icons.path(name))  # exists and is well-formed
        self.assertTrue(icons.for_kind("good").endswith("status-good.svg"))
        self.assertTrue(icons.for_kind("bad").endswith("status-bad.svg"))
        self.assertTrue(icons.for_kind("info").endswith("aur-auto-scanner.svg"))

    def test_notify_passes_icon(self):
        from aur_auto_scanner import notify
        with mock.patch("subprocess.run") as r:
            notify.notify("t", "b", kind="bad", urgent=True)
        cmd = r.call_args[0][0]
        self.assertEqual(cmd[cmd.index("-i") + 1].rsplit("/", 1)[1], "status-bad.svg")

    def test_click_on_the_notification_calls_back(self):
        from aur_auto_scanner import notify
        hits = []
        done = mock.Mock(returncode=0, stdout="default\n", stderr="")
        with mock.patch("subprocess.run", return_value=done) as r:
            t = notify.notify("t", "b", kind="bad", on_click=lambda: hits.append(1))
            t.join(5)
        cmd = r.call_args[0][0]
        self.assertIn("--wait", cmd)
        self.assertTrue(any(c.startswith("--action=default=") for c in cmd))
        self.assertEqual(cmd[-2:], ["t", "b"])  # options come before title and body
        self.assertEqual(hits, [1])

    def test_dismissed_notification_does_not_call_back(self):
        from aur_auto_scanner import notify
        hits = []
        done = mock.Mock(returncode=0, stdout="\n", stderr="")
        with mock.patch("subprocess.run", return_value=done):
            notify.notify("t", "b", on_click=lambda: hits.append(1)).join(5)
        self.assertEqual(hits, [])

    def test_old_notify_send_falls_back_to_a_plain_notification(self):
        from aur_auto_scanner import notify
        calls = []

        def fake(cmd, **kw):
            calls.append(cmd)
            if "--wait" in cmd:
                return mock.Mock(returncode=1, stdout="", stderr="Unknown option --action")
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch("subprocess.run", side_effect=fake):
            notify.notify("t", "b", on_click=lambda: None).join(5)
        self.assertEqual(len(calls), 2)
        self.assertNotIn("--wait", calls[1])

    def test_report_kind(self):
        from aur_auto_scanner.scanners.base import Finding
        self.assertEqual(engine.Report([ScanResult("a", CLEAN)]).kind, "good")
        from aur_auto_scanner.scanners.base import Finding as F
        rep = engine.Report([ScanResult("aur_scan", WARNING, [F(WARNING, "x", "s")]), ScanResult("blocklist", CLEAN)])
        self.assertIn("1 finding from aur_scan", rep.summary())  # says which scanner reported it
        self.assertEqual(engine.Report([ScanResult("a", CRITICAL, [Finding(CRITICAL, "x", "s")])]).kind, "bad")
        self.assertEqual(engine.Report([ScanResult("a", "error")]).kind, "bad")
        mixed = engine.Report([ScanResult("a", CLEAN), ScanResult("b", "error", [], "x")])
        self.assertEqual(mixed.kind, "bad")  # an enabled scanner that cannot run is an error, not silence
        self.assertIn("Scan incomplete: b: x", mixed.summary())
        self.assertEqual(engine.Report([], skipped="gaming mode active").kind, "info")


def _fp_entry(**kw):
    e = {"package": "heidisql", "versions": ["1:12.*"], "codes": ["DEEP-001"], "reason": "unzip + bash -c in different files",
         "author": "someone", "reported": "2026-10-31"}
    e.update(kw)
    return {"schema": 1, "entries": [e]}


class FalsePositiveListTest(unittest.TestCase):
    def test_repo_list_is_valid(self):
        from aur_auto_scanner import fplist
        data = json.loads((Path(__file__).resolve().parents[1] / "lists" / fplist.LIST_NAME).read_text())
        self.assertTrue(fplist.validate(data))

    def test_validation_rules(self):
        from aur_auto_scanner import fplist
        e = fplist.validate(_fp_entry(description="more text"))[0]
        self.assertEqual((e.author, e.reported, e.description), ("someone", "2026-10-31", "more text"))
        self.assertEqual(fplist.validate(_fp_entry())[0].description, "")  # description is optional
        for bad in (_fp_entry(author=""), _fp_entry(reported="31.10.2026"), _fp_entry(reported="2026-13-01"),
                    _fp_entry(versions=["*"]), _fp_entry(versions=[]), _fp_entry(codes=["deep-001"]),
                    _fp_entry(codes=["*"]), _fp_entry(reason="short"),
                    _fp_entry(package="Bad Name"), {"schema": 2, "entries": []}, []):
            with self.assertRaises(ValueError, msg=str(bad)):
                fplist.validate(bad)
        missing = _fp_entry()
        del missing["entries"][0]["author"]
        with self.assertRaises(ValueError):
            fplist.validate(missing)

    def test_match_with_globs_and_versions(self):
        from aur_auto_scanner import fplist
        entries = fplist.validate(_fp_entry())
        self.assertIsNotNone(fplist.match(entries, "heidisql", "1:12.22-1", "DEEP-001"))
        self.assertIsNone(fplist.match(entries, "heidisql", "2:1.0-1", "DEEP-001"))   # other version
        self.assertIsNone(fplist.match(entries, "heidisql", "1:12.22-1", "DEEP-003"))  # other rule
        self.assertIsNone(fplist.match(entries, "other", "1:12.22-1", "DEEP-001"))
        self.assertIsNone(fplist.match(entries, "heidisql", "", "DEEP-001"))  # unknown version: hide nothing

    def test_refresh_requires_valid_signature_and_load_reverifies(self):
        import os, subprocess
        from aur_auto_scanner import fplist, updater
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": d}):
            key = Path(d) / "k"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            pub = (Path(d) / "k.pub").read_text().strip()
            payload = Path(d) / fplist.LIST_NAME
            payload.write_text(json.dumps(_fp_entry()))
            subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", fplist.SIG_NAMESPACE, str(payload)], check=True)
            files = {fplist._url(fplist.LIST_NAME): payload.read_bytes(), fplist._url(fplist.LIST_NAME + ".sig"): (Path(d) / (fplist.LIST_NAME + ".sig")).read_bytes()}
            with mock.patch.object(updater, "_get", side_effect=lambda u, limit=0, **kw: files[u]):
                self.assertEqual(fplist.refresh(force=True, pubkey=pub), (True, "updated"))
                self.assertEqual(len(fplist.load(pub)), 1)
                self.assertTrue(fplist.refresh(pubkey=pub)[1].startswith("cache is fresh"))
                self.assertEqual(fplist.load(""), [])  # no signing key configured: nothing is trusted
                other = Path(d) / "o"
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
                self.assertEqual(fplist.load((Path(d) / "o.pub").read_text().strip()), [])  # wrong signer
            # tampered cache file is rejected on load
            fplist._paths()[0].write_text(json.dumps(_fp_entry(codes=["DEEP-003"])))
            self.assertEqual(fplist.load(pub), [])
            # a bad download never replaces the cache
            files[fplist._url(fplist.LIST_NAME)] = b'{"schema":1,"entries":[]}'
            with mock.patch.object(updater, "_get", side_effect=lambda u, limit=0, **kw: files[u]):
                ok, msg = fplist.refresh(force=True, pubkey=pub)
            self.assertFalse(ok)

    def test_aur_scan_uses_list_only_when_enabled_and_notes_it_in_the_log(self):
        from aur_auto_scanner import fplist
        out = "Scanning: heidisql ISSUES: 1 critical\n    DEEP-001 Decode - /p/PKGBUILD\n"
        entries = fplist.validate(_fp_entry())
        common = [mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, out)),
                  mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"),
                  mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"heidisql": "1:12.22-1"}),
                  mock.patch("aur_auto_scanner.ignores.load", return_value=[]),
                  mock.patch("aur_auto_scanner.fplist.load", return_value=entries),
                  mock.patch("aur_auto_scanner.fplist.refresh", return_value=(True, "ok"))]
        for p in common:
            p.start()
        self.addCleanup(mock.patch.stopall)
        off = AurScan(use_fp_list=False).scan()
        self.assertEqual(off.status, WARNING)  # not used when the checkbox is off
        self.assertIn("community false-positive list: off", off.log)  # the log says why nothing was hidden
        self.assertTrue(any("switched off" in n for n in off.notes))  # and so does the findings window
        self.assertIn("scanned PKGBUILD version / installed version: heidisql 1:12.22-1 / 1:12.22-1", off.log)
        self.assertIn("heidisql 1:12.22-1:", off.findings[0].title)
        on = AurScan(use_fp_list=True).scan()
        self.assertEqual(on.status, CLEAN)
        self.assertIn("hidden by the community false-positive list", on.log)
        self.assertIn("community false-positive list: on, 1 entries", on.log)
        self.assertTrue(any("1 finding(s) were hidden" in n for n in on.notes))
        with mock.patch("aur_auto_scanner.fplist.load", return_value=[]):  # enabled, but no verified list in the cache
            missing = AurScan(use_fp_list=True).scan()
        self.assertEqual(missing.status, WARNING)
        self.assertTrue(any("on but not available" in n for n in missing.notes))
        self.assertIn("reported by someone, 2026-10-31", on.log)


def _bl_entry(**kw):
    e = {"package": "evil-bin", "reason": "installs a reverse shell from the install script", "author": "someone",
         "reported": "2026-10-31"}
    e.update(kw)
    return {"schema": 1, "entries": [e]}


class BlocklistTest(unittest.TestCase):
    def test_repo_lists_are_valid(self):
        root = Path(__file__).resolve().parents[1] / "lists"
        from aur_auto_scanner import fplist
        blocklist.validate(json.loads((root / blocklist.LIST_NAME).read_text()))
        fplist.validate(json.loads((root / fplist.LIST_NAME).read_text()))
        self.assertEqual(signedlist.main(["x", "validate", str(root / blocklist.LIST_NAME), str(root / fplist_name())]), 0)

    def test_validation_and_match(self):
        e = blocklist.validate(_bl_entry())[0]
        self.assertEqual(e.versions, ["*"])  # no versions = all
        for bad in (_bl_entry(package="Bad Name"), _bl_entry(author=""), _bl_entry(reported="yesterday"),
                    _bl_entry(reason="bad"), _bl_entry(versions=[]), _bl_entry(reference="http://x"),
                    {"schema": 9, "entries": []}):
            with self.assertRaises(ValueError, msg=str(bad)):
                blocklist.validate(bad)
        entries = blocklist.validate(_bl_entry(versions=["1.2.*"], reference="https://example.org/advisory"))
        self.assertIsNotNone(blocklist.match(entries, "evil-bin", "1.2.7-1"))
        self.assertIsNone(blocklist.match(entries, "evil-bin", "1.3.0-1"))
        self.assertIsNone(blocklist.match(entries, "other", "1.2.7-1"))
        self.assertIsNotNone(blocklist.match(blocklist.validate(_bl_entry()), "evil-bin", "9:9-9"))

    def test_scanner_flags_installed_match_and_errors_without_a_list(self):
        from aur_auto_scanner.scanners.blocklist import CommunityBlocklist
        entries = blocklist.validate(_bl_entry(versions=["1.*"], reference="https://example.org/a"))
        loaded = signedlist.Loaded(entries, "2026-10-31T18:45:01Z", 0.0)
        with mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(True, "updated")), \
             mock.patch("aur_auto_scanner.blocklist.load", return_value=loaded), \
             mock.patch("aur_auto_scanner.scanners.blocklist.installed_versions",
                        return_value={"evil-bin": "1.0-1", "fine": "2-1"}):
            r = CommunityBlocklist().scan()
        self.assertEqual((r.status, r.findings[0].package, r.findings[0].version), (CRITICAL, "evil-bin", "1.0-1"))
        self.assertIn("reported by someone on 2026-10-31", r.findings[0].detail)
        self.assertIn("from 2026-10-31 18:45 UTC", r.log)
        with mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(False, "HTTP Error 404")), \
             mock.patch("aur_auto_scanner.blocklist.load", return_value=None):
            r = CommunityBlocklist().scan()
        self.assertEqual(r.status, "error")  # protection incomplete: not silent
        self.assertIn("HTTP Error 404", r.message)
        with mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(True, "cache is fresh")), \
             mock.patch("aur_auto_scanner.blocklist.load", return_value=signedlist.Loaded([], "", 0.0)), \
             mock.patch("aur_auto_scanner.scanners.blocklist.installed_versions", return_value={"fine": "2-1"}):
            self.assertEqual(CommunityBlocklist().scan().status, CLEAN)


def fplist_name():
    from aur_auto_scanner import fplist
    return fplist.LIST_NAME


class LowPriorityTest(unittest.TestCase):
    NICE = "import os; print(os.nice(0))"

    def tearDown(self):
        from aur_auto_scanner.scanners import base
        base.set_low_priority(True)

    def test_scanner_processes_really_run_niced(self):
        import shutil
        from aur_auto_scanner.scanners import base
        if not shutil.which("nice"):
            self.skipTest("nice not available")
        base.set_low_priority(True)
        code, out = base.run([sys.executable, "-c", self.NICE], 30, low_priority=True)
        self.assertEqual((code, out.strip()), (0, "19"))
        code, out = base.run([sys.executable, "-c", self.NICE], 30)  # heavy work only: plain calls stay normal
        self.assertNotEqual(out.strip(), "19")
        base.set_low_priority(False)  # the user switched it off
        code, out = base.run([sys.executable, "-c", self.NICE], 30, low_priority=True)
        self.assertNotEqual(out.strip(), "19")

    def test_prefix_uses_only_tools_that_exist(self):
        from aur_auto_scanner.scanners import base
        with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}"):
            self.assertEqual(base.priority_prefix(), ["nice", "-n", "19", "ionice", "-c", "2", "-n", "7"])
        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/nice" if n == "nice" else None):
            self.assertEqual(base.priority_prefix(), ["nice", "-n", "19"])
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(base.priority_prefix(), [])  # nothing to prepend: the command just runs normally

    def test_engine_applies_the_setting_and_scanners_use_it(self):
        from aur_auto_scanner.scanners import base
        self.assertTrue(Settings().low_priority_scans)
        seen = []
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", side_effect=lambda cmd, timeout=0, low_priority=False: seen.append(low_priority) or (0, "")), \
             mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"), \
             mock.patch("aur_auto_scanner.gaming.gaming_active", return_value=False):
            engine.run_scan(Settings(use_aur_scan=True, use_aur_malware_check=False, use_community_blocklist=False,
                                     low_priority_scans=False, update_sources_before_scan=False), manual=True)
            self.assertIs(base._low_priority, False)
        self.assertEqual(seen, [True])  # the scan call asks for low priority; the setting decides whether it applies


class SingleInstanceTest(unittest.TestCase):
    def test_second_instance_is_refused_and_lock_is_released(self):
        from aur_auto_scanner import singleton
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.lock"
            first = singleton.acquire(p)
            self.assertIsNotNone(first)
            self.assertIsNone(singleton.acquire(p))  # a second instance must not start
            self.assertEqual(p.read_text(), str(os.getpid()))
            first.close()  # process exit does the same: no stale lock after a crash
            again = singleton.acquire(p)
            self.assertIsNotNone(again)
            again.close()

    def test_save_failure_is_an_error_not_silent(self):
        with tempfile.TemporaryDirectory() as d:
            blocker = Path(d) / "cfg"
            blocker.write_text("a file where the config directory should be")
            with self.assertRaises(OSError):
                Settings(use_aur_scan=False).save(blocker / "settings.json")  # the app catches this and notifies

    def test_disabled_scanner_stays_disabled_across_save_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "cfg" / "settings.json"
            s = Settings.load(p)  # first start: defaults
            s.use_aur_scan = True
            s.save(p)
            s = Settings.load(p)
            self.assertTrue(s.use_aur_scan)
            s.use_aur_scan = False  # the user unticks it and saves
            s.save(p)
            self.assertFalse(Settings.load(p).use_aur_scan)  # ... and a restart must not bring it back
            self.assertFalse(json.loads(p.read_text())["use_aur_scan"])

    def test_scan_always_uses_the_saved_settings_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            self.assertIsNone(Settings.load_existing(p))  # no file: callers keep what they have
            Settings(use_aur_scan=False, use_aur_malware_check=True).save(p)
            s = Settings.load_existing(p)
            self.assertFalse(s.use_aur_scan)
            self.assertEqual([type(x).__name__ for x in engine.enabled_scanners(s)], ["AurMalwareCheck", "CommunityBlocklist"])


class ListRefreshPolicyTest(unittest.TestCase):
    def test_refresh_all_lists_forces_both_lists_and_survives_errors(self):
        with mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(True, "updated")) as bl, \
             mock.patch("aur_auto_scanner.fplist.refresh", side_effect=RuntimeError("boom")) as fp:
            out = engine.refresh_all_lists()
        bl.assert_called_once_with(True)
        fp.assert_called_once_with(True)
        self.assertEqual(out["community blocklist"], (True, "updated"))
        self.assertEqual(out["false-positive list"], (False, "boom"))

    def test_scans_ask_for_a_current_list_and_keep_working_offline(self):
        from aur_auto_scanner.scanners.blocklist import CommunityBlocklist
        loaded = signedlist.Loaded([], "", 0.0)
        with mock.patch("aur_auto_scanner.blocklist.load", return_value=loaded), \
             mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(False, "offline")) as refresh, \
             mock.patch("aur_auto_scanner.scanners.blocklist.installed_versions", return_value={}):
            r = CommunityBlocklist().scan()
        refresh.assert_called_once_with(max_age=signedlist.SCAN_MAX_AGE_S)
        self.assertEqual(r.status, CLEAN)  # the verified copy is still used
        self.assertIn("offline", r.log)
        with mock.patch("aur_auto_scanner.blocklist.load", return_value=None), \
             mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(False, "HTTP Error 404")):
            self.assertEqual(CommunityBlocklist().scan().status, "error")
        with mock.patch("aur_auto_scanner.fplist.refresh", return_value=(True, "updated")) as refresh:
            AurScan(use_fp_list=True)._refresh_fp()
            refresh.assert_called_once_with(max_age=signedlist.SCAN_MAX_AGE_S)
            refresh.reset_mock()
            AurScan(use_fp_list=False)._refresh_fp()
        refresh.assert_not_called()

    def test_when_a_list_is_downloaded_again(self):
        from aur_auto_scanner import fplist
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": d}), \
                mock.patch.object(updater, "_get", side_effect=updater.UpdateError("offline")) as get:
            cached = signedlist.paths(fplist.SPEC)[0]
            cached.parent.mkdir(parents=True)
            cached.write_text("{}")

            def downloads(age_s, **kwargs):
                then = time.time() - age_s
                os.utime(cached, (then, then))
                get.reset_mock()
                signedlist._failed_marker(fplist.SPEC).unlink(missing_ok=True)
                fplist.refresh(**kwargs)
                return get.called

            self.assertFalse(downloads(50 * 60))  # periodic check: hourly
            self.assertTrue(downloads(60 * 60))
            self.assertTrue(downloads(1, max_age=signedlist.SCAN_MAX_AGE_S))  # every scan asks
            self.assertTrue(downloads(0, force=True))  # at start and on the button
            self.assertTrue(downloads(-3600))  # a file from the "future" (clock changed) is not fresh
            get.reset_mock()  # the failure above: the periodic check waits, a scan tries anyway
            os.utime(cached, (0, 0))
            fplist.refresh()
            self.assertFalse(get.called)
            fplist.refresh(max_age=signedlist.SCAN_MAX_AGE_S)
            self.assertTrue(get.called)

    def test_an_unchanged_list_is_not_transferred_again(self):
        from aur_auto_scanner import fplist
        seen = []

        def get(url, limit=0, etag="", meta=None):
            seen.append((url.rsplit("/", 1)[1], etag))
            if url.endswith(".sig"):
                return b"sig"
            if etag == '"v1"':
                return None  # HTTP 304
            meta["etag"] = '"v1"'
            return b'{"schema":1,"entries":[]}'

        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": d}), \
                mock.patch.object(updater, "_get", side_effect=get), mock.patch.object(updater, "verify_signature"):
            self.assertEqual(fplist.refresh(force=True), (True, "updated"))
            data = signedlist.paths(fplist.SPEC)[0]
            os.utime(data, (0, 0))
            seen.clear()
            self.assertEqual(fplist.refresh(max_age=signedlist.SCAN_MAX_AGE_S), (True, "unchanged"))
            self.assertEqual(seen, [(fplist.LIST_NAME, '"v1"')])  # one conditional request, no signature
            self.assertGreater(data.stat().st_mtime, 0)  # noted as checked just now
            data.write_text("broken")  # a copy that no longer verifies or parses is fetched in full
            seen.clear()
            self.assertEqual(fplist.refresh(force=True), (True, "updated"))
            self.assertEqual([etag for _, etag in seen], ["", ""])

    def test_a_304_answer_means_unchanged_and_the_etag_is_sent(self):
        import email.message
        import urllib.error
        sent = []

        class Opener:
            def open(self, request, timeout=0):
                sent.append(request.get_header("If-none-match"))
                raise urllib.error.HTTPError(request.full_url, 304, "Not Modified", email.message.Message(), None)

        url = signedlist.url("x.json")
        with mock.patch("urllib.request.build_opener", return_value=Opener()):
            self.assertIsNone(updater._get(url, 10, etag='"abc"'))
            with self.assertRaises(updater.UpdateError):
                updater._get(url, 10)  # without an ETag a 304 is not a valid answer
        self.assertEqual(sent, ['"abc"', None])

    def test_aur_scan_logs_the_state_of_the_false_positive_list(self):
        for loaded, expected in ((None, "not downloaded yet"), (signedlist.Loaded([1, 2], "", 0.0), "2 entries")):
            scanner = AurScan(use_fp_list=True)
            with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": t}), \
                    mock.patch.object(signedlist, "load", return_value=loaded), \
                    mock.patch.object(AurScan, "_binary", return_value=None):
                scanner._log_databases()
            self.assertIn("community false-positive list: ", scanner.update_lines()[-1])
            self.assertIn(expected, scanner.update_lines()[-1])

    def test_engine_refresh_lists_follows_the_settings(self):
        with mock.patch("aur_auto_scanner.blocklist.refresh", return_value=(True, "updated")) as bl, \
             mock.patch("aur_auto_scanner.fplist.refresh", return_value=(True, "cache is fresh")) as fp:
            out = engine.refresh_lists(Settings(use_community_blocklist=True, use_aur_scan=True, use_false_positive_list=True))
            self.assertEqual(out, {"blocklist": "updated", "false-positives": "cache is fresh"})
            bl.reset_mock(); fp.reset_mock()
            out = engine.refresh_lists(Settings(use_community_blocklist=False, use_aur_scan=False, use_false_positive_list=True))
            self.assertEqual(out, {})  # false-positive list is pointless without aur-scan
            bl.assert_not_called(); fp.assert_not_called()
        with mock.patch("aur_auto_scanner.blocklist.refresh", side_effect=RuntimeError("boom")):
            self.assertIn("boom", engine.refresh_lists(Settings())["error"])  # never raises

    def test_failed_download_reason_is_shown_in_the_status(self):
        import os
        from aur_auto_scanner import fplist
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": d}):
            self.assertIn("not downloaded yet", fplist.status())
            with mock.patch.object(updater, "_get", side_effect=updater.UpdateError("download failed: HTTP Error 404: Not Found")):
                self.assertFalse(fplist.refresh(force=True)[0])
            self.assertIn("last download failed (download failed: HTTP Error 404", fplist.status())


class ScannerOptionsTest(unittest.TestCase):
    def setUp(self):
        from aur_auto_scanner import scanopts
        self.o = scanopts

    def test_empty_and_plain_options(self):
        self.assertEqual(self.o.parse_extra("", self.o.DENY_CLAMD), [])
        self.assertEqual(self.o.parse_extra("--verbose --name=a --limit 5", set()), ["--verbose", "--name=a", "--limit", "5"])
        self.assertEqual(self.o.parse_extra("-l 'chaos rat=./list.txt'", self.o.DENY_AMC), ["-l", "chaos rat=./list.txt"])

    def test_shell_tricks_are_rejected(self):
        for bad in ("--verbose && touch /tmp/x", "--verbose; id", "--verbose | cat", "--a `id`", "--a $(id)", "--a $HOME",
                    "--a > /tmp/x", "--a < /etc/passwd", "--a\nid", "--a=b&c"):
            with self.assertRaises(ValueError, msg=bad):
                self.o.parse_extra(bad, set())

    def test_must_be_options(self):
        for bad in ("rm -rf x", "scan --verbose", "--a b c", "--", "--verbose -- /etc", "-", "--1x", "--a 'unterminated"):
            with self.assertRaises(ValueError, msg=bad):
                self.o.parse_extra(bad, set())
        with self.assertRaises(ValueError):
            self.o.parse_extra("--" + "a" * 1100, set())
        with self.assertRaises(ValueError):
            self.o.parse_extra(" ".join(["--a"] * 41), set())

    def test_denied_options_incl_abbreviations_and_groups(self):
        d = self.o.DENY_CLAMD
        for bad in ("--remove", "--remove=yes", "--move=/tmp", "--move /tmp", "--rem", "--copy /x", "-f list", "-vf", "--help",
                    "--fdpass", "-i", "--file-list=x"):
            with self.assertRaises(ValueError, msg=bad):
                self.o.parse_extra(bad, d)
        self.assertEqual(self.o.parse_extra("--config-file=/etc/clamav/clamd.conf", d), ["--config-file=/etc/clamav/clamd.conf"])
        for bad in ("--log-file x", "--out f", "--json", "-o f"):
            with self.assertRaises(ValueError, msg=bad):
                self.o.parse_extra(bad, self.o.DENY_AMC)
        for bad in ("--fail-on low", "--no-color", "-q", "--sev low", "--rescan"):
            with self.assertRaises(ValueError, msg=bad):
                self.o.parse_extra(bad, self.o.DENY_AUR_SCAN)

    def test_built_arguments(self):
        s = Settings()
        self.assertEqual(self.o.amc_args(s), [])
        self.assertEqual(self.o.aur_scan_args(s), ["--fail-on", "high"])
        self.assertEqual(self.o.clamd_args(s), ["--fdpass", "-i"])
        s = Settings(amc_check_systemd=True, amc_check_caches=True, amc_all_time=True, amc_extra_args="--verbose",
                     aur_scan_fail_on="low", aur_scan_min_severity="medium", aur_scan_rescan=True, aur_scan_extra_args="-v",
                     binary_multiscan=True, binary_allmatch=True, binary_extra_args="--config-file=/x")
        self.assertEqual(self.o.amc_args(s), ["--all-time", "--check-systemd", "--check-npm-cache", "--check-bun-cache",
                                              "--check-yarn-cache", "--check-pnpm-cache", "--verbose"])
        self.assertEqual(self.o.aur_scan_args(s), ["--fail-on", "low", "--severity", "medium", "--rescan", "-v"])
        self.assertEqual(self.o.clamd_args(s), ["--fdpass", "-i", "--multiscan", "--allmatch", "--config-file=/x"])
        self.assertIn("Invalid extra arguments", self.o.preview("clamd", Settings(binary_extra_args="--remove")))
        self.assertTrue(self.o.preview("aur_scan", Settings()).startswith("aur-scan --no-color system"))

    def test_invalid_saved_value_is_an_error_not_a_scan(self):
        from aur_auto_scanner.scanners import clamd
        s = Settings(binary_extra_args="--remove")
        with tempfile.TemporaryDirectory() as d, mock.patch("aur_auto_scanner.scanners.clamd.available", return_value=True), \
                mock.patch("subprocess.run") as run:
            state, msg = clamd.run_background([d], True, "manual", s)
            self.assertEqual(state, "error")
            self.assertIn("--remove", msg)
            run.assert_not_called()
            ok, msg = clamd.launch([d], s)
            self.assertFalse(ok)

    def test_choices_are_validated_on_load(self):
        s = Settings(aur_scan_fail_on="bogus", aur_scan_min_severity="x")
        s.validate()
        self.assertEqual((s.aur_scan_fail_on, s.aur_scan_min_severity), ("high", "all"))

    def test_options_reach_the_commands(self):
        from aur_auto_scanner.scanners import clamd
        self.assertEqual(clamd.background_command(["/a"], False, ["--fdpass", "-i"]), ["clamdscan", "--fdpass", "-i", "--", "/a"])
        s = Settings(aur_scan_fail_on="medium")
        scanner = AurScan([], False, s)
        with mock.patch.object(AurScan, "_binary", return_value="/bin/aur-scan"), \
                mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(0, "ok")) as run:
            scanner._prepared = True
            scanner.scan()
        self.assertEqual(run.call_args[0][0], ["/bin/aur-scan", "--no-color", "system", "--fail-on", "medium"])


class DocsTest(unittest.TestCase):
    def test_every_setting_is_documented(self):
        """docs/settings.md must mention each settings key, so a new option cannot be forgotten."""
        from dataclasses import fields
        text = (Path(__file__).resolve().parents[1] / "docs" / "settings.md").read_text()
        missing = [f.name for f in fields(Settings) if f.name != "schema" and f"`{f.name}`" not in text]
        self.assertEqual(missing, [], f"undocumented settings: {missing}")

    def test_license_is_consistent(self):
        root = Path(__file__).resolve().parents[1]
        self.assertTrue((root / "LICENSE").read_text().startswith("MIT License"))
        self.assertIn("license=('MIT')", (root / "PKGBUILD").read_text())
        self.assertIn('license = { text = "MIT" }', (root / "pyproject.toml").read_text())
        self.assertIn("/usr/share/licenses/$pkgname/LICENSE", (root / "PKGBUILD").read_text())  # installed with the package

    def test_relative_links_in_the_docs_exist(self):
        import re
        root = Path(__file__).resolve().parents[1]
        for doc in (root / "docs" / "settings.md", root / "README.md"):
            for target in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", doc.read_text()):
                self.assertTrue((doc.parent / target).exists(), f"{doc.name}: broken link {target}")


class SignedListTest(unittest.TestCase):
    def test_describe_for_the_settings_dialog(self):
        self.assertIn("not downloaded yet", signedlist.describe(None))
        self.assertIn("last download failed (boom)", signedlist.describe(None, error="boom"))
        l = signedlist.Loaded([1, 2, 3], "2026-10-31T18:45:01Z", 0.0)
        self.assertEqual(signedlist.describe(l), "available, from 2026-10-31 18:45 UTC, 3 entries")
        self.assertEqual(signedlist.describe(signedlist.Loaded([1], "2026-10-31T18:45:01Z", 0.0)),
                         "available, from 2026-10-31 18:45 UTC, 1 entry")
        self.assertIn("downloaded ", signedlist.describe(signedlist.Loaded([], "", 0.0)))  # no stamp: local download time

    def test_published_stamp_is_read_and_failures_back_off(self):
        import os, subprocess
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": d}):
            key = Path(d) / "k"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            pub = (Path(d) / "k.pub").read_text().strip()
            payload = Path(d) / blocklist.LIST_NAME
            payload.write_text(json.dumps({**_bl_entry(), "published": "2026-10-31T18:45:01Z"}))
            subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", blocklist.SIG_NAMESPACE, str(payload)], check=True)
            files = {signedlist.url(blocklist.LIST_NAME): payload.read_bytes(),
                     signedlist.url(blocklist.LIST_NAME + ".sig"): (Path(d) / (blocklist.LIST_NAME + ".sig")).read_bytes()}
            with mock.patch.object(updater, "_get", side_effect=lambda u, limit=0, **kw: files[u]):
                self.assertEqual(blocklist.refresh(force=True, pubkey=pub), (True, "updated"))
            loaded = signedlist.load(blocklist.SPEC, pub)
            self.assertEqual((loaded.published, len(loaded.entries)), ("2026-10-31T18:45:01Z", 1))
            self.assertIsNone(signedlist.load(blocklist.SPEC, ""))  # no trusted key: unusable
            # a failed download leaves a marker; no new attempt for a while
            for p in signedlist.paths(blocklist.SPEC):
                p.unlink()
            calls = []
            def boom(u, limit=0, **kw):
                calls.append(u)
                raise updater.UpdateError("HTTP Error 404")
            with mock.patch.object(updater, "_get", side_effect=boom):
                self.assertFalse(blocklist.refresh(pubkey=pub)[0])
                self.assertFalse(blocklist.refresh(pubkey=pub)[0])
                self.assertEqual(len(calls), 1)  # second call did not hit the network
                blocklist.refresh(force=True, pubkey=pub)
                self.assertEqual(len(calls), 2)  # force ignores the back-off


class IgnoreTest(unittest.TestCase):
    SAMPLE = "Scanning: heidisql ISSUES: 1 critical\n    DEEP-001 Decode - /p/PKGBUILD\n    DEEP-003 Bidi - /p/PKGBUILD\n"

    def test_ignore_is_bound_to_package_version_and_codes(self):
        from aur_auto_scanner import ignores
        from aur_auto_scanner.scanners.aur_scan import parse_output
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "i.json"
            ignores.add("heidisql", "1:12.22-1", ["DEEP-001"], p)
            entries = ignores.load(p)
            v1 = {"heidisql": "1:12.22-1"}
            f = parse_output(self.SAMPLE, "x", suppress=ignores.matcher(v1, entries), versions=v1)
            self.assertEqual([x.codes for x in f], [["DEEP-003"]])  # a not-accepted code still shows
            self.assertEqual(f[0].version, "1:12.22-1")
            v2 = {"heidisql": "1:12.23-1"}  # the package was updated
            f = parse_output(self.SAMPLE, "x", suppress=ignores.matcher(v2, entries), versions=v2)
            self.assertEqual(f[0].codes, ["DEEP-001", "DEEP-003"])  # reported again
            f = parse_output(self.SAMPLE, "x", suppress=ignores.matcher({}, entries), versions={})
            self.assertEqual(f[0].codes, ["DEEP-001", "DEEP-003"])  # version unknown: fail open, show it

    def test_srcinfo_version_and_scanned_version_wins_over_installed(self):
        from aur_auto_scanner import fplist, ignores
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".SRCINFO").write_text("pkgbase = heidisql\n\tpkgdesc = x\n\tpkgver = 12.22\n\tpkgrel = 1\n\tepoch = 1\n\n"
                                              "pkgname = heidisql\n\tpkgver = 99\n")
            self.assertEqual(ignores.srcinfo_version(Path(d)), "1:12.22-1")
            (Path(d) / ".SRCINFO").write_text("pkgbase = a\n\tpkgver = 2.0\n\tpkgrel = 3\n\tepoch = 0\n")
            self.assertEqual(ignores.srcinfo_version(Path(d)), "2.0-3")  # epoch 0 / missing: no prefix
            (Path(d) / ".SRCINFO").write_text("pkgbase = a\n\tpkgver = 2.0\n")
            self.assertEqual(ignores.srcinfo_version(Path(d)), "")  # incomplete: fall back to the installed version
            self.assertEqual(ignores.srcinfo_version(Path(d) / "missing"), "")
            (Path(d) / ".SRCINFO").write_text("pkgbase = heidisql\n\tpkgver = 12.22\n\tpkgrel = 1\n\tepoch = 1\n")
            out = f"Scanning: heidisql ISSUES: 1 critical\n    DEEP-001 Decode - {d}/PKGBUILD\n"
            entries = fplist.validate(_fp_entry())
            for p in [mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, out)),
                      mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"),
                      # the installed version is older than the PKGBUILD in the helper cache
                      mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"heidisql": "1:12.21-1"}),
                      mock.patch("aur_auto_scanner.ignores.load", return_value=[]),
                      mock.patch("aur_auto_scanner.fplist.load", return_value=entries),
                      mock.patch("aur_auto_scanner.fplist.refresh", return_value=(True, "ok"))]:
                p.start()
            self.addCleanup(mock.patch.stopall)
            r = AurScan(use_fp_list=True).scan()
            self.assertEqual(r.status, CLEAN)  # matched on the scanned 1:12.22-1, not the installed 1:12.21-1
            self.assertIn("heidisql 1:12.22-1 / 1:12.21-1", r.log)

    def test_one_row_per_rule_for_the_findings_window(self):
        from aur_auto_scanner import ignores
        from aur_auto_scanner.scanners.aur_scan import parse_output
        sample = ("Scanning: rdm ISSUES: 4 critical\n    SCAN-001 Package file could not be analyzed: a.zst - /p/a.zst\n"
                  "    SCAN-001 Package file could not be analyzed: b.zst - /p/b.zst\n    DEEP-001 Decode - /p/PKGBUILD\n"
                  "    DEEP-003 Bidi - /p/PKGBUILD\n")
        v = {"rdm": "1-1"}
        f = parse_output(sample, "x", versions=v)
        rows = ignores.rows(f)
        self.assertEqual([(r.package, r.version, r.code, r.count) for r in rows],
                         [("rdm", "1-1", "SCAN-001", 2), ("rdm", "1-1", "DEEP-001", 1), ("rdm", "1-1", "DEEP-003", 1)])
        self.assertEqual(rows[0].title, "Package file could not be analyzed")
        self.assertEqual(rows[0].files, ["/p/a.zst", "/p/b.zst"])  # the files behind exactly this rule
        self.assertEqual(rows[1].files, ["/p/PKGBUILD"])
        unknown = ignores.rows(parse_output(sample, "x", versions={}))
        self.assertEqual({r.version for r in unknown}, {""})  # still listed (can be inspected), but not ignorable
        # ticking entries off one at a time: each ignore only hides its own rule
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "i.json"
            ignores.add("rdm", "1-1", ["SCAN-001"], p)
            f = parse_output(sample, "x", suppress=ignores.matcher(v, ignores.load(p)), versions=v)
            self.assertEqual([r.code for r in ignores.rows(f)], ["DEEP-001", "DEEP-003"])

    def test_add_merges_validates_and_revokes(self):
        from aur_auto_scanner import ignores
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "i.json"
            ignores.add("a", "1-1", ["X-1"], p)
            ignores.add("a", "1-1", ["X-2"], p)
            ignores.add("a", "2-1", ["X-1"], p)
            self.assertEqual([(e.version, e.codes) for e in ignores.load(p)], [("1-1", ["X-1", "X-2"]), ("2-1", ["X-1"])])
            with self.assertRaises(ValueError):
                ignores.add("a", "", ["X-1"], p)  # an ignore without a version could never expire
            ignores.remove("a", "1-1", p)
            self.assertEqual([e.version for e in ignores.load(p)], ["2-1"])
            p.write_text("garbage")
            self.assertEqual(ignores.load(p), [])

    def test_aur_scan_end_to_end_with_versions(self):
        from aur_auto_scanner import ignores
        out = "Scanning: heidisql ISSUES: 1 critical\n    DEEP-001 Decode - /p/PKGBUILD\n"
        ent = [ignores.Ignore("heidisql", "1:12.22-1", ["DEEP-001"])]
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, out)), \
             mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"), \
             mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"heidisql": "1:12.22-1"}), \
             mock.patch("aur_auto_scanner.ignores.load", return_value=ent):
            self.assertEqual(AurScan().scan().status, CLEAN)
        with mock.patch("aur_auto_scanner.scanners.aur_scan.run", return_value=(1, out)), \
             mock.patch.object(AurScan, "_binary", return_value="/x/aur-scan"), \
             mock.patch("aur_auto_scanner.ignores.installed_versions", return_value={"heidisql": "1:12.23-1"}), \
             mock.patch("aur_auto_scanner.ignores.load", return_value=ent):
            r = AurScan().scan()
            self.assertEqual((r.status, r.findings[0].version), (WARNING, "1:12.23-1"))


class ClamdTest(unittest.TestCase):
    def test_build_command_per_terminal(self):
        from aur_auto_scanner.scanners import clamd
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n == "konsole" else None):
                cmd = clamd.build_command([d, "/does/not/exist"])
            self.assertEqual(cmd[:3], ["/usr/bin/konsole", "-e", "bash"])
            self.assertEqual(cmd[-1], d)  # missing paths are dropped
            self.assertIn('clamdscan "${opts[@]}" -- "$@"', cmd[4])
            self.assertEqual(cmd[5:9], ["clamdscan", "/dev/null", "2", "--fdpass"])  # script args: log, option count, options
            with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/foot" if n == "foot" else None):
                self.assertEqual(clamd.build_command([d])[:2], ["/usr/bin/foot", "bash"])

    def test_no_terminal_or_no_paths(self):
        from aur_auto_scanner.scanners import clamd
        with mock.patch("shutil.which", return_value=None):
            self.assertIsNone(clamd.build_command(["/tmp"]))
        with mock.patch("shutil.which", return_value="/usr/bin/xterm"):
            self.assertIsNone(clamd.build_command(["/does/not/exist"]))

    def test_script_is_valid_bash(self):
        import subprocess
        from aur_auto_scanner.scanners import clamd
        self.assertEqual(subprocess.run(["bash", "-n", "-c", clamd.SCAN_SCRIPT]).returncode, 0)


class HistoryTest(unittest.TestCase):
    def setUp(self):
        import os
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_record_list_and_view(self):
        import time
        from aur_auto_scanner import history
        from aur_auto_scanner.scanners.base import Finding
        rep = engine.Report([ScanResult("aur_scan", CRITICAL, [Finding(CRITICAL, "bad-pkg matches", "x", "bad-pkg")],
                                        "msg", log="raw tool output")])
        [p] = history.record(rep, "manual", time.time(), 1.234)
        self.assertTrue(p.exists())
        [e] = history.list_entries()
        self.assertEqual((e.kind, e.trigger, e.status), ("aur_scan", "manual", CRITICAL))
        txt = e.log_text()
        self.assertIn("raw tool output", txt)
        self.assertIn("bad-pkg matches", txt)

    def test_one_entry_per_scanner_including_unavailable(self):
        import time
        from aur_auto_scanner import history
        rep = engine.Report([ScanResult("aur_malware_check", CLEAN, log="ok output"),
                             ScanResult("aur_scan", "error", [], "needs cargo", log="Not run: needs cargo")])
        paths = history.record(rep, "interval", time.time(), 2)
        self.assertEqual(len(paths), 2)
        by = {e.kind: e for e in history.list_entries()}
        self.assertEqual(by["aur_malware_check"].status, CLEAN)
        self.assertEqual(by["aur_scan"].status, "error")
        self.assertIn("Not run: needs cargo", by["aur_scan"].log_text())
        self.assertNotIn("ok output", by["aur_scan"].log_text())

    def test_history_records_the_process_id(self):
        import time
        from aur_auto_scanner import history
        [p] = history.record(engine.Report([ScanResult("a", CLEAN)]), "manual", time.time(), 1)
        self.assertEqual(json.loads(p.read_text())["pid"], os.getpid())
        self.assertIn(f"Process:  {os.getpid()}", history.list_entries()[0].log_text())

    def test_skipped_scan_is_recorded(self):
        import time
        from aur_auto_scanner import history
        history.record(engine.Report([], skipped="gaming mode active"), "interval", time.time(), 0)
        self.assertEqual(history.list_entries()[0].status, "skipped")

    def test_prune_and_clear(self):
        from aur_auto_scanner import history
        d = history.history_dir()
        d.mkdir(parents=True)
        for i in range(15):
            (d / f"20260101T0000{i:02d}-packages.json").write_text("{}")
        history.prune(10)
        self.assertEqual(len(list(d.iterdir())), 10)
        self.assertEqual(history.clear(), 10)

    def test_binary_log_status(self):
        from aur_auto_scanner import history
        d = history.history_dir()
        d.mkdir(parents=True)
        (d / "20260101T000001-binaries.log").write_text("x\nResult: THREATS FOUND (listed above).")
        (d / "20260101T000002-binaries.log").write_text("Result: no threats found.")
        st = {e.path.name: e.status for e in history.list_entries()}
        self.assertEqual(st["20260101T000001-binaries.log"], CRITICAL)
        self.assertEqual(st["20260101T000002-binaries.log"], CLEAN)

    def test_listing_sees_growing_log_and_new_files(self):
        from aur_auto_scanner import history
        d = history.history_dir()
        d.mkdir(parents=True)
        f = d / "20260101T000001-binaries.log"
        f.write_text("scanning...\n")
        self.assertEqual(history.list_entries()[0].status, "unknown")  # still running
        f.write_text("scanning...\nResult: no threats found.\n")
        self.assertEqual(history.list_entries()[0].status, CLEAN)  # cache must not hide the change
        (d / "20260102T000001-binaries.log").write_text("x")
        self.assertEqual([e.path.name for e in history.list_entries()][0], "20260102T000001-binaries.log")
        f.unlink()
        self.assertEqual(len(history.list_entries()), 1)

    def test_corrupt_file_does_not_break_listing(self):
        from aur_auto_scanner import history
        d = history.history_dir()
        d.mkdir(parents=True)
        (d / "20260101T000003-packages.json").write_text("not json")
        self.assertEqual(history.list_entries()[0].status, "unknown")


class ClamdScriptTest(unittest.TestCase):
    def test_script_logs_and_reports_exit(self):
        import os, subprocess, stat
        from aur_auto_scanner.scanners import clamd
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "clamdscan"
            fake.write_text("#!/bin/sh\necho 'Eicar-Test: FOUND'\nexit 1\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            log = Path(d) / "scan.log"
            env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}")
            subprocess.run(["bash", "-c", clamd.SCAN_SCRIPT, "clamdscan", str(log), d], env=env,
                           input=b"\n", capture_output=True, timeout=20)
            text = log.read_text()
            self.assertIn("Eicar-Test: FOUND", text)
            self.assertIn("Result: THREATS FOUND", text)


    def _script_result(self, body: str) -> str:
        import os, subprocess, stat
        from aur_auto_scanner.scanners import clamd
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "clamdscan"
            fake.write_text("#!/bin/sh\n" + body)
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            log = Path(d) / "scan.log"
            env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}")
            subprocess.run(["bash", "-c", clamd.SCAN_SCRIPT, "clamdscan", str(log), d], env=env,
                           input=b"\n", capture_output=True, timeout=20)
            return log.read_text()

    def test_unreadable_files_without_detection_are_not_a_failure(self):
        text = self._script_result("echo '/usr/bin/x: Failed to open file'\necho 'Infected files: 0'\n"
                                   "echo 'Total errors: 2'\nexit 2\n")
        self.assertIn("Result: no threats found (2 file(s) could not be opened", text)
        self.assertNotIn("scan failed", text)

    def test_exit_2_without_summary_is_still_a_failure(self):
        text = self._script_result("echo 'ERROR: Could not connect to clamd'\nexit 2\n")
        self.assertIn("Result: scan failed (exit 2)", text)


class ClamdInterpretTest(unittest.TestCase):
    OUT = "/usr/bin/cupsd: Failed to open file\n\n----------- SCAN SUMMARY -----------\nInfected files: 0\nTotal errors: 16\n"

    def test_exit_codes(self):
        from aur_auto_scanner.scanners.clamd import interpret
        self.assertEqual(interpret(2, self.OUT), ("clean", 16))  # the case from the bug report
        self.assertEqual(interpret(0, "Infected files: 0\n"), ("clean", 0))
        self.assertEqual(interpret(1, "x: Eicar FOUND\nInfected files: 1\n"), ("threats", 0))
        self.assertEqual(interpret(2, "x: Eicar FOUND\nInfected files: 1\nTotal errors: 3\n"), ("threats", 3))
        self.assertEqual(interpret(2, "ERROR: Could not connect to clamd\n")[0], "error")
        self.assertEqual(interpret(124, "timed out")[0], "error")

    def test_history_summary_mentions_skipped_files(self):
        from aur_auto_scanner import history
        st, summary = history._binary_status("Result: no threats found (16 file(s) could not be opened and were skipped).")
        self.assertEqual(st, CLEAN)
        self.assertIn("16 unreadable", summary)


class AutostartTest(unittest.TestCase):
    def setUp(self):
        import os
        self.tmp = tempfile.TemporaryDirectory()
        self.sysdir = Path(self.tmp.name) / "sys"
        self.env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(Path(self.tmp.name) / "cfg"),
                                                "XDG_CONFIG_DIRS": str(self.sysdir)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_enable_disable_without_system_entry(self):
        from aur_auto_scanner import autostart
        self.assertFalse(autostart.is_enabled())
        autostart.apply(True)
        self.assertTrue(autostart.is_enabled())
        self.assertIn("Exec=", autostart.user_file().read_text())
        autostart.apply(False)
        self.assertFalse(autostart.user_file().exists())

    def test_disable_overrides_system_entry_with_hidden(self):
        from aur_auto_scanner import autostart
        (self.sysdir / "autostart").mkdir(parents=True)
        (self.sysdir / "autostart" / autostart.NAME).write_text("[Desktop Entry]\n")
        self.assertTrue(autostart.is_enabled())  # package-provided entry counts
        autostart.apply(False)
        self.assertFalse(autostart.is_enabled())
        self.assertIn("Hidden=true", autostart.user_file().read_text())
        autostart.apply(True)
        self.assertTrue(autostart.is_enabled())

    def test_exec_with_spaces_is_quoted(self):
        from aur_auto_scanner import autostart
        with mock.patch("shutil.which", return_value="/opt/my app/bin/x"):
            self.assertEqual(autostart.exec_line(), '"/opt/my app/bin/x"')


class VendorTest(unittest.TestCase):
    def setUp(self):
        import os, subprocess
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()
        self.up = Path(self.tmp.name) / "upstream"
        g = lambda *a, cwd=self.up: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)
        self.up.mkdir()
        g("init", "-q", "-b", "main")
        g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "--allow-empty", "-qm", "one")
        self.g = g

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_clone_update_and_repair(self):
        import shutil
        from aur_auto_scanner import vendor
        d = vendor.vendor_root() / "repo"
        url = self.up.as_uri()
        self.assertTrue(vendor.ensure_repo(url, d)[0])
        self.g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "--allow-empty", "-qm", "two")
        self.assertTrue(vendor.ensure_repo(url, d)[0])
        self.assertEqual(vendor.head(d), vendor.run(["git", "-C", str(self.up), "rev-parse", "HEAD"])[1].strip())
        # corrupt the checkout: HEAD points nowhere
        shutil.rmtree(d / ".git" / "objects")
        ok, _ = vendor.ensure_repo(url, d)
        self.assertTrue(ok)
        self.assertTrue(vendor._healthy(d))

    def test_refuses_outside_root(self):
        from aur_auto_scanner import vendor
        ok, msg = vendor.ensure_repo(self.up.as_uri(), Path(self.tmp.name) / "elsewhere")
        self.assertFalse(ok)


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        import os
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()
        d = Path(self.tmp.name)
        import subprocess
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "k")], check=True)
        self.pub = (d / "k.pub").read_text().strip()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _release(self, version="9.9.9", key="k", namespace="aur-auto-scanner-package"):
        d = Path(self.tmp.name)
        package = d / "built.pkg.tar.zst"
        package.write_bytes(b"package " + version.encode())
        Path(f"{package}.sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(d / key), "-n", namespace, str(package)], check=True)
        urls = {updater.PACKAGE_ASSET: "https://github.com/x/p", updater.SIGNATURE_ASSET: "https://github.com/x/s"}
        blobs = {urls[updater.PACKAGE_ASSET]: package.read_bytes(),
                 urls[updater.SIGNATURE_ASSET]: Path(f"{package}.sig").read_bytes()}
        return updater.Release(version, urls), blobs

    def _download(self, rel, blobs, key):
        with mock.patch.object(updater, "_get", side_effect=lambda u, limit=0: blobs[u]), \
             mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.tmp.name + "/cache"}):
            package, signature = updater.fetch(rel)
            return (rel.version, *updater.store(rel.version, package, signature, key))

    def test_versions(self):
        self.assertEqual(updater.parse_version("v1.2.3"), (1, 2, 3))
        self.assertIsNone(updater.parse_version("1.2-evil"))
        with mock.patch.object(updater, "__version__", "1.2.0"):
            self.assertTrue(updater.is_newer("1.10.0"))
            self.assertFalse(updater.is_newer("1.2.0"))

    def test_latest_release_needs_package_and_signature_and_skips_previews(self):
        def rel(tag, names, **kw):
            return {"tag_name": tag, "draft": False, "prerelease": False, **kw,
                    "assets": [{"name": n, "browser_download_url": f"https://github.com/x/{n}"} for n in names]}
        full = [updater.PACKAGE_ASSET, updater.SIGNATURE_ASSET]
        every_line = mock.patch.object(updater.install_update, "MAX_LINE", (9, 9))  # lines have their own test
        every_line.start()
        self.addCleanup(every_line.stop)
        data = [rel("v0.9.0", [updater.PACKAGE_ASSET]),          # not signed
                rel("v0.8.0", ["aur-auto-scanner-0.8.0.tar.gz", "SHA256SUMS", "SHA256SUMS.sig"]),  # old format only
                rel("v0.7.0", full, draft=True), rel("v0.6.0", full, prerelease=True),
                rel("v0.2.0", full), rel("v0.3.0", full), rel("lists", full)]
        with mock.patch.object(updater, "_get", return_value=json.dumps(data).encode()):
            self.assertEqual(updater.latest_release().version, "0.3.0")
        data.append(rel("v0.4.0", full, prerelease=True))
        data.append(rel("v0.5.0", full, prerelease=True, draft=True))
        with mock.patch.object(updater, "_get", return_value=json.dumps(data).encode()):
            self.assertEqual(updater.latest_release().version, "0.3.0")  # pre-releases are opt-in
            self.assertEqual(updater.latest_release(prereleases=True).version, "0.6.0")  # drafts (0.7.0, 0.5.0) never
        with mock.patch.object(updater, "_get", return_value=b"[]"):
            self.assertIsNone(updater.latest_release())

    def test_only_the_allowed_version_line_is_offered_even_on_a_later_page(self):
        def rel(tag):
            names = (updater.PACKAGE_ASSET, updater.SIGNATURE_ASSET)
            return {"tag_name": tag, "assets": [{"name": n, "browser_download_url": f"https://github.com/x/{n}"} for n in names]}
        pages = [[rel(f"v0.3.{n}") for n in range(updater.PAGE_SIZE)],  # a whole page of the newer line
                 [rel("v0.2.9"), rel("v0.2.8")]]

        def get(url, limit=0):
            page = int(url.rsplit("=", 1)[1])
            return json.dumps(pages[page - 1] if page <= len(pages) else []).encode()

        with mock.patch.object(updater, "_get", side_effect=get):
            with mock.patch.object(updater.install_update, "MAX_LINE", (0, 2)):
                self.assertEqual(updater.latest_release().version, "0.2.9")
            with mock.patch.object(updater.install_update, "MAX_LINE", (0, 3)):  # the stepping release
                self.assertEqual(updater.latest_release().version, f"0.3.{updater.PAGE_SIZE - 1}")

    def test_the_manual_command_names_the_offered_version(self):
        self.assertIn("/releases/download/v0.2.9/", updater.manual_command("0.2.9"))
        self.assertIn("/releases/latest/download/", updater.manual_command())

    def test_download_keeps_only_a_correctly_signed_package(self):
        with mock.patch.object(updater, "__version__", "1.0.0"):
            rel, blobs = self._release("1.1.0")
            version, package, signature = self._download(rel, blobs, self.pub)
            self.assertEqual((version, package.read_bytes()), ("1.1.0", b"package 1.1.0"))
            self.assertEqual(signature.name, package.name + ".sshsig")
            self.assertFalse(Path(f"{package}.sig").exists())  # pacman would read that as a PGP signature
            for broken in (self._release("1.2.0", namespace="aur-auto-scanner")[1],  # signed for something else
                           {u: b + (b"x" if u.endswith("p") else b"") for u, b in blobs.items()}):
                with self.assertRaises(updater.UpdateError):
                    self._download(rel, broken, self.pub)
            with self.assertRaises(updater.UpdateError):
                self._download(rel, blobs, "")  # no key: fail closed

    def test_a_new_download_leaves_earlier_attempts_alone_until_they_are_old(self):
        rel, blobs = self._release("1.1.0")
        first = self._download(rel, blobs, self.pub)[1]
        second = self._download(rel, blobs, self.pub)[1]
        self.assertNotEqual(first.parent, second.parent)
        self.assertTrue(first.is_file() and second.is_file())  # a waiting terminal still finds its files
        os.utime(first.parent, (1, 1))
        self._download(rel, blobs, self.pub)
        self.assertFalse(first.parent.exists())

    def _run_update_cli(self, rel, blobs, mode="package", returncode=0, key=None, answers=("y",)):
        out = io.StringIO()
        real_run = subprocess.run
        calls = []

        def run(args, *a, **kw):
            if args[0] == "/usr/bin/sudo":
                calls.append((args, out.getvalue()))  # what was on the screen when the password would be asked
                return mock.Mock(returncode=returncode)
            return real_run(args, *a, **kw)  # ssh-keygen

        with mock.patch.object(updater, "__version__", "1.0.0"), mock.patch.object(updater, "mode", return_value=mode), \
             mock.patch.object(updater, "installed_package_version", return_value="1.0.0"), \
             mock.patch.object(updater, "latest_release", return_value=rel), \
             mock.patch.object(updater, "_get", side_effect=lambda u, limit=0: blobs[u]), \
             mock.patch.object(updater, "SIGNER_PUBKEY", key or self.pub), \
             mock.patch.object(update_cli.subprocess, "run", side_effect=run), \
             mock.patch.object(update_check.aur_scan, "find_binary", return_value=None), \
             mock.patch("builtins.input", side_effect=list(answers)) as asked, \
             mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.tmp.name + "/cache"}), contextlib.redirect_stdout(out):
            code = update_cli.main([])
        self.asked = asked.call_count
        return code, out.getvalue(), calls

    def test_the_terminal_shows_every_step_and_the_command_before_the_password(self):
        rel, blobs = self._release("1.1.0")
        code, out, calls = self._run_update_cli(rel, blobs)
        self.assertEqual(code, 0)
        command, seen = calls[0]
        self.assertEqual(command[:2], ["/usr/bin/sudo", "/usr/lib/aur-auto-scanner/install-update"])
        for part in ("Installed version : 1.0.0", "version 1.1.0", "Downloading", "valid", "install-update", "password"):
            self.assertIn(part, seen, part)
        self.assertIn("Done: version 1.1.0 is installed", out)

    def test_the_terminal_reports_and_asks_before_it_installs(self):
        rel, blobs = self._release("1.1.0")
        for answers in (("",), ("n",), ("no",), ("x", "N")):  # Enter is no; nothing else installs
            code, out, calls = self._run_update_cli(rel, blobs, answers=answers)
            self.assertEqual((code, calls), (0, []), answers)
            self.assertIn("Not installed: you did not answer yes", out)
            self.assertIn("aur-malware-check: not used", out)
        self.assertIn("Please answer y, n or o.", out)
        code, out, calls = self._run_update_cli(rel, blobs, answers=("YES",))
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.asked, 1)
        self.assertFalse(list(Path(self.tmp.name, "cache").rglob("check")))  # the unpacked folder is deleted

    def test_open_asks_again_and_neither_installs_nor_stops(self):
        shown = []
        answers = iter(["o", "open", "n"])
        self.assertFalse(update_check.ask(lambda: shown.append(1) or "opened", read=lambda _: next(answers), write=lambda _: None))
        self.assertEqual(len(shown), 2)
        answers = iter(["o", "y"])
        self.assertTrue(update_check.ask(lambda: "opened", read=lambda _: next(answers), write=lambda _: None))
        def closed(_):
            raise EOFError
        self.assertFalse(update_check.ask(lambda: "", read=closed, write=lambda _: None))  # no terminal input: no

    def test_the_package_is_unpacked_next_to_the_pkgbuild_and_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "in" / "usr" / "lib").mkdir(parents=True)
            (tmp / "in" / "usr" / "lib" / "x.py").write_text("print(1)\n")
            (tmp / "in" / "PKGBUILD").write_text("package file named like the release one\n")
            package = tmp / "pkg.tar"
            subprocess.run(["tar", "-cf", str(package), "-C", str(tmp / "in"), "."], check=True)
            folder = tmp / "dl"
            folder.mkdir()
            result = update_check.prepare(folder, package, b"pkgname=x\n")
            self.assertEqual((result.directory / "PKGBUILD").read_bytes(), b"pkgname=x\n")  # not replaced by the package's
            self.assertTrue((result.directory / "aur-auto-scanner" / "usr" / "lib" / "x.py").is_file())
            self.assertTrue((result.directory / "aur-auto-scanner" / "PKGBUILD").is_file())
            self.assertEqual(result.notes, [])
            seen = []
            fake = ("Scan Results: x\n\n[CRITICAL] PERSIST-002 Timer\n    Location: %s:3\n    Code: a\n\n\n"
                    "Found 1 issue(s):\n  1 CRITICAL\n") % (result.directory / "aur-auto-scanner" / "usr" / "lib" / "x.py")
            with mock.patch.object(update_check, "run", side_effect=lambda cmd, *a, **k: seen.append(cmd) or (0, fake)):
                update_check.scan(result, "/bin/aur-scan")
            self.assertEqual(seen[0][-2:], ["scan", str(result.directory)])
            text = update_check.report(result, "1.1.0")
            self.assertIn(fake.strip("\n"), text)  # the output of aur-scan is shown unchanged and complete
            self.assertIn("aur-malware-check: not used", text)
            self.assertNotIn("Note:", text)
            update_check.remove(result.directory)
            self.assertFalse(result.directory.exists())

    def test_a_package_that_cannot_be_unpacked_is_reported_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "bad").write_bytes(b"not an archive")
            result = update_check.prepare(tmp, tmp / "bad", None)
            text = update_check.report(result, "1.1.0")
            self.assertIn("could not be unpacked", text)
            self.assertIn("no PKGBUILD attached", text)
            update_check.scan(result, None)
            text = update_check.report(result, "1.1.0")
            self.assertIn("aur-scan : no result", text)
            self.assertIn("nothing was scanned", text)

    def test_a_failing_or_silent_aur_scan_is_a_note_next_to_what_it_printed(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = update_check.Result(Path(tmp))
            with mock.patch.object(update_check, "run", return_value=(2, "Error: boom\n")):
                update_check.scan(result, "/bin/aur-scan")
            text = update_check.report(result, "1.1.0")
            self.assertIn("Error: boom", text)
            self.assertIn("exit code 2", text)
            silent = update_check.Result(Path(tmp))
            with mock.patch.object(update_check, "run", return_value=(0, "\n")):
                update_check.scan(silent, "/bin/aur-scan")
            self.assertIn("printed nothing", update_check.report(silent, "1.1.0"))
            self.assertIn("aur-scan : no result", update_check.report(silent, "1.1.0"))

    def test_the_terminal_installs_nothing_when_a_step_fails(self):
        rel, blobs = self._release("1.1.0")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.tmp.name + "/other"], check=True)
        other = Path(self.tmp.name, "other.pub").read_text().strip()
        code, out, calls = self._run_update_cli(rel, blobs, key=other)
        self.assertEqual((code, calls), (1, []))
        self.assertIn("NOT installed: signature verification failed", out)
        self.assertIn("Do not install this file by hand", out)
        code, out, calls = self._run_update_cli(updater.Release("1.0.0", {}), blobs)  # nothing newer
        self.assertEqual((code, calls), (0, []))
        self.assertIn("nothing newer", out)
        code, out, calls = self._run_update_cli(rel, blobs, returncode=1)  # e.g. "n" at pacman's question
        self.assertEqual(code, 1)
        self.assertIn("NOT installed (exit 1)", out)

    def test_the_terminal_runs_the_isolated_program_of_the_running_code(self):
        cmd = updater.terminal_command(prereleases=True)
        self.assertEqual(cmd[1:3], ["-I", "-c"])
        self.assertEqual(cmd[-1], "--prereleases")
        # it really starts: no PySide6 and nothing from the environment needed (source mode: nothing newer)
        stub = cmd[3].replace("sys.exit(main(sys.argv[2:]))", "print(main.__module__)")
        p = subprocess.run([cmd[0], "-I", "-c", stub, cmd[4]], capture_output=True, text=True, cwd="/")
        self.assertEqual(p.stdout.strip(), "aur_auto_scanner.update_cli", p.stderr)

    def test_relaunch_keeps_the_session_variables_without_putting_values_on_the_command_line(self):
        env = {"XDG_CONFIG_HOME": "/x/cfg", "https_proxy": "http://user:secret@proxy", "PYTHONPATH": "/bad",
               "AUR_AUTO_SCANNER_SUPERVISED": "1"}
        with mock.patch.dict(os.environ, env), mock.patch.object(updater.shutil, "which", return_value="/usr/bin/systemd-run"), \
             mock.patch.object(updater.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(updater.relaunch())
        cmd, given = run.call_args.args[0], run.call_args.kwargs["env"]
        self.assertIn("--setenv=XDG_CONFIG_HOME", cmd)
        self.assertIn("--setenv=https_proxy", cmd)
        self.assertNotIn("secret", " ".join(cmd))
        self.assertEqual(given["https_proxy"], env["https_proxy"])
        self.assertNotIn("PYTHONPATH", given)
        self.assertNotIn("AUR_AUTO_SCANNER_SUPERVISED", given)

    def test_modes(self):
        for where, version, expected in (("/usr/lib/aur-auto-scanner/aur_auto_scanner/updater.py", "0.3.0", "package"),
                                         ("/home/x/src/aur_auto_scanner/updater.py", "0.3.0", "source"),
                                         ("/usr/lib/aur-auto-scanner/aur_auto_scanner/updater.py", "0.0.0", "source")):
            with mock.patch.object(updater, "__file__", where), mock.patch.object(updater, "__version__", version):
                self.assertEqual(updater.mode(), expected, where)

    def test_restart_only_after_the_transaction_changed_the_package(self):
        lock = Path(self.tmp.name) / "db.lck"
        with mock.patch.object(updater, "DB_LOCK", lock), mock.patch.object(updater, "installed_package_version") as installed, \
             mock.patch.object(updater, "mode", return_value="package"):
            installed.return_value = "0.4.0"
            self.assertEqual(updater.installed_changed("0.3.0"), "0.4.0")
            self.assertIsNone(updater.installed_changed("0.4.0"))
            lock.touch()
            self.assertIsNone(updater.installed_changed("0.3.0"))  # pacman still runs

    def test_installed_package_version_strips_the_release_number(self):
        for code, out, expected in ((0, "aur-auto-scanner 0.0.2-1\n", "0.0.2"), (1, "", None)):
            with mock.patch.object(updater.subprocess, "run", return_value=mock.Mock(returncode=code, stdout=out)):
                self.assertEqual(updater.installed_package_version(), expected)

    def test_the_install_command_reaches_the_terminal_as_arguments(self):
        cmd = updater.install_command(Path("/tmp/p"), Path("/tmp/s"))
        self.assertEqual(cmd, ["/usr/bin/sudo", "/usr/lib/aur-auto-scanner/install-update", "/tmp/p", "/tmp/s"])
        with mock.patch.object(terminal, "find_terminal", return_value=("/usr/bin/konsole", ["-e"])):
            argv = terminal.update_command(cmd)
        self.assertEqual(argv[:4], ["/usr/bin/konsole", "-e", "bash", "-c"])
        self.assertEqual(argv[-len(cmd):], cmd)  # passed as arguments, never part of the script
        shown = subprocess.run(["bash", "-c", terminal.UPDATE_SCRIPT, "update", "printf", "[%s]\\n", "a b"],
                               input="\n", capture_output=True, text=True, check=True).stdout
        self.assertIn("[a b]", shown)

    def test_hosts(self):
        self.assertTrue(updater._host_ok("https://objects.githubusercontent.com/x"))
        self.assertFalse(updater._host_ok("https://evilgithub.com/x"))
        self.assertFalse(updater._host_ok("http://github.com/x"))


class MigrationTest(unittest.TestCase):
    """What versions up to 0.2.3 kept under the old name is taken over."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.t}/config", "XDG_DATA_HOME": f"{self.t}/data",
                                           "XDG_CACHE_HOME": f"{self.t}/cache", "XDG_CONFIG_DIRS": f"{self.t}/xdg",
                                           "XDG_RUNTIME_DIR": f"{self.t}"})
        env.start()
        self.addCleanup(env.stop)
        system = self.t / "xdg" / "autostart" / autostart.NAME
        system.parent.mkdir(parents=True)
        system.write_text("[Desktop Entry]\n")

    def _write(self, path, text="x"):
        p = self.t / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_settings_history_and_cache_move_and_downloaded_code_does_not(self):
        self._write("config/cachy-security-scanner/settings.json", "{}")
        self._write("data/cachy-security-scanner/history/a.json")
        self._write("data/cachy-security-scanner/updates/0.1.0/code.py")
        self._write("cache/cachy-security-scanner/list.json", "old")
        self._write("cache/cachy-security-scanner/kept.json", "old")
        self._write("cache/aur-auto-scanner/kept.json", "new")  # never overwritten
        self.assertEqual(migrate.migrate(), [])
        self.assertTrue((self.t / "config/aur-auto-scanner/settings.json").is_file())
        self.assertTrue((self.t / "data/aur-auto-scanner/history/a.json").is_file())
        self.assertFalse((self.t / "data/aur-auto-scanner/updates").exists())
        self.assertEqual((self.t / "cache/aur-auto-scanner/list.json").read_text(), "old")
        self.assertEqual((self.t / "cache/aur-auto-scanner/kept.json").read_text(), "new")
        self.assertFalse((self.t / "data/cachy-security-scanner").exists())
        self.assertEqual(migrate.migrate(), [])  # nothing left to do

    def test_the_autostart_choice_is_kept(self):
        for hidden in (True, False):
            autostart.user_file().unlink(missing_ok=True)
            old = self._write("config/autostart/cachy-security-scanner.desktop",
                              "[Desktop Entry]\nHidden=true\n" if hidden else "[Desktop Entry]\n")
            self.assertEqual(migrate.migrate(), [])
            self.assertFalse(old.exists())
            self.assertEqual(autostart.is_enabled(), not hidden)

    def test_the_old_app_and_the_new_one_never_run_together(self):
        old = self.t / "cachy-security-scanner.lock"
        held = singleton.acquire(old)  # the old version runs
        self.addCleanup(singleton.release)
        self.assertIsNone(singleton.acquire())
        held.close()
        self.assertIsNotNone(singleton.acquire())
        self.assertIsNone(singleton.acquire(old))  # and now the old one cannot start

    def test_reset_also_deletes_what_is_left_under_the_old_name(self):
        self._write("data/cachy-security-scanner/left.txt")
        self._write("config/autostart/cachy-security-scanner.desktop")
        self.assertIn("data/cachy-security-scanner", reset.commands())
        self.assertEqual(reset.perform(), [])
        self.assertFalse((self.t / "data/cachy-security-scanner").exists())
        self.assertFalse((self.t / "config/autostart/cachy-security-scanner.desktop").exists())


class ReleaseWorkflowTest(unittest.TestCase):
    def test_every_artifact_a_job_downloads_is_uploaded_by_one(self):
        """The workflow only runs when a release is published: a missing step must not show up there first."""
        text = (Path(__file__).parent.parent / ".github" / "workflows" / "release.yml").read_text()
        def names(action):
            return set(re.findall(rf"{action}-artifact@\S+\s+with: \{{ name: ([\w-]+)", text))
        self.assertTrue(names("download"))
        self.assertEqual(names("download") - names("upload"), set())


class ReleaseLineGuardTest(unittest.TestCase):
    def setUp(self):
        import importlib.util
        path = Path(__file__).parent.parent / "scripts" / "check-release-line.py"
        spec = importlib.util.spec_from_file_location("check_release_line", path)
        self.guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.guard)

    def test_a_new_line_needs_a_release_of_the_old_one_that_allows_it(self):
        sources = {"v0.2.0": "MAX_LINE = (0, 2)\n", "v0.2.9": "MAX_LINE = (0, 3)\n", "v0.1.20": ""}
        check = lambda tag, own, tags: self.guard.problem(tag, f"MAX_LINE = {own}\n", tags, sources.__getitem__)
        self.assertEqual(check("v0.2.1", (0, 2), ["v0.1.20", "v0.2.0"]), ("", ""))
        self.assertEqual(check("v0.3.0", (0, 3), ["v0.2.0", "v0.2.9", "lists"]), ("", "v0.2.9"))
        why, step = check("v0.3.0", (0, 3), ["v0.1.20", "v0.2.0"])  # the stepping release was forgotten
        self.assertIn("v0.2.0", why)
        self.assertTrue(check("v0.3.0", (0, 2), ["v0.2.9"])[0])  # could not update within its own line
        self.assertTrue(check("v0.3.0", (0, 3), [])[0])
        self.assertTrue(check("v0.3.0-rc1", (0, 3), ["v0.2.9"])[0])

    def test_the_stepping_release_must_be_published_and_complete(self):
        assets = [{"name": n} for n in self.guard.ASSETS]
        self.assertEqual(self.guard.unpublished("v0.2.9", {"assets": assets}), "")
        for info in ({"assets": assets, "isPrerelease": True}, {"assets": assets, "isDraft": True}, {"assets": []},
                     {"assets": assets[:1]}):
            self.assertTrue(self.guard.unpublished("v0.2.9", info), info)
        from aur_auto_scanner import updater
        self.assertEqual(self.guard.ASSETS, (updater.PACKAGE_ASSET, updater.SIGNATURE_ASSET))

    def test_the_guard_reads_the_real_constant(self):
        from aur_auto_scanner import install_update
        source = Path(install_update.__file__).read_text()
        self.assertEqual(self.guard.max_line(source), install_update.MAX_LINE)


class BootstrapTest(unittest.TestCase):
    def test_the_installed_app_is_started_isolated(self):
        self.assertEqual(bootstrap.command(bootstrap.CODE_DIR)[1], "-I")
        self.assertNotIn("-I", bootstrap.command("/home/x/src"))

    def test_isolation_ignores_planted_modules(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "aur_auto_scanner").mkdir()
            Path(d, "aur_auto_scanner", "__init__.py").write_text("raise SystemExit('planted')")
            real = str(Path(__file__).parent.parent / "src")
            code = "import sys; sys.path.insert(0, sys.argv[1]); import aur_auto_scanner; print(aur_auto_scanner.__file__)"
            p = subprocess.run([sys.executable, "-I", "-c", code, real], cwd=d, env=dict(os.environ, PYTHONPATH=d),
                               capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(p.stdout.startswith(real), p.stdout)

    def test_restart_request_and_early_crash(self):
        def run_with(*codes):
            results = iter(mock.Mock(returncode=c) for c in codes)
            with mock.patch.object(bootstrap.subprocess, "run", side_effect=lambda *a, **k: next(results)) as run, \
                 mock.patch.object(bootstrap, "_report_crash") as crash:
                return bootstrap.main(), run, crash

        code, run, crash = run_with(75, 0)
        self.assertEqual((code, run.call_count, crash.called), (0, 2, False))
        self.assertEqual(run.call_args.kwargs["env"]["AUR_AUTO_SCANNER_SUPERVISED"], "2")
        for crash_code in (1, -6, -11):  # error, abort (e.g. Qt), segmentation fault
            self.assertTrue(run_with(crash_code)[2].called, crash_code)
        for quiet in (0, 3, -1, -2, -15):  # normal end, no tray, logout / Ctrl+C / kill
            self.assertFalse(run_with(quiet)[2].called, quiet)


class StatusIconTests(unittest.TestCase):
    def test_every_history_status_has_its_own_icon_file(self):
        from pathlib import Path
        from aur_auto_scanner import icons
        self.assertEqual(len(set(icons.FOR_STATUS.values())), len(icons.FOR_STATUS))
        for status in icons.FOR_STATUS:
            self.assertTrue(Path(icons.for_status(status)).is_file(), status)
        self.assertTrue(Path(icons.for_status("something-new")).is_file())  # unknown values fall back


class ReportIconStatusTests(unittest.TestCase):
    def test_tray_status_distinguishes_warning_critical_error_clean_skipped(self):
        from aur_auto_scanner import engine
        from aur_auto_scanner.scanners.base import CLEAN, CRITICAL, ERROR, WARNING, Finding, ScanResult
        f = lambda sev: [Finding(sev, "t", "s")]
        R = engine.Report
        self.assertEqual(R([ScanResult("a", CLEAN)]).icon_status, "clean")
        self.assertEqual(R([ScanResult("a", WARNING, f(WARNING))]).icon_status, "warning")
        self.assertEqual(R([ScanResult("a", WARNING, f(WARNING)), ScanResult("b", CRITICAL, f(CRITICAL))]).icon_status, "critical")
        self.assertEqual(R([ScanResult("a", WARNING, f(WARNING)), ScanResult("b", ERROR)]).icon_status, "warning")
        self.assertEqual(R([ScanResult("a", CLEAN), ScanResult("b", ERROR)]).icon_status, "error")
        self.assertEqual(R([]).icon_status, "error")
        self.assertIsNone(R([], skipped="gaming").icon_status)


def _fake_proc(rc, out=""):
    p = mock.Mock(returncode=rc)
    p.communicate.return_value = (out, None)
    p.poll.return_value = rc
    return p


class BinaryBackgroundTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _run(self, rc, out="found: x\n"):
        from aur_auto_scanner.scanners import clamd
        with mock.patch("aur_auto_scanner.scanners.clamd.available", return_value=True), \
                mock.patch("subprocess.Popen", return_value=_fake_proc(rc, out)) as run:
            return clamd.run_background([self.tmp.name], True), run

    def test_results_map_to_states_and_history_status(self):
        from aur_auto_scanner import history
        for rc, state, status in ((0, "clean", "clean"), (1, "threats", "critical"), (2, "error", "error")):
            (got, _), _run = self._run(rc)
            self.assertEqual(got, state)
            self.assertEqual(history.list_entries()[0].status, status)
            for p in history.history_dir().iterdir():
                p.unlink()

    def test_background_scan_with_unreadable_files_is_clean(self):
        from aur_auto_scanner import history
        (state, msg), _ = self._run(2, "/usr/bin/cupsd: Failed to open file\nInfected files: 0\nTotal errors: 16\n")
        self.assertEqual(state, "clean")
        self.assertIn("16", msg)
        e = history.list_entries()[0]
        self.assertEqual(e.status, "clean")
        self.assertIn("unreadable", e.summary)

    def test_history_shows_the_trigger_of_a_scheduled_binary_scan(self):
        from aur_auto_scanner import history
        from aur_auto_scanner.scanners import clamd
        with mock.patch("aur_auto_scanner.scanners.clamd.available", return_value=True), \
                mock.patch("subprocess.Popen", return_value=_fake_proc(0, "")):
            clamd.run_background([self.tmp.name], True, "package change")
        self.assertEqual(history.list_entries()[0].trigger, "package change")

    def test_low_priority_prefix_and_last_scan_marker(self):
        from aur_auto_scanner.scanners import clamd
        self.assertIsNone(clamd.seconds_since_last_scan())
        _, run = self._run(0)
        cmd = run.call_args.args[0]
        self.assertIn("clamdscan", cmd)
        self.assertIsNotNone(clamd.seconds_since_last_scan())
        self.assertLess(clamd.seconds_since_last_scan(), 5)

    def test_a_failed_scan_does_not_count_as_success(self):
        from aur_auto_scanner.scanners import clamd
        self._run(2)
        self.assertIsNotNone(clamd.seconds_since_last_scan())
        self.assertIsNone(clamd.seconds_since_last_success())
        self._run(0)
        self.assertIsNotNone(clamd.seconds_since_last_success())

    def test_a_running_scan_can_be_cancelled_and_is_not_an_error(self):
        from aur_auto_scanner import history
        from aur_auto_scanner.scanners import clamd
        self.assertFalse(clamd.cancel_background())  # nothing running
        proc = mock.Mock(returncode=-15)
        proc.poll.return_value = None  # running

        def communicate(timeout=None):
            self.assertTrue(clamd.cancel_background())  # a newer trigger arrives while the scan runs
            proc.terminate.assert_called_once()
            return "partial output", None
        proc.communicate.side_effect = communicate
        with mock.patch("aur_auto_scanner.scanners.clamd.available", return_value=True), mock.patch("subprocess.Popen", return_value=proc):
            state, msg = clamd.run_background([self.tmp.name], True, "package change")
        self.assertEqual(state, "cancelled")
        e = history.list_entries()[0]
        self.assertEqual(e.status, "skipped")
        self.assertIn("Cancelled", e.summary)
        self.assertIsNone(clamd.seconds_since_last_success())  # a cancelled scan is not a successful one
        self.assertFalse(clamd.background_running())

    def test_without_existing_paths_nothing_runs(self):
        from aur_auto_scanner.scanners import clamd
        with mock.patch("aur_auto_scanner.scanners.clamd.available", return_value=True), mock.patch("subprocess.Popen") as run:
            self.assertEqual(clamd.run_background(["/nonexistent/x"], True)[0], "unavailable")
            run.assert_not_called()


class UpdateCheckTest(unittest.TestCase):
    def test_check_reports_available_current_and_errors(self):
        from aur_auto_scanner import updater
        rel = updater.Release("99.0.0", {})
        with mock.patch.object(updater, "mode", return_value="package"):
            with mock.patch.object(updater, "latest_release", return_value=rel):
                self.assertEqual(updater.check_available(), ("available", "99.0.0"))
            with mock.patch.object(updater, "latest_release", return_value=None):
                self.assertEqual(updater.check_available()[0], "current")
            with mock.patch.object(updater, "latest_release", side_effect=updater.UpdateError("offline")):
                self.assertEqual(updater.check_available(), ("error", "offline"))
        with mock.patch.object(updater, "latest_release") as latest:
            self.assertEqual(updater.check_available()[0], "current")  # source checkout
            latest.assert_not_called()


class DocsUrlTests(unittest.TestCase):
    def test_help_links_point_at_the_tag_of_the_running_version(self):
        from aur_auto_scanner import updater
        with mock.patch.object(updater, "__version__", "1.2.3"):
            self.assertEqual(updater.docs_url("settings.md"),
                             "https://github.com/ruepp-jenkins/aur-auto-scanner/blob/v1.2.3/docs/settings.md")
        with mock.patch.object(updater, "__version__", "0.0.0"):
            self.assertIn("/blob/master/docs/README.md", updater.docs_url())


if __name__ == "__main__":
    unittest.main()


class ReportLinkTest(unittest.TestCase):
    def test_links_use_the_issue_form_fields_and_are_prefilled(self):
        from urllib.parse import parse_qs, urlparse
        from aur_auto_scanner import report
        u = urlparse(report.false_positive_url("heidisql", "1:12.22-1", ["DEEP-001", "X-1"]))
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.assertEqual((u.scheme, u.netloc, u.path), ("https", "github.com", "/ruepp-jenkins/aur-auto-scanner/issues/new"))
        self.assertEqual((q["template"], q["package"], q["version"], q["codes"]),
                         ("false-positive.yml", "heidisql", "1:12.22-1", "DEEP-001, X-1"))
        q = {k: v[0] for k, v in parse_qs(urlparse(report.blocklist_url("evil-bin", "1.2-1")).query).items()}
        self.assertEqual((q["template"], q["package"], q["versions"]), ("blocklist.yml", "evil-bin", "1.2-1"))
        self.assertEqual(parse_qs(urlparse(report.bug_url()).query)["template"], ["bug.yml"])
        self.assertTrue(report.blocklist_url().startswith(report.NEW_ISSUE + "?template=blocklist.yml&environment="))

    def test_untrusted_values_are_cleaned_and_limited(self):
        from aur_auto_scanner import report
        url = report.false_positive_url("a\nb&evil=1", "x" * 5000, [])
        self.assertNotIn("\n", url)
        self.assertNotIn("&evil=1", url)  # the ampersand is encoded, so it cannot add a parameter
        self.assertLess(len(url), 1000)

    def test_every_prefilled_field_exists_in_its_template(self):
        from aur_auto_scanner import report
        root = Path(__file__).resolve().parent.parent / ".github" / "ISSUE_TEMPLATE"
        for tmpl, url in (("false-positive.yml", report.false_positive_url("p", "1", ["C"])),
                          ("blocklist.yml", report.blocklist_url("p", "1")), ("bug.yml", report.bug_url())):
            text = (root / tmpl).read_text()
            from urllib.parse import parse_qs, urlparse
            for key in parse_qs(urlparse(url).query):
                if key not in ("template", "title"):
                    self.assertIn(f"id: {key}", text, f"{tmpl}: no field {key}")

    def test_every_report_carries_the_versions_but_no_paths(self):
        from urllib.parse import parse_qs, urlparse
        from aur_auto_scanner import about, report
        self.addCleanup(report.set_environment, "")
        home = str(Path.home())
        sections = [(about.PROGRAM, [("Version", "1.2.3"), ("Location", home + "/x"), ("Python", "3.14")]),
                    ("aur-malware-check", [("Path", home + "/y"), ("Program", "commit abc of 2026-07-07"),
                                           ("campaigns.json", "file of today")]),
                    ("ClamAV", [("Status", f"could not be determined (no {home}/z)")])]
        report.set_environment(about.report_summary(sections))
        for url in (report.bug_url(), report.blocklist_url("p", "1"), report.false_positive_url("p", "1", ["C-1"])):
            text = parse_qs(urlparse(url).query)["environment"][0]
            self.assertIn("This program – Version: 1.2.3; Python: 3.14", text)
            self.assertIn("commit abc of 2026-07-07", text)
            self.assertIn("~/z", text)
            for absent in (home + "/", "campaigns.json", "Location", "Path:"):
                self.assertNotIn(absent, text)
        report.set_environment("x\n" * 5000)
        self.assertLess(len(report.bug_url()), 6000)
        report.set_environment("")
        self.assertIn("Python", report.environment())  # nothing collected yet: the basics

    def test_history_entry_names_the_first_package(self):
        from aur_auto_scanner import history
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.json"
            p.write_text(json.dumps({"results": [{"findings": [
                {"package": None}, {"package": "heidisql", "version": "1:12.22-1", "rules": [["DEEP-001", "t", 1]]}]}]}))
            e = history.Entry(p, "", "aur_scan", "", "warning", "")
            self.assertEqual(e.first_package(), ("heidisql", "1:12.22-1", ["DEEP-001"]))
            self.assertEqual(history.Entry(Path(d) / "none.json", "", "", "", "", "").first_package(), ("", "", []))


class AurHelperTest(unittest.TestCase):
    def test_parse_keepsrc_reads_the_json_of_yay(self):
        from aur_auto_scanner import helpers
        self.assertIs(helpers.parse_keepsrc('{"aururl": "x", "keepSrc": true}'), True)
        self.assertIs(helpers.parse_keepsrc('noise\n{"keepSrc": false}\n'), False)
        self.assertIsNone(helpers.parse_keepsrc('{"other": 1}'))
        self.assertIsNone(helpers.parse_keepsrc("not json"))
        self.assertIsNone(helpers.parse_keepsrc('{"keepSrc": "yes"}'))

    def test_inspect_finds_helpers_and_reads_the_yay_setting(self):
        from aur_auto_scanner import helpers
        have = {"paru", "yay"}
        with mock.patch("aur_auto_scanner.helpers.shutil.which", side_effect=lambda n: "/usr/bin/" + n if n in have else None), \
             mock.patch("aur_auto_scanner.helpers.run", return_value=(0, '{"keepSrc": false}')) as run:
            info = helpers.inspect()
        run.assert_called_once_with(["yay", "-P", "-g"], 30)
        self.assertEqual((info.found, info.others, info.paru, info.yay_needs_setting), (["paru", "yay"], ["yay"], True, True))
        with mock.patch("aur_auto_scanner.helpers.shutil.which", side_effect=lambda n: "/usr/bin/paru" if n == "paru" else None):
            info = helpers.inspect()
        self.assertEqual((info.others, info.yay_needs_setting, info.yay_keepsrc), ([], False, None))  # nothing to warn about

    def test_enable_runs_the_command_and_checks_the_result(self):
        from aur_auto_scanner import helpers
        calls = []

        def fake(cmd, timeout=600, low_priority=False):
            calls.append(cmd)
            return 0, '{"keepSrc": true}' if cmd == ["yay", "-P", "-g"] else ""

        with mock.patch("aur_auto_scanner.helpers.run", side_effect=fake):
            ok, _ = helpers.enable_yay_keepsrc()
        self.assertTrue(ok)
        self.assertEqual(calls, [["yay", "--keepsrc", "--save"], ["yay", "-P", "-g"]])
        with mock.patch("aur_auto_scanner.helpers.run", return_value=(1, "error: boom")):
            self.assertEqual(helpers.enable_yay_keepsrc(), (False, "error: boom"))

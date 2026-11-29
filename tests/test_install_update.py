"""The root helper, with real ssh-keygen signatures and a stand-in for pacman and vercmp."""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from cachy_sec import install_update as iu  # noqa: E402

FAKE_PACMAN = """#!/bin/sh
case "$1" in
  -Qp) cat "$FAKE_DIR/package-info" ;;
  -Q)  cat "$FAKE_DIR/installed" ;;
  -U)  echo "$*" > "$FAKE_DIR/pacman-call"; for last; do :; done; cp "$last" "$FAKE_DIR/installed-file"; echo "$last" > "$FAKE_DIR/installed-path" ;;
esac
"""
FAKE_VERCMP = """#!/bin/sh
a="${1%-*}"; b="${2%-*}"
if [ "$a" = "$b" ]; then echo 0
elif [ "$(printf '%s\\n%s\\n' "$a" "$b" | sort -V | tail -n1)" = "$a" ]; then echo 1
else echo -1; fi
"""


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not available")
class InstallUpdateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = Path(tmp.name)
        self.work = self.t / "run"
        self.work.mkdir()
        for name, script in (("pacman", FAKE_PACMAN), ("vercmp", FAKE_VERCMP)):
            p = self.t / name
            p.write_text(script.replace("$FAKE_DIR", str(self.t)))
            p.chmod(0o755)
        self.key = self._key("key")
        self.pkg = self.t / "p.pkg.tar.zst"
        self.pkg.write_bytes(b"package content")
        self.sig = self._sign(self.pkg, self.key)
        self._info("cachy-security-scanner 0.2.1-1", "cachy-security-scanner 0.2.0-1")
        patches = {"PACMAN": str(self.t / "pacman"), "VERCMP": str(self.t / "vercmp"), "WORK_ROOT": str(self.work),
                   "SSH_KEYGEN": shutil.which("ssh-keygen"), "PUBKEY": (self.t / "key.pub").read_text().strip()}
        for name, value in patches.items():
            p = mock.patch.object(iu, name, value)
            p.start()
            self.addCleanup(p.stop)
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):  # install() replaces the handlers
            self.addCleanup(signal.signal, number, signal.getsignal(number))

    def _key(self, name):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.t / name)], check=True)
        return self.t / name

    def _sign(self, path, key, namespace=None):
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace or "cachy-security-scanner-package",
                        str(path)], check=True, capture_output=True)
        return Path(f"{path}.sig").rename(f"{path}.sshsig")

    def _info(self, package, installed):
        (self.t / "package-info").write_text(package + "\n")
        (self.t / "installed").write_text(installed + "\n")

    def _refused(self, message, pkg=None, sig=None):
        with self.assertRaises(iu.Refused) as ctx:
            iu.install(str(pkg or self.pkg), str(sig or self.sig))
        self.assertIn(message, str(ctx.exception))
        self.assertFalse((self.t / "installed-file").exists())
        self.assertEqual(list(self.work.iterdir()), [])  # the copy is removed again

    def test_a_signed_newer_package_is_installed_from_the_copy(self):
        self.assertEqual(iu.install(str(self.pkg), str(self.sig)), 0)
        self.assertEqual((self.t / "installed-file").read_bytes(), b"package content")
        installed_from = (self.t / "installed-path").read_text().strip()
        self.assertTrue(installed_from.startswith(str(self.work)))
        self.assertTrue(installed_from.endswith(".pkg.tar.zst"))
        self.assertEqual(list(self.work.iterdir()), [])

    def test_a_normal_update_still_lets_pacman_ask(self):
        iu.install(str(self.pkg), str(self.sig))
        self.assertTrue((self.t / "pacman-call").read_text().startswith("-U -- "))

    def test_what_was_checked_is_what_gets_installed(self):
        real_check = iu.check

        def swap_the_original(copy, name):
            self.pkg.write_bytes(b"something else")  # e.g. while the password is typed
            return real_check(copy, name)

        with mock.patch.object(iu, "check", swap_the_original):
            iu.install(str(self.pkg), str(self.sig))
        self.assertEqual((self.t / "installed-file").read_bytes(), b"package content")

    def test_wrong_signatures_are_refused(self):
        other = self.t / "other.bin"
        other.write_bytes(b"package content")
        self._refused("signature", sig=self._sign(other, self._key("stranger")))
        self._refused("signature", sig=self._sign(other.rename(self.t / "o2"), self.key, "cachy-security-scanner"))
        self.pkg.write_bytes(b"tampered")
        self._refused("signature")

    def test_other_packages_and_old_versions_are_refused(self):
        self._info("evil-package 9.0-1", "cachy-security-scanner 0.2.0-1")
        self._refused("not the package")
        for version in ("0.2.0-1", "0.1.20-1"):
            self._info(f"cachy-security-scanner {version}", "cachy-security-scanner 0.2.0-1")
            self._refused("not newer")

    def test_a_later_version_line_needs_the_stepping_release_first(self):
        self._info("cachy-security-scanner 0.4.0-1", "cachy-security-scanner 0.2.0-1")
        self._refused("install the newest 0.3 version first")
        with mock.patch.object(iu, "MAX_LINE", (0, 4)):  # what a stepping release ships
            self.assertEqual(iu.install(str(self.pkg), str(self.sig)), 0)

    def test_the_new_name_is_accepted_only_with_its_own_signature(self):
        self._info("aur-auto-scanner 0.3.0-1", "cachy-security-scanner 0.2.4-1")
        self._refused("not the package cachy-security-scanner")  # signed as the old package
        new = self._sign(self.pkg, self.key, "aur-auto-scanner-package")
        self.assertEqual(iu.install(str(self.pkg), str(new)), 0)
        # the replacement must not depend on an answer: it did not arrive on some systems and the default is "no"
        self.assertTrue((self.t / "pacman-call").read_text().startswith("-U --ask 4 -- "))
        (self.t / "installed-file").unlink()
        self._info("cachy-security-scanner 0.3.0-1", "cachy-security-scanner 0.2.4-1")
        self._refused("not the package aur-auto-scanner", sig=new)
        self._info("aur-auto-scanner 0.2.4-1", "cachy-security-scanner 0.2.4-1")
        self._refused("not newer", sig=new)

    def test_which_versions_belong_to_an_allowed_line(self):
        for line, version, expected in (((0, 2), "0.2.0", True), ((0, 2), "0.2.99-1", True), ((0, 2), "0.1.20", True),
                                        ((0, 2), "0.3.0", False), ((0, 2), "1.0.0", False), ((0, 2), "0.20.0", False),
                                        ((0, 3), "0.3.7", True), ((1, 0), "0.9.0", True), ((0, 2), "nonsense", False)):
            with mock.patch.object(iu, "MAX_LINE", line):
                self.assertEqual(iu.line_allowed(version), expected, (line, version))

    def test_links_pipes_and_oversized_files_are_refused(self):
        link = self.t / "link"
        link.symlink_to(self.pkg)
        self._refused("cannot open", pkg=link)
        fifo = self.t / "fifo"
        os.mkfifo(fifo)
        self._refused("not a regular file", pkg=fifo)
        with mock.patch.object(iu, "MAX_PACKAGE", 3):
            self._refused("too large")

    def test_runs_only_as_root_with_two_arguments(self):
        with mock.patch.object(iu.os, "geteuid", return_value=1000), mock.patch("sys.stderr"):
            self.assertEqual(iu.main([str(self.pkg), str(self.sig)]), 2)
        with mock.patch("sys.stderr"):
            self.assertEqual(iu.main(["one"]), 2)
        self.assertFalse((self.t / "installed-file").exists())

    def test_the_source_runs_on_its_own(self):
        """The migration from old packages runs it as `python -I -c <source>`: it must not need the app."""
        source = Path(iu.__file__).read_text()
        p = subprocess.run([sys.executable, "-I", "-c", source, "one"], capture_output=True, text=True, cwd="/")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("usage: install-update", p.stderr)

    def test_the_embedded_key_is_the_release_key(self):
        from cachy_sec import updater
        source = Path(iu.__file__).read_text()
        self.assertIn(f'PUBKEY = "{updater.SIGNER_PUBKEY}"', source)


if __name__ == "__main__":
    unittest.main()

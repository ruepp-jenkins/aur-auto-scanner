"""The question asked when the user switches on `aur_scan_fetch_missing`, in the settings and in the welcome tour."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QMessageBox, QWidget

from . import updater

TITLE = "Download and unpack missing packages?"


def text() -> str:
    details = updater.docs_url("scanner-lifecycle.md") + "#-packages-that-no-helper-cache-holds"
    return ("<p>For every installed AUR package that no helper cache holds, the app will at package scans:</p>"
            "<ol><li><b>Download</b> its AUR repository and check these files with aur-scan. A critical finding ends it "
            "here.</li>"
            "<li>Otherwise let <code>makepkg</code> <b>run the package's PKGBUILD script</b> and its "
            "<code>prepare()</code> function, in a <b>sandbox</b>. This downloads the sources from wherever the package "
            "says and unpacks them.</li>"
            "<li>Check the unpacked files, too. Nothing is built or installed.</li></ol>"
            "<p><b>The sandbox</b> has no access to your home folder or desktop session and can write only into its own "
            "work folder. But it <b>has network access</b>, including your local network, and can read parts of the "
            "system. So code of a malicious package that the first check did not notice would run there. A sandbox "
            "lowers the risk, it does not remove it.</p>"
            "<p>The downloads can be <b>large</b> and stay in the <code>aur</code> folder of the app cache (<code>aur-auto-scanner/aur/</code> in your cache directory). "
            f"<a href='{details}'>Details</a></p>")


def confirm(parent: QWidget) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(TITLE)
    box.setIcon(QMessageBox.Warning)
    box.setTextFormat(Qt.RichText)
    box.setText(text())
    enable = box.addButton("Switch on", QMessageBox.AcceptRole)
    box.setDefaultButton(box.addButton(QMessageBox.Cancel))  # Enter must not switch it on
    box.exec()
    return box.clickedButton() is enable


def guard(checkbox: QCheckBox) -> None:
    """Ask whenever the user ticks the box (`clicked`: not when the program sets it); "Cancel" unticks it again."""
    def clicked(on: bool) -> None:
        if on and not confirm(checkbox.window()):
            checkbox.setChecked(False)

    checkbox.clicked.connect(clicked)

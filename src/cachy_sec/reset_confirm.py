"""The question behind "Reset everything…" in the settings."""
from __future__ import annotations

from html import escape
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QWidget

from . import autostart, reset

TITLE = "Reset everything?"


def _short(path: Path) -> str:
    home, text = str(Path.home()), str(path)
    return escape("~" + text[len(home):] if text.startswith(home + "/") else text)


def text() -> str:
    config, data, cache = (_short(p) for p in reset.folders())
    return ("<p><b>Everything this app keeps is deleted</b> and cannot be brought back:</p><ul>"
            f"<li>settings and accepted findings (<code>{config}</code>)</li>"
            f"<li>scan history, downloaded scanners and app updates (<code>{data}</code>)</li>"
            f"<li>community lists and downloaded AUR packages (<code>{cache}</code>)</li>"
            f"<li>your autostart entry (<code>{_short(autostart.user_file())}</code>)</li></ul>"
            "<p>The installed package, your other programs and their files are not touched.</p>"
            "<p><b>The app then closes. Start it again yourself</b> from the application menu: it begins like a new "
            "installation, with the welcome tour.</p>")


def confirm(parent: QWidget) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(TITLE)
    box.setIcon(QMessageBox.Warning)
    box.setTextFormat(Qt.RichText)
    box.setText(text())
    delete = box.addButton("Delete everything and quit", QMessageBox.DestructiveRole)
    box.setDefaultButton(box.addButton(QMessageBox.Cancel))
    box.exec()
    return box.clickedButton() is delete

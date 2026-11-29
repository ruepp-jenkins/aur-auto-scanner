"""The question behind "Reset everything…" in the settings."""
from __future__ import annotations

from html import escape
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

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


class ResetDialog(QDialog):
    """Accepted only by the delete button. The commands are shown for doing it by hand instead."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(TITLE)
        root = QVBoxLayout(self)
        root.addWidget(self._label(text()))
        root.addWidget(self._label("<b>Or do it yourself:</b> choose <i>Cancel</i>, quit the app and run these "
                                   "commands in a terminal."))
        self.commands = QPlainTextEdit(reset.commands())
        self.commands.setReadOnly(True)
        self.commands.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.commands.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        lines = self.commands.toPlainText().count("\n") + 2  # all commands and the scroll bar without scrolling
        self.commands.setFixedHeight(self.commands.fontMetrics().lineSpacing() * lines + 16)
        root.addWidget(self.commands)
        root.addStretch()  # spare height goes below, not between the texts
        bb = QDialogButtonBox()
        self.copy_button: QPushButton = bb.addButton("Copy commands", QDialogButtonBox.ActionRole)
        self.delete_button: QPushButton = bb.addButton("Delete everything and quit", QDialogButtonBox.DestructiveRole)
        cancel = bb.addButton(QDialogButtonBox.Cancel)
        for button in (self.copy_button, self.delete_button):
            button.setAutoDefault(False)
        cancel.setDefault(True)  # Enter must not delete
        self.copy_button.clicked.connect(lambda _=False: QGuiApplication.clipboard().setText(reset.commands()))
        self.delete_button.clicked.connect(lambda _=False: self.accept())
        bb.rejected.connect(self.reject)
        root.addWidget(bb)
        self.resize(620, self.sizeHint().height())

    @staticmethod
    def _label(html: str) -> QLabel:
        label = QLabel(html)
        label.setTextFormat(Qt.RichText)
        label.setWordWrap(True)
        return label


def confirm(parent: QWidget) -> bool:
    return ResetDialog(parent).exec() == QDialog.Accepted

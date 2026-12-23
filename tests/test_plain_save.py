from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMainWindow, QMessageBox

from encrypted_project_pro import gui, plain_save


class Manager:
    """The two save methods of the host's io_manager."""

    def __init__(self, window):
        self.window = window
        self.written = []

    def save_project(self):
        path = self.window.init_manager.current_file_path
        if path.endswith(".pmeprj"):
            self.written.append(path)
        else:
            self.save_project_as()

    def save_project_as(self):
        self.written.append("plain.pmeprj")
        self.window.init_manager.current_file_path = "plain.pmeprj"


@pytest.fixture
def opened(qtbot, monkeypatch):
    """A window with a decrypted project; answer and asked steer the question."""
    window = QMainWindow()
    qtbot.addWidget(window)
    window.io_manager = Manager(window)
    window.init_manager = SimpleNamespace(current_file_path="previous.pmeprj")
    window.state_manager = MagicMock()
    window.ui_manager = MagicMock()
    window.edit_actions_manager = MagicMock()
    menu = window.menuBar().addMenu("&File")
    for text, keys, slot in (
        ("&Save Project", "Ctrl+S", window.io_manager.save_project),
        ("Save Project &As...", "Ctrl+Shift+S", window.io_manager.save_project_as),
    ):
        action = QAction(text, window)
        action.setShortcut(keys)
        action.triggered.connect(slot)
        menu.addAction(action)
    window.asked, window.answer = [], QMessageBox.StandardButton.Cancel

    def warning(_parent, title, *_args):
        window.asked.append(title)
        return window.answer

    monkeypatch.setattr(plain_save.QMessageBox, "warning", warning)
    context = MagicMock()
    context.get_main_window.return_value = window
    window.controller = gui.Controller(context)
    window.edit_actions_manager.clear_all.side_effect = lambda: (
        window.controller.on_document_reset() or True
    )
    window.controller.restore({}, "secret.pmeecp")
    return window


def visible(window):
    menu = window.menuBar().actions()[0].menu()
    return {a.shortcut().toString(): a for a in menu.actions() if a.isVisible()}


SAVES = {
    "Ctrl+S": lambda window: visible(window)["Ctrl+S"].trigger(),
    "Ctrl+Shift+S": lambda window: visible(window)["Ctrl+Shift+S"].trigger(),
    "unsaved changes": lambda window: window.io_manager.save_project_as(),
}


@pytest.mark.parametrize("save", SAVES)
def test_plain_save_asks_first(opened, save):
    SAVES[save](opened)
    assert opened.asked == ["Save Without Encryption"]
    assert opened.io_manager.written == []
    opened.answer = QMessageBox.StandardButton.Yes
    SAVES[save](opened)
    assert opened.io_manager.written == ["plain.pmeprj"]
    # The open file is a plain one now: the host is as before.
    SAVES[save](opened)
    assert len(opened.asked) == 2 and len(opened.io_manager.written) == 2
    assert "save_project_as" not in vars(opened.io_manager)
    assert visible(opened)["Ctrl+Shift+S"].text() == "Save Project &As..."


def test_new_document_ends_the_question(opened, qtbot):
    opened.edit_actions_manager.clear_all()
    opened.init_manager.current_file_path = ""
    qtbot.wait(10)
    SAVES["Ctrl+Shift+S"](opened)
    assert opened.asked == [] and opened.io_manager.written == ["plain.pmeprj"]


def test_path_put_back_after_a_reset_is_guarded_again(opened, qtbot):
    opened.controller.on_document_reset()
    qtbot.wait(10)
    SAVES["Ctrl+S"](opened)
    assert opened.asked and opened.io_manager.written == []


def test_hook_of_another_plugin_is_kept(opened):
    ours = opened.io_manager.save_project_as
    other = opened.io_manager.save_project_as = lambda: ours()
    opened.controller.guard.release()
    assert opened.io_manager.save_project_as is other
    other()
    assert opened.asked == [] and opened.io_manager.written == ["plain.pmeprj"]
    opened.init_manager.current_file_path = "secret.pmeecp"
    opened.controller.guard_encrypted_document()
    other()
    assert len(opened.asked) == 1

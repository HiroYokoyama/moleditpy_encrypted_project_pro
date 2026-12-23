"""A question before a decrypted project is saved as a plain .pmeprj file."""

from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMessageBox

SAVE_AS = "Save Project As..."


class PlainSaveGuard:
    """Asks before the host's Save As while a decrypted project is open.

    The host's Save, its close question and its unsaved-changes question all call
    io_manager.save_project_as for a file that is not a .pmeprj. Only the menu entry
    is connected to the method itself, so that entry is replaced.
    """

    def __init__(self, window):
        self.window = window
        self.hook = None
        self.replaced = None  # what another plugin had put on the manager
        self.entry = None  # (menu, host action, our action)
        self.asking = False

    def install(self):
        """Start asking; False if this host offers no place for it."""
        manager = getattr(self.window, "io_manager", None)
        if not callable(getattr(manager, "save_project_as", None)):
            return False
        self.asking = True
        if self.hook is None:
            self.replaced = vars(manager).get("save_project_as")

            def save_project_as(*_args, **_kwargs):
                self.save(manager)

            self.hook = save_project_as
            manager.save_project_as = save_project_as
        return self.replace_entry(manager)

    def release(self):
        """Stop asking and give the host its method and menu entry back."""
        self.asking = False
        manager = getattr(self.window, "io_manager", None)
        # Left in place if another plugin has put its own hook on top.
        if self.hook and vars(manager).get("save_project_as") is self.hook:
            if self.replaced is None:
                del manager.save_project_as
            else:
                manager.save_project_as = self.replaced
            self.hook = None
        if self.entry is not None:
            menu, host_action, action = self.entry
            menu.removeAction(action)
            action.deleteLater()
            host_action.setVisible(True)
            self.entry = None

    def save(self, manager):
        if self.asking and not self.is_plain() and not self.ask():
            return
        # Looked up now: other plugins exchange the class method.
        original = self.replaced or type(manager).save_project_as.__get__(manager)
        original()
        if self.is_plain():
            self.release()

    def is_plain(self):
        """True once the open file is a plain project."""
        path = str(self.window.init_manager.current_file_path or "")
        return path.lower().endswith(".pmeprj")

    def ask(self):
        reply = QMessageBox.warning(
            self.window,
            "Save Without Encryption",
            "This project comes from an encrypted file, but this writes a plain"
            " .pmeprj file that is NOT encrypted. Anyone can read it, and later"
            " saves go to that file.\n\nTo keep the project encrypted, press Cancel"
            " and use File > Export > Encrypted Project Pro (.pmeecp)...\n\n"
            "Save without encryption?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        return reply == QMessageBox.StandardButton.Yes

    def replace_entry(self, manager):
        if self.entry is not None:
            return True
        found = self.find_entry()
        if found is None:
            return False
        menu, host_action = found
        action = QAction("Save Project &As (Not Encrypted)...", self.window)
        action.setShortcut(host_action.shortcut())
        action.triggered.connect(lambda _checked=False: manager.save_project_as())
        entries = menu.actions()
        position = entries.index(host_action) + 1
        menu.insertAction(
            entries[position] if position < len(entries) else None, action
        )
        host_action.setVisible(False)  # also gives up its shortcut
        self.entry = (menu, host_action, action)
        return True

    def find_entry(self):
        menu_bar = getattr(self.window, "menuBar", None)
        for top in menu_bar().actions() if callable(menu_bar) else ():
            for action in top.menu().actions() if top.menu() is not None else ():
                if action.text().replace("&", "") == SAVE_AS:
                    return top.menu(), action
        return None

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from PySide6.QtWidgets import QDialog, QMessageBox, QWidget
import pytest

from encrypted_project_pro import crypto, gui, initialize


@pytest.mark.parametrize("value", ["x", "short"])
def test_short_password_can_be_confirmed_and_round_trips(monkeypatch, value):
    answers = iter([(value, True), (value, True)])
    monkeypatch.setattr(gui.QInputDialog, "getText", lambda *args: next(answers))
    entered = gui.password(None, "Encryption password", confirm=True)
    assert entered == value
    blob = crypto.encrypt(b"project", [crypto.Password(entered)])
    assert crypto.decrypt(blob, {0: crypto.Password(value)}) == b"project"


def test_empty_password_and_confirmation_mismatch_still_rejected(monkeypatch):
    monkeypatch.setattr(gui.QInputDialog, "getText", lambda *args: ("", True))
    with pytest.raises(ValueError, match="cannot be empty"):
        gui.password(None, "Encryption password", confirm=True)
    answers = iter([("x", True), ("y", True)])
    monkeypatch.setattr(gui.QInputDialog, "getText", lambda *args: next(answers))
    with pytest.raises(ValueError, match="do not match"):
        gui.password(None, "Encryption password", confirm=True)


@pytest.fixture
def controller(qtbot):
    window = QWidget()
    qtbot.addWidget(window)
    context = MagicMock()
    context.get_main_window.return_value = window
    window.state_manager = MagicMock()
    window.state_manager.has_unsaved_changes = True
    window.ui_manager = MagicMock()
    window.edit_actions_manager = MagicMock()
    window.edit_actions_manager.clear_all.return_value = True
    window.init_manager = SimpleNamespace(current_file_path="previous.pmeprj")
    return gui.Controller(context)


def test_registration_is_folder_plugin_and_silent(qtbot):
    context = MagicMock()
    window = QWidget()
    qtbot.addWidget(window)
    context.get_main_window.return_value = window
    initialize(context)
    context.register_file_opener.assert_called_once()
    assert context.register_file_opener.call_args.args[0] == ".pmeecp"
    assert context.add_export_action.call_args.args[0].endswith("(.pmeecp)...")
    context.register_drop_handler.assert_called_once()
    assert all(
        "Open Encrypted" not in call.args[0]
        for call in context.add_menu_action.call_args_list
    )


def test_save_dialog_policy_remove_and_no_secrets_in_labels(qtbot):
    dialog = gui.SaveDialog()
    qtbot.addWidget(dialog)
    assert dialog.policy.currentData() == "any"
    dialog.policy.setCurrentIndex(1)
    assert dialog.policy.currentData() == "all"
    assert "unrecoverable" in dialog.explanation.text()
    dialog.factors.append(crypto.Password("a secret passphrase"))
    dialog.entries.addItem("Password")
    dialog.entries.setCurrentRow(0)
    dialog.remove()
    assert not dialog.factors and dialog.entries.count() == 0


def test_actual_async_save_and_open_preserves_project(
    qtbot, monkeypatch, tmp_path, controller
):
    project = {
        "format": "PME Project",
        "2d_structure": {"atoms": [{"id": 1, "symbol": "C", "x": 0.0, "y": 0.0}]},
        "plugins": {"Some Plugin": {"value": 42}},
    }
    controller.mw.state_manager.create_json_data.return_value = project
    path = tmp_path / "molecule.pmeecp"
    factor = crypto.KeyFile(b"a" * 32)
    dialog = MagicMock()
    dialog.exec.return_value = QDialog.DialogCode.Accepted
    dialog.factors = [factor]
    dialog.policy.currentData.return_value = "any"
    monkeypatch.setattr(gui, "SaveDialog", lambda parent: dialog)
    monkeypatch.setattr(
        gui.QFileDialog, "getSaveFileName", lambda *args: (str(path), "")
    )
    controller.save()
    qtbot.waitUntil(lambda: controller.task is None, timeout=15000)
    assert crypto.decrypt(path.read_bytes(), {0: factor}) == crypto.canonical(project)
    assert list(tmp_path.iterdir()) == [path]
    assert controller.mw.init_manager.current_file_path == "previous.pmeprj"
    monkeypatch.setattr(controller, "credential", lambda record, method="": factor)
    monkeypatch.setattr(
        gui.QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes
    )
    controller.open(str(path))
    qtbot.waitUntil(lambda: controller.task is None, timeout=15000)
    controller.mw.state_manager.load_from_json_data.assert_called_once_with(project)
    assert controller.mw.init_manager.current_file_path == str(path.absolute())
    assert controller.mw.state_manager.has_unsaved_changes is False
    controller.context.mark_project_modified.assert_not_called()


def test_authentication_failure_never_loads_or_overwrites(
    qtbot, monkeypatch, tmp_path, controller
):
    path = tmp_path / "project.pmeecp"
    blob = crypto.encrypt(b'{"private":true}', [crypto.KeyFile(b"a" * 32)])
    path.write_bytes(blob)
    monkeypatch.setattr(
        controller, "credential", lambda record, method="": crypto.KeyFile(b"b" * 32)
    )
    warnings = []
    monkeypatch.setattr(gui.QMessageBox, "warning", lambda *args: warnings.append(args))
    controller.open(str(path))
    qtbot.waitUntil(lambda: controller.task is None, timeout=15000)
    assert warnings
    controller.mw.state_manager.load_from_json_data.assert_not_called()
    assert controller.mw.init_manager.current_file_path == "previous.pmeprj"
    assert path.read_bytes() == blob
    assert controller.mw.state_manager.has_unsaved_changes is True


def write_project(path, data, factors, policy="any"):
    path.write_bytes(crypto.encrypt(crypto.canonical(data), factors, policy))


def record_warnings(monkeypatch):
    shown = []
    monkeypatch.setattr(
        gui.QMessageBox, "warning", lambda parent, title, text: shown.append(text)
    )
    return shown


@pytest.mark.parametrize("problem", ["other format", "unreadable structure"])
def test_unreadable_project_is_refused_before_the_document_is_cleared(
    qtbot, monkeypatch, tmp_path, controller, problem
):
    host = SimpleNamespace(validate_project_data=MagicMock())
    data = {"format": "PME Project"}
    if problem == "other format":
        data["format"] = "something else"
    else:
        host.validate_project_data.side_effect = ValueError("bad 3D block")
    for name in ["moleditpy", "moleditpy.core"]:
        monkeypatch.setitem(sys.modules, name, SimpleNamespace(__path__=[]))
    monkeypatch.setitem(sys.modules, "moleditpy.core.project_validation", host)
    path = tmp_path / "project.pmeecp"
    factor = crypto.KeyFile(b"a" * 32)
    write_project(path, data, [factor])
    monkeypatch.setattr(controller, "credential", lambda record, method="": factor)
    shown = record_warnings(monkeypatch)
    controller.open(str(path))
    qtbot.waitUntil(lambda: controller.task is None, timeout=15000)
    assert len(shown) == 1 and "project" in shown[0]
    assert "bad 3D block" not in shown[0]
    controller.mw.edit_actions_manager.clear_all.assert_not_called()
    controller.mw.state_manager.load_from_json_data.assert_not_called()


def test_prompts_for_several_passwords_are_numbered(
    qtbot, monkeypatch, tmp_path, controller
):
    data = {"format": "PME Project"}
    path = tmp_path / "project.pmeecp"
    write_project(path, data, [crypto.Password("one"), crypto.Password("two")], "all")
    prompts = []

    def answer(parent, title, label, echo):
        prompts.append(label)
        return ("one" if "1 of 2" in label else "two"), True

    monkeypatch.setattr(gui.QInputDialog, "getText", answer)
    controller.open(str(path))
    qtbot.waitUntil(lambda: controller.task is None, timeout=15000)
    assert prompts == ["Password (method 1 of 2):", "Password (method 2 of 2):"]
    controller.mw.state_manager.load_from_json_data.assert_called_once_with(data)


def test_any_accepts_a_password_entered_under_another_password_entry():
    factors = [
        crypto.Password("one"),
        crypto.KeyFile(b"k" * 32),
        crypto.Password("two"),
    ]
    blob = crypto.encrypt(b"project", factors)
    header, _end = crypto.inspect_container(blob)
    assert gui.unlock(blob, header, {0: crypto.Password("two")}) == b"project"
    assert gui.unlock(blob, header, {2: crypto.Password("one")}) == b"project"
    with pytest.raises(gui.InvalidTag):
        gui.unlock(blob, header, {0: crypto.Password("three")})


@pytest.mark.parametrize(
    "value, limit, expected",
    [
        (float("nan"), None, "NaN"),
        (object(), None, "cannot be stored"),
        ("x" * 3 * 1024**2, 2 * 1024**2, "3.0 MiB. The limit is 2 MiB"),
    ],
    ids=["nan", "unsupported", "too large"],
)
def test_save_names_the_reason_it_cannot_store_the_project(
    monkeypatch, tmp_path, controller, value, limit, expected
):
    controller.mw.state_manager.create_json_data.return_value = {"plugins": value}
    if limit:
        monkeypatch.setattr(crypto, "MAX_PLAINTEXT", limit)
    dialog = MagicMock()
    dialog.exec.return_value = QDialog.DialogCode.Accepted
    monkeypatch.setattr(gui, "SaveDialog", lambda parent: dialog)
    path = tmp_path / "project.pmeecp"
    monkeypatch.setattr(
        gui.QFileDialog, "getSaveFileName", lambda *args: (str(path), "")
    )
    shown = record_warnings(monkeypatch)
    controller.save()
    assert len(shown) == 1 and expected in shown[0]
    assert not path.exists()


def test_task_shows_the_plugins_own_messages(qtbot):
    def fail():
        raise crypto.UserError("Wrong PIV PIN. Tries left: 2.")

    task = gui.Task(fail)
    with qtbot.waitSignal(task.failed) as result:
        task.start()
    task.wait()
    assert result.args[0] == "Wrong PIV PIN. Tries left: 2."


def test_declined_document_replace_preserves_state(monkeypatch, controller):
    controller.mw.edit_actions_manager.clear_all.return_value = False
    controller.restore({"data": "new"}, "project.pmeecp")
    controller.mw.state_manager.load_from_json_data.assert_not_called()
    assert controller.mw.init_manager.current_file_path == "previous.pmeprj"


def test_restore_invokes_document_reset_and_loads(controller):
    controller.restore({"data": "new"}, "project.pmeecp")
    controller.mw.edit_actions_manager.clear_all.assert_called_once()
    controller.mw.state_manager.load_from_json_data.assert_called_once_with(
        {"data": "new"}
    )
    assert controller.mw.state_manager.has_unsaved_changes is False
    assert controller.mw.init_manager.current_file_path.endswith("project.pmeecp")


def test_restore_fallback_checks_unsaved_changes_when_no_edit_actions(controller):
    del controller.mw.edit_actions_manager
    controller.mw.state_manager.check_unsaved_changes.return_value = False
    controller.restore({"data": "new"}, "project.pmeecp")
    controller.mw.state_manager.check_unsaved_changes.assert_called_once()
    controller.mw.state_manager.load_from_json_data.assert_not_called()


@pytest.mark.parametrize("filename", ["project.pmeecp", "project.PMEECP"])
def test_drop_hook_defers_opening_until_event_returns(
    qtbot, monkeypatch, controller, filename
):
    opener = MagicMock()
    monkeypatch.setattr(controller, "open", opener)
    assert controller.on_drop(filename) is True
    opener.assert_not_called()
    qtbot.waitUntil(lambda: opener.call_count == 1)
    opener.assert_called_once_with(filename)


def test_drop_hook_leaves_other_extensions_to_host(controller, monkeypatch):
    opener = MagicMock()
    monkeypatch.setattr(controller, "open", opener)
    for filename in ["project.pmeprj", "project.pmeenc", "molecule.xyz"]:
        assert controller.on_drop(filename) is False
    opener.assert_not_called()


def test_host_wrapper_cancel_preserves_previous_path_and_modified_flag(
    qtbot, monkeypatch, controller, tmp_path
):
    path = tmp_path / "cancelled.pmeecp"
    path.write_bytes(crypto.encrypt(b"{}", [crypto.KeyFile(b"a" * 32)]))

    def cancel(record, method=""):
        raise gui.Cancelled()

    monkeypatch.setattr(controller, "credential", cancel)
    controller.open_from_host(str(path))
    # This is what the host's CLI/import wrapper does when the callback returns.
    controller.mw.init_manager.current_file_path = str(path)
    qtbot.waitUntil(
        lambda: controller.mw.init_manager.current_file_path == "previous.pmeprj"
    )
    assert controller.mw.state_manager.has_unsaved_changes is True
    assert controller.task is None
    controller.mw.state_manager.load_from_json_data.assert_not_called()


def test_task_failure_does_not_expose_credentials(qtbot):
    def fail():
        raise ValueError("secret-password-123")

    task = gui.Task(fail)
    with qtbot.waitSignal(task.failed) as result:
        task.start()
    task.wait()
    assert "secret-password-123" not in result.args[0]
    assert task.operation is None


def test_load_public_and_passphrase_private_roundtrip(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    key = x25519.X25519PrivateKey.generate()
    path = Path(tmp_path) / "public.pem"
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert crypto.key_id(gui.load_public(path)) == crypto.key_id(key.public_key())
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"long passphrase"),
    )
    loaded = serialization.load_pem_private_key(private_pem, b"long passphrase")
    assert crypto.key_id(loaded.public_key()) == crypto.key_id(key.public_key())

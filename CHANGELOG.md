# Changelog

## 1.1.0 — 2026-12-24

- A project opened from a `.pmeecp` file was saved as a plain `.pmeprj` by
  Save, Save As and the questions about unsaved changes, with nothing but the
  file type to show it. The plugin asks first now, and Cancel is the default.
  It stops asking once a plain file has been written or the document is closed.

## 1.0.2 — 2026-12-23

- A project that this MoleditPy cannot read is refused before the open document
  is cleared. A 3D structure that could not be restored was dropped without a
  message, and the next export to the same file lost it.
- Several passwords or key files: each prompt says which method it asks for
  ("method 1 of 3"). With "Any one method", a password or key file is accepted
  whichever entry of its kind was chosen.
- YubiKey: a wrong PIV PIN is named, with the tries left, and the plugin's other
  own messages (no matching key connected, wrong slot policy) are shown instead
  of "Operation failed". A key that reports no serial number is refused when
  saving, because the file could not be opened again.
- Saving names the reason when a project is over 64 MiB or contains a value that
  cannot be stored, such as NaN in a plugin's data.
- Linux and macOS: exporting over an existing file keeps its permissions, and
  exporting to a symbolic link updates the file it points to.

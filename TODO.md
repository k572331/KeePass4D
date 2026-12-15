# Todo list / Roadmap

Goal: feature parity with KeePass 2.62 (sources: `KeePass-2.62-Source`).
Status: **done** / **partial** / **open**.

## Done

* KDBX 3.x / 4.x read, KDBX 3.1 / 4.0 / 4.1 write (version kept on save; AES, ChaCha20; AES-KDF, Argon2d, Argon2id; GZip)
* Round trip of unknown Meta/Root/Group/Entry XML elements, group tags, previous parent group, quality check, public custom data and black Meta colour
* Composite key: password + key file (XML v1/v2, raw32, hex64, any file) + Windows user account (DPAPI)
* Key file generation, change master key
* Data model: groups, entries, history, custom fields, attachments, recycle bin, custom icons, deleted objects
* Group/entry add, edit, delete, move, duplicate; context menus (entry list, group tree)
* Search (terms, phrases, exclusion, scope), password generator (character sets)
* Clipboard copy with automatic clearing

## Priority 1 - data safety and core workflow

| Feature | Status |
|---|---|
| Undo / redo of edits | done (Edit > Undo/Redo, Ctrl+Z / Ctrl+Y, 50 steps, snapshots; UI not interactively tested) |
| Auto-lock on inactivity / minimise / session lock / system idle, exit instead of lock | done (implemented, UI not interactively tested; settings covered by `SettingsTest`) |
| Configurable clipboard timeout (currently fixed) | done (Options > Security; other options tabs still open) |
| Windows user account key component (DPAPI) | done (checkbox in Open/Unlock, New database, Change master key; compatible with KeePass ProtectedUserKey.bin; UI not interactively tested) |
| Empty recycle bin, recycle bin options, create bin if missing in settings | done (Edit > Empty recycle bin, tree context menu, "Create recycle bin now" in Database settings; UI not interactively tested; logic covered by `RecycleBinTest`) |
| Entry history UI: restore / delete history items (view, restore, delete, delete all, undoable; UI not interactively tested) | done |
| Database settings dialog (name, description, cipher, KDF parameters, history limits, recycle bin) | done |
| File locking / detect external change before save, backup of previous file (change check + overwrite/save as/cancel dialog, optional .bak; no file locking; UI not interactively tested) | done |
| Recent files list, remember last database (File > Recent files, option to open last database at start; UI not interactively tested) | done |

## Priority 2 - productivity

| Feature | Status |
|---|---|
| Import / export: CSV, KeePass XML | done (File > Import/Export, HTML export, column mapping, undoable; UI not interactively tested; logic covered by `ImportExportTest`) |
| Import / export: KDB 1.x and other third-party formats | open |
| KDB (KeePass 1.x) read/write, ArcFour inner stream | open |
| TOTP / HMAC-OTP (KeePass 2.62 entry fields) | open |
| Auto-Type (global hotkey, sequences, window matching) | open |
| Field references (`{REF:...}`) and placeholders | open |
| Column selection, sorting, resizable/optional columns in the entry list | done (header menu/dialog, sort arrows, persisted in INI; reordering columns by dragging not supported; UI not interactively tested) |
| Entry templates | open |
| Tags editing, entry colours, expiry overview, quick searches (expired, soon expiring) | partial |
| Pattern-based password generator, profiles, quality estimation in dialogs | partial |
| Regex / XPath search, search in history | open |
| Drag and drop (entries, groups, files) | partial (single entry list -> group moves/Ctrl copies, group -> group, with undo; multi-select and file drops open; UI not interactively tested) |
| Multi-select and bulk edit of entries | open |
| Password quality bar in entry editor | open |

## Priority 3 - extras

| Feature | Status |
|---|---|
| Triggers, plugins | open |
| Sync / merge of databases | done (File > Merge from file... / Synchronize with file...; `KeePassLib.Merge` like PwDatabase.MergeIn with Synchronize/KeepExisting/OverwriteExisting/OverwriteIfNewer/CreateNewUuids, deleted objects, moves, history, icons, database metadata; one undo step; item reordering (ReorderObjects) not ported; no merge option in the external-change dialog; UI not interactively tested; logic covered by `MergeTest`) |
| Print / reports, password quality report, duplicate passwords | open |
| URL overrides, built-in/custom URL schemes | open |
| Options dialog (security, interface, integration), translations | open |
| Entropy-based key file creation via UI polish, key provider plugins | partial |
| Command line options, single-instance, installer | open |
| Secure desktop for master key entry | open |

## Tests

* Console tests in `Tests\`: `CryptoTest`, `KdbxTest`, `KeyTest`, `PwGenTest`, `SearchTest`, `EntropyDlgTest`, `EntryListTest`, `MergeTest`, `ImportExportTest`
* Open: automated test runner script, interactive UI tests (dialogs/context menus not tested by hand), CI

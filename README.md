# KeePass4D

KeePass4D is a Delphi port of the [KeePass](https://keepass.info/) password manager
(reference: KeePass 2.62), focused on the KDBX database format. It is an early-stage
project working towards feature parity with KeePass 2.62 (see `TODO.md`): the library
reads and writes KDBX 3/4 databases and the UI covers basic database editing.

## Current capabilities

- **Formats:** KDBX 3.x and 4.x read; KDBX 3.1 / 4.0 / 4.1 write, the loaded version is kept (AES/ChaCha20, AES-KDF/Argon2d/Argon2id, GZip optional)
- **Ciphers:** AES-256-CBC, ChaCha20 (Salsa20 and ChaCha20 inner/protected stream)
- **KDFs:** AES-KDF, Argon2d, Argon2id (VariantDictionary KDF parameters)
- **Integrity:** header hash, header HMAC and HMAC block stream (KDBX 4), hashed block stream (KDBX 3)
- **Validation:** cipher/KDF UUIDs, header bounds, wrong password detection (`EKdbxPasswordError`)
- **Data model** (`KeePassLib.Model`): groups, entries, history, custom fields, binaries,
  protected strings, custom icons, custom data, deleted objects, auto-type settings
- **XML:** Meta and Root parsing, including protected value decryption
- **Undo / redo:** Edit > Undo / Redo (Ctrl+Z / Ctrl+Y) for group/entry add, edit, delete, move, duplicate and attachment changes (50 steps; cleared when the database is closed, locked or reloaded; not interactively tested; logic covered by `UndoTest`)
- **Merge / sync:** File > Merge from file... merges another database into the open one (new/changed/moved/deleted entries and groups, history, icons; newer version wins, the older one is kept in history; one undo step; summary dialog); File > Synchronize with file... additionally saves the open database and overwrites the other file with the result (same master key required). Not ported: manual item reordering (not interactively tested; logic covered by `MergeTest`)
- **Import / export:** File > Import... / Export... : KeePass XML 2.x (unencrypted, complete), CSV (UTF-8, selectable delimiter, column mapping on import) and HTML (export only); plaintext export asks for confirmation; import is one undo step with options for a wrapper group, merging same-named groups and skipping identical entries, UUID conflicts get new UUIDs; KDB 1.x not supported (not interactively tested; logic covered by `ImportExportTest`)
- **Entry list:** configurable columns (right click on the header or "Configure columns..."), resizable, click-to-sort with arrow, layout saved in `KeePass4D.ini`; drag and drop of an entry onto a group (Ctrl = copy) and of groups onto groups, each one undo step (single selection only; not interactively tested; logic covered by `EntryListTest`)
- **Master key:** password and/or key file (XML v1/v2 with hash check, 32-byte raw, 64-char hex, any file via SHA-256) and/or Windows user account (64 random bytes protected with DPAPI for the current user, KeePass domain-separation entropy, stored in `%APPDATA%\KeePass\ProtectedUserKey.bin` like KeePass 2.x; component order password, key file, user account; the file is only created in the New database / Change master key dialogs, opening with a missing file or another Windows account shows an error; keep a backup of the file; checkboxes not interactively tested, logic covered by `UserAccountTest`)
- **Editing UI:** File > New database (Argon2d + AES, password and/or existing key file), Save / Save as, dirty tracking with prompt on close/open/new; add/edit/delete/move groups and entries (title, user name, password with show/hide, URL, notes, custom fields, expiry, icon), attachments add/remove/save as; deleting moves to the recycle bin (permanent delete inside it; Edit > Empty recycle bin... / bin context menu empties it, undoable; Database settings > "Create recycle bin now"); editing an entry creates a history entry and updates modification times like KeePass 2.62 (not interactively tested by the author of this change; model logic covered by `KdbxTest`)
- **File safety and history:** File > Recent files and optional auto-open of the last database; changes to the open file by other programs are detected while the app runs (Reload / Ignore); saving warns when the file was changed externally (Overwrite / Save as / Cancel) and can keep a `.bak` of the previous file (Tools > Options > Files); History tab can view, restore and delete old versions, all undoable (UI not interactively tested; logic covered by `FileGuardTest`, `UndoTest`, `KdbxTest`)
- **Database settings:** File > Database settings... (General: name, description, default user name, recycle bin on/off and group; Security: format KDBX 3.1/4.1, cipher AES-256/ChaCha20, compression, KDF AES-KDF/Argon2d/Argon2id with rounds/iterations/memory/parallelism and a "1 second delay" calibration; Advanced: history limits). KDBX 3.1 only supports AES-256 + AES-KDF, so choosing ChaCha20/Argon2 switches to 4.1. The New database dialog offers format, cipher and KDF too. Changes mark the database dirty and are written on the next Save (UI not interactively tested by the author of this change; logic covered by `KdbxTest` and `gen_kdbx.py --verify` via pykeepass)
- **Master key:** File > Change master key... (Ctrl+Shift+M) first asks for the current password (and key file) and verifies it against the open database, then sets a new password and/or key file (existing or generated); "Create..." generates a KeePass 2.x XML v2 key file (CSPRNG, optional mouse/text entropy, never overwrites existing files) and is also available when creating a database. The change takes effect in the file on the next Save (dialogs not interactively tested by the author of this change; logic covered by `KeyTest`)
- **Search:** Ctrl+F (Edit > Find) searches title, user name, URL, notes, custom fields, tags and optionally passwords (case-insensitive; quoted phrases, `-term` excludes), in all groups or the current group, optionally skipping the recycle bin; Esc clears the results (not interactively tested by the author of this change; logic covered by `SearchTest`)
- **Password generator:** Tools > Password generator (Ctrl+G, copies to clipboard) and a Generate button in the entry editor; length, upper/lower/digits/special/space/brackets/minus/underscore, look-alike exclusion, custom characters, at least one character per selected set, Windows CSPRNG without modulo bias, entropy estimate (dialog not interactively tested; logic covered by `PwGenTest`)
- **Context menus:** entry list (edit, duplicate, delete, move, copy user name/password, open URL, add) and group tree (add/edit/delete/move group, add entry); not interactively tested
- **UI:** open dialog (password + key file), group tree, entry list, details with masked password and copy-to-clipboard (auto-cleared after a configurable time), attachments and history lists
- **Auto-lock and options:** File > Lock workspace (Ctrl+L) and Tools > Options (Security tab): lock after N minutes of inactivity, after S seconds of system-wide idle (`GetLastInputInfo`), on minimise and on Windows session lock (`WM_WTSSESSION_CHANGE`), optionally exiting the program instead of locking, clipboard clear time (0 = never). Locking closes the database in memory (key and data wiped, clipboard cleared) and asks for the master key again. Unsaved changes: manual lock asks Save/Discard/Cancel; automatic lock saves silently to the existing file, or - for a never-saved or unsaveable database - does not lock so no data is lost; open dialogs defer the lock. Settings are stored in `KeePass4D.ini` next to the EXE if it exists, otherwise in `%APPDATA%\KeePass4D\` (UI not interactively tested; settings logic covered by `SettingsTest`)

## Known limitations / open items

- Writer keeps the loaded KDBX version: 3.x is written as 3.1 (AES-256 + AES-KDF + Salsa20 only; if ChaCha20 or Argon2 was chosen the file is upgraded to 4.1 and a hint is shown), 4.0/4.1 are kept, new databases are 4.1. Unknown Meta/Root/Group/Entry XML elements, group tags, previous parent group, quality check, public custom data and a pure black Meta colour are preserved; not preserved: unknown children of Times/AutoType and Meta custom data modification times; saving from the UI (File > Save / Save as) uses the password and key file entered at open/new, kept in memory only until the database is closed
- No ArcFour inner stream (legacy)
- No multi-select drag and drop or file drops, regex/XPath search, pattern-based generator, TOTP, auto-type, import/export or plugins (roadmap in `TODO.md`)

See `TODO.md` and `ChangeLog.md`.

## Build

Requires Delphi 13 (RAD Studio 37.0), Win64 target.

```bat
call "C:\Program Files (x86)\Embarcadero\Studio\37.0\bin\rsvars.bat"
msbuild KeePass.dproj /p:Config=Debug /p:Platform=Win64
```

### Tests

```bat
cd Tests
build.cmd CryptoTest
build.cmd KdbxTest
build.cmd PwGenTest
build.cmd SearchTest
build.cmd KeyTest
build.cmd UndoTest
build.cmd RecycleBinTestbuild.cmd EntryListTest
out\CryptoTest.exe
out\KeyTest.exe C:\Temp\kdbx
out\PwGenTest.exe
out\SearchTest.exe
python gen_kdbx.py C:\Temp\kdbx     & rem needs: pip install pykeepass pycryptodomex
out\KdbxTest.exe C:\Temp\kdbx
python gen_kdbx.py --verify C:\Temp\kdbx   & rem opens files written by KdbxTest with pykeepass
```

Status: `CryptoTest` (exit 0; compare its output with `python crypto_ref.py`) and `KdbxTest` (ALL PASSED) pass. `KdbxTest` and `KeyTest` need the directory generated by `gen_kdbx.py` (it contains `password.txt` and the key files); without it they abort.

`CryptoTest` checks the crypto primitives against reference vectors (`crypto_ref.py`);
`KdbxTest` loads generated KDBX 3/4 databases and compares them with independent dumps, then re-saves each (3 cipher/KDF/GZip variants), reloads and compares (round trip).

## Project structure

| Path | Content |
|---|---|
| `KeePass.dpr`, `MainUnit.*` | Application and main form |
| `KeePassLib\KeePassLib.pas` | `TKdbxFile`: header, key derivation, payload decryption, XML parsing |
| `KeePassLib\KeePassLib.Model.pas` | Database, group, entry data model |
| `KeePassLib\KeePassLib.Search.pas`, `KeePassLib.PwGen.pas` | Entry search, password generator |
| `KeePassLib\KeePassLib.EntryList.pas`, `KeePassLib.Move.pas` | Entry list columns/sorting, drag and drop move/copy logic |
| `Forms\EntryListUi.pas`, `Forms\ColumnsUnit.pas` | Entry list column handling (header menu, sort arrow), column dialog |
| `Forms\PwGenUnit.pas` | Generator and Find dialogs |
| `KeePassLib\KeePassLib.Crypto.pas` | Salsa20, ChaCha20, HMAC, AES-KDF |
| `KeePassLib\KeePassLib.Argon2.pas` | Argon2 and BLAKE2b |
| `KeePassLib\*Wincrypt*`, `BCrypt`, `System.Security.Cryptography.pas` | Windows crypto API wrappers |
| `Tests\` | Console tests and Python reference/generator scripts |

## License and credits

Licensed under the GNU GPL v3 or later, see `LICENSE.md`. KeePass4D is derived from and
modelled after [KeePass](https://keepass.info/) by Dominik Reichl (GPL); the behaviour and
file format follow the KeePass 2.62 sources.

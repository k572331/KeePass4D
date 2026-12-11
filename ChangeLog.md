# ChangeLog

## Unreleased

* Search (Edit > Find, Ctrl+F; Esc clears): title, user name, password (optional), URL, notes, custom fields and tags, case-insensitive, KeePass 2.62 term semantics (quoted phrases, -exclude), all groups or current group, optional recycle bin exclusion; `KeePassLib.Search`
* Password generator (Tools > Password generator, Ctrl+G; Generate button in the entry editor): length, character sets, look-alike exclusion, custom characters, one char per set, CSPRNG with rejection sampling, entropy estimate; `KeePassLib.PwGen`; tests `PwGenTest`, `SearchTest`
* UI editing: new/open/save/save as, groups and entries (add/edit/delete/move), custom fields, attachments, recycle bin, history entries on edit, dirty tracking
* KDBX 4.1 writer (TKdbxFile.SaveToFile/SaveToStream), round-trip and pykeepass verification tests

## v0.1

* Opens Kdbx files and reads meta information (Parsing of <Binaries> and <CustomData> XML tag is not implemented yet)

program UndoTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  KeePassLib.History in '..\KeePassLib\KeePassLib.History.pas',
  KeePassLib.Undo in '..\KeePassLib\KeePassLib.Undo.pas';

var
  Fails: Integer;
  Db: TPwDatabase;
  M: TUndoManager;
  Bin: TGUID;
  Root, Sub, G: TPwGroup;
  E, N: TPwEntry;
  I: Integer;

procedure Check(Cond: Boolean; const Msg: string);
begin
  if not Cond then
  begin
    Inc(Fails);
    Writeln('FAIL: ', Msg);
  end;
end;

function Prot(const S: string): TProtectedValue;
begin
  Result := TProtectedValue.FromString(S, True);
end;

begin
  Db := TPwDatabase.Create;
  M := TUndoManager.Create(5);
  try
    Root := Db.RootGroup;
    Root.Name := 'Root';
    Root.Uuid := TPwUuid.NewRandom;
    Sub := Root.AddNewGroup('Sub');
    E := Sub.AddNewEntry;
    E.Title := 'One';
    E.Password := 'pw1';
    Bin := TGUID.Empty;
    M.MarkSaved;
    Check(not M.CanUndo and not M.CanRedo, 'empty stacks');
    Check(M.IsAtSavePoint, 'initially saved');

    // edit entry
    M.Push(Db, 'Edit entry', Bin);
    E.Title := 'Changed';
    Check(not M.IsAtSavePoint, 'dirty after push');
    Check(M.CanUndo and (M.UndoCaption = 'Edit entry'), 'undo caption');
    Check(M.Undo(Db, Bin), 'undo ok');
    Check(M.IsAtSavePoint, 'saved again after undo');
    Check(Root.FindGroup(Sub.Uuid, False) <> nil, 'sub group restored (new object)');
    Sub := Root.Groups[0];
    Check(Sub.Entries.Count = 1, 'entry count after undo');
    Check(Sub.Entries[0].Title = 'One', 'title restored');
    Check(Sub.Entries[0].Password = 'pw1', 'password restored');
    Check(Sub.Entries[0].Parent = Sub, 'parent fixed');
    Check(M.CanRedo and (M.RedoCaption = 'Edit entry'), 'redo caption');
    Check(M.Redo(Db, Bin), 'redo ok');
    Check(Root.Groups[0].Entries[0].Title = 'Changed', 'title redone');
    Check(not M.IsAtSavePoint, 'dirty after redo');
    M.Undo(Db, Bin);

    // delete group + deleted objects + recycle bin GUID
    Sub := Root.Groups[0];
    M.Push(Db, 'Delete group', Bin);
    G := Root.AddNewGroup('Recycle Bin');
    Bin := TGUID.Create(G.Uuid.ToBytes);
    Db.DeleteGroup(Sub);
    Check((Root.Groups.Count = 1) and (Db.DeletedObjects.Count > 0), 'group deleted');
    Check(M.Undo(Db, Bin), 'undo delete');
    Check(IsEqualGUID(Bin, TGUID.Empty), 'recycle bin GUID restored');
    Check((Root.Groups.Count = 1) and (Root.Groups[0].Name = 'Sub'), 'group back');
    Check(Db.DeletedObjects.Count = 0, 'deleted objects restored');
    Check(Root.Groups[0].Entries.Count = 1, 'entries back');

    // move entry
    Sub := Root.Groups[0];
    G := Root.AddNewGroup('Target');
    M.Clear;
    M.Push(Db, 'Move', Bin);
    G.MoveEntryHere(Sub.Entries[0]);
    Check((Sub.Entries.Count = 0) and (G.Entries.Count = 1), 'moved');
    M.Undo(Db, Bin);
    Check(Root.Groups[0].Entries.Count = 1, 'move undone');
    Check(Root.Groups[1].Entries.Count = 0, 'target empty again');

    // attachment + history preserved
    E := Root.Groups[0].Entries[0];
    E.CreateBackup(10, -1);
    M.Push(Db, 'Add attachment', Bin);
    E.SetBinary('a.txt', Prot('data'));
    M.Undo(Db, Bin);
    E := Root.Groups[0].Entries[0];
    Check(E.Binaries.Count = 0, 'attachment removed by undo');
    Check(E.History.Count = 1, 'history preserved');
    M.Redo(Db, Bin);
    Check(Root.Groups[0].Entries[0].Binaries.Count = 1, 'attachment redone');

    // history restore / delete are undoable
    E := Root.Groups[0].Entries[0];
    E.History.Clear;
    E.Title := 'v1';
    E.CreateBackup(10, -1);
    E.Title := 'v2';
    M.Clear;
    M.Push(Db, 'Restore history entry', Bin);
    Check(RestoreHistoryItem(E, 0, 10, -1), 'restore');
    Check((E.Title = 'v1') and (E.History.Count = 2), 'restored, current kept in history');
    Check(M.Undo(Db, Bin), 'undo restore');
    E := Root.Groups[0].Entries[0];
    Check((E.Title = 'v2') and (E.History.Count = 1), 'undo restore reverts content and history');
    Check(M.Redo(Db, Bin), 'redo restore');
    E := Root.Groups[0].Entries[0];
    Check((E.Title = 'v1') and (E.History.Count = 2), 'redo restore');
    M.Push(Db, 'Delete all history entries', Bin);
    DeleteAllHistory(E);
    Check(E.History.Count = 0, 'history deleted');
    M.Undo(Db, Bin);
    Check(Root.Groups[0].Entries[0].History.Count = 2, 'undo delete all history');
    M.Push(Db, 'Delete history entry', Bin);
    DeleteHistoryItem(Root.Groups[0].Entries[0], 0);
    Check(Root.Groups[0].Entries[0].History.Count = 1, 'history item deleted');
    M.Undo(Db, Bin);
    Check(Root.Groups[0].Entries[0].History.Count = 2, 'undo delete history item');
    M.Clear;
    E := Root.Groups[0].Entries[0];
    E.Title := 'One';
    E.History.Clear;
    E.CreateBackup(10, -1);
    M.Push(Db, 'Add attachment', Bin);
    E.SetBinary('a.txt', Prot('data'));

    // new push clears redo
    M.Undo(Db, Bin);
    Check(M.CanRedo, 'redo available');
    M.Push(Db, 'Duplicate', Bin);
    N := Root.Groups[0].AddNewEntry;
    Check(not M.CanRedo, 'redo cleared by new push');

    // discard
    M.Clear;
    M.MarkSaved;
    M.Push(Db, 'Add entry', Bin);
    M.Discard;
    Check(not M.CanUndo and M.IsAtSavePoint, 'discard restores saved flag');

    // depth limit
    M.Clear;
    for I := 1 to 8 do
      M.Push(Db, 'Step ' + I.ToString, Bin);
    I := 0;
    while M.Undo(Db, Bin) do Inc(I);
    Check(I = 5, 'max depth 5, got ' + I.ToString);

    // clear
    M.Clear;
    Check(not M.CanUndo and not M.CanRedo and M.IsAtSavePoint, 'clear');

    // save point in the middle of history
    M.Push(Db, 'A', Bin);
    M.MarkSaved;
    M.Push(Db, 'B', Bin);
    Check(not M.IsAtSavePoint, 'dirty after B');
    M.Undo(Db, Bin);
    Check(M.IsAtSavePoint, 'saved after undoing B');
    M.Undo(Db, Bin);
    Check(not M.IsAtSavePoint, 'dirty after undoing A');
    M.Redo(Db, Bin);
    Check(M.IsAtSavePoint, 'saved after redoing A');
  finally
    M.Free;
    Db.Free;
  end;
  if Fails = 0 then Writeln('UndoTest: all passed')
  else begin Writeln('UndoTest: ', Fails, ' failed'); Halt(1); end;
end.

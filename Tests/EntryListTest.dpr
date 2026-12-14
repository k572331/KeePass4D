program EntryListTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  KeePassLib.Undo in '..\KeePassLib\KeePassLib.Undo.pas',
  KeePassLib.EntryList in '..\KeePassLib\KeePassLib.EntryList.pas',
  KeePassLib.Move in '..\KeePassLib\KeePassLib.Move.pas';

var
  Fails: Integer;

procedure Check(Cond: Boolean; const Msg: string);
begin
  if not Cond then
  begin
    Inc(Fails);
    Writeln('FAIL: ', Msg);
  end;
end;

function Add(G: TPwGroup; const T: string): TPwEntry;
begin
  Result := G.AddNewEntry;
  Result.Title := T;
end;

function Titles(L: TList<TPwEntry>): string;
var
  E: TPwEntry;
begin
  Result := '';
  for E in L do Result := Result + E.Title + ',';
end;

var
  Db: TPwDatabase;
  Root, A, B, C: TPwGroup;
  E1, E2, E3: TPwEntry;
  L: TList<TPwEntry>;
  Cfg, Cfg2: TColumnConfig;
  M: TUndoManager;
  Bin: TGUID;
begin
  Fails := 0;
  Db := TPwDatabase.Create;
  L := TList<TPwEntry>.Create;
  M := TUndoManager.Create;
  try
    Root := Db.RootGroup;
    Root.Name := 'Root';
    A := Root.AddNewGroup('A');
    B := Root.AddNewGroup('B');
    C := A.AddNewGroup('C');

    { natural text compare }
    Check(CompareNatural('a2', 'a10') < 0, 'natural 2<10');
    Check(CompareNatural('abc', 'ABC') = 0, 'case-insensitive');
    Check(CompareNatural('a', 'ab') < 0, 'prefix shorter first');
    Check(CompareNatural('x007', 'x7') = 0, 'leading zeros');

    { sorting }
    E1 := Add(A, 'item10');
    E2 := Add(A, 'Item2');
    E3 := Add(A, 'item2');
    E1.Times.LastModificationTime := 40000.5;
    E2.Times.LastModificationTime := 50000;
    E3.Times.LastModificationTime := 9000;
    E1.Times.Expires := False;
    E2.Times.Expires := True;
    E2.Times.ExpiryTime := 60000;
    E3.Times.Expires := True;
    E3.Times.ExpiryTime := 20000;
    L.AddRange([E1, E2, E3]);
    SortEntries(L, ecTitle, True);
    Check(Titles(L) = 'Item2,item2,item10,', 'sort title asc stable: ' + Titles(L));
    SortEntries(L, ecTitle, False);
    Check(Titles(L) = 'item10,Item2,item2,', 'sort title desc stable: ' + Titles(L));
    SortEntries(L, ecLastModTime, True);
    Check(L[0] = E3, 'date asc first');
    Check(L[2] = E2, 'date asc last (numeric, not text)');
    SortEntries(L, ecExpiryTime, True);
    Check((L[0] = E3) and (L[1] = E2) and (L[2] = E1), 'never-expiring sorts last');
    E1.SetBinary('f', TProtectedValue.FromString('x', False));
    SortEntries(L, ecAttachments, False);
    Check(L[0] = E1, 'attachments count desc');
    Check(ColumnText(E1, ecPassword) = '********', 'password masked');
    Check(ColumnText(E1, ecAttachments) = '1', 'attachment count text');
    Check(ColumnText(E1, ecGroup) = 'Root > A', 'group path: ' + ColumnText(E1, ecGroup));

    { column config }
    Cfg := TColumnConfig.Default;
    Check(Cfg.IsVisible(ecTitle) and not Cfg.IsVisible(ecUuid), 'default visibility');
    Cfg.SetVisible(ecUuid, True);
    Cfg.SetVisible(ecTitle, False);
    Cfg.SetWidth(ecUrl, 333);
    Cfg.SetWidth(ecNotes, 1);
    Cfg.ToggleSort(ecLastModTime);
    Cfg.ToggleSort(ecLastModTime);
    Cfg2 := TColumnConfig.FromString(Cfg.ToString);
    Check(Cfg2.IsVisible(ecUuid) and not Cfg2.IsVisible(ecTitle), 'roundtrip visibility');
    Check(Cfg2.Items[Cfg2.IndexOf(ecUrl)].Width = 333, 'roundtrip width');
    Check(Cfg2.Items[Cfg2.IndexOf(ecNotes)].Width = MinColumnWidth, 'width clamped');
    Check(Cfg2.HasSort and (Cfg2.SortCol = ecLastModTime) and not Cfg2.SortAsc, 'roundtrip sort desc');
    Cfg2.ToggleSort(ecTitle);
    Check((Cfg2.SortCol = ecTitle) and Cfg2.SortAsc, 'new sort column ascending');
    Cfg2 := TColumnConfig.FromString('garbage,Title:0:50,Title:1:60,Bogus:1:5');
    Check(Cfg2.IsVisible(ecTitle) and (Cfg2.VisibleCount = 1), 'bad input: title forced visible');
    Check(Length(Cfg2.Items) = Ord(High(TEntryColumn)) + 1, 'missing columns appended');
    Cfg2 := TColumnConfig.FromString('');
    Check(Cfg2.VisibleCount = 5, 'empty string gives defaults');
    Cfg2 := TColumnConfig.Default;
    Cfg2.SetVisible(ecUserName, False);
    Cfg2.SetVisible(ecPassword, False);
    Cfg2.SetVisible(ecUrl, False);
    Cfg2.SetVisible(ecNotes, False);
    Cfg2.SetVisible(ecTitle, False);
    Check(Cfg2.VisibleCount = 1, 'last visible column cannot be hidden');

    { move / copy with undo }
    L.Clear;
    L.AddRange([E1, E2]);
    Check(not CanMoveEntryTo(E1, A), 'no move into own group');
    Check(CanMoveEntryTo(E1, B), 'move to other group');
    Bin := TGUID.Empty;
    M.Push(Db, 'Move entries', Bin);
    Check(MoveEntriesTo(B, L) = 2, 'moved 2');
    Check((B.Entries.Count = 2) and (A.Entries.Count = 1), 'counts after move');
    Check(E1.Parent = B, 'parent updated');
    Check(M.Undo(Db, Bin), 'undo move');
    A := Db.RootGroup.FindGroup(A.Uuid);
    B := Db.RootGroup.FindGroup(B.Uuid);
    Check((A.Entries.Count = 3) and (B.Entries.Count = 0), 'undo restores groups');

    L.Clear;
    L.Add(A.Entries[0]);
    Check(CopyEntriesTo(B, L) = 1, 'copied 1');
    Check((B.Entries.Count = 1) and (A.Entries.Count = 3), 'copy keeps original');
    Check(not B.Entries[0].Uuid.Equals(A.Entries[0].Uuid), 'copy has new UUID');
    Check(B.Entries[0].Title = A.Entries[0].Title, 'copy keeps content');

    C := A.Groups[0];
    Check(not CanMoveGroupTo(A, A), 'group onto itself');
    Check(not CanMoveGroupTo(A, C), 'group into own child');
    Check(not CanMoveGroupTo(Root, B), 'root not movable');
    Check(not CanMoveGroupTo(C, A), 'group into current parent');
    Check(CanMoveGroupTo(C, B), 'group to sibling');
    Check(MoveGroupTo(B, C) and (C.Parent = B), 'group moved');
    Check(not MoveGroupTo(C, B), 'cycle refused after move');
  finally
    M.Free;
    L.Free;
    Db.Free;
  end;
  if Fails = 0 then Writeln('EntryListTest: OK') else Writeln('EntryListTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

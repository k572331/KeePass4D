program MergeTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections, System.Classes, System.DateUtils, Winapi.ActiveX,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Keys in '..\KeePassLib\KeePassLib.Keys.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  System.Security.Cryptography in '..\KeePassLib\System.Security.Cryptography.pas',
  KeePassLib.BCrypt in '..\KeePassLib\KeePassLib.BCrypt.pas',
  KeePassLib.History in '..\KeePassLib\KeePassLib.History.pas',
  KeePassLib.Undo in '..\KeePassLib\KeePassLib.Undo.pas',
  KeePassLib in '..\KeePassLib\KeePassLib.pas',
  KeePassLib.Merge in '..\KeePassLib\KeePassLib.Merge.pas';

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

function T(Secs: Integer): TDateTime;
begin
  Result := EncodeDateTime(2025, 1, 1, 0, 0, 0, 0) + Secs / 86400;
end;

function U(N: Integer): TPwUuid;
begin
  Result := TPwUuid.FromHex(IntToHex(N, 32));
end;

function MkGroup(Parent: TPwGroup; N: Integer; const Name: string): TPwGroup;
begin
  Result := Parent.AddGroup(Name);
  Result.Uuid := U(N);
  Result.Times := NewPwTimes;
  Result.Times.CreationTime := T(0);
  Result.Times.LastModificationTime := T(0);
  Result.Times.LocationChanged := T(0);
end;

function MkEntry(Parent: TPwGroup; N: Integer; const Title: string; Mod_: Integer): TPwEntry;
begin
  Result := Parent.AddEntry;
  Result.Uuid := U(N);
  Result.Times := NewPwTimes;
  Result.Times.CreationTime := T(0);
  Result.Times.LastModificationTime := T(Mod_);
  Result.Times.LastAccessTime := T(Mod_);
  Result.Times.LocationChanged := T(0);
  Result.Title := Title;
  Result.Password := 'pw-' + Title;
end;

// Root(1): G1(2){E1(10)}, G2(3){E2(11)}
function MakeBase: TPwDatabase;
begin
  Result := TPwDatabase.Create;
  Result.RootGroup.Uuid := U(1);
  Result.RootGroup.Name := 'Root';
  Result.RootGroup.Times := NewPwTimes;
  MkEntry(MkGroup(Result.RootGroup, 2, 'G1'), 10, 'E1', 100);
  MkEntry(MkGroup(Result.RootGroup, 3, 'G2'), 11, 'E2', 100);
end;

function Ent(Db: TPwDatabase; N: Integer): TPwEntry;
begin
  Result := Db.RootGroup.FindEntry(U(N));
end;

procedure TestNewItems;
var
  A, B: TPwDatabase;
  S: TMergeStats;
  G: TPwGroup;
begin
  A := MakeBase;
  B := MakeBase;
  try
    G := MkGroup(B.RootGroup.FindGroup(U(2)), 4, 'Sub');
    MkEntry(G, 12, 'New', 200);
    MkEntry(B.RootGroup.FindGroup(U(3)), 13, 'New2', 200);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(S.GroupsAdded = 1, 'new: group added');
    Check(S.EntriesAdded = 2, 'new: entries added');
    Check(Ent(A, 12) <> nil, 'new: entry exists');
    Check((Ent(A, 12) <> nil) and (TPwGroup(Ent(A, 12).Parent).Uuid.Equals(U(4))), 'new: entry in new group');
    Check((A.RootGroup.FindGroup(U(4)) <> nil) and (A.RootGroup.FindGroup(U(4)).Parent.Uuid.Equals(U(2))), 'new: group parent');
    Check(Ent(A, 12).Password = 'pw-New', 'new: password copied');
    Check(B.RootGroup.EntryCount = 4, 'new: source untouched');
    S := MergeDatabases(A, B, mmSynchronize);
    Check(not S.Changed, 'new: second merge changes nothing');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestChanged;
var
  A, B: TPwDatabase;
  S: TMergeStats;
begin
  // source newer
  A := MakeBase;
  B := MakeBase;
  try
    Ent(B, 10).Title := 'E1 new';
    Ent(B, 10).Times.LastModificationTime := T(300);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 10).Title = 'E1 new', 'newer: title taken');
    Check(S.EntriesUpdated = 1, 'newer: updated count');
    Check(Ent(A, 10).History.Count = 1, 'newer: backup of old state');
    Check((Ent(A, 10).History.Count = 1) and (Ent(A, 10).History[0].Title = 'E1'), 'newer: backup has old title');
    Check(Ent(A, 10).Times.LastModificationTime = T(300), 'newer: mod time');
  finally
    A.Free;
    B.Free;
  end;
  // source older
  A := MakeBase;
  B := MakeBase;
  try
    Ent(A, 10).Title := 'E1 local';
    Ent(A, 10).Times.LastModificationTime := T(300);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 10).Title = 'E1 local', 'older: local kept');
    Check(S.EntriesUpdated = 0, 'older: nothing updated');
    Check((Ent(A, 10).History.Count = 1) and (Ent(A, 10).History[0].Title = 'E1'), 'older: source state kept in history');
  finally
    A.Free;
    B.Free;
  end;
  // both sides changed -> both versions survive in the history, newest wins; converges
  A := MakeBase;
  B := MakeBase;
  try
    Ent(A, 10).Title := 'A';
    Ent(A, 10).Times.LastModificationTime := T(200);
    Ent(B, 10).Title := 'B';
    Ent(B, 10).Times.LastModificationTime := T(250);
    MergeDatabases(A, B, mmSynchronize);
    MergeDatabases(B, A, mmSynchronize);
    Check((Ent(A, 10).Title = 'B') and (Ent(B, 10).Title = 'B'), 'both: newest wins on both sides');
    Check(Ent(A, 10).History.Count = Ent(B, 10).History.Count, 'both: same history length');
    Check(Ent(A, 10).History.Count = 1, 'both: losing version kept in history');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestMethods;
var
  A, B: TPwDatabase;
begin
  A := MakeBase;
  B := MakeBase;
  try
    Ent(B, 10).Title := 'S';
    Ent(B, 10).Times.LastModificationTime := T(300);
    MkEntry(B.RootGroup, 14, 'Only source', 100);
    MergeDatabases(A, B, mmKeepExisting);
    Check(Ent(A, 10).Title = 'E1', 'keep: existing kept');
    Check(Ent(A, 14) <> nil, 'keep: new entries still added');
  finally
    A.Free;
    B.Free;
  end;
  A := MakeBase;
  B := MakeBase;
  try
    Ent(A, 10).Title := 'L';
    Ent(A, 10).Times.LastModificationTime := T(300);
    Ent(B, 10).Title := 'S';
    Ent(B, 10).Times.LastModificationTime := T(200);
    MergeDatabases(A, B, mmOverwriteIfNewer);
    Check(Ent(A, 10).Title = 'L', 'ifnewer: older source ignored');
    MergeDatabases(A, B, mmOverwriteExisting);
    Check(Ent(A, 10).Title = 'S', 'overwrite: source wins');
  finally
    A.Free;
    B.Free;
  end;
  A := MakeBase;
  B := MakeBase;
  try
    MergeDatabases(A, B, mmCreateNewUuids);
    Check(A.RootGroup.EntryCount = 4, 'newuuid: entries duplicated');
    Check(Ent(A, 10) <> nil, 'newuuid: original kept');
    Check(A.RootGroup.FindGroup(U(1), True) = A.RootGroup, 'newuuid: root unchanged');
    Check(A.RootGroup.GroupCount = 5, 'newuuid: groups duplicated (incl. source root)');
    Check(B.RootGroup.FindGroup(U(2)) <> nil, 'newuuid: source untouched');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestDeletions;
var
  A, B: TPwDatabase;
  D: TPwDeletedObject;
  S: TMergeStats;
begin
  // deleted in source after the last local change -> deleted locally
  A := MakeBase;
  B := MakeBase;
  try
    B.RootGroup.FindGroup(U(2)).Entries.Clear;
    D.Uuid := U(10);
    D.DeletionTime := T(500);
    B.DeletedObjects.Add(D);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 10) = nil, 'del: entry deleted');
    Check(S.EntriesDeleted = 1, 'del: count');
    Check(A.DeletedObjects.Count = 1, 'del: record kept');
  finally
    A.Free;
    B.Free;
  end;
  // entry modified after the deletion -> survives, no deletion record
  A := MakeBase;
  B := MakeBase;
  try
    Ent(A, 10).Times.LastModificationTime := T(900);
    B.RootGroup.FindGroup(U(2)).Entries.Clear;
    D.Uuid := U(10);
    D.DeletionTime := T(500);
    B.DeletedObjects.Add(D);
    MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 10) <> nil, 'del: newer local entry survives');
    Check(A.DeletedObjects.Count = 0, 'del: obsolete record dropped');
  finally
    A.Free;
    B.Free;
  end;
  // deleted locally -> not resurrected from the older source
  A := MakeBase;
  B := MakeBase;
  try
    A.DeleteEntry(Ent(A, 11));
    A.DeletedObjects[0] := TPwDeletedObject(A.DeletedObjects[0]);
    D := A.DeletedObjects[0];
    D.DeletionTime := T(500);
    A.DeletedObjects[0] := D;
    MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 11) = nil, 'del: local deletion wins over older source copy');
  finally
    A.Free;
    B.Free;
  end;
  // empty group deleted, non-empty group kept
  A := MakeBase;
  B := MakeBase;
  try
    B.RootGroup.Groups.Delete(0);
    D.Uuid := U(2);
    D.DeletionTime := T(500);
    B.DeletedObjects.Add(D);
    MergeDatabases(A, B, mmSynchronize);
    Check(A.RootGroup.FindGroup(U(2)) <> nil, 'del: non-empty group is not deleted');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestMoves;
var
  A, B: TPwDatabase;
  S: TMergeStats;
begin
  A := MakeBase;
  B := MakeBase;
  try
    B.RootGroup.FindGroup(U(3)).MoveEntryHere(Ent(B, 10));
    Ent(B, 10).Times.LocationChanged := T(400);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(TPwGroup(Ent(A, 10).Parent).Uuid.Equals(U(3)), 'move: entry moved');
    Check(S.EntriesMoved = 1, 'move: count');
    Check(Ent(A, 10).Times.LocationChanged = T(400), 'move: location time merged');
    Check(Ent(A, 10).PreviousParentGroup.Equals(U(2)), 'move: previous parent');
    Check(A.RootGroup.FindGroup(U(2)).Entries.Count = 0, 'move: removed from old group');
  finally
    A.Free;
    B.Free;
  end;
  // local move newer than source -> stays
  A := MakeBase;
  B := MakeBase;
  try
    A.RootGroup.FindGroup(U(3)).MoveEntryHere(Ent(A, 10));
    Ent(A, 10).Times.LocationChanged := T(600);
    B.RootGroup.MoveEntryHere(Ent(B, 10));
    Ent(B, 10).Times.LocationChanged := T(400);
    MergeDatabases(A, B, mmSynchronize);
    Check(TPwGroup(Ent(A, 10).Parent).Uuid.Equals(U(3)), 'move: newer local move kept');
    Check(Ent(A, 10).Times.LocationChanged = T(600), 'move: local location time kept');
  finally
    A.Free;
    B.Free;
  end;
  // group move without cycles
  A := MakeBase;
  B := MakeBase;
  try
    B.RootGroup.FindGroup(U(3)).MoveGroupHere(B.RootGroup.FindGroup(U(2)));
    B.RootGroup.FindGroup(U(2)).Times.LocationChanged := T(400);
    S := MergeDatabases(A, B, mmSynchronize);
    Check(S.GroupsMoved = 1, 'gmove: count');
    Check(A.RootGroup.FindGroup(U(2)).Parent.Uuid.Equals(U(3)), 'gmove: group moved');
    Check(A.RootGroup.FindEntry(U(10)) <> nil, 'gmove: entries kept');
  finally
    A.Free;
    B.Free;
  end;
  // crossing moves (A: G2 into G1, B: G1 into G2) must not create a cycle
  A := MakeBase;
  B := MakeBase;
  try
    A.RootGroup.FindGroup(U(2)).MoveGroupHere(A.RootGroup.FindGroup(U(3)));
    A.RootGroup.FindGroup(U(3)).Times.LocationChanged := T(300);
    B.RootGroup.FindGroup(U(3)).MoveGroupHere(B.RootGroup.FindGroup(U(2)));
    B.RootGroup.FindGroup(U(2)).Times.LocationChanged := T(400);
    MergeDatabases(A, B, mmSynchronize);
    Check(A.RootGroup.GroupCount = 2, 'gmove: no group lost');
    Check(A.RootGroup.EntryCount = 2, 'gmove: no entry lost');
    Check(not A.RootGroup.FindGroup(U(3)).IsDescendantOf(A.RootGroup.FindGroup(U(2))) or
      not A.RootGroup.FindGroup(U(2)).IsDescendantOf(A.RootGroup.FindGroup(U(3))), 'gmove: no cycle');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestHistoryAndBinaries;
var
  A, B: TPwDatabase;
  H: TPwEntry;
  Bin: TProtectedBinary;
begin
  A := MakeBase;
  B := MakeBase;
  try
    H := Ent(A, 10).CloneDeep(False);
    H.Times.LastModificationTime := T(50);
    Ent(A, 10).History.Add(H);
    H := Ent(B, 10).CloneDeep(False);
    H.Times.LastModificationTime := T(60);
    Ent(B, 10).History.Add(H);
    H := Ent(B, 10).CloneDeep(False);
    H.Times.LastModificationTime := T(50);
    Ent(B, 10).History.Add(H);
    MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 10).History.Count = 2, 'hist: union without duplicates');
    Check((Ent(A, 10).History.Count = 2) and
      (Ent(A, 10).History[0].Times.LastModificationTime < Ent(A, 10).History[1].Times.LastModificationTime),
      'hist: sorted by time');
    Check(Ent(B, 10).History.Count = 2, 'hist: source history untouched');
  finally
    A.Free;
    B.Free;
  end;
  // attachments and new-entry history
  A := MakeBase;
  B := MakeBase;
  try
    MkEntry(B.RootGroup, 20, 'Att', 200).SetBinary('a.bin', TProtectedBinary.Create(TBytes.Create(1, 2, 3), False));
    Ent(B, 20).History.Add(Ent(B, 20).CloneDeep(False));
    Ent(B, 20).History[0].Times.LastModificationTime := T(150);
    Ent(B, 10).SetBinary('x.bin', TProtectedBinary.Create(TBytes.Create(9), False));
    Ent(B, 10).Times.LastModificationTime := T(300);
    MergeDatabases(A, B, mmSynchronize);
    Check(Ent(A, 20).FindBinary('a.bin', Bin) and (Bin.Length = 3), 'att: attachment of new entry');
    Check(Ent(A, 20).History.Count = 1, 'att: history of new entry copied');
    Check(Ent(A, 10).FindBinary('x.bin', Bin), 'att: attachment of updated entry');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestIcons;
var
  A, B: TPwDatabase;
  Ic: TPwCustomIcon;
  D: TPwDeletedObject;
begin
  A := MakeBase;
  B := MakeBase;
  try
    Ic.Uuid := U(100);
    Ic.Data := TBytes.Create(1, 2);
    Ic.Name := 'i';
    Ic.LastModificationTime := T(10);
    B.CustomIcons.Add(Ic);
    Ent(B, 10).CustomIconUuid := U(100);
    Ent(B, 10).Times.LastModificationTime := T(300);
    MergeDatabases(A, B, mmSynchronize);
    Check(A.CustomIcons.Count = 1, 'icon: added');
    Check(Ent(A, 10).CustomIconUuid.Equals(U(100)), 'icon: reference kept');
    // deleted in source
    B.CustomIcons.Clear;
    D.Uuid := U(100);
    D.DeletionTime := T(500);
    B.DeletedObjects.Add(D);
    MergeDatabases(A, B, mmSynchronize);
    Check(A.CustomIcons.Count = 0, 'icon: deleted');
    Check(Ent(A, 10).CustomIconUuid.IsEmpty, 'icon: dangling reference cleared');
  finally
    A.Free;
    B.Free;
  end;
end;

procedure TestKdbx;
var
  A, B: TKdbxFile;
  S: TMergeStats;
begin
  A := TKdbxFile.Create;
  B := TKdbxFile.Create;
  try
    A.NewDatabase('A');
    B.NewDatabase('B');
    MkEntry(B.Database.RootGroup, 30, 'Other', 100);
    S := MergeKdbx(A, B, mmSynchronize);
    Check(S.EntriesAdded = 1, 'kdbx: entry added');
    Check(S.Summary <> '', 'kdbx: summary');
  finally
    A.Free;
    B.Free;
  end;
end;

function HasTitle(G: TPwGroup; const Title: string): Boolean;
var
  E: TPwEntry;
  S: TPwGroup;
begin
  for E in G.Entries do
    if E.Title = Title then Exit(True);
  for S in G.Groups do
    if HasTitle(S, Title) then Exit(True);
  Result := False;
end;

procedure TestFiles;
var
  A, B, A2, B2: TKdbxFile;
  Dir, FA, FB: string;
  S: TMergeStats;
  Del: TPwDeletedObject;
  I: Integer;

  procedure Fill(K: TKdbxFile; const Prefix: string);
  var
    G: TPwGroup;
  begin
    K.NewDatabase(Prefix);
    K.Database.RootGroup.Uuid := TPwUuid.NewRandom;
    K.Database.RootGroup.AddNewEntry.Title := Prefix + '-root';
    G := K.Database.RootGroup.AddNewGroup(Prefix + '-grp');
    G.AddNewEntry.Title := Prefix + '-sub';
  end;

begin
  Dir := IncludeTrailingPathDelimiter(GetEnvironmentVariable('TEMP'));
  FA := Dir + 'mergetest_a.kdbx';
  FB := Dir + 'mergetest_b.kdbx';
  A := TKdbxFile.Create;
  B := TKdbxFile.Create;
  A2 := TKdbxFile.Create;
  B2 := TKdbxFile.Create;
  try
    // independent databases (different root UUIDs), merged after a file round trip
    Fill(A, 'A');
    Fill(B, 'B');
    A.SaveToFile('pw', FA, '');
    B.SaveToFile('pw', FB, '');
    A2.LoadFromFile('pw', FA, True, '');
    B2.LoadFromFile('pw', FB, True, '');
    S := MergeKdbx(A2, B2, mmSynchronize);
    Check(A2.Database.RootGroup.EntryCount = 4, 'files: independent DBs: all 4 entries present, got ' +
      IntToStr(A2.Database.RootGroup.EntryCount));
    Check(HasTitle(A2.Database.RootGroup, 'A-root'), 'files: own entry kept');
    Check(HasTitle(A2.Database.RootGroup, 'B-sub'), 'files: foreign subgroup entry added');
    Check(B2.Database.RootGroup.EntryCount = 2, 'files: source untouched');
    Check(S.Changed, 'files: changed');
    A2.SaveToFile('pw', FA, '');
    A2.LoadFromFile('pw', FA, True, '');
    Check(A2.Database.RootGroup.EntryCount = 4, 'files: merged result survives save/load');
    // copy of a database plus independent changes on both sides
    B2.LoadFromFile('pw', FB, True, '');
    B2.SaveToFile('pw', FA, '');
    A2.LoadFromFile('pw', FA, True, '');
    A2.Database.RootGroup.AddNewEntry.Title := 'only-A';
    B2.Database.RootGroup.AddNewEntry.Title := 'only-B';
    S := MergeKdbx(A2, B2, mmSynchronize);
    Check(A2.Database.RootGroup.EntryCount = 4, 'files: copy: both additions present, got ' +
      IntToStr(A2.Database.RootGroup.EntryCount));
    // items without UUID must not be treated as one and the same object
    B2.Database.RootGroup.AddEntry.Title := 'nouuid-B';
    A2.Database.RootGroup.AddEntry.Title := 'nouuid-A';
    MergeKdbx(A2, B2, mmSynchronize);
    Check(HasTitle(A2.Database.RootGroup, 'nouuid-A') and HasTitle(A2.Database.RootGroup, 'nouuid-B'),
      'files: entries without UUID are kept apart');
    // deletion records of an unrelated database must not delete anything
    S := Default(TMergeStats);
    Del.Uuid := TPwUuid.NewRandom;
    Del.DeletionTime := Now + 1;
    B2.Database.DeletedObjects.Add(Del);
    I := A2.Database.RootGroup.EntryCount;
    S := MergeKdbx(A2, B2, mmSynchronize);
    Check((S.EntriesDeleted = 0) and (S.GroupsDeleted = 0) and (A2.Database.RootGroup.EntryCount = I),
      'files: unrelated deletion records delete nothing');
  finally
    A.Free;
    B.Free;
    A2.Free;
    B2.Free;
    DeleteFile(FA);
    DeleteFile(FB);
  end;
end;

procedure TestCopyScenario;
var
  Base, A, B: TKdbxFile;
  Dir, FA, FB: string;
  G1, G2: TPwGroup;
  E: TPwEntry;
  S: TMergeStats;
  Missing: string;

  function Chk(K: TKdbxFile; const Title: string): Boolean;
  begin
    Result := HasTitle(K.Database.RootGroup, Title);
    if not Result then Missing := Missing + Title + ' ';
  end;

begin
  Dir := IncludeTrailingPathDelimiter(GetEnvironmentVariable('TEMP'));
  FA := Dir + 'mergetest_c.kdbx';
  FB := Dir + 'mergetest_d.kdbx';
  Base := TKdbxFile.Create;
  A := TKdbxFile.Create;
  B := TKdbxFile.Create;
  try
    Base.NewDatabase('Base');
    G1 := Base.Database.RootGroup.AddNewGroup('G1');
    G2 := Base.Database.RootGroup.AddNewGroup('G2');
    G1.AddNewEntry.Title := 'e1';
    G1.AddNewEntry.Title := 'e2';
    G2.AddNewEntry.Title := 'e3';
    Base.Database.RootGroup.AddNewEntry.Title := 'e0';
    Base.SaveToFile('pw', FA, '');
    Base.SaveToFile('pw', FB, '');
    A.LoadFromFile('pw', FA, True, '');
    B.LoadFromFile('pw', FB, True, '');
    Sleep(1100);
    A.Database.RootGroup.FindGroup(G1.Uuid).AddNewEntry.Title := 'a1';
    for E in A.Database.RootGroup.FindGroup(G1.Uuid).Entries do
      if E.Title = 'e2' then
      begin
        E.Title := 'e2-A';
        E.Touch(True);
      end;
    B.Database.RootGroup.FindGroup(G2.Uuid).AddNewEntry.Title := 'b1';
    B.DeleteEntry(B.Database.RootGroup.FindGroup(G1.Uuid).Entries[0]);
    S := MergeKdbx(A, B, mmSynchronize);
    Missing := '';
    Chk(A, 'a1'); Chk(A, 'b1'); Chk(A, 'e2-A'); Chk(A, 'e3'); Chk(A, 'e0'); Chk(A, 'e1');
    Check(Missing = '', 'copy scenario: missing after merge: ' + Missing + '/ ' + S.Summary);
  finally
    Base.Free;
    A.Free;
    B.Free;
    DeleteFile(FA);
    DeleteFile(FB);
  end;
end;

procedure TestRandom;
var
  Iter, Step, N, Clock: Integer;
  A, B: TPwDatabase;
  Gs: TList<TPwGroup>;
  Ids: TList<Integer>;
  Side: TPwDatabase;
  Nxt: Integer;

  procedure Collect(G: TPwGroup);
  var
    S: TPwGroup;
  begin
    Gs.Add(G);
    for S in G.Groups do
      Collect(S);
  end;

  procedure Op(Db: TPwDatabase);
  var
    G, Dst: TPwGroup;
    E: TPwEntry;
    All: TList<TPwEntry>;
    Kind: Integer;
  begin
    Gs.Clear;
    Collect(Db.RootGroup);
    G := Gs[Random(Gs.Count)];
    Kind := Random(4);
    Inc(Clock);
    case Kind of
      0:
        begin
          Inc(Nxt);
          MkEntry(G, Nxt, 'N' + IntToStr(Nxt), Clock);
          Ids.Add(Nxt);
        end;
      1:
        begin
          Inc(Nxt);
          Dst := MkGroup(G, Nxt, 'GN' + IntToStr(Nxt));
          Dst.Times.LastModificationTime := T(Clock);
          Dst.Times.LocationChanged := T(Clock);
        end;
      2, 3:
        begin
          All := TList<TPwEntry>.Create;
          try
            for Dst in Gs do
              All.AddRange(Dst.Entries);
            if All.Count = 0 then Exit;
            E := All[Random(All.Count)];
            if Kind = 2 then
            begin
              E.Title := E.Title + 'x';
              E.Times.LastModificationTime := T(Clock);
            end
            else
            begin
              Dst := Gs[Random(Gs.Count)];
              if Dst <> E.Parent then
              begin
                Dst.MoveEntryHere(E);
                E.Times.LocationChanged := T(Clock);
              end;
            end;
          finally
            All.Free;
          end;
        end;
    end;
  end;

  function Count(Db: TPwDatabase; Id: Integer): Boolean;
  begin
    Result := Db.RootGroup.FindEntry(U(Id)) <> nil;
  end;

begin
  RandSeed := 12345;
  Gs := TList<TPwGroup>.Create;
  Ids := TList<Integer>.Create;
  try
    for Iter := 1 to 300 do
    begin
      A := MakeBase;
      B := MakeBase;
      try
        Ids.Clear;
        Ids.Add(10);
        Ids.Add(11);
        Nxt := 100;
        Clock := 100;
        for Step := 1 to 12 do
        begin
          if Random(2) = 0 then Side := A else Side := B;
          Op(Side);
        end;
        MergeDatabases(A, B, mmSynchronize);
        for N in Ids do
          if not Count(A, N) then
          begin
            Check(False, 'random iter ' + IntToStr(Iter) + ': entry ' + IntToStr(N) + ' lost');
            Break;
          end;
        MergeDatabases(B, A, mmSynchronize);
        MergeDatabases(A, B, mmSynchronize);
        Check(A.RootGroup.EntryCount = B.RootGroup.EntryCount,
          'random iter ' + IntToStr(Iter) + ': entry counts differ after sync');
      finally
        A.Free;
        B.Free;
      end;
    end;
  finally
    Gs.Free;
    Ids.Free;
  end;
end;

begin
  CoInitialize(nil);
  try
    TestRandom;
    TestCopyScenario;
    TestFiles;
    TestNewItems;
    TestChanged;
    TestMethods;
    TestDeletions;
    TestMoves;
    TestHistoryAndBinaries;
    TestIcons;
    TestKdbx;
  except
    on E: Exception do
    begin
      Inc(Fails);
      Writeln('EXCEPTION: ', E.ClassName, ': ', E.Message);
    end;
  end;
  if Fails = 0 then
    Writeln('MergeTest OK')
  else
  begin
    Writeln(Fails, ' check(s) failed');
    ExitCode := 1;
  end;
end.

{   This file is part of KeePass4D.

    KeePass4D is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    KeePass4D is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with KeePass4D.  If not, see <http://www.gnu.org/licenses/>. }

/// Merging of databases (counterpart of PwDatabase.MergeIn / PwMergeMethod of KeePassLib).
/// The source database is never modified. Not ported: ReorderObjects (the order of
/// siblings after a synchronisation can differ from KeePass; the content is identical).
unit KeePassLib.Merge;

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, System.Generics.Defaults,
  KeePassLib.Model, KeePassLib;

type
  TPwMergeMethod = (mmNone, mmKeepExisting, mmOverwriteExisting, mmOverwriteIfNewer,
    mmCreateNewUuids, mmSynchronize);

  TMergeStats = record
    GroupsAdded, EntriesAdded: Integer;
    GroupsUpdated, EntriesUpdated: Integer;
    GroupsMoved, EntriesMoved: Integer;
    GroupsDeleted, EntriesDeleted: Integer;
    HistoryItemsAdded: Integer;
    IconsChanged: Integer;
    /// True if the target database was modified.
    function Changed: Boolean;
    function Summary: string;
  end;

/// Merges Source into Target. MaxHistoryItems / MaxHistorySize (negative = unlimited)
/// are applied to all entries afterwards.
function MergeDatabases(Target, Source: TPwDatabase; Method: TPwMergeMethod;
  MaxHistoryItems: Integer = -1; MaxHistorySize: Int64 = -1): TMergeStats;

/// Like MergeDatabases, plus the database settings (name, recycle bin, ...) and the
/// history limits of Target.
function MergeKdbx(Target, Source: TKdbxFile; Method: TPwMergeMethod): TMergeStats;

implementation

type
  TPoolItem = record
    Id: Integer;
    Parent: TPwUuid;
    LocationChanged: TDateTime;
    PreviousParent: TPwUuid;
  end;

  /// Snapshot of the structure of a group tree (counterpart of PwObjectPoolEx).
  TPool = class
  private
    FItems: TDictionary<string, TPoolItem>;
    FOrder: TList<string>;
    procedure Add(const U, Parent, Prev: TPwUuid; Loc: TDateTime);
    procedure AddGroup(G: TPwGroup);
  public
    constructor Create(Root: TPwGroup);
    destructor Destroy; override;
    function TryGet(const U: TPwUuid; out Item: TPoolItem): Boolean;
    function IdOf(const U: TPwUuid): Integer;
    function UuidById(Id: Integer; out U: string): Boolean;
  end;

  TMerger = class
  private
    FTarget, FSource: TPwDatabase;
    FMethod: TPwMergeMethod;
    FStats: TMergeStats;
    FMap: TDictionary<string, TPwUuid>;
    FOrgEntries: TDictionary<string, TPwEntry>;
    FPoolOrg, FPoolSrc: TPool;
    FDel: TDictionary<string, TPwDeletedObject>;
    FDelOrder: TList<string>;
    function MapUuid(const U: TPwUuid): TPwUuid;
    function BestIndex(const Uuids: TArray<TPwUuid>; const NewSrcUuid: TPwUuid): Integer;
    procedure HandleGroup(G: TPwGroup);
    procedure HandleEntry(E: TPwEntry);
    procedure MergeNode(G: TPwGroup);
    procedure MergeHistory(Local, Src: TPwEntry; Extra: TPwEntry);
    procedure RelocateGroups;
    procedure RelocateEntries;
    procedure MergeLocationChanged(G: TPwGroup);
    function BestPool(const U: TPwUuid; out Loc: TDateTime; out Prev: TPwUuid): Boolean;
    procedure CreateDeletedPool;
    procedure MergeDeletionInfo;
    procedure ApplyDeletions(Container: TPwGroup);
    procedure MergeCustomIcons;
    procedure FixIconRefs(G: TPwGroup);
    procedure MaintainBackups(G: TPwGroup; MaxItems: Integer; MaxSize: Int64);
    procedure Run(MaxItems: Integer; MaxSize: Int64);
  public
    constructor Create(ATarget, ASource: TPwDatabase; AMethod: TPwMergeMethod);
    destructor Destroy; override;
  end;

{ TMergeStats }

function TMergeStats.Changed: Boolean;
begin
  Result := (GroupsAdded + EntriesAdded + GroupsUpdated + EntriesUpdated + GroupsMoved +
    EntriesMoved + GroupsDeleted + EntriesDeleted + HistoryItemsAdded + IconsChanged) > 0;
end;

function TMergeStats.Summary: string;

  procedure Line(Count: Integer; const Text: string);
  begin
    if Count > 0 then
      Result := Result + Format('%s: %d', [Text, Count]) + sLineBreak;
  end;

begin
  Result := '';
  Line(GroupsAdded, 'Groups added');
  Line(EntriesAdded, 'Entries added');
  Line(GroupsUpdated, 'Groups updated');
  Line(EntriesUpdated, 'Entries updated');
  Line(GroupsMoved, 'Groups moved');
  Line(EntriesMoved, 'Entries moved');
  Line(GroupsDeleted, 'Groups deleted');
  Line(EntriesDeleted, 'Entries deleted');
  Line(HistoryItemsAdded, 'History items added');
  Line(IconsChanged, 'Custom icons added/updated/removed');
  if Result = '' then
    Result := 'No changes were necessary.'
  else
    Result := Result.TrimRight;
end;

{ TPool }

constructor TPool.Create(Root: TPwGroup);
begin
  inherited Create;
  FItems := TDictionary<string, TPoolItem>.Create;
  FOrder := TList<string>.Create;
  AddGroup(Root);
end;

destructor TPool.Destroy;
begin
  FOrder.Free;
  FItems.Free;
  inherited;
end;

procedure TPool.Add(const U, Parent, Prev: TPwUuid; Loc: TDateTime);
var
  Item: TPoolItem;
  Key: string;
begin
  Key := U.ToHex;
  if FItems.ContainsKey(Key) then
    Exit;
  FOrder.Add(Key);
  Item.Id := FOrder.Count;
  Item.Parent := Parent;
  Item.LocationChanged := Loc;
  Item.PreviousParent := Prev;
  FItems.Add(Key, Item);
end;

procedure TPool.AddGroup(G: TPwGroup);
var
  E: TPwEntry;
  S: TPwGroup;
  ParentUuid: TPwUuid;
begin
  if G.Parent = nil then
    ParentUuid := TPwUuid.Empty
  else
    ParentUuid := G.Parent.Uuid;
  Add(G.Uuid, ParentUuid, G.PreviousParentGroup, G.Times.LocationChanged);
  for E in G.Entries do
    Add(E.Uuid, G.Uuid, E.PreviousParentGroup, E.Times.LocationChanged);
  for S in G.Groups do
    AddGroup(S);
end;

function TPool.TryGet(const U: TPwUuid; out Item: TPoolItem): Boolean;
begin
  Result := FItems.TryGetValue(U.ToHex, Item);
end;

function TPool.IdOf(const U: TPwUuid): Integer;
var
  Item: TPoolItem;
begin
  if TryGet(U, Item) then Result := Item.Id else Result := 0;
end;

function TPool.UuidById(Id: Integer; out U: string): Boolean;
begin
  Result := (Id >= 1) and (Id <= FOrder.Count);
  if Result then
    U := FOrder[Id - 1];
end;

{ Helpers }

procedure AssignTimes(var Dst: TPwTimes; const Src: TPwTimes; AssignLocation: Boolean);
var
  Loc: TDateTime;
begin
  Loc := Dst.LocationChanged;
  Dst := Src;
  if not AssignLocation then
    Dst.LocationChanged := Loc;
end;

function GroupSignature(G: TPwGroup): string;
var
  C: TPwCustomItem;
begin
  Result := Format('%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s|%s|%s',
    [G.Name, G.Notes, G.IconID, G.CustomIconUuid.ToHex, G.Tags, G.DefaultAutoTypeSequence,
     G.EnableAutoType, G.EnableSearching, G.LastTopVisibleEntry.ToHex,
     FloatToStr(G.Times.LastModificationTime), FloatToStr(G.Times.CreationTime),
     Ord(G.Times.Expires), FloatToStr(G.Times.ExpiryTime), FloatToStr(G.Times.LastAccessTime),
     IntToStr(G.Times.UsageCount)]);
  for C in G.CustomData do
    Result := Result + '|' + C.Key + '=' + C.Value;
end;

function AssignGroup(Dst, Src: TPwGroup; OnlyIfNewer, AssignLocation: Boolean): Boolean;
begin
  if OnlyIfNewer and (Src.Times.LastModificationTime < Dst.Times.LastModificationTime) then
    Exit(False);
  if AssignLocation then
    Dst.PreviousParentGroup := Src.PreviousParentGroup;
  Dst.Name := Src.Name;
  Dst.Notes := Src.Notes;
  Dst.IconID := Src.IconID;
  Dst.CustomIconUuid := Src.CustomIconUuid;
  AssignTimes(Dst.Times, Src.Times, AssignLocation);
  Dst.DefaultAutoTypeSequence := Src.DefaultAutoTypeSequence;
  Dst.EnableAutoType := Src.EnableAutoType;
  Dst.EnableSearching := Src.EnableSearching;
  Dst.LastTopVisibleEntry := Src.LastTopVisibleEntry;
  Dst.Tags := Src.Tags;
  Dst.CustomData.Clear;
  Dst.CustomData.AddRange(Src.CustomData);
  Result := True;
end;

function SameCustomData(A, B: TPwEntry): Boolean;
var
  I, J: Integer;
  Found: Boolean;
begin
  Result := A.CustomData.Count = B.CustomData.Count;
  if not Result then Exit;
  for I := 0 to A.CustomData.Count - 1 do
  begin
    Found := False;
    for J := 0 to B.CustomData.Count - 1 do
      if (B.CustomData[J].Key = A.CustomData[I].Key) and
         (B.CustomData[J].Value = A.CustomData[I].Value) then
      begin
        Found := True;
        Break;
      end;
    if not Found then Exit(False);
  end;
end;

// Like PwEntry.EqualsEntry with the options used by MergeIn (last access time,
// history and parent group are ignored).
function EntryEquals(A, B: TPwEntry; IgnoreLastMod: Boolean): Boolean;
var
  I: Integer;
begin
  Result := A.ContentEquals(B) and SameCustomData(A, B) and
    (A.Times.CreationTime = B.Times.CreationTime) and
    (A.Times.UsageCount = B.Times.UsageCount) and
    (IgnoreLastMod or (A.Times.LastModificationTime = B.Times.LastModificationTime)) and
    (A.AutoType.DataTransferObfuscation = B.AutoType.DataTransferObfuscation) and
    (A.QualityCheck = B.QualityCheck);
  if not Result then Exit;
  for I := 0 to High(A.AutoType.Associations) do
    if (A.AutoType.Associations[I].Window <> B.AutoType.Associations[I].Window) or
       (A.AutoType.Associations[I].KeystrokeSequence <> B.AutoType.Associations[I].KeystrokeSequence) then
      Exit(False);
end;

function HasBackupOf(Holder, Data: TPwEntry): Boolean;
var
  H: TPwEntry;
begin
  for H in Holder.History do
    if EntryEquals(H, Data, False) then
      Exit(True);
  Result := False;
end;

function AssignEntry(Dst, Src: TPwEntry; OnlyIfNewer, AssignLocation: Boolean): Boolean;
begin
  if OnlyIfNewer and (Src.Times.LastModificationTime < Dst.Times.LastModificationTime) then
    Exit(False);
  if AssignLocation then
    Dst.PreviousParentGroup := Src.PreviousParentGroup;
  Dst.AssignContent(Src);
  Dst.CustomData.Clear;
  Dst.CustomData.AddRange(Src.CustomData);
  Dst.QualityCheck := Src.QualityCheck;
  Dst.Unknown.Assign(Src.Unknown);
  AssignTimes(Dst.Times, Src.Times, AssignLocation);
  Result := True;
end;

{ TMerger }

constructor TMerger.Create(ATarget, ASource: TPwDatabase; AMethod: TPwMergeMethod);
begin
  inherited Create;
  FTarget := ATarget;
  FSource := ASource;
  FMethod := AMethod;
  FMap := TDictionary<string, TPwUuid>.Create;
  FOrgEntries := TDictionary<string, TPwEntry>.Create;
  FDel := TDictionary<string, TPwDeletedObject>.Create;
  FDelOrder := TList<string>.Create;
end;

destructor TMerger.Destroy;
begin
  FDelOrder.Free;
  FDel.Free;
  FPoolSrc.Free;
  FPoolOrg.Free;
  FOrgEntries.Free;
  FMap.Free;
  inherited;
end;

function TMerger.MapUuid(const U: TPwUuid): TPwUuid;
begin
  if FMethod <> mmCreateNewUuids then
    Exit(U);
  if not FMap.TryGetValue(U.ToHex, Result) then
  begin
    Result := TPwUuid.NewRandom;
    FMap.Add(U.ToHex, Result);
  end;
end;

// Position in a sibling list (given by the UUIDs) where a new item from the source fits best:
// before the next source neighbour that exists locally, else behind the previous one.
function TMerger.BestIndex(const Uuids: TArray<TPwUuid>; const NewSrcUuid: TPwUuid): Integer;
var
  Local: TDictionary<string, Integer>;
  I, Id, Idx: Integer;
  Key: string;
begin
  Result := Length(Uuids);
  Id := FPoolSrc.IdOf(NewSrcUuid);
  if Id = 0 then Exit;
  Local := TDictionary<string, Integer>.Create;
  try
    for I := 0 to High(Uuids) do
      Local.AddOrSetValue(Uuids[I].ToHex, I);
    I := Id + 1;
    while FPoolSrc.UuidById(I, Key) do
    begin
      if FMethod = mmCreateNewUuids then
        Key := MapUuid(TPwUuid.FromHex(Key)).ToHex;
      if Local.TryGetValue(Key, Idx) then Exit(Idx);
      Inc(I);
    end;
    I := Id - 1;
    while FPoolSrc.UuidById(I, Key) do
    begin
      if FMethod = mmCreateNewUuids then
        Key := MapUuid(TPwUuid.FromHex(Key)).ToHex;
      if Local.TryGetValue(Key, Idx) then Exit(Idx + 1);
      Dec(I);
    end;
  finally
    Local.Free;
  end;
end;

function GroupUuids(G: TPwGroup): TArray<TPwUuid>;
var
  I: Integer;
begin
  SetLength(Result, G.Groups.Count);
  for I := 0 to G.Groups.Count - 1 do
    Result[I] := G.Groups[I].Uuid;
end;

function EntryUuids(G: TPwGroup): TArray<TPwUuid>;
var
  I: Integer;
begin
  SetLength(Result, G.Entries.Count);
  for I := 0 to G.Entries.Count - 1 do
    Result[I] := G.Entries[I].Uuid;
end;

procedure TMerger.HandleGroup(G: TPwGroup);
var
  Uid: TPwUuid;
  Local, Container, N: TPwGroup;
  Before: string;
  Assigned: Boolean;
begin
  Uid := MapUuid(G.Uuid);
  Local := FTarget.RootGroup.FindGroup(Uid);
  if Local = nil then
  begin
    if (G.Parent = nil) or (G.Parent = FSource.RootGroup) then
      Container := FTarget.RootGroup
    else
      Container := FTarget.RootGroup.FindGroup(MapUuid(G.Parent.Uuid));
    if Container = nil then
      Container := FTarget.RootGroup;
    N := TPwGroup.Create;
    N.Uuid := Uid;
    AssignGroup(N, G, False, True);
    // the previous parent refers to the source database; only valid when UUIDs are kept
    if FMethod = mmCreateNewUuids then
      N.PreviousParentGroup := TPwUuid.Empty;
    Container.Groups.Insert(BestIndex(GroupUuids(Container), G.Uuid), N);
    N.Parent := Container;
    Inc(FStats.GroupsAdded);
    Exit;
  end;
  Before := GroupSignature(Local);
  case FMethod of
    mmOverwriteExisting: Assigned := AssignGroup(Local, G, False, False);
    mmOverwriteIfNewer, mmSynchronize: Assigned := AssignGroup(Local, G, True, False);
  else
    Assigned := False;
  end;
  if Assigned and (GroupSignature(Local) <> Before) then
    Inc(FStats.GroupsUpdated);
end;

procedure TMerger.MergeHistory(Local, Src: TPwEntry; Extra: TPwEntry);
var
  SameLen, Equal: Boolean;
  I: Integer;
  Old: TList<TPwEntry>;
  D: TDictionary<TDateTime, TPwEntry>;
  H, N: TPwEntry;
  Keys: TArray<TDateTime>;
  K: TDateTime;
  Source: TList<TPwEntry>;
begin
  SameLen := (Local.History.Count = Src.History.Count) and (Extra = nil);
  if SameLen then
  begin
    Equal := True;
    for I := 0 to Local.History.Count - 1 do
      if Local.History[I].Times.LastModificationTime <> Src.History[I].Times.LastModificationTime then
      begin
        Equal := False;
        Break;
      end;
    if Equal then Exit;
  end;

  Old := TList<TPwEntry>.Create;
  D := TDictionary<TDateTime, TPwEntry>.Create;
  Source := TList<TPwEntry>.Create;
  try
    while Local.History.Count > 0 do
      Old.Add(Local.History.Extract(Local.History[0]));
    for H in Old do
      if D.ContainsKey(H.Times.LastModificationTime) then
        H.Free
      else
        D.Add(H.Times.LastModificationTime, H);

    for H in Src.History do
      Source.Add(H);
    if Extra <> nil then
      Source.Add(Extra);
    for H in Source do
    begin
      K := H.Times.LastModificationTime;
      if D.ContainsKey(K) and (FMethod <> mmOverwriteExisting) then
        Continue;
      N := H.CloneDeep(False);
      N.Uuid := Local.Uuid;
      N.Parent := Local;
      if D.ContainsKey(K) then
      begin
        D[K].Free;
        D[K] := N;
      end
      else
      begin
        D.Add(K, N);
        Inc(FStats.HistoryItemsAdded);
      end;
    end;

    Keys := D.Keys.ToArray;
    TArray.Sort<TDateTime>(Keys);
    for K in Keys do
      Local.History.Add(D[K]);
  finally
    Source.Free;
    D.Free;
    Old.Free;
  end;
end;

procedure TMerger.HandleEntry(E: TPwEntry);
var
  Uid: TPwUuid;
  Local, N, Extra: TPwEntry;
  Container: TPwGroup;
  Same, OrgBackup, SrcBackup, Assigned: Boolean;
  H: TPwEntry;
begin
  Uid := MapUuid(E.Uuid);
  if FMethod = mmCreateNewUuids then
    Local := nil
  else if not FOrgEntries.TryGetValue(Uid.ToHex, Local) then
    Local := nil;

  if Local = nil then
  begin
    if E.Parent = FSource.RootGroup then
      Container := FTarget.RootGroup
    else
      Container := FTarget.RootGroup.FindGroup(MapUuid(TPwGroup(E.Parent).Uuid));
    if Container = nil then
      Container := FTarget.RootGroup;
    N := TPwEntry.Create;
    N.Uuid := Uid;
    AssignEntry(N, E, False, True);
    if FMethod = mmCreateNewUuids then
      N.PreviousParentGroup := TPwUuid.Empty;
    for H in E.History do
      N.History.Add(H.CloneDeep(False));
    for H in N.History do
    begin
      H.Uuid := Uid;
      H.Parent := N;
    end;
    Container.Entries.Insert(BestIndex(EntryUuids(Container), E.Uuid), N);
    N.Parent := Container;
    Inc(FStats.EntriesAdded);
    Exit;
  end;

  Same := EntryEquals(Local, E, False);
  OrgBackup := not Same;
  if FMethod <> mmOverwriteExisting then
    OrgBackup := OrgBackup and (E.Times.LastModificationTime > Local.Times.LastModificationTime);
  OrgBackup := OrgBackup and not HasBackupOf(E, Local);
  if OrgBackup then
    Local.History.Add(Local.CloneDeep(False));

  Extra := nil;
  SrcBackup := not Same and (FMethod <> mmOverwriteExisting) and
    (Local.Times.LastModificationTime > E.Times.LastModificationTime);
  SrcBackup := SrcBackup and not HasBackupOf(Local, E);
  if SrcBackup then
    Extra := E.CloneDeep(False);

  try
    case FMethod of
      mmOverwriteExisting: Assigned := AssignEntry(Local, E, False, False);
      mmOverwriteIfNewer, mmSynchronize: Assigned := AssignEntry(Local, E, True, False);
    else
      Assigned := False;
    end;
    if Assigned and not Same then
      Inc(FStats.EntriesUpdated);
    MergeHistory(Local, E, Extra);
  finally
    Extra.Free;
  end;
end;

procedure TMerger.MergeNode(G: TPwGroup);
var
  E: TPwEntry;
  S: TPwGroup;
begin
  for E in G.Entries do
    HandleEntry(E);
  for S in G.Groups do
  begin
    HandleGroup(S);
    MergeNode(S);
  end;
end;

procedure CollectGroups(G: TPwGroup; List: TList<TPwGroup>);
var
  S: TPwGroup;
begin
  for S in G.Groups do
  begin
    List.Add(S);
    CollectGroups(S, List);
  end;
end;

procedure CollectEntries(G: TPwGroup; List: TList<TPwEntry>);
var
  S: TPwGroup;
begin
  List.AddRange(G.Entries);
  for S in G.Groups do
    CollectEntries(S, List);
end;

procedure TMerger.RelocateGroups;
var
  All: TList<TPwGroup>;
  G, NewParent: TPwGroup;
  Org, Src: TPoolItem;
begin
  All := TList<TPwGroup>.Create;
  try
    CollectGroups(FTarget.RootGroup, All);
    for G in All do
    begin
      if not (FPoolOrg.TryGet(G.Uuid, Org) and FPoolSrc.TryGet(G.Uuid, Src)) then Continue;
      if Src.Parent.IsEmpty then Continue;
      if Org.Parent.Equals(Src.Parent) then Continue;
      if not (Src.LocationChanged > Org.LocationChanged) then Continue;
      NewParent := FTarget.RootGroup.FindGroup(Src.Parent);
      if NewParent = nil then Continue;
      if (NewParent = G) or NewParent.IsDescendantOf(G) then Continue;
      G.Parent.Groups.Extract(G);
      NewParent.Groups.Insert(BestIndex(GroupUuids(NewParent), G.Uuid), G);
      G.Parent := NewParent;
      Inc(FStats.GroupsMoved);
    end;
  finally
    All.Free;
  end;
end;

procedure TMerger.RelocateEntries;
var
  All: TList<TPwEntry>;
  E: TPwEntry;
  NewParent: TPwGroup;
  Org, Src: TPoolItem;
begin
  All := TList<TPwEntry>.Create;
  try
    CollectEntries(FTarget.RootGroup, All);
    for E in All do
    begin
      if not (FPoolOrg.TryGet(E.Uuid, Org) and FPoolSrc.TryGet(E.Uuid, Src)) then Continue;
      if Org.Parent.Equals(Src.Parent) then Continue;
      if not (Src.LocationChanged > Org.LocationChanged) then Continue;
      NewParent := FTarget.RootGroup.FindGroup(Src.Parent);
      if NewParent = nil then Continue;
      TPwGroup(E.Parent).Entries.Extract(E);
      NewParent.Entries.Insert(BestIndex(EntryUuids(NewParent), E.Uuid), E);
      E.Parent := NewParent;
      Inc(FStats.EntriesMoved);
    end;
  finally
    All.Free;
  end;
end;

function TMerger.BestPool(const U: TPwUuid; out Loc: TDateTime; out Prev: TPwUuid): Boolean;
var
  Org, Src: TPoolItem;
begin
  Result := False;
  Loc := 0;
  Prev := TPwUuid.Empty;
  if FPoolOrg.TryGet(U, Org) then
  begin
    Loc := Org.LocationChanged;
    Prev := Org.PreviousParent;
    Result := True;
  end;
  if FPoolSrc.TryGet(U, Src) and (not Result or (Src.LocationChanged > Loc)) then
  begin
    Loc := Src.LocationChanged;
    Prev := Src.PreviousParent;
    Result := True;
  end;
end;

procedure TMerger.MergeLocationChanged(G: TPwGroup);
var
  Loc: TDateTime;
  Prev: TPwUuid;
  E: TPwEntry;
  S: TPwGroup;
begin
  if BestPool(G.Uuid, Loc, Prev) then
  begin
    G.Times.LocationChanged := Loc;
    G.PreviousParentGroup := Prev;
  end;
  for E in G.Entries do
    if BestPool(E.Uuid, Loc, Prev) then
    begin
      E.Times.LocationChanged := Loc;
      E.PreviousParentGroup := Prev;
    end;
  for S in G.Groups do
    MergeLocationChanged(S);
end;

procedure TMerger.CreateDeletedPool;
var
  D, Ex: TPwDeletedObject;
  Key: string;
begin
  FDel.Clear;
  FDelOrder.Clear;
  for D in FTarget.DeletedObjects do
  begin
    Key := D.Uuid.ToHex;
    if FDel.TryGetValue(Key, Ex) then
    begin
      if D.DeletionTime > Ex.DeletionTime then
      begin
        Ex.DeletionTime := D.DeletionTime;
        FDel[Key] := Ex;
      end;
    end
    else
    begin
      FDel.Add(Key, D);
      FDelOrder.Add(Key);
    end;
  end;
end;

procedure TMerger.MergeDeletionInfo;
var
  D, Ex: TPwDeletedObject;
  Key: string;
begin
  for D in FSource.DeletedObjects do
  begin
    Key := D.Uuid.ToHex;
    if FDel.TryGetValue(Key, Ex) then
    begin
      if D.DeletionTime > Ex.DeletionTime then
      begin
        Ex.DeletionTime := D.DeletionTime;
        FDel[Key] := Ex;
      end;
    end
    else
    begin
      FDel.Add(Key, D);
      FDelOrder.Add(Key);
    end;
  end;
end;

// Post-order, so that emptied groups can be deleted too.
procedure TMerger.ApplyDeletions(Container: TPwGroup);
var
  I: Integer;
  Key: string;
  Del: TPwDeletedObject;
begin
  for I := 0 to Container.Groups.Count - 1 do
    ApplyDeletions(Container.Groups[I]);

  for I := Container.Groups.Count - 1 downto 0 do
  begin
    Key := Container.Groups[I].Uuid.ToHex;
    if FDel.TryGetValue(Key, Del) then
    begin
      if (Container.Groups[I].Times.LastModificationTime < Del.DeletionTime) and
         (Container.Groups[I].Groups.Count = 0) and (Container.Groups[I].Entries.Count = 0) then
      begin
        Container.Groups.Delete(I);
        Inc(FStats.GroupsDeleted);
      end
      else
        FDel.Remove(Key);
    end;
  end;

  for I := Container.Entries.Count - 1 downto 0 do
  begin
    Key := Container.Entries[I].Uuid.ToHex;
    if FDel.TryGetValue(Key, Del) then
    begin
      if Container.Entries[I].Times.LastModificationTime < Del.DeletionTime then
      begin
        Container.Entries.Delete(I);
        Inc(FStats.EntriesDeleted);
      end
      else
        FDel.Remove(Key);
    end;
  end;
end;

procedure TMerger.MergeCustomIcons;
var
  Index: TDictionary<string, Integer>;
  Icons: TList<TPwCustomIcon>;
  Removed: TList<Boolean>;
  S, T: TPwCustomIcon;
  I, Idx: Integer;
  Key: string;
  Del: TPwDeletedObject;
  KeysToCheck: TArray<string>;
begin
  Icons := FTarget.CustomIcons;
  Index := TDictionary<string, Integer>.Create;
  Removed := TList<Boolean>.Create;
  try
    for I := 0 to Icons.Count - 1 do
    begin
      Index.AddOrSetValue(Icons[I].Uuid.ToHex, I);
      Removed.Add(False);
    end;

    for S in FSource.CustomIcons do
    begin
      if Index.TryGetValue(S.Uuid.ToHex, Idx) then
      begin
        T := Icons[Idx];
        if (T.LastModificationTime <> 0) and (S.LastModificationTime <> 0) then
        begin
          if T.LastModificationTime >= S.LastModificationTime then Continue;
        end
        else if T.LastModificationTime <> 0 then Continue
        else if S.LastModificationTime = 0 then Continue;
        Icons[Idx] := S;
      end
      else
      begin
        Index.Add(S.Uuid.ToHex, Icons.Count);
        Icons.Add(S);
        Removed.Add(False);
      end;
      Inc(FStats.IconsChanged);
    end;

    KeysToCheck := FDel.Keys.ToArray;
    for Key in KeysToCheck do
      if Index.TryGetValue(Key, Idx) and not Removed[Idx] then
      begin
        Del := FDel[Key];
        T := Icons[Idx];
        if (T.LastModificationTime <> 0) and (T.LastModificationTime > Del.DeletionTime) then
          FDel.Remove(Key) // icon is newer than the deletion
        else
        begin
          Removed[Idx] := True;
          Inc(FStats.IconsChanged);
        end;
      end;

    for I := Icons.Count - 1 downto 0 do
      if Removed[I] then
        Icons.Delete(I);
  finally
    Removed.Free;
    Index.Free;
  end;
end;

procedure TMerger.FixIconRefs(G: TPwGroup);
var
  E, H: TPwEntry;
  S: TPwGroup;
  Icon: TPwCustomIcon;
begin
  if not G.CustomIconUuid.IsEmpty and not FTarget.FindCustomIcon(G.CustomIconUuid, Icon) then
    G.CustomIconUuid := TPwUuid.Empty;
  for E in G.Entries do
  begin
    if not E.CustomIconUuid.IsEmpty and not FTarget.FindCustomIcon(E.CustomIconUuid, Icon) then
      E.CustomIconUuid := TPwUuid.Empty;
    for H in E.History do
      if not H.CustomIconUuid.IsEmpty and not FTarget.FindCustomIcon(H.CustomIconUuid, Icon) then
        H.CustomIconUuid := TPwUuid.Empty;
  end;
  for S in G.Groups do
    FixIconRefs(S);
end;

procedure TMerger.MaintainBackups(G: TPwGroup; MaxItems: Integer; MaxSize: Int64);
var
  E: TPwEntry;
  S: TPwGroup;
begin
  for E in G.Entries do
    E.MaintainBackups(MaxItems, MaxSize);
  for S in G.Groups do
    MaintainBackups(S, MaxItems, MaxSize);
end;

procedure TMerger.Run(MaxItems: Integer; MaxSize: Int64);
var
  All: TList<TPwEntry>;
  E: TPwEntry;
  Key: string;
  D: TPwDeletedObject;
begin
  // The pools describe the structure before the merge.
  FPoolOrg := TPool.Create(FTarget.RootGroup);
  FPoolSrc := TPool.Create(FSource.RootGroup);
  All := TList<TPwEntry>.Create;
  try
    CollectEntries(FTarget.RootGroup, All);
    for E in All do
      FOrgEntries.AddOrSetValue(E.Uuid.ToHex, E);
  finally
    All.Free;
  end;

  HandleGroup(FSource.RootGroup);
  MergeNode(FSource.RootGroup);

  if FMethod = mmSynchronize then
  begin
    RelocateGroups;
    RelocateEntries;
    MergeLocationChanged(FTarget.RootGroup);
  end;

  // Delete after relocating: relocation may empty groups that are marked as deleted.
  CreateDeletedPool;
  if FMethod = mmSynchronize then
    MergeDeletionInfo;
  ApplyDeletions(FTarget.RootGroup);
  MergeCustomIcons;

  FTarget.DeletedObjects.Clear;
  for Key in FDelOrder do
    if FDel.TryGetValue(Key, D) then
      FTarget.DeletedObjects.Add(D);

  FixIconRefs(FTarget.RootGroup);
  MaintainBackups(FTarget.RootGroup, MaxItems, MaxSize);
end;

// Items without UUID (e.g. from foreign writers) would all be treated as the same object.
procedure EnsureUuids(G: TPwGroup);
var
  E: TPwEntry;
  S: TPwGroup;
begin
  if G.Uuid.IsEmpty then G.Uuid := TPwUuid.NewRandom;
  for E in G.Entries do
    if E.Uuid.IsEmpty then E.Uuid := TPwUuid.NewRandom;
  for S in G.Groups do
    EnsureUuids(S);
end;

function MergeDatabases(Target, Source: TPwDatabase; Method: TPwMergeMethod;
  MaxHistoryItems: Integer; MaxHistorySize: Int64): TMergeStats;
var
  M: TMerger;
begin
  Result := Default(TMergeStats);
  if (Method = mmNone) or (Target = Source) then
    Exit;
  EnsureUuids(Target.RootGroup);
  EnsureUuids(Source.RootGroup);
  M := TMerger.Create(Target, Source, Method);
  try
    M.Run(MaxHistoryItems, MaxHistorySize);
    Result := M.FStats;
  finally
    M.Free;
  end;
end;

function MergeKdbx(Target, Source: TKdbxFile; Method: TPwMergeMethod): TMergeStats;
begin
  Result := MergeDatabases(Target.Database, Source.Database, Method,
    Target.HistoryMaxItems, Target.HistoryMaxSize);
  if Method in [mmOverwriteExisting, mmOverwriteIfNewer, mmCreateNewUuids, mmSynchronize] then
    Target.MergeMetaFrom(Source, Method = mmOverwriteExisting);
end;

end.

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

/// KeePass data model (counterpart of PwDatabase, PwGroup, PwEntry,
/// ProtectedString/ProtectedBinary of KeePassLib).
unit KeePassLib.Model;

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections;

type
  /// 16 byte KeePass UUID (raw byte order as stored in the file).
  TPwUuid = record
    Bytes: array[0..15] of Byte;
    class function Empty: TPwUuid; static;
    class function FromBytes(const B: TBytes): TPwUuid; static;
    class function FromBase64(const S: string): TPwUuid; static;
    class function FromHex(const S: string): TPwUuid; static;
    function ToBytes: TBytes;
    class function NewRandom: TPwUuid; static;
    function ToHex: string;
    function IsEmpty: Boolean;
    function Equals(const Other: TPwUuid): Boolean;
  end;

  /// Value (string or binary) that is kept XOR-obfuscated in memory when
  /// flagged as protected.
  TProtectedValue = record
  private
    FData: TBytes;
    FProtected: Boolean;
  public
    class function Create(const Data: TBytes; IsProtected: Boolean): TProtectedValue; static;
    class function FromString(const S: string; IsProtected: Boolean): TProtectedValue; static;
    function GetBytes: TBytes;
    function ContentEquals(const Other: TProtectedValue): Boolean;
    function AsString: string;
    function Length: Integer;
    property IsProtected: Boolean read FProtected;
  end;

  TProtectedString = TProtectedValue;
  TProtectedBinary = TProtectedValue;

  TPwTimes = record
    CreationTime: TDateTime;
    LastModificationTime: TDateTime;
    LastAccessTime: TDateTime;
    ExpiryTime: TDateTime;
    Expires: Boolean;
    UsageCount: Int64;
    LocationChanged: TDateTime;
  end;

  TPwStringItem = record
    Key: string;
    Value: TProtectedString;
  end;

  TPwBinaryItem = record
    Key: string;
    Value: TProtectedBinary;
  end;

  TPwCustomItem = record
    Key: string;
    Value: string;
    /// 0 when no modification time is stored.
    LastModificationTime: TDateTime;
  end;

  TPwAutoTypeAssociation = record
    Window: string;
    KeystrokeSequence: string;
  end;

  TPwAutoType = record
    Enabled: Boolean;
    DataTransferObfuscation: Integer;
    DefaultSequence: string;
    Associations: TArray<TPwAutoTypeAssociation>;
  end;

  TPwDeletedObject = record
    Uuid: TPwUuid;
    DeletionTime: TDateTime;
  end;

  TPwCustomIcon = record
    Uuid: TPwUuid;
    Data: TBytes;
    Name: string;
    LastModificationTime: TDateTime;
  end;

  TPwEntry = class
  private
    FStrings: TList<TPwStringItem>;
    FBinaries: TList<TPwBinaryItem>;
    FCustomData: TList<TPwCustomItem>;
    FHistory: TObjectList<TPwEntry>;
    function IndexOfString(const Key: string): Integer;
    function IndexOfBinary(const Key: string): Integer;
    function GetField(Index: Integer): string;
    procedure SetField(Index: Integer; const Value: string);
  public
    Uuid: TPwUuid;
    IconID: Integer;
    CustomIconUuid: TPwUuid;
    ForegroundColor: string;
    BackgroundColor: string;
    OverrideURL: string;
    Tags: string;
    PreviousParentGroup: TPwUuid;
    /// KDBX 4.1 QualityCheck as stored (empty = element absent).
    QualityCheck: string;
    /// Raw XML of unrecognised child elements, written back unchanged.
    Unknown: TStringList;
    Times: TPwTimes;
    AutoType: TPwAutoType;
    Parent: TObject;

    constructor Create;
    destructor Destroy; override;

    function HasString(const Key: string): Boolean;
    function GetString(const Key: string): TProtectedString;
    procedure SetString(const Key: string; const Value: TProtectedString);
    function FindBinary(const Key: string; out Value: TProtectedBinary): Boolean;
    procedure SetBinary(const Key: string; const Value: TProtectedBinary);
    procedure RemoveString(const Key: string);
    procedure RemoveBinary(const Key: string);

    /// Copy of this entry (same UUID); history is copied only on request.
    function CloneDeep(WithHistory: Boolean = False): TPwEntry;
    /// Copies the editable content (fields, attachments, icon, colours, tags,
    /// auto-type, expiry) from Source; UUID, parent, history and the other times are kept.
    procedure AssignContent(Source: TPwEntry);
    /// True if the editable content (see AssignContent) is identical.
    function ContentEquals(Source: TPwEntry): Boolean;
    /// Like PwEntry.Touch: sets the access time and, if Modified, the
    /// modification time; increments the usage count.
    procedure Touch(Modified: Boolean);
    /// Like PwEntry.CreateBackup: appends a copy of the current state to the
    /// history and trims it (MaxItems / MaxSize; negative = unlimited).
    procedure CreateBackup(MaxItems: Integer; MaxSize: Int64);
    procedure MaintainBackups(MaxItems: Integer; MaxSize: Int64);
    /// Approximate size in bytes (fields, attachments, history).
    function Size: Int64;

    property Title: string index 0 read GetField write SetField;
    property UserName: string index 1 read GetField write SetField;
    property Password: string index 2 read GetField write SetField;
    property URL: string index 3 read GetField write SetField;
    property Notes: string index 4 read GetField write SetField;

    property Strings: TList<TPwStringItem> read FStrings;
    property Binaries: TList<TPwBinaryItem> read FBinaries;
    property CustomData: TList<TPwCustomItem> read FCustomData;
    property History: TObjectList<TPwEntry> read FHistory;
  end;

  TPwGroup = class
  private
    FGroups: TObjectList<TPwGroup>;
    FEntries: TObjectList<TPwEntry>;
    FCustomData: TList<TPwCustomItem>;
  public
    Uuid: TPwUuid;
    Name: string;
    Notes: string;
    IconID: Integer;
    CustomIconUuid: TPwUuid;
    Times: TPwTimes;
    IsExpanded: Boolean;
    DefaultAutoTypeSequence: string;
    /// Tri-state as in KeePass: 'null' (inherit), 'true' or 'false'.
    EnableAutoType: string;
    EnableSearching: string;
    LastTopVisibleEntry: TPwUuid;
    Tags: string;
    PreviousParentGroup: TPwUuid;
    /// Raw XML of unrecognised child elements, written back unchanged.
    Unknown: TStringList;
    Parent: TPwGroup;

    constructor Create;
    destructor Destroy; override;

    function AddGroup(const AName: string = ''): TPwGroup;
    function AddEntry: TPwEntry;
    /// Like AddGroup/AddEntry, but with a new UUID and fresh times.
    function AddNewGroup(const AName: string): TPwGroup;
    function AddNewEntry: TPwEntry;
    procedure Touch(Modified: Boolean);
    function IsDescendantOf(Other: TPwGroup): Boolean;
    /// Moves the entry/group here (group: refused if Dest is the group itself or
    /// one of its descendants); updates LocationChanged.
    function MoveEntryHere(E: TPwEntry): Boolean;
    function MoveGroupHere(G: TPwGroup): Boolean;
    function FindEntry(const AUuid: TPwUuid; Recursive: Boolean = True): TPwEntry;
    function FindGroup(const AUuid: TPwUuid; Recursive: Boolean = True): TPwGroup;
    function EntryCount(Recursive: Boolean = True): Integer;
    function GroupCount(Recursive: Boolean = True): Integer;

    property Groups: TObjectList<TPwGroup> read FGroups;
    property Entries: TObjectList<TPwEntry> read FEntries;
    property CustomData: TList<TPwCustomItem> read FCustomData;
  end;

  TPwDatabase = class
  private
    FRootGroup: TPwGroup;
    FDeletedObjects: TList<TPwDeletedObject>;
    FBinaries: TList<TProtectedBinary>;
    FCustomIcons: TList<TPwCustomIcon>;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Clear;
    function FindCustomIcon(const AUuid: TPwUuid; out Icon: TPwCustomIcon): Boolean;
    /// Permanently removes (and frees) the entry/group including its subtree and
    /// records the UUIDs in DeletedObjects.
    procedure DeleteEntry(E: TPwEntry);
    procedure DeleteGroup(G: TPwGroup);

    property RootGroup: TPwGroup read FRootGroup;
    property DeletedObjects: TList<TPwDeletedObject> read FDeletedObjects;
    /// Binary pool (KDBX3: Meta/Binaries, KDBX4: inner header); entries refer to it by index.
    property Binaries: TList<TProtectedBinary> read FBinaries;
    property CustomIcons: TList<TPwCustomIcon> read FCustomIcons;
  end;

function DecodeBase64(const S: string): TBytes;

/// Current time as UTC (KDBX times are stored in UTC).
function NowUtc: TDateTime;

/// Times for a new object: all set to now, no expiry.
function NewPwTimes: TPwTimes;

implementation

uses
  System.NetEncoding, System.DateUtils, KeePassLib.Crypto;

const
  StandardFieldKeys: array[0..4] of string = ('Title', 'UserName', 'Password', 'URL', 'Notes');

var
  MemoryPad: TBytes;

procedure ObfuscateInPlace(var Data: TBytes);
var
  I: Integer;
begin
  if System.Length(MemoryPad) = 0 then
    MemoryPad := RandomBytes(64);
  for I := 0 to High(Data) do
    Data[I] := Data[I] xor MemoryPad[I mod 64];
end;

function DecodeBase64(const S: string): TBytes;
var
  Clean: string;
begin
  Clean := S.Replace(#13, '').Replace(#10, '').Replace(' ', '').Replace(#9, '');
  if Clean = '' then
    Exit(nil);
  Result := TNetEncoding.Base64.DecodeStringToBytes(Clean);
end;

{ TPwUuid }

class function TPwUuid.Empty: TPwUuid;
begin
  FillChar(Result, SizeOf(Result), 0);
end;

class function TPwUuid.NewRandom: TPwUuid;
begin
  Result := FromBytes(RandomBytes(16));
end;

class function TPwUuid.FromBytes(const B: TBytes): TPwUuid;
begin
  Result := Empty;
  if System.Length(B) = 16 then
    Move(B[0], Result.Bytes[0], 16);
end;

class function TPwUuid.FromBase64(const S: string): TPwUuid;
begin
  try
    Result := FromBytes(DecodeBase64(S));
  except
    Result := Empty;
  end;
end;

class function TPwUuid.FromHex(const S: string): TPwUuid;
var
  B: TBytes;
  Clean: string;
begin
  Result := Empty;
  Clean := S.Replace('-', '');
  if System.Length(Clean) <> 32 then
    Exit;
  SetLength(B, 16);
  if HexToBin(PChar(Clean), B, 16) = 16 then
    Result := FromBytes(B);
end;

function TPwUuid.ToBytes: TBytes;
begin
  SetLength(Result, 16);
  Move(Bytes[0], Result[0], 16);
end;

function TPwUuid.ToHex: string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to 15 do
    Result := Result + IntToHex(Bytes[I], 2);
end;

function TPwUuid.IsEmpty: Boolean;
var
  I: Integer;
begin
  for I := 0 to 15 do
    if Bytes[I] <> 0 then
      Exit(False);
  Result := True;
end;

function TPwUuid.Equals(const Other: TPwUuid): Boolean;
begin
  Result := CompareMem(@Bytes[0], @Other.Bytes[0], 16);
end;

{ TProtectedValue }

class function TProtectedValue.Create(const Data: TBytes;
  IsProtected: Boolean): TProtectedValue;
begin
  Result.FData := Copy(Data);
  Result.FProtected := IsProtected;
  if IsProtected then
    ObfuscateInPlace(Result.FData);
end;

class function TProtectedValue.FromString(const S: string;
  IsProtected: Boolean): TProtectedValue;
begin
  Result := Create(TEncoding.UTF8.GetBytes(S), IsProtected);
end;

function TProtectedValue.GetBytes: TBytes;
begin
  Result := Copy(FData);
  if FProtected then
    ObfuscateInPlace(Result);
end;

function TProtectedValue.ContentEquals(const Other: TProtectedValue): Boolean;
var
  A, B: TBytes;
begin
  if FProtected <> Other.FProtected then
    Exit(False);
  A := GetBytes;
  B := Other.GetBytes;
  try
    Result := (System.Length(A) = System.Length(B)) and
      ((System.Length(A) = 0) or CompareMem(@A[0], @B[0], System.Length(A)));
  finally
    WipeBytes(A);
    WipeBytes(B);
  end;
end;

function TProtectedValue.AsString: string;
var
  B: TBytes;
begin
  B := GetBytes;
  try
    Result := TEncoding.UTF8.GetString(B);
  finally
    WipeBytes(B);
  end;
end;

function TProtectedValue.Length: Integer;
begin
  Result := System.Length(FData);
end;

{ TPwEntry }

constructor TPwEntry.Create;
begin
  inherited;
  FStrings := TList<TPwStringItem>.Create;
  FBinaries := TList<TPwBinaryItem>.Create;
  FCustomData := TList<TPwCustomItem>.Create;
  FHistory := TObjectList<TPwEntry>.Create(True);
  Unknown := TStringList.Create;
  PreviousParentGroup := TPwUuid.Empty;
  Uuid := TPwUuid.Empty;
  CustomIconUuid := TPwUuid.Empty;
  AutoType.Enabled := True;
  AutoType.DataTransferObfuscation := 0;
end;

destructor TPwEntry.Destroy;
begin
  Unknown.Free;
  FHistory.Free;
  FCustomData.Free;
  FBinaries.Free;
  FStrings.Free;
  inherited;
end;

function TPwEntry.IndexOfString(const Key: string): Integer;
var
  I: Integer;
begin
  for I := 0 to FStrings.Count - 1 do
    if FStrings[I].Key = Key then
      Exit(I);
  Result := -1;
end;

function TPwEntry.IndexOfBinary(const Key: string): Integer;
var
  I: Integer;
begin
  for I := 0 to FBinaries.Count - 1 do
    if FBinaries[I].Key = Key then
      Exit(I);
  Result := -1;
end;

function TPwEntry.HasString(const Key: string): Boolean;
begin
  Result := IndexOfString(Key) >= 0;
end;

function TPwEntry.GetString(const Key: string): TProtectedString;
var
  I: Integer;
begin
  I := IndexOfString(Key);
  if I < 0 then
    Result := TProtectedString.FromString('', False)
  else
    Result := FStrings[I].Value;
end;

procedure TPwEntry.SetString(const Key: string; const Value: TProtectedString);
var
  Item: TPwStringItem;
  I: Integer;
begin
  Item.Key := Key;
  Item.Value := Value;
  I := IndexOfString(Key);
  if I < 0 then
    FStrings.Add(Item)
  else
    FStrings[I] := Item;
end;

function TPwEntry.GetField(Index: Integer): string;
begin
  Result := GetString(StandardFieldKeys[Index]).AsString;
end;

procedure TPwEntry.SetField(Index: Integer; const Value: string);
var
  Prot: Boolean;
begin
  // keep the protection flag of an existing field; new passwords are protected
  if HasString(StandardFieldKeys[Index]) then
    Prot := GetString(StandardFieldKeys[Index]).IsProtected
  else
    Prot := Index = 2;
  SetString(StandardFieldKeys[Index], TProtectedString.FromString(Value, Prot));
end;

function TPwEntry.FindBinary(const Key: string; out Value: TProtectedBinary): Boolean;
var
  I: Integer;
begin
  I := IndexOfBinary(Key);
  Result := I >= 0;
  if Result then
    Value := FBinaries[I].Value;
end;

procedure TPwEntry.SetBinary(const Key: string; const Value: TProtectedBinary);
var
  Item: TPwBinaryItem;
  I: Integer;
begin
  Item.Key := Key;
  Item.Value := Value;
  I := IndexOfBinary(Key);
  if I < 0 then
    FBinaries.Add(Item)
  else
    FBinaries[I] := Item;
end;

{ TPwEntry helpers }

function NowUtc: TDateTime;
begin
  Result := TTimeZone.Local.ToUniversalTime(Now);
end;

function NewPwTimes: TPwTimes;
var
  N: TDateTime;
begin
  N := NowUtc;
  FillChar(Result, SizeOf(Result), 0);
  Result.CreationTime := N;
  Result.LastModificationTime := N;
  Result.LastAccessTime := N;
  Result.ExpiryTime := N;
  Result.LocationChanged := N;
end;

procedure TPwEntry.RemoveString(const Key: string);
var
  I: Integer;
begin
  I := IndexOfString(Key);
  if I >= 0 then
    FStrings.Delete(I);
end;

procedure TPwEntry.RemoveBinary(const Key: string);
var
  I: Integer;
begin
  I := IndexOfBinary(Key);
  if I >= 0 then
    FBinaries.Delete(I);
end;

procedure CopyEntryContent(Src, Dst: TPwEntry);
var
  S: TPwStringItem;
  B: TPwBinaryItem;
begin
  Dst.Strings.Clear;
  for S in Src.Strings do
    Dst.Strings.Add(S);
  Dst.Binaries.Clear;
  for B in Src.Binaries do
    Dst.Binaries.Add(B);
  Dst.IconID := Src.IconID;
  Dst.CustomIconUuid := Src.CustomIconUuid;
  Dst.ForegroundColor := Src.ForegroundColor;
  Dst.BackgroundColor := Src.BackgroundColor;
  Dst.OverrideURL := Src.OverrideURL;
  Dst.Tags := Src.Tags;
  Dst.AutoType := Src.AutoType;
  Dst.Times.Expires := Src.Times.Expires;
  Dst.Times.ExpiryTime := Src.Times.ExpiryTime;
end;

function TPwEntry.CloneDeep(WithHistory: Boolean): TPwEntry;
var
  H: TPwEntry;
begin
  Result := TPwEntry.Create;
  CopyEntryContent(Self, Result);
  Result.CustomData.AddRange(CustomData);
  Result.PreviousParentGroup := PreviousParentGroup;
  Result.QualityCheck := QualityCheck;
  Result.Unknown.AddStrings(Unknown);
  Result.Uuid := Uuid;
  Result.Times := Times;
  Result.Parent := Parent;
  if WithHistory then
    for H in FHistory do
      Result.History.Add(H.CloneDeep(False));
end;

procedure TPwEntry.AssignContent(Source: TPwEntry);
begin
  CopyEntryContent(Source, Self);
end;

function TPwEntry.ContentEquals(Source: TPwEntry): Boolean;
var
  I, J: Integer;
  Found: Boolean;
begin
  Result := False;
  if (FStrings.Count <> Source.Strings.Count) or (FBinaries.Count <> Source.Binaries.Count) then
    Exit;
  for I := 0 to FStrings.Count - 1 do
  begin
    Found := False;
    for J := 0 to Source.Strings.Count - 1 do
      if Source.Strings[J].Key = FStrings[I].Key then
      begin
        Found := Source.Strings[J].Value.ContentEquals(FStrings[I].Value);
        Break;
      end;
    if not Found then
      Exit;
  end;
  for I := 0 to FBinaries.Count - 1 do
  begin
    Found := False;
    for J := 0 to Source.Binaries.Count - 1 do
      if Source.Binaries[J].Key = FBinaries[I].Key then
      begin
        Found := Source.Binaries[J].Value.ContentEquals(FBinaries[I].Value);
        Break;
      end;
    if not Found then
      Exit;
  end;
  Result := (IconID = Source.IconID) and CustomIconUuid.Equals(Source.CustomIconUuid) and
    (ForegroundColor = Source.ForegroundColor) and (BackgroundColor = Source.BackgroundColor) and
    (OverrideURL = Source.OverrideURL) and (Tags = Source.Tags) and
    (Times.Expires = Source.Times.Expires) and
    (not Times.Expires or (Times.ExpiryTime = Source.Times.ExpiryTime)) and
    (AutoType.Enabled = Source.AutoType.Enabled) and
    (AutoType.DefaultSequence = Source.AutoType.DefaultSequence) and
    (System.Length(AutoType.Associations) = System.Length(Source.AutoType.Associations));
end;

procedure TPwEntry.Touch(Modified: Boolean);
begin
  Times.LastAccessTime := NowUtc;
  if Modified then
    Times.LastModificationTime := Times.LastAccessTime;
  Inc(Times.UsageCount);
end;

function TPwEntry.Size: Int64;
var
  S: TPwStringItem;
  B: TPwBinaryItem;
  H: TPwEntry;
begin
  Result := 128;
  for S in FStrings do
    Inc(Result, TEncoding.UTF8.GetByteCount(S.Key) + S.Value.Length);
  for B in FBinaries do
    Inc(Result, TEncoding.UTF8.GetByteCount(B.Key) + B.Value.Length);
  for H in FHistory do
    Inc(Result, H.Size);
end;

procedure TPwEntry.CreateBackup(MaxItems: Integer; MaxSize: Int64);
begin
  FHistory.Add(CloneDeep(False));
  MaintainBackups(MaxItems, MaxSize);
end;

procedure TPwEntry.MaintainBackups(MaxItems: Integer; MaxSize: Int64);
var
  I, Oldest: Integer;
  Total: Int64;
  H: TPwEntry;
begin
  if MaxItems >= 0 then
    while FHistory.Count > MaxItems do
      FHistory.Delete(0);
  if MaxSize >= 0 then
    while FHistory.Count > 0 do
    begin
      Total := 0;
      for H in FHistory do
        Inc(Total, H.Size);
      if Total <= MaxSize then
        Break;
      // remove the oldest backup (lowest modification time)
      Oldest := 0;
      for I := 1 to FHistory.Count - 1 do
        if FHistory[I].Times.LastModificationTime < FHistory[Oldest].Times.LastModificationTime then
          Oldest := I;
      FHistory.Delete(Oldest);
    end;
end;

{ TPwGroup }

function TPwGroup.AddNewGroup(const AName: string): TPwGroup;
begin
  Result := AddGroup(AName);
  Result.Uuid := TPwUuid.NewRandom;
  Result.Times := NewPwTimes;
end;

function TPwGroup.AddNewEntry: TPwEntry;
begin
  Result := AddEntry;
  Result.Uuid := TPwUuid.NewRandom;
  Result.Times := NewPwTimes;
end;

procedure TPwGroup.Touch(Modified: Boolean);
begin
  Times.LastAccessTime := NowUtc;
  if Modified then
    Times.LastModificationTime := Times.LastAccessTime;
  Inc(Times.UsageCount);
end;

function TPwGroup.IsDescendantOf(Other: TPwGroup): Boolean;
var
  G: TPwGroup;
begin
  G := Parent;
  while G <> nil do
  begin
    if G = Other then
      Exit(True);
    G := G.Parent;
  end;
  Result := False;
end;

function TPwGroup.MoveEntryHere(E: TPwEntry): Boolean;
var
  Old: TPwGroup;
begin
  Old := TPwGroup(E.Parent);
  Result := (Old <> nil) and (Old <> Self);
  if not Result then
    Exit;
  E.PreviousParentGroup := Old.Uuid;
  Old.Entries.Extract(E);
  FEntries.Add(E);
  E.Parent := Self;
  E.Times.LocationChanged := NowUtc;
end;

function TPwGroup.MoveGroupHere(G: TPwGroup): Boolean;
var
  Old: TPwGroup;
begin
  Old := G.Parent;
  Result := (Old <> nil) and (Old <> Self) and (G <> Self) and not IsDescendantOf(G);
  if not Result then
    Exit;
  G.PreviousParentGroup := Old.Uuid;
  Old.Groups.Extract(G);
  FGroups.Add(G);
  G.Parent := Self;
  G.Times.LocationChanged := NowUtc;
end;

{ TPwGroup }

constructor TPwGroup.Create;
begin
  inherited;
  FGroups := TObjectList<TPwGroup>.Create(True);
  FEntries := TObjectList<TPwEntry>.Create(True);
  FCustomData := TList<TPwCustomItem>.Create;
  Unknown := TStringList.Create;
  PreviousParentGroup := TPwUuid.Empty;
  Uuid := TPwUuid.Empty;
  CustomIconUuid := TPwUuid.Empty;
  LastTopVisibleEntry := TPwUuid.Empty;
  IsExpanded := True;
  EnableAutoType := 'null';
  EnableSearching := 'null';
end;

destructor TPwGroup.Destroy;
begin
  Unknown.Free;
  FCustomData.Free;
  FEntries.Free;
  FGroups.Free;
  inherited;
end;

function TPwGroup.AddGroup(const AName: string): TPwGroup;
begin
  Result := TPwGroup.Create;
  Result.Name := AName;
  Result.Parent := Self;
  FGroups.Add(Result);
end;

function TPwGroup.AddEntry: TPwEntry;
begin
  Result := TPwEntry.Create;
  Result.Parent := Self;
  FEntries.Add(Result);
end;

function TPwGroup.FindEntry(const AUuid: TPwUuid; Recursive: Boolean): TPwEntry;
var
  E: TPwEntry;
  G: TPwGroup;
begin
  for E in FEntries do
    if E.Uuid.Equals(AUuid) then
      Exit(E);
  if Recursive then
    for G in FGroups do
    begin
      Result := G.FindEntry(AUuid, True);
      if Result <> nil then
        Exit;
    end;
  Result := nil;
end;

function TPwGroup.FindGroup(const AUuid: TPwUuid; Recursive: Boolean): TPwGroup;
var
  G: TPwGroup;
begin
  if Uuid.Equals(AUuid) then
    Exit(Self);
  for G in FGroups do
  begin
    if Recursive then
      Result := G.FindGroup(AUuid, True)
    else if G.Uuid.Equals(AUuid) then
      Result := G
    else
      Result := nil;
    if Result <> nil then
      Exit;
  end;
  Result := nil;
end;

function TPwGroup.EntryCount(Recursive: Boolean): Integer;
var
  G: TPwGroup;
begin
  Result := FEntries.Count;
  if Recursive then
    for G in FGroups do
      Inc(Result, G.EntryCount(True));
end;

function TPwGroup.GroupCount(Recursive: Boolean): Integer;
var
  G: TPwGroup;
begin
  Result := FGroups.Count;
  if Recursive then
    for G in FGroups do
      Inc(Result, G.GroupCount(True));
end;

{ TPwDatabase }

constructor TPwDatabase.Create;
begin
  inherited;
  FRootGroup := TPwGroup.Create;
  FDeletedObjects := TList<TPwDeletedObject>.Create;
  FBinaries := TList<TProtectedBinary>.Create;
  FCustomIcons := TList<TPwCustomIcon>.Create;
end;

destructor TPwDatabase.Destroy;
begin
  FCustomIcons.Free;
  FBinaries.Free;
  FDeletedObjects.Free;
  FRootGroup.Free;
  inherited;
end;

procedure TPwDatabase.Clear;
begin
  FreeAndNil(FRootGroup);
  FRootGroup := TPwGroup.Create;
  FDeletedObjects.Clear;
  FBinaries.Clear;
  FCustomIcons.Clear;
end;

function TPwDatabase.FindCustomIcon(const AUuid: TPwUuid; out Icon: TPwCustomIcon): Boolean;
var
  I: Integer;
begin
  for I := 0 to FCustomIcons.Count - 1 do
    if FCustomIcons[I].Uuid.Equals(AUuid) then
    begin
      Icon := FCustomIcons[I];
      Exit(True);
    end;
  Result := False;
end;

procedure TPwDatabase.DeleteEntry(E: TPwEntry);
var
  D: TPwDeletedObject;
  P: TPwGroup;
begin
  P := TPwGroup(E.Parent);
  D.Uuid := E.Uuid;
  D.DeletionTime := NowUtc;
  FDeletedObjects.Add(D);
  if P <> nil then
    P.Entries.Remove(E)
  else
    E.Free;
end;

procedure TPwDatabase.DeleteGroup(G: TPwGroup);

  procedure Record_(X: TPwGroup);
  var
    D: TPwDeletedObject;
    E: TPwEntry;
    S: TPwGroup;
  begin
    D.DeletionTime := NowUtc;
    for E in X.Entries do
    begin
      D.Uuid := E.Uuid;
      FDeletedObjects.Add(D);
    end;
    for S in X.Groups do
      Record_(S);
    D.Uuid := X.Uuid;
    FDeletedObjects.Add(D);
  end;

begin
  if G.Parent = nil then
    raise EInvalidOperation.Create('The root group cannot be deleted.');
  Record_(G);
  G.Parent.Groups.Remove(G);
end;

end.

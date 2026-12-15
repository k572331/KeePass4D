unit KeePassLib;

{$SCOPEDENUMS ON}
{$WARN SYMBOL_PLATFORM OFF}

interface

uses
  Winapi.Windows, System.Types, System.SysUtils, System.Classes, System.Hash,
  Vcl.Dialogs, System.UITypes, System.Generics.Collections, KeePassLib.Model, KeePassLib.Crypto;

const
  DefaultTransformRounds = 6000;

resourcestring
  SFailedToParseKeePassXml = 'Failed to parse KeePass XML.';
  SArgument_ArrayCannotBeEmty = 'Array ''%s'' cannot be empty.';
  SArgument_ArraysMustBeTheSameSize = 'Arrays must be the same size.';

type
  EKdbxError = class(Exception);
  EKdbxPasswordError = class(EKdbxError);

  TPwCompressionAlgorithm = (None, GZip);

  TCrsAlgorithm = (None, ArcFourVariant, Salsa20, ChaCha20);

  TMemoryProtectionMode = (ProtectTitle, ProtectUserName, ProtectPassword, ProtectURL, ProtectNotes);

  TMemoryProtection = set of TMemoryProtectionMode;

  TKdfKind = (AesKdf, Argon2d, Argon2id);

/// Number of AES-KDF rounds that take about TargetMs milliseconds on this machine.
function CalibrateAesRounds(TargetMs: Cardinal = 1000): UInt64;
/// Argon2 iteration count (>= 1) for about TargetMs milliseconds with the given
/// memory (bytes) and parallelism.
function CalibrateArgon2Iterations(Kind: TKdfKind; Memory: UInt64; Parallelism: UInt32;
  TargetMs: Cardinal = 1000): UInt64;

type
  TKdbxFile = class
  private
    FStream: TStream;
    FOwnsStream: Boolean;
    FUserAccountKey: Boolean;
    FFileData: TBytes;
    FVersion: UInt32;
    FHeaderEnd: Integer;
    FKdfUuid: TPwUuid;
    FKdfParams: TBytes;
    FInnerStreamKey: TBytes;
    FDatabase: TPwDatabase;
    FDataCipherUuid: TPwUuid;
    FCompressionAlgorithm: TPwCompressionAlgorithm;
    FMasterSeed: TBytes;
    FTransformSeed: TBytes;
    FTransformRounds: UInt64;
    FArgonParallelism: UInt32;
    FArgonMemory: UInt64;
    FArgonIterations: UInt64;
    FArgonVersion: UInt32;
    FEncryptionIV: TBytes;
    FProtectedStreamKey: TBytes;
    FStreamStartBytes: TBytes;
    FInnerRandomStreamID: UInt32;
    FHashOfHeader: TBytes;
    FGenerator: string;
    FName: string;
    FNameChanged: TDateTime;
    FDescription: TStringList;
    FDescriptionChanged: TDateTime;
    FDefaultUserName: string;
    FDefaultUsernameChanged: TDateTime;
    FMaintenanceHistoryDays: Cardinal;
    FColor: TColor;
    FMasterKeyChanged: TDateTime;
    FMasterKeyChangeRec: Int64;
    FMasterKeyChangeForce: Int64;
    FMemoryProtection: TMemoryProtection;
    FRecycleBinEnabled: Boolean;
    FRecycleBinUUID: TGUID;
    FRecycleBinChanged: TDateTime;
    FEntryTemplatesGroup: TGUID;
    FEntryTemplatesGroupChanged: TDateTime;
    FHistoryMaxItems: Integer;
    FHistoryMaxSize: Int64;
    FLastSelectedGroup: TGUID;
    FLastTopVisibleGroup: TGUID;
    FCustomData: TDictionary<string, string>;
    FUnknownMeta: TStringList;
    FUnknownRoot: TStringList;
    FUnknownFile: TStringList;
    FPublicCustomData: TBytes;
    FColorSet: Boolean;
    FLoadedVersion: UInt32;
    FIsOpen: Boolean;
    FPlainXml: Boolean;
    function GetGenerator: string;
    procedure SetGenerator(const Value: string);
    function GetName: string;
    procedure SetName(const Value: string);
    function GetNameChanged: TDateTime;
    function GetDescription: TStringList;
    function GetDescriptionChanged: TDateTime;
    procedure OnDescriptionChanged(Sender: TObject);
    function GetDefaultUserName: string;
    procedure SetDefaultUserName(const Value: string);
    function GetDefaultUsernameChanged: TDateTime;
    function GetMaintenanceHistoryDays: Cardinal;
    procedure SetMaintenanceHistoryDays(const Value: Cardinal);
    function GetColor: TColor;
    procedure SetColor(const Value: TColor);
    function GetMasterKeyChanged: TDateTime;
    function GetMasterKeyChangeRec: Int64;
    procedure SetMasterKeyChangeRec(const Value: Int64);
    function GetMasterKeyChangeForce: Int64;
    procedure SetMasterKeyChangeForce(const Value: Int64);
    function GetMemoryProtection: TMemoryProtection;
    procedure SetMemoryProtection(const Value: TMemoryProtection);
    function GetRecycleBinEnabled: Boolean;
    procedure SetRecycleBinEnabled(const Value: Boolean);
    function GetRecycleBinUUID: TGUID;
    procedure SetRecycleBinUUID(const Value: TGUID);
    function GetRecycleBinChanged: TDateTime;
    function GetEntryTemplatesGroup: TGUID;
    procedure SetEntryTemplatesGroup(const Value: TGUID);
    function GetEntryTemplatesGroupChanged: TDateTime;
    function GetHistoryMaxItems: Integer;
    procedure SetHistoryMaxItems(const Value: Integer);
    function GetHistoryMaxSize: Int64;
    procedure SetHistoryMaxSize(const Value: Int64);
    function GetLastSelectedGroup: TGUID;
    procedure SetLastSelectedGroup(const Value: TGUID);
    function GetLastTopVisibleGroup: TGUID;
    procedure SetLastTopVisibleGroup(const Value: TGUID);
    function GetCustomData: TDictionary<string, string>;

    procedure ReadHeader;
    function GetCompositeKey(const APassword, AKeyFile: string): TBytes;
    function TransformKey(const CompositeKey: TBytes): TBytes;
    function GetMasterKey(const MasterSeed, TransformedKey: TBytes): TBytes;
    function DecryptPayload3(const MasterKey: TBytes): TBytes;
    function DecryptPayload4(const MasterKey, TransformedKey: TBytes): TBytes;
    function DecryptCipher(const MasterKey, Data: TBytes): TBytes;
    function ParseInnerHeader(const Data: TBytes; var Pos: Integer;
      InnerBinaries: TList<TProtectedBinary>): Boolean;
    procedure Deserialize(const Payload: TBytes; InnerStart: Integer);
    function SerializeXml(Inner: TKeyStream; Pool: TList<TProtectedBinary>): string;
    function GetIsOpen: Boolean;
    function GetUseChaCha20: Boolean;
    procedure SetUseChaCha20(const Value: Boolean);
    function GetUseGZip: Boolean;
    procedure SetUseGZip(const Value: Boolean);
    function GetUseArgon2: Boolean;
    procedure SetUseArgon2(const Value: Boolean);
    function GetKdfKind: TKdfKind;
    procedure SetKdfKind(const Value: TKdfKind);
    procedure SetKdfRounds(const Value: UInt64);
    function GetTargetMajor: Integer;
    procedure SetTargetMajor(const Value: Integer);

  public
    property Generator: string read GetGenerator write SetGenerator;
    property Name: string read GetName write SetName;
    property NameChanged: TDateTime read GetNameChanged;
    property Description: TStringList read GetDescription;
    property DescriptionChanged: TDateTime read GetDescriptionChanged;
    property DefaultUserName: string read GetDefaultUserName write SetDefaultUserName;
    property DefaultUsernameChanged: TDateTime read GetDefaultUsernameChanged;
    property MaintenanceHistoryDays: Cardinal read GetMaintenanceHistoryDays write SetMaintenanceHistoryDays;
    property Color: TColor read GetColor write SetColor;
    property MasterKeyChanged: TDateTime read GetMasterKeyChanged;
    property MasterKeyChangeRec: Int64 read GetMasterKeyChangeRec write SetMasterKeyChangeRec;
    property MasterKeyChangeForce: Int64 read GetMasterKeyChangeForce write SetMasterKeyChangeForce;
    property TMemoryProtection: TMemoryProtection read GetMemoryProtection write SetMemoryProtection;
    property Database: TPwDatabase read FDatabase;
    property Version: UInt32 read FVersion;
    /// True if the last save had to write a newer KDBX version than the one that was
    /// loaded (e.g. KDBX 3 with Argon2/ChaCha20 selected is written as 4.1).
    function VersionUpgraded: Boolean;
    property RecycleBinEnabled: Boolean read GetRecycleBinEnabled write SetRecycleBinEnabled;
    property RecycleBinUUID: TGUID read GetRecycleBinUUID write SetRecycleBinUUID;
    property RecycleBinChanged: TDateTime read GetRecycleBinChanged;
    property EntryTemplatesGroup: TGUID read GetEntryTemplatesGroup write SetEntryTemplatesGroup;
    property EntryTemplatesGroupChanged: TDateTime read GetEntryTemplatesGroupChanged;
    property HistoryMaxItems: Integer read GetHistoryMaxItems write SetHistoryMaxItems;
    property HistoryMaxSize: Int64 read GetHistoryMaxSize write SetHistoryMaxSize;
    property LastSelectedGroup: TGUID read GetLastSelectedGroup write SetLastSelectedGroup;
    property LastTopVisibleGroup: TGUID read GetLastTopVisibleGroup write SetLastTopVisibleGroup;
    property CustomData: TDictionary<string, string> read GetCustomData;
    /// Raw XML of unrecognised Meta / Root / KeePassFile children (kept on save).
    property UnknownMeta: TStringList read FUnknownMeta;
    property UnknownRoot: TStringList read FUnknownRoot;
    property UnknownFile: TStringList read FUnknownFile;
    property IsOpen: Boolean read GetIsOpen;
    /// Output settings used by SaveToStream (set from the loaded file).
    property UseChaCha20: Boolean read GetUseChaCha20 write SetUseChaCha20;
    property UseGZip: Boolean read GetUseGZip write SetUseGZip;
    property UseArgon2: Boolean read GetUseArgon2 write SetUseArgon2;
    /// Key derivation function and its parameters (used by the next save).
    property KdfKind: TKdfKind read GetKdfKind write SetKdfKind;
    property KdfRounds: UInt64 read FTransformRounds write SetKdfRounds;
    property Argon2Iterations: UInt64 read FArgonIterations write FArgonIterations;
    /// Argon2 memory in bytes.
    property Argon2Memory: UInt64 read FArgonMemory write FArgonMemory;
    property Argon2Parallelism: UInt32 read FArgonParallelism write FArgonParallelism;
    /// KDBX major version for the next save (3 or 4). 3 is only written when the
    /// cipher is AES-256 and the KDF is AES-KDF, otherwise 4.1 is written.
    property TargetMajor: Integer read GetTargetMajor write SetTargetMajor;
    /// Windows user account (DPAPI) is part of the composite key. Kept across Close
    /// so the same credentials can be used for a reload / save.
    property UserAccountKey: Boolean read FUserAccountKey write FUserAccountKey;

    constructor Create; overload;
    constructor Create(const APassword: string; Stream: TStream; AOwnsStream: Boolean = False); overload;
    procedure LoadFromStream(const APassword: string; Stream: TStream; AOwnsStream: Boolean = True; const AKeyFile: string = '');
    procedure LoadFromFile(const APassword: string; const FileName: string; AOwnStream: Boolean = True; const AKeyFile: string = '');
    procedure Close;
    /// Writes the database with freshly generated seeds, IV and KDF salt. The KDBX
    /// version of the loaded file is kept (3.x -> 3.1, 4.0 -> 4.0, 4.1 -> 4.1; new
    /// databases: 4.1). Cipher, compression and KDF settings are kept too (defaults for
    /// new databases: AES-256, GZip, Argon2d). KDBX 3 cannot store Argon2 or ChaCha20;
    /// if either is selected the file is written as 4.1 (see VersionUpgraded).
    procedure SaveToStream(const APassword: string; Stream: TStream; const AKeyFile: string = '');
    procedure SaveToFile(const APassword: string; const FileName: string; const AKeyFile: string = '');
    /// Writes the database as unencrypted KeePass XML 2.x (no protected values,
    /// binaries in Meta/Binaries), the format of KeePass "KeePass XML (2.x)" export.
    procedure SaveXmlToStream(Stream: TStream);
    /// Closes the current database and loads unencrypted KeePass XML 2.x.
    procedure LoadXmlFromStream(Stream: TStream);
    function GetSHA256(const Data: TBytes): TBytes;
    /// Closes the current database and starts an empty one (AES-256, GZip, Argon2d).
    procedure NewDatabase(const AName: string);
    /// Recycle bin group; created when missing and CreateIfMissing is set.
    function GetRecycleBin(CreateIfMissing: Boolean): TPwGroup;
    { Permanently deletes everything inside the recycle bin (recorded as deleted objects);
      returns the number of deleted entries and groups. The bin group itself is kept. }
    function EmptyRecycleBin: Integer;
    /// Moves the entry/group to the recycle bin (if enabled and not already in it),
    /// otherwise deletes it permanently. Returns True if it was deleted permanently.
    function DeleteEntry(E: TPwEntry): Boolean;
    function DeleteGroup(G: TPwGroup): Boolean;
    /// Applies an edited copy to Target: creates a history backup if the content
    /// changed (KeePass EntryForm behaviour) and updates the modification time.
    /// Returns True if something changed.
    function ApplyEntryEdit(Target, Edited: TPwEntry): Boolean;
    /// Call after the master key (password/key file) was changed.
    procedure MasterKeyChangedNow;
    /// Like PwDatabase.MergeInDbProperties: takes name, description, default user
    /// name, recycle bin and entry template settings and custom data from Source
    /// when they are newer (all of them when Force is set). Call after the groups
    /// were merged, because the group UUIDs are validated.
    procedure MergeMetaFrom(Source: TKdbxFile; Force: Boolean);
    destructor Destroy; override;
  end;

  TXorredBuffer = class
  private
    FData: TBytes;
    FXorPad: TBytes;
    function GetLength: NativeInt;
  public
    property Length: NativeInt read GetLength;
    constructor Create(ProtectedData: TBytes; XorPad: TBytes);
    function ReadPlainText: TBytes;
  end;

implementation

uses
  KeePassLib.Wincrypt, System.Security.Cryptography,
  KeePassLib.Keys, KeePassLib.Argon2, System.ZLib,
  Xml.XmlDoc, Xml.XmlDom, Xml.XmlIntf, System.Variants, System.DateUtils,
  Vcl.GraphUtil, System.NetEncoding, System.StrUtils, System.Diagnostics;

const
  kfEndOfHeader = 0;
	kfComment = 1;
	kfCipherID = 2;
	kfCompressionFlags = 3;
	kfMasterSeed = 4;
	kfTransformSeed = 5;
	kfTransformRounds = 6;
	kfEncryptionIV = 7;
	kfProtectedStreamKey = 8;
	kfStreamStartBytes = 9;
	kfInnerRandomStreamID = 10;
	kfKdfParameters = 11;
	kfPublicCustomData = 12;

type
  TAes256KeyBlob = record
    Header  : BLOBHEADER;
    KeySize : DWORD;
    KeyData : array[0..31] of Byte;
  end;

  TKdbxPayloadAreaBlockHeader = packed record
    ID      : DWORD;
    Hash    : packed array[0..31] of Byte;
    Size    : DWORD;
  end;

{ Helpers }

function NodeStr(Node: IXMLNode): string;
var
  I: Integer;
  C: IXMLNode;
begin
  Result := '';
  if Node = nil then
    Exit;
  for I := 0 to Node.ChildNodes.Count - 1 do
  begin
    C := Node.ChildNodes[I];
    if C.NodeType in [ntText, ntCData] then
      Result := Result + VarToStr(C.NodeValue);
  end;
end;

function ChildText(Node: IXMLNode; const Name: string): string;
begin
  Result := '';
  if Node <> nil then
    Result := NodeStr(Node.ChildNodes.FindNode(Name));
end;

function IsTrueAttr(Node: IXMLNode; const Name: string): Boolean;
begin
  Result := (Node <> nil) and Node.HasAttribute(Name) and
    SameText(VarToStr(Node.Attributes[Name]), 'True');
end;

function ParseKdbTime(const S: string; const Default: TDateTime = 0): TDateTime;
var
  T: string;
  B: TBytes;
  Secs: Int64;
begin
  T := Trim(S);
  if T = '' then
    Exit(Default);
  if Pos('-', T) > 0 then
    Exit(ISO8601ToDate(T));
  B := DecodeBase64(T);
  if Length(B) <> 8 then
    raise EKdbxError.Create('Invalid time value in database.');
  Move(B[0], Secs, 8);
  // KDBX 4: seconds since 0001-01-01 00:00:00 UTC
  Result := EncodeDate(1, 1, 1) + Secs / SecsPerDay;
end;

function GunzipBytes(const Data: TBytes): TBytes;
var
  Src: TBytesStream;
  Z: TZDecompressionStream;
  Dst: TBytesStream;
  Buf: TBytes;
  N: Integer;
begin
  if Length(Data) = 0 then
    Exit(nil);
  Src := TBytesStream.Create(Data);
  Dst := TBytesStream.Create;
  try
    // 15 + 16: gzip wrapper
    Z := TZDecompressionStream.Create(Src, 15 + 16);
    try
      SetLength(Buf, 65536);
      repeat
        N := Z.Read(Buf[0], Length(Buf));
        if N > 0 then
          Dst.WriteBuffer(Buf[0], N);
      until N = 0;
    finally
      Z.Free;
    end;
    Result := Copy(Dst.Bytes, 0, Dst.Size);
  finally
    Src.Free;
    Dst.Free;
  end;
end;

function ReadInt32At(const Data: TBytes; Pos: Integer): Integer;
begin
  Move(Data[Pos], Result, 4);
end;

// Decrypts all protected values in document order (inner random stream).
procedure DecryptProtectedValues(Node: IXMLNode; Stream: TKeyStream);
var
  I: Integer;
  C: IXMLNode;
  B: TBytes;
begin
  for I := 0 to Node.ChildNodes.Count - 1 do
  begin
    C := Node.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    if IsTrueAttr(C, 'Protected') then
    begin
      B := DecodeBase64(NodeStr(C));
      if Length(B) > 0 then
      begin
        Stream.XorBuffer(B);
        C.Text := TNetEncoding.Base64.EncodeBytesToString(B);
      end;
    end
    else
      DecryptProtectedValues(C, Stream);
  end;
end;

// Plain XML (no inner stream): values are text, the Protected flag is dropped.
procedure ClearProtectedFlags(Node: IXMLNode);
var
  I: Integer;
  C: IXMLNode;
begin
  for I := 0 to Node.ChildNodes.Count - 1 do
  begin
    C := Node.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    if IsTrueAttr(C, 'Protected') then
      C.Attributes['Protected'] := 'False';
    ClearProtectedFlags(C);
  end;
end;

function ValueOf(V: IXMLNode; Pool: TList<TProtectedBinary>; IsBinary: Boolean): TProtectedValue;
var
  Data: TBytes;
  Prot: Boolean;
  Idx: Integer;
begin
  if V = nil then
    Exit(TProtectedValue.Create(nil, False));
  if IsBinary and V.HasAttribute('Ref') then
  begin
    Idx := StrToIntDef(VarToStr(V.Attributes['Ref']), -1);
    if (Idx < 0) or (Idx >= Pool.Count) then
      raise EKdbxError.Create('Entry refers to a nonexistent binary.');
    Exit(Pool[Idx]);
  end;
  Prot := IsTrueAttr(V, 'Protected');
  if IsBinary then
  begin
    Data := DecodeBase64(NodeStr(V));
    if IsTrueAttr(V, 'Compressed') then
      Data := GunzipBytes(Data);
    Result := TProtectedValue.Create(Data, Prot);
  end
  else if Prot then
    Result := TProtectedValue.Create(DecodeBase64(NodeStr(V)), True)
  else
    Result := TProtectedValue.FromString(NodeStr(V), False);
end;

procedure ParseTimes(N: IXMLNode; var T: TPwTimes);
begin
  if N = nil then
    Exit;
  T.CreationTime := ParseKdbTime(ChildText(N, 'CreationTime'));
  T.LastModificationTime := ParseKdbTime(ChildText(N, 'LastModificationTime'));
  T.LastAccessTime := ParseKdbTime(ChildText(N, 'LastAccessTime'));
  T.ExpiryTime := ParseKdbTime(ChildText(N, 'ExpiryTime'));
  T.Expires := SameText(ChildText(N, 'Expires'), 'True');
  T.UsageCount := StrToInt64Def(ChildText(N, 'UsageCount'), 0);
  T.LocationChanged := ParseKdbTime(ChildText(N, 'LocationChanged'));
end;

procedure ParseCustomItems(N: IXMLNode; List: TList<TPwCustomItem>);
var
  I: Integer;
  C: IXMLNode;
  Item: TPwCustomItem;
begin
  for I := 0 to N.ChildNodes.Count - 1 do
  begin
    C := N.ChildNodes[I];
    if (C.NodeType <> ntElement) or (C.NodeName <> 'Item') then
      Continue;
    Item.Key := ChildText(C, 'Key');
    Item.Value := ChildText(C, 'Value');
    Item.LastModificationTime := ParseKdbTime(ChildText(C, 'LastModificationTime'));
    List.Add(Item);
  end;
end;

procedure ParseEntry(N: IXMLNode; E: TPwEntry; Pool: TList<TProtectedBinary>);
var
  I, J: Integer;
  C, D: IXMLNode;
  Name, Key: string;
  H: TPwEntry;
  A: TPwAutoTypeAssociation;
begin
  for I := 0 to N.ChildNodes.Count - 1 do
  begin
    C := N.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    Name := C.NodeName;
    if Name = 'UUID' then
      E.Uuid := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'IconID' then
      E.IconID := StrToIntDef(NodeStr(C), 0)
    else if Name = 'CustomIconUUID' then
      E.CustomIconUuid := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'ForegroundColor' then
      E.ForegroundColor := NodeStr(C)
    else if Name = 'BackgroundColor' then
      E.BackgroundColor := NodeStr(C)
    else if Name = 'OverrideURL' then
      E.OverrideURL := NodeStr(C)
    else if Name = 'Tags' then
      E.Tags := NodeStr(C)
    else if Name = 'Times' then
      ParseTimes(C, E.Times)
    else if Name = 'String' then
      E.SetString(ChildText(C, 'Key'), ValueOf(C.ChildNodes.FindNode('Value'), Pool, False))
    else if Name = 'Binary' then
      E.SetBinary(ChildText(C, 'Key'), ValueOf(C.ChildNodes.FindNode('Value'), Pool, True))
    else if Name = 'AutoType' then
    begin
      E.AutoType.Enabled := SameText(ChildText(C, 'Enabled'), 'True');
      E.AutoType.DataTransferObfuscation := StrToIntDef(ChildText(C, 'DataTransferObfuscation'), 0);
      E.AutoType.DefaultSequence := ChildText(C, 'DefaultSequence');
      for J := 0 to C.ChildNodes.Count - 1 do
      begin
        D := C.ChildNodes[J];
        if (D.NodeType = ntElement) and (D.NodeName = 'Association') then
        begin
          A.Window := ChildText(D, 'Window');
          A.KeystrokeSequence := ChildText(D, 'KeystrokeSequence');
          E.AutoType.Associations := E.AutoType.Associations + [A];
        end;
      end;
    end
    else if Name = 'History' then
    begin
      for J := 0 to C.ChildNodes.Count - 1 do
      begin
        D := C.ChildNodes[J];
        if (D.NodeType = ntElement) and (D.NodeName = 'Entry') then
        begin
          H := TPwEntry.Create;
          E.History.Add(H);
          H.Parent := E.Parent;
          ParseEntry(D, H, Pool);
        end;
      end;
    end
    else if Name = 'CustomData' then
      ParseCustomItems(C, E.CustomData)
    else if Name = 'PreviousParentGroup' then
      E.PreviousParentGroup := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'QualityCheck' then
      E.QualityCheck := NodeStr(C)
    else
      E.Unknown.Add(C.XML);
  end;
end;

procedure ParseGroup(N: IXMLNode; G: TPwGroup; Pool: TList<TProtectedBinary>);
var
  I: Integer;
  C: IXMLNode;
  Name: string;
  E: TPwEntry;
begin
  for I := 0 to N.ChildNodes.Count - 1 do
  begin
    C := N.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    Name := C.NodeName;
    if Name = 'UUID' then
      G.Uuid := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'Name' then
      G.Name := NodeStr(C)
    else if Name = 'Notes' then
      G.Notes := NodeStr(C)
    else if Name = 'IconID' then
      G.IconID := StrToIntDef(NodeStr(C), 0)
    else if Name = 'CustomIconUUID' then
      G.CustomIconUuid := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'Times' then
      ParseTimes(C, G.Times)
    else if Name = 'IsExpanded' then
      G.IsExpanded := SameText(NodeStr(C), 'True')
    else if Name = 'DefaultAutoTypeSequence' then
      G.DefaultAutoTypeSequence := NodeStr(C)
    else if Name = 'EnableAutoType' then
      G.EnableAutoType := LowerCase(NodeStr(C))
    else if Name = 'EnableSearching' then
      G.EnableSearching := LowerCase(NodeStr(C))
    else if Name = 'LastTopVisibleEntry' then
      G.LastTopVisibleEntry := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'Tags' then
      G.Tags := NodeStr(C)
    else if Name = 'PreviousParentGroup' then
      G.PreviousParentGroup := TPwUuid.FromBase64(NodeStr(C))
    else if Name = 'CustomData' then
      ParseCustomItems(C, G.CustomData)
    else if Name = 'Group' then
      ParseGroup(C, G.AddGroup, Pool)
    else if Name = 'Entry' then
    begin
      E := G.AddEntry;
      ParseEntry(C, E, Pool);
    end
    else
      G.Unknown.Add(C.XML);
  end;
end;

type
  TVariantDict = TDictionary<string, TBytes>;

function ParseVariantDict(const Data: TBytes): TVariantDict;
var
  P: Integer;
  T: Byte;
  NameLen, ValLen: Integer;
  Name: string;
  Ended: Boolean;
  Ver: Word;

  procedure Need(Count: Int64);
  begin
    if (Count < 0) or (P + Count > Length(Data)) then
      raise EKdbxError.Create('Invalid KDF parameters (variant dictionary truncated).');
  end;

begin
  Result := TVariantDict.Create;
  try
    P := 0;
    Need(2);
    Move(Data[0], Ver, 2);
    if (Ver and $FF00) <> $0100 then
      raise EKdbxError.Create('Unsupported KDF parameter dictionary version.');
    Inc(P, 2);
    Ended := False;
    while not Ended do
    begin
      Need(1);
      T := Data[P];
      Inc(P);
      if T = 0 then
        Break;
      Need(4);
      NameLen := ReadInt32At(Data, P);
      Inc(P, 4);
      Need(NameLen);
      Name := TEncoding.UTF8.GetString(Data, P, NameLen);
      Inc(P, NameLen);
      Need(4);
      ValLen := ReadInt32At(Data, P);
      Inc(P, 4);
      Need(ValLen);
      Result.AddOrSetValue(Name, Copy(Data, P, ValLen));
      Inc(P, ValLen);
    end;
  except
    Result.Free;
    raise;
  end;
end;

function DictBytes(D: TVariantDict; const Key: string; ExactLen: Integer = -1): TBytes;
begin
  if not D.TryGetValue(Key, Result) then
    Result := nil;
  if (ExactLen >= 0) and (Length(Result) <> ExactLen) then
    raise EKdbxError.CreateFmt('Invalid KDF parameter "%s".', [Key]);
end;

function DictUInt64(D: TVariantDict; const Key: string; Size: Integer; Default: UInt64; Required: Boolean): UInt64;
var
  B: TBytes;
begin
  if not D.TryGetValue(Key, B) then
  begin
    if Required then
      raise EKdbxError.CreateFmt('Missing KDF parameter "%s".', [Key]);
    Exit(Default);
  end;
  if Length(B) <> Size then
    raise EKdbxError.CreateFmt('Invalid KDF parameter "%s".', [Key]);
  Result := 0;
  Move(B[0], Result, Size);
end;

const
  UuidCipherAes = '31C1F2E6BF714350BE5805216AFC5AFF';
  UuidCipherChaCha20 = 'D6038A2B8B6F4CB5A524339A31DBB59A';
  UuidKdfAes = 'C9D9F39A628A4460BF740D08C18A4FEA';
  UuidKdfArgon2d = 'EF636DDF8C29444B91F7A9A403E30A0C';
  UuidKdfArgon2id = '9E298B1956DB4773B23DFC3EC6F0A1E6';
  FileVersion4 = $00040000;
  FileVersion3 = $00030000;
  KnownMetaElements: array[0..26] of string = ('Generator', 'HeaderHash', 'SettingsChanged',
    'DatabaseName', 'DatabaseNameChanged', 'DatabaseDescription', 'DatabaseDescriptionChanged',
    'DefaultUserName', 'DefaultUserNameChanged', 'MaintenanceHistoryDays', 'Color',
    'MasterKeyChanged', 'MasterKeyChangeRec', 'MasterKeyChangeForce', 'MemoryProtection',
    'CustomIcons', 'RecycleBinEnabled', 'RecycleBinUUID', 'RecycleBinChanged',
    'EntryTemplatesGroup', 'EntryTemplatesGroupChanged', 'HistoryMaxItems', 'HistoryMaxSize',
    'LastSelectedGroup', 'LastTopVisibleGroup', 'Binaries', 'CustomData');

{ TKdbxFile }

procedure TKdbxFile.Close;
var
  NowDate: TDateTime;
begin
  FIsOpen := False;

  NowDate := NowUtc;

  if FOwnsStream then
    FreeAndNil(FStream);
  FOwnsStream := False;

  FDataCipherUuid := TPwUuid.Empty;
  FCompressionAlgorithm := TPwCompressionAlgorithm.None;
  FVersion := 0;
  FHeaderEnd := 0;
  FKdfUuid := TPwUuid.Empty;
  WipeBytes(FKdfParams);
  FKdfParams := nil;
  WipeBytes(FInnerStreamKey);
  FInnerStreamKey := nil;
  FFileData := nil;
  FDatabase.Clear;

  WipeBytes(FMasterSeed);
  FMasterSeed := nil;

  WipeBytes(FTransformSeed);
  FTransformSeed := nil;

  FTransformRounds := 6000;
  FArgonParallelism := 2;
  FArgonMemory := UInt64(64) * 1024 * 1024;
  FArgonIterations := 2;
  FArgonVersion := Argon2Version13;

  WipeBytes(FEncryptionIV);
  FEncryptionIV := nil;

  WipeBytes(FProtectedStreamKey);
  FProtectedStreamKey := nil;

  WipeBytes(FStreamStartBytes);
  FStreamStartBytes := nil;

  FInnerRandomStreamID := 0;

  WipeBytes(FHashOfHeader);
  FHashOfHeader := nil;

  FGenerator := '';
  FName := '';
  FNameChanged := NowDate;
  FDescription.Clear;
  FDescriptionChanged := NowDate;
  FDefaultUserName := '';
  FDefaultUsernameChanged := NowDate;
  FMaintenanceHistoryDays := 365;
  FColor := 0;
  FMasterKeyChanged := NowDate;
  FMasterKeyChangeRec := -1;
  FMasterKeyChangeForce := -1;
  FMemoryProtection := [TMemoryProtectionMode.ProtectPassword];
  FRecycleBinEnabled := True;
  FRecycleBinUUID := TGUID.Empty;
  FRecycleBinChanged := NowDate;
  FEntryTemplatesGroup := TGUID.Empty;
  FEntryTemplatesGroupChanged := NowDate;
  FHistoryMaxItems := -1;
  FHistoryMaxSize := -1;
  FLastSelectedGroup := TGUID.Empty;
  FLastTopVisibleGroup := TGUID.Empty;
  FCustomData.Clear;
  FUnknownMeta.Clear;
  FUnknownRoot.Clear;
  FUnknownFile.Clear;
  FPublicCustomData := nil;
  FColorSet := False;
  FLoadedVersion := 0;
end;

function TKdbxFile.VersionUpgraded: Boolean;
begin
  Result := (FLoadedVersion <> 0) and ((FVersion shr 16) > (FLoadedVersion shr 16));
end;

constructor TKdbxFile.Create;
var
  DataStream      : TStream;
  CreationTime    : TDateTime;
begin
  inherited;

  CreationTime := NowUtc;
  FNameChanged := CreationTime;
  FDescription := TStringList.Create;
  FDescription.OnChange := OnDescriptionChanged;
  FDatabase := TPwDatabase.Create;
  FCustomData := TDictionary<string, string>.Create;
  FUnknownMeta := TStringList.Create;
  FUnknownRoot := TStringList.Create;
  FUnknownFile := TStringList.Create;

  DataStream := nil;
end;

constructor TKdbxFile.Create(const APassword: string; Stream: TStream; AOwnsStream: Boolean);
begin
  Create;

  LoadFromStream(APassword, Stream, AOwnsStream);
end;

procedure TKdbxFile.Deserialize(const Payload: TBytes; InnerStart: Integer);

  /// <summary>
  ///   Checks is given string is valid web color.
  /// </summary>
  function IsWebColorString(const WebColor: string): Boolean;
  var
    I: Integer;
  begin
    Result := False;

    if (Length(WebColor) < 6) or (Length(WebColor) > 7) then
      Exit;
    for I := 1 to Length(WebColor) do
      if not CharInSet(WebColor[I], ['#', 'a'..'f', 'A'..'F', '0'..'9']) then
        Exit;

    Result := True;
  end;

var
  Meta: IXMLNode;

  function MetaTime(const AName: string; const Default: TDateTime): TDateTime;
  begin
    Result := ParseKdbTime(ChildText(Meta, AName), Default);
  end;

  function MetaGuid(const AName: string): TGUID;
  var
    B: TBytes;
  begin
    B := DecodeBase64(ChildText(Meta, AName));
    if Length(B) = 16 then
      Result := TGUID.Create(B)
    else
      Result := TGUID.Empty;
  end;

  procedure ParseMetaBinaries(Node: IXMLNode);
  var
    I, Id: Integer;
    C: IXMLNode;
    Data: TBytes;
    Prot: Boolean;
  begin
    for I := 0 to Node.ChildNodes.Count - 1 do
    begin
      C := Node.ChildNodes[I];
      if (C.NodeType <> ntElement) or (C.NodeName <> 'Binary') then
        Continue;
      Id := StrToIntDef(VarToStr(C.Attributes['ID']), -1);
      if Id < 0 then
        raise EKdbxError.Create('Invalid binary ID in Meta/Binaries.');
      Data := DecodeBase64(NodeStr(C));
      if IsTrueAttr(C, 'Compressed') then
        Data := GunzipBytes(Data);
      Prot := IsTrueAttr(C, 'Protected');
      while FDatabase.Binaries.Count <= Id do
        FDatabase.Binaries.Add(TProtectedBinary.Create(nil, False));
      FDatabase.Binaries[Id] := TProtectedBinary.Create(Data, Prot);
    end;
  end;

  procedure ParseCustomIcons(Node: IXMLNode);
  var
    I: Integer;
    C: IXMLNode;
    Icon: TPwCustomIcon;
  begin
    for I := 0 to Node.ChildNodes.Count - 1 do
    begin
      C := Node.ChildNodes[I];
      if (C.NodeType <> ntElement) or (C.NodeName <> 'Icon') then
        Continue;
      Icon.Uuid := TPwUuid.FromBase64(ChildText(C, 'UUID'));
      Icon.Data := DecodeBase64(ChildText(C, 'Data'));
      Icon.Name := ChildText(C, 'Name');
      Icon.LastModificationTime := ParseKdbTime(ChildText(C, 'LastModificationTime'));
      FDatabase.CustomIcons.Add(Icon);
    end;
  end;

var
  Xml: IXMLDocument;
  XmlStream: TBytesStream;
  Root: IXMLNode;
  Node: IXMLNode;
  Inner: TKeyStream;
  MemoryProtectionNode: IXMLNode;
  vColor: OleVariant;
  OldNullStrictConvert: Boolean;
  I: Integer;
  Item: TPwDeletedObject;
  C: IXMLNode;
  Hash: TBytes;
begin
  Inner := nil;
  case FInnerRandomStreamID of
    0: if not FPlainXml then
         raise EKdbxError.CreateFmt('Unsupported inner random stream algorithm (ID %d).',
           [FInnerRandomStreamID]);
    2: Inner := TSalsa20.Create(SHA256(FInnerStreamKey),
         TBytes.Create($E8, $30, $09, $4B, $97, $20, $5D, $2A));
    3:
      begin
        Hash := SHA512(FInnerStreamKey);
        Inner := TChaCha20.Create(Copy(Hash, 0, 32), Copy(Hash, 32, 12));
      end;
  else
    raise EKdbxError.CreateFmt('Unsupported inner random stream algorithm (ID %d).',
      [FInnerRandomStreamID]);
  end;

  XmlStream := TBytesStream.Create(Copy(Payload, InnerStart, MaxInt));
  try
    Xml := TXMLDocument.Create(nil);
    Xml.LoadFromStream(XmlStream);
  finally
    XmlStream.Free;
  end;

  try
    Root := Xml.DocumentElement;
    if (Root = nil) or (Root.NodeName <> 'KeePassFile') then
      raise EKdbxError.Create(SFailedToParseKeePassXml);
    Meta := Root.ChildNodes.FindNode('Meta');
    if Meta = nil then
      raise EKdbxError.Create(SFailedToParseKeePassXml);

    if FPlainXml then
      ClearProtectedFlags(Root)
    else
      DecryptProtectedValues(Root, Inner);
  finally
    Inner.Free;
  end;

  OldNullStrictConvert := NullStrictConvert;
  try
    // To avoid exceptions when OleVariant value is Null.
    NullStrictConvert := False;

    Generator := ChildText(Meta, 'Generator');
    FName := ChildText(Meta, 'DatabaseName');
    FNameChanged := MetaTime('DatabaseNameChanged', FNameChanged);
    FDescription.Text := ChildText(Meta, 'DatabaseDescription');
    FDescriptionChanged := MetaTime('DatabaseDescriptionChanged', FDescriptionChanged);
    FDefaultUserName := ChildText(Meta, 'DefaultUserName');
    FDefaultUsernameChanged := MetaTime('DefaultUserNameChanged', FDefaultUsernameChanged);
    FMaintenanceHistoryDays := StrToUInt64Def(ChildText(Meta, 'MaintenanceHistoryDays'), 365);
    vColor := ChildText(Meta, 'Color');
    // To avoid exception when string is empty or in invalid format
    if IsWebColorString(vColor) then
    begin
      FColor := WebColorStrToColor(vColor);
      FColorSet := True;
    end;

    FMasterKeyChanged := MetaTime('MasterKeyChanged', FMasterKeyChanged);
    FMasterKeyChangeRec := StrToInt64Def(ChildText(Meta, 'MasterKeyChangeRec'), -1);
    FMasterKeyChangeForce := StrToInt64Def(ChildText(Meta, 'MasterKeyChangeForce'), -1);

    MemoryProtectionNode := Meta.ChildNodes.FindNode('MemoryProtection');
    if MemoryProtectionNode <> nil then
    begin
      FMemoryProtection := [];
      if StrToBoolDef(ChildText(MemoryProtectionNode, 'ProtectTitle'), False) then
        Include(FMemoryProtection, TMemoryProtectionMode.ProtectTitle);
      if StrToBoolDef(ChildText(MemoryProtectionNode, 'ProtectUserName'), False) then
        Include(FMemoryProtection, TMemoryProtectionMode.ProtectUserName);
      if StrToBoolDef(ChildText(MemoryProtectionNode, 'ProtectPassword'), True) then
        Include(FMemoryProtection, TMemoryProtectionMode.ProtectPassword);
      if StrToBoolDef(ChildText(MemoryProtectionNode, 'ProtectURL'), False) then
        Include(FMemoryProtection, TMemoryProtectionMode.ProtectURL);
      if StrToBoolDef(ChildText(MemoryProtectionNode, 'ProtectNotes'), False) then
        Include(FMemoryProtection, TMemoryProtectionMode.ProtectNotes);
    end;
    MemoryProtectionNode := nil;

    FRecycleBinEnabled := StrToBoolDef(ChildText(Meta, 'RecycleBinEnabled'), True);
    FRecycleBinUUID := MetaGuid('RecycleBinUUID');
    FRecycleBinChanged := MetaTime('RecycleBinChanged', FRecycleBinChanged);
    FEntryTemplatesGroup := MetaGuid('EntryTemplatesGroup');
    FEntryTemplatesGroupChanged := MetaTime('EntryTemplatesGroupChanged', FEntryTemplatesGroupChanged);
    FHistoryMaxItems := StrToIntDef(ChildText(Meta, 'HistoryMaxItems'), -1);
    FHistoryMaxSize := StrToInt64Def(ChildText(Meta, 'HistoryMaxSize'), -1);
    FLastSelectedGroup := MetaGuid('LastSelectedGroup');
    FLastTopVisibleGroup := MetaGuid('LastTopVisibleGroup');
  finally
    NullStrictConvert := OldNullStrictConvert;
  end;

  Node := Meta.ChildNodes.FindNode('Binaries');
  if Node <> nil then
    ParseMetaBinaries(Node);

  Node := Meta.ChildNodes.FindNode('CustomIcons');
  if Node <> nil then
    ParseCustomIcons(Node);

  Node := Meta.ChildNodes.FindNode('CustomData');
  if Node <> nil then
  begin
    for I := 0 to Node.ChildNodes.Count - 1 do
    begin
      C := Node.ChildNodes[I];
      if (C.NodeType = ntElement) and (C.NodeName = 'Item') then
        FCustomData.AddOrSetValue(ChildText(C, 'Key'), ChildText(C, 'Value'));
    end;
  end;

  Node := Root.ChildNodes.FindNode('Root');
  if Node = nil then
    raise EKdbxError.Create(SFailedToParseKeePassXml);

  for I := 0 to Meta.ChildNodes.Count - 1 do
  begin
    C := Meta.ChildNodes[I];
    if (C.NodeType = ntElement) and not MatchStr(C.NodeName, KnownMetaElements) then
      FUnknownMeta.Add(C.XML);
  end;
  for I := 0 to Root.ChildNodes.Count - 1 do
  begin
    C := Root.ChildNodes[I];
    if (C.NodeType = ntElement) and (C.NodeName <> 'Meta') and (C.NodeName <> 'Root') then
      FUnknownFile.Add(C.XML);
  end;

  for I := 0 to Node.ChildNodes.Count - 1 do
  begin
    C := Node.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    if C.NodeName = 'Group' then
      ParseGroup(C, FDatabase.RootGroup, FDatabase.Binaries)
    else if C.NodeName <> 'DeletedObjects' then
      FUnknownRoot.Add(C.XML)
    else
    begin
      var J: Integer;
      for J := 0 to C.ChildNodes.Count - 1 do
        if (C.ChildNodes[J].NodeType = ntElement) and (C.ChildNodes[J].NodeName = 'DeletedObject') then
        begin
          Item.Uuid := TPwUuid.FromBase64(ChildText(C.ChildNodes[J], 'UUID'));
          Item.DeletionTime := ParseKdbTime(ChildText(C.ChildNodes[J], 'DeletionTime'));
          FDatabase.DeletedObjects.Add(Item);
        end;
    end;
  end;
end;

destructor TKdbxFile.Destroy;
begin
  FDescription.Free;
  FUnknownMeta.Free;
  FUnknownRoot.Free;
  FUnknownFile.Free;
  FDatabase.Free;
  FCustomData.Free;

  if FOwnsStream then
    FStream.Free;

  inherited;
end;

function TKdbxFile.GetColor: TColor;
begin
  Result := FColor;
end;

function TKdbxFile.GetCompositeKey(const APassword, AKeyFile: string): TBytes;
var
  KeyData, UserData: TBytes;
begin
  if AKeyFile <> '' then
    KeyData := LoadKeyFile(AKeyFile);
  if FUserAccountKey then
    UserData := LoadUserAccountKey(False);
  try
    Result := BuildCompositeKey(APassword, APassword <> '', KeyData, AKeyFile <> '',
      UserData, FUserAccountKey);
  finally
    WipeBytes(KeyData);
    WipeBytes(UserData);
  end;
end;

function TKdbxFile.GetCustomData: TDictionary<string, string>;
begin
  Result := FCustomData;
end;

function TKdbxFile.GetDefaultUserName: string;
begin
  Result := FDefaultUserName;
end;

function TKdbxFile.GetDefaultUsernameChanged: TDateTime;
begin
  Result := FDefaultUsernameChanged;
end;

function TKdbxFile.GetDescription: TStringList;
begin
  Result := FDescription;
end;

function TKdbxFile.GetDescriptionChanged: TDateTime;
begin
  Result := FDescriptionChanged;
end;

function TKdbxFile.GetEntryTemplatesGroup: TGUID;
begin
  Result := FEntryTemplatesGroup;
end;

function TKdbxFile.GetEntryTemplatesGroupChanged: TDateTime;
begin
  Result := FEntryTemplatesGroupChanged;
end;

function TKdbxFile.GetGenerator: string;
begin
  Result := FGenerator;
end;

function TKdbxFile.GetHistoryMaxItems: Integer;
begin
  Result := FHistoryMaxItems;
end;

function TKdbxFile.GetHistoryMaxSize: Int64;
begin
  Result := FHistoryMaxSize;
end;

function TKdbxFile.GetIsOpen: Boolean;
begin
  Result := FIsOpen;
end;

function TKdbxFile.GetLastSelectedGroup: TGUID;
begin
  Result := FLastSelectedGroup;
end;

function TKdbxFile.GetLastTopVisibleGroup: TGUID;
begin
  Result := FLastTopVisibleGroup;
end;

function TKdbxFile.GetMaintenanceHistoryDays: Cardinal;
begin
  Result := FMaintenanceHistoryDays;
end;

function TKdbxFile.GetMasterKey(const MasterSeed,
  TransformedKey: TBytes): TBytes;
begin
  if Length(TransformedKey) <> 32 then
    raise EKdbxError.Create('Transformed key size <> 32 bytes.');
  if Length(MasterSeed) <> 32 then
    raise EKdbxError.Create('Master seed size <> 32 bytes.');

  Result := SHA256(ConcatBytes(MasterSeed, TransformedKey));
end;

function TKdbxFile.GetMasterKeyChanged: TDateTime;
begin
  Result := FMasterKeyChanged;
end;

function TKdbxFile.GetMasterKeyChangeForce: Int64;
begin
  Result := FMasterKeyChangeForce;
end;

function TKdbxFile.GetMasterKeyChangeRec: Int64;
begin
  Result := FMasterKeyChangeRec;
end;

function TKdbxFile.GetName: string;
begin
  Result := FName;
end;

function TKdbxFile.GetNameChanged: TDateTime;
begin
  Result := FNameChanged;
end;

function TKdbxFile.GetRecycleBinChanged: TDateTime;
begin
  Result := FRecycleBinChanged;
end;

function TKdbxFile.GetRecycleBinEnabled: Boolean;
begin
  Result := FRecycleBinEnabled;
end;

function TKdbxFile.GetRecycleBinUUID: TGUID;
begin
  Result := FRecycleBinUUID;
end;

function TKdbxFile.GetSHA256(const Data: TBytes): TBytes;
begin
  Result := SHA256(Data);
end;

procedure TKdbxFile.LoadFromFile(const APassword, FileName: string;
  AOwnStream: Boolean; const AKeyFile: string);
var
  FS: TFileStream;
  MS: TMemoryStream;
begin
  Close;
  // Read fully and release the file handle so the file can be replaced on save.
  MS := TMemoryStream.Create;
  try
    FS := TFileStream.Create(FileName, fmOpenRead or fmShareDenyNone);
    try
      MS.CopyFrom(FS, 0);
    finally
      FS.Free;
    end;
    MS.Position := 0;
  except
    MS.Free;
    raise;
  end;
  LoadFromStream(APassword, MS, True, AKeyFile);
end;

procedure TKdbxFile.LoadFromStream(const APassword: string; Stream: TStream;
  AOwnsStream: Boolean; const AKeyFile: string);
var
  CompositeKey    : TBytes;
  TransformedKey  : TBytes;
  MasterKey       : TBytes;
  Payload         : TBytes;
  InnerPos        : Integer;
  Count           : Int64;
begin
  try
    Close;

    if not Assigned(Stream) then
      raise EArgumentNilException.Create('Input stream is nil!');

    FStream := Stream;
    FOwnsStream := AOwnsStream;

    if (APassword = '') and (AKeyFile = '') and not FUserAccountKey then
      raise EKdbxPasswordError.Create('Password and key file are empty!');

    Count := Stream.Size - Stream.Position;
    SetLength(FFileData, Count);
    if Count > 0 then
      Stream.ReadBuffer(FFileData[0], Count);

    ReadHeader;

    CompositeKey := GetCompositeKey(APassword, AKeyFile);
    try
      TransformedKey := TransformKey(CompositeKey);
      MasterKey := GetMasterKey(FMasterSeed, TransformedKey);
      try
        InnerPos := 0;
        if FVersion >= FileVersion4 then
        begin
          Payload := DecryptPayload4(MasterKey, TransformedKey);
          while not ParseInnerHeader(Payload, InnerPos, FDatabase.Binaries) do
            ;
        end
        else
        begin
          FInnerStreamKey := Copy(FProtectedStreamKey);
          Payload := DecryptPayload3(MasterKey);
        end;

        Deserialize(Payload, InnerPos);
      finally
        WipeBytes(MasterKey);
        WipeBytes(Payload);
      end;
    finally
      WipeBytes(CompositeKey);
      WipeBytes(TransformedKey);
    end;

    FFileData := nil;
    FIsOpen := True;

  except
    Close;
    raise;
  end;
end;

function TKdbxFile.GetMemoryProtection: TMemoryProtection;
begin
  Result := FMemoryProtection;
end;

procedure TKdbxFile.OnDescriptionChanged(Sender: TObject);
begin
  FDescriptionChanged := NowUtc;
end;

procedure TKdbxFile.ReadHeader;
const
  // File identifier, first 32-bit value.
  FileSignature1 = $9AA2D903;
  // File identifier, second 32-bit value.
  FileSignature2 = $B54BFB67;
  // KeePass 1.x signature
  FileSignatureOld1 = $9AA2D903;
  FileSignatureOld2 = $B54BFB65;
  // KeePass 2.x pre-release (alpha and beta) signature
  FileSignaturePreRelease1 = $9AA2D903;
  FileSignaturePreRelease2 = $B54BFB66;

  FileVersionCriticalMask = $FFFF0000;
var
  Sig1, Sig2: UInt32;
  P: Integer;
  FieldID: Byte;
  FieldSize: UInt32;
  FieldW: Word;
  FieldData: TBytes;
  Done: Boolean;
  CipherHex: string;
  KdfDict: TVariantDict;
  KdfHex: string;

  procedure Need(Count: Int64);
  begin
    if (Count < 0) or (P + Count > Length(FFileData)) then
      raise EKdbxError.Create('Kdbx file header parse error: unexpected end of file.');
  end;

begin
  if Length(FFileData) < 12 then
    raise EKdbxError.Create('File is not valid KeePass 2.x file');

  Move(FFileData[0], Sig1, 4);
  Move(FFileData[4], Sig2, 4);
  Move(FFileData[8], FVersion, 4);

  // Check if Kdbx file is of unsupported 1.x version
  if (Sig1 = FileSignatureOld1) and (Sig2 = FileSignatureOld2) then
    raise EKdbxError.Create('KeePass 1.x files are not supported.');

  if not (((Sig1 = FileSignature1) and (Sig2 = FileSignature2)) or
      ((Sig1 = FileSignaturePreRelease1) and (Sig2 = FileSignaturePreRelease2))) then
    raise EKdbxError.Create('File is not valid KeePass 2.x file');

  if (FVersion and FileVersionCriticalMask) > FileVersion4 then
    raise EKdbxError.Create('Unsupported KeePass 2.x file version.');

  P := 12;
  Done := False;
  while not Done do
  begin
    Need(1);
    FieldID := FFileData[P];
    Inc(P);
    if FVersion >= FileVersion4 then
    begin
      Need(4);
      Move(FFileData[P], FieldSize, 4);
      Inc(P, 4);
    end
    else
    begin
      Need(2);
      Move(FFileData[P], FieldW, 2);
      FieldSize := FieldW;
      Inc(P, 2);
    end;
    Need(FieldSize);
    FieldData := Copy(FFileData, P, FieldSize);
    Inc(P, FieldSize);

    case FieldID of
      kfEndOfHeader:
        Done := True;
      kfCipherID:
      begin
        if FieldSize <> 16 then
          raise EKdbxError.Create('Kdbx file header parse error: CipherID field size <> 16 bytes.');
        FDataCipherUuid := TPwUuid.FromBytes(FieldData);
      end;
      kfCompressionFlags:
      begin
        if FieldSize <> 4 then
          raise EKdbxError.Create('Kdbx file header parse error: CompressionAlgorithm field size <> 4 bytes.');
        case PCardinal(@FieldData[0])^ of
          0: FCompressionAlgorithm := TPwCompressionAlgorithm.None;
          1: FCompressionAlgorithm := TPwCompressionAlgorithm.GZip;
        else
          raise EKdbxError.Create('Kdbx file header parse error: unknown compression algorithm.');
        end;
      end;
      kfMasterSeed:
        FMasterSeed := FieldData;
      kfTransformSeed:
        FTransformSeed := FieldData;
      kfTransformRounds:
      begin
        if FieldSize <> SizeOf(FTransformRounds) then
          raise EKdbxError.Create('Kdbx file header parse error: TransformRounds field size <> 8 bytes.');
        Move(FieldData[0], FTransformRounds, SizeOf(FTransformRounds));
      end;
      kfEncryptionIV:
        FEncryptionIV := FieldData;
      kfProtectedStreamKey:
        FProtectedStreamKey := FieldData;
      kfStreamStartBytes:
        FStreamStartBytes := FieldData;
      kfInnerRandomStreamID:
      begin
        if FieldSize <> 4 then
          raise EKdbxError.Create('Kdbx file header parse error: InnerRandomStreamID field size <> 4 bytes.');
        Move(FieldData[0], FInnerRandomStreamID, SizeOf(FInnerRandomStreamID));
      end;
      kfKdfParameters:
        FKdfParams := FieldData;
      kfPublicCustomData:
        FPublicCustomData := FieldData;
    else
      // Unknown or ignored (e.g. PublicCustomData) field
    end;
  end;
  FHeaderEnd := P;

  CipherHex := FDataCipherUuid.ToHex;
  if (CipherHex <> UuidCipherAes) and (CipherHex <> UuidCipherChaCha20) then
    raise EKdbxError.Create('Unsupported data cipher (only AES-256 and ChaCha20 are supported).');
  if Length(FMasterSeed) <> 32 then
    raise EKdbxError.Create('Kdbx file header error: invalid master seed.');
  if CipherHex = UuidCipherAes then
  begin
    if Length(FEncryptionIV) <> 16 then
      raise EKdbxError.Create('Kdbx file header error: invalid AES initialization vector.');
  end
  else if not (Length(FEncryptionIV) in [8, 12]) then
    raise EKdbxError.Create('Kdbx file header error: invalid ChaCha20 nonce.');

  if FVersion >= FileVersion4 then
  begin
    if Length(FKdfParams) = 0 then
      raise EKdbxError.Create('Kdbx file header error: KDF parameters missing.');
    KdfDict := ParseVariantDict(FKdfParams);
    try
      FKdfUuid := TPwUuid.FromBytes(DictBytes(KdfDict, '$UUID', 16));
      KdfHex := FKdfUuid.ToHex;
      if KdfHex = UuidKdfAes then
      begin
        FTransformSeed := DictBytes(KdfDict, 'S', 32);
        FTransformRounds := DictUInt64(KdfDict, 'R', 8, 0, True);
        if FTransformRounds = 0 then
          raise EKdbxError.Create('Invalid KDF parameter "R".');
      end
      else if (KdfHex <> UuidKdfArgon2d) and (KdfHex <> UuidKdfArgon2id) then
        raise EKdbxError.Create('Unsupported key derivation function.')
      else
      begin
        FArgonParallelism := UInt32(DictUInt64(KdfDict, 'P', 4, FArgonParallelism, False));
        FArgonMemory := DictUInt64(KdfDict, 'M', 8, FArgonMemory, False);
        FArgonIterations := DictUInt64(KdfDict, 'I', 8, FArgonIterations, False);
        FArgonVersion := UInt32(DictUInt64(KdfDict, 'V', 4, FArgonVersion, False));
      end;
    finally
      KdfDict.Free;
    end;
    if Length(FFileData) < FHeaderEnd + 64 then
      raise EKdbxError.Create('Kdbx file header parse error: unexpected end of file.');
  end
  else
  begin
    FKdfUuid := TPwUuid.FromHex(UuidKdfAes);
    if Length(FTransformSeed) <> 32 then
      raise EKdbxError.Create('Kdbx file header error: invalid transform seed.');
    if Length(FStreamStartBytes) = 0 then
      raise EKdbxError.Create('Kdbx file header error: stream start bytes missing.');
    if Length(FProtectedStreamKey) = 0 then
      raise EKdbxError.Create('Kdbx file header error: protected stream key missing.');
  end;

  FHashOfHeader := SHA256(Copy(FFileData, 0, FHeaderEnd));
  FLoadedVersion := FVersion;
end;

procedure TKdbxFile.SetColor(const Value: TColor);
begin
  FColor := Value;
  FColorSet := False;
end;

procedure TKdbxFile.SetDefaultUserName(const Value: string);
begin
  if Value <> FDefaultUserName then
  begin
    FDefaultUserName := Value;
    FDefaultUsernameChanged := NowUtc;
  end;
end;

procedure TKdbxFile.SetEntryTemplatesGroup(const Value: TGUID);
begin
  FEntryTemplatesGroup := Value;
end;

procedure TKdbxFile.SetGenerator(const Value: string);
begin
  FGenerator := Value;
end;

procedure TKdbxFile.SetHistoryMaxItems(const Value: Integer);
begin
  FHistoryMaxItems := Value;
end;

procedure TKdbxFile.SetHistoryMaxSize(const Value: Int64);
begin
  FHistoryMaxSize := Value;
end;

procedure TKdbxFile.SetLastSelectedGroup(const Value: TGUID);
begin
  FLastSelectedGroup := Value;
end;

procedure TKdbxFile.SetLastTopVisibleGroup(const Value: TGUID);
begin
  FLastTopVisibleGroup := Value;
end;

procedure TKdbxFile.SetMaintenanceHistoryDays(const Value: Cardinal);
begin
  FMaintenanceHistoryDays := Value;
end;

procedure TKdbxFile.SetMasterKeyChangeForce(const Value: Int64);
begin
  FMasterKeyChangeForce := Value;
end;

procedure TKdbxFile.SetMasterKeyChangeRec(const Value: Int64);
begin
  FMasterKeyChangeRec := Value;
end;

procedure TKdbxFile.SetName(const Value: string);
begin
  if Value <> FName then
  begin
    FName := Value;
    FNameChanged := NowUtc;
  end;
end;

procedure TKdbxFile.SetRecycleBinEnabled(const Value: Boolean);
begin
  if Value <> FRecycleBinEnabled then
  begin
    FRecycleBinEnabled := Value;
    FRecycleBinChanged := NowUtc;
  end;
end;

procedure TKdbxFile.SetRecycleBinUUID(const Value: TGUID);
begin
  if not IsEqualGUID(Value, FRecycleBinUUID) then
  begin
    FRecycleBinUUID := Value;
    FRecycleBinChanged := NowUtc;
  end;
end;

procedure TKdbxFile.SetMemoryProtection(const Value: TMemoryProtection);
begin
  FMemoryProtection := Value;
end;

function TKdbxFile.TransformKey(const CompositeKey: TBytes): TBytes;
var
  D: TVariantDict;
  KdfHex: string;
  Salt, Secret, Assoc: TBytes;
  Parallelism, Version: UInt64;
  Memory, Iterations: UInt64;
begin
  if Length(CompositeKey) <> 32 then
    raise EKdbxError.Create('CompositeKey size <> 32 bytes!');

  KdfHex := FKdfUuid.ToHex;
  if KdfHex = UuidKdfAes then
    Exit(AesKdfTransform(CompositeKey, FTransformSeed, FTransformRounds));

  D := ParseVariantDict(FKdfParams);
  try
    Salt := DictBytes(D, 'S');
    Secret := DictBytes(D, 'K');
    Assoc := DictBytes(D, 'A');
    Parallelism := DictUInt64(D, 'P', 4, 0, True);
    Memory := DictUInt64(D, 'M', 8, 0, True);
    Iterations := DictUInt64(D, 'I', 8, 0, True);
    Version := DictUInt64(D, 'V', 4, Argon2Version13, False);
  finally
    D.Free;
  end;

  if Length(Salt) < 8 then
    raise EKdbxError.Create('Invalid Argon2 salt.');
  if (Parallelism < 1) or (Parallelism > $FFFFFF) then
    raise EKdbxError.Create('Invalid Argon2 parallelism.');
  if (Memory < 1024 * 8) or (Memory > UInt64(4) * 1024 * 1024 * 1024) then
    raise EKdbxError.Create('Unsupported Argon2 memory size.');
  if (Iterations < 1) or (Iterations > $FFFFFFFF) then
    raise EKdbxError.Create('Invalid Argon2 iteration count.');
  if (Version <> Argon2Version10) and (Version <> Argon2Version13) then
    raise EKdbxError.Create('Unsupported Argon2 version.');

  if KdfHex = UuidKdfArgon2d then
    Result := Argon2Hash(CompositeKey, Salt, Secret, Assoc, Parallelism,
      Memory div 1024, Iterations, Version, 32, Argon2TypeD)
  else
    Result := Argon2Hash(CompositeKey, Salt, Secret, Assoc, Parallelism,
      Memory div 1024, Iterations, Version, 32, Argon2TypeID);
end;

function TKdbxFile.DecryptCipher(const MasterKey, Data: TBytes): TBytes;
var
  Cipher: TChaCha20;
begin
  if FDataCipherUuid.ToHex = UuidCipherAes then
    Result := AesCbcDecrypt(MasterKey, FEncryptionIV, Data)
  else
  begin
    Result := Copy(Data);
    Cipher := TChaCha20.Create(MasterKey, FEncryptionIV);
    try
      Cipher.XorBuffer(Result);
    finally
      Cipher.Free;
    end;
  end;
end;

function TKdbxFile.DecryptPayload3(const MasterKey: TBytes): TBytes;
var
  Plain: TBytes;
  P, Size: Integer;
  Index: Integer;
  Hash, Block: TBytes;
  Stream: TBytesStream;
begin
  try
    Plain := DecryptCipher(MasterKey, Copy(FFileData, FHeaderEnd, MaxInt));
  except
    on E: EOSError do
      raise EKdbxPasswordError.Create('Password incorrect!');
  end;

  if (Length(Plain) < Length(FStreamStartBytes)) or
     not BytesEqual(Copy(Plain, 0, Length(FStreamStartBytes)), FStreamStartBytes) then
    raise EKdbxPasswordError.Create('Password incorrect!');

  P := Length(FStreamStartBytes);
  Index := 0;
  Stream := TBytesStream.Create;
  try
    while True do
    begin
      if P + 40 > Length(Plain) then
        raise EKdbxError.Create('Kdbx file is damaged, data block header is truncated.');
      if ReadInt32At(Plain, P) <> Index then
        raise EKdbxError.Create('Kdbx file is damaged, data block index is incorrect.');
      Hash := Copy(Plain, P + 4, 32);
      Size := ReadInt32At(Plain, P + 36);
      Inc(P, 40);
      if Size = 0 then
        Break;
      if (Size < 0) or (P + Size > Length(Plain)) then
        raise EKdbxError.Create('Kdbx file is damaged, data block size is incorrect.');
      Block := Copy(Plain, P, Size);
      Inc(P, Size);
      if not BytesEqual(SHA256(Block), Hash) then
        raise EKdbxError.Create('Kdbx file is damaged, data block hash is incorrect.');
      Stream.WriteBuffer(Block[0], Size);
      Inc(Index);
    end;
    Result := Copy(Stream.Bytes, 0, Stream.Size);
  finally
    Stream.Free;
  end;

  if FCompressionAlgorithm = TPwCompressionAlgorithm.GZip then
    Result := GunzipBytes(Result);
end;

function TKdbxFile.DecryptPayload4(const MasterKey, TransformedKey: TBytes): TBytes;

  function BlockKey(const HmacKey: TBytes; Index: UInt64): TBytes;
  var
    IdxBytes: TBytes;
  begin
    SetLength(IdxBytes, 8);
    Move(Index, IdxBytes[0], 8);
    Result := SHA512(ConcatBytes(IdxBytes, HmacKey));
  end;

var
  HmacKey, HeaderMac, Calc, Cipher: TBytes;
  P, Size: Integer;
  Index: UInt64;
  Mac, Block, MacInput, IdxBytes, SizeBytes: TBytes;
  Stream: TBytesStream;
begin
  if not BytesEqual(Copy(FFileData, FHeaderEnd, 32), FHashOfHeader) then
    raise EKdbxError.Create('Kdbx file header is damaged (hash mismatch).');

  HmacKey := SHA512(ConcatBytes([FMasterSeed, TransformedKey, TBytes.Create(1)]));
  HeaderMac := Copy(FFileData, FHeaderEnd + 32, 32);
  Calc := HmacSHA256(BlockKey(HmacKey, High(UInt64)), Copy(FFileData, 0, FHeaderEnd));
  if not BytesEqual(Calc, HeaderMac) then
    raise EKdbxPasswordError.Create('Password incorrect!');

  P := FHeaderEnd + 64;
  Index := 0;
  Stream := TBytesStream.Create;
  try
    while True do
    begin
      if P + 36 > Length(FFileData) then
        raise EKdbxError.Create('Kdbx file is damaged, HMAC block header is truncated.');
      Mac := Copy(FFileData, P, 32);
      Size := ReadInt32At(FFileData, P + 32);
      Inc(P, 36);
      if (Size < 0) or (P + Size > Length(FFileData)) then
        raise EKdbxError.Create('Kdbx file is damaged, HMAC block size is incorrect.');
      Block := Copy(FFileData, P, Size);
      Inc(P, Size);

      SetLength(IdxBytes, 8);
      Move(Index, IdxBytes[0], 8);
      SetLength(SizeBytes, 4);
      Move(Size, SizeBytes[0], 4);
      MacInput := ConcatBytes([IdxBytes, SizeBytes, Block]);
      if not BytesEqual(HmacSHA256(BlockKey(HmacKey, Index), MacInput), Mac) then
        raise EKdbxError.Create('Kdbx file is damaged, data block HMAC is incorrect.');
      if Size = 0 then
        Break;
      Stream.WriteBuffer(Block[0], Size);
      Inc(Index);
    end;
    Cipher := Copy(Stream.Bytes, 0, Stream.Size);
  finally
    Stream.Free;
  end;

  Result := DecryptCipher(MasterKey, Cipher);
  if FCompressionAlgorithm = TPwCompressionAlgorithm.GZip then
    Result := GunzipBytes(Result);
end;

// Returns True when the end-of-header field was reached.
function TKdbxFile.ParseInnerHeader(const Data: TBytes; var Pos: Integer;
  InnerBinaries: TList<TProtectedBinary>): Boolean;
var
  Id: Byte;
  Size: Integer;
  Field: TBytes;
begin
  if Pos + 5 > Length(Data) then
    raise EKdbxError.Create('Kdbx inner header is truncated.');
  Id := Data[Pos];
  Size := ReadInt32At(Data, Pos + 1);
  Inc(Pos, 5);
  if (Size < 0) or (Pos + Size > Length(Data)) then
    raise EKdbxError.Create('Kdbx inner header field size is invalid.');
  Field := Copy(Data, Pos, Size);
  Inc(Pos, Size);

  Result := False;
  case Id of
    0: Result := True;
    1:
    begin
      if Size <> 4 then
        raise EKdbxError.Create('Kdbx inner header: invalid stream ID size.');
      Move(Field[0], FInnerRandomStreamID, 4);
    end;
    2: FInnerStreamKey := Field;
    3:
    begin
      if Size < 1 then
        raise EKdbxError.Create('Kdbx inner header: invalid binary field.');
      InnerBinaries.Add(TProtectedBinary.Create(Copy(Field, 1, Size - 1), (Field[0] and 1) <> 0));
    end;
  end;
end;

{ KDBX writer }

type
  TXmlOut = class
  private
    FSB: TStringBuilder;
    FB64: TBase64Encoding;
    FStream: TKeyStream;
    FPool: TList<TProtectedBinary>;
    FPoolIdx: TDictionary<string, Integer>;
    FProtect: TMemoryProtection;
  public
    Plain: Boolean;
    constructor Create(AStream: TKeyStream; APool: TList<TProtectedBinary>;
      AProtect: TMemoryProtection);
    destructor Destroy; override;
    function B64(const B: TBytes): string;
    function Esc(const S: string): string;
    function Text: string;
    procedure Raw(const S: string);
    procedure Open(const N: string);
    procedure CloseTag(const N: string);
    procedure Elem(const N, V: string);
    procedure ElemBool(const N: string; V: Boolean);
    procedure ElemInt(const N: string; V: Int64);
    procedure ElemTime(const N: string; T: TDateTime);
    procedure ElemUuid(const N: string; const U: TPwUuid);
    procedure ElemGuid(const N: string; const G: TGUID);
    procedure WriteTimes(const T: TPwTimes);
    procedure WriteCustomItems(L: TList<TPwCustomItem>);
    procedure WriteUnknown(L: TStrings);
    procedure WriteValue(const V: TProtectedValue; Force: Boolean);
    function PoolIndex(const V: TProtectedBinary): Integer;
    procedure WriteEntry(E: TPwEntry; IsHistory: Boolean);
    procedure WriteGroup(G: TPwGroup);
  end;

function TimeToKdbSecs(T: TDateTime): Int64;
begin
  Result := Round((T - EncodeDate(1, 1, 1)) * SecsPerDay);
end;

function GzipBytes(const Data: TBytes): TBytes;
var
  Dst: TBytesStream;
  Z: TZCompressionStream;
begin
  Dst := TBytesStream.Create;
  try
    // 15 + 16: gzip wrapper
    Z := TZCompressionStream.Create(Dst, zcDefault, 15 + 16);
    try
      if Length(Data) > 0 then
        Z.WriteBuffer(Data[0], Length(Data));
    finally
      Z.Free;
    end;
    Result := Copy(Dst.Bytes, 0, Dst.Size);
  finally
    Dst.Free;
  end;
end;

constructor TXmlOut.Create(AStream: TKeyStream; APool: TList<TProtectedBinary>;
  AProtect: TMemoryProtection);
begin
  inherited Create;
  FSB := TStringBuilder.Create;
  FB64 := TBase64Encoding.Create(0);
  FStream := AStream;
  FPool := APool;
  FPoolIdx := TDictionary<string, Integer>.Create;
  FProtect := AProtect;
end;

destructor TXmlOut.Destroy;
begin
  FSB.Free;
  FB64.Free;
  FPoolIdx.Free;
  inherited;
end;

function TXmlOut.B64(const B: TBytes): string;
begin
  if Length(B) = 0 then
    Result := ''
  else
    Result := FB64.EncodeBytesToString(B);
end;

function TXmlOut.Esc(const S: string): string;
var
  SB: TStringBuilder;
  C: Char;
begin
  SB := TStringBuilder.Create;
  try
    for C in S do
      case C of
        '&': SB.Append('&amp;');
        '<': SB.Append('&lt;');
        '>': SB.Append('&gt;');
        '"': SB.Append('&quot;');
        #13: SB.Append('&#13;');
        #9, #10: SB.Append(C);
        #0..#8, #11, #12, #14..#31, #$FFFE, #$FFFF: ;
      else
        SB.Append(C);
      end;
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

function TXmlOut.Text: string;
begin
  Result := FSB.ToString;
end;

procedure TXmlOut.Raw(const S: string);
begin
  FSB.Append(S);
end;

procedure TXmlOut.Open(const N: string);
begin
  FSB.Append('<').Append(N).Append('>'#10);
end;

procedure TXmlOut.CloseTag(const N: string);
begin
  FSB.Append('</').Append(N).Append('>'#10);
end;

procedure TXmlOut.Elem(const N, V: string);
begin
  FSB.Append('<').Append(N).Append('>').Append(Esc(V)).Append('</').Append(N).Append('>'#10);
end;

procedure TXmlOut.ElemBool(const N: string; V: Boolean);
begin
  Elem(N, IfThen(V, 'True', 'False'));
end;

procedure TXmlOut.ElemInt(const N: string; V: Int64);
begin
  Elem(N, IntToStr(V));
end;

procedure TXmlOut.ElemTime(const N: string; T: TDateTime);
var
  Secs: Int64;
begin
  Secs := TimeToKdbSecs(T);
  Elem(N, B64(BytesOf(@Secs, 8)));
end;

procedure TXmlOut.ElemUuid(const N: string; const U: TPwUuid);
begin
  Elem(N, B64(U.ToBytes));
end;

procedure TXmlOut.ElemGuid(const N: string; const G: TGUID);
begin
  Elem(N, B64(G.ToByteArray));
end;

procedure TXmlOut.WriteTimes(const T: TPwTimes);
begin
  Open('Times');
  ElemTime('CreationTime', T.CreationTime);
  ElemTime('LastModificationTime', T.LastModificationTime);
  ElemTime('LastAccessTime', T.LastAccessTime);
  ElemTime('ExpiryTime', T.ExpiryTime);
  ElemBool('Expires', T.Expires);
  ElemInt('UsageCount', T.UsageCount);
  ElemTime('LocationChanged', T.LocationChanged);
  CloseTag('Times');
end;

procedure TXmlOut.WriteCustomItems(L: TList<TPwCustomItem>);
var
  It: TPwCustomItem;
begin
  if L.Count = 0 then
    Exit;
  Open('CustomData');
  for It in L do
  begin
    Open('Item');
    Elem('Key', It.Key);
    Elem('Value', It.Value);
    if It.LastModificationTime <> 0 then
      ElemTime('LastModificationTime', It.LastModificationTime);
    CloseTag('Item');
  end;
  CloseTag('CustomData');
end;

// Re-emits preserved unknown elements; protected values are encrypted again (document order).
procedure TXmlOut.WriteUnknown(L: TStrings);
  procedure Walk(N: IXMLNode);
  var
    I: Integer;
    C: IXMLNode;
    B: TBytes;
  begin
    for I := 0 to N.ChildNodes.Count - 1 do
    begin
      C := N.ChildNodes[I];
      if C.NodeType <> ntElement then
        Continue;
      if IsTrueAttr(C, 'Protected') then
      begin
        B := DecodeBase64(NodeStr(C));
        if Length(B) > 0 then
        begin
          FStream.XorBuffer(B);
          C.Text := B64(B);
        end;
      end
      else
        Walk(C);
    end;
  end;
var
  S: string;
  Doc: IXMLDocument;
begin
  for S in L do
  begin
    Doc := TXMLDocument.Create(nil);
    Doc.LoadFromXML(S);
    if IsTrueAttr(Doc.DocumentElement, 'Protected') then
    begin
      var B: TBytes := DecodeBase64(NodeStr(Doc.DocumentElement));
      if Length(B) > 0 then
      begin
        FStream.XorBuffer(B);
        Doc.DocumentElement.Text := B64(B);
      end;
    end
    else
      Walk(Doc.DocumentElement);
    FSB.Append(Doc.DocumentElement.XML).Append(#10);
  end;
end;

// Protected values are encrypted here, so the inner stream order equals document order.
procedure TXmlOut.WriteValue(const V: TProtectedValue; Force: Boolean);
var
  B: TBytes;
begin
  if (V.IsProtected or Force) and not Plain then
  begin
    B := V.GetBytes;
    if Length(B) > 0 then
      FStream.XorBuffer(B);
    Raw('<Value Protected="True">' + B64(B) + '</Value>'#10);
  end
  else
    Raw('<Value>' + Esc(V.AsString) + '</Value>'#10);
end;

function TXmlOut.PoolIndex(const V: TProtectedBinary): Integer;
var
  B, H: TBytes;
  Key: string;
  I: Integer;
begin
  B := V.GetBytes;
  Key := IfThen(V.IsProtected, 'P', 'U');
  if Length(B) > 0 then
  begin
    H := SHA256(B);
    for I := 0 to High(H) do
      Key := Key + IntToHex(H[I], 2);
  end;
  Key := Key + ':' + IntToStr(Length(B));
  if not FPoolIdx.TryGetValue(Key, Result) then
  begin
    Result := FPool.Count;
    FPool.Add(V);
    FPoolIdx.Add(Key, Result);
  end;
end;

procedure TXmlOut.WriteEntry(E: TPwEntry; IsHistory: Boolean);
var
  S: TPwStringItem;
  B: TPwBinaryItem;
  A: TPwAutoTypeAssociation;
  H: TPwEntry;
  Force: Boolean;
begin
  Open('Entry');
  ElemUuid('UUID', E.Uuid);
  ElemInt('IconID', E.IconID);
  if not E.CustomIconUuid.IsEmpty then
    ElemUuid('CustomIconUUID', E.CustomIconUuid);
  Elem('ForegroundColor', E.ForegroundColor);
  Elem('BackgroundColor', E.BackgroundColor);
  Elem('OverrideURL', E.OverrideURL);
  Elem('Tags', E.Tags);
  if not E.PreviousParentGroup.IsEmpty then
    ElemUuid('PreviousParentGroup', E.PreviousParentGroup);
  if E.QualityCheck <> '' then
    Elem('QualityCheck', E.QualityCheck);
  WriteTimes(E.Times);
  for S in E.Strings do
  begin
    Force := ((S.Key = 'Title') and (TMemoryProtectionMode.ProtectTitle in FProtect)) or
      ((S.Key = 'UserName') and (TMemoryProtectionMode.ProtectUserName in FProtect)) or
      ((S.Key = 'Password') and (TMemoryProtectionMode.ProtectPassword in FProtect)) or
      ((S.Key = 'URL') and (TMemoryProtectionMode.ProtectURL in FProtect)) or
      ((S.Key = 'Notes') and (TMemoryProtectionMode.ProtectNotes in FProtect));
    Open('String');
    Elem('Key', S.Key);
    WriteValue(S.Value, Force);
    CloseTag('String');
  end;
  for B in E.Binaries do
  begin
    Open('Binary');
    Elem('Key', B.Key);
    Raw('<Value Ref="' + IntToStr(PoolIndex(B.Value)) + '"/>'#10);
    CloseTag('Binary');
  end;
  Open('AutoType');
  ElemBool('Enabled', E.AutoType.Enabled);
  ElemInt('DataTransferObfuscation', E.AutoType.DataTransferObfuscation);
  if E.AutoType.DefaultSequence <> '' then
    Elem('DefaultSequence', E.AutoType.DefaultSequence);
  for A in E.AutoType.Associations do
  begin
    Open('Association');
    Elem('Window', A.Window);
    Elem('KeystrokeSequence', A.KeystrokeSequence);
    CloseTag('Association');
  end;
  CloseTag('AutoType');
  WriteCustomItems(E.CustomData);
  WriteUnknown(E.Unknown);
  if (not IsHistory) and (E.History.Count > 0) then
  begin
    Open('History');
    for H in E.History do
      WriteEntry(H, True);
    CloseTag('History');
  end;
  CloseTag('Entry');
end;

procedure TXmlOut.WriteGroup(G: TPwGroup);
var
  E: TPwEntry;
  Sub: TPwGroup;
begin
  Open('Group');
  ElemUuid('UUID', G.Uuid);
  Elem('Name', G.Name);
  Elem('Notes', G.Notes);
  if G.Tags <> '' then
    Elem('Tags', G.Tags);
  if not G.PreviousParentGroup.IsEmpty then
    ElemUuid('PreviousParentGroup', G.PreviousParentGroup);
  ElemInt('IconID', G.IconID);
  if not G.CustomIconUuid.IsEmpty then
    ElemUuid('CustomIconUUID', G.CustomIconUuid);
  WriteTimes(G.Times);
  ElemBool('IsExpanded', G.IsExpanded);
  Elem('DefaultAutoTypeSequence', G.DefaultAutoTypeSequence);
  Elem('EnableAutoType', IfThen(G.EnableAutoType = '', 'null', G.EnableAutoType));
  Elem('EnableSearching', IfThen(G.EnableSearching = '', 'null', G.EnableSearching));
  ElemUuid('LastTopVisibleEntry', G.LastTopVisibleEntry);
  WriteCustomItems(G.CustomData);
  WriteUnknown(G.Unknown);
  for E in G.Entries do
    WriteEntry(E, False);
  for Sub in G.Groups do
    WriteGroup(Sub);
  CloseTag('Group');
end;

function TKdbxFile.SerializeXml(Inner: TKeyStream; Pool: TList<TProtectedBinary>): string;
var
  O: TXmlOut;
  Icon: TPwCustomIcon;
  Del: TPwDeletedObject;
  Pair: TPair<string, string>;
  R, G, B: Integer;
  ColorStr: string;
  Desc: string;
  BinData: TBytes;
  I: Integer;

  procedure Collect(G: TPwGroup);
  var
    E, H: TPwEntry;
    B: TPwBinaryItem;
    S: TPwGroup;
  begin
    for E in G.Entries do
    begin
      for B in E.Binaries do
        O.PoolIndex(B.Value);
      for H in E.History do
        for B in H.Binaries do
          O.PoolIndex(B.Value);
    end;
    for S in G.Groups do
      Collect(S);
  end;

begin
  O := TXmlOut.Create(Inner, Pool, FMemoryProtection);
  try
    O.Plain := FPlainXml;
    if FVersion < FileVersion4 then
      Collect(FDatabase.RootGroup);
    O.Raw('<?xml version="1.0" encoding="utf-8" standalone="yes"?>'#10);
    O.Open('KeePassFile');
    O.Open('Meta');
    O.Elem('Generator', IfThen(FGenerator = '', 'KeePass4D', FGenerator));
    if (FVersion < FileVersion4) and not FPlainXml then
      O.Elem('HeaderHash', O.B64(FHashOfHeader));
    O.ElemTime('SettingsChanged', TTimeZone.Local.ToUniversalTime(Now));
    O.Elem('DatabaseName', FName);
    O.ElemTime('DatabaseNameChanged', FNameChanged);
    Desc := FDescription.Text;
    if Desc.EndsWith(sLineBreak) then
      Desc := Copy(Desc, 1, Length(Desc) - Length(sLineBreak));
    O.Elem('DatabaseDescription', Desc);
    O.ElemTime('DatabaseDescriptionChanged', FDescriptionChanged);
    O.Elem('DefaultUserName', FDefaultUserName);
    O.ElemTime('DefaultUserNameChanged', FDefaultUsernameChanged);
    O.ElemInt('MaintenanceHistoryDays', FMaintenanceHistoryDays);
    if (FColor = 0) and not FColorSet then
      ColorStr := ''
    else
    begin
      R := FColor and $FF;
      G := (FColor shr 8) and $FF;
      B := (FColor shr 16) and $FF;
      ColorStr := '#' + IntToHex(R, 2) + IntToHex(G, 2) + IntToHex(B, 2);
    end;
    O.Elem('Color', ColorStr);
    O.ElemTime('MasterKeyChanged', FMasterKeyChanged);
    O.ElemInt('MasterKeyChangeRec', FMasterKeyChangeRec);
    O.ElemInt('MasterKeyChangeForce', FMasterKeyChangeForce);
    O.Open('MemoryProtection');
    O.ElemBool('ProtectTitle', TMemoryProtectionMode.ProtectTitle in FMemoryProtection);
    O.ElemBool('ProtectUserName', TMemoryProtectionMode.ProtectUserName in FMemoryProtection);
    O.ElemBool('ProtectPassword', TMemoryProtectionMode.ProtectPassword in FMemoryProtection);
    O.ElemBool('ProtectURL', TMemoryProtectionMode.ProtectURL in FMemoryProtection);
    O.ElemBool('ProtectNotes', TMemoryProtectionMode.ProtectNotes in FMemoryProtection);
    O.CloseTag('MemoryProtection');
    if FDatabase.CustomIcons.Count > 0 then
    begin
      O.Open('CustomIcons');
      for Icon in FDatabase.CustomIcons do
      begin
        O.Open('Icon');
        O.ElemUuid('UUID', Icon.Uuid);
        O.Elem('Data', O.B64(Icon.Data));
        if Icon.Name <> '' then
          O.Elem('Name', Icon.Name);
        if Icon.LastModificationTime <> 0 then
          O.ElemTime('LastModificationTime', Icon.LastModificationTime);
        O.CloseTag('Icon');
      end;
      O.CloseTag('CustomIcons');
    end;
    O.ElemBool('RecycleBinEnabled', FRecycleBinEnabled);
    O.ElemGuid('RecycleBinUUID', FRecycleBinUUID);
    O.ElemTime('RecycleBinChanged', FRecycleBinChanged);
    O.ElemGuid('EntryTemplatesGroup', FEntryTemplatesGroup);
    O.ElemTime('EntryTemplatesGroupChanged', FEntryTemplatesGroupChanged);
    O.ElemInt('HistoryMaxItems', FHistoryMaxItems);
    O.ElemInt('HistoryMaxSize', FHistoryMaxSize);
    O.ElemGuid('LastSelectedGroup', FLastSelectedGroup);
    O.ElemGuid('LastTopVisibleGroup', FLastTopVisibleGroup);
    if FVersion < FileVersion4 then
    begin
      // KDBX 3 keeps the binary pool in Meta/Binaries.
      O.Open('Binaries');
      for I := 0 to Pool.Count - 1 do
      begin
        BinData := Pool[I].GetBytes;
        if FCompressionAlgorithm = TPwCompressionAlgorithm.GZip then
          BinData := GzipBytes(BinData);
        if Pool[I].IsProtected and (Length(BinData) > 0) and not FPlainXml then
          Inner.XorBuffer(BinData);
        O.Raw('<Binary ID="' + IntToStr(I) + '"' +
          IfThen(FCompressionAlgorithm = TPwCompressionAlgorithm.GZip, ' Compressed="True"', '') +
          IfThen(Pool[I].IsProtected and not FPlainXml, ' Protected="True"', '') + '>' + O.B64(BinData) +
          '</Binary>'#10);
      end;
      O.CloseTag('Binaries');
    end;
    O.WriteUnknown(FUnknownMeta);
    if FCustomData.Count > 0 then
    begin
      O.Open('CustomData');
      for Pair in FCustomData do
      begin
        O.Open('Item');
        O.Elem('Key', Pair.Key);
        O.Elem('Value', Pair.Value);
        O.CloseTag('Item');
      end;
      O.CloseTag('CustomData');
    end;
    O.CloseTag('Meta');

    O.Open('Root');
    O.WriteGroup(FDatabase.RootGroup);
    O.Open('DeletedObjects');
    for Del in FDatabase.DeletedObjects do
    begin
      O.Open('DeletedObject');
      O.ElemUuid('UUID', Del.Uuid);
      O.ElemTime('DeletionTime', Del.DeletionTime);
      O.CloseTag('DeletedObject');
    end;
    O.CloseTag('DeletedObjects');
    O.WriteUnknown(FUnknownRoot);
    O.CloseTag('Root');
    O.WriteUnknown(FUnknownFile);
    O.CloseTag('KeePassFile');
    Result := O.Text;
  finally
    O.Free;
  end;
end;

procedure PutU8(S: TStream; V: Byte);
begin
  S.WriteBuffer(V, 1);
end;

procedure PutU32(S: TStream; V: UInt32);
begin
  S.WriteBuffer(V, 4);
end;

procedure PutBytes(S: TStream; const B: TBytes);
begin
  if Length(B) > 0 then
    S.WriteBuffer(B[0], Length(B));
end;

procedure PutField(S: TStream; Id: Byte; const Data: TBytes);
begin
  PutU8(S, Id);
  PutU32(S, Length(Data));
  PutBytes(S, Data);
end;

procedure PutField3(S: TStream; Id: Byte; const Data: TBytes);
var
  W: Word;
begin
  PutU8(S, Id);
  W := Length(Data);
  S.WriteBuffer(W, 2);
  PutBytes(S, Data);
end;

function U32Bytes(V: UInt32): TBytes;
begin
  SetLength(Result, 4);
  Move(V, Result[0], 4);
end;

function U64Bytes(V: UInt64): TBytes;
begin
  SetLength(Result, 8);
  Move(V, Result[0], 8);
end;

procedure PutVariant(S: TStream; Typ: Byte; const Name: string; const Value: TBytes);
var
  N: TBytes;
begin
  N := TEncoding.UTF8.GetBytes(Name);
  PutU8(S, Typ);
  PutU32(S, Length(N));
  PutBytes(S, N);
  PutU32(S, Length(Value));
  PutBytes(S, Value);
end;

procedure TKdbxFile.SaveToStream(const APassword: string; Stream: TStream;
  const AKeyFile: string);
const
  BlockSize = 1024 * 1024;
  Argon2DefaultMemory = UInt64(64) * 1024 * 1024;
var
  CompositeKey, TransformedKey, MasterKey, HmacKey, HeaderBytes: TBytes;
  XmlBytes, InnerHdr, Payload, Cipher, Hash, Block, Idx, SizeB: TBytes;
  Pool: TList<TProtectedBinary>;
  Buf: TBytesStream;
  InnerStream: TKeyStream;
  Old: TVariantDict;
  KdfHex, CipherHex: string;
  Par, Ver: UInt32;
  Mem, Iter: UInt64;
  Pos, N, I: Integer;
  BlockIndex: UInt64;
  Chacha: TKeyStream;
  V3: Boolean;
  Want: UInt32;

  function BlockKey(Index: UInt64): TBytes;
  begin
    Result := SHA512(ConcatBytes(U64Bytes(Index), HmacKey));
  end;

begin
  if not Assigned(Stream) then
    raise EArgumentNilException.Create('Output stream is nil!');
  if (APassword = '') and (AKeyFile = '') and not FUserAccountKey then
    raise EKdbxPasswordError.Create('Password and key file are empty!');

  if FDataCipherUuid.IsEmpty then
  begin
    FDataCipherUuid := TPwUuid.FromHex(UuidCipherAes);
    FCompressionAlgorithm := TPwCompressionAlgorithm.GZip;
  end;
  CipherHex := FDataCipherUuid.ToHex;
  if (CipherHex <> UuidCipherAes) and (CipherHex <> UuidCipherChaCha20) then
    raise EKdbxError.Create('Unsupported data cipher (only AES-256 and ChaCha20 are supported).');

  // KDF parameters: keep the loaded settings, new random salt.
  if FKdfUuid.IsEmpty then
    FKdfUuid := TPwUuid.FromHex(UuidKdfArgon2d);
  KdfHex := FKdfUuid.ToHex;
  Want := FVersion;
  if Want = 0 then
    Want := $00040001;
  if (Want shr 16) < 4 then
  begin
    // KDBX 3 supports only AES-256 and the AES-KDF.
    V3 := (CipherHex = UuidCipherAes) and (KdfHex = UuidKdfAes);
    if V3 then
      Want := $00030001
    else
      Want := $00040001;
  end
  else
  begin
    V3 := False;
    if Want > $00040001 then
      Want := $00040001;
  end;
  if V3 then
    FTransformSeed := RandomBytes(32)
  else
  begin
  Buf := TBytesStream.Create;
  try
    PutU8(Buf, 0);
    PutU8(Buf, 1);
    PutVariant(Buf, 66, '$UUID', FKdfUuid.ToBytes);
    if KdfHex = UuidKdfAes then
    begin
      FTransformSeed := RandomBytes(32);
      if FTransformRounds = 0 then
        FTransformRounds := DefaultTransformRounds;
      PutVariant(Buf, 5, 'R', U64Bytes(FTransformRounds));
      PutVariant(Buf, 66, 'S', FTransformSeed);
    end
    else
    begin
      Par := FArgonParallelism;
      Mem := FArgonMemory;
      Iter := FArgonIterations;
      Ver := FArgonVersion;
      if (Par < 1) or (Par > $FFFFFF) or (Mem < 8 * 1024) or (Mem > UInt64(4) * 1024 * 1024 * 1024) or
         (Iter < 1) or (Iter > $FFFFFFFF) then
        raise EKdbxError.Create('Invalid Argon2 parameters (iterations, memory or parallelism).');
      PutVariant(Buf, 66, 'S', RandomBytes(32));
      PutVariant(Buf, 4, 'P', U32Bytes(Par));
      PutVariant(Buf, 5, 'M', U64Bytes(Mem));
      PutVariant(Buf, 5, 'I', U64Bytes(Iter));
      PutVariant(Buf, 4, 'V', U32Bytes(Ver));
    end;
    PutU8(Buf, 0);
    FKdfParams := Copy(Buf.Bytes, 0, Buf.Size);
  finally
    Buf.Free;
  end;
  end;

  FVersion := Want;
  FMasterSeed := RandomBytes(32);
  if CipherHex = UuidCipherAes then
    FEncryptionIV := RandomBytes(16)
  else
    FEncryptionIV := RandomBytes(12);
  if V3 then
  begin
    FInnerRandomStreamID := 2;
    FInnerStreamKey := RandomBytes(32);
    FProtectedStreamKey := Copy(FInnerStreamKey);
    FStreamStartBytes := RandomBytes(32);
    if FTransformRounds = 0 then
      FTransformRounds := DefaultTransformRounds;
  end
  else
  begin
    FInnerRandomStreamID := 3;
    FInnerStreamKey := RandomBytes(64);
  end;

  // Outer header
  Buf := TBytesStream.Create;
  try
    PutU32(Buf, $9AA2D903);
    PutU32(Buf, $B54BFB67);
    PutU32(Buf, FVersion);
    if V3 then
    begin
      // KDBX 3 header fields have 16-bit lengths.
      PutField3(Buf, kfCipherID, FDataCipherUuid.ToBytes);
      PutField3(Buf, kfCompressionFlags, U32Bytes(Ord(FCompressionAlgorithm)));
      PutField3(Buf, kfMasterSeed, FMasterSeed);
      PutField3(Buf, kfTransformSeed, FTransformSeed);
      PutField3(Buf, kfTransformRounds, U64Bytes(FTransformRounds));
      PutField3(Buf, kfEncryptionIV, FEncryptionIV);
      PutField3(Buf, kfProtectedStreamKey, FProtectedStreamKey);
      PutField3(Buf, kfStreamStartBytes, FStreamStartBytes);
      PutField3(Buf, kfInnerRandomStreamID, U32Bytes(FInnerRandomStreamID));
      PutField3(Buf, kfEndOfHeader, TBytes.Create(13, 10, 13, 10));
    end
    else
    begin
      PutField(Buf, kfCipherID, FDataCipherUuid.ToBytes);
      PutField(Buf, kfCompressionFlags, U32Bytes(Ord(FCompressionAlgorithm)));
      PutField(Buf, kfMasterSeed, FMasterSeed);
      PutField(Buf, kfKdfParameters, FKdfParams);
      PutField(Buf, kfEncryptionIV, FEncryptionIV);
      if Length(FPublicCustomData) > 0 then
        PutField(Buf, kfPublicCustomData, FPublicCustomData);
      PutField(Buf, kfEndOfHeader, TBytes.Create(13, 10, 13, 10));
    end;
    HeaderBytes := Copy(Buf.Bytes, 0, Buf.Size);
  finally
    Buf.Free;
  end;
  FHeaderEnd := Length(HeaderBytes);
  FHashOfHeader := SHA256(HeaderBytes);

  if V3 then
    Chacha := TSalsa20.Create(SHA256(FInnerStreamKey),
      TBytes.Create($E8, $30, $09, $4B, $97, $20, $5D, $2A))
  else
  begin
    Hash := SHA512(FInnerStreamKey);
    Chacha := TChaCha20.Create(Copy(Hash, 0, 32), Copy(Hash, 32, 12));
  end;
  Pool := TList<TProtectedBinary>.Create;
  CompositeKey := nil;
  TransformedKey := nil;
  MasterKey := nil;
  HmacKey := nil;
  try
    XmlBytes := TEncoding.UTF8.GetBytes(SerializeXml(Chacha, Pool));

    Buf := TBytesStream.Create;
    try
      if not V3 then
      begin
        PutField(Buf, 1, U32Bytes(FInnerRandomStreamID));
        PutField(Buf, 2, FInnerStreamKey);
        for I := 0 to Pool.Count - 1 do
          PutField(Buf, 3, ConcatBytes(TBytes.Create(Ord(Pool[I].IsProtected)), Pool[I].GetBytes));
        PutField(Buf, 0, nil);
      end;
      PutBytes(Buf, XmlBytes);
      Payload := Copy(Buf.Bytes, 0, Buf.Size);
    finally
      Buf.Free;
    end;
    if FCompressionAlgorithm = TPwCompressionAlgorithm.GZip then
      Payload := GzipBytes(Payload);

    CompositeKey := GetCompositeKey(APassword, AKeyFile);
    TransformedKey := TransformKey(CompositeKey);
    MasterKey := GetMasterKey(FMasterSeed, TransformedKey);

    if V3 then
    begin
      // Hashed block stream behind the stream start bytes, then AES-CBC.
      Buf := TBytesStream.Create;
      try
        PutBytes(Buf, FStreamStartBytes);
        Pos := 0;
        BlockIndex := 0;
        repeat
          N := Length(Payload) - Pos;
          if N > BlockSize then
            N := BlockSize;
          Block := Copy(Payload, Pos, N);
          Inc(Pos, N);
          PutU32(Buf, UInt32(BlockIndex));
          if N = 0 then
            PutBytes(Buf, TBytes.Create(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
          else
            PutBytes(Buf, SHA256(Block));
          PutU32(Buf, UInt32(N));
          PutBytes(Buf, Block);
          Inc(BlockIndex);
        until N = 0;
        Cipher := AesCbcEncrypt(MasterKey, FEncryptionIV, Copy(Buf.Bytes, 0, Buf.Size));
      finally
        Buf.Free;
      end;
      Stream.WriteBuffer(HeaderBytes[0], Length(HeaderBytes));
      if Length(Cipher) > 0 then
        Stream.WriteBuffer(Cipher[0], Length(Cipher));
      Exit;
    end;

    HmacKey := SHA512(ConcatBytes([FMasterSeed, TransformedKey, TBytes.Create(1)]));

    if CipherHex = UuidCipherAes then
      Cipher := AesCbcEncrypt(MasterKey, FEncryptionIV, Payload)
    else
    begin
      Cipher := Copy(Payload);
      with TChaCha20.Create(MasterKey, FEncryptionIV) do
        try
          XorBuffer(Cipher);
        finally
          Free;
        end;
    end;

    Buf := TBytesStream.Create;
    try
      PutBytes(Buf, HeaderBytes);
      PutBytes(Buf, FHashOfHeader);
      PutBytes(Buf, HmacSHA256(BlockKey(High(UInt64)), HeaderBytes));
      Pos := 0;
      BlockIndex := 0;
      repeat
        N := Length(Cipher) - Pos;
        if N > BlockSize then
          N := BlockSize;
        Block := Copy(Cipher, Pos, N);
        Inc(Pos, N);
        Idx := U64Bytes(BlockIndex);
        SizeB := U32Bytes(N);
        PutBytes(Buf, HmacSHA256(BlockKey(BlockIndex), ConcatBytes([Idx, SizeB, Block])));
        PutBytes(Buf, SizeB);
        PutBytes(Buf, Block);
        Inc(BlockIndex);
      until N = 0;
      Stream.WriteBuffer(Buf.Bytes[0], Buf.Size);
    finally
      Buf.Free;
    end;
  finally
    Chacha.Free;
    Pool.Free;
    WipeBytes(CompositeKey);
    WipeBytes(TransformedKey);
    WipeBytes(MasterKey);
    WipeBytes(HmacKey);
    WipeBytes(Payload);
  end;
end;

procedure TKdbxFile.NewDatabase(const AName: string);
var
  Root: TPwGroup;
begin
  Close;
  FDataCipherUuid := TPwUuid.FromHex(UuidCipherAes);
  FCompressionAlgorithm := TPwCompressionAlgorithm.GZip;
  FKdfUuid := TPwUuid.FromHex(UuidKdfArgon2d);
  FKdfParams := nil;
  FName := AName;
  FHistoryMaxItems := 10;
  FHistoryMaxSize := 6 * 1024 * 1024;
  Root := FDatabase.RootGroup;
  Root.Uuid := TPwUuid.NewRandom;
  Root.Name := AName;
  Root.IconID := 49;
  Root.Times := NewPwTimes;
  FIsOpen := True;
end;

function TKdbxFile.GetRecycleBin(CreateIfMissing: Boolean): TPwGroup;
begin
  Result := nil;
  if not IsEqualGUID(FRecycleBinUUID, TGUID.Empty) then
    Result := FDatabase.RootGroup.FindGroup(TPwUuid.FromBytes(FRecycleBinUUID.ToByteArray));
  if (Result = nil) and CreateIfMissing then
  begin
    Result := FDatabase.RootGroup.AddNewGroup('Recycle Bin');
    Result.IconID := 43;
    Result.EnableAutoType := 'false';
    Result.EnableSearching := 'false';
    FRecycleBinUUID := TGUID.Create(Result.Uuid.ToBytes);
    FRecycleBinChanged := NowUtc;
  end;
end;

procedure TKdbxFile.MergeMetaFrom(Source: TKdbxFile; Force: Boolean);
var
  PrefBin, AltBin, PrefTpl, AltTpl: TGUID;
  Pair: TPair<string, string>;

  function Valid(const G: TGUID): Boolean;
  begin
    Result := not IsEqualGUID(G, TGUID.Empty) and
      (FDatabase.RootGroup.FindGroup(TPwUuid.FromBytes(G.ToByteArray)) <> nil);
  end;

begin
  if Force or (Source.FNameChanged > FNameChanged) then
  begin
    FName := Source.FName;
    FNameChanged := Source.FNameChanged;
  end;
  if Force or (Source.FDescriptionChanged > FDescriptionChanged) then
  begin
    FDescription.Text := Source.FDescription.Text;
    FDescriptionChanged := Source.FDescriptionChanged;
  end;
  if Force or (Source.FDefaultUsernameChanged > FDefaultUsernameChanged) then
  begin
    FDefaultUserName := Source.FDefaultUserName;
    FDefaultUsernameChanged := Source.FDefaultUsernameChanged;
  end;

  PrefBin := FRecycleBinUUID;
  AltBin := Source.FRecycleBinUUID;
  if Force or (Source.FRecycleBinChanged > FRecycleBinChanged) then
  begin
    PrefBin := Source.FRecycleBinUUID;
    AltBin := FRecycleBinUUID;
    FRecycleBinEnabled := Source.FRecycleBinEnabled;
    FRecycleBinChanged := Source.FRecycleBinChanged;
  end;
  if Valid(PrefBin) then FRecycleBinUUID := PrefBin
  else if Valid(AltBin) then FRecycleBinUUID := AltBin
  else FRecycleBinUUID := TGUID.Empty;

  PrefTpl := FEntryTemplatesGroup;
  AltTpl := Source.FEntryTemplatesGroup;
  if Force or (Source.FEntryTemplatesGroupChanged > FEntryTemplatesGroupChanged) then
  begin
    PrefTpl := Source.FEntryTemplatesGroup;
    AltTpl := FEntryTemplatesGroup;
    FEntryTemplatesGroupChanged := Source.FEntryTemplatesGroupChanged;
  end;
  if Valid(PrefTpl) then FEntryTemplatesGroup := PrefTpl
  else if Valid(AltTpl) then FEntryTemplatesGroup := AltTpl
  else FEntryTemplatesGroup := TGUID.Empty;

  // custom data carries no timestamps here: keep existing values, add missing keys
  for Pair in Source.FCustomData do
    if Force or not FCustomData.ContainsKey(Pair.Key) then
      FCustomData.AddOrSetValue(Pair.Key, Pair.Value);
end;

function TKdbxFile.EmptyRecycleBin: Integer;
var
  Bin: TPwGroup;
  Before: Integer;
begin
  Bin := GetRecycleBin(False);
  if Bin = nil then Exit(0);
  Before := FDatabase.DeletedObjects.Count;
  while Bin.Entries.Count > 0 do
    FDatabase.DeleteEntry(Bin.Entries[Bin.Entries.Count - 1]);
  while Bin.Groups.Count > 0 do
    FDatabase.DeleteGroup(Bin.Groups[Bin.Groups.Count - 1]);
  Result := FDatabase.DeletedObjects.Count - Before;
  if Result > 0 then Bin.Touch(True);
end;

function TKdbxFile.DeleteEntry(E: TPwEntry): Boolean;
var
  Bin: TPwGroup;
begin
  Bin := nil;
  if FRecycleBinEnabled then
    Bin := GetRecycleBin(True);
  if (Bin <> nil) and (E.Parent <> Bin) and not TPwGroup(E.Parent).IsDescendantOf(Bin) then
  begin
    Bin.MoveEntryHere(E);
    E.Touch(True);
    Exit(False);
  end;
  FDatabase.DeleteEntry(E);
  Result := True;
end;

function TKdbxFile.DeleteGroup(G: TPwGroup): Boolean;
var
  Bin: TPwGroup;
begin
  if G.Parent = nil then
    raise EInvalidOperation.Create('The root group cannot be deleted.');
  Bin := nil;
  if FRecycleBinEnabled then
    Bin := GetRecycleBin(True);
  if (Bin <> nil) and (G <> Bin) and not G.IsDescendantOf(Bin) and not Bin.IsDescendantOf(G) then
  begin
    Bin.MoveGroupHere(G);
    G.Touch(True);
    Exit(False);
  end;
  if (G = Bin) or ((Bin <> nil) and Bin.IsDescendantOf(G)) then
  begin
    FRecycleBinUUID := TGUID.Empty;
    FRecycleBinChanged := NowUtc;
  end;
  FDatabase.DeleteGroup(G);
  Result := True;
end;

function TKdbxFile.ApplyEntryEdit(Target, Edited: TPwEntry): Boolean;
begin
  Result := not Target.ContentEquals(Edited);
  if Result then
  begin
    Target.CreateBackup(FHistoryMaxItems, FHistoryMaxSize);
    Target.AssignContent(Edited);
    Target.Touch(True);
  end;
end;

procedure TKdbxFile.MasterKeyChangedNow;
begin
  FMasterKeyChanged := NowUtc;
end;

function CalibrateAesRounds(TargetMs: Cardinal): UInt64;
var
  SW: TStopwatch;
  Key, Seed: TBytes;
  N: UInt64;
  Ms: Double;
begin
  Key := RandomBytes(32);
  Seed := RandomBytes(32);
  N := 20000;
  repeat
    SW := TStopwatch.StartNew;
    AesKdfTransform(Key, Seed, N);
    SW.Stop;
    Ms := SW.Elapsed.TotalMilliseconds;
    if Ms >= 100 then
      Break;
    N := N * 2;
  until N > UInt64(1) shl 40;
  if Ms < 1 then
    Ms := 1;
  Result := Round(N * (TargetMs / Ms));
  if Result < 1 then
    Result := 1;
end;

function CalibrateArgon2Iterations(Kind: TKdfKind; Memory: UInt64; Parallelism: UInt32;
  TargetMs: Cardinal): UInt64;
var
  SW: TStopwatch;
  Pw, Salt: TBytes;
  Ms: Double;
begin
  Pw := RandomBytes(32);
  Salt := RandomBytes(32);
  SW := TStopwatch.StartNew;
  if Kind = TKdfKind.Argon2id then
    Argon2Hash(Pw, Salt, nil, nil, Parallelism, Memory div 1024, 1, Argon2Version13, 32, Argon2TypeID)
  else
    Argon2Hash(Pw, Salt, nil, nil, Parallelism, Memory div 1024, 1, Argon2Version13, 32, Argon2TypeD);
  SW.Stop;
  Ms := SW.Elapsed.TotalMilliseconds;
  if Ms < 1 then
    Ms := 1;
  Result := Round(TargetMs / Ms);
  if Result < 1 then
    Result := 1;
end;

function TKdbxFile.GetKdfKind: TKdfKind;
var
  Hex: string;
begin
  Hex := FKdfUuid.ToHex;
  if Hex = UuidKdfAes then
    Result := TKdfKind.AesKdf
  else if Hex = UuidKdfArgon2id then
    Result := TKdfKind.Argon2id
  else
    Result := TKdfKind.Argon2d;
end;

procedure TKdbxFile.SetKdfKind(const Value: TKdfKind);
begin
  case Value of
    TKdfKind.AesKdf: FKdfUuid := TPwUuid.FromHex(UuidKdfAes);
    TKdfKind.Argon2d: FKdfUuid := TPwUuid.FromHex(UuidKdfArgon2d);
  else
    FKdfUuid := TPwUuid.FromHex(UuidKdfArgon2id);
  end;
end;

procedure TKdbxFile.SetKdfRounds(const Value: UInt64);
begin
  if Value < 1 then
    raise EKdbxError.Create('The AES-KDF round count must be at least 1.');
  FTransformRounds := Value;
end;

function TKdbxFile.GetTargetMajor: Integer;
begin
  if FVersion = 0 then
    Result := 4
  else
    Result := FVersion shr 16;
end;

procedure TKdbxFile.SetTargetMajor(const Value: Integer);
begin
  if Value = 3 then
    FVersion := $00030001
  else
    FVersion := $00040001;
end;

function TKdbxFile.GetUseChaCha20: Boolean;
begin
  Result := FDataCipherUuid.ToHex = UuidCipherChaCha20;
end;

procedure TKdbxFile.SetUseChaCha20(const Value: Boolean);
begin
  FDataCipherUuid := TPwUuid.FromHex(IfThen(Value, UuidCipherChaCha20, UuidCipherAes));
end;

function TKdbxFile.GetUseGZip: Boolean;
begin
  Result := FCompressionAlgorithm = TPwCompressionAlgorithm.GZip;
end;

procedure TKdbxFile.SetUseGZip(const Value: Boolean);
begin
  if Value then
    FCompressionAlgorithm := TPwCompressionAlgorithm.GZip
  else
    FCompressionAlgorithm := TPwCompressionAlgorithm.None;
end;

function TKdbxFile.GetUseArgon2: Boolean;
begin
  Result := FKdfUuid.ToHex <> UuidKdfAes;
end;

procedure TKdbxFile.SetUseArgon2(const Value: Boolean);
begin
  if Value = GetUseArgon2 then
    Exit;
  FKdfParams := nil;
  FKdfUuid := TPwUuid.FromHex(IfThen(Value, UuidKdfArgon2d, UuidKdfAes));
end;

procedure TKdbxFile.SaveXmlToStream(Stream: TStream);
var
  OldVersion: UInt32;
  OldCompression: TPwCompressionAlgorithm;
  Pool: TList<TProtectedBinary>;
  Bytes: TBytes;
begin
  OldVersion := FVersion;
  OldCompression := FCompressionAlgorithm;
  Pool := TList<TProtectedBinary>.Create;
  try
    // Version 0 / no compression selects the KDBX 3 style binary pool in Meta.
    FVersion := 0;
    FCompressionAlgorithm := TPwCompressionAlgorithm.None;
    FPlainXml := True;
    try
      Bytes := TEncoding.UTF8.GetBytes(SerializeXml(nil, Pool));
    finally
      FPlainXml := False;
      FVersion := OldVersion;
      FCompressionAlgorithm := OldCompression;
    end;
  finally
    Pool.Free;
  end;
  if Length(Bytes) > 0 then
    Stream.WriteBuffer(Bytes[0], Length(Bytes));
end;

procedure TKdbxFile.LoadXmlFromStream(Stream: TStream);
var
  Bytes: TBytes;
  Count: Int64;
begin
  Close;
  Count := Stream.Size - Stream.Position;
  SetLength(Bytes, Count);
  if Count > 0 then
    Stream.ReadBuffer(Bytes[0], Count);
  FPlainXml := True;
  try
    try
      Deserialize(Bytes, 0);
      FIsOpen := True;
    except
      Close;
      raise;
    end;
  finally
    FPlainXml := False;
  end;
end;

procedure TKdbxFile.SaveToFile(const APassword, FileName, AKeyFile: string);
var
  FS: TFileStream;
  Tmp: string;
  Attr: Cardinal;
  Try_, Err: Integer;
begin
  Attr := GetFileAttributes(PChar(FileName));
  if (Attr <> INVALID_FILE_ATTRIBUTES) and ((Attr and FILE_ATTRIBUTE_READONLY) <> 0) then
    raise EKdbxError.CreateFmt('The file "%s" is read-only.', [FileName]);
  Tmp := FileName + '.tmp';
  FS := TFileStream.Create(Tmp, fmCreate);
  try
    try
      SaveToStream(APassword, FS, AKeyFile);
      FlushFileBuffers(FS.Handle);
    finally
      FS.Free;
    end;
    Err := 0;
    for Try_ := 1 to 10 do
    begin
      if MoveFileEx(PChar(Tmp), PChar(FileName),
        MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) then
      begin
        Err := 0;
        Break;
      end;
      Err := GetLastError;
      Sleep(100);
    end;
    if Err <> 0 then
      raise EOSError.CreateFmt('Cannot replace "%s" with the saved data: %s (code %d)',
        [FileName, SysErrorMessage(Err), Err]);
  except
    DeleteFile(Tmp);
    raise;
  end;
end;

{ TXorredBuffer }

constructor TXorredBuffer.Create(ProtectedData, XorPad: TBytes);
begin
  if ProtectedData = nil then
    raise EArgumentNilException.Create('ProtectedData');
  if System.Length(ProtectedData) <= 0 then
    raise EArgumentException.Create(Format(SArgument_ArrayCannotBeEmty,
      ['ProtectedData']));
  if XorPad = nil then
    raise EArgumentNilException.Create('XorPad');

  if System.Length(ProtectedData) <> System.Length(XorPad) then
    raise EArgumentException.Create(SArgument_ArraysMustBeTheSameSize);

  FData := ProtectedData;
  FXorPad := XorPad;
end;

function TXorredBuffer.GetLength: NativeInt;
begin
  Result := System.Length(FData);
end;

function TXorredBuffer.ReadPlainText: TBytes;
var
  Plain: TBytes;
  I: NativeInt;
begin
  Plain := Copy(FData);

  for I := 0 to System.Length(Plain) - 1 do
    Plain[i] := FData[i] xor FXorPad[i];

  Result := Plain;
end;

end.

unit KeePassLib;

{$SCOPEDENUMS ON}
{$WARN SYMBOL_PLATFORM OFF}

interface

uses
  Winapi.Windows, System.Types, System.SysUtils, System.Classes, System.Hash,
  Vcl.Dialogs, System.UITypes, System.Generics.Collections, KeePassLib.Model;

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

  TKdbxFile = class
  private
    FStream: TStream;
    FOwnsStream: Boolean;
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
    FIsOpen: Boolean;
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
    function GetIsOpen: Boolean;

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

    property IsOpen: Boolean read GetIsOpen;

    constructor Create; overload;
    constructor Create(const APassword: string; Stream: TStream; AOwnsStream: Boolean = False); overload;
    procedure LoadFromStream(const APassword: string; Stream: TStream; AOwnsStream: Boolean = True; const AKeyFile: string = '');
    procedure LoadFromFile(const APassword: string; const FileName: string; AOwnStream: Boolean = True; const AKeyFile: string = '');
    procedure Close;
    function GetSHA256(const Data: TBytes): TBytes;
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
  KeePassLib.Crypto, KeePassLib.Keys, KeePassLib.Argon2, System.ZLib,
  Xml.XmlDoc, Xml.XmlDom, Xml.XmlIntf, System.Variants, System.DateUtils,
  Vcl.GraphUtil, System.NetEncoding, System.StrUtils;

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
    if ((C.NodeName = 'Value') or (C.NodeName = 'Binary')) and IsTrueAttr(C, 'Protected') then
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
      ParseCustomItems(C, E.CustomData);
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
    else if Name = 'CustomData' then
      ParseCustomItems(C, G.CustomData)
    else if Name = 'Group' then
      ParseGroup(C, G.AddGroup, Pool)
    else if Name = 'Entry' then
    begin
      E := G.AddEntry;
      ParseEntry(C, E, Pool);
    end;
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

{ TKdbxFile }

procedure TKdbxFile.Close;
var
  NowDate: TDateTime;
begin
  FIsOpen := False;

  NowDate := Now;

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
end;

constructor TKdbxFile.Create;
var
  DataStream      : TStream;
  CreationTime    : TDateTime;
begin
  inherited;

  CreationTime := Now;
  FNameChanged := CreationTime;
  FDescription := TStringList.Create;
  FDescription.OnChange := OnDescriptionChanged;
  FDatabase := TPwDatabase.Create;
  FCustomData := TDictionary<string, string>.Create;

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
  case FInnerRandomStreamID of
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
      FColor := WebColorStrToColor(vColor);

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
  for I := 0 to Node.ChildNodes.Count - 1 do
  begin
    C := Node.ChildNodes[I];
    if C.NodeType <> ntElement then
      Continue;
    if C.NodeName = 'Group' then
      ParseGroup(C, FDatabase.RootGroup, FDatabase.Binaries)
    else if C.NodeName = 'DeletedObjects' then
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
  KeyData: TBytes;
begin
  if AKeyFile <> '' then
    KeyData := LoadKeyFile(AKeyFile);
  try
    Result := BuildCompositeKey(APassword, APassword <> '', KeyData, AKeyFile <> '');
  finally
    WipeBytes(KeyData);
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
begin
  Close;
  FS := TFileStream.Create(FileName, fmOpenRead);
  LoadFromStream(APassword, FS, True, AKeyFile);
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

    if (APassword = '') and (AKeyFile = '') then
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
  FDescriptionChanged := Now;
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
        raise EKdbxError.Create('Unsupported key derivation function.');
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
end;

procedure TKdbxFile.SetColor(const Value: TColor);
begin
  FColor := Value;
end;

procedure TKdbxFile.SetDefaultUserName(const Value: string);
begin
  if Value <> FDefaultUserName then
  begin
    FDefaultUserName := Value;
    FDefaultUsernameChanged := Now;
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
    FNameChanged := Now;
  end;
end;

procedure TKdbxFile.SetRecycleBinEnabled(const Value: Boolean);
begin
  FRecycleBinEnabled := Value;
end;

procedure TKdbxFile.SetRecycleBinUUID(const Value: TGUID);
begin
  FRecycleBinUUID := Value;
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

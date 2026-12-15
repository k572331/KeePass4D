unit KeePassLib.Import;

{ Import of entries: KeePass XML 2.x (unencrypted) and generic CSV with column
  mapping. VCL-free. Imported objects are appended to a target group; UUIDs that
  already exist in the database are replaced by new ones. }

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections,
  KeePassLib.Model, KeePassLib;

type
  TImportOptions = record
    /// Group that receives the data (required).
    Target: TPwGroup;
    /// If not empty, everything is placed in a new subgroup of Target with this name.
    WrapGroupName: string;
    /// Existing groups with the same name (below Target) are reused instead of
    /// creating duplicates (CSV group paths and XML group structure).
    MergeGroups: Boolean;
    /// Entries identical to an existing one (UUID + content for XML, content for CSV)
    /// in the destination group are not imported again.
    SkipIdentical: Boolean;
    class function Default(ATarget: TPwGroup): TImportOptions; static;
  end;

  TImportResult = record
    GroupsAdded: Integer;
    EntriesAdded: Integer;
    EntriesSkipped: Integer;
    UuidsRenewed: Integer;
    RowsIgnored: Integer;
    function Summary: string;
  end;

  TCsvColumnKind = (ckSkip, ckGroup, ckTitle, ckUserName, ckPassword, ckUrl, ckNotes,
    ckTags, ckCreated, ckModified, ckExpires, ckExpiryTime, ckUuid, ckCustom);

  TCsvColumn = record
    Kind: TCsvColumnKind;
    /// Field name for ckCustom.
    CustomName: string;
  end;

  TCsvTable = TArray<TArray<string>>;

const
  CsvColumnKindNames: array[TCsvColumnKind] of string = ('(skip)', 'Group', 'Title',
    'User name', 'Password', 'URL', 'Notes', 'Tags', 'Created', 'Modified', 'Expires',
    'Expiry time', 'UUID', 'Custom field');

/// Imports unencrypted KeePass XML 2.x (see TKdbxFile.SaveXmlToStream).
function ImportKeePassXml(Db: TPwDatabase; Stream: TStream;
  const Opt: TImportOptions): TImportResult;

/// Decodes CSV bytes: UTF-8/UTF-16 BOM, valid UTF-8 without BOM, else ANSI.
function DecodeCsvBytes(const B: TBytes): string;
/// Guesses the delimiter (',' ';' or tab) from the first record.
function DetectCsvDelimiter(const Text: string): Char;
/// RFC 4180 parser (quotes, doubled quotes, line breaks inside quotes).
function ParseCsv(const Text: string; Delimiter: Char): TCsvTable;
/// Maps a header name (KeePass export names, KeePass 1.x CSV names, English) to a column.
function MapCsvHeader(const Header: string): TCsvColumn;
/// Auto mapping for a header row.
function MapCsvHeaders(const Header: TArray<string>): TArray<TCsvColumn>;
/// Plain mapping of the five basic fields for files without header.
function DefaultCsvMapping(ColumnCount: Integer): TArray<TCsvColumn>;

/// Imports CSV rows (FirstRow = index of the first data row) with the given mapping.
function ImportCsvTable(Db: TPwDatabase; const Table: TCsvTable; FirstRow: Integer;
  const Mapping: TArray<TCsvColumn>; const Opt: TImportOptions): TImportResult;
/// Convenience: decode, detect delimiter, auto-map header row, import.
function ImportCsv(Db: TPwDatabase; Stream: TStream; const Opt: TImportOptions;
  HasHeader: Boolean = True): TImportResult;

function ParseIsoUtc(const S: string; out T: TDateTime): Boolean;

implementation

uses
  System.DateUtils, System.StrUtils, Winapi.Windows;

class function TImportOptions.Default(ATarget: TPwGroup): TImportOptions;
begin
  Result.Target := ATarget;
  Result.WrapGroupName := '';
  Result.MergeGroups := True;
  Result.SkipIdentical := False;
end;

function TImportResult.Summary: string;
begin
  Result := Format('Entries imported: %d'#13#10'Groups created: %d'#13#10 +
    'Entries skipped (identical): %d'#13#10'UUIDs renewed (conflicts): %d',
    [EntriesAdded, GroupsAdded, EntriesSkipped, UuidsRenewed]);
  if RowsIgnored > 0 then
    Result := Result + Format(#13#10'Rows ignored (empty): %d', [RowsIgnored]);
end;

{ UUID bookkeeping }

type
  TUuidSet = class
  private
    FSet: TDictionary<string, Boolean>;
  public
    constructor Create(Root: TPwGroup);
    destructor Destroy; override;
    procedure AddGroupTree(G: TPwGroup);
    function Contains(const U: TPwUuid): Boolean;
    procedure Add(const U: TPwUuid);
  end;

constructor TUuidSet.Create(Root: TPwGroup);
begin
  inherited Create;
  FSet := TDictionary<string, Boolean>.Create;
  AddGroupTree(Root);
end;

destructor TUuidSet.Destroy;
begin
  FSet.Free;
  inherited;
end;

procedure TUuidSet.AddGroupTree(G: TPwGroup);
var
  E: TPwEntry;
  S: TPwGroup;
begin
  FSet.AddOrSetValue(G.Uuid.ToHex, True);
  for E in G.Entries do
    FSet.AddOrSetValue(E.Uuid.ToHex, True);
  for S in G.Groups do
    AddGroupTree(S);
end;

function TUuidSet.Contains(const U: TPwUuid): Boolean;
begin
  Result := FSet.ContainsKey(U.ToHex);
end;

procedure TUuidSet.Add(const U: TPwUuid);
begin
  FSet.AddOrSetValue(U.ToHex, True);
end;

function FindRoot(G: TPwGroup): TPwGroup;
begin
  Result := G;
  while Result.Parent <> nil do
    Result := Result.Parent;
end;

function FindChildGroup(Parent: TPwGroup; const AName: string): TPwGroup;
var
  G: TPwGroup;
begin
  for G in Parent.Groups do
    if G.Name = AName then
      Exit(G);
  Result := nil;
end;

function NewImportGroup(Parent: TPwGroup; const AName: string;
  var Res: TImportResult): TPwGroup;
begin
  Result := Parent.AddNewGroup(AName);
  Result.IconID := 48;
  Inc(Res.GroupsAdded);
end;

function StartGroup(const Opt: TImportOptions; var Res: TImportResult): TPwGroup;
begin
  Result := Opt.Target;
  if Opt.WrapGroupName <> '' then
    Result := NewImportGroup(Result, Opt.WrapGroupName, Res);
end;

{ XML }

procedure ImportCustomIcons(Db: TPwDatabase; Src: TPwDatabase);
var
  Icon, Dummy: TPwCustomIcon;
begin
  for Icon in Src.CustomIcons do
    if not Db.FindCustomIcon(Icon.Uuid, Dummy) then
      Db.CustomIcons.Add(Icon);
end;

function IsIdenticalExisting(Dest: TPwGroup; E: TPwEntry): Boolean;
var
  X: TPwEntry;
begin
  for X in Dest.Entries do
    if X.Uuid.Equals(E.Uuid) and X.ContentEquals(E) then
      Exit(True);
  Result := False;
end;

procedure CopyGroupProps(Src, Dst: TPwGroup);
begin
  Dst.Uuid := Src.Uuid;
  Dst.Notes := Src.Notes;
  Dst.IconID := Src.IconID;
  Dst.CustomIconUuid := Src.CustomIconUuid;
  Dst.Times := Src.Times;
  Dst.IsExpanded := Src.IsExpanded;
  Dst.DefaultAutoTypeSequence := Src.DefaultAutoTypeSequence;
  Dst.EnableAutoType := Src.EnableAutoType;
  Dst.EnableSearching := Src.EnableSearching;
  Dst.Tags := Src.Tags;
  Dst.LastTopVisibleEntry := TPwUuid.Empty;
  Dst.CustomData.AddRange(Src.CustomData);
  Dst.Unknown.AddStrings(Src.Unknown);
end;

procedure MergeGroupContent(Src, Dst: TPwGroup; Used: TUuidSet;
  const Opt: TImportOptions; var Res: TImportResult);
var
  E, C: TPwEntry;
  S, D: TPwGroup;
begin
  for E in Src.Entries do
  begin
    if Opt.SkipIdentical and IsIdenticalExisting(Dst, E) then
    begin
      Inc(Res.EntriesSkipped);
      Continue;
    end;
    C := E.CloneDeep(True);
    if C.Uuid.IsEmpty or Used.Contains(C.Uuid) then
    begin
      C.Uuid := TPwUuid.NewRandom;
      Inc(Res.UuidsRenewed);
    end;
    Used.Add(C.Uuid);
    C.Parent := Dst;
    Dst.Entries.Add(C);
    Inc(Res.EntriesAdded);
  end;
  for S in Src.Groups do
  begin
    D := nil;
    if Opt.MergeGroups then
      D := FindChildGroup(Dst, S.Name);
    if D = nil then
    begin
      D := Dst.AddGroup(S.Name);
      CopyGroupProps(S, D);
      if D.Uuid.IsEmpty or Used.Contains(D.Uuid) then
      begin
        D.Uuid := TPwUuid.NewRandom;
        Inc(Res.UuidsRenewed);
      end;
      Used.Add(D.Uuid);
      Inc(Res.GroupsAdded);
    end;
    MergeGroupContent(S, D, Used, Opt, Res);
  end;
end;

function ImportKeePassXml(Db: TPwDatabase; Stream: TStream;
  const Opt: TImportOptions): TImportResult;
var
  K: TKdbxFile;
  Used: TUuidSet;
  Dest: TPwGroup;
begin
  FillChar(Result, SizeOf(Result), 0);
  K := TKdbxFile.Create;
  try
    K.LoadXmlFromStream(Stream);
    Used := TUuidSet.Create(FindRoot(Opt.Target));
    try
      ImportCustomIcons(Db, K.Database);
      Dest := StartGroup(Opt, Result);
      if Dest <> Opt.Target then
        Used.Add(Dest.Uuid);
      MergeGroupContent(K.Database.RootGroup, Dest, Used, Opt, Result);
    finally
      Used.Free;
    end;
  finally
    K.Free;
  end;
end;

{ CSV }

function IsValidUtf8(const B: TBytes; Start: Integer): Boolean;
var
  I, N: Integer;
  C: Byte;
begin
  I := Start;
  while I < Length(B) do
  begin
    C := B[I];
    if C < $80 then N := 0
    else if (C and $E0) = $C0 then N := 1
    else if (C and $F0) = $E0 then N := 2
    else if (C and $F8) = $F0 then N := 3
    else Exit(False);
    Inc(I);
    while N > 0 do
    begin
      if (I >= Length(B)) or ((B[I] and $C0) <> $80) then
        Exit(False);
      Inc(I);
      Dec(N);
    end;
  end;
  Result := True;
end;

function DecodeCsvBytes(const B: TBytes): string;
begin
  if Length(B) = 0 then
    Exit('');
  if (Length(B) >= 3) and (B[0] = $EF) and (B[1] = $BB) and (B[2] = $BF) then
    Result := TEncoding.UTF8.GetString(B, 3, Length(B) - 3)
  else if (Length(B) >= 2) and (B[0] = $FF) and (B[1] = $FE) then
    Result := TEncoding.Unicode.GetString(B, 2, Length(B) - 2)
  else if (Length(B) >= 2) and (B[0] = $FE) and (B[1] = $FF) then
    Result := TEncoding.BigEndianUnicode.GetString(B, 2, Length(B) - 2)
  else if IsValidUtf8(B, 0) then
    Result := TEncoding.UTF8.GetString(B)
  else
    Result := TEncoding.ANSI.GetString(B);
end;

function DetectCsvDelimiter(const Text: string): Char;
var
  I, Commas, Semis, Tabs: Integer;
  InQ: Boolean;
begin
  Commas := 0; Semis := 0; Tabs := 0; InQ := False;
  for I := 1 to Length(Text) do
  begin
    case Text[I] of
      '"': InQ := not InQ;
      ',': if not InQ then Inc(Commas);
      ';': if not InQ then Inc(Semis);
      #9: if not InQ then Inc(Tabs);
      #10, #13: if not InQ then Break;
    end;
  end;
  if (Semis > Commas) and (Semis >= Tabs) then
    Result := ';'
  else if (Tabs > Commas) and (Tabs > Semis) then
    Result := #9
  else
    Result := ',';
end;

function ParseCsv(const Text: string; Delimiter: Char): TCsvTable;
var
  Rows: TList<TArray<string>>;
  Row: TList<string>;
  Field: TStringBuilder;
  I, N: Integer;
  InQ, Quoted, AnyContent: Boolean;
  C: Char;

  procedure EndField;
  begin
    Row.Add(Field.ToString);
    Field.Clear;
    Quoted := False;
  end;

  procedure EndRow;
  begin
    EndField;
    // A completely empty line is a record with one empty field; keep it so the
    // caller can count ignored rows.
    Rows.Add(Row.ToArray);
    Row.Clear;
    AnyContent := False;
  end;

begin
  Rows := TList<TArray<string>>.Create;
  Row := TList<string>.Create;
  Field := TStringBuilder.Create;
  try
    InQ := False;
    Quoted := False;
    AnyContent := False;
    N := Length(Text);
    I := 1;
    while I <= N do
    begin
      C := Text[I];
      if InQ then
      begin
        if C = '"' then
        begin
          if (I < N) and (Text[I + 1] = '"') then
          begin
            Field.Append('"');
            Inc(I);
          end
          else
            InQ := False;
        end
        else
          Field.Append(C);
      end
      else if (C = '"') and (Field.Length = 0) and not Quoted then
      begin
        InQ := True;
        Quoted := True;
        AnyContent := True;
      end
      else if C = Delimiter then
      begin
        EndField;
        AnyContent := True;
      end
      else if (C = #13) or (C = #10) then
      begin
        if (C = #13) and (I < N) and (Text[I + 1] = #10) then
          Inc(I);
        EndRow;
      end
      else
      begin
        Field.Append(C);
        AnyContent := True;
      end;
      Inc(I);
    end;
    if AnyContent or (Field.Length > 0) or (Row.Count > 0) then
      EndRow;
    Result := Rows.ToArray;
  finally
    Field.Free;
    Row.Free;
    Rows.Free;
  end;
end;

function MapCsvHeader(const Header: string): TCsvColumn;
var
  H: string;

  function Is_(const Names: array of string): Boolean;
  var
    N: string;
  begin
    for N in Names do
      if SameText(H, N) then
        Exit(True);
    Result := False;
  end;

begin
  H := Header.Trim;
  Result.CustomName := '';
  if H.StartsWith('Custom: ', True) then
  begin
    Result.Kind := ckCustom;
    Result.CustomName := Copy(H, 9, MaxInt);
  end
  else if Is_(['Group', 'Group Tree', 'Gruppe', 'Folder', 'Path']) then Result.Kind := ckGroup
  else if Is_(['Title', 'Account', 'Name', 'Titel']) then Result.Kind := ckTitle
  else if Is_(['Username', 'User name', 'User', 'Login Name', 'Login', 'Benutzername']) then
    Result.Kind := ckUserName
  else if Is_(['Password', 'Passwort']) then Result.Kind := ckPassword
  else if Is_(['URL', 'Web Site', 'Website', 'Web']) then Result.Kind := ckUrl
  else if Is_(['Notes', 'Comments', 'Comment', 'Notizen']) then Result.Kind := ckNotes
  else if Is_(['Tags']) then Result.Kind := ckTags
  else if Is_(['Created', 'Creation Time']) then Result.Kind := ckCreated
  else if Is_(['Modified', 'Last Modified', 'Last Modification Time']) then
    Result.Kind := ckModified
  else if Is_(['Expires']) then Result.Kind := ckExpires
  else if Is_(['Expiry Time', 'Expires On']) then Result.Kind := ckExpiryTime
  else if Is_(['UUID']) then Result.Kind := ckUuid
  else if H = '' then Result.Kind := ckSkip
  else
  begin
    Result.Kind := ckCustom;
    Result.CustomName := H;
  end;
end;

function MapCsvHeaders(const Header: TArray<string>): TArray<TCsvColumn>;
var
  I: Integer;
begin
  SetLength(Result, Length(Header));
  for I := 0 to High(Header) do
    Result[I] := MapCsvHeader(Header[I]);
end;

function DefaultCsvMapping(ColumnCount: Integer): TArray<TCsvColumn>;
const
  Order: array[0..5] of TCsvColumnKind = (ckGroup, ckTitle, ckUserName, ckPassword,
    ckUrl, ckNotes);
var
  I: Integer;
begin
  SetLength(Result, ColumnCount);
  for I := 0 to ColumnCount - 1 do
  begin
    Result[I].CustomName := '';
    if I <= High(Order) then
      Result[I].Kind := Order[I]
    else
      Result[I].Kind := ckSkip;
  end;
end;

function ParseIsoUtc(const S: string; out T: TDateTime): Boolean;
var
  V: string;
  Y, Mo, D, H, Mi, Sec: Integer;
  IsUtc: Boolean;
begin
  Result := False;
  V := S.Trim;
  if V = '' then
    Exit;
  IsUtc := V.EndsWith('Z', True);
  if IsUtc then
    V := Copy(V, 1, Length(V) - 1);
  V := V.Replace('T', ' ');
  H := 0; Mi := 0; Sec := 0;
  if (Length(V) < 10) or (V[5] <> '-') or (V[8] <> '-') then
    Exit;
  Y := StrToIntDef(Copy(V, 1, 4), -1);
  Mo := StrToIntDef(Copy(V, 6, 2), -1);
  D := StrToIntDef(Copy(V, 9, 2), -1);
  if Length(V) >= 16 then
  begin
    H := StrToIntDef(Copy(V, 12, 2), -1);
    Mi := StrToIntDef(Copy(V, 15, 2), -1);
    if Length(V) >= 19 then
      Sec := StrToIntDef(Copy(V, 18, 2), -1);
  end;
  if not TryEncodeDateTime(Y, Mo, D, H, Mi, Sec, 0, T) then
    Exit;
  if not IsUtc then
    T := TTimeZone.Local.ToUniversalTime(T);
  Result := True;
end;

function ParseBoolText(const S: string): Boolean;
begin
  Result := MatchText(S.Trim, ['true', '1', 'yes', 'ja', 'y', 'x']);
end;

function SplitGroupPath(const Path: string): TArray<string>;
var
  L: TList<string>;
  SB: TStringBuilder;
  I: Integer;
begin
  L := TList<string>.Create;
  SB := TStringBuilder.Create;
  try
    I := 1;
    while I <= Length(Path) do
    begin
      if (Path[I] = '\') and (I < Length(Path)) and CharInSet(Path[I + 1], ['\', '/']) then
      begin
        SB.Append(Path[I + 1]);
        Inc(I);
      end
      else if Path[I] = '/' then
      begin
        L.Add(SB.ToString);
        SB.Clear;
      end
      else
        SB.Append(Path[I]);
      Inc(I);
    end;
    L.Add(SB.ToString);
    // Drop empty segments (leading/trailing/doubled separators).
    for I := L.Count - 1 downto 0 do
      if L[I].Trim = '' then
        L.Delete(I);
    Result := L.ToArray;
  finally
    SB.Free;
    L.Free;
  end;
end;

function SameContent(A, B: TPwEntry): Boolean;
begin
  Result := (A.Title = B.Title) and (A.UserName = B.UserName) and
    (A.Password = B.Password) and (A.URL = B.URL) and (A.Notes = B.Notes) and
    (A.Tags = B.Tags);
end;

function ImportCsvTable(Db: TPwDatabase; const Table: TCsvTable; FirstRow: Integer;
  const Mapping: TArray<TCsvColumn>; const Opt: TImportOptions): TImportResult;
var
  Used: TUuidSet;
  Base, G, Next: TPwGroup;
  R, I: Integer;
  Row: TArray<string>;
  E, X: TPwEntry;
  Seg: string;
  Path: TArray<string>;
  V: string;
  T: TDateTime;
  HasExpires, Dup: Boolean;
  U: TPwUuid;
  Item: TPwStringItem;
begin
  FillChar(Result, SizeOf(Result), 0);
  Used := TUuidSet.Create(FindRoot(Opt.Target));
  try
    Base := StartGroup(Opt, Result);
    HasExpires := False;
    for I := 0 to High(Mapping) do
      if Mapping[I].Kind = ckExpires then
        HasExpires := True;
    for R := FirstRow to High(Table) do
    begin
      Row := Table[R];
      if (Length(Row) = 0) or ((Length(Row) = 1) and (Row[0].Trim = '')) then
      begin
        Inc(Result.RowsIgnored);
        Continue;
      end;
      G := Base;
      for I := 0 to High(Mapping) do
        if (Mapping[I].Kind = ckGroup) and (I < Length(Row)) then
        begin
          Path := SplitGroupPath(Row[I]);
          for Seg in Path do
          begin
            Next := FindChildGroup(G, Seg);
            if Next = nil then
            begin
              Next := NewImportGroup(G, Seg, Result);
              Used.Add(Next.Uuid);
            end;
            G := Next;
          end;
        end;
      E := TPwEntry.Create;
      try
        E.Uuid := TPwUuid.NewRandom;
        E.Times := NewPwTimes;
        for I := 0 to High(Mapping) do
        begin
          if I >= Length(Row) then
            Break;
          V := Row[I];
          case Mapping[I].Kind of
            ckTitle: E.Title := V;
            ckUserName: E.UserName := V;
            ckPassword: E.Password := V;
            ckUrl: E.URL := V;
            ckNotes: E.Notes := V;
            ckTags: E.Tags := V;
            ckCreated: if ParseIsoUtc(V, T) then E.Times.CreationTime := T;
            ckModified: if ParseIsoUtc(V, T) then E.Times.LastModificationTime := T;
            ckExpires: E.Times.Expires := ParseBoolText(V);
            ckExpiryTime:
              if ParseIsoUtc(V, T) then
              begin
                E.Times.ExpiryTime := T;
                if not HasExpires then
                  E.Times.Expires := True;
              end;
            ckUuid:
              begin
                U := TPwUuid.FromHex(V.Trim);
                if not U.IsEmpty then
                  E.Uuid := U;
              end;
            ckCustom:
              if (Mapping[I].CustomName <> '') and (V <> '') then
                E.SetString(Mapping[I].CustomName, TProtectedString.FromString(V, False));
          end;
        end;
        Dup := False;
        if Opt.SkipIdentical then
          for X in G.Entries do
            if SameContent(X, E) then
            begin
              Dup := True;
              Break;
            end;
        if Dup then
        begin
          Inc(Result.EntriesSkipped);
          Continue;
        end;
        if Used.Contains(E.Uuid) then
        begin
          E.Uuid := TPwUuid.NewRandom;
          Inc(Result.UuidsRenewed);
        end;
        Used.Add(E.Uuid);
        E.Parent := G;
        G.Entries.Add(E);
        E := nil;
        Inc(Result.EntriesAdded);
      finally
        E.Free;
      end;
    end;
  finally
    Used.Free;
  end;
end;

function ImportCsv(Db: TPwDatabase; Stream: TStream; const Opt: TImportOptions;
  HasHeader: Boolean): TImportResult;
var
  B: TBytes;
  Text: string;
  Table: TCsvTable;
  Map: TArray<TCsvColumn>;
  Count: Int64;
begin
  Count := Stream.Size - Stream.Position;
  SetLength(B, Count);
  if Count > 0 then
    Stream.ReadBuffer(B[0], Count);
  Text := DecodeCsvBytes(B);
  Table := ParseCsv(Text, DetectCsvDelimiter(Text));
  if Length(Table) = 0 then
  begin
    FillChar(Result, SizeOf(Result), 0);
    Exit;
  end;
  if HasHeader then
  begin
    Map := MapCsvHeaders(Table[0]);
    Result := ImportCsvTable(Db, Table, 1, Map, Opt);
  end
  else
  begin
    Map := DefaultCsvMapping(Length(Table[0]));
    Result := ImportCsvTable(Db, Table, 0, Map, Opt);
  end;
end;

end.

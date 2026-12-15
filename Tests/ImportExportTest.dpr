program ImportExportTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections, System.Classes, Winapi.ActiveX,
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
  KeePassLib.Export in '..\KeePassLib\KeePassLib.Export.pas',
  KeePassLib.Import in '..\KeePassLib\KeePassLib.Import.pas';

const
  Uuml = #$00FC;
  Euro = #$20AC;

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

function Str(const S: string): TBytes;
begin
  Result := TEncoding.UTF8.GetBytes(S);
end;

function BytesOf(S: TBytesStream): string;
begin
  Result := TEncoding.UTF8.GetString(S.Bytes, 0, S.Size);
end;

function SameTime(A, B: TDateTime): Boolean;
begin
  Result := Abs(A - B) < 2 / 86400;
end;

// KDBX XML stores line breaks as LF; ignore CR differences in XML round trips.
function NormNl(const S: string): string;
begin
  Result := S.Replace(#13#10, #10).Replace(#13, #10);
end;

function CompareEntries(A, B: TPwEntry; const Where: string): Boolean;
var
  I: Integer;
  S: TPwStringItem;
  Bin: TProtectedBinary;
begin
  Result := True;
  if not A.Uuid.Equals(B.Uuid) then begin Check(False, Where + ': uuid'); Result := False; end;
  if A.Strings.Count <> B.Strings.Count then
  begin
    Check(False, Where + ': string count ' + A.Strings.Count.ToString + '/' + B.Strings.Count.ToString);
    Exit(False);
  end;
  for S in A.Strings do
  begin
    if not B.HasString(S.Key) then begin Check(False, Where + ': missing ' + S.Key); Result := False; Continue; end;
    if NormNl(B.GetString(S.Key).AsString) <> NormNl(S.Value.AsString) then
    begin Check(False, Where + ': value ' + S.Key); Result := False; end;
  end;
  if A.Tags <> B.Tags then begin Check(False, Where + ': tags'); Result := False; end;
  if A.IconID <> B.IconID then begin Check(False, Where + ': icon'); Result := False; end;
  if A.Times.Expires <> B.Times.Expires then begin Check(False, Where + ': expires'); Result := False; end;
  if not SameTime(A.Times.CreationTime, B.Times.CreationTime) then begin Check(False, Where + ': ctime'); Result := False; end;
  if not SameTime(A.Times.LastModificationTime, B.Times.LastModificationTime) then begin Check(False, Where + ': mtime'); Result := False; end;
  if A.Binaries.Count <> B.Binaries.Count then begin Check(False, Where + ': binaries'); Exit(False); end;
  for I := 0 to A.Binaries.Count - 1 do
  begin
    if A.Binaries[I].Key <> B.Binaries[I].Key then begin Check(False, Where + ': bin key'); Result := False; end;
    Bin := B.Binaries[I].Value;
    if not A.Binaries[I].Value.ContentEquals(Bin) then begin Check(False, Where + ': bin data'); Result := False; end;
  end;
  if A.CustomData.Count <> B.CustomData.Count then begin Check(False, Where + ': customdata'); Result := False; end;
  if A.History.Count <> B.History.Count then
  begin
    Check(False, Where + ': history count');
    Exit(False);
  end;
  for I := 0 to A.History.Count - 1 do
    if not CompareEntries(A.History[I], B.History[I], Where + ' history ' + I.ToString) then
      Result := False;
end;

function CompareGroups(A, B: TPwGroup; const Where: string): Boolean;
var
  I: Integer;
begin
  Result := True;
  if (A.Name <> B.Name) or not A.Uuid.Equals(B.Uuid) or (NormNl(A.Notes) <> NormNl(B.Notes)) then
  begin Check(False, Where + ': group props ' + A.Name + ' [' + A.Notes.Replace(#13, '\r').Replace(#10, '\n') + '] vs [' + B.Notes.Replace(#13, '\r').Replace(#10, '\n') + ']'); Exit(False); end;
  if (A.Entries.Count <> B.Entries.Count) or (A.Groups.Count <> B.Groups.Count) then
  begin Check(False, Where + ': counts in ' + A.Name); Exit(False); end;
  for I := 0 to A.Entries.Count - 1 do
    if not CompareEntries(A.Entries[I], B.Entries[I], Where + '/' + A.Entries[I].Title) then
      Result := False;
  for I := 0 to A.Groups.Count - 1 do
    if not CompareGroups(A.Groups[I], B.Groups[I], Where + '/' + A.Groups[I].Name) then
      Result := False;
end;

function Plain(const S: string): TProtectedValue;
begin
  Result := TProtectedValue.FromString(S, False);
end;

procedure BuildSample(K: TKdbxFile);
var
  Root, G1, G2: TPwGroup;
  E: TPwEntry;
begin
  K.NewDatabase('Sample <&> DB');
  Root := K.Database.RootGroup;
  G1 := Root.AddNewGroup('Internet & "Shops"');
  G1.Notes := 'group notes'#13#10'line 2';
  G2 := G1.AddNewGroup('Sub/Slash');
  E := G1.AddNewEntry;
  E.Title := 'Shop <1>';
  E.UserName := 'user@example.com';
  E.URL := 'https://example.com/?a=1&b=2';
  E.Notes := 'Line 1'#13#10'Line 2 "quoted"'#10'Line 3, with comma';
  E.Tags := 'a;b;c';
  E.IconID := 12;
  E.Times.Expires := True;
  E.Times.ExpiryTime := EncodeDate(2031, 5, 17) + EncodeTime(10, 20, 30, 0);
  E.SetString('Custom A', TProtectedValue.FromString('secret ' + Uuml + Euro + ' value', True));
  E.SetString('Custom B', Plain('plain'#13#10'multi'));
  E.SetBinary('file.txt', TProtectedValue.Create(Str('attachment data'), False));
  E.CreateBackup(10, MaxInt);
  E.Title := 'Shop <1> v2';
  E.Password := 'newpw';
  E.CreateBackup(10, MaxInt);
  E.Password := 'p"w,d;'#9'1';
  E := G2.AddNewEntry;
  E.Title := 'Deep';
  E.Password := 'deep';
  E := Root.AddNewEntry;
  E.Title := 'Root entry';
  E.UserName := 'root';
end;

procedure TestXmlRoundTrip;
var
  K, K2: TKdbxFile;
  MS: TBytesStream;
  Text: string;
  Db: TPwDatabase;
  Opt: TImportOptions;
  R: TImportResult;
  Cnt: Integer;
begin
  K := TKdbxFile.Create;
  K2 := TKdbxFile.Create;
  MS := TBytesStream.Create;
  try
    BuildSample(K);
    ExportKeePassXml(K, MS);
    Text := BytesOf(MS);
    Check(Text.Contains('<KeePassFile>'), 'xml root');
    Check(Text.Contains('p&quot;w') or Text.Contains('p"w'), 'password in plain text');
    Check(not Text.Contains('Protected="True"'), 'no protected attribute');
    Check(Text.Contains('secret ' + Uuml + Euro + ' value'), 'protected custom field exported plain');
    MS.Position := 0;
    K2.LoadXmlFromStream(MS);
    Check(K2.IsOpen, 'k2 open');
    Check(K2.Name = K.Name, 'db name');
    CompareGroups(K.Database.RootGroup, K2.Database.RootGroup, 'xml');
    Check(K2.Database.RootGroup.Groups[0].Entries[0].History.Count = 2, 'history count');

    // exporting the loaded copy again is stable
    MS.Clear;
    ExportKeePassXml(K2, MS);
    Check(BytesOf(MS).Contains('Custom A'), 'second export');

    // Import into the same database: conflicts -> new UUIDs, nothing lost
    MS.Clear;
    ExportKeePassXml(K, MS);
    MS.Position := 0;
    Db := K.Database;
    Cnt := Db.RootGroup.EntryCount;
    Opt := TImportOptions.Default(Db.RootGroup);
    Opt.WrapGroupName := 'Imported';
    R := ImportKeePassXml(Db, MS, Opt);
    Check(R.EntriesAdded = Cnt, 'entries added ' + R.EntriesAdded.ToString);
    Check(R.UuidsRenewed >= Cnt, 'uuids renewed ' + R.UuidsRenewed.ToString);
    Check(Db.RootGroup.EntryCount = 2 * Cnt, 'total entries');
    Check(Db.RootGroup.FindGroup(K2.Database.RootGroup.Uuid) <> nil, 'imported root group kept');

    // SkipIdentical into new target db that already holds the data
    MS.Position := 0;
    Opt := TImportOptions.Default(K2.Database.RootGroup);
    Opt.SkipIdentical := True;
    R := ImportKeePassXml(K2.Database, MS, Opt);
    Check(R.EntriesAdded = 0, 'identical entries skipped, added ' + R.EntriesAdded.ToString);
    Check(R.EntriesSkipped = Cnt, 'skipped count ' + R.EntriesSkipped.ToString);
  finally
    MS.Free;
    K2.Free;
    K.Free;
  end;
end;

procedure TestXmlBadInput;
var
  K: TKdbxFile;
  MS: TBytesStream;
  Raised: Boolean;
begin
  K := TKdbxFile.Create;
  MS := TBytesStream.Create(Str('<NotKeePass/>'));
  try
    Raised := False;
    try
      K.LoadXmlFromStream(MS);
    except
      Raised := True;
    end;
    Check(Raised, 'invalid xml rejected');
    Check(not K.IsOpen, 'not open after failure');
  finally
    MS.Free;
    K.Free;
  end;
end;

procedure TestCsvParser;
var
  T: TCsvTable;
begin
  T := ParseCsv('a,"b,c","d""e","f'#13#10'g"'#13#10'x,,y'#10#10'last', ',');
  Check(Length(T) = 4, 'csv rows ' + Length(T).ToString);
  Check((Length(T[0]) = 4) and (T[0][1] = 'b,c') and (T[0][2] = 'd"e') and (T[0][3] = 'f'#13#10'g'), 'csv quoted fields');
  Check((Length(T[1]) = 3) and (T[1][1] = ''), 'empty field');
  Check((Length(T[2]) = 1) and (T[2][0] = ''), 'empty line row');
  Check(T[3][0] = 'last', 'last row without terminator');
  Check(DetectCsvDelimiter('a;b;c'#13#10'1,2') = ';', 'semicolon detect');
  Check(DetectCsvDelimiter('"a;b",c') = ',', 'quoted delimiter ignored');
  Check(CsvQuote('plain') = 'plain', 'no quote needed');
  Check(CsvQuote('a"b') = '"a""b"', 'quote escape');
  Check(CsvQuote('a,b') = '"a,b"', 'comma quoted');
  Check(DecodeCsvBytes(TBytes.Create($EF, $BB, $BF, $C3, $BC)) = Uuml, 'utf8 bom');
  Check(DecodeCsvBytes(TBytes.Create($C3, $BC)) = Uuml, 'utf8 no bom');
  Check(DecodeCsvBytes(TBytes.Create($FC)) = Uuml, 'ansi fallback');
end;

procedure TestCsvRoundTrip;
var
  K: TKdbxFile;
  Db2: TPwDatabase;
  MS: TBytesStream;
  Opt: TCsvExportOptions;
  IOpt: TImportOptions;
  R: TImportResult;
  Text: string;
  A, B: TPwEntry;
  G: TPwGroup;
  BomMode: Boolean;
begin
  K := TKdbxFile.Create;
  Db2 := TPwDatabase.Create;
  MS := TBytesStream.Create;
  try
    BuildSample(K);
    for BomMode in [False, True] do
    begin
      MS.Clear;
      Db2.Clear;
      Db2.RootGroup.Uuid := TPwUuid.NewRandom;
      Db2.RootGroup.Name := 'Target';
      Opt := TCsvExportOptions.Default;
      Opt.Bom := BomMode;
      ExportCsv(K.Database.RootGroup, MS, Opt);
      Text := BytesOf(MS);
      Check(Text.Contains('"Line 1'#13#10'Line 2 ""quoted""'#10'Line 3, with comma"'), 'quoted multi-line note');
      Check(Text.Contains('Custom: Custom A'), 'custom column');
      MS.Position := 0;
      IOpt := TImportOptions.Default(Db2.RootGroup);
      R := ImportCsv(Db2, MS, IOpt);
      Check(R.EntriesAdded = 3, 'csv entries ' + R.EntriesAdded.ToString);
      Check(R.GroupsAdded = 2, 'csv groups ' + R.GroupsAdded.ToString);
      G := Db2.RootGroup.Groups[0];
      Check(G.Name = 'Internet & "Shops"', 'group name');
      Check((G.Groups.Count = 1) and (G.Groups[0].Name = 'Sub/Slash'), 'slash in group name survives');
      A := K.Database.RootGroup.Groups[0].Entries[0];
      B := G.Entries[0];
      Check(B.Title = A.Title, 'title');
      Check(B.UserName = A.UserName, 'user');
      Check(B.Password = A.Password, 'password with quote/comma/tab');
      Check(B.URL = A.URL, 'url');
      Check(B.Notes = A.Notes, 'notes with line breaks and quotes');
      Check(B.Tags = A.Tags, 'tags');
      Check(B.Times.Expires and SameTime(B.Times.ExpiryTime, A.Times.ExpiryTime), 'expiry');
      Check(SameTime(B.Times.CreationTime, A.Times.CreationTime), 'creation time');
      Check(B.GetString('Custom A').AsString = 'secret ' + Uuml + Euro + ' value', 'custom field unicode');
      Check(B.GetString('Custom B').AsString = 'plain'#13#10'multi', 'custom field multi-line');
      Check(G.Groups[0].Entries[0].Title = 'Deep', 'deep entry');
      Check(Db2.RootGroup.Entries.Count = 1, 'root entry in target');
    end;
  finally
    MS.Free;
    Db2.Free;
    K.Free;
  end;
end;

procedure TestCsvMapping;
var
  Db: TPwDatabase;
  Table: TCsvTable;
  Map: TArray<TCsvColumn>;
  Opt: TImportOptions;
  R: TImportResult;
  MS: TBytesStream;
  E: TPwEntry;
begin
  Db := TPwDatabase.Create;
  try
    Db.RootGroup.Uuid := TPwUuid.NewRandom;
    Db.RootGroup.Name := 'R';
    // KeePass 1.x style header, semicolon, ANSI bytes, UTF-8 BOM absent
    MS := TBytesStream.Create(Str('"Account";"Login Name";"Password";"Web Site";"Comments"'#13#10 +
      '"Mail ' + Uuml + '";"me";"pw;1";"http://x";"c1"'#13#10';;;;'#13#10));
    try
      Opt := TImportOptions.Default(Db.RootGroup);
      R := ImportCsv(Db, MS, Opt);
    finally
      MS.Free;
    end;
    Check(R.EntriesAdded = 2, 'rows imported ' + R.EntriesAdded.ToString);
    E := Db.RootGroup.Entries[0];
    Check((E.Title = 'Mail ' + Uuml) and (E.UserName = 'me') and (E.Password = 'pw;1') and
      (E.URL = 'http://x') and (E.Notes = 'c1'), 'keepass 1 headers mapped');

    // explicit mapping without header; duplicate skip
    Table := ParseCsv('x,Title1,user1,pw1'#13#10'x,Title1,user1,pw1', ',');
    SetLength(Map, 4);
    Map[0].Kind := ckSkip;
    Map[1].Kind := ckTitle;
    Map[2].Kind := ckUserName;
    Map[3].Kind := ckPassword;
    Opt.SkipIdentical := True;
    R := ImportCsvTable(Db, Table, 0, Map, Opt);
    Check((R.EntriesAdded = 1) and (R.EntriesSkipped = 1), 'identical rows skipped');
  finally
    Db.Free;
  end;
end;

procedure TestUndoIntegration;
var
  K: TKdbxFile;
  U: TUndoManager;
  Bin: TGUID;
  Opt: TImportOptions;
  R: TImportResult;
  MS: TBytesStream;
  Before: Integer;
begin
  K := TKdbxFile.Create;
  U := TUndoManager.Create(10);
  MS := TBytesStream.Create(Str('Title,Password'#13#10'A,1'#13#10'B,2'#13#10));
  try
    BuildSample(K);
    Bin := TGUID.Empty;
    Before := K.Database.RootGroup.EntryCount;
    U.Push(K.Database, 'Import', Bin);
    Opt := TImportOptions.Default(K.Database.RootGroup);
    Opt.WrapGroupName := 'Import test';
    R := ImportCsv(K.Database, MS, Opt);
    Check(K.Database.RootGroup.EntryCount = Before + 2, 'import adds');
    Check(R.GroupsAdded = 1, 'wrap group');
    Check(U.Undo(K.Database, Bin), 'undo import');
    Check(K.Database.RootGroup.EntryCount = Before, 'undo removes imported entries');
  finally
    MS.Free;
    U.Free;
    K.Free;
  end;
end;

procedure TestHtml;
var
  K: TKdbxFile;
  MS: TBytesStream;
  Text: string;
begin
  K := TKdbxFile.Create;
  MS := TBytesStream.Create;
  try
    BuildSample(K);
    ExportHtml(K.Database.RootGroup, MS, False);
    Text := BytesOf(MS);
    Check(Text.Contains('Shop &lt;1&gt;'), 'html escaped');
    Check(not Text.Contains('newpw'), 'password hidden');
    MS.Clear;
    ExportHtml(K.Database.RootGroup, MS, True);
    Check(BytesOf(MS).Contains('p&quot;w'), 'password shown on request');
  finally
    MS.Free;
    K.Free;
  end;
end;

begin
  CoInitialize(nil);
  try
    TestXmlRoundTrip;
    TestXmlBadInput;
    TestCsvParser;
    TestCsvRoundTrip;
    TestCsvMapping;
    TestUndoIntegration;
    TestHtml;
  except
    on E: Exception do
    begin
      Inc(Fails);
      Writeln('EXCEPTION: ', E.ClassName, ': ', E.Message);
    end;
  end;
  if Fails = 0 then
    Writeln('ImportExportTest: all passed')
  else
  begin
    Writeln('ImportExportTest: ', Fails, ' failure(s)');
    ExitCode := 1;
  end;
end.

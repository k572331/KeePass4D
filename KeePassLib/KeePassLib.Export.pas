unit KeePassLib.Export;

{ Export of entries: KeePass XML 2.x (unencrypted), CSV (UTF-8) and HTML.
  VCL-free. Times are written as UTC ISO 8601 (yyyy-mm-ddThh:nn:ssZ). }

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections,
  KeePassLib.Model, KeePassLib;

type
  TCsvExportOptions = record
    /// Field delimiter (default comma).
    Delimiter: Char;
    /// Write a UTF-8 byte order mark (helps Excel).
    Bom: Boolean;
    IncludeHeader: Boolean;
    /// Adds Created, Modified, Expires, Expiry Time and UUID columns.
    IncludeTimes: Boolean;
    /// Adds one column per custom string field (union over all exported entries).
    IncludeCustomFields: Boolean;
    /// Group whose subtree is skipped (e.g. the recycle bin); may be nil.
    ExcludeGroup: TPwGroup;
    class function Default: TCsvExportOptions; static;
  end;

const
  CsvHeaderGroup = 'Group';
  CsvHeaderTitle = 'Title';
  CsvHeaderUserName = 'Username';
  CsvHeaderPassword = 'Password';
  CsvHeaderUrl = 'URL';
  CsvHeaderNotes = 'Notes';
  CsvHeaderTags = 'Tags';
  CsvHeaderCreated = 'Created';
  CsvHeaderModified = 'Modified';
  CsvHeaderExpires = 'Expires';
  CsvHeaderExpiryTime = 'Expiry Time';
  CsvHeaderUuid = 'UUID';
  CsvCustomPrefix = 'Custom: ';
  GroupPathSeparator = '/';

/// Unencrypted KeePass XML 2.x (all data incl. history, custom fields, binaries).
procedure ExportKeePassXml(K: TKdbxFile; Stream: TStream);

/// Quotes a CSV field when needed (delimiter, quote, CR or LF inside).
function CsvQuote(const S: string; Delimiter: Char = ','): string;

/// Exports the entries of Root (recursively). Group column = path below Root,
/// segments separated by '/' ('/' inside a name is written as '\/').
procedure ExportCsv(Root: TPwGroup; Stream: TStream; const Opt: TCsvExportOptions);

/// Simple HTML list of the entries of Root; passwords only if IncludePasswords.
procedure ExportHtml(Root: TPwGroup; Stream: TStream; IncludePasswords: Boolean;
  ExcludeGroup: TPwGroup = nil);

function FormatIsoUtc(T: TDateTime): string;

implementation

uses
  System.DateUtils;

class function TCsvExportOptions.Default: TCsvExportOptions;
begin
  Result.Delimiter := ',';
  Result.Bom := False;
  Result.IncludeHeader := True;
  Result.IncludeTimes := True;
  Result.IncludeCustomFields := True;
  Result.ExcludeGroup := nil;
end;

function FormatIsoUtc(T: TDateTime): string;
begin
  if T = 0 then
    Exit('');
  Result := FormatDateTime('yyyy"-"mm"-"dd"T"hh":"nn":"ss"Z"', T);
end;

procedure ExportKeePassXml(K: TKdbxFile; Stream: TStream);
begin
  K.SaveXmlToStream(Stream);
end;

function CsvQuote(const S: string; Delimiter: Char): string;
begin
  if (S.IndexOf(Delimiter) >= 0) or (S.IndexOf('"') >= 0) or (S.IndexOf(#13) >= 0) or
     (S.IndexOf(#10) >= 0) or (S.StartsWith(' ')) or (S.EndsWith(' ')) then
    Result := '"' + S.Replace('"', '""') + '"'
  else
    Result := S;
end;

procedure WriteText(Stream: TStream; const S: string);
var
  B: TBytes;
begin
  B := TEncoding.UTF8.GetBytes(S);
  if Length(B) > 0 then
    Stream.WriteBuffer(B[0], Length(B));
end;

function PathSegment(const Name: string): string;
begin
  Result := Name.Replace('\', '\\').Replace(GroupPathSeparator, '\' + GroupPathSeparator);
end;

procedure CollectEntries(G, Root, Exclude: TPwGroup; const Path: string;
  List: TList<TPair<string, TPwEntry>>);
var
  E: TPwEntry;
  S: TPwGroup;
  P: string;
begin
  if G = Exclude then
    Exit;
  for E in G.Entries do
    List.Add(TPair<string, TPwEntry>.Create(Path, E));
  for S in G.Groups do
  begin
    if Path = '' then
      P := PathSegment(S.Name)
    else
      P := Path + GroupPathSeparator + PathSegment(S.Name);
    CollectEntries(S, Root, Exclude, P, List);
  end;
end;

function IsStandardKey(const K: string): Boolean;
begin
  Result := (K = 'Title') or (K = 'UserName') or (K = 'Password') or (K = 'URL') or
    (K = 'Notes');
end;

procedure ExportCsv(Root: TPwGroup; Stream: TStream; const Opt: TCsvExportOptions);
var
  List: TList<TPair<string, TPwEntry>>;
  Custom: TList<string>;
  Pair: TPair<string, TPwEntry>;
  Item: TPwStringItem;
  SB: TStringBuilder;
  D: string;
  C: string;

  procedure Add(const S: string; First: Boolean = False);
  begin
    if not First then
      SB.Append(D);
    SB.Append(CsvQuote(S, Opt.Delimiter));
  end;

begin
  D := Opt.Delimiter;
  List := TList<TPair<string, TPwEntry>>.Create;
  Custom := TList<string>.Create;
  SB := TStringBuilder.Create;
  try
    CollectEntries(Root, Root, Opt.ExcludeGroup, '', List);
    if Opt.IncludeCustomFields then
      for Pair in List do
        for Item in Pair.Value.Strings do
          if not IsStandardKey(Item.Key) and not Custom.Contains(Item.Key) then
            Custom.Add(Item.Key);

    if Opt.Bom then
      WriteText(Stream, #$FEFF);
    if Opt.IncludeHeader then
    begin
      Add(CsvHeaderGroup, True);
      Add(CsvHeaderTitle);
      Add(CsvHeaderUserName);
      Add(CsvHeaderPassword);
      Add(CsvHeaderUrl);
      Add(CsvHeaderNotes);
      Add(CsvHeaderTags);
      if Opt.IncludeTimes then
      begin
        Add(CsvHeaderCreated);
        Add(CsvHeaderModified);
        Add(CsvHeaderExpires);
        Add(CsvHeaderExpiryTime);
        Add(CsvHeaderUuid);
      end;
      for C in Custom do
        Add(CsvCustomPrefix + C);
      SB.Append(#13#10);
    end;
    for Pair in List do
    begin
      Add(Pair.Key, True);
      Add(Pair.Value.Title);
      Add(Pair.Value.UserName);
      Add(Pair.Value.Password);
      Add(Pair.Value.URL);
      Add(Pair.Value.Notes);
      Add(Pair.Value.Tags);
      if Opt.IncludeTimes then
      begin
        Add(FormatIsoUtc(Pair.Value.Times.CreationTime));
        Add(FormatIsoUtc(Pair.Value.Times.LastModificationTime));
        if Pair.Value.Times.Expires then
          Add('true')
        else
          Add('false');
        Add(FormatIsoUtc(Pair.Value.Times.ExpiryTime));
        Add(Pair.Value.Uuid.ToHex);
      end;
      for C in Custom do
        if Pair.Value.HasString(C) then
          Add(Pair.Value.GetString(C).AsString)
        else
          Add('');
      SB.Append(#13#10);
    end;
    WriteText(Stream, SB.ToString);
  finally
    SB.Free;
    Custom.Free;
    List.Free;
  end;
end;

function HtmlEsc(const S: string): string;
begin
  Result := S.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')
    .Replace('"', '&quot;').Replace(#13#10, '<br>').Replace(#10, '<br>').Replace(#13, '<br>');
end;

procedure ExportHtml(Root: TPwGroup; Stream: TStream; IncludePasswords: Boolean;
  ExcludeGroup: TPwGroup);
var
  List: TList<TPair<string, TPwEntry>>;
  Pair: TPair<string, TPwEntry>;
  SB: TStringBuilder;
  Pw: string;
begin
  List := TList<TPair<string, TPwEntry>>.Create;
  SB := TStringBuilder.Create;
  try
    CollectEntries(Root, Root, ExcludeGroup, '', List);
    SB.Append('<!DOCTYPE html>'#13#10'<html><head><meta charset="utf-8">'#13#10);
    SB.Append('<title>').Append(HtmlEsc(Root.Name)).Append('</title>'#13#10);
    SB.Append('<style>body{font-family:sans-serif}table{border-collapse:collapse}');
    SB.Append('td,th{border:1px solid #999;padding:2px 6px;vertical-align:top}');
    SB.Append('</style></head><body>'#13#10);
    SB.Append('<h1>').Append(HtmlEsc(Root.Name)).Append('</h1>'#13#10);
    SB.Append('<table>'#13#10'<tr><th>Group</th><th>Title</th><th>User name</th>');
    SB.Append('<th>Password</th><th>URL</th><th>Notes</th></tr>'#13#10);
    for Pair in List do
    begin
      if IncludePasswords then
        Pw := Pair.Value.Password
      else
        Pw := '********';
      SB.Append('<tr><td>').Append(HtmlEsc(Pair.Key.Replace('\/', '/')));
      SB.Append('</td><td>').Append(HtmlEsc(Pair.Value.Title));
      SB.Append('</td><td>').Append(HtmlEsc(Pair.Value.UserName));
      SB.Append('</td><td>').Append(HtmlEsc(Pw));
      SB.Append('</td><td>').Append(HtmlEsc(Pair.Value.URL));
      SB.Append('</td><td>').Append(HtmlEsc(Pair.Value.Notes));
      SB.Append('</td></tr>'#13#10);
    end;
    SB.Append('</table>'#13#10'</body></html>'#13#10);
    WriteText(Stream, SB.ToString);
  finally
    SB.Free;
    List.Free;
  end;
end;

end.

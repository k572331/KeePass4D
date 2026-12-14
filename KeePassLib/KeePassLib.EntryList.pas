unit KeePassLib.EntryList;

{ Column model, text/typed comparison and stable sorting for the entry list
  (no VCL; unit-testable). }

interface

uses
  System.SysUtils, System.Classes, System.DateUtils, System.Character,
  System.Generics.Collections, System.Generics.Defaults,
  KeePassLib.Model;

type
  TEntryColumn = (ecTitle, ecUserName, ecPassword, ecUrl, ecNotes, ecCreationTime,
    ecLastModTime, ecLastAccessTime, ecExpiryTime, ecTags, ecAttachments, ecUuid,
    ecGroup, ecUsageCount);

  TColumnItem = record
    Col: TEntryColumn;
    Visible: Boolean;
    Width: Integer;
  end;

  TColumnConfig = record
    Items: TArray<TColumnItem>;
    HasSort: Boolean;
    SortCol: TEntryColumn;
    SortAsc: Boolean;
    class function Default: TColumnConfig; static;
    /// Parses the persisted form; unknown/duplicate parts are ignored, missing
    /// columns are appended (hidden), at least one column stays visible.
    class function FromString(const S: string): TColumnConfig; static;
    function ToString: string;
    function IndexOf(ACol: TEntryColumn): Integer;
    function IsVisible(ACol: TEntryColumn): Boolean;
    procedure SetVisible(ACol: TEntryColumn; AVisible: Boolean);
    procedure SetWidth(ACol: TEntryColumn; AWidth: Integer);
    function VisibleCount: Integer;
    /// Click on a column header: new column sorts ascending, same column toggles.
    procedure ToggleSort(ACol: TEntryColumn);
    procedure Normalize;
  end;

const
  MinColumnWidth = 20;
  MaxColumnWidth = 2000;

function ColumnName(ACol: TEntryColumn): string;
function ColumnDefaultWidth(ACol: TEntryColumn): Integer;
/// Display text; passwords are always masked.
function ColumnText(E: TPwEntry; ACol: TEntryColumn): string;
function FormatPwTime(T: TDateTime): string;
/// Case-insensitive comparison treating digit runs as numbers ("a2" < "a10").
function CompareNatural(const A, B: string): Integer;
/// Compares by the column's real value (dates as dates, counts as numbers, text naturally).
function CompareEntries(A, B: TPwEntry; ACol: TEntryColumn): Integer;
/// Stable sort (ties keep the current order, also when descending).
procedure SortEntries(List: TList<TPwEntry>; ACol: TEntryColumn; Ascending: Boolean);

implementation

uses
  System.Math, System.StrUtils;

const
  ColumnIds: array[TEntryColumn] of string = ('Title', 'UserName', 'Password', 'Url',
    'Notes', 'Created', 'Modified', 'Accessed', 'Expires', 'Tags', 'Attachments', 'Uuid',
    'Group', 'UsageCount');
  ColumnNames: array[TEntryColumn] of string = ('Title', 'User name', 'Password', 'URL',
    'Notes', 'Creation time', 'Last modification time', 'Last access time', 'Expiry time',
    'Tags', 'Attachments', 'UUID', 'Group', 'Usage count');
  ColumnWidths: array[TEntryColumn] of Integer = (160, 120, 100, 180, 160, 130, 130, 130,
    130, 100, 80, 220, 120, 70);

function ColumnName(ACol: TEntryColumn): string;
begin
  Result := ColumnNames[ACol];
end;

function ColumnDefaultWidth(ACol: TEntryColumn): Integer;
begin
  Result := ColumnWidths[ACol];
end;

function FormatPwTime(T: TDateTime): string;
begin
  if T = 0 then Result := '' else Result := DateTimeToStr(TTimeZone.Local.ToLocalTime(T));
end;

function GroupPath(E: TPwEntry): string;
var
  G: TPwGroup;
begin
  Result := '';
  if not (E.Parent is TPwGroup) then Exit;
  G := TPwGroup(E.Parent);
  while G <> nil do
  begin
    if Result = '' then Result := G.Name else Result := G.Name + ' > ' + Result;
    G := G.Parent;
  end;
end;

function ColumnText(E: TPwEntry; ACol: TEntryColumn): string;
begin
  case ACol of
    ecTitle: Result := E.Title;
    ecUserName: Result := E.UserName;
    ecPassword: Result := '********';
    ecUrl: Result := E.URL;
    ecNotes: Result := StringReplace(StringReplace(E.Notes, #13#10, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
    ecCreationTime: Result := FormatPwTime(E.Times.CreationTime);
    ecLastModTime: Result := FormatPwTime(E.Times.LastModificationTime);
    ecLastAccessTime: Result := FormatPwTime(E.Times.LastAccessTime);
    ecExpiryTime:
      if E.Times.Expires then Result := FormatPwTime(E.Times.ExpiryTime) else Result := '';
    ecTags: Result := E.Tags;
    ecAttachments: Result := E.Binaries.Count.ToString;
    ecUuid: Result := E.Uuid.ToHex;
    ecGroup: Result := GroupPath(E);
    ecUsageCount: Result := E.Times.UsageCount.ToString;
  else
    Result := '';
  end;
end;

function CompareNatural(const A, B: string): Integer;
var
  I, J, SA, SB: Integer;
  NA, NB: string;
  CA, CB: Char;
begin
  I := 1;
  J := 1;
  while (I <= A.Length) and (J <= B.Length) do
  begin
    CA := A[I];
    CB := B[J];
    if CA.IsDigit and CB.IsDigit then
    begin
      SA := I;
      SB := J;
      while (I <= A.Length) and A[I].IsDigit do Inc(I);
      while (J <= B.Length) and B[J].IsDigit do Inc(J);
      NA := Copy(A, SA, I - SA).TrimLeft(['0']);
      NB := Copy(B, SB, J - SB).TrimLeft(['0']);
      if NA.Length <> NB.Length then
        Exit(Sign(NA.Length - NB.Length));
      Result := CompareStr(NA, NB);
      if Result <> 0 then Exit(Sign(Result));
    end
    else
    begin
      Result := CompareText(CA, CB);
      if Result <> 0 then Exit(Sign(Result));
      Inc(I);
      Inc(J);
    end;
  end;
  Result := Sign((A.Length - I) - (B.Length - J));
end;

function CompareTimes(const A, B: TDateTime): Integer;
begin
  Result := CompareValue(A, B);
end;

function ExpiryKey(E: TPwEntry): TDateTime;
begin
  // Entries that never expire sort after all dated ones.
  if E.Times.Expires then Result := E.Times.ExpiryTime else Result := MaxDouble;
end;

function CompareEntries(A, B: TPwEntry; ACol: TEntryColumn): Integer;
begin
  case ACol of
    ecCreationTime: Result := CompareTimes(A.Times.CreationTime, B.Times.CreationTime);
    ecLastModTime: Result := CompareTimes(A.Times.LastModificationTime, B.Times.LastModificationTime);
    ecLastAccessTime: Result := CompareTimes(A.Times.LastAccessTime, B.Times.LastAccessTime);
    ecExpiryTime: Result := CompareTimes(ExpiryKey(A), ExpiryKey(B));
    ecAttachments: Result := CompareValue(A.Binaries.Count, B.Binaries.Count);
    ecUsageCount: Result := CompareValue(A.Times.UsageCount, B.Times.UsageCount);
    ecPassword: Result := CompareNatural(A.Password, B.Password);
  else
    Result := CompareNatural(ColumnText(A, ACol), ColumnText(B, ACol));
  end;
end;

procedure SortEntries(List: TList<TPwEntry>; ACol: TEntryColumn; Ascending: Boolean);
type
  TKeyed = record
    E: TPwEntry;
    Idx: Integer;
  end;
var
  Arr: TArray<TKeyed>;
  I: Integer;
begin
  SetLength(Arr, List.Count);
  for I := 0 to List.Count - 1 do
  begin
    Arr[I].E := List[I];
    Arr[I].Idx := I;
  end;
  TArray.Sort<TKeyed>(Arr, TComparer<TKeyed>.Construct(
    function(const L, R: TKeyed): Integer
    begin
      Result := CompareEntries(L.E, R.E, ACol);
      if not Ascending then Result := -Result;
      if Result = 0 then Result := L.Idx - R.Idx;
    end));
  for I := 0 to High(Arr) do
    List[I] := Arr[I].E;
end;

{ TColumnConfig }

class function TColumnConfig.Default: TColumnConfig;
var
  C: TEntryColumn;
begin
  SetLength(Result.Items, Ord(High(TEntryColumn)) + 1);
  for C := Low(TEntryColumn) to High(TEntryColumn) do
  begin
    Result.Items[Ord(C)].Col := C;
    Result.Items[Ord(C)].Visible := C in [ecTitle, ecUserName, ecPassword, ecUrl, ecNotes];
    Result.Items[Ord(C)].Width := ColumnDefaultWidth(C);
  end;
  Result.HasSort := False;
  Result.SortCol := ecTitle;
  Result.SortAsc := True;
end;

function TColumnConfig.IndexOf(ACol: TEntryColumn): Integer;
var
  I: Integer;
begin
  for I := 0 to High(Items) do
    if Items[I].Col = ACol then Exit(I);
  Result := -1;
end;

function TColumnConfig.IsVisible(ACol: TEntryColumn): Boolean;
var
  I: Integer;
begin
  I := IndexOf(ACol);
  Result := (I >= 0) and Items[I].Visible;
end;

function TColumnConfig.VisibleCount: Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(Items) do
    if Items[I].Visible then Inc(Result);
end;

procedure TColumnConfig.SetVisible(ACol: TEntryColumn; AVisible: Boolean);
var
  I: Integer;
begin
  I := IndexOf(ACol);
  if I < 0 then Exit;
  // The last visible column cannot be hidden.
  if not AVisible and Items[I].Visible and (VisibleCount <= 1) then Exit;
  Items[I].Visible := AVisible;
end;

procedure TColumnConfig.SetWidth(ACol: TEntryColumn; AWidth: Integer);
var
  I: Integer;
begin
  I := IndexOf(ACol);
  if I >= 0 then Items[I].Width := EnsureRange(AWidth, MinColumnWidth, MaxColumnWidth);
end;

procedure TColumnConfig.ToggleSort(ACol: TEntryColumn);
begin
  if HasSort and (SortCol = ACol) then
    SortAsc := not SortAsc
  else
  begin
    HasSort := True;
    SortCol := ACol;
    SortAsc := True;
  end;
end;

procedure TColumnConfig.Normalize;
var
  I: Integer;
  C: TEntryColumn;
  Def: TColumnConfig;
begin
  Def := Default;
  for C := Low(TEntryColumn) to High(TEntryColumn) do
    if IndexOf(C) < 0 then
    begin
      SetLength(Items, System.Length(Items) + 1);
      Items[High(Items)] := Def.Items[Ord(C)];
      Items[High(Items)].Visible := False;
    end;
  for I := 0 to High(Items) do
    Items[I].Width := EnsureRange(Items[I].Width, MinColumnWidth, MaxColumnWidth);
  if VisibleCount = 0 then Items[IndexOf(ecTitle)].Visible := True;
end;

{ Format: "Title:1:160,UserName:0:120,...|Modified:D" (A = ascending, D = descending). }
function TColumnConfig.ToString: string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(Items) do
  begin
    if I > 0 then Result := Result + ',';
    Result := Result + Format('%s:%d:%d', [ColumnIds[Items[I].Col], Ord(Items[I].Visible), Items[I].Width]);
  end;
  if HasSort then
    Result := Result + '|' + ColumnIds[SortCol] + ':' + IfThen(SortAsc, 'A', 'D');
end;

function ColumnFromId(const Id: string; out C: TEntryColumn): Boolean;
var
  X: TEntryColumn;
begin
  for X := Low(TEntryColumn) to High(TEntryColumn) do
    if SameText(ColumnIds[X], Id) then
    begin
      C := X;
      Exit(True);
    end;
  Result := False;
end;

class function TColumnConfig.FromString(const S: string): TColumnConfig;
var
  P: Integer;
  Cols, SortPart, Part: string;
  Fields: TArray<string>;
  C: TEntryColumn;
  W: Integer;
  Item: TColumnItem;
begin
  Result := Default;
  if Trim(S) = '' then Exit;
  Result.Items := nil;
  P := S.IndexOf('|');
  if P >= 0 then
  begin
    Cols := S.Substring(0, P);
    SortPart := S.Substring(P + 1);
  end
  else
  begin
    Cols := S;
    SortPart := '';
  end;
  for Part in Cols.Split([',']) do
  begin
    Fields := Part.Split([':']);
    if (System.Length(Fields) < 2) or not ColumnFromId(Trim(Fields[0]), C) then Continue;
    if Result.IndexOf(C) >= 0 then Continue;
    Item.Col := C;
    Item.Visible := Trim(Fields[1]) = '1';
    if (System.Length(Fields) >= 3) and TryStrToInt(Trim(Fields[2]), W) then
      Item.Width := W
    else
      Item.Width := ColumnDefaultWidth(C);
    Result.Items := Result.Items + [Item];
  end;
  Result.HasSort := False;
  Result.SortCol := ecTitle;
  Result.SortAsc := True;
  Fields := SortPart.Split([':']);
  if (System.Length(Fields) = 2) and ColumnFromId(Trim(Fields[0]), C) then
  begin
    Result.HasSort := True;
    Result.SortCol := C;
    Result.SortAsc := not SameText(Trim(Fields[1]), 'D');
  end;
  if System.Length(Result.Items) = 0 then
  begin
    Result := Default;
    Exit;
  end;
  Result.Normalize;
end;

end.

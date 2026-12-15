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

unit ImportExportUnit;

{ File > Import / Export dialogs (code-built). The logic lives in
  KeePassLib.Import / KeePassLib.Export. }

interface

uses
  System.SysUtils, Vcl.Forms, KeePassLib, KeePassLib.Model;

/// Export dialog + file dialog + warning + write. Current = selected group (may be nil).
procedure RunExport(Owner: TCustomForm; K: TKdbxFile; Current: TPwGroup);

type
  TUndoProc = reference to procedure;

/// Import dialog flow. PushUndo is called right before the database is changed,
/// DiscardUndo if the import fails. Returns True if the database was changed.
function RunImport(Owner: TCustomForm; K: TKdbxFile; Target: TPwGroup;
  const PushUndo, DiscardUndo: TUndoProc): Boolean;

implementation

uses
  System.Classes, System.Math, System.Generics.Collections, Vcl.Controls, Vcl.StdCtrls,
  Vcl.Dialogs, Vcl.ExtCtrls,
  System.StrUtils, System.UITypes, KeePassLib.Export, KeePassLib.Import;

type
  TNotifyHolder = class
  public
    Proc: TProc;
    procedure Fire(Sender: TObject);
  end;

procedure TNotifyHolder.Fire(Sender: TObject);
begin
  Proc();
end;

const
  DlgMargin = 12;

function AddLabel(Parent: TWinControl; const ACaption: string; X, Y, W: Integer;
  Lines: Integer = 1): TLabel;
begin
  Result := TLabel.Create(Parent);
  Result.Parent := Parent;
  Result.AutoSize := False;
  Result.WordWrap := Lines > 1;
  Result.EllipsisPosition := epEndEllipsis;
  Result.SetBounds(X, Y, W, 17 * Lines);
  Result.Caption := ACaption;
end;

function AddCheck(Parent: TWinControl; const ACaption: string; X, Y, W: Integer;
  Checked: Boolean): TCheckBox;
begin
  Result := TCheckBox.Create(Parent);
  Result.Parent := Parent;
  Result.SetBounds(X, Y, W, 20);
  Result.Caption := ACaption;
  Result.Checked := Checked;
end;

procedure AddOkCancel(Dlg: TForm; const OkCaption: string);
var
  Btn: TButton;
begin
  Btn := TButton.Create(Dlg);
  Btn.Parent := Dlg;
  Btn.Caption := OkCaption;
  Btn.Default := True;
  Btn.ModalResult := mrOk;
  Btn.SetBounds(Dlg.ClientWidth - 176, Dlg.ClientHeight - 38, 80, 26);
  Btn := TButton.Create(Dlg);
  Btn.Parent := Dlg;
  Btn.Caption := 'Cancel';
  Btn.Cancel := True;
  Btn.ModalResult := mrCancel;
  Btn.SetBounds(Dlg.ClientWidth - 92, Dlg.ClientHeight - 38, 80, 26);
end;

function NewDialog(Owner: TCustomForm; const ACaption: string; W, H: Integer): TForm;
begin
  Result := TForm.CreateNew(Owner);
  Result.Caption := ACaption;
  Result.BorderStyle := bsDialog;
  Result.Position := poOwnerFormCenter;
  Result.ClientWidth := W;
  Result.ClientHeight := H;
end;

{ Export }

procedure RunExport(Owner: TCustomForm; K: TKdbxFile; Current: TPwGroup);
type
  TFmt = (fmXml, fmCsv, fmHtml);
const
  FmtNames: array[TFmt] of string = ('KeePass XML (2.x)', 'CSV (comma separated values, UTF-8)',
    'HTML list');
  FmtExt: array[TFmt] of string = ('xml', 'csv', 'html');
  FmtFilter: array[TFmt] of string = ('KeePass XML (*.xml)|*.xml|All files (*.*)|*.*',
    'CSV files (*.csv)|*.csv|All files (*.*)|*.*',
    'HTML files (*.html)|*.html|All files (*.*)|*.*');
var
  Dlg: TForm;
  CmbFmt, CmbDelim: TComboBox;
  RbAll, RbGroup: TRadioButton;
  ChkBin, ChkBom, ChkPw, ChkTimes: TCheckBox;
  Fmt: TFmt;
  Src: TPwGroup;
  Save: TSaveDialog;
  FS: TFileStream;
  CsvOpt: TCsvExportOptions;
  Excl: TPwGroup;
  Cnt: Integer;
  Y: Integer;
  Holder: TNotifyHolder;

begin
  if not K.IsOpen then Exit;
  Dlg := NewDialog(Owner, 'Export', 460, 330);
  Holder := TNotifyHolder.Create;
  try
    AddLabel(Dlg, 'Export format:', DlgMargin, 12, 200);
    CmbFmt := TComboBox.Create(Dlg);
    CmbFmt.Parent := Dlg;
    CmbFmt.Style := csDropDownList;
    CmbFmt.SetBounds(DlgMargin, 32, Dlg.ClientWidth - 2 * DlgMargin, 24);
    for Fmt := Low(TFmt) to High(TFmt) do
      CmbFmt.Items.Add(FmtNames[Fmt]);
    CmbFmt.ItemIndex := 0;

    Y := 68;
    AddLabel(Dlg, 'Scope (CSV / HTML):', DlgMargin, Y, 200);
    RbAll := TRadioButton.Create(Dlg);
    RbAll.Parent := Dlg;
    RbAll.SetBounds(DlgMargin, Y + 20, Dlg.ClientWidth - 2 * DlgMargin, 20);
    RbAll.Caption := 'Entire database';
    RbAll.Checked := True;
    RbGroup := TRadioButton.Create(Dlg);
    RbGroup.Parent := Dlg;
    RbGroup.SetBounds(DlgMargin, Y + 42, Dlg.ClientWidth - 2 * DlgMargin, 20);
    if Current <> nil then
      RbGroup.Caption := 'Selected group and its subgroups: ' + Current.Name
    else
      RbGroup.Caption := 'Selected group and its subgroups';
    ChkBin := AddCheck(Dlg, 'Do not export the recycle bin', DlgMargin, Y + 68,
      Dlg.ClientWidth - 2 * DlgMargin, True);

    Y := 150;
    AddLabel(Dlg, 'CSV delimiter:', DlgMargin, Y + 3, 100);
    CmbDelim := TComboBox.Create(Dlg);
    CmbDelim.Parent := Dlg;
    CmbDelim.Style := csDropDownList;
    CmbDelim.SetBounds(120, Y, 140, 24);
    CmbDelim.Items.AddStrings(['Comma (,)', 'Semicolon (;)', 'Tab']);
    CmbDelim.ItemIndex := 0;
    ChkBom := AddCheck(Dlg, 'Write UTF-8 byte order mark (BOM, e.g. for Excel)', DlgMargin,
      Y + 32, Dlg.ClientWidth - 2 * DlgMargin, False);
    ChkTimes := AddCheck(Dlg, 'Include times and UUID columns', DlgMargin, Y + 54,
      Dlg.ClientWidth - 2 * DlgMargin, True);
    ChkPw := AddCheck(Dlg, 'HTML: include passwords (otherwise masked)', DlgMargin, Y + 76,
      Dlg.ClientWidth - 2 * DlgMargin, False);
    AddLabel(Dlg, 'KeePass XML contains the complete database (history, custom fields, ' +
      'attachments).', DlgMargin, Y + 104, Dlg.ClientWidth - 2 * DlgMargin, 2);

    Holder.Proc := procedure
    begin
      RbAll.Enabled := TFmt(CmbFmt.ItemIndex) <> fmXml;
      RbGroup.Enabled := (Current <> nil) and (TFmt(CmbFmt.ItemIndex) <> fmXml);
      ChkBin.Enabled := TFmt(CmbFmt.ItemIndex) <> fmXml;
      CmbDelim.Enabled := TFmt(CmbFmt.ItemIndex) = fmCsv;
      ChkBom.Enabled := TFmt(CmbFmt.ItemIndex) = fmCsv;
      ChkTimes.Enabled := TFmt(CmbFmt.ItemIndex) = fmCsv;
      ChkPw.Enabled := TFmt(CmbFmt.ItemIndex) = fmHtml;
    end;
    CmbFmt.OnChange := Holder.Fire;
    Holder.Proc();
    AddOkCancel(Dlg, 'Export...');
    if Dlg.ShowModal <> mrOk then Exit;
    Fmt := TFmt(CmbFmt.ItemIndex);
    Src := K.Database.RootGroup;
    if RbGroup.Checked and RbGroup.Enabled and (Current <> nil) then
      Src := Current;
    Excl := nil;
    if ChkBin.Checked and ChkBin.Enabled then
      Excl := K.GetRecycleBin(False);
    CsvOpt := TCsvExportOptions.Default;
    CsvOpt.Bom := ChkBom.Checked;
    CsvOpt.IncludeTimes := ChkTimes.Checked;
    CsvOpt.ExcludeGroup := Excl;
    case CmbDelim.ItemIndex of
      1: CsvOpt.Delimiter := ';';
      2: CsvOpt.Delimiter := #9;
    end;
    Cnt := Src.EntryCount;
    if (Excl <> nil) and (Excl.IsDescendantOf(Src) or (Excl = Src)) then
      Cnt := Cnt - Excl.EntryCount;
    if (Fmt <> fmHtml) or ChkPw.Checked then
      if MessageDlg('The exported file is NOT encrypted: it contains all passwords as ' +
        'readable text. Anyone with access to the file can read them.' + sLineBreak + sLineBreak +
        'Store the file only in a safe place and delete it when it is no longer needed.' +
        sLineBreak + sLineBreak + 'Export anyway?', mtWarning, [mbYes, mbNo], 0) <> mrYes then
        Exit;
  finally
    Dlg.Free;
    Holder.Free;
  end;

  Save := TSaveDialog.Create(Owner);
  try
    Save.Title := 'Export - ' + FmtNames[Fmt];
    Save.Filter := FmtFilter[Fmt];
    Save.DefaultExt := FmtExt[Fmt];
    Save.FileName := ChangeFileExt(K.Name, '') + '.' + FmtExt[Fmt];
    Save.Options := Save.Options + [ofOverwritePrompt, ofPathMustExist];
    if not Save.Execute then Exit;
    try
      FS := TFileStream.Create(Save.FileName, fmCreate);
      try
        case Fmt of
          fmXml: ExportKeePassXml(K, FS);
          fmCsv: ExportCsv(Src, FS, CsvOpt);
          fmHtml: ExportHtml(Src, FS, ChkPw.Checked, Excl);
        end;
      finally
        FS.Free;
      end;
    except
      on E: Exception do
      begin
        MessageDlg('Export failed: ' + E.Message, mtError, [mbOk], 0);
        Exit;
      end;
    end;
    if Fmt = fmXml then
      MessageDlg('Database exported to' + sLineBreak + Save.FileName, mtInformation, [mbOk], 0)
    else
      MessageDlg(Format('%d entries exported to' + sLineBreak + '%s', [Cnt, Save.FileName]),
        mtInformation, [mbOk], 0);
  finally
    Save.Free;
  end;
end;

{ Import }

type
  TCsvMapUi = class
  private
    FParent: TScrollBox;
    FTable: TCsvTable;
    FChkHeader: TCheckBox;
    FCombos: TList<TComboBox>;
    FLabels: TList<TLabel>;
    FSample: TList<TLabel>;
    FCount: Integer;
  public
    constructor Create(AParent: TScrollBox; const ATable: TCsvTable; AChkHeader: TCheckBox);
    destructor Destroy; override;
    procedure Rebuild(Sender: TObject);
    function Mapping: TArray<TCsvColumn>;
    function FirstRow: Integer;
  end;

constructor TCsvMapUi.Create(AParent: TScrollBox; const ATable: TCsvTable;
  AChkHeader: TCheckBox);
var
  I, Cols: Integer;
  K: TCsvColumnKind;
begin
  inherited Create;
  FParent := AParent;
  FTable := ATable;
  FChkHeader := AChkHeader;
  FCombos := TList<TComboBox>.Create;
  FLabels := TList<TLabel>.Create;
  FSample := TList<TLabel>.Create;
  Cols := 0;
  for I := 0 to Min(High(FTable), 50) do
    Cols := Max(Cols, Length(FTable[I]));
  FCount := Cols;
  for I := 0 to Cols - 1 do
  begin
    FLabels.Add(AddLabel(FParent, '', 4, 6 + I * 28, 150));
    FSample.Add(AddLabel(FParent, '', 160, 6 + I * 28, 150));
    FCombos.Add(TComboBox.Create(FParent));
    FCombos[I].Parent := FParent;
    FCombos[I].Style := csDropDownList;
    FCombos[I].SetBounds(318, 2 + I * 28, 160, 24);
    for K := Low(TCsvColumnKind) to High(TCsvColumnKind) do
      FCombos[I].Items.Add(CsvColumnKindNames[K]);
    FCombos[I].ItemIndex := 0;
  end;
  Rebuild(nil);
end;

destructor TCsvMapUi.Destroy;
begin
  FSample.Free;
  FLabels.Free;
  FCombos.Free;
  inherited;
end;

function TCsvMapUi.FirstRow: Integer;
begin
  Result := IfThen(FChkHeader.Checked, 1, 0);
end;

procedure TCsvMapUi.Rebuild(Sender: TObject);
var
  Map: TArray<TCsvColumn>;
  I: Integer;
  S: string;
begin
  if Length(FTable) = 0 then Exit;
  if FChkHeader.Checked then
    Map := MapCsvHeaders(FTable[0])
  else
    Map := DefaultCsvMapping(FCount);
  for I := 0 to FCount - 1 do
  begin
    if FChkHeader.Checked and (I < Length(FTable[0])) then
      FLabels[I].Caption := FTable[0][I]
    else
      FLabels[I].Caption := 'Column ' + IntToStr(I + 1);
    S := '';
    if FirstRow <= High(FTable) then
      if I < Length(FTable[FirstRow]) then
        S := FTable[FirstRow][I].Replace(#13, ' ').Replace(#10, ' ');
    FSample[I].Caption := S;
    if I < Length(Map) then
      FCombos[I].ItemIndex := Ord(Map[I].Kind);
  end;
end;

function TCsvMapUi.Mapping: TArray<TCsvColumn>;
var
  I: Integer;
begin
  SetLength(Result, FCount);
  for I := 0 to FCount - 1 do
  begin
    Result[I].Kind := TCsvColumnKind(FCombos[I].ItemIndex);
    Result[I].CustomName := '';
    if Result[I].Kind = ckCustom then
    begin
      if FChkHeader.Checked and (I < Length(FTable[0])) and (FTable[0][I].Trim <> '') then
        Result[I].CustomName := FTable[0][I].Trim
      else
        Result[I].CustomName := 'Column ' + IntToStr(I + 1);
      if SameText(Copy(Result[I].CustomName, 1, 8), 'Custom: ') then
        Result[I].CustomName := Copy(Result[I].CustomName, 9, MaxInt);
    end;
  end;
end;

function RunImport(Owner: TCustomForm; K: TKdbxFile; Target: TPwGroup;
  const PushUndo, DiscardUndo: TUndoProc): Boolean;
var
  Open: TOpenDialog;
  FileName: string;
  Bytes: TBytes;
  FS: TFileStream;
  IsXml: Boolean;
  Text: string;
  Table: TCsvTable;
  Dlg: TForm;
  ChkWrap, ChkMerge, ChkSkip, ChkHeader: TCheckBox;
  EdName: TEdit;
  Scroll: TScrollBox;
  MapUi: TCsvMapUi;
  Opt: TImportOptions;
  Res: TImportResult;
  Map: TArray<TCsvColumn>;
  First, H, Y: Integer;
  MS: TBytesStream;
  I: Integer;
  HasTitle: Boolean;
begin
  Result := False;
  if (not K.IsOpen) or (Target = nil) then Exit;
  Open := TOpenDialog.Create(Owner);
  try
    Open.Title := 'Import';
    Open.Filter := 'KeePass XML 2.x (*.xml)|*.xml|CSV files (*.csv;*.txt)|*.csv;*.txt|' +
      'All files (*.*)|*.*';
    Open.Options := Open.Options + [ofFileMustExist, ofPathMustExist];
    if not Open.Execute then Exit;
    FileName := Open.FileName;
  finally
    Open.Free;
  end;

  try
    FS := TFileStream.Create(FileName, fmOpenRead or fmShareDenyNone);
    try
      SetLength(Bytes, FS.Size);
      if FS.Size > 0 then FS.ReadBuffer(Bytes[0], FS.Size);
    finally
      FS.Free;
    end;
  except
    on E: Exception do
    begin
      MessageDlg('The file cannot be read: ' + E.Message, mtError, [mbOk], 0);
      Exit;
    end;
  end;

  Text := DecodeCsvBytes(Bytes);
  IsXml := SameText(ExtractFileExt(FileName), '.xml') or
    (not SameText(ExtractFileExt(FileName), '.csv') and Text.TrimLeft.StartsWith('<'));
  Table := nil;
  if not IsXml then
  begin
    Table := ParseCsv(Text, DetectCsvDelimiter(Text));
    if Length(Table) = 0 then
    begin
      MessageDlg('The file contains no data.', mtWarning, [mbOk], 0);
      Exit;
    end;
  end;

  H := IfThen(IsXml, 200, 480);
  Dlg := NewDialog(Owner, IfThen(IsXml, 'Import KeePass XML', 'Import CSV'), 520, H);
  MapUi := nil;
  try
    AddLabel(Dlg, 'File: ' + FileName, DlgMargin, 10, Dlg.ClientWidth - 2 * DlgMargin);
    Y := 34;
    if not IsXml then
    begin
      ChkHeader := AddCheck(Dlg, 'First row contains column names', DlgMargin, Y,
        Dlg.ClientWidth - 2 * DlgMargin, True);
      AddLabel(Dlg, 'Column in file', DlgMargin + 4, Y + 26, 150);
      AddLabel(Dlg, 'Example (first data row)', DlgMargin + 160, Y + 26, 150);
      AddLabel(Dlg, 'Import as', DlgMargin + 318, Y + 26, 160);
      Scroll := TScrollBox.Create(Dlg);
      Scroll.Parent := Dlg;
      Scroll.SetBounds(DlgMargin, Y + 46, Dlg.ClientWidth - 2 * DlgMargin, 200);
      Scroll.VertScrollBar.Smooth := True;
      MapUi := TCsvMapUi.Create(Scroll, Table, ChkHeader);
      ChkHeader.OnClick := MapUi.Rebuild;
      Y := Y + 254;
    end
    else
      ChkHeader := nil;

    ChkWrap := AddCheck(Dlg, 'Put imported data into a new group named:', DlgMargin, Y, 300,
      IsXml);
    EdName := TEdit.Create(Dlg);
    EdName.Parent := Dlg;
    EdName.SetBounds(DlgMargin + 306, Y - 1, Dlg.ClientWidth - 2 * DlgMargin - 306, 24);
    EdName.Text := 'Import ' + FormatDateTime('yyyy-mm-dd hh:nn', Now);
    ChkMerge := AddCheck(Dlg, 'Reuse existing groups with the same name', DlgMargin, Y + 26,
      Dlg.ClientWidth - 2 * DlgMargin, True);
    ChkSkip := AddCheck(Dlg, 'Skip entries identical to existing ones', DlgMargin, Y + 48,
      Dlg.ClientWidth - 2 * DlgMargin, False);
    AddLabel(Dlg, 'Target group: ' + Target.Name + '. Entries whose UUID already exists get ' +
      'a new UUID.', DlgMargin, Y + 72, Dlg.ClientWidth - 2 * DlgMargin, 2);
    AddOkCancel(Dlg, 'Import');
    if Dlg.ShowModal <> mrOk then Exit;

    Opt := TImportOptions.Default(Target);
    if ChkWrap.Checked then Opt.WrapGroupName := Trim(EdName.Text);
    Opt.MergeGroups := ChkMerge.Checked;
    Opt.SkipIdentical := ChkSkip.Checked;
    if not IsXml then
    begin
      Map := MapUi.Mapping;
      First := MapUi.FirstRow;
      HasTitle := False;
      for I := 0 to High(Map) do
        if Map[I].Kind = ckTitle then HasTitle := True;
      if (not HasTitle) and (MessageDlg('No column is mapped to "Title". Import anyway?',
        mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then Exit;
    end;
  finally
    MapUi.Free;
    Dlg.Free;
  end;

  PushUndo;
  try
    if IsXml then
    begin
      MS := TBytesStream.Create(Bytes);
      try
        Res := ImportKeePassXml(K.Database, MS, Opt);
      finally
        MS.Free;
      end;
    end
    else
      Res := ImportCsvTable(K.Database, Table, First, Map, Opt);
  except
    on E: Exception do
    begin
      DiscardUndo;
      MessageDlg('Import failed: ' + E.Message, mtError, [mbOk], 0);
      Exit;
    end;
  end;
  if (Res.EntriesAdded = 0) and (Res.GroupsAdded = 0) then
    DiscardUndo
  else
    Result := True;
  MessageDlg('Import finished.' + sLineBreak + sLineBreak + Res.Summary, mtInformation,
    [mbOk], 0);
end;

end.

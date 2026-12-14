/// Code-built "Database settings" dialog (general, security, history).
unit DbSettingsUnit;

interface

uses
  System.Classes, KeePassLib;

/// Edits the settings of the open database. Nothing is changed on Cancel; on OK the
/// settings are applied and the result is True if anything actually changed (the
/// caller marks the database dirty - the values are written on the next save).
function DatabaseSettingsDialog(AOwner: TComponent; K: TKdbxFile): Boolean;

implementation

uses
  Winapi.Windows, System.SysUtils, System.Math, System.Generics.Collections,
  Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Vcl.StdCtrls, Vcl.ComCtrls, System.UITypes,
  KeePassLib.Model, EditUnit;

const
  MiB = Int64(1024) * 1024;

function GuidOf(G: TPwGroup): TGUID;
begin
  Result := TGUID.Create(G.Uuid.ToBytes);
end;

function ParseUInt(const S: string; Min, Max: UInt64; const What: string): UInt64;
var
  V: UInt64;
begin
  if not TryStrToUInt64(Trim(S), V) or (V < Min) or (V > Max) then
    raise EConvertError.CreateFmt('%s must be a number between %u and %u.', [What, Min, Max]);
  Result := V;
end;

function DatabaseSettingsDialog(AOwner: TComponent; K: TKdbxFile): Boolean;
const
  Captions: array[0..14] of string = ('Database name', 'Description', 'Default user name',
    'Recycle bin group', 'Encryption algorithm', 'Compression', 'File format',
    'Key derivation', 'Iterations', 'Memory (MiB)', 'Parallelism', 'AES-KDF rounds',
    'History entries', 'History size (MiB)', 'Argon2 memory');
  PageW = 456;
var
  F: TForm;
  PC: TPageControl;
  TabGen, TabSec, TabHist: TTabSheet;
  EdName, EdUser, EdRounds, EdIter, EdMem, EdPar, EdHistItems, EdHistSize: TEdit;
  MemoDesc: TMemo;
  ChkBin, ChkItems, ChkSize: TCheckBox;
  CbBin, CbCipher, CbComp, CbFormat, CbKdf: TComboBox;
  BtnCal, BtnBin: TButton;
  CreateBin: Boolean;
  Groups: TList<TPwGroup>;
  ColX, CtlW, I, BinIdx, OrigMajor: Integer;
  OrigIter, OrigMem, OrigRounds, OrigPar, OrigItems, OrigSizeMiB: string;
  Done: Boolean;
  Changed: Boolean;
  ApplyFn: TFunc<Boolean>;
  UpdateKdfControls, FormatChanged, SecurityChanged, Calibrate: TProc;

  procedure CollectGroups(G: TPwGroup; Depth: Integer);
  var
    C: TPwGroup;
  begin
    for C in G.Groups do
    begin
      Groups.Add(C);
      CbBin.Items.Add(StringOfChar(' ', Depth * 3) + C.Name);
      CollectGroups(C, Depth + 1);
    end;
  end;

  function Lbl(Page: TTabSheet; const ACaption: string; Y: Integer): TLabel;
  begin
    Result := AddLabel(Page, ACaption, 8, Y);
    Result.AutoSize := True;
  end;

  function KdfIndex: Integer;
  begin
    Result := CbKdf.ItemIndex;
  end;

  procedure InitHandlers;
  begin
    UpdateKdfControls := procedure
      var
        Aes: Boolean;
      begin
        Aes := CbKdf.ItemIndex = 0;
        EdRounds.Enabled := Aes;
        EdIter.Enabled := not Aes;
        EdMem.Enabled := not Aes;
        EdPar.Enabled := not Aes;
      end;
    FormatChanged := procedure
      begin
        if CbFormat.ItemIndex = 0 then
        begin
          CbCipher.ItemIndex := 0;
          CbKdf.ItemIndex := 0;
          UpdateKdfControls;
        end;
      end;
    SecurityChanged := procedure
      begin
        if (CbCipher.ItemIndex <> 0) or (CbKdf.ItemIndex <> 0) then
          CbFormat.ItemIndex := 1;
        UpdateKdfControls;
      end;
    Calibrate := procedure
      var
        Mem, Par: UInt64;
        Old: TCursor;
      begin
        Old := Screen.Cursor;
        Screen.Cursor := crHourGlass;
        try
          if CbKdf.ItemIndex = 0 then
            EdRounds.Text := UIntToStr(CalibrateAesRounds(1000))
          else
          begin
            Mem := ParseUInt(EdMem.Text, 1, 4095, 'Memory');
            Par := ParseUInt(EdPar.Text, 1, 255, 'Parallelism');
            EdIter.Text := UIntToStr(CalibrateArgon2Iterations(TKdfKind(CbKdf.ItemIndex),
              Mem * MiB, Par, 1000));
          end;
        finally
          Screen.Cursor := Old;
        end;
      end;
  end;

  procedure InitApply;
  begin
  ApplyFn := function: Boolean
  var
    NewVal: UInt64;
    NewItems: Integer;
    NewSize: Int64;
    SelBin: TPwGroup;
    Kind: TKdfKind;
    Chg: Boolean;
    S: string;
  begin
    Chg := False;

    // Validate everything first so a bad value leaves the database untouched.
    Kind := TKdfKind(CbKdf.ItemIndex);
    if Kind = TKdfKind.AesKdf then
      ParseUInt(EdRounds.Text, 1, High(Int64), 'AES-KDF rounds')
    else
    begin
      ParseUInt(EdIter.Text, 1, $FFFFFFFF, 'Iterations');
      ParseUInt(EdMem.Text, 1, 4095, 'Memory');
      ParseUInt(EdPar.Text, 1, 255, 'Parallelism');
    end;
    if ChkItems.Checked then
      ParseUInt(EdHistItems.Text, 0, MaxInt, 'History entries');
    if ChkSize.Checked then
      ParseUInt(EdHistSize.Text, 1, 1048576, 'History size');

    S := Trim(EdName.Text);
    if S <> K.Name then
    begin
      K.Name := S;
      Chg := True;
    end;
    S := TrimRight(MemoDesc.Lines.Text);
    if S <> TrimRight(K.Description.Text) then
    begin
      K.Description.Text := S;
      Chg := True;
    end;
    if EdUser.Text <> K.DefaultUserName then
    begin
      K.DefaultUserName := EdUser.Text;
      Chg := True;
    end;

    if ChkBin.Checked <> K.RecycleBinEnabled then
    begin
      K.RecycleBinEnabled := ChkBin.Checked;
      Chg := True;
    end;
    if CbBin.ItemIndex > 0 then
      SelBin := Groups[CbBin.ItemIndex - 1]
    else
      SelBin := nil;
    if (CbBin.ItemIndex <> BinIdx) then
    begin
      if SelBin <> nil then
        K.RecycleBinUUID := GuidOf(SelBin)
      else
        K.RecycleBinUUID := TGUID.Empty;
      Chg := True;
    end;
    if CreateBin and (SelBin = nil) and (K.GetRecycleBin(False) = nil) then
    begin
      K.GetRecycleBin(True);
      Chg := True;
    end;

    begin
      K.UseChaCha20 := CbCipher.ItemIndex = 1;
      Chg := True;
    end;
    if (CbComp.ItemIndex = 1) <> K.UseGZip then
    begin
      K.UseGZip := CbComp.ItemIndex = 1;
      Chg := True;
    end;
    if Kind <> K.KdfKind then
    begin
      K.KdfKind := Kind;
      Chg := True;
    end;
    if (Kind = TKdfKind.AesKdf) and (EdRounds.Text <> OrigRounds) then
    begin
      K.KdfRounds := ParseUInt(EdRounds.Text, 1, High(Int64), 'AES-KDF rounds');
      Chg := True;
    end;
    if Kind <> TKdfKind.AesKdf then
    begin
      if EdIter.Text <> OrigIter then
      begin
        K.Argon2Iterations := ParseUInt(EdIter.Text, 1, $FFFFFFFF, 'Iterations');
        Chg := True;
      end;
      if EdMem.Text <> OrigMem then
      begin
        K.Argon2Memory := ParseUInt(EdMem.Text, 1, 4095, 'Memory') * UInt64(MiB);
        Chg := True;
      end;
      if EdPar.Text <> OrigPar then
      begin
        NewVal := ParseUInt(EdPar.Text, 1, 255, 'Parallelism');
        K.Argon2Parallelism := UInt32(NewVal);
        Chg := True;
      end;
    end;
    if (CbFormat.ItemIndex = 0) <> (OrigMajor = 3) then
    begin
      if CbFormat.ItemIndex = 0 then
        K.TargetMajor := 3
      else
        K.TargetMajor := 4;
      Chg := True;
    end;

    if ChkItems.Checked then
      NewItems := Integer(ParseUInt(EdHistItems.Text, 0, MaxInt, 'History entries'))
    else
      NewItems := -1;
    if (EdHistItems.Text <> OrigItems) or (ChkItems.Checked <> (K.HistoryMaxItems >= 0)) then
      if NewItems <> K.HistoryMaxItems then
      begin
        K.HistoryMaxItems := NewItems;
        Chg := True;
      end;
    if ChkSize.Checked then
      NewSize := Int64(ParseUInt(EdHistSize.Text, 1, 1048576, 'History size')) * MiB
    else
      NewSize := -1;
    if (EdHistSize.Text <> OrigSizeMiB) or (ChkSize.Checked <> (K.HistoryMaxSize >= 0)) then
      if NewSize <> K.HistoryMaxSize then
      begin
        K.HistoryMaxSize := NewSize;
        Chg := True;
      end;
    Result := Chg;
  end;
  end;

begin
  Result := False;
  InitHandlers;
  InitApply;
  Done := False;
  CreateBin := False;
  Changed := False;  Groups := TList<TPwGroup>.Create;
  F := NewDlg(AOwner, 'Database settings', 480, 440);
  try
    // Common control column: widest caption plus a gap, so no caption is cut off.
    F.Canvas.Font := F.Font;
    ColX := 0;
    for I := Low(Captions) to High(Captions) do
      ColX := Max(ColX, F.Canvas.TextWidth(Captions[I]));
    ColX := ColX + 24;
    CtlW := PageW - ColX - 20;

    PC := TPageControl.Create(F);
    PC.Parent := F;
    PC.SetBounds(8, 8, 464, 384);
    TabGen := TTabSheet.Create(PC);
    TabGen.PageControl := PC;
    TabGen.Caption := 'General';
    TabSec := TTabSheet.Create(PC);
    TabSec.PageControl := PC;
    TabSec.Caption := 'Security';
    TabHist := TTabSheet.Create(PC);
    TabHist.PageControl := PC;
    TabHist.Caption := 'Advanced';

    // General
    Lbl(TabGen, 'Database name', 12);
    EdName := AddEdit(TabGen, ColX, 12, CtlW, K.Name);
    Lbl(TabGen, 'Description', 44);
    MemoDesc := TMemo.Create(TabGen);
    MemoDesc.Parent := TabGen;
    MemoDesc.SetBounds(ColX, 44, CtlW, 90);
    MemoDesc.ScrollBars := ssVertical;
    MemoDesc.Lines.Text := TrimRight(K.Description.Text);
    Lbl(TabGen, 'Default user name', 146);
    EdUser := AddEdit(TabGen, ColX, 146, CtlW, K.DefaultUserName);
    ChkBin := TCheckBox.Create(TabGen);
    ChkBin.Parent := TabGen;
    ChkBin.SetBounds(ColX, 184, CtlW, 20);
    ChkBin.Caption := 'Use recycle bin for deleted entries and groups';
    ChkBin.Checked := K.RecycleBinEnabled;
    Lbl(TabGen, 'Recycle bin group', 214);
    CbBin := AddCombo(TabGen, ColX, 214, CtlW, ['(automatic: "Recycle Bin" group is created when needed)'], 0);
    CollectGroups(K.Database.RootGroup, 0);
    BinIdx := 0;
    for I := 0 to Groups.Count - 1 do
      if IsEqualGUID(GuidOf(Groups[I]), K.RecycleBinUUID) then
        BinIdx := I + 1;
    CbBin.ItemIndex := BinIdx;
    BtnBin := AddButton(TabGen, 'Create recycle bin now', ColX, 246, 200,
      procedure
      begin
        CreateBin := True;
        ChkBin.Checked := True;
        BtnBin.Enabled := False;
        BtnBin.Caption := 'Recycle bin will be created';
      end);
    BtnBin.Width := Max(BtnBin.Width, F.Canvas.TextWidth('Recycle bin will be created') + 32);
    BtnBin.Enabled := K.GetRecycleBin(False) = nil;
    AddNote(TabGen, 'Creates the "Recycle Bin" group immediately when OK is pressed, instead of ' +
      'when the first entry or group is deleted.', 8, 280, PageW - 24);

    // Security
    OrigMajor := K.TargetMajor;
    Lbl(TabSec, 'File format', 12);
    if OrigMajor = 3 then I := 0 else I := 1;
    CbFormat := AddCombo(TabSec, ColX, 12, CtlW, ['KDBX 3.1 (AES-256 and AES-KDF only)',
      'KDBX 4.1 (recommended)'], I);
    Lbl(TabSec, 'Encryption algorithm', 44);
    if K.UseChaCha20 then I := 1 else I := 0;
    CbCipher := AddCombo(TabSec, ColX, 44, CtlW, ['AES-256', 'ChaCha20'], I);
    Lbl(TabSec, 'Compression', 76);
    if K.UseGZip then I := 1 else I := 0;
    CbComp := AddCombo(TabSec, ColX, 76, CtlW, ['None', 'GZip'], I);
    Lbl(TabSec, 'Key derivation', 112);
    CbKdf := AddCombo(TabSec, ColX, 112, CtlW, ['AES-KDF', 'Argon2d', 'Argon2id'], Ord(K.KdfKind));
    OrigRounds := UIntToStr(K.KdfRounds);
    OrigIter := UIntToStr(K.Argon2Iterations);
    OrigMem := UIntToStr(UInt64(K.Argon2Memory) div UInt64(MiB));
    if (K.Argon2Memory mod UInt64(MiB)) <> 0 then
      OrigMem := UIntToStr(UInt64(K.Argon2Memory) div UInt64(MiB) + 1);
    OrigPar := UIntToStr(K.Argon2Parallelism);
    Lbl(TabSec, 'AES-KDF rounds', 144);
    EdRounds := AddEdit(TabSec, ColX, 144, CtlW, OrigRounds);
    Lbl(TabSec, 'Iterations', 176);
    EdIter := AddEdit(TabSec, ColX, 176, CtlW, OrigIter);
    Lbl(TabSec, 'Memory (MiB)', 208);
    EdMem := AddEdit(TabSec, ColX, 208, CtlW, OrigMem);
    Lbl(TabSec, 'Parallelism', 240);
    EdPar := AddEdit(TabSec, ColX, 240, CtlW, OrigPar);
    BtnCal := AddButton(TabSec, '1 second delay', ColX, 274, 130,
      procedure
      begin
        try
          Calibrate;
        except
          on E: EConvertError do
            MessageDlg(E.Message, mtWarning, [mbOk], 0);
        end;
      end);
    AddNote(TabSec, 'Calibrates the iteration/round count so that unlocking takes about one ' +
      'second on this computer (memory and parallelism are kept). Higher values make ' +
      'brute-force attacks harder. The settings are written to the file when the database ' +
      'is saved. KDBX 3.1 can only store AES-256 with AES-KDF; selecting ChaCha20 or ' +
      'Argon2 switches the format to KDBX 4.1.', 8, 310, PageW - 24);
    CbFormat.OnChange := ProcEvent(F, procedure begin FormatChanged end);
    CbCipher.OnChange := ProcEvent(F, procedure begin SecurityChanged end);
    CbKdf.OnChange := ProcEvent(F, procedure begin SecurityChanged end);
    UpdateKdfControls;

    // Advanced (history)
    ChkItems := TCheckBox.Create(TabHist);
    ChkItems.Parent := TabHist;
    ChkItems.SetBounds(8, 12, PageW - 24, 20);
    ChkItems.Caption := 'Limit the number of history entries per entry';
    ChkItems.Checked := K.HistoryMaxItems >= 0;
    Lbl(TabHist, 'History entries', 40);
    if K.HistoryMaxItems >= 0 then OrigItems := IntToStr(K.HistoryMaxItems) else OrigItems := '10';
    EdHistItems := AddEdit(TabHist, ColX, 40, 100, OrigItems);
    ChkSize := TCheckBox.Create(TabHist);
    ChkSize.Parent := TabHist;
    ChkSize.SetBounds(8, 84, PageW - 24, 20);
    ChkSize.Caption := 'Limit the history size per entry';
    ChkSize.Checked := K.HistoryMaxSize >= 0;
    Lbl(TabHist, 'History size (MiB)', 112);
    if K.HistoryMaxSize >= 0 then
      OrigSizeMiB := IntToStr(Max(Int64(1), (K.HistoryMaxSize + MiB - 1) div MiB))
    else
      OrigSizeMiB := '6';
    EdHistSize := AddEdit(TabHist, ColX, 112, 100, OrigSizeMiB);
    AddNote(TabHist, 'Old versions of an entry are kept in its history. When a limit is ' +
      'exceeded the oldest versions are removed on the next edit.', 8, 150, PageW - 24);

    AddOkCancel(F,
      procedure
      begin
        try
          Changed := ApplyFn();
        except
          on E: EConvertError do
          begin
            MessageDlg(E.Message, mtWarning, [mbOk], 0);
            Exit;
          end;
        end;
        Done := True;
        F.ModalResult := mrOk;
      end);
    F.ShowModal;
    Result := Done and Changed;
  finally
    F.Free;
    Groups.Free;
  end;
end;

end.

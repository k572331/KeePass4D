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

/// Code-built edit dialogs (group, entry, custom fields, attachments, group
/// picker, new database).
unit EditUnit;

interface

uses
  System.SysUtils, System.Classes, Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Vcl.StdCtrls,
  KeePassLib, KeePassLib.Model;

type
  /// Format choices of the "New database" dialog.
  TNewDbOptions = record
    Major: Integer;
    ChaCha20: Boolean;
    Kdf: TKdfKind;
    UserAccount: Boolean;
  end;

/// Helpers shared by the code-built dialogs.
function NewDlg(AOwner: TComponent; const ACaption: string; W, H: Integer): TForm;
function AddLabel(P: TWinControl; const ACaption: string; X, Y: Integer): TLabel;
function AddEdit(P: TWinControl; X, Y, W: Integer; const Text: string = ''): TEdit;
function AddCombo(P: TWinControl; X, Y, W: Integer; const Items: array of string;
  Index: Integer): TComboBox;
function AddButton(P: TWinControl; const ACaption: string; X, Y, W: Integer;
  AProc: TProc): TButton;
procedure AddOkCancel(F: TForm; OkProc: TProc);
/// Wraps a procedure as an event handler owned by AOwner.
function ProcEvent(AOwner: TComponent; AProc: TProc): TNotifyEvent;
/// Wrapped, fixed-width note text; the height follows the text.
function AddNote(P: TWinControl; const AText: string; X, Y, W: Integer): TLabel;

/// Best-effort overwrite of a string's characters in memory.
procedure WipeString(var S: string);

/// Edits name, notes and icon of G in place.
function EditGroupDialog(AOwner: TComponent; G: TPwGroup; const ACaption: string): Boolean;
/// Edits E in place (pass a working copy, not the database entry).
function EditEntryDialog(AOwner: TComponent; E: TPwEntry; const ACaption: string): Boolean;
/// Group tree; the group Exclude and its subtree are not offered. Nil on cancel.
function PickGroupDialog(AOwner: TComponent; Root, Exclude: TPwGroup; const ACaption: string): TPwGroup;
function NewDatabaseDialog(AOwner: TComponent; out DbName, Password, KeyFile: string;
  out Opts: TNewDbOptions): Boolean;
/// Optional mouse/text entropy prompt for key file creation; False on cancel.
function CollectEntropyDialog(AOwner: TComponent; out Entropy: TBytes): Boolean;
/// New password and/or key file for the open database; False on cancel.
/// Requires the current credentials (verified through Verify) before a new key is accepted.
function ChangeMasterKeyDialog(AOwner: TComponent; HasKeyFile: Boolean;
  Verify: TFunc<string, string, Boolean>; out Password, KeyFile: string;
  var UserAccount: Boolean): Boolean;
function AddAttachmentDialog(AOwner: TComponent; E: TPwEntry): Boolean;
procedure SaveAttachmentDialog(AOwner: TComponent; E: TPwEntry; const Key: string);

implementation

uses
  Winapi.Windows, System.IOUtils, System.DateUtils, System.Generics.Collections,
  Vcl.ComCtrls, Vcl.ExtCtrls, Vcl.Samples.Spin, System.UITypes, PwGenUnit,
  KeePassLib.Keys, KeePassLib.Crypto;

const
  StdKeys: array[0..4] of string = ('Title', 'UserName', 'Password', 'URL', 'Notes');
  MaxIcon = 68;

type
  TClickProxy = class(TComponent)
  private
    FProc: TProc;
  public
    constructor Create(AOwner: TComponent; AProc: TProc); reintroduce;
    procedure Click(Sender: TObject);
  end;

constructor TClickProxy.Create(AOwner: TComponent; AProc: TProc);
begin
  inherited Create(AOwner);
  FProc := AProc;
end;

procedure TClickProxy.Click(Sender: TObject);
begin
  FProc();
end;

type
  TMouseProxy = class(TComponent)
  private
    FProc: TProc<Integer, Integer>;
  public
    constructor Create(AOwner: TComponent; AProc: TProc<Integer, Integer>); reintroduce;
    procedure Move(Sender: TObject; Shift: TShiftState; X, Y: Integer);
  end;

constructor TMouseProxy.Create(AOwner: TComponent; AProc: TProc<Integer, Integer>);
begin
  inherited Create(AOwner);
  FProc := AProc;
end;

procedure TMouseProxy.Move(Sender: TObject; Shift: TShiftState; X, Y: Integer);
begin
  FProc(X, Y);
end;

procedure WipeString(var S: string);
begin
  if S <> '' then
  begin
    UniqueString(S);
    FillChar(PChar(S)^, Length(S) * SizeOf(Char), 0);
  end;
  S := '';
end;

function IsStdKey(const K: string): Boolean;
var
  S: string;
begin
  for S in StdKeys do
    if S = K then
      Exit(True);
  Result := False;
end;

function NewDlg(AOwner: TComponent; const ACaption: string; W, H: Integer): TForm;
begin
  Result := TForm.CreateNew(AOwner);
  Result.BorderStyle := bsDialog;
  Result.Position := poOwnerFormCenter;
  Result.Caption := ACaption;
  Result.ClientWidth := W;
  Result.ClientHeight := H;
end;

function AddLabel(P: TWinControl; const ACaption: string; X, Y: Integer): TLabel;
begin
  Result := TLabel.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y + 3, 80, 15);
  Result.Caption := ACaption;
end;

function AddEdit(P: TWinControl; X, Y, W: Integer; const Text: string): TEdit;
begin
  Result := TEdit.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, W, 23);
  Result.Text := Text;
end;

function AddCombo(P: TWinControl; X, Y, W: Integer; const Items: array of string;
  Index: Integer): TComboBox;
var
  S: string;
begin
  Result := TComboBox.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, W, 23);
  Result.Style := csDropDownList;
  for S in Items do
    Result.Items.Add(S);
  Result.ItemIndex := Index;
end;

function AddNote(P: TWinControl; const AText: string; X, Y, W: Integer): TLabel;
begin
  Result := TLabel.Create(P);
  Result.Parent := P;
  Result.AutoSize := False;
  Result.WordWrap := True;
  Result.SetBounds(X, Y, W, 15);
  Result.Caption := AText;
  Result.AutoSize := True;
end;

function AddButton(P: TWinControl; const ACaption: string; X, Y, W: Integer;
  AProc: TProc): TButton;
begin
  Result := TButton.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, W, 25);
  Result.Caption := ACaption;
  if Assigned(AProc) then
    Result.OnClick := TClickProxy.Create(P, AProc).Click;
end;

function ProcEvent(AOwner: TComponent; AProc: TProc): TNotifyEvent;
begin
  Result := TClickProxy.Create(AOwner, AProc).Click;
end;

procedure AddOkCancel(F: TForm; OkProc: TProc);
var
  B: TButton;
begin
  B := AddButton(F, 'OK', F.ClientWidth - 168, F.ClientHeight - 34, 76, OkProc);
  B.Default := True;
  if not Assigned(OkProc) then
    B.ModalResult := mrOk;
  B := AddButton(F, 'Cancel', F.ClientWidth - 84, F.ClientHeight - 34, 76, nil);
  B.Cancel := True;
  B.ModalResult := mrCancel;
end;

function AddSpin(P: TWinControl; X, Y: Integer; Value: Integer): TSpinEdit;
begin
  Result := TSpinEdit.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, 70, 24);
  Result.MinValue := 0;
  Result.MaxValue := MaxIcon;
  Result.Value := Value;
end;

function EditGroupDialog(AOwner: TComponent; G: TPwGroup; const ACaption: string): Boolean;
var
  F: TForm;
  EdName: TEdit;
  Memo: TMemo;
  Icon: TSpinEdit;
begin
  F := NewDlg(AOwner, ACaption, 420, 230);
  try
    AddLabel(F, 'Name', 8, 10);
    EdName := AddEdit(F, 92, 10, 320, G.Name);
    AddLabel(F, 'Notes', 8, 42);
    Memo := TMemo.Create(F);
    Memo.Parent := F;
    Memo.SetBounds(92, 42, 320, 100);
    Memo.ScrollBars := ssVertical;
    Memo.Text := G.Notes;
    AddLabel(F, 'Icon (0-68)', 8, 154);
    Icon := AddSpin(F, 92, 152, G.IconID);
    AddOkCancel(F,
      procedure
      begin
        if Trim(EdName.Text) = '' then
        begin
          MessageDlg('The name must not be empty.', mtWarning, [mbOk], 0);
          Exit;
        end;
        G.Name := Trim(EdName.Text);
        G.Notes := Memo.Text;
        G.IconID := Icon.Value;
        F.ModalResult := mrOk;
      end);
    Result := F.ShowModal = mrOk;
  finally
    F.Free;
  end;
end;

function EditFieldDialog(AOwner: TComponent; const ACaption: string;
  var AName, AValue: string; var AProtected: Boolean; Fields: TList<TPwStringItem>;
  OldName: string): Boolean;
var
  F: TForm;
  EdName: TEdit;
  Memo: TMemo;
  Chk: TCheckBox;
  RName, RValue: string;
  RProt: Boolean;
begin
  Result := False;
  F := NewDlg(AOwner, ACaption, 420, 230);
  try
    AddLabel(F, 'Name', 8, 10);
    EdName := AddEdit(F, 92, 10, 320, AName);
    AddLabel(F, 'Value', 8, 42);
    Memo := TMemo.Create(F);
    Memo.Parent := F;
    Memo.SetBounds(92, 42, 320, 110);
    Memo.ScrollBars := ssVertical;
    Memo.Text := AValue;
    Chk := TCheckBox.Create(F);
    Chk.Parent := F;
    Chk.SetBounds(92, 160, 200, 17);
    Chk.Caption := 'Protect in memory';
    Chk.Checked := AProtected;
    RName := '';
    RValue := '';
    RProt := False;
    AddOkCancel(F,
      procedure
      var
        I: Integer;
        N: string;
      begin
        N := Trim(EdName.Text);
        if N = '' then
        begin
          MessageDlg('The name must not be empty.', mtWarning, [mbOk], 0);
          Exit;
        end;
        if IsStdKey(N) then
        begin
          MessageDlg('This name is reserved for a standard field.', mtWarning, [mbOk], 0);
          Exit;
        end;
        for I := 0 to Fields.Count - 1 do
          if (Fields[I].Key = N) and (N <> OldName) then
          begin
            MessageDlg('A field with this name already exists.', mtWarning, [mbOk], 0);
            Exit;
          end;
        RName := N;
        RValue := Memo.Text;
        RProt := Chk.Checked;
        F.ModalResult := mrOk;
      end);
    if F.ShowModal = mrOk then
    begin
      AName := RName;
      AValue := RValue;
      AProtected := RProt;
      Result := True;
    end;
  finally
    F.Free;
  end;
end;

function AddAttachmentDialog(AOwner: TComponent; E: TPwEntry): Boolean;
var
  Dlg: TOpenDialog;
  Key: string;
  Dummy: TProtectedBinary;
begin
  Result := False;
  Dlg := TOpenDialog.Create(AOwner);
  try
    Dlg.Title := 'Attach file';
    Dlg.Filter := 'All files (*.*)|*.*';
    if not Dlg.Execute then
      Exit;
    Key := ExtractFileName(Dlg.FileName);
    if E.FindBinary(Key, Dummy) and
      (MessageDlg(Format('An attachment named "%s" exists. Replace it?', [Key]),
        mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
      Exit;
    E.SetBinary(Key, TProtectedBinary.Create(TFile.ReadAllBytes(Dlg.FileName), False));
    Result := True;
  finally
    Dlg.Free;
  end;
end;

procedure SaveAttachmentDialog(AOwner: TComponent; E: TPwEntry; const Key: string);
var
  Dlg: TSaveDialog;
  Value: TProtectedBinary;
begin
  if not E.FindBinary(Key, Value) then
    Exit;
  Dlg := TSaveDialog.Create(AOwner);
  try
    Dlg.Title := 'Save attachment';
    Dlg.FileName := Key;
    Dlg.Options := Dlg.Options + [ofOverwritePrompt];
    if Dlg.Execute then
      TFile.WriteAllBytes(Dlg.FileName, Value.GetBytes);
  finally
    Dlg.Free;
  end;
end;

function FormatSize(N: Integer): string;
begin
  if N < 1024 then Result := Format('%d B', [N])
  else Result := Format('%.1f KB', [N / 1024]);
end;

function CustomKeys(E: TPwEntry): TArray<string>;
var
  I: Integer;
begin
  Result := nil;
  for I := 0 to E.Strings.Count - 1 do
    if not IsStdKey(E.Strings[I].Key) then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := E.Strings[I].Key;
    end;
end;

procedure FillFieldList(LvF: TListView; Fields: TList<TPwStringItem>);
var
  It: TPwStringItem;
  Item: TListItem;
begin
  LvF.Items.BeginUpdate;
  try
    LvF.Items.Clear;
    for It in Fields do
    begin
      Item := LvF.Items.Add;
      Item.Caption := It.Key;
      if It.Value.IsProtected then
        Item.SubItems.Add('********')
      else
        Item.SubItems.Add(It.Value.AsString.Replace(#13, ' ').Replace(#10, ' '));
      if It.Value.IsProtected then Item.SubItems.Add('yes') else Item.SubItems.Add('no');
    end;
  finally
    LvF.Items.EndUpdate;
  end;
end;

procedure FillAttList(LvA: TListView; E: TPwEntry);
var
  B: TPwBinaryItem;
  Item: TListItem;
begin
  LvA.Items.Clear;
  for B in E.Binaries do
  begin
    Item := LvA.Items.Add;
    Item.Caption := B.Key;
    Item.SubItems.Add(FormatSize(B.Value.Length));
  end;
end;

function EditEntryDialog(AOwner: TComponent; E: TPwEntry; const ACaption: string): Boolean;
var
  F: TForm;
  PC: TPageControl;
  Tab: TTabSheet;
  EdTitle, EdUser, EdPass, EdPass2, EdUrl: TEdit;
  Memo: TMemo;
  ChkShow, ChkExp: TCheckBox;
  DtD, DtT: TDateTimePicker;
  Icon: TSpinEdit;
  LvF, LvA: TListView;
  Fields: TList<TPwStringItem>;
  S: TPwStringItem;
  DoRefreshFields, DoRefreshAtt: TProc;
  Local: TDateTime;

  procedure SetPwChar(Show: Boolean);
  begin
    if Show then
    begin
      EdPass.PasswordChar := #0;
      EdPass2.PasswordChar := #0;
    end
    else
    begin
      EdPass.PasswordChar := '*';
      EdPass2.PasswordChar := '*';
    end;
  end;

  function AddListView(P: TWinControl; const C1, C2, C3: string; W3: Integer): TListView;
  begin
    Result := TListView.Create(P);
    Result.Parent := P;
    Result.SetBounds(8, 8, 396, 170);
    Result.ViewStyle := vsReport;
    Result.ReadOnly := True;
    Result.RowSelect := True;
    Result.HideSelection := False;
    with Result.Columns.Add do begin Caption := C1; Width := 130; end;
    with Result.Columns.Add do begin Caption := C2; Width := 200; end;
    if C3 <> '' then
      with Result.Columns.Add do begin Caption := C3; Width := W3; end;
  end;

begin
  Fields := TList<TPwStringItem>.Create;
  F := NewDlg(AOwner, ACaption, 430, 410);
  try
    for S in E.Strings do
      if not IsStdKey(S.Key) then
        Fields.Add(S);

    PC := TPageControl.Create(F);
    PC.Parent := F;
    PC.SetBounds(6, 6, 418, 360);

    Tab := TTabSheet.Create(PC);
    Tab.PageControl := PC;
    Tab.Caption := 'Entry';
    AddLabel(Tab, 'Title', 8, 10);
    EdTitle := AddEdit(Tab, 92, 10, 310, E.Title);
    AddLabel(Tab, 'User name', 8, 40);
    EdUser := AddEdit(Tab, 92, 40, 310, E.UserName);
    AddLabel(Tab, 'Password', 8, 70);
    EdPass := AddEdit(Tab, 92, 70, 230, E.Password);
    AddLabel(Tab, 'Repeat', 8, 100);
    EdPass2 := AddEdit(Tab, 92, 100, 230, E.Password);
    ChkShow := TCheckBox.Create(Tab);
    ChkShow.Parent := Tab;
    ChkShow.SetBounds(330, 72, 70, 17);
    ChkShow.Caption := 'Show';
    ChkShow.OnClick := TClickProxy.Create(Tab,
      procedure
      var
        C: Char;
      begin
        if ChkShow.Checked then C := #0 else C := '*';
        EdPass.PasswordChar := C;
        EdPass2.PasswordChar := C;
      end).Click;
    SetPwChar(False);
    AddButton(Tab, 'Generate...', 330, 98, 72,
      procedure
      var
        Pw: string;
      begin
        if PwGenDialog(F, Pw) then
        begin
          EdPass.Text := Pw;
          EdPass2.Text := Pw;
          WipeString(Pw);
        end;
      end);
    AddLabel(Tab, 'URL', 8, 130);
    EdUrl := AddEdit(Tab, 92, 130, 310, E.URL);
    AddLabel(Tab, 'Notes', 8, 160);
    Memo := TMemo.Create(Tab);
    Memo.Parent := Tab;
    Memo.SetBounds(92, 160, 310, 80);
    Memo.ScrollBars := ssVertical;
    Memo.Text := E.Notes;
    ChkExp := TCheckBox.Create(Tab);
    ChkExp.Parent := Tab;
    ChkExp.SetBounds(92, 252, 80, 17);
    ChkExp.Caption := 'Expires';
    ChkExp.Checked := E.Times.Expires;
    if E.Times.Expires then
      Local := TTimeZone.Local.ToLocalTime(E.Times.ExpiryTime)
    else
      Local := IncDay(Now, 30);
    DtD := TDateTimePicker.Create(Tab);
    DtD.Parent := Tab;
    DtD.SetBounds(176, 248, 110, 24);
    DtD.Kind := dtkDate;
    DtD.DateTime := Local;
    DtT := TDateTimePicker.Create(Tab);
    DtT.Parent := Tab;
    DtT.SetBounds(292, 248, 90, 24);
    DtT.Kind := dtkTime;
    DtT.DateTime := Local;
    DtD.Enabled := ChkExp.Checked;
    DtT.Enabled := ChkExp.Checked;
    ChkExp.OnClick := TClickProxy.Create(Tab,
      procedure
      begin
        DtD.Enabled := ChkExp.Checked;
        DtT.Enabled := ChkExp.Checked;
      end).Click;
    AddLabel(Tab, 'Icon (0-68)', 8, 285);
    Icon := AddSpin(Tab, 92, 283, E.IconID);

    Tab := TTabSheet.Create(PC);
    Tab.PageControl := PC;
    Tab.Caption := 'Custom fields';
    LvF := AddListView(Tab, 'Name', 'Value', 'Protected', 70);
    AddButton(Tab, 'Add...', 8, 190, 80,
      procedure
      var
        N, V: string;
        P: Boolean;
        It: TPwStringItem;
      begin
        N := '';
        V := '';
        P := False;
        if EditFieldDialog(F, 'Add field', N, V, P, Fields, '') then
        begin
          It.Key := N;
          It.Value := TProtectedString.FromString(V, P);
          Fields.Add(It);
          DoRefreshFields;
        end;
      end);
    AddButton(Tab, 'Edit...', 94, 190, 80,
      procedure
      var
        N, V: string;
        P: Boolean;
        It: TPwStringItem;
        I: Integer;
      begin
        I := LvF.ItemIndex;
        if I < 0 then Exit;
        It := Fields[I];
        N := It.Key;
        V := It.Value.AsString;
        P := It.Value.IsProtected;
        if EditFieldDialog(F, 'Edit field', N, V, P, Fields, It.Key) then
        begin
          It.Key := N;
          It.Value := TProtectedString.FromString(V, P);
          Fields[I] := It;
          DoRefreshFields;
        end;
      end);
    AddButton(Tab, 'Remove', 180, 190, 80,
      procedure
      begin
        if LvF.ItemIndex >= 0 then
        begin
          Fields.Delete(LvF.ItemIndex);
          DoRefreshFields;
        end;
      end);

    Tab := TTabSheet.Create(PC);
    Tab.PageControl := PC;
    Tab.Caption := 'Attachments';
    LvA := AddListView(Tab, 'Name', 'Size', '', 0);
    AddButton(Tab, 'Add...', 8, 190, 80,
      procedure
      begin
        if AddAttachmentDialog(F, E) then
          DoRefreshAtt;
      end);
    AddButton(Tab, 'Remove', 94, 190, 80,
      procedure
      begin
        if LvA.ItemIndex >= 0 then
        begin
          E.RemoveBinary(LvA.Items[LvA.ItemIndex].Caption);
          DoRefreshAtt;
        end;
      end);
    AddButton(Tab, 'Save as...', 180, 190, 80,
      procedure
      begin
        if LvA.ItemIndex >= 0 then
          SaveAttachmentDialog(F, E, LvA.Items[LvA.ItemIndex].Caption);
      end);

    DoRefreshFields := procedure begin FillFieldList(LvF, Fields); end;
    DoRefreshAtt := procedure begin FillAttList(LvA, E); end;
    DoRefreshFields;
    DoRefreshAtt;

    AddOkCancel(F,
      procedure
      var
        I: Integer;
        Keys: TArray<string>;
        K: string;
      begin
        if EdPass.Text <> EdPass2.Text then
        begin
          MessageDlg('The passwords do not match.', mtWarning, [mbOk], 0);
          Exit;
        end;
        E.Title := EdTitle.Text;
        E.UserName := EdUser.Text;
        E.Password := EdPass.Text;
        E.URL := EdUrl.Text;
        E.Notes := Memo.Text;
        E.IconID := Icon.Value;
        E.Times.Expires := ChkExp.Checked;
        if ChkExp.Checked then
          E.Times.ExpiryTime := TTimeZone.Local.ToUniversalTime(
            DateOf(DtD.DateTime) + TimeOf(DtT.DateTime));
        Keys := CustomKeys(E);
        for I := 0 to High(Keys) do
          E.RemoveString(Keys[I]);
        for I := 0 to Fields.Count - 1 do
          E.SetString(Fields[I].Key, Fields[I].Value);
        F.ModalResult := mrOk;
      end);
    Result := F.ShowModal = mrOk;
  finally
    F.Free;
    Fields.Free;
  end;
end;

function PickGroupDialog(AOwner: TComponent; Root, Exclude: TPwGroup; const ACaption: string): TPwGroup;
var
  F: TForm;
  Tree: TTreeView;
  Picked: TPwGroup;

  procedure AddNodes(Parent: TTreeNode; G: TPwGroup);
  var
    Node: TTreeNode;
    Sub: TPwGroup;
  begin
    Node := Tree.Items.AddChildObject(Parent, G.Name, G);
    for Sub in G.Groups do
      if Sub <> Exclude then
        AddNodes(Node, Sub);
    Node.Expand(False);
  end;

begin
  Picked := nil;
  F := NewDlg(AOwner, ACaption, 340, 380);
  try
    Tree := TTreeView.Create(F);
    Tree.Parent := F;
    Tree.SetBounds(8, 8, 324, 328);
    Tree.ReadOnly := True;
    Tree.HideSelection := False;
    AddNodes(nil, Root);
    Tree.Selected := Tree.Items[0];
    AddOkCancel(F,
      procedure
      begin
        if Tree.Selected = nil then Exit;
        Picked := TPwGroup(Tree.Selected.Data);
        F.ModalResult := mrOk;
      end);
    if F.ShowModal = mrOk then
      Result := Picked
    else
      Result := nil;
  finally
    F.Free;
  end;
end;

function CollectEntropyDialog(AOwner: TComponent; out Entropy: TBytes): Boolean;
var
  F: TForm;
  Pnl: TPanel;
  EdText: TEdit;
  Lbl: TLabel;
  Samples: TBytes;
  Count: Integer;
  Last: TPoint;
  Counter: Int64;
  Buf: TBytes;
begin
  Entropy := nil;
  Count := 0;
  Last := Point(-1, -1);
  SetLength(Samples, 0);
  F := NewDlg(AOwner, 'Create key file', 420, 215);
  try
    AddLabel(F, 'Optional: move the mouse randomly over the area below and/or type random text. ' +
      'This is mixed with the system random numbers.', 8, 4).SetBounds(8, 8, 404, 30);
    Pnl := TPanel.Create(F);
    Pnl.Parent := F;
    Pnl.SetBounds(8, 44, 404, 90);
    Pnl.Caption := 'Move the mouse here';
    Pnl.BevelKind := bkFlat;
    Pnl.BevelOuter := bvNone;
    Pnl.OnMouseMove := TMouseProxy.Create(F,
      procedure(X, Y: Integer)
      begin
        if (X = Last.X) and (Y = Last.Y) then Exit;
        Last := Point(X, Y);
        QueryPerformanceCounter(Counter);
        SetLength(Buf, SizeOf(Integer) * 2 + SizeOf(Int64));
        Move(X, Buf[0], SizeOf(Integer));
        Move(Y, Buf[4], SizeOf(Integer));
        Move(Counter, Buf[8], SizeOf(Int64));
        Samples := ConcatBytes(Samples, Buf);
        Inc(Count);
        Pnl.Caption := Format('%d movements collected', [Count]);
      end).Move;
    AddLabel(F, 'Random text', 8, 144);
    EdText := AddEdit(F, 100, 144, 312);
    Lbl := AddLabel(F, 'Mouse and text input are optional.', 8, 176);
    Lbl.Width := 250;
    AddOkCancel(F, nil);
    Result := F.ShowModal = mrOk;
    if Result then
    begin
      Buf := ConcatBytes(Samples, TEncoding.UTF8.GetBytes(EdText.Text));
      if Length(Buf) > 0 then
        Entropy := SHA512(Buf);
    end;
    WipeBytes(Samples);
    WipeBytes(Buf);
    EdText.Text := '';
  finally
    F.Free;
  end;
end;

function CreateKeyFileDialog(AOwner: TComponent; out FileName: string): Boolean;
var
  Entropy: TBytes;
  Dlg: TSaveDialog;
begin
  Result := False;
  FileName := '';
  if not CollectEntropyDialog(AOwner, Entropy) then Exit;
  try
    Dlg := TSaveDialog.Create(AOwner);
    try
      Dlg.Title := 'Save new key file';
      Dlg.Filter := 'Key files (*.keyx)|*.keyx|All files (*.*)|*.*';
      Dlg.DefaultExt := 'keyx';
      Dlg.Options := Dlg.Options + [ofPathMustExist];
      while Dlg.Execute do
      begin
        if TFile.Exists(Dlg.FileName) then
        begin
          MessageDlg('The file already exists. Existing files are never overwritten; ' +
            'choose a different name.', mtWarning, [mbOk], 0);
          Continue;
        end;
        try
          CreateKeyFile(Dlg.FileName, Entropy);
          FileName := Dlg.FileName;
          Result := True;
        except
          on E: Exception do
            MessageDlg('Cannot create key file: ' + E.Message, mtError, [mbOk], 0);
        end;
        Break;
      end;
    finally
      Dlg.Free;
    end;
  finally
    WipeBytes(Entropy);
  end;
  if Result then
    MessageDlg('The key file was created. Store it safely and make a backup: ' +
      'without it the database cannot be opened.', mtInformation, [mbOk], 0);
end;

// Key file edit with Browse and Create buttons, left column at X=100.
function AddKeyFileRow(F: TForm; Y: Integer; const ACaption: string = 'Key file';
  AllowCreate: Boolean = True): TEdit;
var
  Ed: TEdit;
begin
  AddLabel(F, ACaption, 8, Y);
  Ed := AddEdit(F, 100, Y, 160);
  AddButton(F, 'Browse...', 266, Y - 1, 68,
    procedure
    var
      Dlg: TOpenDialog;
    begin
      Dlg := TOpenDialog.Create(F);
      try
        Dlg.Filter := 'Key files (*.key;*.keyx)|*.key;*.keyx|All files (*.*)|*.*';
        if Dlg.Execute then
          Ed.Text := Dlg.FileName;
      finally
        Dlg.Free;
      end;
    end);
  if AllowCreate then
    AddButton(F, 'Create...', 338, Y - 1, 72,
      procedure
      var
        Fn: string;
      begin
        if CreateKeyFileDialog(F, Fn) then
          Ed.Text := Fn;
      end);
  Result := Ed;
end;

function ChangeMasterKeyDialog(AOwner: TComponent; HasKeyFile: Boolean;
  Verify: TFunc<string, string, Boolean>; out Password, KeyFile: string;
  var UserAccount: Boolean): Boolean;
var
  F: TForm;
  EdCur, EdPw, EdPw2, EdKey, EdCurKey: TEdit;
  ChkShow, ChkUser: TCheckBox;
  LblQ: TLabel;
  RPw, RKey: string;
  RUser: Boolean;
begin
  RUser := UserAccount;
  Password := '';
  KeyFile := '';
  RPw := '';
  RKey := '';
  F := NewDlg(AOwner, 'Change master key', 420, 360);
  try
    AddLabel(F, 'Current password', 8, 10).Width := 92;
    EdCur := AddEdit(F, 100, 10, 310);
    EdCur.PasswordChar := '*';
    EdCurKey := AddKeyFileRow(F, 42, 'Current key file', False);
    if not HasKeyFile then
    begin
      EdCurKey.Enabled := False;
      EdCurKey.TextHint := '(database has no key file)';
    end;
    with TBevel.Create(F) do
    begin
      Parent := F;
      SetBounds(8, 76, 402, 2);
      Shape := bsTopLine;
    end;
    AddLabel(F, 'New password', 8, 94);
    EdPw := AddEdit(F, 100, 94, 310);
    EdPw.PasswordChar := '*';
    AddLabel(F, 'Repeat', 8, 126);
    EdPw2 := AddEdit(F, 100, 126, 310);
    EdPw2.PasswordChar := '*';
    ChkShow := TCheckBox.Create(F);
    ChkShow.Parent := F;
    ChkShow.SetBounds(100, 156, 140, 20);
    ChkShow.Caption := 'Show password';
    ChkShow.OnClick := TClickProxy.Create(F,
      procedure
      begin
        if ChkShow.Checked then
        begin
          EdPw.PasswordChar := #0;
          EdPw2.PasswordChar := #0;
        end
        else
        begin
          EdPw.PasswordChar := '*';
          EdPw2.PasswordChar := '*';
        end;
      end).Click;
    LblQ := AddLabel(F, 'Quality: -', 250, 156);
    LblQ.Width := 160;
    EdPw.OnChange := TClickProxy.Create(F,
      procedure
      begin
        LblQ.Caption := Format('Quality: %.0f bits', [PasswordQualityBits(EdPw.Text)]);
      end).Click;
    EdKey := AddKeyFileRow(F, 190, 'New key file');
    ChkUser := TCheckBox.Create(F);
    ChkUser.Parent := F;
    ChkUser.SetBounds(100, 222, 310, 20);
    ChkUser.Caption := 'Windows user account';
    ChkUser.Checked := UserAccount;
    AddNote(F, 'At least a password, a key file or the Windows user account is required. ' +
      'The user account key only works for this Windows account (and its profile) - ' +
      'keep a backup of %APPDATA%\KeePass\ProtectedUserKey.bin. ' +
      'The database is saved with the new key on the next Save.', 8, 252, 404);
    AddOkCancel(F,
      procedure
      begin
        if not Verify(EdCur.Text, Trim(EdCurKey.Text)) then
        begin
          EdCur.Text := '';
          MessageDlg('The current password and/or key file is incorrect. The master key was not changed.',
            mtError, [mbOk], 0);
          Exit;
        end;
        if EdPw.Text <> EdPw2.Text then
        begin
          MessageDlg('The passwords do not match.', mtWarning, [mbOk], 0);
          Exit;
        end;
        if (EdPw.Text = '') and (Trim(EdKey.Text) = '') and not ChkUser.Checked then
        begin
          MessageDlg('Enter a password, choose a key file and/or use the Windows user account.', mtWarning, [mbOk], 0);
          Exit;
        end;
        if ChkUser.Checked then
        try
          EnsureUserAccountKey;
        except
          on E: Exception do
          begin
            MessageDlg('Windows user account key error: ' + E.Message, mtError, [mbOk], 0);
            Exit;
          end;
        end;
        RUser := ChkUser.Checked;
        if Trim(EdKey.Text) <> '' then
        begin
          if not TFile.Exists(Trim(EdKey.Text)) then
          begin
            MessageDlg('The key file does not exist.', mtWarning, [mbOk], 0);
            Exit;
          end;
          try
            LoadKeyFile(Trim(EdKey.Text));
          except
            on E: Exception do
            begin
              MessageDlg('Key file error: ' + E.Message, mtWarning, [mbOk], 0);
              Exit;
            end;
          end;
        end;
        if (EdPw.Text <> '') and (PasswordQualityBits(EdPw.Text) < 40) and
           (MessageDlg('The password is weak. Use it anyway?', mtWarning, [mbYes, mbNo], 0) <> mrYes) then
          Exit;
        RPw := EdPw.Text;
        RKey := Trim(EdKey.Text);
        F.ModalResult := mrOk;
      end);
    Result := F.ShowModal = mrOk;
    if Result then
    begin
      Password := RPw;
      KeyFile := RKey;
      UserAccount := RUser;
    end;
    EdPw.Text := '';
    EdPw2.Text := '';
    EdCur.Text := '';
    WipeString(RPw);
  finally
    F.Free;
  end;
end;

function NewDatabaseDialog(AOwner: TComponent; out DbName, Password, KeyFile: string;
  out Opts: TNewDbOptions): Boolean;
var
  F: TForm;
  EdName, EdPw, EdPw2, EdKey: TEdit;
  CbFormat, CbCipher, CbKdf: TComboBox;
  ChkUser: TCheckBox;
  Note: TLabel;
  RName, RPw, RKey: string;
  ROpts: TNewDbOptions;
  LabelX: Integer;

begin
  DbName := '';
  Password := '';
  KeyFile := '';
  Opts.Major := 4;
  Opts.ChaCha20 := False;
  Opts.Kdf := TKdfKind.Argon2d;
  Opts.UserAccount := False;
  ROpts := Opts;
  RName := '';
  RPw := '';
  RKey := '';
  F := NewDlg(AOwner, 'New database', 440, 400);
  try
    AddLabel(F, 'Name', 8, 10);
    EdName := AddEdit(F, 100, 10, 330, 'Database');
    AddLabel(F, 'Password', 8, 42);
    EdPw := AddEdit(F, 100, 42, 330, '');
    EdPw.PasswordChar := '*';
    AddLabel(F, 'Repeat', 8, 74);
    EdPw2 := AddEdit(F, 100, 74, 330, '');
    EdPw2.PasswordChar := '*';
    EdKey := AddKeyFileRow(F, 106);
    ChkUser := TCheckBox.Create(F);
    ChkUser.Parent := F;
    ChkUser.SetBounds(100, 138, 330, 20);
    ChkUser.Caption := 'Windows user account';
    AddLabel(F, 'Format', 8, 170);
    CbFormat := AddCombo(F, 100, 170, 330, ['KDBX 4.1 (recommended)', 'KDBX 3.1 (older KeePass versions)'], 0);
    AddLabel(F, 'Encryption', 8, 202);
    CbCipher := AddCombo(F, 100, 202, 330, ['AES-256', 'ChaCha20'], 0);
    AddLabel(F, 'Key derivation', 8, 234);
    CbKdf := AddCombo(F, 100, 234, 330, ['AES-KDF', 'Argon2d', 'Argon2id'], 1);
    CbFormat.OnChange := ProcEvent(F,
      procedure
      begin
        if CbFormat.ItemIndex = 1 then
        begin
          CbCipher.ItemIndex := 0;
          CbKdf.ItemIndex := 0;
        end;
      end);
    CbCipher.OnChange := ProcEvent(F,
      procedure
      begin
        if CbCipher.ItemIndex <> 0 then CbFormat.ItemIndex := 0;
      end);
    CbKdf.OnChange := ProcEvent(F,
      procedure
      begin
        if CbKdf.ItemIndex <> 0 then CbFormat.ItemIndex := 0;
      end);
    LabelX := 8;
    Note := AddNote(F, 'KDBX 3.1 supports only AES-256 with AES-KDF; choosing it selects both, and ' +
      'choosing ChaCha20 or Argon2 switches the format to KDBX 4.1. ' +
      'Key derivation parameters use defaults; use "1 second delay" in Database settings to calibrate them. ' +
      'A key file is optional; create one with "Create...". ' +
      'The Windows user account key only works for this Windows account; keep a backup of ' +
      '%APPDATA%\KeePass\ProtectedUserKey.bin.', LabelX, 266, 424);
    AddOkCancel(F,
      procedure
      begin
        if EdPw.Text <> EdPw2.Text then
        begin
          MessageDlg('The passwords do not match.', mtWarning, [mbOk], 0);
          Exit;
        end;
        if (EdPw.Text = '') and (Trim(EdKey.Text) = '') and not ChkUser.Checked then
        begin
          MessageDlg('Enter a password, choose a key file and/or use the Windows user account.', mtWarning, [mbOk], 0);
          Exit;
        end;
        if ChkUser.Checked then
        try
          EnsureUserAccountKey;
        except
          on E: Exception do
          begin
            MessageDlg('Windows user account key error: ' + E.Message, mtError, [mbOk], 0);
            Exit;
          end;
        end;
        ROpts.UserAccount := ChkUser.Checked;
        if (Trim(EdKey.Text) <> '') and not TFile.Exists(Trim(EdKey.Text)) then
        begin
          MessageDlg('The key file does not exist.', mtWarning, [mbOk], 0);
          Exit;
        end;
        RName := Trim(EdName.Text);
        RPw := EdPw.Text;
        RKey := Trim(EdKey.Text);
        if CbFormat.ItemIndex = 1 then ROpts.Major := 3 else ROpts.Major := 4;
        ROpts.ChaCha20 := CbCipher.ItemIndex = 1;
        ROpts.Kdf := TKdfKind(CbKdf.ItemIndex);
        F.ModalResult := mrOk;
      end);
    Result := F.ShowModal = mrOk;
    if Result then
    begin
      DbName := RName;
      Password := RPw;
      KeyFile := RKey;
      Opts := ROpts;
    end;
    EdPw.Text := '';
    EdPw2.Text := '';
    WipeString(RPw);
  finally
    F.Free;
  end;
end;

end.

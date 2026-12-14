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

unit FileSafetyUnit;

{ Code-built dialogs for file safety: external change on save, history item view. }

interface

uses
  Vcl.Forms, KeePassLib.Model;

type
  TExternalChangeChoice = (ecOverwrite, ecSaveAs, ecCancel);

{ Shown when the database file was modified by another program since it was loaded. }
function ExternalChangeDialog(Owner: TCustomForm; const FileName: string): TExternalChangeChoice;

{ Read-only view of one history version of an entry. }
procedure ViewHistoryItemDialog(Owner: TCustomForm; Item: TPwEntry);

{ Shown when the open database file changed on disk; True = reload it, False = ignore. }
function ReloadChangedDialog(Owner: TCustomForm; const FileName: string; HasUnsaved: Boolean): Boolean;

implementation

uses
  System.Classes, System.SysUtils, System.IOUtils, System.DateUtils, Vcl.Controls, Vcl.StdCtrls,
  Vcl.Dialogs, System.UITypes;

type
  TPasswordToggler = class
    Edit: TEdit;
    Check: TCheckBox;
    Item: TPwEntry;
    procedure Toggle(Sender: TObject);
  end;

procedure TPasswordToggler.Toggle(Sender: TObject);
begin
  if Check.Checked then
  begin
    Edit.PasswordChar := #0;
    Edit.Text := Item.Password;
  end
  else
  begin
    Edit.PasswordChar := '*';
    Edit.Text := '********';
  end;
end;

function ExternalChangeDialog(Owner: TCustomForm; const FileName: string): TExternalChangeChoice;
const
  BtnW = 130;
  BtnH = 28;
  Gap = 8;
var
  Dlg: TForm;
  Lbl: TLabel;
  Btn: TButton;
  X: Integer;

  function AddButton(const Caption: string; Mr: TModalResult; IsDefault: Boolean): TButton;
  begin
    Result := TButton.Create(Dlg);
    Result.Parent := Dlg;
    Result.Caption := Caption;
    Result.ModalResult := Mr;
    Result.Default := IsDefault;
    Result.Cancel := Mr = mrCancel;
    Result.SetBounds(X, Lbl.Top + Lbl.Height + 16, BtnW, BtnH);
    Inc(X, BtnW + Gap);
  end;

begin
  Dlg := TForm.CreateNew(Owner);
  try
    Dlg.Caption := 'Database file changed';
    Dlg.BorderStyle := bsDialog;
    Dlg.Position := poOwnerFormCenter;
    Dlg.ClientWidth := 3 * BtnW + 2 * Gap + 32;
    Lbl := TLabel.Create(Dlg);
    Lbl.Parent := Dlg;
    Lbl.WordWrap := True;
    Lbl.AutoSize := True;
    Lbl.SetBounds(16, 16, Dlg.ClientWidth - 32, 0);
    Lbl.Caption := 'The file' + sLineBreak + sLineBreak + FileName + sLineBreak + sLineBreak +
      'was modified by another program since it was opened. Overwriting it will discard those changes.';
    X := 16;
    Btn := AddButton('&Overwrite', mrYes, False);
    AddButton('Save &as...', mrNo, False);
    AddButton('Cancel', mrCancel, True);
    Dlg.ClientHeight := Btn.Top + BtnH + 16;
    case Dlg.ShowModal of
      mrYes: Result := ecOverwrite;
      mrNo: Result := ecSaveAs;
    else
      Result := ecCancel;
    end;
  finally
    Dlg.Free;
  end;
end;

function ReloadChangedDialog(Owner: TCustomForm; const FileName: string; HasUnsaved: Boolean): Boolean;
const
  BtnW = 130;
  BtnH = 28;
var
  Dlg: TForm;
  Lbl: TLabel;
  Btn: TButton;
begin
  Dlg := TForm.CreateNew(Owner);
  try
    Dlg.Caption := 'Database file changed';
    Dlg.BorderStyle := bsDialog;
    Dlg.Position := poOwnerFormCenter;
    Dlg.ClientWidth := 2 * BtnW + 8 + 64;
    Lbl := TLabel.Create(Dlg);
    Lbl.Parent := Dlg;
    Lbl.WordWrap := True;
    Lbl.AutoSize := True;
    Lbl.SetBounds(16, 16, Dlg.ClientWidth - 32, 0);
    Lbl.Caption := 'The file' + sLineBreak + sLineBreak + FileName + sLineBreak + sLineBreak +
      'was modified by another program. Reload it?';
    if HasUnsaved then
      Lbl.Caption := Lbl.Caption + sLineBreak + sLineBreak +
        'WARNING: you have unsaved changes in the open database. Reloading discards them.'
    else
      Lbl.Caption := Lbl.Caption + sLineBreak + sLineBreak +
        'If you ignore this, saving will ask again before overwriting the file.';
    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := '&Reload';
    Btn.ModalResult := mrYes;
    Btn.SetBounds(Dlg.ClientWidth div 2 - BtnW - 4, Lbl.Top + Lbl.Height + 16, BtnW, BtnH);
    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := '&Ignore';
    Btn.ModalResult := mrCancel;
    Btn.Cancel := True;
    Btn.Default := True;
    Btn.SetBounds(Dlg.ClientWidth div 2 + 4, Lbl.Top + Lbl.Height + 16, BtnW, BtnH);
    Dlg.ClientHeight := Btn.Top + BtnH + 16;
    Result := Dlg.ShowModal = mrYes;
  finally
    Dlg.Free;
  end;
end;

procedure ViewHistoryItemDialog(Owner: TCustomForm; Item: TPwEntry);
const
  EditX = 110;
var
  Dlg: TForm;
  EdPw: TEdit;
  Chk: TCheckBox;
  Memo: TMemo;
  Btn: TButton;
  Y: Integer;
  Toggler: TPasswordToggler;

  function AddRow(const Caption, Value: string): TEdit;
  var
    L: TLabel;
  begin
    L := TLabel.Create(Dlg);
    L.Parent := Dlg;
    L.Caption := Caption;
    L.SetBounds(12, Y + 3, 90, 15);
    Result := TEdit.Create(Dlg);
    Result.Parent := Dlg;
    Result.SetBounds(EditX, Y, Dlg.ClientWidth - EditX - 12, 23);
    Result.Anchors := [akLeft, akTop, akRight];
    Result.ReadOnly := True;
    Result.Text := Value;
    Inc(Y, 29);
  end;

begin
  Toggler := nil;
  Dlg := TForm.CreateNew(Owner);
  try
    Dlg.Caption := 'History entry';
    Dlg.BorderStyle := bsSizeable;
    Dlg.Position := poOwnerFormCenter;
    Dlg.ClientWidth := 460;
    Dlg.ClientHeight := 320;
    Dlg.Constraints.MinWidth := 380;
    Dlg.Constraints.MinHeight := 300;
    Y := 12;
    AddRow('Modified:', DateTimeToStr(TTimeZone.Local.ToLocalTime(Item.Times.LastModificationTime)));
    AddRow('Title:', Item.Title);
    AddRow('User name:', Item.UserName);
    EdPw := AddRow('Password:', '********');
    EdPw.Width := EdPw.Width - 70;
    EdPw.Anchors := [akLeft, akTop, akRight];
    Chk := TCheckBox.Create(Dlg);
    Chk.Parent := Dlg;
    Chk.SetBounds(Dlg.ClientWidth - 12 - 64, EdPw.Top + 3, 64, 17);
    Chk.Anchors := [akTop, akRight];
    Chk.Caption := 'Show';
    Toggler := TPasswordToggler.Create;
    Toggler.Edit := EdPw;
    Toggler.Check := Chk;
    Toggler.Item := Item;
    Chk.OnClick := Toggler.Toggle;
    EdPw.PasswordChar := '*';
    AddRow('URL:', Item.URL);
    Memo := TMemo.Create(Dlg);
    Memo.Parent := Dlg;
    Memo.SetBounds(12, Y, Dlg.ClientWidth - 24, Dlg.ClientHeight - Y - 48);
    Memo.Anchors := [akLeft, akTop, akRight, akBottom];
    Memo.ReadOnly := True;
    Memo.ScrollBars := ssVertical;
    Memo.Text := Item.Notes;
    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := 'Close';
    Btn.Default := True;
    Btn.Cancel := True;
    Btn.ModalResult := mrCancel;
    Btn.SetBounds(Dlg.ClientWidth - 12 - 90, Dlg.ClientHeight - 36, 90, 26);
    Btn.Anchors := [akRight, akBottom];
    Dlg.ShowModal;
  finally
    Toggler.Free;
    Dlg.Free;
  end;
end;

end.

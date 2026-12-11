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

/// Code-built dialogs: password generator and Find.
unit PwGenUnit;

interface

uses
  System.SysUtils, System.Classes, Vcl.Controls, Vcl.Forms, KeePassLib.Search;

/// Shows the generator; on OK stores the generated password in Password.
function PwGenDialog(AOwner: TComponent; out Password: string): Boolean;

/// Edits search parameters (SearchString and field options). AllGroups tells
/// whether to search the whole database instead of the current group.
function FindDialog(AOwner: TComponent; var P: TPwSearchParams;
  var AllGroups, SkipRecycleBin: Boolean): Boolean;

implementation

uses
  Vcl.StdCtrls, Vcl.ComCtrls, Vcl.Samples.Spin, Vcl.Dialogs, System.UITypes, System.Math,
  KeePassLib.PwGen;

type
  TProxy = class(TComponent)
  private
    FProc: TProc;
  public
    constructor Create(AOwner: TComponent; AProc: TProc); reintroduce;
    procedure Click(Sender: TObject);
  end;

constructor TProxy.Create(AOwner: TComponent; AProc: TProc);
begin
  inherited Create(AOwner);
  FProc := AProc;
end;

procedure TProxy.Click(Sender: TObject);
begin
  FProc();
end;

function NewForm(AOwner: TComponent; const ACaption: string; W, H: Integer): TForm;
begin
  Result := TForm.CreateNew(AOwner);
  Result.BorderStyle := bsDialog;
  Result.Position := poOwnerFormCenter;
  Result.Caption := ACaption;
  Result.ClientWidth := W;
  Result.ClientHeight := H;
end;

function Btn(P: TWinControl; const C: string; X, Y, W: Integer; Proc: TProc): TButton;
begin
  Result := TButton.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, W, 25);
  Result.Caption := C;
  if Assigned(Proc) then Result.OnClick := TProxy.Create(P, Proc).Click;
end;

function Chk(P: TWinControl; const C: string; X, Y, W: Integer; Checked: Boolean;
  Proc: TProc = nil): TCheckBox;
begin
  Result := TCheckBox.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, W, 19);
  Result.Caption := C;
  Result.Checked := Checked;
  if Assigned(Proc) then Result.OnClick := TProxy.Create(P, Proc).Click;
end;

function Lbl(P: TWinControl; const C: string; X, Y: Integer): TLabel;
begin
  Result := TLabel.Create(P);
  Result.Parent := P;
  Result.SetBounds(X, Y, 100, 15);
  Result.AutoSize := True;
  Result.Caption := C;
end;

procedure OkCancel(F: TForm; OkProc: TProc);
var
  B: TButton;
begin
  B := Btn(F, 'OK', F.ClientWidth - 168, F.ClientHeight - 34, 76, OkProc);
  B.Default := True;
  B := Btn(F, 'Cancel', F.ClientWidth - 84, F.ClientHeight - 34, 76, nil);
  B.Cancel := True;
  B.ModalResult := mrCancel;
end;

function PwGenDialog(AOwner: TComponent; out Password: string): Boolean;
var
  F: TForm;
  SpLen: TSpinEdit;
  CUp, CLow, CDig, CSpec, CSpace, CBr, CMin, CUnd, CLook, CEnsure: TCheckBox;
  EdCustom, EdPreview: TEdit;
  LblInfo: TLabel;
  Bar: TProgressBar;
  Current: string;
  Regenerate: TProc;

begin
  Password := '';
  F := NewForm(AOwner, 'Password generator', 420, 360);
  try
    Lbl(F, 'Length', 12, 15);
    SpLen := TSpinEdit.Create(F);
    SpLen.Parent := F;
    SpLen.SetBounds(70, 11, 70, 24);
    SpLen.MinValue := 1;
    SpLen.MaxValue := 1024;
    SpLen.Value := 20;
    SpLen.OnChange := TProxy.Create(F, procedure begin Regenerate; end).Click;
    CUp := Chk(F, 'Upper-case (A-Z)', 12, 45, 190, True, procedure begin Regenerate; end);
    CLow := Chk(F, 'Lower-case (a-z)', 12, 68, 190, True, procedure begin Regenerate; end);
    CDig := Chk(F, 'Digits (0-9)', 12, 91, 190, True, procedure begin Regenerate; end);
    CSpec := Chk(F, 'Special (!"#$%&...)', 12, 114, 190, False, procedure begin Regenerate; end);
    CMin := Chk(F, 'Minus (-)', 220, 45, 180, False, procedure begin Regenerate; end);
    CUnd := Chk(F, 'Underscore (_)', 220, 68, 180, False, procedure begin Regenerate; end);
    CSpace := Chk(F, 'Space', 220, 91, 180, False, procedure begin Regenerate; end);
    CBr := Chk(F, 'Brackets ([]{}()<>)', 220, 114, 180, False, procedure begin Regenerate; end);
    CLook := Chk(F, 'Exclude look-alike characters (O0Il1|)', 12, 144, 390, False, procedure begin Regenerate; end);
    CEnsure := Chk(F, 'Include at least one character of each selected set', 12, 167, 390, True,
      procedure begin Regenerate; end);
    Lbl(F, 'Also include', 12, 200);
    EdCustom := TEdit.Create(F);
    EdCustom.Parent := F;
    EdCustom.SetBounds(100, 196, 300, 23);
    EdCustom.OnChange := TProxy.Create(F, procedure begin Regenerate; end).Click;
    Lbl(F, 'Password', 12, 235);
    EdPreview := TEdit.Create(F);
    EdPreview.Parent := F;
    EdPreview.SetBounds(100, 231, 220, 23);
    EdPreview.ReadOnly := True;
    Btn(F, 'Generate', 326, 230, 76, procedure begin Regenerate; end);
    Bar := TProgressBar.Create(F);
    Bar.Parent := F;
    Bar.SetBounds(100, 264, 220, 14);
    Bar.Max := 128;
    LblInfo := Lbl(F, '', 100, 284);
    Regenerate :=
      procedure
      var
        O: TPwGenOptions;
        Bits: Double;
      begin
        O := TPwGenOptions.Default;
        O.Length := SpLen.Value;
        O.Upper := CUp.Checked;
        O.Lower := CLow.Checked;
        O.Digits := CDig.Checked;
        O.Special := CSpec.Checked;
        O.Space := CSpace.Checked;
        O.Brackets := CBr.Checked;
        O.Minus := CMin.Checked;
        O.Underscore := CUnd.Checked;
        O.ExcludeLookAlike := CLook.Checked;
        O.EnsureEachSet := CEnsure.Checked;
        O.CustomChars := EdCustom.Text;
        Bits := PwGenEntropyBits(O);
        LblInfo.Caption := Format('%.0f bits - %s', [Bits, PwGenQualityText(Bits)]);
        Bar.Position := Round(Min(Bits, 128));
        try
          Current := GeneratePassword(O);
          EdPreview.Text := Current;
        except
          on E: EPwGenError do
          begin
            Current := '';
            EdPreview.Text := '(' + E.Message + ')';
          end;
        end;
      end;    OkCancel(F,
      procedure
      begin
        if Current = '' then
        begin
          MessageDlg('No password could be generated with these options.', mtWarning, [mbOk], 0);
          Exit;
        end;
        F.ModalResult := mrOk;
      end);
    Regenerate();
    Result := F.ShowModal = mrOk;
    if Result then Password := Current;
    Current := StringOfChar(#0, Length(Current));
  finally
    F.Free;
  end;
end;

function FindDialog(AOwner: TComponent; var P: TPwSearchParams;
  var AllGroups, SkipRecycleBin: Boolean): Boolean;
var
  F: TForm;
  EdText: TEdit;
  CTitle, CUser, CPass, CUrl, CNotes, COther, CTags, CAll, CBin: TCheckBox;
begin
  F := NewForm(AOwner, 'Find', 400, 270);
  try
    Lbl(F, 'Find what', 12, 15);
    EdText := TEdit.Create(F);
    EdText.Parent := F;
    EdText.SetBounds(80, 11, 306, 23);
    EdText.Text := P.SearchString;
    CTitle := Chk(F, 'Title', 12, 50, 180, P.InTitle);
    CUser := Chk(F, 'User name', 12, 73, 180, P.InUserName);
    CPass := Chk(F, 'Password', 12, 96, 180, P.InPassword);
    CUrl := Chk(F, 'URL', 200, 50, 180, P.InUrl);
    CNotes := Chk(F, 'Notes', 200, 73, 180, P.InNotes);
    COther := Chk(F, 'Custom fields', 200, 96, 180, P.InOther);
    CTags := Chk(F, 'Tags', 200, 119, 180, P.InTags);
    CAll := Chk(F, 'Search in all groups (otherwise current group and subgroups)', 12, 155, 380,
      AllGroups);
    CBin := Chk(F, 'Exclude recycle bin', 12, 178, 380, SkipRecycleBin);
    Lbl(F, 'Use "quotes" for phrases; prefix a term with - to exclude it.', 12, 205);
    OkCancel(F, procedure begin F.ModalResult := mrOk; end);
    EdText.SelectAll;
    F.ActiveControl := EdText;
    Result := F.ShowModal = mrOk;
    if Result then
    begin
      P.SearchString := EdText.Text;
      P.InTitle := CTitle.Checked;
      P.InUserName := CUser.Checked;
      P.InPassword := CPass.Checked;
      P.InUrl := CUrl.Checked;
      P.InNotes := CNotes.Checked;
      P.InOther := COther.Checked;
      P.InTags := CTags.Checked;
      AllGroups := CAll.Checked;
      SkipRecycleBin := CBin.Checked;
    end;
  finally
    F.Free;
  end;
end;

end.

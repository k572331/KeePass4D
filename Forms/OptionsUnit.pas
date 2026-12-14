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

unit OptionsUnit;

interface

uses
  Vcl.Forms, KeePassSettings;

{ Shows the options dialog; returns True (and updates Settings) when confirmed. }
function OptionsDialog(Owner: TCustomForm; var Settings: TAppSettings): Boolean;

implementation

uses
  System.Classes, System.SysUtils, Vcl.Controls, Vcl.StdCtrls, Vcl.ComCtrls;

function OptionsDialog(Owner: TCustomForm; var Settings: TAppSettings): Boolean;
var
  Dlg: TForm;
  Pages: TPageControl;
  Tab: TTabSheet;
  EdLock, EdClip, EdRecent: TEdit;
  UdLock, UdClip, UdRecent: TUpDown;
  LblLock, LblClip, LblRecent: TLabel;
  ChkMin, ChkSession, ChkRemember, ChkOpenLast, ChkBackup, ChkWatch: TCheckBox;
  Btn: TButton;

  function AddLabel(const Caption: string; X, Y: Integer): TLabel;
  begin
    Result := TLabel.Create(Dlg);
    Result.Parent := Tab;
    Result.Caption := Caption;
    Result.AutoSize := False;
    Result.WordWrap := False;
    Result.SetBounds(X, Y, Tab.ClientWidth - 2 * X, 15);
  end;

  function AddSpin(Lbl: TLabel; Y, Max, Value: Integer; out Ud: TUpDown): TEdit;
  begin
    Result := TEdit.Create(Dlg);
    Result.Parent := Tab;
    Result.SetBounds(16, Y, 60, 23);
    Lbl.FocusControl := Result;
    Result.NumbersOnly := True;
    Ud := TUpDown.Create(Dlg);
    Ud.Parent := Tab;
    Ud.Associate := Result;
    Ud.Min := 0;
    Ud.Max := Max;
    Ud.Position := Value;
  end;

  function AddCheck(const Caption: string; Y: Integer; Value: Boolean): TCheckBox;
  begin
    Result := TCheckBox.Create(Dlg);
    Result.Parent := Tab;
    Result.SetBounds(16, Y, Tab.ClientWidth - 32, 20);
    Result.Caption := Caption;
    Result.Checked := Value;
  end;

begin
  Dlg := TForm.CreateNew(Owner);
  try
    Dlg.Caption := 'Options';
    Dlg.BorderStyle := bsDialog;
    Dlg.Position := poOwnerFormCenter;
    Dlg.ClientWidth := 440;
    Dlg.ClientHeight := 276;

    Pages := TPageControl.Create(Dlg);
    Pages.Parent := Dlg;
    Pages.SetBounds(8, 8, 424, 222);
    Tab := TTabSheet.Create(Dlg);
    Tab.PageControl := Pages;
    Tab.Caption := 'Security';

    LblLock := AddLabel('Lock workspace after inactivity (minutes, 0 = never):', 16, 12);
    EdLock := AddSpin(LblLock, 30, MaxAutoLockMinutes, Settings.AutoLockMinutes, UdLock);
    ChkMin := AddCheck('Lock workspace when minimizing the main window', 66, Settings.LockOnMinimize);
    ChkSession := AddCheck('Lock workspace when the Windows session is locked', 94,
      Settings.LockOnSessionLock);
    LblClip := AddLabel('Clear clipboard after (seconds, 0 = never):', 16, 130);
    EdClip := AddSpin(LblClip, 148, MaxClipboardSeconds, Settings.ClipboardClearSeconds, UdClip);

    Tab := TTabSheet.Create(Dlg);
    Tab.PageControl := Pages;
    Tab.Caption := 'Files';
    LblRecent := AddLabel('Number of recent files in the File menu (0 = none):', 16, 12);
    EdRecent := AddSpin(LblRecent, 30, MaxRecentFilesLimit, Settings.MaxRecentFiles, UdRecent);
    ChkRemember := AddCheck('Remember the last database (pre-selects it in the Open dialog)', 66,
      Settings.RememberLastDatabase);
    ChkOpenLast := AddCheck('Offer to open the last database at startup', 94, Settings.OpenLastOnStart);
    ChkBackup := AddCheck('Keep the previous file as .bak when saving', 122, Settings.BackupOnSave);
    ChkWatch := AddCheck('Detect changes to the open file made by other programs', 150,
      Settings.WatchExternalChanges);

    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := 'OK';
    Btn.Default := True;
    Btn.ModalResult := mrOk;
    Btn.SetBounds(268, 240, 80, 26);
    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := 'Cancel';
    Btn.Cancel := True;
    Btn.ModalResult := mrCancel;
    Btn.SetBounds(352, 240, 80, 26);

    Result := Dlg.ShowModal = mrOk;
    if Result then
    begin
      Settings.AutoLockMinutes := StrToIntDef(EdLock.Text, Settings.AutoLockMinutes);
      Settings.LockOnMinimize := ChkMin.Checked;
      Settings.LockOnSessionLock := ChkSession.Checked;
      Settings.ClipboardClearSeconds := StrToIntDef(EdClip.Text, Settings.ClipboardClearSeconds);
      Settings.MaxRecentFiles := StrToIntDef(EdRecent.Text, Settings.MaxRecentFiles);
      Settings.RememberLastDatabase := ChkRemember.Checked;
      Settings.OpenLastOnStart := ChkOpenLast.Checked;
      Settings.BackupOnSave := ChkBackup.Checked;
      Settings.WatchExternalChanges := ChkWatch.Checked;
      Settings.Normalize;
    end;
  finally
    Dlg.Free;
  end;
end;

end.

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

unit ColumnsUnit;

interface

uses
  Vcl.Forms, KeePassLib.EntryList;

{ Column chooser for the entry list; returns True (and updates Cfg) when confirmed. }
function ColumnsDialog(Owner: TCustomForm; var Cfg: TColumnConfig): Boolean;

implementation

uses
  System.Classes, System.SysUtils, Vcl.Controls, Vcl.StdCtrls, Vcl.CheckLst;

function ColumnsDialog(Owner: TCustomForm; var Cfg: TColumnConfig): Boolean;
var
  Dlg: TForm;
  Lbl: TLabel;
  List: TCheckListBox;
  Btn: TButton;
  I: Integer;
  Work: TColumnConfig;
begin
  Dlg := TForm.CreateNew(Owner);
  try
    Dlg.Caption := 'Configure columns';
    Dlg.BorderStyle := bsDialog;
    Dlg.Position := poOwnerFormCenter;
    Dlg.ClientWidth := 360;
    Dlg.ClientHeight := 360;

    Lbl := TLabel.Create(Dlg);
    Lbl.Parent := Dlg;
    Lbl.AutoSize := False;
    Lbl.WordWrap := True;
    Lbl.SetBounds(12, 10, Dlg.ClientWidth - 24, 32);
    Lbl.Caption := 'Select the columns that are shown in the entry list:';

    List := TCheckListBox.Create(Dlg);
    List.Parent := Dlg;
    List.SetBounds(12, 46, Dlg.ClientWidth - 24, 262);
    Lbl.FocusControl := List;
    Work := Cfg;
    for I := 0 to High(Work.Items) do
    begin
      List.Items.Add(ColumnName(Work.Items[I].Col));
      List.Checked[I] := Work.Items[I].Visible;
    end;

    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := 'OK';
    Btn.Default := True;
    Btn.ModalResult := mrOk;
    Btn.SetBounds(Dlg.ClientWidth - 176, 322, 80, 26);
    Btn := TButton.Create(Dlg);
    Btn.Parent := Dlg;
    Btn.Caption := 'Cancel';
    Btn.Cancel := True;
    Btn.ModalResult := mrCancel;
    Btn.SetBounds(Dlg.ClientWidth - 92, 322, 80, 26);

    Result := Dlg.ShowModal = mrOk;
    if Result then
    begin
      // Show first, so hiding never leaves the list without a visible column.
      for I := 0 to High(Work.Items) do
        if List.Checked[I] then Work.SetVisible(Work.Items[I].Col, True);
      for I := 0 to High(Work.Items) do
        if not List.Checked[I] then Work.SetVisible(Work.Items[I].Col, False);
      Cfg := Work;
    end;
  finally
    Dlg.Free;
  end;
end;

end.

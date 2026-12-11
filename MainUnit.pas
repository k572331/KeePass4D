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
	
unit MainUnit;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants, System.Classes, Vcl.Graphics,
  Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Vcl.StdCtrls, System.Generics.Collections, System.Types, KeePassLib,
  PasswordUnit, System.Actions, Vcl.ActnList, Vcl.ToolWin, Vcl.ActnMan,
  Vcl.ActnCtrls, Vcl.ActnMenus, Vcl.PlatformDefaultStyleActnCtrls, Vcl.StdActns,
  System.ImageList, Vcl.ImgList, Vcl.ComCtrls, Vcl.AppEvnts, System.IOUtils,
  System.UITypes, Vcl.ExtCtrls, Vcl.Clipbrd, KeePassLib.Model;

const
  DefaultApplicationTitle = 'KeePass4D';

type
  TMainForm = class(TForm)
    ActionManager: TActionManager;
    ActionMainMenuBar: TActionMainMenuBar;
    MainImageList: TImageList;
    FileOpen: TFileOpen;
    StatusBar: TStatusBar;
    MainActionToolBar: TActionToolBar;
    ApplicationEvents: TApplicationEvents;
    FileExit1: TFileExit;
    procedure FileOpenAccept(Sender: TObject);
    procedure ApplicationEventsHint(Sender: TObject);
    procedure FormCreate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
  private
    FKdbx: TKdbxFile;
    FFileName: string;
    FTree: TTreeView;
    FEntries: TListView;
    FPages: TPageControl;
    FEdTitle, FEdUser, FEdPassword, FEdUrl: TEdit;
    FMemoNotes: TMemo;
    FChkShow: TCheckBox;
    FBtnCopyUser, FBtnCopyPassword: TButton;
    FAttachments, FHistory: TListView;
    FClipTimer: TTimer;
    FClipText: string;
    procedure BuildUi;
    function AddLabeledEdit(Parent: TWinControl; const Caption: string; Top: Integer): TEdit;
    procedure FillTree;
    procedure AddGroupNodes(Parent: TTreeNode; Group: TPwGroup);
    procedure TreeChange(Sender: TObject; Node: TTreeNode);
    procedure EntrySelect(Sender: TObject; Item: TListItem; Selected: Boolean);
    procedure ShowEntry(Entry: TPwEntry);
    procedure ShowPasswordClick(Sender: TObject);
    procedure CopyUserClick(Sender: TObject);
    procedure CopyPasswordClick(Sender: TObject);
    procedure CopyToClipboard(const Text: string);
    procedure ClipTimerTick(Sender: TObject);
    function CurrentEntry: TPwEntry;
    procedure CloseDatabase;
  public
  end;

var
  MainForm: TMainForm;

implementation

{$R *.dfm}

uses
  KeePassLib.Keys, System.StrUtils;

const
  ClipboardClearSeconds = 15;
  MaskedText = '********';

function FormatTime(T: TDateTime): string;
begin
  if T = 0 then Result := '' else Result := DateTimeToStr(T);
end;

function FormatSize(N: Integer): string;
begin
  if N < 1024 then Result := Format('%d B', [N])
  else Result := Format('%.1f KB', [N / 1024]);
end;

procedure TMainForm.ApplicationEventsHint(Sender: TObject);
begin
  StatusBar.Panels[1].Text := Application.Hint;
end;

function TMainForm.AddLabeledEdit(Parent: TWinControl; const Caption: string;
  Top: Integer): TEdit;
var
  L: TLabel;
begin
  L := TLabel.Create(Self);
  L.Parent := Parent;
  L.SetBounds(8, Top + 3, 60, 15);
  L.Caption := Caption;
  Result := TEdit.Create(Self);
  Result.Parent := Parent;
  Result.SetBounds(72, Top, 300, 21);
  Result.Anchors := [akLeft, akTop, akRight];
  Result.ReadOnly := True;
end;

procedure TMainForm.BuildUi;
var
  Splitter: TSplitter;
  Right, TabDetails, TabAtt, TabHist: TPanel;
  Sheet: TTabSheet;
  Bottom: TPanel;
begin
  FTree := TTreeView.Create(Self);
  FTree.Parent := Self;
  FTree.Align := alLeft;
  FTree.Width := 180;
  FTree.ReadOnly := True;
  FTree.HideSelection := False;
  FTree.OnChange := TreeChange;

  Splitter := TSplitter.Create(Self);
  Splitter.Parent := Self;
  Splitter.Align := alLeft;
  Splitter.Left := FTree.Width + 1;

  Right := TPanel.Create(Self);
  Right.Parent := Self;
  Right.Align := alClient;
  Right.BevelOuter := bvNone;

  FEntries := TListView.Create(Self);
  FEntries.Parent := Right;
  FEntries.Align := alTop;
  FEntries.Height := 160;
  FEntries.ViewStyle := vsReport;
  FEntries.ReadOnly := True;
  FEntries.RowSelect := True;
  FEntries.HideSelection := False;
  FEntries.OnSelectItem := EntrySelect;
  with FEntries.Columns.Add do begin Caption := 'Title'; Width := 160; end;
  with FEntries.Columns.Add do begin Caption := 'User name'; Width := 120; end;
  with FEntries.Columns.Add do begin Caption := 'URL'; Width := 180; end;

  Splitter := TSplitter.Create(Self);
  Splitter.Parent := Right;
  Splitter.Align := alTop;
  Splitter.Top := FEntries.Height + 1;

  FPages := TPageControl.Create(Self);
  FPages.Parent := Right;
  FPages.Align := alClient;

  Sheet := TTabSheet.Create(Self);
  Sheet.PageControl := FPages;
  Sheet.Caption := 'Details';
  FEdTitle := AddLabeledEdit(Sheet, 'Title', 8);
  FEdUser := AddLabeledEdit(Sheet, 'User name', 34);
  FEdPassword := AddLabeledEdit(Sheet, 'Password', 60);
  FEdUrl := AddLabeledEdit(Sheet, 'URL', 86);
  FEdPassword.Width := 200;
  FEdPassword.Anchors := [akLeft, akTop];
  FChkShow := TCheckBox.Create(Self);
  FChkShow.Parent := Sheet;
  FChkShow.SetBounds(280, 62, 60, 17);
  FChkShow.Caption := 'Show';
  FChkShow.OnClick := ShowPasswordClick;
  FBtnCopyUser := TButton.Create(Self);
  FBtnCopyUser.Parent := Sheet;
  FBtnCopyUser.SetBounds(350, 34, 120, 23);
  FBtnCopyUser.Caption := 'Copy user name';
  FBtnCopyUser.OnClick := CopyUserClick;
  FBtnCopyPassword := TButton.Create(Self);
  FBtnCopyPassword.Parent := Sheet;
  FBtnCopyPassword.SetBounds(350, 60, 120, 23);
  FBtnCopyPassword.Caption := 'Copy password';
  FBtnCopyPassword.OnClick := CopyPasswordClick;
  FMemoNotes := TMemo.Create(Self);
  FMemoNotes.Parent := Sheet;
  FMemoNotes.SetBounds(8, 116, 464, 60);
  FMemoNotes.Anchors := [akLeft, akTop, akRight, akBottom];
  FMemoNotes.ReadOnly := True;
  FMemoNotes.ScrollBars := ssVertical;

  Sheet := TTabSheet.Create(Self);
  Sheet.PageControl := FPages;
  Sheet.Caption := 'Attachments';
  FAttachments := TListView.Create(Self);
  FAttachments.Parent := Sheet;
  FAttachments.Align := alClient;
  FAttachments.ViewStyle := vsReport;
  FAttachments.ReadOnly := True;
  with FAttachments.Columns.Add do begin Caption := 'Name'; Width := 220; end;
  with FAttachments.Columns.Add do begin Caption := 'Size'; Width := 90; end;
  with FAttachments.Columns.Add do begin Caption := 'Protected'; Width := 70; end;

  Sheet := TTabSheet.Create(Self);
  Sheet.PageControl := FPages;
  Sheet.Caption := 'History';
  FHistory := TListView.Create(Self);
  FHistory.Parent := Sheet;
  FHistory.Align := alClient;
  FHistory.ViewStyle := vsReport;
  FHistory.ReadOnly := True;
  FHistory.RowSelect := True;
  with FHistory.Columns.Add do begin Caption := 'Modified'; Width := 140; end;
  with FHistory.Columns.Add do begin Caption := 'Title'; Width := 120; end;
  with FHistory.Columns.Add do begin Caption := 'User name'; Width := 100; end;
  with FHistory.Columns.Add do begin Caption := 'Password'; Width := 100; end;

  FClipTimer := TTimer.Create(Self);
  FClipTimer.Enabled := False;
  FClipTimer.Interval := ClipboardClearSeconds * 1000;
  FClipTimer.OnTimer := ClipTimerTick;

  ClientWidth := 760;
  ClientHeight := 480;
end;

procedure TMainForm.AddGroupNodes(Parent: TTreeNode; Group: TPwGroup);
var
  Node: TTreeNode;
  Sub: TPwGroup;
begin
  Node := FTree.Items.AddChildObject(Parent, Group.Name, Group);
  for Sub in Group.Groups do
    AddGroupNodes(Node, Sub);
  Node.Expand(False);
end;

procedure TMainForm.FillTree;
begin
  FTree.Items.BeginUpdate;
  try
    FTree.Items.Clear;
    AddGroupNodes(nil, FKdbx.Database.RootGroup);
  finally
    FTree.Items.EndUpdate;
  end;
  if FTree.Items.Count > 0 then
    FTree.Selected := FTree.Items[0];
end;

procedure TMainForm.TreeChange(Sender: TObject; Node: TTreeNode);
var
  Group: TPwGroup;
  E: TPwEntry;
  Item: TListItem;
begin
  FEntries.Items.BeginUpdate;
  try
    FEntries.Items.Clear;
    ShowEntry(nil);
    if (Node = nil) or (Node.Data = nil) then Exit;
    Group := TPwGroup(Node.Data);
    for E in Group.Entries do
    begin
      Item := FEntries.Items.Add;
      Item.Caption := E.Title;
      Item.SubItems.Add(E.UserName);
      Item.SubItems.Add(E.URL);
      Item.Data := E;
    end;
  finally
    FEntries.Items.EndUpdate;
  end;
  StatusBar.Panels[0].Text := Format('%d entries', [FEntries.Items.Count]);
end;

function TMainForm.CurrentEntry: TPwEntry;
begin
  if (FEntries.Selected <> nil) and (FEntries.Selected.Data <> nil) then
    Result := TPwEntry(FEntries.Selected.Data)
  else
    Result := nil;
end;

procedure TMainForm.EntrySelect(Sender: TObject; Item: TListItem; Selected: Boolean);
begin
  if Selected then ShowEntry(TPwEntry(Item.Data)) else ShowEntry(nil);
end;

procedure TMainForm.ShowEntry(Entry: TPwEntry);
var
  B: TPwBinaryItem;
  H: TPwEntry;
  Item: TListItem;
begin
  FAttachments.Items.Clear;
  FHistory.Items.Clear;
  FChkShow.Checked := False;
  FBtnCopyUser.Enabled := Entry <> nil;
  FBtnCopyPassword.Enabled := Entry <> nil;
  if Entry = nil then
  begin
    FEdTitle.Text := '';
    FEdUser.Text := '';
    FEdPassword.Text := '';
    FEdUrl.Text := '';
    FMemoNotes.Text := '';
    Exit;
  end;
  FEdTitle.Text := Entry.Title;
  FEdUser.Text := Entry.UserName;
  FEdUrl.Text := Entry.URL;
  FMemoNotes.Text := Entry.Notes;
  FEdPassword.PasswordChar := '*';
  FEdPassword.Text := MaskedText;
  for B in Entry.Binaries do
  begin
    Item := FAttachments.Items.Add;
    Item.Caption := B.Key;
    Item.SubItems.Add(FormatSize(B.Value.Length));
    Item.SubItems.Add(IfThen(B.Value.IsProtected, 'yes', 'no'));
  end;
  for H in Entry.History do
  begin
    Item := FHistory.Items.Add;
    Item.Caption := FormatTime(H.Times.LastModificationTime);
    Item.SubItems.Add(H.Title);
    Item.SubItems.Add(H.UserName);
    Item.SubItems.Add(MaskedText);
  end;
end;

procedure TMainForm.ShowPasswordClick(Sender: TObject);
var
  E: TPwEntry;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  if FChkShow.Checked then
  begin
    FEdPassword.PasswordChar := #0;
    FEdPassword.Text := E.Password;
  end
  else
  begin
    FEdPassword.PasswordChar := '*';
    FEdPassword.Text := MaskedText;
  end;
end;

procedure TMainForm.CopyToClipboard(const Text: string);
begin
  Clipboard.AsText := Text;
  FClipText := Text;
  FClipTimer.Enabled := False;
  FClipTimer.Enabled := True;
  StatusBar.Panels[1].Text := Format('Copied; clipboard is cleared in %d s', [ClipboardClearSeconds]);
end;

procedure TMainForm.ClipTimerTick(Sender: TObject);
begin
  FClipTimer.Enabled := False;
  try
    if Clipboard.HasFormat(CF_UNICODETEXT) and (Clipboard.AsText = FClipText) then
      Clipboard.Clear;
  except
    // clipboard may be locked by another process
  end;
  FClipText := '';
end;

procedure TMainForm.CopyUserClick(Sender: TObject);
begin
  if CurrentEntry <> nil then CopyToClipboard(CurrentEntry.UserName);
end;

procedure TMainForm.CopyPasswordClick(Sender: TObject);
begin
  if CurrentEntry <> nil then CopyToClipboard(CurrentEntry.Password);
end;

procedure TMainForm.CloseDatabase;
begin
  FTree.Items.Clear;
  FEntries.Items.Clear;
  ShowEntry(nil);
  FKdbx.Close;
end;

procedure TMainForm.FileOpenAccept(Sender: TObject);
var
  Loaded: Boolean;
  mr: Integer;
  Dlg: TPasswordForm;
begin
  Loaded := False;
  Dlg := TPasswordForm.Create(Self);
  try
    repeat
      mr := Dlg.ShowModal;
      if mr = mrCancel then
        Break;

      try
        CloseDatabase;
        Screen.Cursor := crHourGlass;
        try
          FKdbx.LoadFromFile(Dlg.Password, FileOpen.Dialog.FileName, True, Dlg.KeyFile);
        finally
          Screen.Cursor := crDefault;
        end;
        Loaded := True;
        FFileName := FileOpen.Dialog.FileName;
        Caption := Format('%s - %s', [DefaultApplicationTitle, TPath.GetFileNameWithoutExtension(FFileName)]);
        FillTree;
      except
        on E: EKdbxPasswordError do
          MessageDlg('The password and/or key file is incorrect!', mtError, [mbOk], 0);
        on E: EKeyFileError do
          MessageDlg('Key file error: ' + E.Message, mtError, [mbOk], 0);
        on E: Exception do
        begin
          MessageDlg('Cannot open database: ' + E.Message, mtError, [mbOk], 0);
          Break;
        end;
      end;
    until Loaded;
  finally
    Dlg.Free;
  end;
end;

procedure TMainForm.FormCreate(Sender: TObject);
begin
  FKdbx := TKdbxFile.Create;
  BuildUi;
  ShowEntry(nil);
end;

procedure TMainForm.FormDestroy(Sender: TObject);
begin
  FKdbx.Free;
end;

end.
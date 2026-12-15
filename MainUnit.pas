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
  System.UITypes, Vcl.ExtCtrls, Vcl.Clipbrd, Vcl.Menus, KeePassLib.Model, KeePassLib.Search,
  KeePassSettings, KeePassLib.Undo,   KeePassLib.FileGuard, KeePassLib.Merge,
    KeePassLib.EntryList, KeePassLib.Move, EntryListUi;

const
  DefaultApplicationTitle = 'KeePass4D';
  WM_KP_UNLOCKPROMPT = WM_APP + 1;
  WM_KP_AUTOLOCK = WM_APP + 2;
  WM_WTSSESSION_CHANGE = $02B1;

type
  TMainForm = class(TForm)
    ActionManager: TActionManager;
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
  protected
    procedure CreateWnd; override;
    procedure DestroyWnd; override;
    procedure WndProc(var Message: TMessage); override;
  private
    FKdbx: TKdbxFile;
    FFileName: string;
    FPassword, FKeyFile: string;
    FDirty, FUpgradeWarned: Boolean;
    FUndo: TUndoManager;
    FBaseDirty: Boolean;
    FStamp, FIgnoredStamp: TFileStamp;
    FWatchValid, FWatchBusy: Boolean;
    FWatchSize: Int64;
    FWatchTime: TDateTime;
    FWatchTick: Integer;
    FMiRecent: TMenuItem;
    FBtnHistView, FBtnHistRestore, FBtnHistDelete, FBtnHistDeleteAll: TButton;
    FMiUndo, FMiRedo: TMenuItem;
    FMenu: TMainMenu;
    FEntryPopup, FTreePopup: TPopupMenu;
    FPmEntry: array of TMenuItem;
    FPmGroup: array of TMenuItem;
    FMiMerge, FMiSync, FMiSave, FMiSaveAs, FMiClose, FMiChangeKey, FMiDbSettings, FMiEmptyBin, FPmEmptyBin: TMenuItem;
    FMiImport, FMiExport: TMenuItem;
    FMiGroup, FMiEntry: array of TMenuItem;
    FBtnAttAdd, FBtnAttRemove, FBtnAttSave: TButton;
    FTree: TTreeView;
    FEntries: TListView;
    FColView: TEntryListController;
    FDragEntry: TPwEntry;
    FDragGroup: TPwGroup;
    FDragStart: TPoint;
    FPages: TPageControl;
    FEdTitle, FEdUser, FEdPassword, FEdUrl: TEdit;
    FMemoNotes: TMemo;
    FChkShow: TCheckBox;
    FBtnCopyUser, FBtnCopyPassword: TButton;
    FAttachments, FHistory: TListView;
    FClipTimer: TTimer;
    FClipText: string;
    FSearchParams: TPwSearchParams;
    FAllGroups, FSkipBin, FSearchActive: Boolean;
    FMiFind, FMiClearSearch, FMiLock: TMenuItem;
    FSettings: TAppSettings;
    FLocked, FPromptUnlock, FUnlocking, FPendingLock, FSessionLocked, FWtsRegistered: Boolean;
    FLockFile, FLockKeyFile: string;
    FLastInput: UInt64;
    FLockTimer: TTimer;
    procedure BuildRecentMenu;
    procedure RecentClick(Sender: TObject);
    procedure ClearRecentClick(Sender: TObject);
    procedure OpenDatabaseFile(const FileName: string);
    procedure RememberFile(const FileName: string);
    procedure OfferOpenLast;
    function WriteDatabase(const FileName: string): Boolean;
    procedure HistSelect(Sender: TObject; Item: TListItem; Selected: Boolean);
    procedure HistViewClick(Sender: TObject);
    procedure HistRestoreClick(Sender: TObject);
    procedure HistDeleteClick(Sender: TObject);
    procedure HistDeleteAllClick(Sender: TObject);
    procedure ColumnsChanged(Sender: TObject);
    procedure DragMouseMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
    procedure DragMouseUp(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    procedure DragEnded(Sender, Target: TObject; X, Y: Integer);
    procedure TreeDragOver(Sender, Source: TObject; X, Y: Integer; State: TDragState; var Accept: Boolean);
    procedure TreeDragDrop(Sender, Source: TObject; X, Y: Integer);
    procedure LockClick(Sender: TObject);
    procedure OptionsClick(Sender: TObject);
    procedure LockTimerTick(Sender: TObject);
    procedure AppActivate(Sender: TObject);
    procedure CheckExternalChange;
    procedure ReloadDatabase;
    procedure AppMessage(var Msg: TMsg; var Handled: Boolean);
    function LockWorkspace(Auto: Boolean): Boolean;
    procedure UnlockWorkspace;
    procedure RequestAutoLock;
    procedure RequestUnlockPrompt;
    procedure WMKpUnlockPrompt(var Message: TMessage); message WM_KP_UNLOCKPROMPT;
    procedure WMKpAutoLock(var Message: TMessage); message WM_KP_AUTOLOCK;
    procedure WMWtsSessionChange(var Message: TMessage); message WM_WTSSESSION_CHANGE;
    procedure FillEntryList(Items: TList<TPwEntry>);
    procedure RunSearch;
    procedure FindClick(Sender: TObject);
    procedure ClearSearchClick(Sender: TObject);
    procedure GeneratorClick(Sender: TObject);
    procedure BuildUi;
    function AddLabeledEdit(Parent: TWinControl; const Caption: string; Top: Integer): TEdit;
    procedure FillTree;
    procedure AddGroupNodes(Parent: TTreeNode; Group: TPwGroup);
    procedure TreeChange(Sender: TObject; Node: TTreeNode);
    procedure EntrySelect(Sender: TObject; Item: TListItem; Selected: Boolean);
    procedure ShowEntry(Entry: TPwEntry);
    procedure ShowPasswordClick(Sender: TObject);
    procedure CopyUserClick(Sender: TObject);
    procedure DetailsResize(Sender: TObject);
    procedure CopyPasswordClick(Sender: TObject);
    procedure CopyToClipboard(const Text: string);
    procedure ClipTimerTick(Sender: TObject);
    function CurrentEntry: TPwEntry;
    function CurrentGroup: TPwGroup;
    procedure CloseDatabase;
    procedure BuildMenu;
    function AddMenuItem(Parent: TMenuItem; const Caption: string; Handler: TNotifyEvent;
      ShortCut: TShortCut = 0): TMenuItem;
    procedure UpdateUi;
    procedure MarkDirty;
    procedure PushUndo(const ACaption: string);
    procedure DiscardUndo;
    procedure UndoClick(Sender: TObject);
    procedure RedoClick(Sender: TObject);
    procedure AfterUndoRedo(Done: Boolean; const Sel: TPwUuid);
    procedure ShowGroup(Select: TPwEntry);
    function ConfirmDiscard: Boolean;
    function DoSave: Boolean;
    function DoSaveAs: Boolean;
    function SaveTo(const FileName: string): Boolean;
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
    procedure NewDatabaseClick(Sender: TObject);
    procedure OpenClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
    procedure SaveAsClick(Sender: TObject);
    procedure ImportClick(Sender: TObject);
    procedure ExportClick(Sender: TObject);
    procedure ChangeKeyClick(Sender: TObject);
    procedure DbSettingsClick(Sender: TObject);
    procedure EmptyRecycleBinClick(Sender: TObject);
    function LoadOtherDatabase(const FileName: string; SessionKeyOnly: Boolean): TKdbxFile;
    procedure MergeFromFile(const FileName: string; Synchronize: Boolean);
    procedure MergeClick(Sender: TObject);
    procedure SyncClick(Sender: TObject);
    procedure CloseClick(Sender: TObject);
    procedure ExitClick(Sender: TObject);
    procedure AddGroupClick(Sender: TObject);
    procedure EditGroupClick(Sender: TObject);
    procedure DeleteGroupClick(Sender: TObject);
    procedure MoveGroupClick(Sender: TObject);
    procedure AddEntryClick(Sender: TObject);
    procedure EditEntryClick(Sender: TObject);
    procedure DeleteEntryClick(Sender: TObject);
    procedure MoveEntryClick(Sender: TObject);
    procedure DuplicateEntryClick(Sender: TObject);
    procedure OpenUrlClick(Sender: TObject);
    procedure BuildPopups;
    function AddPopupItem(Popup: TPopupMenu; const Caption: string; Handler: TNotifyEvent): TMenuItem;
    procedure TreeMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    procedure EntriesMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    procedure EntryPopupOpen(Sender: TObject);
    procedure TreePopupOpen(Sender: TObject);
    procedure AttAddClick(Sender: TObject);
    procedure AttRemoveClick(Sender: TObject);
    procedure AttSaveClick(Sender: TObject);
    procedure AttSelect(Sender: TObject; Item: TListItem; Selected: Boolean);
  public
  end;

var
  MainForm: TMainForm;

implementation

{$R *.dfm}

uses
  Winapi.ShellAPI, KeePassLib.Keys, System.StrUtils, System.DateUtils, EditUnit, DbSettingsUnit, PwGenUnit, OptionsUnit,
  KeePassLib.History, FileSafetyUnit, ImportExportUnit;

function FindNode(Tree: TTreeView; G: TPwGroup): TTreeNode; forward;

const
  MaskedText = '********';
  WTS_SESSION_LOCK = 7;
  WTS_SESSION_UNLOCK = 8;

function KpWtsRegister(hWnd: HWND; Flags: DWORD): BOOL; stdcall;
  external 'wtsapi32.dll' name 'WTSRegisterSessionNotification';
function KpWtsUnregister(hWnd: HWND): BOOL; stdcall;
  external 'wtsapi32.dll' name 'WTSUnRegisterSessionNotification';

// Milliseconds since the last keyboard/mouse input of the whole session (any program).
function SystemIdleMs: UInt64;
var
  Info: TLastInputInfo;
begin
  Info.cbSize := SizeOf(Info);
  if GetLastInputInfo(Info) then
    Result := DWORD(GetTickCount - Info.dwTime)
  else
    Result := 0;
end;

function FormatTime(T: TDateTime): string;
begin
  if T = 0 then Result := '' else Result := DateTimeToStr(TTimeZone.Local.ToLocalTime(T));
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

procedure TMainForm.DetailsResize(Sender: TObject);
const
  Margin = 8;
  BtnW = 120;
  Gap = 8;
var
  Cw, BtnLeft, W: Integer;
begin
  Cw := TWinControl(Sender).ClientWidth;
  if Cw < 300 then Cw := 300;
  BtnLeft := Cw - Margin - BtnW;
  FBtnCopyUser.SetBounds(BtnLeft, FBtnCopyUser.Top, BtnW, FBtnCopyUser.Height);
  FBtnCopyPassword.SetBounds(BtnLeft, FBtnCopyPassword.Top, BtnW, FBtnCopyPassword.Height);
  W := BtnLeft - Gap - FEdTitle.Left;
  FEdTitle.Width := W;
  FEdUser.Width := W;
  FEdUrl.Width := W;
  FEdPassword.Width := W - 60 - Gap;
  FChkShow.SetBounds(FEdPassword.Left + FEdPassword.Width + Gap, FChkShow.Top, 60, FChkShow.Height);
  FMemoNotes.Width := Cw - Margin - FMemoNotes.Left;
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
  FEntries.OnMouseMove := DragMouseMove;
  FEntries.OnMouseUp := DragMouseUp;
  FEntries.OnEndDrag := DragEnded;
  FTree.OnMouseMove := DragMouseMove;
  FTree.OnMouseUp := DragMouseUp;
  FTree.OnEndDrag := DragEnded;
  FTree.OnDragOver := TreeDragOver;
  FTree.OnDragDrop := TreeDragDrop;
  FColView := TEntryListController.Create(FEntries,
    TColumnConfig.FromString(FSettings.EntryColumns), ColumnsChanged);
  FEntries.OnDblClick := EditEntryClick;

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
  FEdTitle.Anchors := [akLeft, akTop];
  FEdUser.Anchors := [akLeft, akTop];
  FEdUrl.Anchors := [akLeft, akTop];
  FEdPassword.Anchors := [akLeft, akTop];
  FChkShow := TCheckBox.Create(Self);
  FChkShow.Parent := Sheet;
  FChkShow.SetBounds(280, 62, 60, 17);
  FChkShow.Caption := 'Show';
  FChkShow.OnClick := ShowPasswordClick;
  FBtnCopyUser := TButton.Create(Self);
  FBtnCopyUser.Parent := Sheet;
  FBtnCopyUser.SetBounds(350, 34, 120, 23);
  FBtnCopyUser.Anchors := [akTop, akRight];
  FBtnCopyUser.Caption := 'Copy user name';
  FBtnCopyUser.OnClick := CopyUserClick;
  FBtnCopyPassword := TButton.Create(Self);
  FBtnCopyPassword.Parent := Sheet;
  FBtnCopyPassword.SetBounds(350, 60, 120, 23);
  FBtnCopyPassword.Anchors := [akTop, akRight];
  FBtnCopyPassword.Caption := 'Copy password';
  FBtnCopyPassword.OnClick := CopyPasswordClick;
  Sheet.OnResize := DetailsResize;
  FMemoNotes := TMemo.Create(Self);
  FMemoNotes.Parent := Sheet;
  FMemoNotes.SetBounds(8, 116, 464, 60);
  FMemoNotes.Anchors := [akLeft, akTop, akRight, akBottom];
  FMemoNotes.ReadOnly := True;
  FMemoNotes.ScrollBars := ssVertical;
  DetailsResize(Sheet);

  Sheet := TTabSheet.Create(Self);
  Sheet.PageControl := FPages;
  Sheet.Caption := 'Attachments';
  Bottom := TPanel.Create(Self);
  Bottom.Parent := Sheet;
  Bottom.Align := alBottom;
  Bottom.Height := 34;
  Bottom.BevelOuter := bvNone;
  FBtnAttAdd := TButton.Create(Self);
  FBtnAttAdd.Parent := Bottom;
  FBtnAttAdd.SetBounds(4, 4, 90, 25);
  FBtnAttAdd.Caption := 'Add...';
  FBtnAttAdd.OnClick := AttAddClick;
  FBtnAttRemove := TButton.Create(Self);
  FBtnAttRemove.Parent := Bottom;
  FBtnAttRemove.SetBounds(100, 4, 90, 25);
  FBtnAttRemove.Caption := 'Remove';
  FBtnAttRemove.OnClick := AttRemoveClick;
  FBtnAttSave := TButton.Create(Self);
  FBtnAttSave.Parent := Bottom;
  FBtnAttSave.SetBounds(196, 4, 90, 25);
  FBtnAttSave.Caption := 'Save as...';
  FBtnAttSave.OnClick := AttSaveClick;
  FAttachments := TListView.Create(Self);
  FAttachments.Parent := Sheet;
  FAttachments.Align := alClient;
  FAttachments.ViewStyle := vsReport;
  FAttachments.ReadOnly := True;
  FAttachments.RowSelect := True;
  FAttachments.HideSelection := False;
  with FAttachments.Columns.Add do begin Caption := 'Name'; Width := 220; end;
  with FAttachments.Columns.Add do begin Caption := 'Size'; Width := 90; end;
  with FAttachments.Columns.Add do begin Caption := 'Protected'; Width := 70; end;

  Sheet := TTabSheet.Create(Self);
  Sheet.PageControl := FPages;
  Sheet.Caption := 'History';
  Bottom := TPanel.Create(Self);
  Bottom.Parent := Sheet;
  Bottom.Align := alBottom;
  Bottom.Height := 34;
  Bottom.BevelOuter := bvNone;
  FBtnHistView := TButton.Create(Self);
  FBtnHistView.Parent := Bottom;
  FBtnHistView.SetBounds(4, 4, 90, 25);
  FBtnHistView.Caption := 'View...';
  FBtnHistView.OnClick := HistViewClick;
  FBtnHistRestore := TButton.Create(Self);
  FBtnHistRestore.Parent := Bottom;
  FBtnHistRestore.SetBounds(100, 4, 90, 25);
  FBtnHistRestore.Caption := 'Restore';
  FBtnHistRestore.OnClick := HistRestoreClick;
  FBtnHistDelete := TButton.Create(Self);
  FBtnHistDelete.Parent := Bottom;
  FBtnHistDelete.SetBounds(196, 4, 90, 25);
  FBtnHistDelete.Caption := 'Delete';
  FBtnHistDelete.OnClick := HistDeleteClick;
  FBtnHistDeleteAll := TButton.Create(Self);
  FBtnHistDeleteAll.Parent := Bottom;
  FBtnHistDeleteAll.SetBounds(292, 4, 100, 25);
  FBtnHistDeleteAll.Caption := 'Delete all';
  FBtnHistDeleteAll.OnClick := HistDeleteAllClick;
  FHistory := TListView.Create(Self);
  FHistory.Parent := Sheet;
  FHistory.Align := alClient;
  FHistory.ViewStyle := vsReport;
  FHistory.ReadOnly := True;
  FHistory.RowSelect := True;
  FHistory.HideSelection := False;
  FHistory.OnSelectItem := HistSelect;  with FHistory.Columns.Add do begin Caption := 'Modified'; Width := 140; end;
  with FHistory.Columns.Add do begin Caption := 'Title'; Width := 120; end;
  with FHistory.Columns.Add do begin Caption := 'User name'; Width := 100; end;
  with FHistory.Columns.Add do begin Caption := 'Password'; Width := 100; end;

  FClipTimer := TTimer.Create(Self);
  FClipTimer.Enabled := False;
  FClipTimer.Interval := 15000;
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
  Items: TList<TPwEntry>;
begin
  FSearchActive := False;
  Items := TList<TPwEntry>.Create;
  try
    if (Node <> nil) and (Node.Data <> nil) then
    begin
      Group := TPwGroup(Node.Data);
      Items.AddRange(Group.Entries);
    end;
    FillEntryList(Items);
  finally
    Items.Free;
  end;
  StatusBar.Panels[0].Text := Format('%d entries', [FEntries.Items.Count]);
  UpdateUi;
end;

procedure TMainForm.FillEntryList(Items: TList<TPwEntry>);
begin
  FEntries.Items.BeginUpdate;
  try
    ShowEntry(nil);
    FColView.Fill(Items);
  finally
    FEntries.Items.EndUpdate;
  end;
end;

procedure TMainForm.ColumnsChanged(Sender: TObject);
begin
  FSettings.EntryColumns := FColView.Config.ToString;
  try
    FSettings.SaveToFile(SettingsFileName);
  except
    // Column layout is not worth interrupting the user.
  end;
end;

procedure TMainForm.DragMouseMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
begin
  if not (ssLeft in Shift) then Exit;
  if (Abs(X - FDragStart.X) < Mouse.DragThreshold) and (Abs(Y - FDragStart.Y) < Mouse.DragThreshold) then
    Exit;
  if (Sender = FEntries) and (FDragEntry <> nil) and not FEntries.Dragging then
    FEntries.BeginDrag(True)
  else if (Sender = FTree) and (FDragGroup <> nil) and not FTree.Dragging then
    FTree.BeginDrag(True);
end;

procedure TMainForm.DragMouseUp(Sender: TObject; Button: TMouseButton; Shift: TShiftState;
  X, Y: Integer);
begin
  // BeginDrag sends a synthetic WM_LBUTTONUP, so the drag candidate must survive this event;
  // it is reset by the next mouse down and by OnEndDrag.
end;

procedure TMainForm.DragEnded(Sender, Target: TObject; X, Y: Integer);
begin
  FDragEntry := nil;
  FDragGroup := nil;
  FTree.DropTarget := nil;
end;

procedure TMainForm.TreeDragOver(Sender, Source: TObject; X, Y: Integer; State: TDragState;
  var Accept: Boolean);
var
  Node: TTreeNode;
  Target: TPwGroup;
begin
  Accept := False;
  Node := FTree.GetNodeAt(X, Y);
  if (Node <> nil) and (Node.Data <> nil) then
  begin
    Target := TPwGroup(Node.Data);
    if Source = FEntries then
      Accept := (FDragEntry <> nil) and ((GetKeyState(VK_CONTROL) < 0) or CanMoveEntryTo(FDragEntry, Target))
    else if Source = FTree then
      Accept := CanMoveGroupTo(FDragGroup, Target);
  end;
  if Accept then FTree.DropTarget := Node else FTree.DropTarget := nil;
end;

procedure TMainForm.TreeDragDrop(Sender, Source: TObject; X, Y: Integer);
var
  Node: TTreeNode;
  Target: TPwGroup;
  Items: TList<TPwEntry>;
  Copy: Boolean;
  Done: Integer;
begin
  Node := FTree.GetNodeAt(X, Y);
  FTree.DropTarget := nil;
  if (Node = nil) or (Node.Data = nil) then Exit;
  Target := TPwGroup(Node.Data);
  if (Source = FEntries) and (FDragEntry <> nil) then
  begin
    Copy := GetKeyState(VK_CONTROL) < 0;
    Items := TList<TPwEntry>.Create;
    try
      Items.Add(FDragEntry);
      PushUndo(IfThen(Copy, 'Copy entry', 'Move entry'));
      if Copy then Done := CopyEntriesTo(Target, Items) else Done := MoveEntriesTo(Target, Items);
    finally
      Items.Free;
    end;
    if Done = 0 then
    begin
      DiscardUndo;
      Exit;
    end;
    ShowGroup(nil);
    MarkDirty;
  end
  else if (Source = FTree) and (FDragGroup <> nil) then
  begin
    PushUndo('Move group');
    if not MoveGroupTo(Target, FDragGroup) then
    begin
      DiscardUndo;
      Exit;
    end;
    Target := FDragGroup;
    FDragGroup := nil;
    FillTree;
    FTree.Selected := FindNode(FTree, Target);
    MarkDirty;
  end;
end;

procedure TMainForm.RunSearch;
var
  Results: TList<TPwEntry>;
  P: TPwSearchParams;
  Start: TPwGroup;
begin
  P := FSearchParams;
  if FAllGroups then Start := FKdbx.Database.RootGroup else Start := CurrentGroup;
  if FSkipBin then P.ExcludeGroup := FKdbx.GetRecycleBin(False) else P.ExcludeGroup := nil;
  Results := SearchEntries(Start, P);
  try
    FillEntryList(Results);
    FSearchActive := True;
    StatusBar.Panels[0].Text := Format('Search "%s": %d results', [P.SearchString, Results.Count]);
  finally
    Results.Free;
  end;
  UpdateUi;
end;

procedure TMainForm.FindClick(Sender: TObject);
begin
  if not FKdbx.IsOpen then Exit;
  if FindDialog(Self, FSearchParams, FAllGroups, FSkipBin) then
    RunSearch;
end;

procedure TMainForm.ClearSearchClick(Sender: TObject);
begin
  if FSearchActive and FKdbx.IsOpen then
  begin
    FSearchActive := False;
    ShowGroup(nil);
  end;
end;

procedure TMainForm.GeneratorClick(Sender: TObject);
var
  Pw: string;
begin
  if PwGenDialog(Self, Pw) then
  begin
    CopyToClipboard(Pw);
    WipeString(Pw);
  end;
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
  UpdateUi;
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
  if FSettings.ClipboardClearSeconds > 0 then
  begin
    FClipTimer.Interval := FSettings.ClipboardClearSeconds * 1000;
    FClipTimer.Enabled := True;
    StatusBar.Panels[1].Text := Format('Copied; clipboard is cleared in %d s', [FSettings.ClipboardClearSeconds]);
  end
  else
    StatusBar.Panels[1].Text := 'Copied; clipboard is not cleared automatically';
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
  FSearchActive := False;
  FSearchParams := TPwSearchParams.Default;
  FTree.Items.Clear;
  FEntries.Items.Clear;
  ShowEntry(nil);
  FKdbx.Close;
  WipeString(FPassword);
  FPassword := '';
  FKeyFile := '';
  FFileName := '';
  FStamp := Default(TFileStamp);
  FIgnoredStamp := Default(TFileStamp);
  FWatchValid := False;
  FDirty := False;
  FBaseDirty := False;
  FUndo.Clear;
  UpdateUi;
end;

function TMainForm.CurrentGroup: TPwGroup;
begin
  if (FTree.Selected <> nil) and (FTree.Selected.Data <> nil) then
    Result := TPwGroup(FTree.Selected.Data)
  else
    Result := nil;
end;

function TMainForm.AddMenuItem(Parent: TMenuItem; const Caption: string; Handler: TNotifyEvent;
  ShortCut: TShortCut): TMenuItem;
begin
  Result := TMenuItem.Create(Self);
  Result.Caption := Caption;
  Result.OnClick := Handler;
  Result.ShortCut := ShortCut;
  Parent.Add(Result);
end;

procedure TMainForm.BuildMenu;
var
  M: TMenuItem;
begin
  FMenu := TMainMenu.Create(Self);
  M := TMenuItem.Create(Self);
  M.Caption := '&File';
  FMenu.Items.Add(M);
  AddMenuItem(M, '&New database...', NewDatabaseClick, ShortCut(Ord('N'), [ssCtrl]));
  AddMenuItem(M, '&Open...', OpenClick, ShortCut(Ord('O'), [ssCtrl]));
  FMiSave := AddMenuItem(M, '&Save', SaveClick, ShortCut(Ord('S'), [ssCtrl]));
  FMiSaveAs := AddMenuItem(M, 'Save &as...', SaveAsClick, ShortCut(Ord('S'), [ssCtrl, ssShift]));
  FMiMerge := AddMenuItem(M, 'Mer&ge from file...', MergeClick);
  FMiSync := AddMenuItem(M, 'S&ynchronize with file...', SyncClick);
  FMiChangeKey := AddMenuItem(M, 'Change &master key...', ChangeKeyClick, ShortCut(Ord('M'), [ssCtrl, ssShift]));
  FMiDbSettings := AddMenuItem(M, 'Database &settings...', DbSettingsClick);
  AddMenuItem(M, '-', nil);
  FMiImport := AddMenuItem(M, '&Import...', ImportClick);
  FMiExport := AddMenuItem(M, '&Export...', ExportClick);
  AddMenuItem(M, '-', nil);
  FMiLock := AddMenuItem(M, '&Lock workspace', LockClick, ShortCut(Ord('L'), [ssCtrl]));
  FMiClose := AddMenuItem(M, '&Close database', CloseClick);
  AddMenuItem(M, '-', nil);
  FMiRecent := AddMenuItem(M, '&Recent files', nil);
  AddMenuItem(M, '-', nil);
  AddMenuItem(M, 'E&xit', ExitClick);

  M := TMenuItem.Create(Self);
  M.Caption := '&Edit';
  FMenu.Items.Add(M);
  FMiUndo := AddMenuItem(M, '&Undo', UndoClick, ShortCut(Ord('Z'), [ssCtrl]));
  FMiRedo := AddMenuItem(M, '&Redo', RedoClick, ShortCut(Ord('Y'), [ssCtrl]));
  AddMenuItem(M, '-', nil);
  SetLength(FMiGroup, 4);
  SetLength(FMiEntry, 4);
  FMiGroup[0] := AddMenuItem(M, 'Add &group...', AddGroupClick);
  FMiGroup[1] := AddMenuItem(M, 'Edit g&roup...', EditGroupClick);
  FMiGroup[2] := AddMenuItem(M, 'Delete gr&oup', DeleteGroupClick);
  FMiGroup[3] := AddMenuItem(M, 'Move group...', MoveGroupClick);
  FMiEmptyBin := AddMenuItem(M, 'Empty recycle &bin...', EmptyRecycleBinClick);
  AddMenuItem(M, '-', nil);
  FMiEntry[0] := AddMenuItem(M, 'Add &entry...', AddEntryClick, ShortCut(VK_INSERT, []));
  FMiEntry[1] := AddMenuItem(M, '&Edit entry...', EditEntryClick, ShortCut(VK_RETURN, []));
  FMiEntry[2] := AddMenuItem(M, '&Delete entry', DeleteEntryClick, ShortCut(VK_DELETE, []));
  FMiEntry[3] := AddMenuItem(M, '&Move entry...', MoveEntryClick);
  AddMenuItem(M, '-', nil);
  FMiFind := AddMenuItem(M, '&Find...', FindClick, ShortCut(Ord('F'), [ssCtrl]));
  FMiClearSearch := AddMenuItem(M, 'C&lear search', ClearSearchClick, ShortCut(VK_ESCAPE, []));

  M := TMenuItem.Create(Self);
  M.Caption := '&Tools';
  FMenu.Items.Add(M);
  AddMenuItem(M, '&Password generator...', GeneratorClick, ShortCut(Ord('G'), [ssCtrl]));
  AddMenuItem(M, '-', nil);
  AddMenuItem(M, '&Options...', OptionsClick);
  Menu := FMenu;
end;

procedure TMainForm.UpdateUi;
var
  Open: Boolean;
  M: TMenuItem;
  HasEntry: Boolean;
begin
  Open := FKdbx.IsOpen;
  HasEntry := Open and (CurrentEntry <> nil);
  FMiSave.Enabled := Open;
  FMiSaveAs.Enabled := Open;
  FMiMerge.Enabled := Open;
  FMiSync.Enabled := Open;
  FMiImport.Enabled := Open;
  FMiExport.Enabled := Open;
  FMiChangeKey.Enabled := Open;
  FMiDbSettings.Enabled := Open;
  FMiClose.Enabled := Open;
  FMiLock.Enabled := Open or FLocked;
  FMiLock.Caption := IfThen(FLocked, '&Unlock workspace', '&Lock workspace');
  FMiFind.Enabled := Open;
  FMiClearSearch.Enabled := Open and FSearchActive;
  for M in FMiGroup do M.Enabled := Open;
  FMiEmptyBin.Enabled := Open;
  for M in FMiEntry do M.Enabled := Open and (CurrentGroup <> nil);
  FMiEntry[1].Enabled := HasEntry;
  FMiEntry[2].Enabled := HasEntry;
  FMiEntry[3].Enabled := HasEntry;
  FMiUndo.Enabled := Open and FUndo.CanUndo;
  FMiRedo.Enabled := Open and FUndo.CanRedo;
  FMiUndo.Caption := IfThen(FMiUndo.Enabled, '&Undo: ' + FUndo.UndoCaption, '&Undo');
  FMiRedo.Caption := IfThen(FMiRedo.Enabled, '&Redo: ' + FUndo.RedoCaption, '&Redo');
  FBtnAttAdd.Enabled := HasEntry;
  FBtnAttRemove.Enabled := HasEntry and (FAttachments.Selected <> nil);
  FBtnAttSave.Enabled := HasEntry and (FAttachments.Selected <> nil);
  FBtnHistView.Enabled := HasEntry and (FHistory.Selected <> nil);
  FBtnHistRestore.Enabled := FBtnHistView.Enabled;
  FBtnHistDelete.Enabled := FBtnHistView.Enabled;
  FBtnHistDeleteAll.Enabled := HasEntry and (FHistory.Items.Count > 0);
  if Open then
    Caption := Format('%s%s - %s', [IfThen(FDirty, '*', ''), DefaultApplicationTitle,
      IfThen(FFileName = '', '(new database)', TPath.GetFileNameWithoutExtension(FFileName))])
  else if FLocked then
    Caption := DefaultApplicationTitle + ' - locked'
  else
    Caption := DefaultApplicationTitle;
end;

procedure TMainForm.MarkDirty;
begin
  FDirty := True;
  UpdateUi;
end;

procedure TMainForm.PushUndo(const ACaption: string);
begin
  FUndo.Push(FKdbx.Database, ACaption, FKdbx.RecycleBinUUID);
end;

procedure TMainForm.DiscardUndo;
begin
  FUndo.Discard;
  UpdateUi;
end;

procedure TMainForm.AfterUndoRedo(Done: Boolean; const Sel: TPwUuid);
var
  G: TPwGroup;
begin
  if not Done then Exit;
  FDirty := FBaseDirty or not FUndo.IsAtSavePoint;
  FSearchActive := False;
  FSearchParams := TPwSearchParams.Default;
  FillTree;
  G := FKdbx.Database.RootGroup.FindGroup(Sel);
  if G = nil then G := FKdbx.Database.RootGroup;
  FTree.Selected := FindNode(FTree, G);
  ShowGroup(nil);
  UpdateUi;
end;

procedure TMainForm.UndoClick(Sender: TObject);
var
  Bin: TGUID;
  Sel: TPwUuid;
begin
  if not (FKdbx.IsOpen and FUndo.CanUndo) then Exit;
  Sel := TPwUuid.Empty;
  if CurrentGroup <> nil then Sel := CurrentGroup.Uuid;
  Bin := FKdbx.RecycleBinUUID;
  if FUndo.Undo(FKdbx.Database, Bin) then
  begin
    FKdbx.RecycleBinUUID := Bin;
    AfterUndoRedo(True, Sel);
  end;
end;

procedure TMainForm.RedoClick(Sender: TObject);
var
  Bin: TGUID;
  Sel: TPwUuid;
begin
  if not (FKdbx.IsOpen and FUndo.CanRedo) then Exit;
  Sel := TPwUuid.Empty;
  if CurrentGroup <> nil then Sel := CurrentGroup.Uuid;
  Bin := FKdbx.RecycleBinUUID;
  if FUndo.Redo(FKdbx.Database, Bin) then
  begin
    FKdbx.RecycleBinUUID := Bin;
    AfterUndoRedo(True, Sel);
  end;
end;

procedure TMainForm.ShowGroup(Select: TPwEntry);
var
  I: Integer;
begin
  // Editing while a search is shown refreshes the results instead of leaving them.
  if FSearchActive then
    RunSearch
  else
    TreeChange(FTree, FTree.Selected);
  if Select <> nil then
    for I := 0 to FEntries.Items.Count - 1 do
      if FEntries.Items[I].Data = Select then
      begin
        FEntries.Items[I].Selected := True;
        FEntries.Items[I].Focused := True;
        Break;
      end;
  UpdateUi;
end;

function FindNode(Tree: TTreeView; G: TPwGroup): TTreeNode;
var
  I: Integer;
begin
  for I := 0 to Tree.Items.Count - 1 do
    if Tree.Items[I].Data = G then Exit(Tree.Items[I]);
  Result := nil;
end;

function TMainForm.ConfirmDiscard: Boolean;
begin
  Result := True;
  if not (FKdbx.IsOpen and FDirty) then Exit;
  case MessageDlg('Save changes to the database?', mtConfirmation, [mbYes, mbNo, mbCancel], 0) of
    mrYes: Result := DoSave;
    mrNo: Result := True;
  else
    Result := False;
  end;
end;

function TMainForm.WriteDatabase(const FileName: string): Boolean;
begin
  if FSettings.BackupOnSave then CreateFileBackup(FileName);
  FKdbx.SaveToFile(FPassword, FileName, FKeyFile);
  FStamp := CaptureStamp(FileName);
  FIgnoredStamp := Default(TFileStamp);
  FWatchValid := False;
  Result := True;
end;

function TMainForm.SaveTo(const FileName: string): Boolean;
var
  WasUpgraded: Boolean;
begin
  Result := False;
  if SameText(FileName, FFileName) and FileChangedSince(FStamp, FileName) then
    case ExternalChangeDialog(Self, FileName) of
      ecSaveAs: Exit(DoSaveAs);
      ecCancel: Exit;
    end;
  WasUpgraded := FKdbx.VersionUpgraded;
  Screen.Cursor := crHourGlass;
  try
    try
      WriteDatabase(FileName);
    except
      on E: Exception do
      begin
        MessageDlg('Cannot save database: ' + E.Message, mtError, [mbOk], 0);
        Exit;
      end;
    end;
  finally
    Screen.Cursor := crDefault;
  end;
  if FKdbx.VersionUpgraded and not WasUpgraded then
    MessageDlg('The database was saved in KDBX 4.1 format (the loaded file used the older KDBX 3 format with ' +
      'ChaCha20 or Argon2). Older KeePass versions may not open it.', mtInformation, [mbOk], 0);
  FFileName := FileName;
  RememberFile(FileName);
  FDirty := False;
  FBaseDirty := False;
  FUndo.MarkSaved;
  UpdateUi;
  Result := True;
end;

function TMainForm.DoSave: Boolean;
begin
  if not FKdbx.IsOpen then Exit(True);
  if FFileName = '' then Exit(DoSaveAs);
  Result := SaveTo(FFileName);
end;

function TMainForm.DoSaveAs: Boolean;
var
  Dlg: TSaveDialog;
begin
  Result := False;
  Dlg := TSaveDialog.Create(Self);
  try
    Dlg.Title := 'Save database as';
    Dlg.Filter := 'KeePass databases (*.kdbx)|*.kdbx|All files (*.*)|*.*';
    Dlg.DefaultExt := 'kdbx';
    Dlg.Options := Dlg.Options + [ofOverwritePrompt];
    if FFileName <> '' then Dlg.FileName := FFileName;
    if Dlg.Execute then
      Result := SaveTo(Dlg.FileName);
  finally
    Dlg.Free;
  end;
end;

procedure TMainForm.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
begin
  CanClose := ConfirmDiscard;
  if CanClose then
  begin
    CloseDatabase;
  end;
end;

procedure TMainForm.NewDatabaseClick(Sender: TObject);
var
  DbName, Pw, Kf: string;
  Opts: TNewDbOptions;
begin
  if not ConfirmDiscard then Exit;
  Pw := '';
  if not NewDatabaseDialog(Self, DbName, Pw, Kf, Opts) then
  begin
    WipeString(Pw);
    Exit;
  end;
  CloseDatabase;
  FKdbx.NewDatabase(DbName);
  FKdbx.TargetMajor := Opts.Major;
  FKdbx.UseChaCha20 := Opts.ChaCha20;
  FKdbx.KdfKind := Opts.Kdf;
  if Opts.Kdf = TKdfKind.AesKdf then
    FKdbx.KdfRounds := 60000;
  FKdbx.UserAccountKey := Opts.UserAccount;
  FKdbx.MasterKeyChangedNow;
  FPassword := Pw;
  FKeyFile := Kf;
  FFileName := '';
  FLocked := False;
  FDirty := True;
  FBaseDirty := True;
  FillTree;
  UpdateUi;
end;

procedure TMainForm.OpenClick(Sender: TObject);
begin
  if FSettings.RememberLastDatabase and (FSettings.LastDatabase <> '') then
  begin
    FileOpen.Dialog.InitialDir := ExtractFilePath(FSettings.LastDatabase);
    FileOpen.Dialog.FileName := FSettings.LastDatabase;
  end;
  FileOpen.Execute;
end;

procedure TMainForm.SaveClick(Sender: TObject);
begin
  DoSave;
end;

procedure TMainForm.ChangeKeyClick(Sender: TObject);
var
  Pw, Kf: string;
  UserAcc: Boolean;
begin
  if not FKdbx.IsOpen then Exit;
  Pw := '';
  UserAcc := FKdbx.UserAccountKey;
  if not ChangeMasterKeyDialog(Self, FKeyFile <> '',
    function(CurPw, CurKf: string): Boolean
    begin
      Result := CredentialsMatch(CurPw, CurKf, FPassword, FKeyFile,
        FKdbx.UserAccountKey, FKdbx.UserAccountKey);
      WipeString(CurPw);
    end, Pw, Kf, UserAcc) then
  begin
    WipeString(Pw);
    Exit;
  end;
  WipeString(FPassword);
  FPassword := Pw;
  FKeyFile := Kf;
  FKdbx.UserAccountKey := UserAcc;
  FKdbx.MasterKeyChangedNow;
  FBaseDirty := True;
  MarkDirty;
  MessageDlg('The master key was changed. Save the database to apply it to the file.',
    mtInformation, [mbOk], 0);
end;

procedure TMainForm.DbSettingsClick(Sender: TObject);
var
  Sel: TPwGroup;
begin
  if not FKdbx.IsOpen then Exit;
  Sel := CurrentGroup;
  PushUndo('Database settings');
  if DatabaseSettingsDialog(Self, FKdbx) then
  begin
    FillTree;
    FTree.Selected := FindNode(FTree, Sel);
    MarkDirty;
    UpdateUi;
  end
  else
    DiscardUndo;
end;

procedure TMainForm.EmptyRecycleBinClick(Sender: TObject);
var
  Bin: TPwGroup;
  Sel: TPwGroup;
begin
  if not FKdbx.IsOpen then Exit;
  Bin := FKdbx.GetRecycleBin(False);
  if (Bin = nil) or ((Bin.Entries.Count = 0) and (Bin.Groups.Count = 0)) then
  begin
    MessageDlg('The recycle bin is empty.', mtInformation, [mbOk], 0);
    Exit;
  end;
  if MessageDlg('Permanently delete all entries and groups in the recycle bin?' + sLineBreak +
    'This can be undone with Edit > Undo until the database is closed.',
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes then Exit;
  Sel := CurrentGroup;
  if (Sel <> nil) and (Sel <> Bin) and Sel.IsDescendantOf(Bin) then Sel := Bin;
  FTree.Selected := FindNode(FTree, Bin);
  PushUndo('Empty recycle bin');
  FKdbx.EmptyRecycleBin;
  FillTree;
  FTree.Selected := FindNode(FTree, Sel);
  ShowGroup(nil);
  MarkDirty;
end;

procedure TMainForm.ImportClick(Sender: TObject);
var
  Target: TPwGroup;
begin
  if not FKdbx.IsOpen then Exit;
  Target := CurrentGroup;
  if Target = nil then Target := FKdbx.Database.RootGroup;
  if RunImport(Self, FKdbx, Target,
    procedure begin PushUndo('Import') end,
    procedure begin DiscardUndo end) then
  begin
    FillTree;
    FTree.Selected := FindNode(FTree, Target);
    ShowGroup(nil);
    MarkDirty;
  end;
end;

procedure TMainForm.ExportClick(Sender: TObject);
begin
  if FKdbx.IsOpen then RunExport(Self, FKdbx, CurrentGroup);
end;

procedure TMainForm.SaveAsClick(Sender: TObject);
begin
  DoSaveAs;
end;

// Loads another database for merging. Sync always uses the session credentials (like the original);
// merge tries them first and then asks for the other file's own credentials.
function TMainForm.LoadOtherDatabase(const FileName: string; SessionKeyOnly: Boolean): TKdbxFile;
var
  Dlg: TPasswordForm;
  Other: TKdbxFile;
  mr: Integer;
  Ok: Boolean;
begin
  Result := nil;
  Other := TKdbxFile.Create;
  try
    Ok := False;
    Screen.Cursor := crHourGlass;
    try
      try
        Other.UserAccountKey := FKdbx.UserAccountKey;
        Other.LoadFromFile(FPassword, FileName, True, FKeyFile);
        Ok := True;
      except
        on E: Exception do
          if SessionKeyOnly or not ((E is EKdbxPasswordError) or (E is EUserAccountKeyError) or
            (E is EKeyFileError)) then
          begin
            if (E is EKdbxPasswordError) or (E is EUserAccountKeyError) or (E is EKeyFileError) then
              MessageDlg('The file cannot be opened with the credentials of the open database. ' +
                'Synchronization requires both databases to use the same master key.', mtError, [mbOk], 0)
            else
              MessageDlg('Cannot open database: ' + E.Message, mtError, [mbOk], 0);
            FreeAndNil(Other);
            Exit;
          end;
      end;
    finally
      Screen.Cursor := crDefault;
    end;
    if not Ok then
    begin
      Dlg := TPasswordForm.Create(Self);
      try
        Dlg.Caption := 'Merge - credentials of ' + ExtractFileName(FileName);
        repeat
          mr := Dlg.ShowModal;
          if mr = mrCancel then
          begin
            FreeAndNil(Other);
            Exit;
          end;
          Screen.Cursor := crHourGlass;
          try
            try
              Other.Free;
              Other := TKdbxFile.Create;
              Other.UserAccountKey := Dlg.UserAccount;
              Other.LoadFromFile(Dlg.Password, FileName, True, Dlg.KeyFile);
              Ok := True;
            except
              on E: EKdbxPasswordError do
                MessageDlg('The password and/or key file is incorrect!', mtError, [mbOk], 0);
              on E: EUserAccountKeyError do
                MessageDlg(E.Message, mtError, [mbOk], 0);
              on E: EKeyFileError do
                MessageDlg('Key file error: ' + E.Message, mtError, [mbOk], 0);
              on E: Exception do
              begin
                MessageDlg('Cannot open database: ' + E.Message, mtError, [mbOk], 0);
                FreeAndNil(Other);
                Exit;
              end;
            end;
          finally
            Screen.Cursor := crDefault;
          end;
        until Ok;
      finally
        Dlg.Free;
      end;
    end;
    Result := Other;
    Other := nil;
  finally
    Other.Free;
  end;
end;

procedure TMainForm.MergeFromFile(const FileName: string; Synchronize: Boolean);
var
  Other: TKdbxFile;
  Stats: TMergeStats;
  Sel: TPwUuid;
  G: TPwGroup;
  Msg: string;
  Bin: TGUID;
begin
  if not FKdbx.IsOpen then Exit;
  if not TFile.Exists(FileName) then
  begin
    MessageDlg('The file does not exist:' + sLineBreak + FileName, mtError, [mbOk], 0);
    Exit;
  end;
  if (FFileName <> '') and SameText(TPath.GetFullPath(FileName), TPath.GetFullPath(FFileName)) then
  begin
    MessageDlg('Choose a different file than the open database.', mtInformation, [mbOk], 0);
    Exit;
  end;
  Other := LoadOtherDatabase(FileName, Synchronize);
  if Other = nil then Exit;
  try
    Sel := TPwUuid.Empty;
    if CurrentGroup <> nil then Sel := CurrentGroup.Uuid;
    PushUndo(IfThen(Synchronize, 'Synchronize with file', 'Merge from file'));
    try
      Stats := MergeKdbx(FKdbx, Other, mmSynchronize);
    except
      on E: Exception do
      begin
        Bin := FKdbx.RecycleBinUUID;
        FUndo.Undo(FKdbx.Database, Bin);
        FUndo.Discard;
        FillTree;
        UpdateUi;
        MessageDlg('Merge failed: ' + E.Message, mtError, [mbOk], 0);
        Exit;
      end;
    end;
    if (Stats.GroupsDeleted + Stats.EntriesDeleted > 0) and
      (MessageDlg(Stats.Summary + sLineBreak + sLineBreak +
        'The merge would delete existing groups/entries (deletion records found). Apply the merge anyway?',
        mtWarning, [mbYes, mbNo], 0) <> mrYes) then
    begin
      Bin := FKdbx.RecycleBinUUID;
      FUndo.Undo(FKdbx.Database, Bin);
      FUndo.Discard;
      FillTree;
      UpdateUi;
      Exit;
    end;
    if Stats.Changed then
    begin
      FSearchActive := False;
      FSearchParams := TPwSearchParams.Default;
      FillTree;
      G := FKdbx.Database.RootGroup.FindGroup(Sel);
      if G = nil then G := FKdbx.Database.RootGroup;
      FTree.Selected := FindNode(FTree, G);
      ShowGroup(nil);
      MarkDirty;
    end
    else
      DiscardUndo;
    Msg := Stats.Summary;
    if Synchronize then
    begin
      if not DoSave then
      begin
        MessageDlg(Msg + sLineBreak + sLineBreak + 'Synchronization incomplete: the open database was not saved.',
          mtWarning, [mbOk], 0);
        Exit;
      end;
      try
        TFile.Copy(FFileName, FileName, True);
      except
        on E: Exception do
        begin
          MessageDlg(Msg + sLineBreak + sLineBreak + 'Cannot write ' + FileName + ': ' + E.Message,
            mtWarning, [mbOk], 0);
          Exit;
        end;
      end;
      Msg := Msg + sLineBreak + sLineBreak + 'Both files were saved.';
    end;
    MessageDlg(Msg, mtInformation, [mbOk], 0);
  finally
    Other.Free;
  end;
end;

procedure TMainForm.MergeClick(Sender: TObject);
var
  Dlg: TOpenDialog;
begin
  if not FKdbx.IsOpen then Exit;
  Dlg := TOpenDialog.Create(Self);
  try
    Dlg.Title := 'Merge from file';
    Dlg.Filter := 'KeePass databases (*.kdbx)|*.kdbx|All files (*.*)|*.*';
    if Dlg.Execute then MergeFromFile(Dlg.FileName, False);
  finally
    Dlg.Free;
  end;
end;

procedure TMainForm.SyncClick(Sender: TObject);
var
  Dlg: TOpenDialog;
begin
  if not FKdbx.IsOpen then Exit;
  Dlg := TOpenDialog.Create(Self);
  try
    Dlg.Title := 'Synchronize with file';
    Dlg.Filter := 'KeePass databases (*.kdbx)|*.kdbx|All files (*.*)|*.*';
    if Dlg.Execute then MergeFromFile(Dlg.FileName, True);
  finally
    Dlg.Free;
  end;
end;

procedure TMainForm.CloseClick(Sender: TObject);
begin
  if ConfirmDiscard then CloseDatabase;
end;

procedure TMainForm.ExitClick(Sender: TObject);
begin
  Close;
end;

procedure TMainForm.AddGroupClick(Sender: TObject);
var
  Parent, G: TPwGroup;
begin
  Parent := CurrentGroup;
  if Parent = nil then Parent := FKdbx.Database.RootGroup;
  PushUndo('Add group');
  G := Parent.AddNewGroup('New group');
  if not EditGroupDialog(Self, G, 'Add group') then
  begin
    Parent.Groups.Remove(G);
    DiscardUndo;
    Exit;
  end;
  G.Touch(True);
  FillTree;
  FTree.Selected := FindNode(FTree, G);
  MarkDirty;
end;

procedure TMainForm.EditGroupClick(Sender: TObject);
var
  G: TPwGroup;
begin
  G := CurrentGroup;
  if G = nil then Exit;
  PushUndo('Edit group');
  if EditGroupDialog(Self, G, 'Edit group') then
  begin
    G.Touch(True);
    FillTree;
    FTree.Selected := FindNode(FTree, G);
    MarkDirty;
  end
  else
    DiscardUndo;
end;

procedure TMainForm.DeleteGroupClick(Sender: TObject);
var
  G, Parent: TPwGroup;
begin
  G := CurrentGroup;
  if G = nil then Exit;
  if G.Parent = nil then
  begin
    MessageDlg('The root group cannot be deleted.', mtInformation, [mbOk], 0);
    Exit;
  end;
  if MessageDlg(Format('Delete group "%s" with all its entries?', [G.Name]),
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes then Exit;
  Parent := TPwGroup(G.Parent);
  FTree.Selected := FindNode(FTree, Parent);
  PushUndo('Delete group');
  FKdbx.DeleteGroup(G);
  FillTree;
  FTree.Selected := FindNode(FTree, Parent);
  MarkDirty;
end;

procedure TMainForm.MoveGroupClick(Sender: TObject);
var
  G, Target: TPwGroup;
begin
  G := CurrentGroup;
  if (G = nil) or (G.Parent = nil) then Exit;
  Target := PickGroupDialog(Self, FKdbx.Database.RootGroup, G, 'Move group to');
  if Target = nil then Exit;
  PushUndo('Move group');
  if not Target.MoveGroupHere(G) then
  begin
    DiscardUndo;
    Exit;
  end;
  FillTree;
  FTree.Selected := FindNode(FTree, G);
  MarkDirty;
end;

procedure TMainForm.AddEntryClick(Sender: TObject);
var
  G: TPwGroup;
  E: TPwEntry;
begin
  G := CurrentGroup;
  if G = nil then Exit;
  PushUndo('Add entry');
  E := G.AddNewEntry;
  if not EditEntryDialog(Self, E, 'Add entry') then
  begin
    G.Entries.Remove(E);
    DiscardUndo;
    Exit;
  end;
  E.Touch(True);
  ShowGroup(E);
  MarkDirty;
end;

procedure TMainForm.EditEntryClick(Sender: TObject);
var
  E, Work: TPwEntry;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  Work := E.CloneDeep(False);
  try
    if EditEntryDialog(Self, Work, 'Edit entry') then
    begin
      PushUndo('Edit entry');
      if FKdbx.ApplyEntryEdit(E, Work) then
      begin
        ShowGroup(E);
        MarkDirty;
      end
      else
        DiscardUndo;
    end;
  finally
    Work.Free;
  end;
end;

procedure TMainForm.DeleteEntryClick(Sender: TObject);
var
  E: TPwEntry;
  G: TPwGroup;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  if MessageDlg(Format('Delete entry "%s"?', [E.Title]), mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  G := CurrentGroup;
  PushUndo('Delete entry');
  FKdbx.DeleteEntry(E);
  // The recycle bin may have been created by the delete.
  FillTree;
  if G <> nil then FTree.Selected := FindNode(FTree, G);
  ShowGroup(nil);
  MarkDirty;
end;

procedure TMainForm.MoveEntryClick(Sender: TObject);
var
  E: TPwEntry;
  Target: TPwGroup;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  Target := PickGroupDialog(Self, FKdbx.Database.RootGroup, nil, 'Move entry to');
  if Target = nil then Exit;
  PushUndo('Move entry');
  if not Target.MoveEntryHere(E) then
  begin
    DiscardUndo;
    Exit;
  end;
  ShowGroup(nil);
  MarkDirty;
end;

procedure TMainForm.DuplicateEntryClick(Sender: TObject);
var
  E, N: TPwEntry;
begin
  E := CurrentEntry;
  if (E = nil) or not (E.Parent is TPwGroup) then Exit;
  PushUndo('Duplicate entry');
  N := TPwGroup(E.Parent).AddNewEntry;
  N.AssignContent(E);
  N.Touch(True);
  ShowGroup(N);
  MarkDirty;
end;

procedure TMainForm.OpenUrlClick(Sender: TObject);
var
  E: TPwEntry;
  Url: string;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  Url := Trim(E.URL);
  if Url = '' then Exit;
  if not Url.Contains('://') then Url := 'https://' + Url;
  if not (StartsText('http://', Url) or StartsText('https://', Url) or StartsText('ftp://', Url)) then
  begin
    MessageDlg('Only http, https and ftp URLs can be opened.', mtInformation, [mbOk], 0);
    Exit;
  end;
  ShellExecute(Handle, 'open', PChar(Url), nil, nil, SW_SHOWNORMAL);
end;

function TMainForm.AddPopupItem(Popup: TPopupMenu; const Caption: string;
  Handler: TNotifyEvent): TMenuItem;
begin
  Result := TMenuItem.Create(Self);
  Result.Caption := Caption;
  Result.OnClick := Handler;
  Popup.Items.Add(Result);
end;

procedure TMainForm.BuildPopups;
begin
  FEntryPopup := TPopupMenu.Create(Self);
  FEntryPopup.OnPopup := EntryPopupOpen;
  SetLength(FPmEntry, 9);
  FPmEntry[0] := AddPopupItem(FEntryPopup, '&Edit entry...', EditEntryClick);
  FPmEntry[1] := AddPopupItem(FEntryPopup, 'D&uplicate entry', DuplicateEntryClick);
  FPmEntry[2] := AddPopupItem(FEntryPopup, '&Delete entry', DeleteEntryClick);
  FPmEntry[3] := AddPopupItem(FEntryPopup, '&Move entry...', MoveEntryClick);
  AddPopupItem(FEntryPopup, '-', nil);
  FPmEntry[4] := AddPopupItem(FEntryPopup, 'Copy &user name', CopyUserClick);
  FPmEntry[5] := AddPopupItem(FEntryPopup, 'Copy &password', CopyPasswordClick);
  FPmEntry[6] := AddPopupItem(FEntryPopup, 'Open U&RL', OpenUrlClick);
  AddPopupItem(FEntryPopup, '-', nil);
  FPmEntry[7] := AddPopupItem(FEntryPopup, '&Add entry...', AddEntryClick);
  FEntries.PopupMenu := FEntryPopup;
  FEntries.OnMouseDown := EntriesMouseDown;

  FTreePopup := TPopupMenu.Create(Self);
  FTreePopup.OnPopup := TreePopupOpen;
  SetLength(FPmGroup, 5);
  FPmGroup[0] := AddPopupItem(FTreePopup, 'Add &group...', AddGroupClick);
  FPmGroup[1] := AddPopupItem(FTreePopup, '&Edit group...', EditGroupClick);
  FPmGroup[2] := AddPopupItem(FTreePopup, '&Delete group', DeleteGroupClick);
  FPmGroup[3] := AddPopupItem(FTreePopup, '&Move group...', MoveGroupClick);
  AddPopupItem(FTreePopup, '-', nil);
  FPmGroup[4] := AddPopupItem(FTreePopup, 'Add &entry...', AddEntryClick);
  AddPopupItem(FTreePopup, '-', nil);
  FPmEmptyBin := AddPopupItem(FTreePopup, 'Empty recycle &bin...', EmptyRecycleBinClick);
  FTree.PopupMenu := FTreePopup;
  FTree.OnMouseDown := TreeMouseDown;
end;

procedure TMainForm.TreeMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState;
  X, Y: Integer);
var
  Node: TTreeNode;
begin
  FDragEntry := nil;
  FDragGroup := nil;
  Node := FTree.GetNodeAt(X, Y);
  if (Button = mbLeft) and (Node <> nil) and (Node.Data <> nil) and FKdbx.IsOpen and not FLocked then
  begin
    FDragGroup := TPwGroup(Node.Data);
    FDragStart := Point(X, Y);
  end;
  if (Button = mbRight) and (Node <> nil) then FTree.Selected := Node;
end;

procedure TMainForm.EntriesMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState;
  X, Y: Integer);
var
  Item: TListItem;
begin
  FDragEntry := nil;
  FDragGroup := nil;
  Item := FEntries.GetItemAt(X, Y);
  if (Button = mbLeft) and (Item <> nil) and FKdbx.IsOpen and not FLocked then
  begin
    FDragEntry := TPwEntry(Item.Data);
    FDragStart := Point(X, Y);
  end;
  if Button <> mbRight then Exit;
  if Item <> nil then
  begin
    Item.Selected := True;
    Item.Focused := True;
  end
  else
    FEntries.Selected := nil;
end;

procedure TMainForm.EntryPopupOpen(Sender: TObject);
var
  Open, HasEntry: Boolean;
begin
  Open := FKdbx.IsOpen;
  HasEntry := Open and (CurrentEntry <> nil);
  FPmEntry[0].Enabled := HasEntry;
  FPmEntry[1].Enabled := HasEntry and (CurrentEntry.Parent is TPwGroup);
  FPmEntry[2].Enabled := HasEntry;
  FPmEntry[3].Enabled := HasEntry;
  FPmEntry[4].Enabled := HasEntry;
  FPmEntry[5].Enabled := HasEntry;
  FPmEntry[6].Enabled := HasEntry and (Trim(CurrentEntry.URL) <> '');
  FPmEntry[7].Enabled := Open and (CurrentGroup <> nil);
end;

procedure TMainForm.TreePopupOpen(Sender: TObject);
var
  Open, HasGroup, NotRoot: Boolean;
begin
  Open := FKdbx.IsOpen;
  HasGroup := Open and (CurrentGroup <> nil);
  NotRoot := HasGroup and (CurrentGroup.Parent <> nil);
  FPmGroup[0].Enabled := Open;
  FPmGroup[1].Enabled := HasGroup;
  FPmGroup[2].Enabled := NotRoot;
  FPmGroup[3].Enabled := NotRoot;
  FPmGroup[4].Enabled := HasGroup;
  FPmEmptyBin.Visible := HasGroup and (CurrentGroup = FKdbx.GetRecycleBin(False));
end;

procedure TMainForm.AttSelect(Sender: TObject; Item: TListItem; Selected: Boolean);
begin
  UpdateUi;
end;

procedure TMainForm.AttAddClick(Sender: TObject);
var
  E, Work: TPwEntry;
begin
  E := CurrentEntry;
  if E = nil then Exit;
  Work := E.CloneDeep(False);
  try
    if AddAttachmentDialog(Self, Work) then
    begin
      PushUndo('Add attachment');
      if FKdbx.ApplyEntryEdit(E, Work) then
      begin
        ShowGroup(E);
        MarkDirty;
      end
      else
        DiscardUndo;
    end;
  finally
    Work.Free;
  end;
end;

procedure TMainForm.AttRemoveClick(Sender: TObject);
var
  E, Work: TPwEntry;
  Key: string;
begin
  E := CurrentEntry;
  if (E = nil) or (FAttachments.Selected = nil) then Exit;
  Key := FAttachments.Selected.Caption;
  if MessageDlg(Format('Remove attachment "%s"?', [Key]), mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  Work := E.CloneDeep(False);
  try
    Work.RemoveBinary(Key);
    PushUndo('Remove attachment');
    if FKdbx.ApplyEntryEdit(E, Work) then
    begin
      ShowGroup(E);
      MarkDirty;
    end
    else
      DiscardUndo;
  finally
    Work.Free;
  end;
end;

procedure TMainForm.AttSaveClick(Sender: TObject);
begin
  if (CurrentEntry <> nil) and (FAttachments.Selected <> nil) then
    SaveAttachmentDialog(Self, CurrentEntry, FAttachments.Selected.Caption);
end;

procedure TMainForm.FileOpenAccept(Sender: TObject);
begin
  OpenDatabaseFile(FileOpen.Dialog.FileName);
end;

procedure TMainForm.OpenDatabaseFile(const FileName: string);
var
  Loaded: Boolean;
  mr: Integer;
  Dlg: TPasswordForm;
begin
  Loaded := False;
  if not TFile.Exists(FileName) then
  begin
    MessageDlg('The file does not exist:' + sLineBreak + FileName, mtError, [mbOk], 0);
    FSettings.RemoveRecentFile(FileName);
    BuildRecentMenu;
    Exit;
  end;
  if not ConfirmDiscard then Exit;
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
          FKdbx.UserAccountKey := Dlg.UserAccount;
          FKdbx.LoadFromFile(Dlg.Password, FileName, True, Dlg.KeyFile);
        finally
          Screen.Cursor := crDefault;
        end;
        Loaded := True;
        FFileName := FileName;
        FStamp := CaptureStamp(FileName);
        RememberFile(FileName);
        FLocked := False;
        FPassword := Dlg.Password;
        FKeyFile := Dlg.KeyFile;
        FDirty := False;
        FillTree;
        UpdateUi;
      except
        on E: EKdbxPasswordError do
          MessageDlg('The password and/or key file is incorrect!', mtError, [mbOk], 0);
        on E: EUserAccountKeyError do
          MessageDlg(E.Message, mtError, [mbOk], 0);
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

procedure TMainForm.RememberFile(const FileName: string);
begin
  FSettings.AddRecentFile(FileName);
  try
    FSettings.SaveToFile(SettingsFileName);
  except
    // settings are not essential
  end;
  BuildRecentMenu;
end;

procedure TMainForm.BuildRecentMenu;
var
  I: Integer;
  Item: TMenuItem;
begin
  FMiRecent.Clear;
  for I := 0 to High(FSettings.RecentFiles) do
  begin
    Item := AddMenuItem(FMiRecent, Format('&%d  %s', [(I + 1) mod 10, StringReplace(FSettings.RecentFiles[I], '&', '&&', [rfReplaceAll])]), RecentClick);
    Item.Tag := I;
  end;
  if FMiRecent.Count > 0 then
  begin
    AddMenuItem(FMiRecent, '-', nil);
    AddMenuItem(FMiRecent, '&Clear list', ClearRecentClick);
  end;
  FMiRecent.Enabled := FMiRecent.Count > 0;
end;

procedure TMainForm.RecentClick(Sender: TObject);
var
  I: Integer;
begin
  I := TMenuItem(Sender).Tag;
  if (I >= 0) and (I <= High(FSettings.RecentFiles)) then
    OpenDatabaseFile(FSettings.RecentFiles[I]);
end;

procedure TMainForm.ClearRecentClick(Sender: TObject);
begin
  FSettings.RecentFiles := nil;
  try
    FSettings.SaveToFile(SettingsFileName);
  except
    // settings are not essential
  end;
  BuildRecentMenu;
end;

procedure TMainForm.OfferOpenLast;
begin
  if FSettings.OpenLastOnStart and (FSettings.LastDatabase <> '') and TFile.Exists(FSettings.LastDatabase) then
    OpenDatabaseFile(FSettings.LastDatabase);
end;

procedure TMainForm.HistSelect(Sender: TObject; Item: TListItem; Selected: Boolean);
begin
  UpdateUi;
end;

procedure TMainForm.HistViewClick(Sender: TObject);
var
  E: TPwEntry;
begin
  E := CurrentEntry;
  if (E <> nil) and (FHistory.Selected <> nil) then
    ViewHistoryItemDialog(Self, E.History[FHistory.Selected.Index]);
end;

procedure TMainForm.HistRestoreClick(Sender: TObject);
var
  E: TPwEntry;
begin
  E := CurrentEntry;
  if (E = nil) or (FHistory.Selected = nil) then Exit;
  if MessageDlg('Restore the selected version? The current state is kept in the history.',
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes then Exit;
  PushUndo('Restore history entry');
  if RestoreHistoryItem(E, FHistory.Selected.Index, FKdbx.HistoryMaxItems, FKdbx.HistoryMaxSize) then
  begin
    MarkDirty;
    ShowGroup(E);
  end
  else
    DiscardUndo;
end;

procedure TMainForm.HistDeleteClick(Sender: TObject);
var
  E: TPwEntry;
begin
  E := CurrentEntry;
  if (E = nil) or (FHistory.Selected = nil) then Exit;
  if MessageDlg('Delete the selected history entry?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes then Exit;
  PushUndo('Delete history entry');
  if DeleteHistoryItem(E, FHistory.Selected.Index) then
  begin
    MarkDirty;
    ShowGroup(E);
  end
  else
    DiscardUndo;
end;

procedure TMainForm.HistDeleteAllClick(Sender: TObject);
var
  E: TPwEntry;
begin
  E := CurrentEntry;
  if (E = nil) or (E.History.Count = 0) then Exit;
  if MessageDlg('Delete all history entries of this entry?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes then Exit;
  PushUndo('Delete all history entries');
  DeleteAllHistory(E);
  MarkDirty;
  ShowGroup(E);
end;

procedure TMainForm.CreateWnd;
begin
  inherited;
  FWtsRegistered := KpWtsRegister(Handle, 0);
end;

procedure TMainForm.DestroyWnd;
begin
  if FWtsRegistered then
  begin
    KpWtsUnregister(Handle);
    FWtsRegistered := False;
  end;
  inherited;
end;

procedure TMainForm.WndProc(var Message: TMessage);
begin
  inherited;
  if Message.Msg = WM_SIZE then
  begin
    if Message.WParam = SIZE_MINIMIZED then
    begin
      if FSettings.LockOnMinimize and FKdbx.IsOpen then RequestAutoLock;
    end
    else if FLocked and FPromptUnlock then
      RequestUnlockPrompt;
  end;
end;

procedure TMainForm.WMWtsSessionChange(var Message: TMessage);
begin
  case Message.WParam of
    WTS_SESSION_LOCK:
      begin
        FSessionLocked := True;
        if FSettings.LockOnSessionLock and FKdbx.IsOpen then RequestAutoLock;
      end;
    WTS_SESSION_UNLOCK:
      begin
        FSessionLocked := False;
        if FLocked and FPromptUnlock then RequestUnlockPrompt;
      end;
  end;
end;

procedure TMainForm.RequestAutoLock;
begin
  PostMessage(Handle, WM_KP_AUTOLOCK, 0, 0);
end;

procedure TMainForm.RequestUnlockPrompt;
begin
  if not (FSessionLocked or IsIconic(Handle)) then
    PostMessage(Handle, WM_KP_UNLOCKPROMPT, 0, 0);
end;

procedure TMainForm.WMKpAutoLock(var Message: TMessage);
begin
  LockWorkspace(True);
end;

procedure TMainForm.WMKpUnlockPrompt(var Message: TMessage);
begin
  if FLocked and FPromptUnlock and not (FSessionLocked or IsIconic(Handle)) then
  begin
    FPromptUnlock := False;
    UnlockWorkspace;
  end;
end;

procedure TMainForm.AppMessage(var Msg: TMsg; var Handled: Boolean);
begin
  case Msg.message of
    WM_KEYDOWN, WM_SYSKEYDOWN, WM_LBUTTONDOWN, WM_RBUTTONDOWN, WM_MBUTTONDOWN,
    WM_MOUSEWHEEL, WM_MOUSEMOVE:
      FLastInput := GetTickCount64;
  end;
end;

procedure TMainForm.AppActivate(Sender: TObject);
begin
  CheckExternalChange;
end;

// Cheap size/time comparison first; the hash is only computed when those differ.
procedure TMainForm.CheckExternalChange;
var
  Size: Int64;
  MTime: TDateTime;
  Ref: TFileStamp;
begin
  if FWatchBusy or FLocked or FUnlocking or not FSettings.WatchExternalChanges or
    not FKdbx.IsOpen or (FFileName = '') or not FStamp.Exists or (Application.ModalLevel > 0) or
    not TFile.Exists(FFileName) then Exit;
  Size := TFile.GetSize(FFileName);
  MTime := TFile.GetLastWriteTimeUtc(FFileName);
  if FWatchValid then
  begin
    if (Size = FWatchSize) and (MTime = FWatchTime) then Exit;
  end
  else if (Size = FStamp.Size) and (MTime = FStamp.ModTime) then Exit;
  FWatchValid := True;
  FWatchSize := Size;
  FWatchTime := MTime;
  if FIgnoredStamp.Exists then Ref := FIgnoredStamp else Ref := FStamp;
  if not FileChangedSince(Ref, FFileName) then Exit;
  FWatchBusy := True;
  try
    if ReloadChangedDialog(Self, FFileName, FDirty) then
      ReloadDatabase
    else
      FIgnoredStamp := CaptureStamp(FFileName);
  finally
    FWatchBusy := False;
  end;
end;

// Reloads the open file with the session credentials; falls back to the unlock dialog
// when they no longer fit (e.g. the master key was changed elsewhere).
procedure TMainForm.ReloadDatabase;
var
  Pw, Kf, FN: string;
  GroupId, EntryId: TPwUuid;
  G: TPwGroup;
  Ent: TPwEntry;
begin
  GroupId := TPwUuid.Empty;
  EntryId := TPwUuid.Empty;
  if CurrentGroup <> nil then GroupId := CurrentGroup.Uuid;
  if CurrentEntry <> nil then EntryId := CurrentEntry.Uuid;
  FN := FFileName;
  Kf := FKeyFile;
  Pw := Copy(FPassword, 1, Length(FPassword));
  CloseDatabase;
  try
    Screen.Cursor := crHourGlass;
    try
      FKdbx.LoadFromFile(Pw, FN, True, Kf);
    finally
      Screen.Cursor := crDefault;
    end;
    FFileName := FN;
    FStamp := CaptureStamp(FN);
    FPassword := Pw;
    FKeyFile := Kf;
    FDirty := False;
    FLocked := False;
    FillTree;
    G := FKdbx.Database.RootGroup.FindGroup(GroupId);
    if G = nil then G := FKdbx.Database.RootGroup;
    FTree.Selected := FindNode(FTree, G);
    Ent := FKdbx.Database.RootGroup.FindEntry(EntryId);
    ShowGroup(Ent);
    StatusBar.Panels[1].Text := 'Database reloaded after external change';
  except
    on E: Exception do
    begin
      WipeString(Pw);
      if (E is EKdbxPasswordError) or (E is EKeyFileError) then
      begin
        FLockFile := FN;
        FLockKeyFile := Kf;
        FLocked := True;
        FPromptUnlock := True;
        UpdateUi;
        RequestUnlockPrompt;
      end
      else
        MessageDlg('Cannot reload database: ' + E.Message, mtError, [mbOk], 0);
    end;
  end;
  UpdateUi;
end;

procedure TMainForm.LockTimerTick(Sender: TObject);
begin
  Inc(FWatchTick);
  if FWatchTick >= 5 then
  begin
    FWatchTick := 0;
    if Application.Active then CheckExternalChange;
  end;
  if FLocked or FUnlocking or not FKdbx.IsOpen then Exit;
  if FPendingLock or ((FSettings.AutoLockMinutes > 0) and
    (GetTickCount64 - FLastInput >= UInt64(FSettings.AutoLockMinutes) * 60000)) or
    ((FSettings.LockOnSystemIdleSeconds > 0) and
    (SystemIdleMs >= UInt64(FSettings.LockOnSystemIdleSeconds) * 1000)) then
    LockWorkspace(True);
end;

// Locks like KeePass "Lock Workspace": the database is closed in memory (key and
// data wiped); only file name and key file path are kept for unlocking.
function TMainForm.LockWorkspace(Auto: Boolean): Boolean;
begin
  Result := False;
  if FLocked or FUnlocking or not FKdbx.IsOpen then Exit;
  // Open dialogs hold references into the database; lock once they are closed.
  if Application.ModalLevel > 0 then
  begin
    FPendingLock := True;
    Exit;
  end;
  if FDirty then
  begin
    if Auto then
    begin
      Result := False;
      // never overwrite a file changed by another program without asking
      if (FFileName <> '') and not FileChangedSince(FStamp, FFileName) then
        try
          WriteDatabase(FFileName);
          FDirty := False;
        except
          // keep the database open rather than lose changes
        end;
      if FDirty then
      begin
        FPendingLock := False;
        FLastInput := GetTickCount64;
        StatusBar.Panels[1].Text := 'Auto-lock skipped: unsaved changes could not be saved';
        Exit;
      end;
    end
    else if not ConfirmDiscard then
      Exit;
  end;
  if Auto and FSettings.ExitInsteadOfLock then
  begin
    FPendingLock := False;
    Close;
    Exit(True);
  end;
  FPendingLock := False;
  if FFileName = '' then
  begin
    // Never-saved database discarded by the user: nothing to unlock later.
    CloseDatabase;
    Exit(True);
  end;
  FLockFile := FFileName;
  FLockKeyFile := FKeyFile;
  if FClipText <> '' then ClipTimerTick(nil);
  CloseDatabase;
  FLocked := True;
  FPromptUnlock := True;
  UpdateUi;
  StatusBar.Panels[1].Text := 'Workspace locked';
  RequestUnlockPrompt;
  Result := True;
end;

procedure TMainForm.UnlockWorkspace;
var
  Dlg: TPasswordForm;
  Loaded: Boolean;
begin
  if not FLocked or FUnlocking then Exit;
  FUnlocking := True;
  Dlg := TPasswordForm.Create(Self);
  try
    Dlg.Caption := 'Unlock database - ' + TPath.GetFileName(FLockFile);
    Dlg.edKeyFile.Text := FLockKeyFile;
    Dlg.chkUserAccount.Checked := FKdbx.UserAccountKey;
    Loaded := False;
    repeat
      if Dlg.ShowModal <> mrOk then Break;
      Screen.Cursor := crHourGlass;
      try
        try
          FKdbx.UserAccountKey := Dlg.UserAccount;
          FKdbx.LoadFromFile(Dlg.Password, FLockFile, True, Dlg.KeyFile);
          Loaded := True;
        finally
          Screen.Cursor := crDefault;
        end;
      except
        on E: EKdbxPasswordError do
          MessageDlg('The password and/or key file is incorrect!', mtError, [mbOk], 0);
        on E: EUserAccountKeyError do
          MessageDlg(E.Message, mtError, [mbOk], 0);
        on E: EKeyFileError do
          MessageDlg('Key file error: ' + E.Message, mtError, [mbOk], 0);
        on E: Exception do
        begin
          MessageDlg('Cannot open database: ' + E.Message, mtError, [mbOk], 0);
          Break;
        end;
      end;
      if not Loaded then Dlg.edPassword.Text := '';
    until Loaded;
    if Loaded then
    begin
      FFileName := FLockFile;
      FStamp := CaptureStamp(FFileName);
      FPassword := Dlg.Password;
      FKeyFile := Dlg.KeyFile;
      FDirty := False;
      FLocked := False;
      FLastInput := GetTickCount64;
      FillTree;
      UpdateUi;
      StatusBar.Panels[1].Text := '';
    end;
  finally
    Dlg.edPassword.Text := '';
    Dlg.Free;
    FUnlocking := False;
  end;
end;

procedure TMainForm.LockClick(Sender: TObject);
begin
  if FLocked then UnlockWorkspace else LockWorkspace(False);
end;

procedure TMainForm.OptionsClick(Sender: TObject);
var
  S: TAppSettings;
begin
  S := FSettings;
  if not OptionsDialog(Self, S) then Exit;
  FSettings := S;
  try
    FSettings.SaveToFile(SettingsFileName);
  except
    on E: Exception do
      MessageDlg('Cannot save settings: ' + E.Message, mtError, [mbOk], 0);
  end;
  FLastInput := GetTickCount64;
end;

procedure TMainForm.FormCreate(Sender: TObject);
begin
  FKdbx := TKdbxFile.Create;
  FUndo := TUndoManager.Create;
  FSettings.LoadFromFile(SettingsFileName);
  FLastInput := GetTickCount64;
  FLockTimer := TTimer.Create(Self);
  FLockTimer.Interval := 1000;
  FLockTimer.OnTimer := LockTimerTick;
  ApplicationEvents.OnMessage := AppMessage;
  ApplicationEvents.OnActivate := AppActivate;
  FSearchParams := TPwSearchParams.Default;
  FSkipBin := True;
  BuildUi;
  BuildMenu;
  BuildPopups;
  BuildRecentMenu;
  OnCloseQuery := FormCloseQuery;
  FAttachments.OnSelectItem := AttSelect;
  ShowEntry(nil);
  UpdateUi;
  TThread.ForceQueue(nil, OfferOpenLast);
end;

procedure TMainForm.FormDestroy(Sender: TObject);
begin
  FColView.Free;
  FKdbx.Free;
  FUndo.Free;
end;

end.

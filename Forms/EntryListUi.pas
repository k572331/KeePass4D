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

unit EntryListUi;

{ Binds the entry list (TListView) to a TColumnConfig: configurable columns,
  header context menu, resizing, click-to-sort with arrow indicator. }

interface

uses
  System.Classes, System.Types, System.Generics.Collections, Winapi.Messages, Vcl.ComCtrls,
  Vcl.Menus, Vcl.Forms, KeePassLib.Model, KeePassLib.EntryList;

type
  TEntryListController = class
  private
    FList: TListView;
    FConfig: TColumnConfig;
    FOnChanged: TNotifyEvent;
    FOldProc: TWndMethod;
    FPopup: TPopupMenu;
    procedure Hook(var Msg: TMessage);
    procedure BuildColumns;
    procedure UpdateSortArrow;
    procedure SyncWidths;
    procedure ColumnClick(Sender: TObject; Column: TListColumn);
    procedure ShowColumnMenu(const ScreenPos: TPoint);
    procedure ToggleColumnClick(Sender: TObject);
    procedure ConfigureClick(Sender: TObject);
    procedure Changed;
    function CurrentEntries: TList<TPwEntry>;
    procedure Reload;
  public
    constructor Create(AList: TListView; const AConfig: TColumnConfig; AOnChanged: TNotifyEvent);
    destructor Destroy; override;
    /// Fills the list with Items, sorted by the configured column.
    procedure Fill(Items: TList<TPwEntry>);
    property Config: TColumnConfig read FConfig;
  end;

implementation

uses
  System.SysUtils, Winapi.Windows, Winapi.CommCtrl, Vcl.Controls, ColumnsUnit;

const
  HdfSortUp = $0400;
  HdfSortDown = $0200;

constructor TEntryListController.Create(AList: TListView; const AConfig: TColumnConfig;
  AOnChanged: TNotifyEvent);
begin
  inherited Create;
  FList := AList;
  FConfig := AConfig;
  FOnChanged := AOnChanged;
  FPopup := TPopupMenu.Create(AList);
  FList.OnColumnClick := ColumnClick;
  FOldProc := FList.WindowProc;
  FList.WindowProc := Hook;
  BuildColumns;
end;

destructor TEntryListController.Destroy;
begin
  if Assigned(FOldProc) then FList.WindowProc := FOldProc;
  inherited;
end;

procedure TEntryListController.Changed;
begin
  if Assigned(FOnChanged) then FOnChanged(Self);
end;

procedure TEntryListController.Hook(var Msg: TMessage);
var
  Hdr: HWND;
  R: TRect;
  P: TPoint;
begin
  if (Msg.Msg = WM_CONTEXTMENU) and FList.HandleAllocated then
  begin
    // Right click on the header: column menu instead of the entry context menu.
    Hdr := ListView_GetHeader(FList.Handle);
    P := Point(SmallInt(LoWord(Msg.LParam)), SmallInt(HiWord(Msg.LParam)));
    if (Hdr <> 0) and (Msg.LParam <> -1) and GetWindowRect(Hdr, R) and PtInRect(R, P) then
    begin
      ShowColumnMenu(P);
      Msg.Result := 0;
      Exit;
    end;
  end;
  FOldProc(Msg);
  if Msg.Msg = WM_NOTIFY then
    case PNMHdr(Msg.LParam)^.code of
      HDN_ENDTRACKA, HDN_ENDTRACKW, HDN_DIVIDERDBLCLICKA, HDN_DIVIDERDBLCLICKW:
        begin
          SyncWidths;
          Changed;
        end;
    end;
end;

procedure TEntryListController.SyncWidths;
var
  I: Integer;
begin
  if not FList.HandleAllocated then Exit;
  for I := 0 to FList.Columns.Count - 1 do
    FConfig.SetWidth(TEntryColumn(FList.Columns[I].Tag), FList.Columns[I].Width);
end;

procedure TEntryListController.BuildColumns;
var
  I: Integer;
  Col: TListColumn;
begin
  FList.Items.BeginUpdate;
  try
    FList.Columns.Clear;
    for I := 0 to High(FConfig.Items) do
      if FConfig.Items[I].Visible then
      begin
        Col := FList.Columns.Add;
        Col.Caption := ColumnName(FConfig.Items[I].Col);
        Col.Width := FConfig.Items[I].Width;
        Col.Tag := Ord(FConfig.Items[I].Col);
      end;
  finally
    FList.Items.EndUpdate;
  end;
  UpdateSortArrow;
end;

procedure TEntryListController.UpdateSortArrow;
var
  Hdr: HWND;
  I: Integer;
  Item: THDItem;
begin
  if not FList.HandleAllocated then Exit;
  Hdr := ListView_GetHeader(FList.Handle);
  if Hdr = 0 then Exit;
  for I := 0 to FList.Columns.Count - 1 do
  begin
    FillChar(Item, SizeOf(Item), 0);
    Item.Mask := HDI_FORMAT;
    if not Header_GetItem(Hdr, I, Item) then Continue;
    Item.Fmt := Item.Fmt and not (HdfSortUp or HdfSortDown);
    if FConfig.HasSort and (TEntryColumn(FList.Columns[I].Tag) = FConfig.SortCol) then
      if FConfig.SortAsc then Item.Fmt := Item.Fmt or HdfSortUp
      else Item.Fmt := Item.Fmt or HdfSortDown;
    Header_SetItem(Hdr, I, Item);
  end;
end;

function TEntryListController.CurrentEntries: TList<TPwEntry>;
var
  I: Integer;
begin
  Result := TList<TPwEntry>.Create;
  for I := 0 to FList.Items.Count - 1 do
    Result.Add(TPwEntry(FList.Items[I].Data));
end;

procedure TEntryListController.Fill(Items: TList<TPwEntry>);
var
  Sorted: TList<TPwEntry>;
  E: TPwEntry;
  Item: TListItem;
  I: Integer;
begin
  Sorted := TList<TPwEntry>.Create;
  try
    Sorted.AddRange(Items);
    if FConfig.HasSort then SortEntries(Sorted, FConfig.SortCol, FConfig.SortAsc);
    FList.Items.BeginUpdate;
    try
      FList.Items.Clear;
      for E in Sorted do
      begin
        Item := FList.Items.Add;
        for I := 0 to FList.Columns.Count - 1 do
          if I = 0 then
            Item.Caption := ColumnText(E, TEntryColumn(FList.Columns[I].Tag))
          else
            Item.SubItems.Add(ColumnText(E, TEntryColumn(FList.Columns[I].Tag)));
        Item.Data := E;
      end;
    finally
      FList.Items.EndUpdate;
    end;
  finally
    Sorted.Free;
  end;
end;

procedure TEntryListController.Reload;
var
  Entries: TList<TPwEntry>;
  Sel: TPwEntry;
  I: Integer;
begin
  Entries := CurrentEntries;
  try
    if FList.Selected <> nil then Sel := TPwEntry(FList.Selected.Data) else Sel := nil;
    Fill(Entries);
    if Sel <> nil then
      for I := 0 to FList.Items.Count - 1 do
        if FList.Items[I].Data = Sel then
        begin
          FList.Items[I].Selected := True;
          FList.Items[I].Focused := True;
          FList.Items[I].MakeVisible(False);
          Break;
        end;
  finally
    Entries.Free;
  end;
end;

procedure TEntryListController.ColumnClick(Sender: TObject; Column: TListColumn);
begin
  FConfig.ToggleSort(TEntryColumn(Column.Tag));
  UpdateSortArrow;
  Reload;
  Changed;
end;

procedure TEntryListController.ShowColumnMenu(const ScreenPos: TPoint);
var
  C: TEntryColumn;
  M: TMenuItem;
begin
  FPopup.Items.Clear;
  for C := Low(TEntryColumn) to High(TEntryColumn) do
  begin
    M := TMenuItem.Create(FPopup);
    M.Caption := ColumnName(C);
    M.Checked := FConfig.IsVisible(C);
    M.Tag := Ord(C);
    M.OnClick := ToggleColumnClick;
    FPopup.Items.Add(M);
  end;
  M := TMenuItem.Create(FPopup);
  M.Caption := '-';
  FPopup.Items.Add(M);
  M := TMenuItem.Create(FPopup);
  M.Caption := 'Configure columns...';
  M.OnClick := ConfigureClick;
  FPopup.Items.Add(M);
  FPopup.Popup(ScreenPos.X, ScreenPos.Y);
end;

procedure TEntryListController.ToggleColumnClick(Sender: TObject);
var
  C: TEntryColumn;
begin
  C := TEntryColumn(TMenuItem(Sender).Tag);
  SyncWidths;
  FConfig.SetVisible(C, not FConfig.IsVisible(C));
  BuildColumns;
  Reload;
  Changed;
end;

procedure TEntryListController.ConfigureClick(Sender: TObject);
var
  Cfg: TColumnConfig;
begin
  SyncWidths;
  Cfg := FConfig;
  if not ColumnsDialog(GetParentForm(FList), Cfg) then Exit;
  FConfig := Cfg;
  BuildColumns;
  Reload;
  Changed;
end;

end.

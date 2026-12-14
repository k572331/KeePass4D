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

unit KeePassLib.History;

{ Entry history operations (restore / delete), as in KeePass 2.x. }

interface

uses
  KeePassLib.Model;

{ Makes the history item the current state: the present state of the entry is
  first appended to the history (trimmed by MaxItems / MaxSize, negative =
  unlimited), the content of the item is copied into the entry and the
  modification time is updated. The history item itself is kept.
  Returns False if Index is out of range. }
function RestoreHistoryItem(Entry: TPwEntry; Index: Integer; MaxItems: Integer; MaxSize: Int64): Boolean;

function DeleteHistoryItem(Entry: TPwEntry; Index: Integer): Boolean;

{ Returns the number of deleted items. }
function DeleteAllHistory(Entry: TPwEntry): Integer;

implementation

function RestoreHistoryItem(Entry: TPwEntry; Index: Integer; MaxItems: Integer; MaxSize: Int64): Boolean;
var
  Snapshot: TPwEntry;
begin
  Result := (Entry <> nil) and (Index >= 0) and (Index < Entry.History.Count);
  if not Result then Exit;
  // copy first: trimming the history may drop the selected item
  Snapshot := Entry.History[Index].CloneDeep(False);
  try
    Entry.CreateBackup(MaxItems, MaxSize);
    Entry.AssignContent(Snapshot);
    Entry.Touch(True);
  finally
    Snapshot.Free;
  end;
end;

function DeleteHistoryItem(Entry: TPwEntry; Index: Integer): Boolean;
begin
  Result := (Entry <> nil) and (Index >= 0) and (Index < Entry.History.Count);
  if Result then Entry.History.Delete(Index);
end;

function DeleteAllHistory(Entry: TPwEntry): Integer;
begin
  Result := 0;
  if Entry = nil then Exit;
  Result := Entry.History.Count;
  Entry.History.Clear;
end;

end.

unit KeePassLib.Move;

{ Drag & drop logic of the entry list / group tree (no VCL; unit-testable).
  The caller records an undo step (TUndoManager.Push) before calling Move*/Copy*
  and discards it if the result is 0. }

interface

uses
  System.Generics.Collections, KeePassLib.Model;

/// True if the entry may be dropped on Target as a move (target differs from its group).
function CanMoveEntryTo(E: TPwEntry; Target: TPwGroup): Boolean;
/// True if G may be moved below Target (not onto itself, a descendant or its current parent; not the root).
function CanMoveGroupTo(G, Target: TPwGroup): Boolean;
/// Moves all movable entries; returns how many were moved.
function MoveEntriesTo(Target: TPwGroup; Entries: TList<TPwEntry>): Integer;
/// Adds copies (new UUID, fresh times, no history) to Target; returns how many were copied.
function CopyEntriesTo(Target: TPwGroup; Entries: TList<TPwEntry>): Integer;
function MoveGroupTo(Target, G: TPwGroup): Boolean;

implementation

function CanMoveEntryTo(E: TPwEntry; Target: TPwGroup): Boolean;
begin
  Result := (E <> nil) and (Target <> nil) and (E.Parent is TPwGroup) and (E.Parent <> Target);
end;

function CanMoveGroupTo(G, Target: TPwGroup): Boolean;
begin
  Result := (G <> nil) and (Target <> nil) and (G.Parent <> nil) and (G <> Target) and
    (G.Parent <> Target) and not Target.IsDescendantOf(G);
end;

function MoveEntriesTo(Target: TPwGroup; Entries: TList<TPwEntry>): Integer;
var
  E: TPwEntry;
begin
  Result := 0;
  for E in Entries do
    if CanMoveEntryTo(E, Target) and Target.MoveEntryHere(E) then
      Inc(Result);
end;

function CopyEntriesTo(Target: TPwGroup; Entries: TList<TPwEntry>): Integer;
var
  E, N: TPwEntry;
begin
  Result := 0;
  if Target = nil then Exit;
  for E in Entries do
  begin
    N := Target.AddNewEntry;
    N.AssignContent(E);
    N.Touch(True);
    Inc(Result);
  end;
end;

function MoveGroupTo(Target, G: TPwGroup): Boolean;
begin
  Result := CanMoveGroupTo(G, Target) and Target.MoveGroupHere(G);
end;

end.

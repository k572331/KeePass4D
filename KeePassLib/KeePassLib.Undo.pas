unit KeePassLib.Undo;

{ Undo/redo for database edits using full snapshots of the group tree.
  Usage: call Push(caption) BEFORE changing the database; call Discard if the
  change was cancelled. Undo/Redo restore the tree in place (the root group
  object stays, all other groups/entries are replaced, so the UI must refresh
  and re-find objects by UUID). }

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, KeePassLib.Model;

type
  TUndoSnapshot = class
  private
    FRoot: TPwGroup;
    FDeleted: TArray<TPwDeletedObject>;
  public
    Caption: string;
    RecycleBin: TGUID;
    /// Identifies the database state this snapshot holds.
    Serial: Integer;
    constructor Create(Db: TPwDatabase);
    destructor Destroy; override;
    /// Moves the stored content into Db (the snapshot is empty afterwards).
    procedure RestoreTo(Db: TPwDatabase);
  end;

  TUndoManager = class
  private
    FUndo, FRedo: TObjectList<TUndoSnapshot>;
    FMaxDepth: Integer;
    FCurrent, FNext, FSaved: Integer;
    function Capture(Db: TPwDatabase; const ACaption: string; const RecycleBin: TGUID;
      ASerial: Integer): TUndoSnapshot;
    procedure Restore(Db: TPwDatabase; From, Other: TObjectList<TUndoSnapshot>;
      var RecycleBin: TGUID);
    procedure Trim;
  public
    constructor Create(AMaxDepth: Integer = 50);
    destructor Destroy; override;
    /// Forgets all history; the current state becomes the saved state.
    procedure Clear;
    /// Records the current state as an undo step (call before the change).
    procedure Push(Db: TPwDatabase; const ACaption: string; const RecycleBin: TGUID);
    /// Drops the last Push without making it redoable (change was cancelled).
    procedure Discard;
    function Undo(Db: TPwDatabase; var RecycleBin: TGUID): Boolean;
    function Redo(Db: TPwDatabase; var RecycleBin: TGUID): Boolean;
    function CanUndo: Boolean;
    function CanRedo: Boolean;
    function UndoCaption: string;
    function RedoCaption: string;
    procedure MarkSaved;
    /// True if the database equals the last saved/loaded state.
    function IsAtSavePoint: Boolean;
    property MaxDepth: Integer read FMaxDepth write FMaxDepth;
  end;

implementation

function CloneGroupTree(Src, NewParent: TPwGroup): TPwGroup;
var
  E: TPwEntry;
  C: TPwEntry;
  G: TPwGroup;
begin
  Result := TPwGroup.Create;
  Result.Parent := NewParent;
  Result.Uuid := Src.Uuid;
  Result.Name := Src.Name;
  Result.Notes := Src.Notes;
  Result.IconID := Src.IconID;
  Result.CustomIconUuid := Src.CustomIconUuid;
  Result.Times := Src.Times;
  Result.IsExpanded := Src.IsExpanded;
  Result.DefaultAutoTypeSequence := Src.DefaultAutoTypeSequence;
  Result.EnableAutoType := Src.EnableAutoType;
  Result.EnableSearching := Src.EnableSearching;
  Result.LastTopVisibleEntry := Src.LastTopVisibleEntry;
  Result.Tags := Src.Tags;
  Result.PreviousParentGroup := Src.PreviousParentGroup;
  Result.Unknown.AddStrings(Src.Unknown);
  Result.CustomData.AddRange(Src.CustomData);
  for E in Src.Entries do
  begin
    C := E.CloneDeep(True);
    C.Parent := Result;
    Result.Entries.Add(C);
  end;
  for G in Src.Groups do
    Result.Groups.Add(CloneGroupTree(G, Result));
end;

{ TUndoSnapshot }

constructor TUndoSnapshot.Create(Db: TPwDatabase);
begin
  inherited Create;
  FRoot := CloneGroupTree(Db.RootGroup, nil);
  FDeleted := Db.DeletedObjects.ToArray;
end;

destructor TUndoSnapshot.Destroy;
begin
  FRoot.Free;
  inherited;
end;

procedure TUndoSnapshot.RestoreTo(Db: TPwDatabase);
var
  Dst: TPwGroup;
begin
  Dst := Db.RootGroup;
  Dst.Groups.Clear;
  Dst.Entries.Clear;
  Dst.CustomData.Clear;
  Dst.Unknown.Clear;
  Dst.Uuid := FRoot.Uuid;
  Dst.Name := FRoot.Name;
  Dst.Notes := FRoot.Notes;
  Dst.IconID := FRoot.IconID;
  Dst.CustomIconUuid := FRoot.CustomIconUuid;
  Dst.Times := FRoot.Times;
  Dst.IsExpanded := FRoot.IsExpanded;
  Dst.DefaultAutoTypeSequence := FRoot.DefaultAutoTypeSequence;
  Dst.EnableAutoType := FRoot.EnableAutoType;
  Dst.EnableSearching := FRoot.EnableSearching;
  Dst.LastTopVisibleEntry := FRoot.LastTopVisibleEntry;
  Dst.Tags := FRoot.Tags;
  Dst.PreviousParentGroup := FRoot.PreviousParentGroup;
  Dst.Unknown.AddStrings(FRoot.Unknown);
  Dst.CustomData.AddRange(FRoot.CustomData);
  while FRoot.Groups.Count > 0 do
  begin
    FRoot.Groups[0].Parent := Dst;
    Dst.Groups.Add(FRoot.Groups.Extract(FRoot.Groups[0]));
  end;
  while FRoot.Entries.Count > 0 do
  begin
    FRoot.Entries[0].Parent := Dst;
    Dst.Entries.Add(FRoot.Entries.Extract(FRoot.Entries[0]));
  end;
  Db.DeletedObjects.Clear;
  Db.DeletedObjects.AddRange(FDeleted);
end;

{ TUndoManager }

constructor TUndoManager.Create(AMaxDepth: Integer);
begin
  inherited Create;
  FMaxDepth := AMaxDepth;
  FUndo := TObjectList<TUndoSnapshot>.Create(True);
  FRedo := TObjectList<TUndoSnapshot>.Create(True);
end;

destructor TUndoManager.Destroy;
begin
  FRedo.Free;
  FUndo.Free;
  inherited;
end;

procedure TUndoManager.Clear;
begin
  FUndo.Clear;
  FRedo.Clear;
  FCurrent := 0;
  FNext := 0;
  FSaved := 0;
end;

function TUndoManager.Capture(Db: TPwDatabase; const ACaption: string; const RecycleBin: TGUID;
  ASerial: Integer): TUndoSnapshot;
begin
  Result := TUndoSnapshot.Create(Db);
  Result.Caption := ACaption;
  Result.RecycleBin := RecycleBin;
  Result.Serial := ASerial;
end;

procedure TUndoManager.Trim;
begin
  while (FMaxDepth > 0) and (FUndo.Count > FMaxDepth) do
    FUndo.Delete(0);
end;

procedure TUndoManager.Push(Db: TPwDatabase; const ACaption: string; const RecycleBin: TGUID);
begin
  FUndo.Add(Capture(Db, ACaption, RecycleBin, FCurrent));
  FRedo.Clear;
  Inc(FNext);
  FCurrent := FNext;
  Trim;
end;

procedure TUndoManager.Discard;
begin
  if FUndo.Count = 0 then Exit;
  FCurrent := FUndo.Last.Serial;
  FUndo.Delete(FUndo.Count - 1);
end;

procedure TUndoManager.Restore(Db: TPwDatabase; From, Other: TObjectList<TUndoSnapshot>;
  var RecycleBin: TGUID);
var
  S: TUndoSnapshot;
begin
  S := From.Last;
  Other.Add(Capture(Db, S.Caption, RecycleBin, FCurrent));
  S.RestoreTo(Db);
  RecycleBin := S.RecycleBin;
  FCurrent := S.Serial;
  From.Delete(From.Count - 1);
end;

function TUndoManager.Undo(Db: TPwDatabase; var RecycleBin: TGUID): Boolean;
begin
  Result := FUndo.Count > 0;
  if Result then Restore(Db, FUndo, FRedo, RecycleBin);
end;

function TUndoManager.Redo(Db: TPwDatabase; var RecycleBin: TGUID): Boolean;
begin
  Result := FRedo.Count > 0;
  if Result then Restore(Db, FRedo, FUndo, RecycleBin);
end;

function TUndoManager.CanUndo: Boolean;
begin
  Result := FUndo.Count > 0;
end;

function TUndoManager.CanRedo: Boolean;
begin
  Result := FRedo.Count > 0;
end;

function TUndoManager.UndoCaption: string;
begin
  if FUndo.Count > 0 then Result := FUndo.Last.Caption else Result := '';
end;

function TUndoManager.RedoCaption: string;
begin
  if FRedo.Count > 0 then Result := FRedo.Last.Caption else Result := '';
end;

procedure TUndoManager.MarkSaved;
begin
  FSaved := FCurrent;
end;

function TUndoManager.IsAtSavePoint: Boolean;
begin
  Result := FCurrent = FSaved;
end;

end.

program RecycleBinTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections, System.Classes, Winapi.ActiveX,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Keys in '..\KeePassLib\KeePassLib.Keys.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  System.Security.Cryptography in '..\KeePassLib\System.Security.Cryptography.pas',
  KeePassLib.BCrypt in '..\KeePassLib\KeePassLib.BCrypt.pas',
  KeePassLib.History in '..\KeePassLib\KeePassLib.History.pas',
  KeePassLib.Undo in '..\KeePassLib\KeePassLib.Undo.pas',
  KeePassLib in '..\KeePassLib\KeePassLib.pas';

var
  Fails: Integer;

procedure Check(Cond: Boolean; const Msg: string);
begin
  if not Cond then
  begin
    Inc(Fails);
    Writeln('FAIL: ', Msg);
  end;
end;

var
  K: TKdbxFile;
  U: TUndoManager;
  Root, Bin, G, Sub: TPwGroup;
  E: TPwEntry;
  BinId: TGUID;
  Before, N: Integer;
begin
  CoInitialize(nil);
  K := TKdbxFile.Create;
  U := TUndoManager.Create(10);
  try
    K.NewDatabase('Test');
    Root := K.Database.RootGroup;

    Check(K.GetRecycleBin(False) = nil, 'no bin initially');
    Check(K.EmptyRecycleBin = 0, 'empty without bin is a no-op');
    Check(K.GetRecycleBin(False) = nil, 'empty does not create the bin');

    Bin := K.GetRecycleBin(True);
    Check((Bin <> nil) and (K.GetRecycleBin(False) = Bin), 'bin created and registered');
    Check(not IsEqualGUID(K.RecycleBinUUID, TGUID.Empty), 'bin UUID stored');
    Check(K.GetRecycleBin(True) = Bin, 'creating twice returns the same bin');

    G := Root.AddNewGroup('Work');
    E := G.AddNewEntry;
    E.Title := 'A';
    E := Root.AddNewEntry;
    E.Title := 'B';
    K.DeleteEntry(E);
    Sub := G;
    K.DeleteGroup(Sub);
    Check((Bin.Entries.Count = 1) and (Bin.Groups.Count = 1), 'deleted items are in the bin');
    Check(K.Database.DeletedObjects.Count = 0, 'moving to the bin records nothing');

    BinId := K.RecycleBinUUID;
    U.Push(K.Database, 'Empty recycle bin', BinId);
    N := K.EmptyRecycleBin;
    Bin := K.GetRecycleBin(False);
    Check(N = 3, 'three objects deleted (entry, group, its entry)');
    Check((Bin <> nil) and (Bin.Entries.Count = 0) and (Bin.Groups.Count = 0), 'bin is empty but kept');
    Check(K.Database.DeletedObjects.Count = 3, 'deleted objects recorded');
    Check(K.EmptyRecycleBin = 0, 'second empty is a no-op');

    Before := K.Database.DeletedObjects.Count;
    BinId := K.RecycleBinUUID;
    Check(U.Undo(K.Database, BinId), 'undo ok');
    K.RecycleBinUUID := BinId;
    Bin := K.GetRecycleBin(False);
    Check((Bin <> nil) and (Bin.Entries.Count = 1) and (Bin.Groups.Count = 1), 'undo restores bin content');
    Check(K.Database.DeletedObjects.Count = 0, 'undo drops deleted object records (was ' +
      IntToStr(Before) + ')');
  finally
    U.Free;
    K.Free;
  end;
  if Fails = 0 then Writeln('RecycleBinTest: OK') else Writeln('RecycleBinTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

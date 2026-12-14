program FileGuardTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.IOUtils, System.Classes,
  KeePassLib.FileGuard in '..\KeePassLib\KeePassLib.FileGuard.pas';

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
  Dir, F: string;
  St: TFileStamp;
begin
  Fails := 0;
  Dir := TPath.Combine(TPath.GetTempPath, 'kp4d_guard_test');
  ForceDirectories(Dir);
  F := TPath.Combine(Dir, 'db.kdbx');
  try
    if TFile.Exists(F) then TFile.Delete(F);
    St := CaptureStamp(F);
    Check(not St.Exists, 'missing file has no stamp');
    Check(not FileChangedSince(St, F), 'no stamp: never reported as changed');

    TFile.WriteAllText(F, 'version one');
    St := CaptureStamp(F);
    Check(St.Exists and (St.Size = 11) and (St.Hash <> ''), 'stamp captured');
    Check(not FileChangedSince(St, F), 'unchanged file');

    TFile.SetLastWriteTimeUtc(F, Now - 1);
    Check(not FileChangedSince(St, F), 'touched but identical content is not a change');

    TFile.WriteAllText(F, 'version two');
    Check(FileChangedSince(St, F), 'same size, different content detected');

    St := CaptureStamp(F);
    TFile.WriteAllText(F, 'version three!');
    Check(FileChangedSince(St, F), 'different size detected');

    St := CaptureStamp(F);
    TFile.Delete(F);
    Check(not FileChangedSince(St, F), 'deleted file is not reported');
    Check(not CreateFileBackup(F), 'no backup of missing file');

    TFile.WriteAllText(F, 'first');
    Check(CreateFileBackup(F) and (TFile.ReadAllText(BackupFileName(F)) = 'first'), 'backup created');
    TFile.WriteAllText(F, 'second');
    Check(CreateFileBackup(F) and (TFile.ReadAllText(BackupFileName(F)) = 'second'), 'backup replaced');
    Check(BackupFileName(F) = F + '.bak', 'backup name');
  finally
    TDirectory.Delete(Dir, True);
  end;
  if Fails = 0 then Writeln('FileGuardTest: OK') else Writeln('FileGuardTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

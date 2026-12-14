program SettingsTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.IOUtils,
  KeePassSettings in '..\KeePassSettings.pas';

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
  S, L: TAppSettings;
  F: string;
begin
  Fails := 0;
  F := TPath.Combine(TPath.GetTempPath, 'kp4d_settings_test.ini');
  if TFile.Exists(F) then TFile.Delete(F);

  L.LoadFromFile(F);
  Check(L.AutoLockMinutes = 0, 'default lock off');
  Check((L.LockOnSystemIdleSeconds = 0) and not L.ExitInsteadOfLock, 'default idle/exit off');
  Check(L.LockOnSessionLock, 'default session lock on');
  Check(L.ClipboardClearSeconds = 15, 'default clipboard');

  S := TAppSettings.Default;
  S.AutoLockMinutes := 7;
  S.LockOnMinimize := True;
  S.LockOnSessionLock := False;
  S.ClipboardClearSeconds := 0;
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check((L.AutoLockMinutes = 7) and L.LockOnMinimize and not L.LockOnSessionLock and
    (L.ClipboardClearSeconds = 0), 'roundtrip');

  S.AutoLockMinutes := -5;
  S.ClipboardClearSeconds := 999999;
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check(L.AutoLockMinutes = 0, 'clamp min');
  Check(L.ClipboardClearSeconds = MaxClipboardSeconds, 'clamp max');
  S := TAppSettings.Default;
  S.LockOnSystemIdleSeconds := 90;
  S.ExitInsteadOfLock := True;
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check((L.LockOnSystemIdleSeconds = 90) and L.ExitInsteadOfLock, 'idle/exit roundtrip');
  S.LockOnSystemIdleSeconds := MaxSystemIdleSeconds + 5;
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check(L.LockOnSystemIdleSeconds = MaxSystemIdleSeconds, 'idle clamp max');

  S := TAppSettings.Default;
  S.AddRecentFile('C:\a.kdbx');
  S.AddRecentFile('C:\b.kdbx');
  S.AddRecentFile('c:\A.kdbx');
  Check((Length(S.RecentFiles) = 2) and (S.RecentFiles[0] = 'c:\A.kdbx') and (S.RecentFiles[1] = 'C:\b.kdbx'),
    'recent files: most recent first, case-insensitive dedupe');
  Check(S.LastDatabase = 'c:\A.kdbx', 'last database remembered');
  S.MaxRecentFiles := 3;
  S.AddRecentFile('C:\c.kdbx');
  S.AddRecentFile('C:\d.kdbx');
  Check((Length(S.RecentFiles) = 3) and (S.RecentFiles[0] = 'C:\d.kdbx') and (S.RecentFiles[2] = 'c:\A.kdbx'),
    'recent files capped');
  S.OpenLastOnStart := True;
  S.BackupOnSave := True;
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check((Length(L.RecentFiles) = 3) and (L.RecentFiles[0] = 'C:\d.kdbx') and (L.LastDatabase = 'C:\d.kdbx') and
    L.OpenLastOnStart and L.BackupOnSave and L.RememberLastDatabase and (L.MaxRecentFiles = 3), 'recent roundtrip');
  S.RemoveRecentFile('c:\D.kdbx');
  Check((Length(S.RecentFiles) = 2) and (S.RecentFiles[0] = 'C:\c.kdbx'), 'remove recent file');
  S.MaxRecentFiles := 0;
  S.Normalize;
  Check(Length(S.RecentFiles) = 0, 'recent list disabled');
  S.AddRecentFile('C:\e.kdbx');
  Check(Length(S.RecentFiles) = 0, 'nothing recorded when disabled');
  Check(S.WatchExternalChanges, 'watch external changes on by default');
  S.WatchExternalChanges := False;
  S.RememberLastDatabase := False;
  S.LastDatabase := 'C:\x.kdbx';
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check(L.LastDatabase = '', 'last database not persisted when disabled');
  Check(not L.WatchExternalChanges, 'watch option roundtrip');
  S.EntryColumns := 'Title:1:160,Uuid:1:220|Modified:D';
  S.SaveToFile(F);
  L.LoadFromFile(F);
  Check(L.EntryColumns = S.EntryColumns, 'entry columns roundtrip');

  TFile.Delete(F);
  if Fails = 0 then Writeln('SettingsTest: OK') else Writeln('SettingsTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

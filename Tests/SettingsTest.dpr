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

  TFile.Delete(F);
  if Fails = 0 then Writeln('SettingsTest: OK') else Writeln('SettingsTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

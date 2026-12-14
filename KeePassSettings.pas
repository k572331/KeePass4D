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

unit KeePassSettings;

{ Persistent application options (INI file). }

interface

type
  TAppSettings = record
    AutoLockMinutes: Integer;      // 0 = no lock on inactivity
    LockOnMinimize: Boolean;
    LockOnSessionLock: Boolean;
    ClipboardClearSeconds: Integer; // 0 = never clear
    class function Default: TAppSettings; static;
    procedure Normalize;
    procedure LoadFromFile(const FileName: string);
    procedure SaveToFile(const FileName: string);
  end;

const
  MaxAutoLockMinutes = 1440;
  MaxClipboardSeconds = 3600;

{ KeePass4D.ini next to the EXE if present (portable), else %APPDATA%\KeePass4D. }
function SettingsFileName: string;

implementation

uses
  System.SysUtils, System.IniFiles, System.IOUtils, System.Math;

const
  SecSecurity = 'Security';

class function TAppSettings.Default: TAppSettings;
begin
  Result.AutoLockMinutes := 0;
  Result.LockOnMinimize := False;
  Result.LockOnSessionLock := True;
  Result.ClipboardClearSeconds := 15;
end;

procedure TAppSettings.Normalize;
begin
  AutoLockMinutes := EnsureRange(AutoLockMinutes, 0, MaxAutoLockMinutes);
  ClipboardClearSeconds := EnsureRange(ClipboardClearSeconds, 0, MaxClipboardSeconds);
end;

procedure TAppSettings.LoadFromFile(const FileName: string);
var
  Ini: TIniFile;
begin
  Self := Default;
  if not TFile.Exists(FileName) then Exit;
  Ini := TIniFile.Create(FileName);
  try
    AutoLockMinutes := Ini.ReadInteger(SecSecurity, 'AutoLockMinutes', AutoLockMinutes);
    LockOnMinimize := Ini.ReadBool(SecSecurity, 'LockOnMinimize', LockOnMinimize);
    LockOnSessionLock := Ini.ReadBool(SecSecurity, 'LockOnSessionLock', LockOnSessionLock);
    ClipboardClearSeconds := Ini.ReadInteger(SecSecurity, 'ClipboardClearSeconds', ClipboardClearSeconds);
  finally
    Ini.Free;
  end;
  Normalize;
end;

procedure TAppSettings.SaveToFile(const FileName: string);
var
  Ini: TIniFile;
begin
  Normalize;
  ForceDirectories(ExtractFilePath(FileName));
  Ini := TIniFile.Create(FileName);
  try
    Ini.WriteInteger(SecSecurity, 'AutoLockMinutes', AutoLockMinutes);
    Ini.WriteBool(SecSecurity, 'LockOnMinimize', LockOnMinimize);
    Ini.WriteBool(SecSecurity, 'LockOnSessionLock', LockOnSessionLock);
    Ini.WriteInteger(SecSecurity, 'ClipboardClearSeconds', ClipboardClearSeconds);
  finally
    Ini.Free;
  end;
end;

function SettingsFileName: string;
begin
  Result := TPath.Combine(ExtractFilePath(ParamStr(0)), 'KeePass4D.ini');
  if TFile.Exists(Result) then Exit;
  Result := TPath.Combine(TPath.Combine(GetEnvironmentVariable('APPDATA'), 'KeePass4D'), 'KeePass4D.ini');
end;

end.

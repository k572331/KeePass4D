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
    LockOnSystemIdleSeconds: Integer; // 0 = no lock on global (system-wide) input idle
    ExitInsteadOfLock: Boolean;    // automatic locking closes the program instead
    ClipboardClearSeconds: Integer; // 0 = never clear
    RecentFiles: TArray<string>;   // most recent first
    MaxRecentFiles: Integer;       // 0 = recent files list disabled
    RememberLastDatabase: Boolean; // remember the last database (pre-fills the Open dialog)
    OpenLastOnStart: Boolean;      // offer to open the last database at startup
    BackupOnSave: Boolean;         // keep the previous file as .bak when saving
    WatchExternalChanges: Boolean; // detect changes of the open file by other programs
    LastDatabase: string;
    EntryColumns: string;          // entry list columns/sort (see KeePassLib.EntryList); '' = defaults
    procedure AddRecentFile(const FileName: string);
    procedure RemoveRecentFile(const FileName: string);
    class function Default: TAppSettings; static;
    procedure Normalize;
    procedure LoadFromFile(const FileName: string);
    procedure SaveToFile(const FileName: string);
  end;

const
  MaxAutoLockMinutes = 1440;
  MaxClipboardSeconds = 3600;
  MaxSystemIdleSeconds = 86400;
  MaxRecentFilesLimit = 30;

{ KeePass4D.ini next to the EXE if present (portable), else %APPDATA%\KeePass4D. }
function SettingsFileName: string;

implementation

uses
  System.SysUtils, System.IniFiles, System.IOUtils, System.Math, System.StrUtils;

const
  SecSecurity = 'Security';
  SecFiles = 'Files';
  SecEntryList = 'EntryList';

class function TAppSettings.Default: TAppSettings;
begin
  Result.AutoLockMinutes := 0;
  Result.LockOnMinimize := False;
  Result.LockOnSessionLock := True;
  Result.LockOnSystemIdleSeconds := 0;
  Result.ExitInsteadOfLock := False;
  Result.ClipboardClearSeconds := 15;
  Result.RecentFiles := nil;
  Result.MaxRecentFiles := 10;
  Result.RememberLastDatabase := True;
  Result.OpenLastOnStart := False;
  Result.BackupOnSave := False;
  Result.WatchExternalChanges := True;
  Result.LastDatabase := '';
  Result.EntryColumns := '';
end;

procedure TAppSettings.Normalize;
begin
  AutoLockMinutes := EnsureRange(AutoLockMinutes, 0, MaxAutoLockMinutes);
  LockOnSystemIdleSeconds := EnsureRange(LockOnSystemIdleSeconds, 0, MaxSystemIdleSeconds);
  ClipboardClearSeconds := EnsureRange(ClipboardClearSeconds, 0, MaxClipboardSeconds);
  MaxRecentFiles := EnsureRange(MaxRecentFiles, 0, MaxRecentFilesLimit);
  if Length(RecentFiles) > MaxRecentFiles then
    SetLength(RecentFiles, MaxRecentFiles);
end;

procedure TAppSettings.RemoveRecentFile(const FileName: string);
var
  I, J: Integer;
begin
  J := 0;
  for I := 0 to High(RecentFiles) do
    if not SameText(RecentFiles[I], FileName) then
    begin
      RecentFiles[J] := RecentFiles[I];
      Inc(J);
    end;
  SetLength(RecentFiles, J);
end;

procedure TAppSettings.AddRecentFile(const FileName: string);
begin
  if FileName = '' then Exit;
  if RememberLastDatabase then LastDatabase := FileName;
  if MaxRecentFiles <= 0 then Exit;
  RemoveRecentFile(FileName);
  Insert(FileName, RecentFiles, 0);
  if Length(RecentFiles) > MaxRecentFiles then
    SetLength(RecentFiles, MaxRecentFiles);
end;

procedure TAppSettings.LoadFromFile(const FileName: string);
var
  Ini: TIniFile;
  I, N: Integer;
  S: string;
begin
  Self := Default;
  if not TFile.Exists(FileName) then Exit;
  Ini := TIniFile.Create(FileName);
  try
    AutoLockMinutes := Ini.ReadInteger(SecSecurity, 'AutoLockMinutes', AutoLockMinutes);
    LockOnMinimize := Ini.ReadBool(SecSecurity, 'LockOnMinimize', LockOnMinimize);
    LockOnSessionLock := Ini.ReadBool(SecSecurity, 'LockOnSessionLock', LockOnSessionLock);
    LockOnSystemIdleSeconds := Ini.ReadInteger(SecSecurity, 'LockOnSystemIdleSeconds', LockOnSystemIdleSeconds);
    ExitInsteadOfLock := Ini.ReadBool(SecSecurity, 'ExitInsteadOfLock', ExitInsteadOfLock);
    ClipboardClearSeconds := Ini.ReadInteger(SecSecurity, 'ClipboardClearSeconds', ClipboardClearSeconds);
    MaxRecentFiles := Ini.ReadInteger(SecFiles, 'MaxRecentFiles', MaxRecentFiles);
    RememberLastDatabase := Ini.ReadBool(SecFiles, 'RememberLastDatabase', RememberLastDatabase);
    OpenLastOnStart := Ini.ReadBool(SecFiles, 'OpenLastOnStart', OpenLastOnStart);
    BackupOnSave := Ini.ReadBool(SecFiles, 'BackupOnSave', BackupOnSave);
    WatchExternalChanges := Ini.ReadBool(SecFiles, 'WatchExternalChanges', WatchExternalChanges);
    LastDatabase := Ini.ReadString(SecFiles, 'LastDatabase', '');
    N := 0;
    for I := 0 to MaxRecentFilesLimit - 1 do
    begin
      S := Ini.ReadString(SecFiles, 'Recent' + IntToStr(I), '');
      if (S <> '') and (N < MaxRecentFilesLimit) then
      begin
        SetLength(RecentFiles, N + 1);
        RecentFiles[N] := S;
        Inc(N);
      end;
    end;
    EntryColumns := Ini.ReadString(SecEntryList, 'Columns', EntryColumns);
  finally
    Ini.Free;
  end;
  Normalize;
end;

procedure TAppSettings.SaveToFile(const FileName: string);
var
  Ini: TIniFile;
  I: Integer;
begin
  Normalize;
  ForceDirectories(ExtractFilePath(FileName));
  Ini := TIniFile.Create(FileName);
  try
    Ini.WriteInteger(SecSecurity, 'AutoLockMinutes', AutoLockMinutes);
    Ini.WriteBool(SecSecurity, 'LockOnMinimize', LockOnMinimize);
    Ini.WriteBool(SecSecurity, 'LockOnSessionLock', LockOnSessionLock);
    Ini.WriteInteger(SecSecurity, 'LockOnSystemIdleSeconds', LockOnSystemIdleSeconds);
    Ini.WriteBool(SecSecurity, 'ExitInsteadOfLock', ExitInsteadOfLock);
    Ini.WriteInteger(SecSecurity, 'ClipboardClearSeconds', ClipboardClearSeconds);
    Ini.WriteInteger(SecFiles, 'MaxRecentFiles', MaxRecentFiles);
    Ini.WriteBool(SecFiles, 'RememberLastDatabase', RememberLastDatabase);
    Ini.WriteBool(SecFiles, 'OpenLastOnStart', OpenLastOnStart);
    Ini.WriteBool(SecFiles, 'BackupOnSave', BackupOnSave);
    Ini.WriteBool(SecFiles, 'WatchExternalChanges', WatchExternalChanges);
    Ini.WriteString(SecFiles, 'LastDatabase', IfThen(RememberLastDatabase, LastDatabase, ''));
    for I := 0 to MaxRecentFilesLimit - 1 do
      if I < Length(RecentFiles) then
        Ini.WriteString(SecFiles, 'Recent' + IntToStr(I), RecentFiles[I])
      else
        Ini.DeleteKey(SecFiles, 'Recent' + IntToStr(I));
    Ini.WriteString(SecEntryList, 'Columns', EntryColumns);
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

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

unit KeePassLib.FileGuard;

{ Detects changes made to a database file by other programs between loading and
  saving, and keeps a backup of the previous file. }

interface

type
  TFileStamp = record
    Exists: Boolean;
    Size: Int64;
    ModTime: TDateTime;
    Hash: string; // SHA-256 of the content, hex
  end;

{ Records size, modification time and content hash of the file. }
function CaptureStamp(const FileName: string): TFileStamp;

{ True if the file content was changed (or replaced) since the stamp was taken.
  A touched file with identical content is not reported. A file that has since
  been deleted is not reported either (saving simply recreates it). }
function FileChangedSince(const Stamp: TFileStamp; const FileName: string): Boolean;

function BackupFileName(const FileName: string): string;

{ Copies the file to <FileName>.bak, replacing an older backup. Returns False
  if the file does not exist or could not be copied. }
function CreateFileBackup(const FileName: string): Boolean;

implementation

uses
  System.SysUtils, System.IOUtils, System.Hash;

function CaptureStamp(const FileName: string): TFileStamp;
begin
  Result := Default(TFileStamp);
  if (FileName = '') or not TFile.Exists(FileName) then Exit;
  try
    Result.Size := TFile.GetSize(FileName);
    Result.ModTime := TFile.GetLastWriteTimeUtc(FileName);
    Result.Hash := THashSHA2.GetHashStringFromFile(FileName);
    Result.Exists := True;
  except
    Result := Default(TFileStamp);
  end;
end;

function FileChangedSince(const Stamp: TFileStamp; const FileName: string): Boolean;
var
  Cur: TFileStamp;
begin
  Result := False;
  if not Stamp.Exists then Exit;
  Cur := CaptureStamp(FileName);
  if not Cur.Exists then Exit;
  Result := (Cur.Size <> Stamp.Size) or (Cur.Hash <> Stamp.Hash);
end;

function BackupFileName(const FileName: string): string;
begin
  Result := FileName + '.bak';
end;

function CreateFileBackup(const FileName: string): Boolean;
begin
  Result := False;
  if not TFile.Exists(FileName) then Exit;
  try
    TFile.Copy(FileName, BackupFileName(FileName), True);
    Result := True;
  except
    Result := False;
  end;
end;

end.

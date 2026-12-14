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

/// Composite key handling (counterpart of KcpPassword, KcpKeyFile, CompositeKey).
unit KeePassLib.Keys;

interface

uses
  System.SysUtils, System.Classes;

type
  EKeyFileError = class(Exception);
  /// Windows user account key (DPAPI) is missing, unreadable or belongs to another account.
  EUserAccountKeyError = class(EKeyFileError);

var
  /// Test hook: when not empty, used instead of %APPDATA%\KeePass\ProtectedUserKey.bin.
  UserAccountKeyFileOverride: string = '';

/// DPAPI (CurrentUser) with an optional entropy; raise EUserAccountKeyError on failure.
function DpapiProtect(const Data, Entropy: TBytes): TBytes;
function DpapiUnprotect(const Data, Entropy: TBytes): TBytes;
function UserAccountKeyFilePath: string;
/// True if the protected user key file exists.
function UserAccountKeyExists: Boolean;
/// The 64 byte user account key (raw, like KcpUserAccount.KeyData). The key is created
/// only when ACreate is True and no key file exists; otherwise a missing file or a
/// file of another Windows account raises EUserAccountKeyError.
function LoadUserAccountKey(ACreate: Boolean): TBytes;
/// Creates the user account key if missing and verifies that it can be used.
procedure EnsureUserAccountKey;

/// Key of a key file (XML v1/v2 with hash verification, 32 byte raw,
/// 64 character hex, otherwise SHA-256 of the file content).
function LoadKeyFileBytes(const Data: TBytes): TBytes;
function LoadKeyFile(const FileName: string): TBytes;

/// Content of a new KeePass 2.x XML key file (version 2.0, hex key with hash).
/// The key is 32 CSPRNG bytes; optional user entropy is mixed in like
/// KcpKeyFile.Create (SHA-256(entropy + random)).
function CreateKeyFileBytes(const AdditionalEntropy: TBytes): TBytes;
/// Writes a new key file; raises EKeyFileError if the file already exists.
procedure CreateKeyFile(const FileName: string; const AdditionalEntropy: TBytes);

/// True if both credential sets (password and/or key file path) yield the same
/// composite key (constant-time compare, no key derivation). Key file errors
/// count as a mismatch.
function CredentialsMatch(const Pw1, Kf1, Pw2, Kf2: string;
  UserAccount1: Boolean = False; UserAccount2: Boolean = False): Boolean;

/// Rough password strength in bits (character pool size * length).
function PasswordQualityBits(const Password: string): Double;

/// SHA-256 of the concatenated component hashes. Password hash is
/// SHA-256(UTF-8 password), key file component is the key file key, the user
/// account component is the raw 64 byte key. Order: password, key file, account.
function BuildCompositeKey(const Password: string; HasPassword: Boolean;
  const KeyFileData: TBytes; HasKeyFile: Boolean;
  const UserAccountData: TBytes = nil; HasUserAccount: Boolean = False): TBytes;

implementation

uses
  Winapi.Windows, System.StrUtils, Xml.XmlDoc, Xml.XmlIntf, System.Math, System.IOUtils,
  KeePassLib.Crypto, KeePassLib.Model, KeePassLib.Wincrypt;

const
  // Domain separation tag of KcpUserAccount (used as DPAPI entropy)
  UserKeyDomainTag: array[0..15] of Byte = (
    $DE, $13, $5B, $5F, $18, $A3, $46, $70,
    $B2, $57, $24, $29, $69, $88, $98, $E6);

procedure EnsureUserAccountKey;
var
  K: TBytes;
begin
  K := LoadUserAccountKey(True);
  WipeBytes(K);
end;

function DpapiCall(const Data, Entropy: TBytes; Protect: Boolean): TBytes;
var
  InBlob, OutBlob, EntBlob: TDataBlob;
  PEnt: PDataBlob;
  Ok: Boolean;
  Err: DWORD;
begin
  if Length(Data) = 0 then
    raise EUserAccountKeyError.Create('No data for the Windows user account key.');
  InBlob.cbData := Length(Data);
  InBlob.pbData := @Data[0];
  PEnt := nil;
  if Length(Entropy) > 0 then
  begin
    EntBlob.cbData := Length(Entropy);
    EntBlob.pbData := @Entropy[0];
    PEnt := @EntBlob;
  end;
  OutBlob.cbData := 0;
  OutBlob.pbData := nil;
  if Protect then
    Ok := CryptProtectData(@InBlob, nil, PEnt, nil, nil, CRYPTPROTECT_UI_FORBIDDEN, @OutBlob)
  else
    Ok := CryptUnprotectData(@InBlob, nil, PEnt, nil, nil, CRYPTPROTECT_UI_FORBIDDEN, @OutBlob);
  if not Ok then
  begin
    Err := GetLastError;
    raise EUserAccountKeyError.CreateFmt(
      'The Windows user account key could not be %s (error %d: %s).',
      [IfThen(Protect, 'protected', 'unprotected; it was probably created by another ' +
        'Windows user account or on another computer'), Err, SysErrorMessage(Err)]);
  end;
  try
    SetLength(Result, OutBlob.cbData);
    if OutBlob.cbData > 0 then
      Move(OutBlob.pbData^, Result[0], OutBlob.cbData);
  finally
    if Protect = False then
      FillChar(OutBlob.pbData^, OutBlob.cbData, 0);
    LocalFree(HLOCAL(OutBlob.pbData));
  end;
end;

function DpapiProtect(const Data, Entropy: TBytes): TBytes;
begin
  Result := DpapiCall(Data, Entropy, True);
end;

function DpapiUnprotect(const Data, Entropy: TBytes): TBytes;
begin
  Result := DpapiCall(Data, Entropy, False);
end;

function UserAccountKeyFilePath: string;
begin
  if UserAccountKeyFileOverride <> '' then Exit(UserAccountKeyFileOverride);
  Result := TPath.Combine(TPath.Combine(GetEnvironmentVariable('APPDATA'), 'KeePass'),
    'ProtectedUserKey.bin');
end;

function UserAccountKeyExists: Boolean;
begin
  Result := TFile.Exists(UserAccountKeyFilePath);
end;

function DomainTag: TBytes;
begin
  SetLength(Result, Length(UserKeyDomainTag));
  Move(UserKeyDomainTag[0], Result[0], Length(UserKeyDomainTag));
end;

function LoadUserAccountKey(ACreate: Boolean): TBytes;
var
  Path: string;
  Prot, Rnd: TBytes;
begin
  Path := UserAccountKeyFilePath;
  if TFile.Exists(Path) then
  begin
    try
      Prot := TFile.ReadAllBytes(Path);
    except
      on E: Exception do
        raise EUserAccountKeyError.CreateFmt('The Windows user account key file cannot be read (%s): %s',
          [Path, E.Message]);
    end;
    if Length(Prot) > 0 then
    begin
      try
        Result := DpapiUnprotect(Prot, DomainTag);
      except
        on E: EUserAccountKeyError do
          raise EUserAccountKeyError.Create(E.Message + ' File: ' + Path);
      end;
      Exit;
    end;
  end;
  if not ACreate then
    raise EUserAccountKeyError.CreateFmt(
      'The Windows user account key file does not exist (%s). The database was probably ' +
      'created under another Windows user account or on another computer.', [Path]);
  Rnd := RandomBytes(64);
  try
    Prot := DpapiProtect(Rnd, DomainTag);
    try
      TDirectory.CreateDirectory(ExtractFilePath(Path));
      TFile.WriteAllBytes(Path, Prot);
    except
      on E: Exception do
        raise EUserAccountKeyError.CreateFmt('The Windows user account key file cannot be written (%s): %s',
          [Path, E.Message]);
    end;
    Result := LoadUserAccountKey(False);
    if not BytesEqual(Result, Rnd) then
      raise EUserAccountKeyError.Create('The Windows user account key could not be verified after creation.');
  finally
    WipeBytes(Rnd);
  end;
end;

function HexToBytes(const S: string; out B: TBytes): Boolean;
var
  I, V: Integer;
begin
  Result := False;
  if Odd(Length(S)) then Exit;
  SetLength(B, Length(S) div 2);
  for I := 0 to High(B) do
  begin
    V := StrToIntDef('$' + Copy(S, I * 2 + 1, 2), -1);
    if (V < 0) or not CharInSet(S[I * 2 + 1], ['0'..'9', 'a'..'f', 'A'..'F'])
       or not CharInSet(S[I * 2 + 2], ['0'..'9', 'a'..'f', 'A'..'F']) then
      Exit;
    B[I] := V;
  end;
  Result := True;
end;

function RemoveWhiteSpace(const S: string): string;
var
  C: Char;
begin
  Result := '';
  for C in S do
    if not CharInSet(C, [' ', #9, #10, #13]) then
      Result := Result + C;
end;

function ChildNode(Node: IXMLNode; const Name: string): IXMLNode;
var
  I: Integer;
begin
  Result := nil;
  if Node = nil then Exit;
  for I := 0 to Node.ChildNodes.Count - 1 do
    if Node.ChildNodes[I].NodeName = Name then
      Exit(Node.ChildNodes[I]);
end;

// Returns False when the data is not a (syntactically valid) XML key file;
// raises EKeyFileError when it is one but the key is invalid.
function TryLoadXmlKey(const Data: TBytes; out Key: TBytes): Boolean;
var
  Stream: TBytesStream;
  Doc: IXMLDocument;
  Root, Meta, KeyNode, DataNode: IXMLNode;
  Ver, KeyText, HashText: string;
  Major: Integer;
  HashBytes, Cmp: TBytes;
  P: Integer;
begin
  Result := False;
  Stream := TBytesStream.Create(Data);
  try
    try
      Doc := TXMLDocument.Create(nil);
      Doc.LoadFromStream(Stream);
      Root := Doc.DocumentElement;
    except
      Exit;
    end;
  finally
    Stream.Free;
  end;
  if (Root = nil) or (Root.NodeName <> 'KeyFile') then Exit;
  Meta := ChildNode(Root, 'Meta');
  KeyNode := ChildNode(Root, 'Key');
  DataNode := ChildNode(KeyNode, 'Data');
  if DataNode = nil then Exit;
  Result := True;

  Ver := '';
  if ChildNode(Meta, 'Version') <> nil then
    Ver := Trim(ChildNode(Meta, 'Version').Text);
  P := Pos('.', Ver);
  if P > 0 then Major := StrToIntDef(Copy(Ver, 1, P - 1), 0)
  else Major := StrToIntDef(Ver, 0);

  KeyText := RemoveWhiteSpace(DataNode.Text);
  if KeyText = '' then
    raise EKeyFileError.Create('Key file is corrupted.');
  case Major of
    1: Key := DecodeBase64(KeyText);
    2: if not HexToBytes(KeyText, Key) then
         raise EKeyFileError.Create('Key file is corrupted.');
  else
    raise EKeyFileError.Create('Key file version is not supported.');
  end;
  if Length(Key) = 0 then
    raise EKeyFileError.Create('Key file is corrupted.');

  if DataNode.HasAttribute('Hash') then
  begin
    HashText := RemoveWhiteSpace(DataNode.Attributes['Hash']);
    if HashText <> '' then
    begin
      if not HexToBytes(HashText, HashBytes) then
        raise EKeyFileError.Create('Key file is corrupted.');
      Cmp := Copy(SHA256(Key), 0, 4);
      if not BytesEqual(HashBytes, Cmp) then
        raise EKeyFileError.Create('The key file hash does not match (file is corrupted).');
    end;
  end;
end;

function LoadKeyFileBytes(const Data: TBytes): TBytes;
var
  Hex: TBytes;
  Text: string;
begin
  if TryLoadXmlKey(Data, Result) then Exit;
  if Length(Data) = 32 then Exit(Copy(Data));
  if Length(Data) = 64 then
  begin
    Text := TEncoding.UTF8.GetString(Data);
    if (Length(Text) = 64) and HexToBytes(Text, Hex) then Exit(Hex);
  end;
  Result := SHA256(Data);
end;

function LoadKeyFile(const FileName: string): TBytes;
var
  F: TFileStream;
  Data: TBytes;
begin
  F := TFileStream.Create(FileName, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Data, F.Size);
    if F.Size > 0 then F.ReadBuffer(Data[0], F.Size);
  finally
    F.Free;
  end;
  try
    Result := LoadKeyFileBytes(Data);
  finally
    WipeBytes(Data);
  end;
end;

function BytesToHex(const B: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(B) do
    Result := Result + IntToHex(B[I], 2);
end;

function CreateKeyFileBytes(const AdditionalEntropy: TBytes): TBytes;
var
  Random32, Key, Cmp, Hash: TBytes;
  Hex, Body, Xml: string;
  I: Integer;
begin
  Random32 := RandomBytes(32);
  if Length(Random32) <> 32 then
    raise EKeyFileError.Create('Random number generator failed.');
  if Length(AdditionalEntropy) = 0 then
    Key := Copy(Random32)
  else
  begin
    Cmp := ConcatBytes(AdditionalEntropy, Random32);
    Key := SHA256(Cmp);
    WipeBytes(Cmp);
  end;
  Hash := Copy(SHA256(Key), 0, 4);
  Hex := BytesToHex(Key);
  Body := '';
  for I := 0 to Length(Hex) - 1 do
  begin
    if (I and $1F) = 0 then
      Body := Body + #13#10#9#9#9
    else if (I and $07) = 0 then
      Body := Body + ' ';
    Body := Body + Hex[I + 1];
  end;
  Body := Body + #13#10#9#9;
  Xml := '<?xml version="1.0" encoding="utf-8"?>'#13#10 +
    '<KeyFile>'#13#10#9'<Meta>'#13#10#9#9'<Version>2.0</Version>'#13#10#9'</Meta>'#13#10 +
    #9'<Key>'#13#10#9#9'<Data Hash="' + BytesToHex(Hash) + '">' + Body + '</Data>'#13#10 +
    #9'</Key>'#13#10'</KeyFile>'#13#10;
  Result := TEncoding.UTF8.GetBytes(Xml);
  WipeBytes(Key);
  WipeBytes(Random32);
end;

procedure CreateKeyFile(const FileName: string; const AdditionalEntropy: TBytes);
var
  Data: TBytes;
  F: TFileStream;
begin
  Data := CreateKeyFileBytes(AdditionalEntropy);
  try
    // fmCreate would truncate; refuse existing files instead
    if FileExists(FileName) then
      raise EKeyFileError.Create('The key file already exists and is not overwritten.');
    F := TFileStream.Create(FileName, fmCreate or fmShareExclusive);
    try
      F.WriteBuffer(Data[0], Length(Data));
    finally
      F.Free;
    end;
  finally
    WipeBytes(Data);
  end;
end;

function PasswordQualityBits(const Password: string): Double;
var
  C: Char;
  Lower, Upper, Digit, Special, Other: Boolean;
  Pool: Integer;
begin
  if Password = '' then Exit(0);
  Lower := False; Upper := False; Digit := False; Special := False; Other := False;
  for C in Password do
    if CharInSet(C, ['a'..'z']) then Lower := True
    else if CharInSet(C, ['A'..'Z']) then Upper := True
    else if CharInSet(C, ['0'..'9']) then Digit := True
    else if Ord(C) < 128 then Special := True
    else Other := True;
  Pool := 0;
  if Lower then Inc(Pool, 26);
  if Upper then Inc(Pool, 26);
  if Digit then Inc(Pool, 10);
  if Special then Inc(Pool, 33);
  if Other then Inc(Pool, 128);
  Result := Length(Password) * Log2(Pool);
end;

function CredentialsMatch(const Pw1, Kf1, Pw2, Kf2: string;
  UserAccount1: Boolean = False; UserAccount2: Boolean = False): Boolean;
var
  A, B, D1, D2, U1, U2: TBytes;
begin
  Result := False;
  A := nil; B := nil; D1 := nil; D2 := nil; U1 := nil; U2 := nil;
  try
    try
      if Kf1 <> '' then D1 := LoadKeyFile(Kf1);
      if Kf2 <> '' then D2 := LoadKeyFile(Kf2);
      if UserAccount1 then U1 := LoadUserAccountKey(False);
      if UserAccount2 then U2 := LoadUserAccountKey(False);
      A := BuildCompositeKey(Pw1, Pw1 <> '', D1, Kf1 <> '', U1, UserAccount1);
      B := BuildCompositeKey(Pw2, Pw2 <> '', D2, Kf2 <> '', U2, UserAccount2);
      Result := BytesEqual(A, B);
    except
      Result := False;
    end;
  finally
    WipeBytes(A); WipeBytes(B); WipeBytes(D1); WipeBytes(D2); WipeBytes(U1); WipeBytes(U2);
  end;
end;

function BuildCompositeKey(const Password: string; HasPassword: Boolean;
  const KeyFileData: TBytes; HasKeyFile: Boolean;
  const UserAccountData: TBytes; HasUserAccount: Boolean): TBytes;
var
  Buf, PwHash: TBytes;
begin
  SetLength(Buf, 0);
  if HasPassword then
  begin
    PwHash := SHA256(TEncoding.UTF8.GetBytes(Password));
    Buf := ConcatBytes(Buf, PwHash);
    WipeBytes(PwHash);
  end;
  if HasKeyFile then
    Buf := ConcatBytes(Buf, KeyFileData);
  if HasUserAccount then
    Buf := ConcatBytes(Buf, UserAccountData);
  if Length(Buf) = 0 then
    raise EKeyFileError.Create('No key components specified.');
  Result := SHA256(Buf);
  WipeBytes(Buf);
end;

end.

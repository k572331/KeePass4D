program UserAccountTest;

{$APPTYPE CONSOLE}

// Windows user account key (DPAPI): protect round trip, key file handling,
// composite key order and KDBX round trip. Uses a temp key file, not %APPDATA%.

uses
  System.SysUtils, System.Classes, System.IOUtils, Winapi.Windows, Winapi.ActiveX,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Keys in '..\KeePassLib\KeePassLib.Keys.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  System.Security.Cryptography in '..\KeePassLib\System.Security.Cryptography.pas',
  KeePassLib.BCrypt in '..\KeePassLib\KeePassLib.BCrypt.pas',
  KeePassLib in '..\KeePassLib\KeePassLib.pas';

var
  Failed: Integer;

procedure Check(Cond: Boolean; const Msg: string);
begin
  if Cond then
    Writeln('OK   ', Msg)
  else
  begin
    Inc(Failed);
    Writeln('FAIL ', Msg);
  end;
end;

function Bytes(const A: array of Byte): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Length(A));
  for I := 0 to High(A) do Result[I] := A[I];
end;

var
  Dir, KeyPath, KdbxPath: string;
  Ent, Prot, Plain, K1, K2, Expect, PwHash, Kf: TBytes;
  Raised: Boolean;
  Db: TKdbxFile;
  Entropy: TBytes;
begin
  CoInitialize(nil);
  Failed := 0;
  Dir := TPath.Combine(TPath.GetTempPath, 'kp4d_uatest_' + IntToStr(GetCurrentProcessId));
  TDirectory.CreateDirectory(Dir);
  KeyPath := TPath.Combine(Dir, 'ProtectedUserKey.bin');
  KdbxPath := TPath.Combine(Dir, 'ua.kdbx');
  UserAccountKeyFileOverride := KeyPath;
  try
    Ent := Bytes([1, 2, 3, 4]);
    Plain := RandomBytes(64);
    Prot := DpapiProtect(Plain, Ent);
    Check(not BytesEqual(Prot, Plain), 'protected data differs from plain data');
    Check(BytesEqual(DpapiUnprotect(Prot, Ent), Plain), 'DPAPI round trip');
    Raised := False;
    try DpapiUnprotect(Prot, Bytes([9])); except on EUserAccountKeyError do Raised := True; end;
    Check(Raised, 'wrong entropy is rejected');

    Raised := False;
    try LoadUserAccountKey(False); except on EUserAccountKeyError do Raised := True; end;
    Check(Raised, 'missing key file raises without create');
    Check(not UserAccountKeyExists, 'missing key file is not created on load');

    K1 := LoadUserAccountKey(True);
    Check(Length(K1) = 64, 'created key has 64 bytes');
    Check(UserAccountKeyExists, 'key file written');
    K2 := LoadUserAccountKey(False);
    Check(BytesEqual(K1, K2), 'key is stable across loads');
    Check(Length(TFile.ReadAllBytes(KeyPath)) > 64, 'file holds DPAPI blob, not the raw key');

    // corrupt file -> error, not silent re-creation
    TFile.WriteAllBytes(KeyPath, Bytes([1, 2, 3]));
    Raised := False;
    try LoadUserAccountKey(True); except on EUserAccountKeyError do Raised := True; end;
    Check(Raised, 'corrupt key file raises');
    TFile.Delete(KeyPath);
    K1 := LoadUserAccountKey(True);

    // composite order: password, key file, account (raw 64 bytes, like KeePass)
    PwHash := SHA256(TEncoding.UTF8.GetBytes('pw'));
    Kf := SHA256(Bytes([7]));
    Expect := SHA256(ConcatBytes([PwHash, Kf, K1]));
    Check(BytesEqual(BuildCompositeKey('pw', True, Kf, True, K1, True), Expect),
      'composite order password, key file, account');
    Expect := SHA256(K1);
    Check(BytesEqual(BuildCompositeKey('', False, nil, False, K1, True), Expect),
      'account only composite');
    Check(BytesEqual(BuildCompositeKey('pw', True, nil, False),
      SHA256(PwHash)), 'composite without account unchanged');
    Check(CredentialsMatch('pw', '', 'pw', '', True, True), 'CredentialsMatch with account');
    Check(not CredentialsMatch('pw', '', 'pw', '', True, False), 'CredentialsMatch account differs');

    // KDBX round trip
    Db := TKdbxFile.Create;
    try
      Db.NewDatabase('UA');
      Db.KdfKind := TKdfKind.AesKdf;
      Db.KdfRounds := 100;
      Db.UserAccountKey := True;
      Db.SaveToFile('pw', KdbxPath, '');
    finally
      Db.Free;
    end;
    Db := TKdbxFile.Create;
    try
      Db.UserAccountKey := True;
      Db.LoadFromFile('pw', KdbxPath, True, '');
      Check(Db.IsOpen, 'KDBX opens with password + account');
    finally
      Db.Free;
    end;
    Raised := False;
    Db := TKdbxFile.Create;
    try
      try Db.LoadFromFile('pw', KdbxPath, True, ''); except on EKdbxPasswordError do Raised := True; end;
    finally
      Db.Free;
    end;
    Check(Raised, 'KDBX without account component is rejected');
    // account-only database
    Db := TKdbxFile.Create;
    try
      Db.NewDatabase('UA2');
      Db.KdfKind := TKdfKind.AesKdf;
      Db.KdfRounds := 100;
      Db.UserAccountKey := True;
      Db.SaveToFile('', KdbxPath, '');
    finally
      Db.Free;
    end;
    Db := TKdbxFile.Create;
    try
      Db.UserAccountKey := True;
      Db.LoadFromFile('', KdbxPath, True, '');
      Check(Db.IsOpen, 'KDBX with account key only');
    finally
      Db.Free;
    end;
    // missing key file when opening gives a clear error
    TFile.Delete(KeyPath);
    Raised := False;
    Db := TKdbxFile.Create;
    try
      Db.UserAccountKey := True;
      try Db.LoadFromFile('', KdbxPath, True, ''); except on EUserAccountKeyError do Raised := True; end;
    finally
      Db.Free;
    end;
    Check(Raised, 'opening with missing user key file raises EUserAccountKeyError');
  finally
    try TDirectory.Delete(Dir, True); except end;
  end;
  if Failed > 0 then
  begin
    Writeln(Failed, ' test(s) FAILED');
    Halt(1);
  end;
  Writeln('All tests passed');
end.

program KeyTest;

{$APPTYPE CONSOLE}

// Key file generation and change-master-key round trip.
// Usage: KeyTest [outdir]   (outdir: also writes files for gen_kdbx.py --verify-keytest)

uses
  System.SysUtils, System.Classes, System.IOUtils, Winapi.ActiveX,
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

function Rejects(const Pw, Fn, Kf: string): Boolean;
var
  K: TKdbxFile;
begin
  Result := False;
  K := TKdbxFile.Create;
  try
    try
      K.LoadFromFile(Pw, Fn, True, Kf);
    except
      on EKdbxPasswordError do Result := True;
    end;
  finally
    K.Free;
  end;
end;

function Opens(const Pw, Fn, Kf: string): Boolean;
var
  K: TKdbxFile;
begin
  K := TKdbxFile.Create;
  try
    K.LoadFromFile(Pw, Fn, True, Kf);
    Result := K.IsOpen;
  finally
    K.Free;
  end;
end;

procedure KeyFileTests(const Tmp: string);
var
  A, B, Key1, Key2, Raw, Ent: TBytes;
  FnA, FnB, Text: string;
  Raised: Boolean;
  Fs: TFileStream;
begin
  FnA := TPath.Combine(Tmp, 'gen_a.keyx');
  FnB := TPath.Combine(Tmp, 'gen_b.keyx');
  if TFile.Exists(FnA) then TFile.Delete(FnA);
  if TFile.Exists(FnB) then TFile.Delete(FnB);

  CreateKeyFile(FnA, nil);
  Text := TFile.ReadAllText(FnA, TEncoding.UTF8);
  Check((Pos('<Version>2.0</Version>', Text) > 0) and (Pos('<Data Hash="', Text) > 0),
    'generated key file is XML v2 with hash');
  Key1 := LoadKeyFile(FnA);
  Check(Length(Key1) = 32, 'generated key file loads via KeePassLib.Keys (32 bytes)');

  // no handle left open: file can be deleted/renamed right after loading
  Fs := TFileStream.Create(FnA, fmOpenReadWrite or fmShareExclusive);
  Fs.Free;
  Check(True, 'key file handle released after load');

  Raised := False;
  try
    CreateKeyFile(FnA, nil);
  except
    on EKeyFileError do Raised := True;
  end;
  Check(Raised, 'existing key file is not overwritten');
  Check(BytesEqual(LoadKeyFile(FnA), Key1), 'existing key file unchanged after refused overwrite');

  Ent := TEncoding.UTF8.GetBytes('mouse 12,34 56,78 random text');
  CreateKeyFile(FnB, Ent);
  Key2 := LoadKeyFile(FnB);
  Check((Length(Key2) = 32) and not BytesEqual(Key1, Key2), 'two generated keys differ (with extra entropy)');

  // hash verification: flip one hex digit of the key
  A := CreateKeyFileBytes(nil);
  Text := TEncoding.UTF8.GetString(A);
  B := TEncoding.UTF8.GetBytes(Text);
  Check(Length(LoadKeyFileBytes(B)) = 32, 'in-memory key file loads');
  Raw := TEncoding.UTF8.GetBytes(StringReplace(Text, '<Data Hash="', '<Data Hash="00', []));
  Raised := False;
  try
    LoadKeyFileBytes(Raw);
  except
    on EKeyFileError do Raised := True;
  end;
  Check(Raised, 'wrong hash rejected');
  Raw := TEncoding.UTF8.GetBytes(StringReplace(Text, '2.0</Version>', '9.0</Version>', []));
  Raised := False;
  try
    LoadKeyFileBytes(Raw);
  except
    on EKeyFileError do Raised := True;
  end;
  Check(Raised, 'unsupported version rejected');

  Check(PasswordQualityBits('') = 0, 'quality of empty password is 0');

  CreateKeyFile(TPath.Combine(Tmp, 'cm_other.keyx'), nil);
  Check(CredentialsMatch('pw', FnA, 'pw', FnA), 'current credentials match (password + key file)');
  Check(CredentialsMatch('pw', '', 'pw', ''), 'current credentials match (password only)');
  Check(CredentialsMatch('', FnA, '', FnA), 'current credentials match (key file only)');
  Check(not CredentialsMatch('wrong', FnA, 'pw', FnA), 'wrong current password rejected');
  Check(not CredentialsMatch('pw', '', 'pw', FnA), 'missing current key file rejected');
  Check(not CredentialsMatch('pw', TPath.Combine(Tmp, 'cm_other.keyx'), 'pw', FnA), 'wrong current key file rejected');
  Check(not CredentialsMatch('pw', TPath.Combine(Tmp, 'nonexistent.keyx'), 'pw', FnA), 'unreadable key file rejected');
  Check(not CredentialsMatch('', '', 'pw', ''), 'empty credentials rejected');
  TFile.Delete(TPath.Combine(Tmp, 'cm_other.keyx'));
  Check(PasswordQualityBits('abcdefgh') < PasswordQualityBits('aB3$efgh'), 'quality grows with character classes');
end;

procedure ChangeKeyTests(const Tmp, OutDir: string);
var
  K: TKdbxFile;
  Fn, KfOld, KfNew: string;
  E: TPwEntry;
begin
  Fn := TPath.Combine(Tmp, 'keytest.kdbx');
  KfOld := TPath.Combine(Tmp, 'old.keyx');
  KfNew := TPath.Combine(Tmp, 'new.keyx');
  if TFile.Exists(Fn) then TFile.Delete(Fn);
  if TFile.Exists(KfOld) then TFile.Delete(KfOld);
  if TFile.Exists(KfNew) then TFile.Delete(KfNew);
  CreateKeyFile(KfOld, nil);
  CreateKeyFile(KfNew, TEncoding.UTF8.GetBytes('extra'));

  K := TKdbxFile.Create;
  try
    K.NewDatabase('KeyTest');
    E := K.Database.RootGroup.AddNewEntry;
    E.Title := 'Rt';
    K.SaveToFile('oldpw', Fn, KfOld);
    Check(Opens('oldpw', Fn, KfOld), 'database saved with generated key file reloads');
    Check(Rejects('oldpw', Fn, ''), 'key file required');

    // change master key: new password + new key file
    K.MasterKeyChangedNow;
    K.SaveToFile('newpw', Fn, KfNew);
    Check(Opens('newpw', Fn, KfNew), 'new password + new key file opens');
    Check(Rejects('oldpw', Fn, KfOld), 'old credentials rejected');
    Check(Rejects('newpw', Fn, KfOld), 'new password with old key file rejected');
    Check(Rejects('oldpw', Fn, KfNew), 'old password with new key file rejected');

    // key file only
    K.SaveToFile('', Fn, KfNew);
    Check(Opens('', Fn, KfNew), 'key file only opens');
    Check(Rejects('newpw', Fn, ''), 'old password-only credentials rejected');

    // password only
    K.SaveToFile('onlypw', Fn, '');
    Check(Opens('onlypw', Fn, ''), 'password only opens');
    Check(Rejects('', Fn, KfNew), 'key file no longer accepted');

    if OutDir <> '' then
    begin
      TDirectory.CreateDirectory(TPath.Combine(OutDir, 'keytest'));
      Fn := TPath.Combine(OutDir, 'keytest\changed.kdbx');
      K.SaveToFile('newpw', Fn, KfNew);
      TFile.Copy(KfNew, Fn + '.keyx', True);
      TFile.WriteAllText(Fn + '.pw', 'newpw', TUTF8Encoding.Create(False));
    end;
  finally
    K.Free;
  end;
end;

var
  Tmp: string;
begin
  Failed := 0;
  CoInitialize(nil);
  try
    Tmp := TPath.Combine(TPath.GetTempPath, 'keytest');
    TDirectory.CreateDirectory(Tmp);
    try
      KeyFileTests(Tmp);
      if ParamCount > 0 then
        ChangeKeyTests(Tmp, ParamStr(1))
      else
        ChangeKeyTests(Tmp, '');
    except
      on E: Exception do
      begin
        Inc(Failed);
        Writeln('FAIL ', E.ClassName, ': ', E.Message);
      end;
    end;
  finally
    CoUninitialize;
  end;
  if Failed > 0 then
  begin
    Writeln(Failed, ' failure(s)');
    ExitCode := 1;
  end
  else
    Writeln('All tests passed');
end.

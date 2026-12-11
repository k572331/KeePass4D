program CryptoTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas';

function Hex(const B: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(B) do
    Result := Result + IntToHex(B[I], 2).ToLower;
end;

function Seq(Count, Start: Integer): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Count);
  for I := 0 to Count - 1 do
    Result[I] := Byte(Start + I);
end;

function Ascii(const S: string): TBytes;
begin
  Result := TEncoding.ASCII.GetBytes(S);
end;

procedure Line(const Name: string; const B: TBytes);
begin
  Writeln(Name, '=', Hex(B));
end;

var
  S: TSalsa20;
  C: TChaCha20;
  Pwd, Salt: TBytes;
  Padded: TBytes;
begin
  S := TSalsa20.Create(Seq(32, 1), Seq(8, 100));
  Line('salsa20', S.GetBytes(200));
  S.Free;

  C := TChaCha20.Create(Seq(32, 1), Seq(12, 50));
  Line('chacha20_12', C.GetBytes(200));
  C.Free;
  C := TChaCha20.Create(Seq(32, 1), Seq(8, 50));
  Line('chacha20_8', C.GetBytes(200));
  C.Free;

  Line('hmac', HmacSHA256(Seq(100, 3), Ascii('hello world')));
  Line('hmac_short', HmacSHA256(Ascii('key'), Ascii('The quick brown fox')));
  Line('blake2b_abc', Blake2bHash(64, Ascii('abc')));
  Line('blake2b_empty', Blake2bHash(32, nil));
  Line('blake2b_300', Blake2bHash(64, Seq(300, 0)));
  Line('blake2b_128', Blake2bHash(64, Seq(128, 0)));

  Pwd := Ascii('password');
  Salt := Ascii('somesaltsomesalt');
  Line('argon2d_13', Argon2Hash(Pwd, Salt, nil, nil, 2, 64, 3, $13, 32, Argon2TypeD));
  Line('argon2id_13', Argon2Hash(Pwd, Salt, nil, nil, 2, 64, 3, $13, 32, Argon2TypeID));
  Line('argon2i_13', Argon2Hash(Pwd, Salt, nil, nil, 4, 256, 2, $13, 32, Argon2TypeI));
  Line('argon2d_10', Argon2Hash(Pwd, Salt, nil, nil, 1, 32, 2, $10, 32, Argon2TypeD));
  Line('argon2id_big', Argon2Hash(Pwd, Salt, nil, nil, 3, 4096, 4, $13, 64, Argon2TypeID));
  Line('argon2d_sec', Argon2Hash(Pwd, Salt, Ascii('secret'), Ascii('assoc'), 1, 64, 1, $13, 32, Argon2TypeD));

  Line('aeskdf', AesKdfTransform(Seq(32, 0), Seq(32, 100), 1000));
  // Garbage ciphertext must be rejected (invalid PKCS#7 padding -> NTE_BAD_DATA)
  try
    Padded := AesCbcDecrypt(Seq(32, 7), Seq(16, 9), Seq(48, 0));
    Writeln('aescbc_badpad=NOT_REJECTED len=', Length(Padded));
    ExitCode := 1;
  except
    on E: EOSError do
      Writeln('aescbc_badpad=rejected');
  end;
end.

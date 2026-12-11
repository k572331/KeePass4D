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

/// Cryptographic primitives needed by KDBX 3/4: hashes, HMAC, Salsa20,
/// ChaCha20, AES-CBC decryption and the AES-KDF transformation.
unit KeePassLib.Crypto;

{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

interface

uses
  System.SysUtils, System.Classes;

type
  ECryptoError = class(Exception);

  /// Abstract keystream generator (used as KDBX inner random stream).
  TKeyStream = class abstract
  private
    FBuffer: array[0..63] of Byte;
    FBufferPos: Integer;
  protected
    procedure GenerateBlock(var Block: array of Byte); virtual; abstract;
  public
    constructor Create;
    /// XORs Data in place with the next keystream bytes.
    procedure XorBuffer(var Data: TBytes);
    function GetBytes(Count: Integer): TBytes;
  end;

  TSalsa20 = class(TKeyStream)
  private
    FState: array[0..15] of UInt32;
  protected
    procedure GenerateBlock(var Block: array of Byte); override;
  public
    /// Key must be 32 bytes, IV 8 bytes.
    constructor Create(const Key, IV: TBytes);
  end;

  TChaCha20 = class(TKeyStream)
  private
    FState: array[0..15] of UInt32;
    FIV64: Boolean;
  protected
    procedure GenerateBlock(var Block: array of Byte); override;
  public
    /// Key must be 32 bytes, IV 12 bytes (IETF) or 8 bytes (original).
    constructor Create(const Key, IV: TBytes);
  end;

function SHA256(const Data: TBytes): TBytes;
function SHA512(const Data: TBytes): TBytes;
function HmacSHA256(const Key, Data: TBytes): TBytes;

function ConcatBytes(const A, B: TBytes): TBytes; overload;
function ConcatBytes(const Parts: array of TBytes): TBytes; overload;
procedure WipeBytes(var Data: TBytes);
function BytesEqual(const A, B: TBytes): Boolean;

function RandomBytes(Count: Integer): TBytes;

/// AES-256-CBC decryption with PKCS#7 padding (Windows CryptoAPI).
function AesCbcDecrypt(const Key, IV, Data: TBytes): TBytes;

/// AES-256-CBC encryption with PKCS#7 padding (Windows CryptoAPI).
function AesCbcEncrypt(const Key, IV, Data: TBytes): TBytes;

/// AES-KDF of KeePass: encrypts the 32 byte Key Rounds times (AES-256-ECB)
/// with Seed and returns SHA-256 of the result.
function AesKdfTransform(const Key, Seed: TBytes; Rounds: UInt64): TBytes;

implementation

uses
  Winapi.Windows, System.Hash, KeePassLib.Wincrypt;

type
  TAes256KeyBlob = record
    Header  : BLOBHEADER;
    KeySize : DWORD;
    KeyData : array[0..31] of Byte;
  end;

function Rol32(Value: UInt32; Shift: Integer): UInt32; inline;
begin
  Result := (Value shl Shift) or (Value shr (32 - Shift));
end;

function SHA256(const Data: TBytes): TBytes;
var
  H: THashSHA2;
begin
  H := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  H.Update(Data);
  Result := H.HashAsBytes;
end;

function SHA512(const Data: TBytes): TBytes;
var
  H: THashSHA2;
begin
  H := THashSHA2.Create(THashSHA2.TSHA2Version.SHA512);
  H.Update(Data);
  Result := H.HashAsBytes;
end;

function HmacSHA256(const Key, Data: TBytes): TBytes;
const
  BlockSize = 64;
var
  K, IPad, OPad: TBytes;
  I: Integer;
begin
  if Length(Key) > BlockSize then
    K := SHA256(Key)
  else
    K := Copy(Key);
  SetLength(K, BlockSize);
  SetLength(IPad, BlockSize);
  SetLength(OPad, BlockSize);
  for I := 0 to BlockSize - 1 do
  begin
    IPad[I] := K[I] xor $36;
    OPad[I] := K[I] xor $5C;
  end;
  Result := SHA256(ConcatBytes(OPad, SHA256(ConcatBytes(IPad, Data))));
end;

function ConcatBytes(const A, B: TBytes): TBytes;
begin
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then
    Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then
    Move(B[0], Result[Length(A)], Length(B));
end;

function ConcatBytes(const Parts: array of TBytes): TBytes;
var
  I, Total, Pos: Integer;
begin
  Total := 0;
  for I := 0 to High(Parts) do
    Inc(Total, Length(Parts[I]));
  SetLength(Result, Total);
  Pos := 0;
  for I := 0 to High(Parts) do
    if Length(Parts[I]) > 0 then
    begin
      Move(Parts[I][0], Result[Pos], Length(Parts[I]));
      Inc(Pos, Length(Parts[I]));
    end;
end;

procedure WipeBytes(var Data: TBytes);
begin
  if Length(Data) > 0 then
    FillChar(Data[0], Length(Data), 0);
  Data := nil;
end;

function BytesEqual(const A, B: TBytes): Boolean;
var
  I: Integer;
  Diff: Byte;
begin
  Result := False;
  if Length(A) <> Length(B) then
    Exit;
  Diff := 0;
  for I := 0 to High(A) do
    Diff := Diff or (A[I] xor B[I]);
  Result := Diff = 0;
end;

function RandomBytes(Count: Integer): TBytes;
var
  hProv: HCRYPTPROV;
begin
  SetLength(Result, Count);
  if Count = 0 then
    Exit;
  if not CryptAcquireContext(hProv, nil, nil, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) then
    RaiseLastOSError;
  try
    if not CryptGenRandom(hProv, Count, @Result[0]) then
      RaiseLastOSError;
  finally
    CryptReleaseContext(hProv, 0);
  end;
end;

{ TKeyStream }

constructor TKeyStream.Create;
begin
  inherited;
  FBufferPos := 64;
end;

function TKeyStream.GetBytes(Count: Integer): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Count);
  for I := 0 to Count - 1 do
  begin
    if FBufferPos >= 64 then
    begin
      GenerateBlock(FBuffer);
      FBufferPos := 0;
    end;
    Result[I] := FBuffer[FBufferPos];
    Inc(FBufferPos);
  end;
end;

procedure TKeyStream.XorBuffer(var Data: TBytes);
var
  I: Integer;
begin
  for I := 0 to High(Data) do
  begin
    if FBufferPos >= 64 then
    begin
      GenerateBlock(FBuffer);
      FBufferPos := 0;
    end;
    Data[I] := Data[I] xor FBuffer[FBufferPos];
    Inc(FBufferPos);
  end;
end;

{ TSalsa20 }

constructor TSalsa20.Create(const Key, IV: TBytes);
begin
  inherited Create;
  if Length(Key) <> 32 then
    raise ECryptoError.Create('Salsa20 key must be 32 bytes.');
  if Length(IV) <> 8 then
    raise ECryptoError.Create('Salsa20 IV must be 8 bytes.');
  FState[0] := $61707865;
  FState[5] := $3320646E;
  FState[10] := $79622D32;
  FState[15] := $6B206574;
  Move(Key[0], FState[1], 16);
  Move(Key[16], FState[11], 16);
  Move(IV[0], FState[6], 8);
  FState[8] := 0;
  FState[9] := 0;
end;

procedure TSalsa20.GenerateBlock(var Block: array of Byte);
var
  X: array[0..15] of UInt32;
  I: Integer;
  Out32: array[0..15] of UInt32;
begin
  Move(FState[0], X[0], 64);
  for I := 1 to 10 do
  begin
    X[4] := X[4] xor Rol32(X[0] + X[12], 7);
    X[8] := X[8] xor Rol32(X[4] + X[0], 9);
    X[12] := X[12] xor Rol32(X[8] + X[4], 13);
    X[0] := X[0] xor Rol32(X[12] + X[8], 18);
    X[9] := X[9] xor Rol32(X[5] + X[1], 7);
    X[13] := X[13] xor Rol32(X[9] + X[5], 9);
    X[1] := X[1] xor Rol32(X[13] + X[9], 13);
    X[5] := X[5] xor Rol32(X[1] + X[13], 18);
    X[14] := X[14] xor Rol32(X[10] + X[6], 7);
    X[2] := X[2] xor Rol32(X[14] + X[10], 9);
    X[6] := X[6] xor Rol32(X[2] + X[14], 13);
    X[10] := X[10] xor Rol32(X[6] + X[2], 18);
    X[3] := X[3] xor Rol32(X[15] + X[11], 7);
    X[7] := X[7] xor Rol32(X[3] + X[15], 9);
    X[11] := X[11] xor Rol32(X[7] + X[3], 13);
    X[15] := X[15] xor Rol32(X[11] + X[7], 18);

    X[1] := X[1] xor Rol32(X[0] + X[3], 7);
    X[2] := X[2] xor Rol32(X[1] + X[0], 9);
    X[3] := X[3] xor Rol32(X[2] + X[1], 13);
    X[0] := X[0] xor Rol32(X[3] + X[2], 18);
    X[6] := X[6] xor Rol32(X[5] + X[4], 7);
    X[7] := X[7] xor Rol32(X[6] + X[5], 9);
    X[4] := X[4] xor Rol32(X[7] + X[6], 13);
    X[5] := X[5] xor Rol32(X[4] + X[7], 18);
    X[11] := X[11] xor Rol32(X[10] + X[9], 7);
    X[8] := X[8] xor Rol32(X[11] + X[10], 9);
    X[9] := X[9] xor Rol32(X[8] + X[11], 13);
    X[10] := X[10] xor Rol32(X[9] + X[8], 18);
    X[12] := X[12] xor Rol32(X[15] + X[14], 7);
    X[13] := X[13] xor Rol32(X[12] + X[15], 9);
    X[14] := X[14] xor Rol32(X[13] + X[12], 13);
    X[15] := X[15] xor Rol32(X[14] + X[13], 18);
  end;
  for I := 0 to 15 do
    Out32[I] := X[I] + FState[I];
  Move(Out32[0], Block[0], 64);

  Inc(FState[8]);
  if FState[8] = 0 then
    Inc(FState[9]);
end;

{ TChaCha20 }

constructor TChaCha20.Create(const Key, IV: TBytes);
begin
  inherited Create;
  if Length(Key) <> 32 then
    raise ECryptoError.Create('ChaCha20 key must be 32 bytes.');
  if (Length(IV) <> 12) and (Length(IV) <> 8) then
    raise ECryptoError.Create('ChaCha20 IV must be 12 or 8 bytes.');
  FState[0] := $61707865;
  FState[1] := $3320646E;
  FState[2] := $79622D32;
  FState[3] := $6B206574;
  Move(Key[0], FState[4], 32);
  FState[12] := 0;
  FState[13] := 0;
  FIV64 := Length(IV) = 8;
  if FIV64 then
    Move(IV[0], FState[14], 8)
  else
    Move(IV[0], FState[13], 12);
end;

procedure TChaCha20.GenerateBlock(var Block: array of Byte);
var
  X: array[0..15] of UInt32;
  I: Integer;

  procedure QR(A, B, C, D: Integer);
  begin
    X[A] := X[A] + X[B]; X[D] := Rol32(X[D] xor X[A], 16);
    X[C] := X[C] + X[D]; X[B] := Rol32(X[B] xor X[C], 12);
    X[A] := X[A] + X[B]; X[D] := Rol32(X[D] xor X[A], 8);
    X[C] := X[C] + X[D]; X[B] := Rol32(X[B] xor X[C], 7);
  end;

begin
  Move(FState[0], X[0], 64);
  for I := 1 to 10 do
  begin
    QR(0, 4, 8, 12);
    QR(1, 5, 9, 13);
    QR(2, 6, 10, 14);
    QR(3, 7, 11, 15);
    QR(0, 5, 10, 15);
    QR(1, 6, 11, 12);
    QR(2, 7, 8, 13);
    QR(3, 4, 9, 14);
  end;
  for I := 0 to 15 do
    X[I] := X[I] + FState[I];
  Move(X[0], Block[0], 64);

  Inc(FState[12]);
  if FIV64 and (FState[12] = 0) then
    Inc(FState[13]);
end;

{ AES }

procedure ImportAesKey(hProv: HCRYPTPROV; const Key: TBytes; out hKey: HCRYPTKEY);
var
  Blob: TAes256KeyBlob;
begin
  if Length(Key) <> 32 then
    raise ECryptoError.Create('AES key must be 32 bytes.');
  FillChar(Blob, SizeOf(Blob), 0);
  Blob.Header.bType := PLAINTEXTKEYBLOB;
  Blob.Header.bVersion := CUR_BLOB_VERSION;
  Blob.Header.aiKeyAlg := CALG_AES_256;
  Blob.KeySize := 32;
  Move(Key[0], Blob.KeyData[0], 32);
  try
    Win32Check(CryptImportKey(hProv, Blob, SizeOf(Blob), 0, 0, hKey));
  finally
    FillChar(Blob, SizeOf(Blob), 0);
  end;
end;

function AesCbcDecrypt(const Key, IV, Data: TBytes): TBytes;
var
  hProv: HCRYPTPROV;
  hKey: HCRYPTKEY;
  Mode, Len: DWORD;
begin
  if (Length(Data) = 0) or (Length(Data) mod 16 <> 0) then
    raise ECryptoError.Create('Encrypted data has invalid length.');
  if Length(IV) <> 16 then
    raise ECryptoError.Create('AES IV must be 16 bytes.');

  hProv := 0;
  hKey := 0;
  Win32Check(CryptAcquireContext(hProv, nil, nil, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
  try
    ImportAesKey(hProv, Key, hKey);
    try
      Win32Check(CryptSetKeyParam(hKey, KP_IV, IV[0], 0));
      Mode := CRYPT_MODE_CBC;
      Win32Check(CryptSetKeyParam(hKey, KP_MODE, Mode, 0));
      Result := Copy(Data);
      Len := Length(Result);
      Win32Check(CryptDecrypt(hKey, 0, True, 0, Result[0], Len));
      SetLength(Result, Len);
    finally
      CryptDestroyKey(hKey);
    end;
  finally
    CryptReleaseContext(hProv, 0);
  end;
end;

function AesCbcEncrypt(const Key, IV, Data: TBytes): TBytes;
var
  hProv: HCRYPTPROV;
  hKey: HCRYPTKEY;
  Mode, Len: DWORD;
begin
  if Length(IV) <> 16 then
    raise ECryptoError.Create('AES IV must be 16 bytes.');

  hProv := 0;
  hKey := 0;
  Win32Check(CryptAcquireContext(hProv, nil, nil, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
  try
    ImportAesKey(hProv, Key, hKey);
    try
      Win32Check(CryptSetKeyParam(hKey, KP_IV, IV[0], 0));
      Mode := CRYPT_MODE_CBC;
      Win32Check(CryptSetKeyParam(hKey, KP_MODE, Mode, 0));
      Len := Length(Data);
      SetLength(Result, Length(Data) + 32);
      if Len > 0 then
        Move(Data[0], Result[0], Len);
      Win32Check(CryptEncrypt(hKey, 0, True, 0, Result[0], Len, Length(Result)));
      SetLength(Result, Len);
    finally
      CryptDestroyKey(hKey);
    end;
  finally
    CryptReleaseContext(hProv, 0);
  end;
end;

function AesKdfTransform(const Key, Seed: TBytes; Rounds: UInt64): TBytes;
var
  hProv: HCRYPTPROV;
  hKey: HCRYPTKEY;
  Mode, Len: DWORD;
  I: UInt64;
  Buf: array[0..31] of Byte;
begin
  if Length(Key) <> 32 then
    raise ECryptoError.Create('KDF input key must be 32 bytes.');
  if Length(Seed) <> 32 then
    raise ECryptoError.Create('KDF seed must be 32 bytes.');

  hProv := 0;
  hKey := 0;
  Win32Check(CryptAcquireContext(hProv, nil, nil, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
  try
    ImportAesKey(hProv, Seed, hKey);
    try
      Mode := CRYPT_MODE_ECB;
      Win32Check(CryptSetKeyParam(hKey, KP_MODE, Mode, 0));
      Move(Key[0], Buf[0], 32);
      I := 0;
      while I < Rounds do
      begin
        Len := 32;
        Win32Check(CryptEncrypt(hKey, 0, False, 0, Buf[0], Len, 32));
        Inc(I);
      end;
      SetLength(Result, 32);
      Move(Buf[0], Result[0], 32);
      FillChar(Buf, SizeOf(Buf), 0);
    finally
      CryptDestroyKey(hKey);
    end;
  finally
    CryptReleaseContext(hProv, 0);
  end;
  Result := SHA256(Result);
end;

end.

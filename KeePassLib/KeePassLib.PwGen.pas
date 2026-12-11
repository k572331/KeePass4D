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

/// Character-set based password generator (cf. KeePass 2.62 PwCharSet /
/// CharSetBasedGenerator). Uses the OS CSPRNG with rejection sampling.
unit KeePassLib.PwGen;

interface

uses
  System.SysUtils;

const
  CsUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  CsLower = 'abcdefghijklmnopqrstuvwxyz';
  CsDigits = '0123456789';
  CsSpecial = '!"#$%&''*+,./:;=?@\^`|~';
  CsBrackets = '[]{}()<>';
  CsMinus = '-';
  CsUnderscore = '_';
  CsSpace = ' ';
  CsLookAlike = 'O0Il1|';

type
  TPwGenOptions = record
    Length: Integer;
    Upper, Lower, Digits, Special, Space, Brackets, Minus, Underscore: Boolean;
    ExcludeLookAlike: Boolean;
    /// Additional characters (each one counts once).
    CustomChars: string;
    /// Characters never used.
    ExcludeChars: string;
    /// At least one character of each selected set (needs Length >= number of sets).
    EnsureEachSet: Boolean;
    class function Default: TPwGenOptions; static;
  end;

  EPwGenError = class(Exception);

/// Uniform random integer in [0, Range) without modulo bias.
function SecureRandomBelow(Range: Cardinal): Cardinal;

/// Distinct characters of the pool for the given options.
function PwGenPool(const O: TPwGenOptions): string;
/// Generates a password; raises EPwGenError if the options are unusable.
function GeneratePassword(const O: TPwGenOptions): string;
/// Entropy in bits of a password of the given options (Length * log2(pool size)).
function PwGenEntropyBits(const O: TPwGenOptions): Double;
function PwGenQualityText(Bits: Double): string;

implementation

uses
  System.Math, KeePassLib.Crypto;

class function TPwGenOptions.Default: TPwGenOptions;
begin
  Result := System.Default(TPwGenOptions);
  Result.Length := 20;
  Result.Upper := True;
  Result.Lower := True;
  Result.Digits := True;
  Result.EnsureEachSet := True;
end;

function SecureRandomBelow(Range: Cardinal): Cardinal;
var
  B: TBytes;
  V, Limit: UInt64;
begin
  if Range <= 1 then Exit(0);
  // Largest multiple of Range that fits in 32 bits; reject values above it.
  Limit := (UInt64($100000000) div Range) * Range;
  repeat
    B := RandomBytes(4);
    V := UInt64(B[0]) or (UInt64(B[1]) shl 8) or (UInt64(B[2]) shl 16) or (UInt64(B[3]) shl 24);
  until V < Limit;
  Result := Cardinal(V mod Range);
end;

function Filter(const S: string; const O: TPwGenOptions): string;
var
  C: Char;
begin
  Result := '';
  for C in S do
  begin
    if O.ExcludeLookAlike and (Pos(C, CsLookAlike) > 0) then Continue;
    if Pos(C, O.ExcludeChars) > 0 then Continue;
    if Pos(C, Result) = 0 then Result := Result + C;
  end;
end;

procedure Sets(const O: TPwGenOptions; out List: TArray<string>);
  procedure Add(const S: string);
  var
    F: string;
  begin
    F := Filter(S, O);
    if F <> '' then
    begin
      SetLength(List, System.Length(List) + 1);
      List[High(List)] := F;
    end;
  end;
begin
  SetLength(List, 0);
  if O.Upper then Add(CsUpper);
  if O.Lower then Add(CsLower);
  if O.Digits then Add(CsDigits);
  if O.Special then Add(CsSpecial);
  if O.Brackets then Add(CsBrackets);
  if O.Minus then Add(CsMinus);
  if O.Underscore then Add(CsUnderscore);
  if O.Space then Add(CsSpace);
  if O.CustomChars <> '' then Add(O.CustomChars);
end;

function PwGenPool(const O: TPwGenOptions): string;
var
  L: TArray<string>;
  S: string;
begin
  Sets(O, L);
  Result := '';
  for S in L do
    Result := Result + S;
  Result := Filter(Result, O);
end;

function GeneratePassword(const O: TPwGenOptions): string;
var
  L: TArray<string>;
  Pool: string;
  I, J, T: Integer;
  Idx: TArray<Integer>;
  Chars: TArray<Char>;
begin
  if O.Length < 0 then raise EPwGenError.Create('Invalid password length.');
  Sets(O, L);
  Pool := PwGenPool(O);
  if Pool = '' then raise EPwGenError.Create('No characters available for the password.');
  if O.EnsureEachSet and (O.Length < System.Length(L)) then
    raise EPwGenError.Create('The length is too short for the selected character sets.');
  SetLength(Chars, O.Length);
  for I := 0 to O.Length - 1 do
    Chars[I] := Pool[SecureRandomBelow(Pool.Length) + 1];
  if O.EnsureEachSet then
  begin
    // Place one character of each set at distinct random positions
    // (partial Fisher-Yates over the position indices).
    SetLength(Idx, O.Length);
    for I := 0 to O.Length - 1 do Idx[I] := I;
    for I := 0 to High(L) do
    begin
      J := I + Integer(SecureRandomBelow(Cardinal(O.Length - I)));
      T := Idx[I]; Idx[I] := Idx[J]; Idx[J] := T;
      Chars[Idx[I]] := L[I][SecureRandomBelow(L[I].Length) + 1];
    end;
  end;
  SetString(Result, PChar(Chars), O.Length);
  if O.Length > 0 then
    FillChar(Chars[0], O.Length * SizeOf(Char), 0);
end;

function PwGenEntropyBits(const O: TPwGenOptions): Double;
var
  N: Integer;
begin
  N := PwGenPool(O).Length;
  if (N <= 1) or (O.Length <= 0) then Exit(0);
  Result := O.Length * Log2(N);
end;

function PwGenQualityText(Bits: Double): string;
begin
  if Bits < 40 then Result := 'Very weak'
  else if Bits < 64 then Result := 'Weak'
  else if Bits < 80 then Result := 'Moderate'
  else if Bits < 128 then Result := 'Strong'
  else Result := 'Very strong';
end;

end.

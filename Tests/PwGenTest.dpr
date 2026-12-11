program PwGenTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  KeePassLib.PwGen in '..\KeePassLib\KeePassLib.PwGen.pas';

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

function AllIn(const S, Set_: string): Boolean;
var
  C: Char;
begin
  for C in S do
    if Pos(C, Set_) = 0 then Exit(False);
  Result := True;
end;

function HasAny(const S, Set_: string): Boolean;
var
  C: Char;
begin
  for C in S do
    if Pos(C, Set_) > 0 then Exit(True);
  Result := False;
end;

procedure TestLengthAndSets;
var
  O: TPwGenOptions;
  I: Integer;
  P: string;
begin
  O := TPwGenOptions.Default;
  O.Special := True;
  O.Brackets := True;
  O.Minus := True;
  O.Underscore := True;
  O.Space := True;
  for I := 1 to 500 do
  begin
    O.Length := 8 + I mod 40;
    P := GeneratePassword(O);
    Check(P.Length = O.Length, 'length');
    Check(AllIn(P, PwGenPool(O)), 'charset');
    Check(HasAny(P, CsUpper) and HasAny(P, CsLower) and HasAny(P, CsDigits) and
      HasAny(P, CsSpecial) and HasAny(P, CsBrackets) and HasAny(P, CsMinus) and
      HasAny(P, CsUnderscore) and HasAny(P, CsSpace), 'one of each set: ' + P);
  end;
  O := TPwGenOptions.Default;
  O.Upper := False; O.Lower := False; O.Digits := False;
  O.Length := 30;
  O.CustomChars := 'xyz';
  Check(AllIn(GeneratePassword(O), 'xyz'), 'custom set only');
  O.Length := 0;
  O.EnsureEachSet := False;
  Check(GeneratePassword(O) = '', 'length 0');
end;

procedure TestLookAlike;
var
  O: TPwGenOptions;
  I: Integer;
begin
  O := TPwGenOptions.Default;
  O.Special := True;
  O.ExcludeLookAlike := True;
  O.Length := 64;
  for I := 1 to 200 do
    Check(not HasAny(GeneratePassword(O), CsLookAlike), 'look-alike excluded');
end;

procedure TestErrors;
var
  O: TPwGenOptions;
  Raised: Boolean;
begin
  O := TPwGenOptions.Default;
  O.Upper := False; O.Lower := False; O.Digits := False;
  Raised := False;
  try GeneratePassword(O); except on EPwGenError do Raised := True; end;
  Check(Raised, 'empty pool raises');
  O := TPwGenOptions.Default;
  O.Length := 2;
  Raised := False;
  try GeneratePassword(O); except on EPwGenError do Raised := True; end;
  Check(Raised, 'length < number of sets raises');
end;

procedure TestDistribution;
var
  O: TPwGenOptions;
  Counts: array[0..9] of Integer;
  I, N: Integer;
  P: string;
  Chi, Expected, D: Double;
begin
  // Digits only: chi-square with 9 degrees of freedom, p=0.0001 limit ~ 33.7.
  O := TPwGenOptions.Default;
  O.Upper := False; O.Lower := False; O.Digits := True;
  O.EnsureEachSet := False;
  O.Length := 1000;
  FillChar(Counts, SizeOf(Counts), 0);
  N := 0;
  for I := 1 to 100 do
  begin
    P := GeneratePassword(O);
    for var C in P do
    begin
      Inc(Counts[Ord(C) - Ord('0')]);
      Inc(N);
    end;
  end;
  Expected := N / 10;
  Chi := 0;
  for I := 0 to 9 do
  begin
    D := Counts[I] - Expected;
    Chi := Chi + D * D / Expected;
  end;
  Check(Chi < 33.7, Format('digit distribution chi2=%.1f', [Chi]));
  // Range that does not divide 2^32 must still be unbiased and in range.
  for I := 1 to 10000 do
    Check(SecureRandomBelow(3000000000) < 3000000000, 'range');
  Check(SecureRandomBelow(1) = 0, 'range 1');
end;

procedure TestEntropy;
var
  O: TPwGenOptions;
begin
  O := TPwGenOptions.Default;
  O.Upper := False; O.Lower := False;
  O.Length := 10;
  Check(Abs(PwGenEntropyBits(O) - 10 * 3.321928) < 0.001, 'entropy digits');
end;

begin
  Fails := 0;
  TestLengthAndSets;
  TestLookAlike;
  TestErrors;
  TestDistribution;
  TestEntropy;
  if Fails = 0 then Writeln('PwGenTest: OK') else Writeln('PwGenTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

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

/// BLAKE2b (RFC 7693) and Argon2d/Argon2id (RFC 9106) implementation.
unit KeePassLib.Argon2;

{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

interface

uses
  System.SysUtils;

const
  Argon2TypeD = 0;
  Argon2TypeI = 1;
  Argon2TypeID = 2;

  Argon2Version10 = $10;
  Argon2Version13 = $13;

type
  EArgon2Error = class(Exception);

function Blake2bHash(OutLen: Integer; const Data: TBytes): TBytes;

/// MemoryKiB is the requested memory in KiB (KeePass stores bytes, divide by 1024).
function Argon2Hash(const Password, Salt, Secret, AssociatedData: TBytes;
  Parallelism, MemoryKiB, Iterations, Version, TagLength: Cardinal;
  ArgonType: Integer): TBytes;

implementation

const
  Blake2bIV: array[0..7] of UInt64 = (
    UInt64($6A09E667F3BCC908), UInt64($BB67AE8584CAA73B),
    UInt64($3C6EF372FE94F82B), UInt64($A54FF53A5F1D36F1),
    UInt64($510E527FADE682D1), UInt64($9B05688C2B3E6C1F),
    UInt64($1F83D9ABFB41BD6B), UInt64($5BE0CD19137E2179));

  Blake2bSigma: array[0..11, 0..15] of Byte = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3));

type
  TBlock = array[0..127] of UInt64;
  TBlockArray = array of TBlock;

function Ror64(X: UInt64; N: Integer): UInt64; inline;
begin
  Result := (X shr N) or (X shl (64 - N));
end;

{ BLAKE2b }

procedure Blake2bCompress(var H: array of UInt64; const Block: array of Byte;
  T: UInt64; Last: Boolean);
var
  V: array[0..15] of UInt64;
  M: array[0..15] of UInt64;
  R, I: Integer;

  procedure G(A, B, C, D: Integer; X, Y: UInt64);
  begin
    V[A] := V[A] + V[B] + X;
    V[D] := Ror64(V[D] xor V[A], 32);
    V[C] := V[C] + V[D];
    V[B] := Ror64(V[B] xor V[C], 24);
    V[A] := V[A] + V[B] + Y;
    V[D] := Ror64(V[D] xor V[A], 16);
    V[C] := V[C] + V[D];
    V[B] := Ror64(V[B] xor V[C], 63);
  end;

begin
  Move(Block[0], M[0], 128);
  for I := 0 to 7 do
  begin
    V[I] := H[I];
    V[I + 8] := Blake2bIV[I];
  end;
  V[12] := V[12] xor T;
  if Last then
    V[14] := not V[14];
  for R := 0 to 11 do
  begin
    G(0, 4, 8, 12, M[Blake2bSigma[R, 0]], M[Blake2bSigma[R, 1]]);
    G(1, 5, 9, 13, M[Blake2bSigma[R, 2]], M[Blake2bSigma[R, 3]]);
    G(2, 6, 10, 14, M[Blake2bSigma[R, 4]], M[Blake2bSigma[R, 5]]);
    G(3, 7, 11, 15, M[Blake2bSigma[R, 6]], M[Blake2bSigma[R, 7]]);
    G(0, 5, 10, 15, M[Blake2bSigma[R, 8]], M[Blake2bSigma[R, 9]]);
    G(1, 6, 11, 12, M[Blake2bSigma[R, 10]], M[Blake2bSigma[R, 11]]);
    G(2, 7, 8, 13, M[Blake2bSigma[R, 12]], M[Blake2bSigma[R, 13]]);
    G(3, 4, 9, 14, M[Blake2bSigma[R, 14]], M[Blake2bSigma[R, 15]]);
  end;
  for I := 0 to 7 do
    H[I] := H[I] xor V[I] xor V[I + 8];
end;

function Blake2bHash(OutLen: Integer; const Data: TBytes): TBytes;
var
  H: array[0..7] of UInt64;
  Block: array[0..127] of Byte;
  Pos, Remaining, I: Integer;
  T: UInt64;
begin
  if (OutLen < 1) or (OutLen > 64) then
    raise EArgon2Error.Create('Invalid BLAKE2b output length.');
  for I := 0 to 7 do
    H[I] := Blake2bIV[I];
  H[0] := H[0] xor UInt64($01010000) xor UInt64(OutLen);

  Pos := 0;
  Remaining := Length(Data);
  T := 0;
  while Remaining > 128 do
  begin
    Move(Data[Pos], Block[0], 128);
    Inc(T, 128);
    Blake2bCompress(H, Block, T, False);
    Inc(Pos, 128);
    Dec(Remaining, 128);
  end;
  FillChar(Block, SizeOf(Block), 0);
  if Remaining > 0 then
    Move(Data[Pos], Block[0], Remaining);
  Inc(T, Remaining);
  Blake2bCompress(H, Block, T, True);

  SetLength(Result, OutLen);
  Move(H[0], Result[0], OutLen);
end;

function LE32(Value: Cardinal): TBytes;
begin
  SetLength(Result, 4);
  Move(Value, Result[0], 4);
end;

function AppendBytes(const A, B: TBytes): TBytes;
begin
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then
    Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then
    Move(B[0], Result[Length(A)], Length(B));
end;

/// Variable length hash H' of the Argon2 specification.
function Blake2bLong(OutLen: Cardinal; const Data: TBytes): TBytes;
var
  Inp, V: TBytes;
  R, I: Integer;
begin
  Inp := AppendBytes(LE32(OutLen), Data);
  if OutLen <= 64 then
    Exit(Blake2bHash(OutLen, Inp));

  R := Integer((OutLen + 31) div 32) - 2;
  SetLength(Result, OutLen);
  V := Blake2bHash(64, Inp);
  Move(V[0], Result[0], 32);
  for I := 2 to R do
  begin
    V := Blake2bHash(64, V);
    Move(V[0], Result[(I - 1) * 32], 32);
  end;
  V := Blake2bHash(Integer(OutLen) - 32 * R, V);
  Move(V[0], Result[R * 32], Length(V));
end;

{ Argon2 }

procedure BlaMkaG(var A, B, C, D: UInt64); inline;
begin
  A := A + B + 2 * (A and $FFFFFFFF) * (B and $FFFFFFFF);
  D := Ror64(D xor A, 32);
  C := C + D + 2 * (C and $FFFFFFFF) * (D and $FFFFFFFF);
  B := Ror64(B xor C, 24);
  A := A + B + 2 * (A and $FFFFFFFF) * (B and $FFFFFFFF);
  D := Ror64(D xor A, 16);
  C := C + D + 2 * (C and $FFFFFFFF) * (D and $FFFFFFFF);
  B := Ror64(B xor C, 63);
end;

procedure PermP(var V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12,
  V13, V14, V15: UInt64);
begin
  BlaMkaG(V0, V4, V8, V12);
  BlaMkaG(V1, V5, V9, V13);
  BlaMkaG(V2, V6, V10, V14);
  BlaMkaG(V3, V7, V11, V15);
  BlaMkaG(V0, V5, V10, V15);
  BlaMkaG(V1, V6, V11, V12);
  BlaMkaG(V2, V7, V8, V13);
  BlaMkaG(V3, V4, V9, V14);
end;

procedure FillBlock(const Prev, Ref: TBlock; var Next: TBlock; WithXor: Boolean);
var
  R, Tmp: TBlock;
  I: Integer;
begin
  for I := 0 to 127 do
    R[I] := Ref[I] xor Prev[I];
  Tmp := R;
  if WithXor then
    for I := 0 to 127 do
      Tmp[I] := Tmp[I] xor Next[I];

  for I := 0 to 7 do
    PermP(R[16 * I], R[16 * I + 1], R[16 * I + 2], R[16 * I + 3],
      R[16 * I + 4], R[16 * I + 5], R[16 * I + 6], R[16 * I + 7],
      R[16 * I + 8], R[16 * I + 9], R[16 * I + 10], R[16 * I + 11],
      R[16 * I + 12], R[16 * I + 13], R[16 * I + 14], R[16 * I + 15]);
  for I := 0 to 7 do
    PermP(R[2 * I], R[2 * I + 1], R[2 * I + 16], R[2 * I + 17],
      R[2 * I + 32], R[2 * I + 33], R[2 * I + 48], R[2 * I + 49],
      R[2 * I + 64], R[2 * I + 65], R[2 * I + 80], R[2 * I + 81],
      R[2 * I + 96], R[2 * I + 97], R[2 * I + 112], R[2 * I + 113]);

  for I := 0 to 127 do
    Next[I] := Tmp[I] xor R[I];
end;

function Argon2Hash(const Password, Salt, Secret, AssociatedData: TBytes;
  Parallelism, MemoryKiB, Iterations, Version, TagLength: Cardinal;
  ArgonType: Integer): TBytes;
var
  Mem: TBlockArray;
  MemBlocks, LaneLength, SegmentLength: Cardinal;
  H0, Inp: TBytes;
  Pass, Slice, Lane: Cardinal;
  I: Cardinal;
  Zero, InputBlock, AddressBlock: TBlock;

  procedure NextAddresses;
  begin
    Inc(InputBlock[6]);
    FillBlock(Zero, InputBlock, AddressBlock, False);
    FillBlock(Zero, AddressBlock, AddressBlock, False);
  end;

  function IndexAlpha(PassNo, SliceNo, Index: Cardinal; SameLane: Boolean;
    PseudoRand: UInt64): Cardinal;
  var
    AreaSize, StartPos: UInt64;
    Rel: UInt64;
  begin
    if PassNo = 0 then
    begin
      if SliceNo = 0 then
        AreaSize := Index - 1
      else if SameLane then
        AreaSize := SliceNo * SegmentLength + Index - 1
      else if Index = 0 then
        AreaSize := SliceNo * SegmentLength - 1
      else
        AreaSize := SliceNo * SegmentLength;
    end
    else
    begin
      if SameLane then
        AreaSize := LaneLength - SegmentLength + Index - 1
      else if Index = 0 then
        AreaSize := LaneLength - SegmentLength - 1
      else
        AreaSize := LaneLength - SegmentLength;
    end;

    Rel := PseudoRand and $FFFFFFFF;
    Rel := (Rel * Rel) shr 32;
    Rel := AreaSize - 1 - ((AreaSize * Rel) shr 32);

    StartPos := 0;
    if PassNo <> 0 then
    begin
      if SliceNo = 3 then
        StartPos := 0
      else
        StartPos := (SliceNo + 1) * SegmentLength;
    end;
    Result := Cardinal((StartPos + Rel) mod LaneLength);
  end;

  procedure FillSegment(PassNo, SliceNo, LaneNo: Cardinal);
  var
    DataIndependent: Boolean;
    StartIdx, Idx: Cardinal;
    CurrOffset, PrevOffset: UInt64;
    PseudoRand: UInt64;
    RefLane, RefIndex: Cardinal;
  begin
    DataIndependent := (ArgonType = Argon2TypeI) or
      ((ArgonType = Argon2TypeID) and (PassNo = 0) and (SliceNo < 2));
    StartIdx := 0;
    if DataIndependent then
    begin
      FillChar(InputBlock, SizeOf(InputBlock), 0);
      InputBlock[0] := PassNo;
      InputBlock[1] := LaneNo;
      InputBlock[2] := SliceNo;
      InputBlock[3] := MemBlocks;
      InputBlock[4] := Iterations;
      InputBlock[5] := ArgonType;
    end;
    if (PassNo = 0) and (SliceNo = 0) then
    begin
      StartIdx := 2;
      if DataIndependent then
        NextAddresses;
    end;

    CurrOffset := UInt64(LaneNo) * LaneLength + UInt64(SliceNo) * SegmentLength + StartIdx;
    if CurrOffset mod LaneLength = 0 then
      PrevOffset := CurrOffset + LaneLength - 1
    else
      PrevOffset := CurrOffset - 1;

    Idx := StartIdx;
    while Idx < SegmentLength do
    begin
      if CurrOffset mod LaneLength = 1 then
        PrevOffset := CurrOffset - 1;

      if DataIndependent then
      begin
        if Idx mod 128 = 0 then
          NextAddresses;
        PseudoRand := AddressBlock[Idx mod 128];
      end
      else
        PseudoRand := Mem[PrevOffset][0];

      RefLane := Cardinal((PseudoRand shr 32) mod Parallelism);
      if (PassNo = 0) and (SliceNo = 0) then
        RefLane := LaneNo;
      RefIndex := IndexAlpha(PassNo, SliceNo, Idx, RefLane = LaneNo,
        PseudoRand and $FFFFFFFF);

      if Version = Argon2Version10 then
        FillBlock(Mem[PrevOffset], Mem[UInt64(LaneLength) * RefLane + RefIndex],
          Mem[CurrOffset], False)
      else
        FillBlock(Mem[PrevOffset], Mem[UInt64(LaneLength) * RefLane + RefIndex],
          Mem[CurrOffset], PassNo <> 0);

      Inc(CurrOffset);
      Inc(PrevOffset);
      Inc(Idx);
    end;
  end;

var
  Final: TBlock;
  FinalBytes: TBytes;
  BlockBytes: TBytes;
begin
  if (Parallelism < 1) or (Parallelism > 16777215) then
    raise EArgon2Error.Create('Argon2: invalid parallelism.');
  if (Iterations < 1) then
    raise EArgon2Error.Create('Argon2: invalid iteration count.');
  if (TagLength < 4) then
    raise EArgon2Error.Create('Argon2: invalid tag length.');
  if (Version <> Argon2Version10) and (Version <> Argon2Version13) then
    raise EArgon2Error.Create('Argon2: unsupported version.');
  if MemoryKiB < 8 * Parallelism then
    raise EArgon2Error.Create('Argon2: memory too small.');

  MemBlocks := (MemoryKiB div (4 * Parallelism)) * (4 * Parallelism);
  LaneLength := MemBlocks div Parallelism;
  SegmentLength := LaneLength div 4;

  Inp := AppendBytes(LE32(Parallelism), LE32(TagLength));
  Inp := AppendBytes(Inp, LE32(MemoryKiB));
  Inp := AppendBytes(Inp, LE32(Iterations));
  Inp := AppendBytes(Inp, LE32(Version));
  Inp := AppendBytes(Inp, LE32(Cardinal(ArgonType)));
  Inp := AppendBytes(Inp, LE32(Length(Password)));
  Inp := AppendBytes(Inp, Password);
  Inp := AppendBytes(Inp, LE32(Length(Salt)));
  Inp := AppendBytes(Inp, Salt);
  Inp := AppendBytes(Inp, LE32(Length(Secret)));
  Inp := AppendBytes(Inp, Secret);
  Inp := AppendBytes(Inp, LE32(Length(AssociatedData)));
  Inp := AppendBytes(Inp, AssociatedData);
  H0 := Blake2bHash(64, Inp);

  try
    SetLength(Mem, MemBlocks);
  except
    on EOutOfMemory do
      raise EArgon2Error.Create('Argon2: not enough memory for the key derivation.');
  end;

  FillChar(Zero, SizeOf(Zero), 0);
  FillChar(InputBlock, SizeOf(InputBlock), 0);
  FillChar(AddressBlock, SizeOf(AddressBlock), 0);

  for Lane := 0 to Parallelism - 1 do
  begin
    BlockBytes := Blake2bLong(1024, AppendBytes(AppendBytes(H0, LE32(0)), LE32(Lane)));
    Move(BlockBytes[0], Mem[UInt64(Lane) * LaneLength][0], 1024);
    BlockBytes := Blake2bLong(1024, AppendBytes(AppendBytes(H0, LE32(1)), LE32(Lane)));
    Move(BlockBytes[0], Mem[UInt64(Lane) * LaneLength + 1][0], 1024);
  end;

  for Pass := 0 to Iterations - 1 do
    for Slice := 0 to 3 do
      for Lane := 0 to Parallelism - 1 do
        FillSegment(Pass, Slice, Lane);

  Final := Mem[LaneLength - 1];
  for Lane := 1 to Parallelism - 1 do
    for I := 0 to 127 do
      Final[I] := Final[I] xor Mem[UInt64(Lane) * LaneLength + LaneLength - 1][I];

  SetLength(FinalBytes, 1024);
  Move(Final[0], FinalBytes[0], 1024);
  Result := Blake2bLong(TagLength, FinalBytes);

  Mem := nil;
  FillChar(Final, SizeOf(Final), 0);
end;

end.

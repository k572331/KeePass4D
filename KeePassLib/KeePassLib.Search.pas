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

/// Entry search following KeePass 2.62 (PwGroup.Search.cs, simple mode):
/// the search string is split into terms (double quotes group words), every
/// term must match at least one searched field, a leading '-' negates a term.
unit KeePassLib.Search;

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, KeePassLib.Model;

type
  TPwSearchParams = record
    SearchString: string;
    InTitle, InUserName, InPassword, InUrl, InNotes: Boolean;
    /// Custom (non-standard) string fields, values.
    InOther: Boolean;
    InTags: Boolean;
    /// Names of custom fields.
    InStringNames: Boolean;
    InHistory: Boolean;
    /// Search subgroups too.
    Recursive: Boolean;
    /// Group (and its subtree) skipped, normally the recycle bin; may be nil.
    ExcludeGroup: TPwGroup;
    /// Skip entries in groups with EnableSearching = 'false' (inherited).
    RespectSearchingDisabled: Boolean;
    ExcludeExpired: Boolean;
    /// Defaults as in KeePass: title, user name, URL, notes, other, tags; no password.
    class function Default: TPwSearchParams; static;
  end;

function SplitSearchTerms(const S: string): TArray<string>;

/// Searches Group (nil = nothing). The result list is owned by the caller
/// but does not own the entries.
function SearchEntries(Group: TPwGroup; const P: TPwSearchParams): TList<TPwEntry>;

implementation

uses
  System.StrUtils;

class function TPwSearchParams.Default: TPwSearchParams;
begin
  Result := System.Default(TPwSearchParams);
  Result.InTitle := True;
  Result.InUserName := True;
  Result.InUrl := True;
  Result.InNotes := True;
  Result.InOther := True;
  Result.InTags := True;
  Result.Recursive := True;
  Result.RespectSearchingDisabled := True;
  Result.ExcludeExpired := False;
end;

function SplitSearchTerms(const S: string): TArray<string>;
var
  L: TList<string>;
  Sb: string;
  Quoted: Boolean;
  Ch: Char;
begin
  L := TList<string>.Create;
  try
    Sb := '';
    Quoted := False;
    for Ch in S do
    begin
      if CharInSet(Ch, [' ', #9, #13, #10]) and not Quoted then
      begin
        if Sb <> '' then
        begin
          L.Add(Sb);
          Sb := '';
        end;
      end
      else if Ch = '"' then
        Quoted := not Quoted
      else
        Sb := Sb + Ch;
    end;
    if Sb <> '' then L.Add(Sb);
    Result := L.ToArray;
  finally
    L.Free;
  end;
end;

function Contains(const Data, Term: string): Boolean;
begin
  Result := System.StrUtils.ContainsText(Data, Term);
end;

function SplitTags(const Tags: string): TArray<string>;
begin
  Result := Tags.Split([';', ',', ' '], TStringSplitOptions.ExcludeEmpty);
end;

function EntryMatches(E: TPwEntry; const Term: string; const P: TPwSearchParams): Boolean;
var
  S: TPwStringItem;
  T: string;
  H: TPwEntry;
begin
  Result := True;
  for S in E.Strings do
  begin
    if S.Key = 'Title' then
    begin
      if P.InTitle and Contains(S.Value.AsString, Term) then Exit;
    end
    else if S.Key = 'UserName' then
    begin
      if P.InUserName and Contains(S.Value.AsString, Term) then Exit;
    end
    else if S.Key = 'Password' then
    begin
      if P.InPassword and Contains(S.Value.AsString, Term) then Exit;
    end
    else if S.Key = 'URL' then
    begin
      if P.InUrl and Contains(S.Value.AsString, Term) then Exit;
    end
    else if S.Key = 'Notes' then
    begin
      if P.InNotes and Contains(S.Value.AsString, Term) then Exit;
    end
    else if P.InOther and Contains(S.Value.AsString, Term) then
      Exit;
    if P.InStringNames and Contains(S.Key, Term) then Exit;
  end;
  if P.InTags then
    for T in SplitTags(E.Tags) do
      if Contains(T, Term) then Exit;
  if P.InHistory then
    for H in E.History do
      if EntryMatches(H, Term, P) then Exit;
  Result := False;
end;

function SearchingEnabled(E: TPwEntry): Boolean;
var
  G: TPwGroup;
begin
  G := TPwGroup(E.Parent);
  while G <> nil do
  begin
    if SameText(G.EnableSearching, 'false') then Exit(False);
    if SameText(G.EnableSearching, 'true') then Exit(True);
    G := G.Parent;
  end;
  Result := True;
end;

procedure Collect(G: TPwGroup; const P: TPwSearchParams; Dest: TList<TPwEntry>);
var
  E: TPwEntry;
  Sub: TPwGroup;
begin
  if G = P.ExcludeGroup then Exit;
  for E in G.Entries do
    Dest.Add(E);
  if P.Recursive then
    for Sub in G.Groups do
      Collect(Sub, P, Dest);
end;

function SearchEntries(Group: TPwGroup; const P: TPwSearchParams): TList<TPwEntry>;
var
  All: TList<TPwEntry>;
  E: TPwEntry;
  Terms: TArray<string>;
  Term: string;
  Neg, Ok: Boolean;
begin
  Result := TList<TPwEntry>.Create;
  if Group = nil then Exit;
  All := TList<TPwEntry>.Create;
  try
    Collect(Group, P, All);
    Terms := SplitSearchTerms(P.SearchString);
    for E in All do
    begin
      if P.ExcludeExpired and E.Times.Expires and (E.Times.ExpiryTime <= NowUtc) then Continue;
      if P.RespectSearchingDisabled and not SearchingEnabled(E) then Continue;
      Ok := True;
      for Term in Terms do
      begin
        Neg := (Term.Length >= 2) and (Term[1] = '-');
        if Neg then
          Ok := not EntryMatches(E, Term.Substring(1), P)
        else
          Ok := EntryMatches(E, Term, P);
        if not Ok then Break;
      end;
      if Ok then Result.Add(E);
    end;
  finally
    All.Free;
  end;
end;

end.

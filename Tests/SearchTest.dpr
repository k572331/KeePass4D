program SearchTest;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Generics.Collections,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  KeePassLib.Search in '..\KeePassLib\KeePassLib.Search.pas';

var
  Fails: Integer;
  Root, Sub, Bin: TPwGroup;
  E1, E2, E3, E4: TPwEntry;

procedure Check(Cond: Boolean; const Msg: string);
begin
  if not Cond then
  begin
    Inc(Fails);
    Writeln('FAIL: ', Msg);
  end;
end;

function Count(G: TPwGroup; const P: TPwSearchParams): Integer;
var
  L: TList<TPwEntry>;
begin
  L := SearchEntries(G, P);
  try
    Result := L.Count;
  finally
    L.Free;
  end;
end;

function Q(const S: string): TPwSearchParams;
begin
  Result := TPwSearchParams.Default;
  Result.SearchString := S;
end;

var
  P: TPwSearchParams;
begin
  Fails := 0;
  Root := TPwGroup.Create;
  try
    Sub := Root.AddNewGroup('Sub');
    Bin := Root.AddNewGroup('Recycle Bin');
    E1 := Root.AddNewEntry;
    E1.Title := 'GitHub'; E1.UserName := 'Alice'; E1.URL := 'https://github.com';
    E1.Password := 'Secret123'; E1.Notes := 'work account'; E1.Tags := 'dev;work';
    E2 := Sub.AddNewEntry;
    E2.Title := 'Mail'; E2.UserName := 'bob'; E2.Notes := 'private';
    E2.SetString('Token', TProtectedValue.FromString('xyz-custom', True));
    E3 := Bin.AddNewEntry;
    E3.Title := 'Old github';
    E4 := Sub.AddNewEntry;
    E4.Title := 'Bank'; E4.UserName := 'bob';

    Check(Count(Root, Q('github')) = 2, 'case-insensitive, all groups');
    Check(Count(Root, Q('GITHUB')) = 2, 'upper case term');
    Check(Count(Sub, Q('github')) = 0, 'current group only subtree');
    P := Q('github'); P.Recursive := False;
    Check(Count(Root, P) = 1, 'non-recursive');
    P := Q('github'); P.ExcludeGroup := Bin;
    Check(Count(Root, P) = 1, 'skip recycle bin');
    Check(Count(Root, Q('secret123')) = 0, 'password not searched by default');
    P := Q('secret123'); P.InPassword := True;
    Check(Count(Root, P) = 1, 'password searched when enabled');
    Check(Count(Root, Q('xyz-custom')) = 1, 'custom field value');
    P := Q('token'); P.InStringNames := True;
    Check(Count(Root, P) = 1, 'custom field name');
    Check(Count(Root, Q('work')) = 1, 'notes/tags');
    P := Q('dev'); P.InNotes := False; P.InTitle := False;
    Check(Count(Root, P) = 1, 'tags only');
    P := Q('dev'); P.InTags := False;
    Check(Count(Root, P) = 0, 'tags disabled');
    Check(Count(Root, Q('bob mail')) = 1, 'AND of terms across fields');
    Check(Count(Root, Q('bob -mail')) = 1, 'negated term');
    Check(Count(Root, Q('"work account"')) = 1, 'quoted phrase');
    Check(Count(Root, Q('work  account')) = 1, 'two terms');
    Check(Count(Root, Q('nomatchxyz')) = 0, 'no match');
    Check(Count(Root, Q('')) = 4, 'empty search returns all');
    Check(Length(SplitSearchTerms('a "b c"  d')) = 3, 'split terms');
    Bin.EnableSearching := 'false';
    Check(Count(Root, Q('github')) = 1, 'EnableSearching=false respected');
    P := Q('github'); P.RespectSearchingDisabled := False;
    Check(Count(Root, P) = 2, 'EnableSearching ignored on request');
    E1.CreateBackup(10, -1);
    E1.Password := 'Changed';
    P := Q('secret123'); P.InPassword := True; P.InHistory := True;
    Check(Count(Root, P) = 1, 'history');
  finally
    Root.Free;
  end;
  if Fails = 0 then Writeln('SearchTest: OK') else Writeln('SearchTest: ', Fails, ' failure(s)');
  ExitCode := Ord(Fails > 0);
end.

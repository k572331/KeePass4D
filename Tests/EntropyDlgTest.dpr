program EntropyDlgTest;

{$APPTYPE CONSOLE}

// Entropy dialog: clicking OK must close it with mrOk, Cancel with mrCancel.

uses
  System.SysUtils, System.Classes, Winapi.Windows, Vcl.Forms, Vcl.StdCtrls,
  Vcl.ExtCtrls,
  KeePassLib.Model in '..\KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Crypto in '..\KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in '..\KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Keys in '..\KeePassLib\KeePassLib.Keys.pas',
  KeePassLib.Wincrypt in '..\KeePassLib\KeePassLib.Wincrypt.pas',
  System.Security.Cryptography in '..\KeePassLib\System.Security.Cryptography.pas',
  KeePassLib.BCrypt in '..\KeePassLib\KeePassLib.BCrypt.pas',
  KeePassLib.Search in '..\KeePassLib\KeePassLib.Search.pas',
  KeePassLib.PwGen in '..\KeePassLib\KeePassLib.PwGen.pas',
  PwGenUnit in '..\Forms\PwGenUnit.pas',
  EditUnit in '..\Forms\EditUnit.pas';

type
  TClicker = class
    Caption: string;
    Fired: Boolean;
    procedure Tick(Sender: TObject);
  end;

procedure TClicker.Tick(Sender: TObject);
var
  I: Integer;
  F: TForm;
begin
  (Sender as TTimer).Enabled := False;
  F := Screen.ActiveForm;
  if F = nil then Exit;
  for I := 0 to F.ComponentCount - 1 do
    if (F.Components[I] is TButton) and (TButton(F.Components[I]).Caption = Caption) then
    begin
      Fired := True;
      TButton(F.Components[I]).Click;
      Exit;
    end;
end;

var
  Fails: Integer = 0;

procedure Run(const Btn: string; Expected: Boolean);
var
  C: TClicker;
  T: TTimer;
  Ent: TBytes;
  R: Boolean;
begin
  C := TClicker.Create;
  T := TTimer.Create(nil);
  try
    C.Caption := Btn;
    T.Interval := 300;
    T.OnTimer := C.Tick;
    R := CollectEntropyDialog(nil, Ent);
    if C.Fired and (R = Expected) then
      WriteLn('PASS ', Btn)
    else
    begin
      WriteLn('FAIL ', Btn);
      Inc(Fails);
    end;
  finally
    T.Free;
    C.Free;
  end;
end;

begin
  Application.Initialize;
  Run('OK', True);
  Run('Cancel', False);
  if Fails > 0 then Halt(1);
end.

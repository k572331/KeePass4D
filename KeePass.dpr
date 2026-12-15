program KeePass;

uses
  Vcl.Forms,
  MainUnit in 'MainUnit.pas' {MainForm},
  KeePassLib in 'KeePassLib\KeePassLib.pas',
  KeePassLib.Wincrypt in 'KeePassLib\KeePassLib.Wincrypt.pas',
  System.Security.Cryptography in 'KeePassLib\System.Security.Cryptography.pas',
  KeePassLib.BCrypt in 'KeePassLib\KeePassLib.BCrypt.pas',
  KeePassLib.Crypto in 'KeePassLib\KeePassLib.Crypto.pas',
  KeePassLib.Argon2 in 'KeePassLib\KeePassLib.Argon2.pas',
  KeePassLib.Model in 'KeePassLib\KeePassLib.Model.pas',
  KeePassLib.Keys in 'KeePassLib\KeePassLib.Keys.pas',
  PasswordUnit in 'Forms\PasswordUnit.pas' {PasswordForm},
  EditUnit in 'Forms\EditUnit.pas',
  DbSettingsUnit in 'Forms\DbSettingsUnit.pas',
  KeePassLib.Search in 'KeePassLib\KeePassLib.Search.pas',
  KeePassLib.EntryList in 'KeePassLib\KeePassLib.EntryList.pas',
  KeePassLib.Move in 'KeePassLib\KeePassLib.Move.pas',
  KeePassLib.Merge in 'KeePassLib\KeePassLib.Merge.pas',
  ColumnsUnit in 'Forms\ColumnsUnit.pas',
  EntryListUi in 'Forms\EntryListUi.pas',
  ImportExportUnit in 'Forms\ImportExportUnit.pas',
  KeePassLib.Export in 'KeePassLib\KeePassLib.Export.pas',
  KeePassLib.Import in 'KeePassLib\KeePassLib.Import.pas',
  KeePassLib.Undo in 'KeePassLib\KeePassLib.Undo.pas',
  KeePassLib.PwGen in 'KeePassLib\KeePassLib.PwGen.pas',
  PwGenUnit in 'Forms\PwGenUnit.pas',
  KeePassSettings in 'KeePassSettings.pas',
  OptionsUnit in 'Forms\OptionsUnit.pas',
  KeePassLib.FileGuard in 'KeePassLib\KeePassLib.FileGuard.pas',
  KeePassLib.History in 'KeePassLib\KeePassLib.History.pas',
  FileSafetyUnit in 'Forms\FileSafetyUnit.pas';

{$R *.res}

begin
  Application.Initialize;
  Application.MainFormOnTaskbar := True;
  Application.CreateForm(TMainForm, MainForm);
  Application.Run;
end.

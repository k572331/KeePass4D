object PasswordForm: TPasswordForm
  Left = 0
  Top = 0
  BorderStyle = bsDialog
  Caption = 'Open database'
  ClientHeight = 160
  ClientWidth = 385
  Color = clBtnFace
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -11
  Font.Name = 'Tahoma'
  Font.Style = []
  OldCreateOrder = False
  Position = poMainFormCenter
  PixelsPerInch = 96
  TextHeight = 13
  object lblPassword: TLabel
    Left = 8
    Top = 8
    Width = 79
    Height = 13
    Caption = 'Enter password:'
  end
  object edPassword: TMaskEdit
    Left = 8
    Top = 27
    Width = 369
    Height = 21
    PasswordChar = '*'
    TabOrder = 0
    Text = ''
  end
  object lblKeyFile: TLabel
    Left = 8
    Top = 54
    Width = 110
    Height = 13
    Caption = 'Key file (optional):'
  end
  object edKeyFile: TEdit
    Left = 8
    Top = 69
    Width = 288
    Height = 21
    TabOrder = 3
  end
  object btnBrowse: TButton
    Left = 302
    Top = 67
    Width = 75
    Height = 25
    Caption = '&Browse...'
    TabOrder = 4
    OnClick = btnBrowseClick
  end
  object chkUserAccount: TCheckBox
    Left = 8
    Top = 98
    Width = 369
    Height = 17
    Caption = 'Windows &user account'
    TabOrder = 5
  end
  object dlgKeyFile: TOpenDialog
    Filter = 'Key files (*.key;*.keyx)|*.key;*.keyx|All files (*.*)|*.*'
    Left = 336
    Top = 8
  end
  object btnOK: TButton
    Left = 216
    Top = 125
    Width = 75
    Height = 25
    Caption = '&OK'
    Default = True
    ModalResult = 1
    TabOrder = 1
  end
  object btnCancel: TButton
    Left = 302
    Top = 125
    Width = 75
    Height = 25
    Cancel = True
    Caption = '&Cancel'
    ModalResult = 2
    TabOrder = 2
  end
end

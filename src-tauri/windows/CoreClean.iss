#define AppName "CoreClean"
#ifndef AppVersion
  #error Pass /DAppVersion using build-inno.ps1.
#endif
#ifndef AppWindowsVersion
  #error Pass /DAppWindowsVersion using build-inno.ps1.
#endif
#define AppPublisher "CoreClean"
#define AppExeName "coreclean.exe"

[Setup]
AppId=CoreClean
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\CoreClean
DefaultGroupName=CoreClean
UninstallDisplayName=CoreClean
UninstallDisplayIcon={app}\{#AppExeName}
SetupIconFile=..\icons\icon.ico
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
WizardStyle=modern dark hidebevels includetitlebar
WizardSizePercent=135
WizardBackImageFile=assets\coreclean-wizard-2x.bmp,assets\coreclean-wizard.bmp
WizardBackImageFileDynamicDark=assets\coreclean-wizard-2x.bmp,assets\coreclean-wizard.bmp
WizardBackColor=#1A1A1A
WizardImageFile=
WizardSmallImageFile=
WizardImageStretch=yes
DisableProgramGroupPage=yes
DisableWelcomePage=yes
OutputBaseFilename=CoreClean_{#AppVersion}_v9_VoiceStyle-setup
Compression=lzma2
SolidCompression=yes
Uninstallable=yes
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#AppWindowsVersion}
VersionInfoProductVersion={#AppWindowsVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoProductName=CoreClean
VersionInfoCompany=CoreClean
VersionInfoDescription=CoreClean Setup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\target\release\coreclean.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\CoreClean"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\CoreClean"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Code]
const
  WebView2BootstrapperUrl = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703';
  WebView2BootstrapperName = 'MicrosoftEdgeWebview2Setup.exe';
  WebView2RegistryKey = 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

var
  WebView2Missing: Boolean;
  BackFace: TNewStaticText;
  BackFaceText: TNewStaticText;
  NextFace: TNewStaticText;
  NextFaceText: TNewStaticText;
  CancelFace: TNewStaticText;
  CancelFaceText: TNewStaticText;

function CreateRoundRectRgn(
  LeftRect, TopRect, RightRect, BottomRect, EllipseWidth, EllipseHeight: Integer
): THandle;
  external 'CreateRoundRectRgn@gdi32.dll stdcall';

function SetWindowRgn(WindowHandle: HWND; RegionHandle: THandle; Redraw: BOOL): Integer;
  external 'SetWindowRgn@user32.dll stdcall';

function SendMessageW(WindowHandle: HWND; Message: UINT; WParam: Longint; LParam: Longint): Longint;
  external 'SendMessageW@user32.dll stdcall';

function SetWindowTheme(WindowHandle: HWND; SubAppName, SubIdList: String): Longint;
  external 'SetWindowTheme@uxtheme.dll stdcall';

function IsUsableWebView2Version(const Version: String): Boolean;
begin
  Result := (Trim(Version) <> '') and (Trim(Version) <> '0.0.0.0');
end;

function IsRuntimeAtRegistryKey(const RootKey: Integer; const SubKey: String): Boolean;
var
  Version: String;
begin
  Version := '';
  Result := RegQueryStringValue(RootKey, SubKey, 'pv', Version);
  if Result then
    Result := IsUsableWebView2Version(Version);
end;

function IsWebView2Installed: Boolean;
begin
  Result :=
    IsRuntimeAtRegistryKey(HKLM32, WebView2RegistryKey) or
    IsRuntimeAtRegistryKey(HKLM64, WebView2RegistryKey) or
    IsRuntimeAtRegistryKey(HKCU, WebView2RegistryKey);
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  if ProgressMax > 0 then
    WizardForm.StatusLabel.Caption := Format('Downloading WebView2... %d%%', [(Progress * 100) div ProgressMax])
  else
    WizardForm.StatusLabel.Caption := 'Downloading WebView2...';
  WizardForm.StatusLabel.Update;
  Result := True;
end;

function VerifyWebView2Bootstrapper(const FileName: String): Boolean;
var
  QuotedPath, Parameters: String;
  ResultCode: Integer;
begin
  QuotedPath := FileName;
  StringChangeEx(QuotedPath, '''', '''''', True);
  Parameters := '-NoProfile -NonInteractive -Command "' +
    '$signature = Get-AuthenticodeSignature -LiteralPath ''' + QuotedPath + '''; ' +
    'if ($signature.Status -eq ''Valid'' -and ' +
    '$signature.SignerCertificate.Subject -match ''(^|,\s*)O=Microsoft Corporation(,|$)'') { exit 0 }; exit 1"';
  Result := False;
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Parameters, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode = 0;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  BootstrapperPath: String;
  ResultCode: Integer;
begin
  if (CurStep <> ssPostInstall) or not WebView2Missing or IsWebView2Installed then
    Exit;

  WizardForm.ProgressGauge.Style := npbstMarquee;
  try
    OnDownloadProgress('', '', 0, 0);
    try
      DownloadTemporaryFile(WebView2BootstrapperUrl, WebView2BootstrapperName, '', @OnDownloadProgress);
    except
      MsgBox('Unable to download the Microsoft Edge WebView2 Runtime installer.' + #13#10 +
        GetExceptionMessage + #13#10 + 'CoreClean requires WebView2 to start.', mbError, MB_OK);
      Exit;
    end;

    BootstrapperPath := ExpandConstant('{tmp}\') + WebView2BootstrapperName;
    WizardForm.StatusLabel.Caption := 'Verifying the WebView2 installer...';
    WizardForm.StatusLabel.Update;
    if not VerifyWebView2Bootstrapper(BootstrapperPath) then
    begin
      MsgBox('The WebView2 installer could not be verified as signed by Microsoft. ' +
        'CoreClean requires WebView2 to start.', mbError, MB_OK);
      Exit;
    end;

    WizardForm.StatusLabel.Caption := 'Installing Microsoft Edge WebView2 Runtime...';
    WizardForm.StatusLabel.Update;
    if not Exec(BootstrapperPath, '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      MsgBox('Unable to start the WebView2 installer. ' + SysErrorMessage(ResultCode) +
        ' CoreClean requires WebView2 to start.', mbError, MB_OK)
    else if ResultCode <> 0 then
      MsgBox(Format('WebView2 installation failed with exit code %d.', [ResultCode]) +
        ' CoreClean requires WebView2 to start.', mbError, MB_OK);
  finally
    WizardForm.ProgressGauge.Style := npbstNormal;
  end;
end;

procedure ApplyProgressColors;
begin
  WizardForm.ProgressGauge.StyleElements := [];
  SetWindowTheme(WizardForm.ProgressGauge.Handle, ' ', ' ');
  SendMessageW(WizardForm.ProgressGauge.Handle, $0409, 0, StrToColor('#08A8E2'));
  SendMessageW(WizardForm.ProgressGauge.Handle, $0401, 0, StrToColor('#3A3A3A'));
  WizardForm.ProgressGauge.Invalidate;
end;

procedure RoundControl(Control: TWinControl);
var
  RegionHandle: THandle;
begin
  RegionHandle := CreateRoundRectRgn(0, 0, Control.Width + 1, Control.Height + 1, 10, 10);
  if RegionHandle <> 0 then
    SetWindowRgn(Control.Handle, RegionHandle, True);
end;

procedure BackFaceClick(Sender: TObject);
begin
  WizardForm.BackButton.OnClick(nil);
end;

procedure NextFaceClick(Sender: TObject);
begin
  WizardForm.NextButton.OnClick(nil);
end;

procedure CancelFaceClick(Sender: TObject);
begin
  WizardForm.CancelButton.OnClick(nil);
end;

procedure CreateButtonFace(
  var Face: TNewStaticText;
  var FaceText: TNewStaticText;
  Button: TNewButton;
  const FaceColor: TColor;
  ClickHandler: TNotifyEvent
);
begin
  Face := TNewStaticText.Create(WizardForm);
  Face.Parent := Button.Parent;
  Face.SetBounds(Button.Left, Button.Top, Button.Width, Button.Height);
  Face.Anchors := Button.Anchors;
  Face.AutoSize := False;
  Face.WordWrap := False;
  Face.ShowAccelChar := False;
  Face.Caption := '';
  Face.Color := FaceColor;
  Face.StyleElements := [];
  Face.Cursor := crHand;
  Face.OnClick := ClickHandler;
  RoundControl(Face);

  FaceText := TNewStaticText.Create(WizardForm);
  FaceText.Parent := Face;
  FaceText.SetBounds(
    ScaleX(4),
    (Face.Height - ScaleY(16)) div 2,
    Face.Width - ScaleX(8),
    ScaleY(16)
  );
  FaceText.Alignment := taCenter;
  FaceText.AutoSize := False;
  FaceText.WordWrap := False;
  FaceText.ShowAccelChar := False;
  FaceText.Color := FaceColor;
  FaceText.Font.Name := 'Segoe UI';
  FaceText.Font.Size := 9;
  FaceText.Font.Style := [fsBold];
  FaceText.Font.Color := clWhite;
  FaceText.StyleElements := [];
  FaceText.Cursor := crHand;
  FaceText.OnClick := ClickHandler;
  Face.BringToFront;
end;

function RemoveMnemonicMarkers(const Value: String): String;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(Value) do
    if Value[I] <> '&' then
      Result := Result + Value[I];
end;

procedure UpdateButtonFaces;
begin
  if BackFace <> nil then begin
    BackFaceText.Caption := RemoveMnemonicMarkers(WizardForm.BackButton.Caption);
    BackFace.Visible := WizardForm.BackButton.Visible;
    BackFace.Enabled := WizardForm.BackButton.Enabled;
    BackFaceText.Visible := WizardForm.BackButton.Visible;
    BackFaceText.Enabled := WizardForm.BackButton.Enabled;
  end;

  if NextFace <> nil then begin
    NextFaceText.Caption := RemoveMnemonicMarkers(WizardForm.NextButton.Caption);
    NextFace.Visible := WizardForm.NextButton.Visible;
    NextFace.Enabled := WizardForm.NextButton.Enabled;
    NextFaceText.Visible := WizardForm.NextButton.Visible;
    NextFaceText.Enabled := WizardForm.NextButton.Enabled;
  end;

  if CancelFace <> nil then begin
    CancelFaceText.Caption := RemoveMnemonicMarkers(WizardForm.CancelButton.Caption);
    CancelFace.Visible := WizardForm.CancelButton.Visible;
    CancelFace.Enabled := WizardForm.CancelButton.Enabled;
    CancelFaceText.Visible := WizardForm.CancelButton.Visible;
    CancelFaceText.Enabled := WizardForm.CancelButton.Enabled;
  end;
end;

procedure StyleWelcomePage;
var
  ContentLeft: Integer;
  ContentWidth: Integer;
begin
  ContentLeft := ScaleX(205);
  ContentWidth := WizardForm.InnerPage.ClientWidth - ContentLeft - ScaleX(30);

  WizardForm.WelcomeLabel1.Caption := 'CoreClean - Take control of your disk!';
  WizardForm.WelcomeLabel1.SetBounds(ContentLeft, ScaleY(80), ContentWidth, ScaleY(28));
  WizardForm.WelcomeLabel1.Font.Name := 'Segoe UI Semibold';
  WizardForm.WelcomeLabel1.Font.Size := 12;
  WizardForm.WelcomeLabel1.Font.Style := [fsBold];
  WizardForm.WelcomeLabel1.Font.Color := clWhite;
  WizardForm.WelcomeLabel1.Color := StrToColor('#1A1A1A');
  WizardForm.WelcomeLabel1.StyleElements := [];

  WizardForm.WelcomeLabel2.Caption :=
    'Analyze and visualize disk usage, then safely clean selected files.' + #13#10#13#10 +
    'Install CoreClean by clicking Next.';
  WizardForm.WelcomeLabel2.SetBounds(ContentLeft, ScaleY(116), ContentWidth, ScaleY(76));
  WizardForm.WelcomeLabel2.Font.Name := 'Segoe UI';
  WizardForm.WelcomeLabel2.Font.Size := 9;
  WizardForm.WelcomeLabel2.Font.Color := clWhite;
  WizardForm.WelcomeLabel2.Color := StrToColor('#1A1A1A');
  WizardForm.WelcomeLabel2.StyleElements := [];
end;

procedure LayoutContentColumn;
var
  ContentLeft: Integer;
  ContentWidth: Integer;
begin
  ContentLeft := ScaleX(205);
  ContentWidth := WizardForm.InnerPage.ClientWidth - ContentLeft - ScaleX(30);
  WizardForm.InnerNotebook.SetBounds(
    ContentLeft,
    WizardForm.InnerNotebook.Top,
    ContentWidth,
    WizardForm.InnerNotebook.Height
  );

  WizardForm.StatusLabel.SetBounds(ContentLeft, ScaleY(58), ContentWidth, ScaleY(18));
  WizardForm.FilenameLabel.SetBounds(ContentLeft, ScaleY(80), ContentWidth, ScaleY(18));
  WizardForm.ProgressGauge.SetBounds(ContentLeft, ScaleY(104), ContentWidth, ScaleY(20));
  WizardForm.StatusLabel.Visible := False;
  WizardForm.FilenameLabel.Visible := False;
  WizardForm.ProgressGauge.Visible := False;
  ApplyProgressColors;
end;

procedure InitializeWizard;
begin
  WebView2Missing := not IsWebView2Installed;
  WizardForm.Caption := 'Setup - CoreClean';
  WizardForm.PageNameLabel.Font.Name := 'Segoe UI';
  WizardForm.PageNameLabel.Font.Color := clWhite;
  WizardForm.PageDescriptionLabel.Font.Name := 'Segoe UI';
  WizardForm.PageDescriptionLabel.Font.Color := clWhite;
  WizardForm.StatusLabel.Font.Name := 'Segoe UI';
  WizardForm.StatusLabel.Font.Color := clWhite;
  WizardForm.FilenameLabel.Font.Name := 'Segoe UI';
  WizardForm.FilenameLabel.Font.Color := clWhite;
  WizardForm.WelcomeLabel1.Color := StrToColor('#1A1A1A');
  WizardForm.WelcomeLabel2.Color := StrToColor('#1A1A1A');

  LayoutContentColumn;
  WizardForm.SelectDirBitmapImage.Visible := False;
  WizardForm.SelectDirLabel.Left := WizardForm.SelectDirBitmapImage.Left;
  WizardForm.SelectDirLabel.Width := WizardForm.DirEdit.Width + WizardForm.DirBrowseButton.Width + ScaleX(8);
  CreateButtonFace(BackFace, BackFaceText, WizardForm.BackButton, StrToColor('#535353'), @BackFaceClick);
  CreateButtonFace(NextFace, NextFaceText, WizardForm.NextButton, StrToColor('#08A8E2'), @NextFaceClick);
  CreateButtonFace(CancelFace, CancelFaceText, WizardForm.CancelButton, StrToColor('#535353'), @CancelFaceClick);
  UpdateButtonFaces;
  StyleWelcomePage;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  UpdateButtonFaces;
  WizardForm.StatusLabel.Visible := CurPageID = wpInstalling;
  WizardForm.FilenameLabel.Visible := CurPageID = wpInstalling;
  WizardForm.ProgressGauge.Visible := CurPageID = wpInstalling;
  if CurPageID = wpWelcome then
    StyleWelcomePage;
  if CurPageID = wpInstalling then
    ApplyProgressColors;
end;

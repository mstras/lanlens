; LANLens for Windows: a per-user installer (no admin prompt).
; Installs to %LOCALAPPDATA%\Programs\LANLens, adds a Start menu entry (and optionally a
; desktop shortcut and "open at sign-in"), and registers in Settings > Apps for uninstall.
; The in-app updater replaces LANLens.exe in this folder, so it stays up to date.
; Built in CI: ISCC /DAppVersion=1.2.3 packaging\windows\LANLens.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId=LANLens
AppName=LANLens
AppVersion={#AppVersion}
AppVerName=LANLens {#AppVersion}
AppPublisher=LANLens
AppPublisherURL=https://github.com/mstras/lanlens
AppSupportURL=https://github.com/mstras/lanlens/issues
AppUpdatesURL=https://github.com/mstras/lanlens/releases
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\LANLens
DisableDirPage=auto
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=LANLens-Setup-windows-amd64
SetupIconFile=..\icons\icon.ico
UninstallDisplayIcon={app}\LANLens.exe
UninstallDisplayName=LANLens
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "startup"; Description: "Open LANLens when I sign in to Windows"; Flags: unchecked

[Files]
Source: "..\..\dist\LANLens-Desktop-windows-amd64.exe"; DestDir: "{app}"; DestName: "LANLens.exe"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\LANLens"; Filename: "{app}\LANLens.exe"; AppUserModelID: "LANLens.Desktop"
Name: "{autodesktop}\LANLens"; Filename: "{app}\LANLens.exe"; AppUserModelID: "LANLens.Desktop"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LANLens"; ValueData: """{app}\LANLens.exe"""; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\LANLens.exe"; Description: "Open LANLens"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{app}\LANLens.exe.old*"
Type: files; Name: "{app}\LANLens.exe.new*"

[Code]
function ScannerInstalled(): Boolean;
var
  rc: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\schtasks.exe'), '/Query /TN "LANLens Agent"', '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0);
end;

{ The background scanner is a scheduled task that runs LANLens.exe from this folder as
  SYSTEM. Offer to remove it (needs admin, so Windows asks) before the files go. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  rc: Integer;
begin
  if (CurUninstallStep = usUninstall) and ScannerInstalled() then
    if SuppressibleMsgBox('The LANLens background scanner is installed. Remove it too?' + #13#10 + 'Windows will ask for permission.',
        mbConfirmation, MB_YESNO, IDYES) = IDYES then
      ShellExec('runas', ExpandConstant('{app}\LANLens.exe'), 'service uninstall', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;

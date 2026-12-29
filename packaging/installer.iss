; ProxyLens Windows Installer (Inno Setup 6)
#ifndef MyAppVersion
  #define MyAppVersion "1.0.1"
#endif

#define MyAppName "ProxyLens"
#define MyAppDisplayName "ProxyLens (通不通)"
#define MyAppExeName "ProxyLens.exe"
#define MyAppPublisher "FuzzyLogic112"
#define MyAppURL "https://github.com/FuzzyLogic112/proxylens"

[Setup]
AppId={{8E9B3D12-5C41-4A7B-9F2E-71A4C0E8D219}
AppName={#MyAppDisplayName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
DefaultDirName={autopf}\ProxyLens
DefaultGroupName={#MyAppDisplayName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist\release
OutputBaseFilename=ProxyLens-v{#MyAppVersion}-Windows-x64-Setup
SetupIconFile=app.ico
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "..\dist\ProxyLens\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppDisplayName}"; Flags: nowait postinstall skipifsilent

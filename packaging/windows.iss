[Setup]
AppId=CyberSentinel.Desktop
AppName=CyberSentinel
AppVersion=1.0.0b2
VersionInfoVersion=1.0.0.2
VersionInfoProductName=CyberSentinel
DefaultDirName={localappdata}\Programs\CyberSentinel
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
WizardStyle=modern
SetupIconFile=..\sentinel\icon.ico
UninstallDisplayIcon={app}\CyberSentinel.exe
OutputDir=..\dist
OutputBaseFilename=CyberSentinel-Setup
Compression=lzma2
SolidCompression=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\CyberSentinel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\CyberSentinel"; Filename: "{app}\CyberSentinel.exe"
Name: "{userdesktop}\CyberSentinel"; Filename: "{app}\CyberSentinel.exe"; Tasks: desktopicon

[Setup]
AppId=CyberSentinel.Desktop
AppName=CyberSentinel
AppVersion=1.0.0b3
VersionInfoVersion=1.0.0.3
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

[InstallDelete]
#include "..\build\retire.iss"

[Code]
function LegacyMatch(RelativeName, ExpectedHash: String): Boolean;
var
  Target: String;
begin
  Target := ExpandConstant('{app}\') + RelativeName;
  Result := False;
  if FileExists(Target) then
    Result := CompareText(GetSHA256OfFile(Target), ExpectedHash) = 0;
end;

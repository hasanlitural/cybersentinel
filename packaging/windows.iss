[Setup]
; Preserve the original upgrade identity.
AppId=CyberSentinel.Desktop
AppVerName=Siftwarden 1.0 Beta 6
AppName=Siftwarden
AppVersion=1.0.0b6
VersionInfoVersion=1.0.0.6
VersionInfoProductName=Siftwarden
DefaultDirName={localappdata}\Programs\Siftwarden
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
WizardStyle=modern
SetupIconFile=..\sentinel\icon.ico
UninstallDisplayIcon={app}\Siftwarden.exe
OutputDir=..\dist
OutputBaseFilename=Siftwarden-Setup
Compression=lzma2
SolidCompression=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\Siftwarden\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Siftwarden"; Filename: "{app}\Siftwarden.exe"
Name: "{userdesktop}\Siftwarden"; Filename: "{app}\Siftwarden.exe"; Tasks: desktopicon

[InstallDelete]
Type: files; Name: "{app}\CyberSentinel.exe"; Check: LegacyMatch('CyberSentinel.exe', '79fc58eaadce71be8c024659da30fdd4e044abd431e51cbeb34d1ce628427a7a')
Type: files; Name: "{app}\CyberSentinel.exe"; Check: LegacyMatch('CyberSentinel.exe', '8192f27a7b566b9c8d125f4c1c2f68e4850cb92c81eb8635e1cca77994fd8b93')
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

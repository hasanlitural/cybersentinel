[Setup]
AppId=Siftwarden.Offline.B7
AppName=Siftwarden
AppVerName=Siftwarden 1.0 Beta 7 (offline)
AppVersion=1.0.0b7
VersionInfoVersion=1.0.0.7
DefaultDirName={localappdata}\Programs\Siftwarden-Offline
DisableDirPage=no
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
AllowUNCPath=no
AllowNetworkDrive=no
WizardStyle=modern
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\icon.ico
OutputDir=ready
OutputBaseFilename=Siftwarden-Setup
Compression=lzma2/fast
SolidCompression=yes
LicenseFile=LICENSE
InfoBeforeFile=offline.txt

[Files]
Source: "windows-py314.urls"; DestDir: "{app}\notices"
Source: "windows-py314.lock"; DestDir: "{app}\notices"
Source: "LGPL-3"; DestDir: "{app}\notices"
Source: "GPL-3"; DestDir: "{app}\notices"
Source: "stage\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs
Source: "icon.ico"; DestDir: "{app}"
Source: "LICENSE"; DestDir: "{app}"; DestName: "Siftwarden-LICENSE.txt"

[Icons]
Name: "{userprograms}\Siftwarden Offline"; Filename: "{app}\pythonw.exe"; Parameters: "-I -B -m sentinel.desktop"; WorkingDir: "{app}"; IconFilename: "{app}\icon.ico"

[Run]
Filename: "{app}\pythonw.exe"; Parameters: "-I -B -m sentinel.desktop"; WorkingDir: "{app}"; Description: "Open Siftwarden"; Flags: postinstall nowait skipifsilent

[Code]
#include "destination.iss"
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := DestinationError;
  if Result <> '' then Log(Result);
end;

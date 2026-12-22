[Setup]
AppName=Siftwarden offline installer builder
AppVersion=1.0.0b7
Uninstallable=no
UsePreviousAppDir=no
DefaultDirName={userdocs}\Siftwarden offline kit
DisableDirPage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
AllowUNCPath=no
AllowNetworkDrive=no
DisableProgramGroupPage=yes
WizardStyle=modern
SetupIconFile=..\sentinel\icon.ico
InfoBeforeFile=maker.txt
LicenseFile=..\LICENSE
OutputDir=..\builder
OutputBaseFilename=Siftwarden-Build-Offline

[Messages]
ButtonInstall=&Build
WizardReady=Ready to build
ReadyLabel1=Create the offline installer in the following folder.
WizardInstalling=Building the offline installer
FinishedLabelNoIcons=The offline installer and SHA-256 checksum are ready in the selected folder.

[Files]
Source: "windows-py314.urls"; Flags: dontcopy
Source: "windows-py314.lock"; Flags: dontcopy
Source: "notices\LGPL-3"; Flags: dontcopy
Source: "notices\GPL-3"; Flags: dontcopy
Source: "..\build\Unpack.exe"; Flags: dontcopy
Source: "..\build\project.whl"; Flags: dontcopy
Source: "..\sentinel\icon.ico"; Flags: dontcopy
Source: "..\LICENSE"; Flags: dontcopy
Source: "offline.iss"; Flags: dontcopy
Source: "offline.txt"; Flags: dontcopy
Source: "destination.iss"; Flags: dontcopy
Source: "{tmp}\ready\Siftwarden-Setup.exe"; DestDir: "{app}"; Flags: external
Source: "{tmp}\ready\SHA256SUMS"; DestDir: "{app}"; Flags: external

[Code]
#include "destination.iss"
var
  DownloadPage: TDownloadWizardPage;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage('Preparing the offline installer',
    'Verifying publisher downloads', nil);
end;

procedure RunTool(ProgramName, Arguments, Description: String);
var
  Status: Integer;
begin
  DownloadPage.SetText(Description, 'Keep this window open until the build finishes.');
  if not ExecAndLogOutput(ExpandConstant('{tmp}\') + ProgramName, Arguments,
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, Status, nil) or
    (Status <> 0) then RaiseException(Description + ' failed. Restart the builder.');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Output, Digest: String;
begin
  Result := DestinationError;
  if Result <> '' then Exit;
  DownloadPage.Clear;
  DownloadPage.Add('https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-amd64.zip',
    'python.zip', '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964');
  DownloadPage.Add('https://www.sqlite.org/2026/sqlite-dll-win-x64-3550000.zip',
    'sqlite.zip', '7a33322371a02704554eace07eeb93d05f424533bd58ca4208c982d944e5e046');
  #include "..\build\wheels.iss"
  DownloadPage.Add('https://github.com/jrsoftware/issrc/releases/download/is-6_7_1/innosetup-6.7.1.exe',
    'compiler.exe', '4d11e8050b6185e0d49bd9e8cc661a7a59f44959a621d31d11033124c4e8a7b0');
  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
      ExtractTemporaryFile('windows-py314.urls');
      ExtractTemporaryFile('windows-py314.lock');
      ExtractTemporaryFile('LGPL-3');
      ExtractTemporaryFile('GPL-3');
      ExtractTemporaryFile('Unpack.exe');
      ExtractTemporaryFile('project.whl');
      ExtractTemporaryFile('LICENSE');
      ExtractTemporaryFile('icon.ico');
      ExtractTemporaryFile('offline.iss');
      ExtractTemporaryFile('offline.txt');
      ExtractTemporaryFile('destination.iss');
      RunTool('Unpack.exe', '', 'Preparing verified packages');
      RunTool('stage\python.exe', '-I -B -m sentinel.desktop --smoke', 'Testing the private runtime');
      RunTool('compiler.exe', '/CURRENTUSER /PORTABLE=1 /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR="' +
        ExpandConstant('{tmp}\tools') + '"', 'Preparing the temporary compiler');
      RunTool('tools\ISCC.exe', '/Qp offline.iss', 'Compressing the offline installer');
      Output := ExpandConstant('{tmp}\ready\');
      Digest := GetSHA256OfFile(Output + 'Siftwarden-Setup.exe');
      if not SaveStringToFile(Output + 'SHA256SUMS', Digest + '  Siftwarden-Setup.exe' + #13#10, False)
        then RaiseException('Could not write the installer checksum.');
    except
      Result := GetExceptionMessage;
    end;
  finally
    DownloadPage.Hide;
  end;
end;

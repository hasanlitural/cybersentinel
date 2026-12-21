; The online edition has its own install directory and uninstall record.
[Setup]
AppId=Siftwarden.Online.B7
AppName=Siftwarden
AppVerName=Siftwarden 1.0 Beta 7 (online setup)
AppVersion=1.0.0b7
VersionInfoVersion=1.0.0.7
DefaultDirName={localappdata}\Programs\Siftwarden-B7
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
WizardStyle=modern
SetupIconFile=..\sentinel\icon.ico
UninstallDisplayIcon={app}\icon.ico
OutputDir=..\online
OutputBaseFilename=Siftwarden-Setup
ExtraDiskSpaceRequired=1572864000
InfoBeforeFile=online.txt
LicenseFile=..\LICENSE

[Files]
Source: "..\build\Unpack.exe"; Flags: dontcopy
Source: "..\build\project.whl"; Flags: dontcopy
Source: "..\sentinel\icon.ico"; DestDir: "{app}"
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "Siftwarden-LICENSE.txt"
Source: "{tmp}\stage\*"; DestDir: "{app}"; Flags: external recursesubdirs ignoreversion

[Icons]
Name: "{userprograms}\Siftwarden Beta 7"; Filename: "{app}\pythonw.exe"; Parameters: "-I -B -m sentinel.desktop"; WorkingDir: "{app}"; IconFilename: "{app}\icon.ico"

[Run]
Filename: "{app}\pythonw.exe"; Parameters: "-I -B -m sentinel.desktop"; WorkingDir: "{app}"; Description: "Open Siftwarden"; Flags: postinstall nowait skipifsilent

[Code]
var
  DownloadPage: TDownloadWizardPage;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage('Getting prerequisites',
    'Downloading verified packages from Python.org, SQLite.org and PyPI', nil);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Status: Integer;
begin
  Result := 'Setup needs an empty application folder. Remove the previous online Beta 7 installation first.';
  if DirExists(ExpandConstant('{app}')) then Exit;
  Result := 'Restart setup to retry prerequisite installation.';
  if DirExists(ExpandConstant('{tmp}\stage')) then Exit;
  DownloadPage.Clear;
  DownloadPage.Add('https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-amd64.zip',
    'python.zip', '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964');
  DownloadPage.Add('https://www.sqlite.org/2026/sqlite-dll-win-x64-3550000.zip',
    'sqlite.zip', '7a33322371a02704554eace07eeb93d05f424533bd58ca4208c982d944e5e046');
  #include "..\build\wheels.iss"
  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
      ExtractTemporaryFile('Unpack.exe');
      ExtractTemporaryFile('project.whl');
      DownloadPage.SetText('Preparing the private runtime', 'Extracting verified packages');
      if not ExecAndLogOutput(ExpandConstant('{tmp}\Unpack.exe'), '', ExpandConstant('{tmp}'),
        SW_HIDE, ewWaitUntilTerminated, Status, nil) or (Status <> 0) then begin
        Result := 'Could not extract prerequisites. Check available disk space and restart setup.';
        Exit;
      end;
      DownloadPage.SetText('Checking Siftwarden', 'Testing analysis and report generation');
      if not ExecAndLogOutput(ExpandConstant('{tmp}\stage\python.exe'), '-I -B -m sentinel.desktop --smoke',
        ExpandConstant('{tmp}\stage'), SW_HIDE, ewWaitUntilTerminated, Status, nil) or (Status <> 0) then begin
        Result := 'Application check failed. No installation was made.';
        Exit;
      end;
      Result := '';
    except
      Result := GetExceptionMessage;
    end;
  finally
    DownloadPage.Hide;
  end;
end;

// Validate the actual target again in silent mode before any files are copied.
function Attributes(Path: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function DriveType(Path: String): LongWord;
  external 'GetDriveTypeW@kernel32.dll stdcall';

function DestinationError: String;
var
  Target, Parent: String;
  Info: TFindRec;
  Attr: LongWord;
begin
  Result := 'Choose an empty private folder on a local fixed drive. Avoid links and paths longer than 100 characters.';
  Target := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
  if (Length(Target) < 4) or (Length(Target) > 100) or
     (Copy(Target, 2, 2) <> ':\') or (DriveType(Copy(Target, 1, 3)) <> 3) or
     (Pos(':', Copy(Target, 3, Length(Target))) > 0) or FileExists(Target) then Exit;
  Parent := Target;
  while Length(Parent) > 3 do begin
    Attr := Attributes(Parent);
    if (Attr <> $FFFFFFFF) and ((Attr and $400) <> 0) then Exit;
    Parent := ExtractFileDir(Parent);
  end;
  if FindFirst(AddBackslash(Target) + '*', Info) then begin
    try
      repeat
        if (Info.Name <> '.') and (Info.Name <> '..') then Exit;
      until not FindNext(Info);
    finally
      FindClose(Info);
    end;
  end;
  Result := '';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Error: String;
begin
  Result := True;
  if CurPageID = wpSelectDir then begin
    Error := DestinationError;
    Result := Error = '';
    if not Result then begin
      Log(Error);
      if not WizardSilent then MsgBox(Error, mbError, MB_OK);
    end;
  end;
end;

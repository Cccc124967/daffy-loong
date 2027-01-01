{ Per-machine installation. Only a new, protected product directory may be
  created outside Program Files. A repair never adopts an unrelated folder. }
const
  ProductDir = 'daffy-loong';
  FileDirectory = $10;
  PersistentAcls = $8;
#ifdef FixtureRoot
  DirectorySecurity = 'D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
#else
  DirectorySecurity = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)';
#endif
type
  { SECURITY_ATTRIBUTES for the x64 installer. }
  TDirectorySecurity = record
    Size, Reserved: Cardinal;
    Descriptor: NativeUInt;
    Inherit, Padding: Cardinal;
  end;
  TAttributeTag = record
    Attr, Tag: Cardinal;
  end;
var
  CreatedAppDir: String;
  Pinned: array of THandle;

function DriveKind(Root: String): Cardinal;
  external 'GetDriveTypeW@kernel32.dll stdcall';
function VolumeInfo(Root: String; Name: NativeUInt; Size: Cardinal; Serial, MaxLength: NativeUInt;
                    var Flags: Cardinal; FileSystem: NativeUInt; Capacity: Cardinal): Integer;
  external 'GetVolumeInformationW@kernel32.dll stdcall';
function MakeDescriptor(Sddl: String; Revision: Cardinal; var Data: NativeUInt; Size: NativeUInt): Integer;
  external 'ConvertStringSecurityDescriptorToSecurityDescriptorW@advapi32.dll stdcall';
function FreeDescriptor(Data: NativeUInt): NativeUInt;
  external 'LocalFree@kernel32.dll stdcall';
function MakeAppDir(Path: String; var Security: TDirectorySecurity): Integer;
  external 'CreateDirectoryW@kernel32.dll stdcall';
function OpenDirectory(Path: String; Access, Share: Cardinal; Security: NativeUInt;
                       Mode, Flags: Cardinal; Template: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function GetTag(FileHandle: THandle; InfoClass: Integer; var Info: TAttributeTag; Size: Cardinal): Integer;
  external 'GetFileInformationByHandleEx@kernel32.dll stdcall';
function ReadOwner(FileHandle: THandle; Kind, Requested: Cardinal; var Owner: NativeUInt;
                   Group, Dacl, Sacl: NativeUInt; var Descriptor: NativeUInt): Cardinal;
  external 'GetSecurityInfo@advapi32.dll stdcall';
function KnownSid(Sid: NativeUInt; Kind: Integer): Integer;
  external 'IsWellKnownSid@advapi32.dll stdcall';

function PreviousFolder: String;
#ifdef FixtureRoot
var
  Lines: TArrayOfString;
#endif
begin
  Result := '';
#ifdef FixtureRoot
  if FileExists('{#FixtureRoot}\installed.txt') then begin
    if LoadStringsFromFile('{#FixtureRoot}\installed.txt', Lines) and (GetArrayLength(Lines) = 1) then
      Result := Lines[0];
#else
  if RegKeyExists(HKLM64, UninstallKey) then begin
    if not RegQueryStringValue(HKLM64, UninstallKey, 'InstallLocation', Result) then Result := '';
#endif
    Result := RemoveBackslashUnlessRoot(Result);
    if Result = '' then Result := '?';  { Never treat a broken registration as a first install. }
  end;
end;

#ifdef FixtureRoot
function FixtureDirectory(Param: String): String;
begin
  Result := PreviousFolder;
  if Result = '' then Result := '{#InstallDir}';
end;
#endif

function LocationError(Path: String): String;
var
  Previous, Root, Part: String;
  Flags, Attr, Error: Cardinal;
  I, Start: Integer;
begin
  Result := CustomMessage('BadDirectory');
  if (Length(Path) < 4) or (Length(Path) > 200) or (Copy(Path, 2, 2) <> ':\') or
     (Pos(Uppercase(Path[1]), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') = 0) or
     (CompareText(ExtractFileName(Path), ProductDir) <> 0) then Exit;
#ifdef FixtureRoot
  if CompareText(Copy(Path, 1, Length('{#FixtureRoot}\')), '{#FixtureRoot}\') <> 0 then Exit;
#endif
  Previous := PreviousFolder;
  if (Previous <> '') and (CompareText(Path, Previous) <> 0) then begin
    Result := CustomMessage('MoveInstall');
    Exit;
  end;
  if IsUninstaller and (Previous = '') then Exit;
  Root := Copy(Path, 1, 3);
  if (DriveKind(Root) <> 3) or (VolumeInfo(Root, 0, 0, 0, 0, Flags, 0, 0) = 0) or
     ((Flags and PersistentAcls) = 0) then Exit;
  Start := 4;
  for I := 4 to Length(Path) + 1 do begin
    if (I > Length(Path)) or (Path[I] = '\') then begin
      Part := Copy(Path, Start, I - Start);
      if (Part = '') or (Part[Length(Part)] = '.') or (Part[Length(Part)] = ' ') then Exit;
      Start := I + 1;
      Attr := Attributes(Copy(Path, 1, I - 1));
      if Attr = $FFFFFFFF then begin
        Error := DLLGetLastError;
        if (Error <> 2) and (Error <> 3) then Exit;
      end else begin
        if (Attr and (FileDirectory or ReparsePoint)) <> FileDirectory then Exit;
        if (I > Length(Path)) and (Previous = '') and (CompareText(Path, CreatedAppDir) <> 0) then begin
          Result := CustomMessage('Occupied');
          Exit;
        end;
      end;
    end else if (Path[I] < ' ') or (Pos(Path[I], '/:*?"<>|') > 0) then Exit;
  end;
  Attr := Attributes(Path + '\mcp');
  if Attr = $FFFFFFFF then begin
    Error := DLLGetLastError;
    if (Error <> 2) and (Error <> 3) then Exit;
  end else if (Attr and (FileDirectory or ReparsePoint)) <> FileDirectory then Exit;
  Result := '';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Path, Issue: String;
begin
  Result := True;
  if (CurPageID <> wpSelectDir) or WizardSilent then Exit;
  Path := RemoveBackslashUnlessRoot(WizardDirValue);
  if CompareText(ExtractFileName(Path), ProductDir) <> 0 then begin
    Path := AddBackslash(Path) + ProductDir;
    WizardForm.DirEdit.Text := Path;
  end;
  Issue := LocationError(Path);
  Result := Issue = '';
  if not Result then MsgBox(Issue, mbError, MB_OK);
end;

function CreateProtectedFolder(Path: String): Boolean;
var
  Security: TDirectorySecurity;
begin
  Result := False;
  Security.Size := 24;
  Security.Inherit := 0;
  if MakeDescriptor(DirectorySecurity, 1, Security.Descriptor, 0) = 0 then Exit;
  Result := MakeAppDir(Path, Security) <> 0;
  FreeDescriptor(Security.Descriptor);
  if Result then CreatedAppDir := Path;
end;

procedure ReleaseLocation;
var
  I: Integer;
begin
  for I := GetArrayLength(Pinned) - 1 downto 0 do CloseKernelHandle(Pinned[I]);
  SetArrayLength(Pinned, 0);
end;

function PinLocation(CreateMissing: Boolean): Boolean;
var
  Path, Part: String;
  I, N: Integer;
  Dir: THandle;
  Info: TAttributeTag;
  Owner, Descriptor: NativeUInt;
  Trusted: Boolean;
  Fresh: Boolean;
begin
  Result := False;
  Path := ExpandConstant('{app}');
  Fresh := (PreviousFolder = '') and (CompareText(CreatedAppDir, Path) <> 0);
  for I := 4 to Length(Path) + 1 do begin
    if (I <= Length(Path)) and (Path[I] <> '\') then Continue;
    Part := Copy(Path, 1, I - 1);
    if CreateMissing then begin
      if I > Length(Path) then begin
        { A concurrent creator must never supply the ACL on a fresh install. }
        if (Fresh or not DirExists(Part)) and not CreateProtectedFolder(Part) then Exit;
      end else if not DirExists(Part) and not CreateDir(Part) then Exit;
    end;
    { Pin each component without following junctions or sharing delete access. }
    Dir := OpenDirectory(Part, $20080, 3, 0, 3, $02200000, 0);
    if Dir = THandle(-1) then begin
      Log('Could not lock installation path, error ' + IntToStr(DLLGetLastError));
      Exit;
    end;
    N := GetArrayLength(Pinned);
    SetArrayLength(Pinned, N + 1);
    Pinned[N] := Dir;
    if (GetTag(Dir, 9, Info, 8) = 0) or
       ((Info.Attr and (FileDirectory or ReparsePoint)) <> FileDirectory) then Exit;
  end;
  { Legacy versions only used Program Files. A custom install must still
    belong to BUILTIN\Administrators even if a parent was replaced. }
  if CompareText(Path, ExpandConstant('{#InstallDir}')) <> 0 then begin
    if ReadOwner(Dir, 1, 1, Owner, 0, 0, 0, Descriptor) <> 0 then Exit;
#ifdef FixtureRoot
    { Non-elevated test files belong to the test user. }
    Trusted := (Owner <> 0) and (KnownSid(Owner, 0) = 0);
#else
    Trusted := KnownSid(Owner, 26) <> 0;
#endif
    FreeDescriptor(Descriptor);
    if not Trusted then Exit;
  end;
  Result := True;
end;

function PrepareLocation: Boolean;
begin
  ReleaseLocation;
  Result := PinLocation(True) and (LocationError(ExpandConstant('{app}')) = '');
end;

procedure DeinitializeSetup;
begin
  ReleaseLocation;
  { Only removes an empty folder we created, e.g. after a declined handoff. }
  if (CreatedAppDir <> '') and (LocationError(CreatedAppDir) = '') then RemoveDir(CreatedAppDir);
end;

procedure DeinitializeUninstall;
begin
  ReleaseLocation;
end;

; Compiled with Inno Setup 7 by tools/BuildWindowsInstaller.ps1.
; The caller supplies a closed list of application files, never a directory glob.
#ifndef PayloadInclude
  #error Use tools/BuildWindowsInstaller.ps1
#endif
#ifndef AppSemVer
  #error No application version supplied
#endif

#ifdef FixtureRoot
  #define ProductKey "daffy-loong.isolated.test"
  #define InstallDir FixtureRoot + "\app"
  #define InstanceName "Local\daffy-loong.fixture." + FixtureId
#else
  #define ProductKey "daffy-loong.windows.x64"
  #define InstallDir "{autopf}\daffy-loong"
  #define InstanceName "Local\FuckingClash.SingleInstance.v1"
#endif

[Setup]
AppId={#ProductKey}
AppName=daffy-loong
AppVersion={#AppSemVer}
AppVerName=daffy-loong {#AppSemVer}
VersionInfoVersion={#AppSemVer}.0
VersionInfoProductName=daffy-loong
VersionInfoDescription=daffy-loong {#AppSemVer} Setup
SetupIconFile=..\..\assets\app.ico
SetupArchitecture=x64
ArchitecturesAllowed=x64os
MinVersion=10.0
DefaultDirName={#InstallDir}
DefaultGroupName=daffy-loong
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableWelcomePage=no
DisableReadyPage=no
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
DisableStartupPrompt=yes
WizardStyle=modern dynamic
OutputBaseFilename=daffy-loong-setup
Compression=lzma2/normal
SolidCompression=yes
Uninstallable=yes
UninstallDisplayIcon={app}\daffy-loong.exe
UninstallDisplayName=daffy-loong
; The desktop instance must stay alive until the user confirms an update.
; Both entry points and the final preflight check its mutex in [Code].
SetupMutex=Global\{#ProductKey}.Setup
CloseApplications=no
RestartApplications=no
ChangesAssociations=no
#ifdef FixtureRoot
PrivilegesRequired=lowest
CreateUninstallRegKey=no
#else
PrivilegesRequired=admin
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "zh"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Messages]
zh.WelcomeLabel1=欢迎安装 daffy-loong
zh.WelcomeLabel2=即将为这台电脑安装 [name/ver]。%n%n安装会保留已有设置、订阅和线路。请先从系统托盘退出正在运行的 daffy-loong。%n%n安装包不含 mihomo 内核。安装过程不会下载内核或开启代理。
zh.FinishedHeadingLabel=daffy-loong 已安装
zh.FinishedLabel=打开 daffy-loong 后，可在「设置 → 窗口与维护 → mihomo 内核」下载并安装内核。%n%n如果这台电脑已有配置，启动程序时会沿用原来的设置。
zh.ConfirmUninstall=要卸载 %1 吗？%n%n将移除程序、快捷方式和本机的配套 TUN 服务。此电脑上的其他用户也会受到影响。%n%n将保留用户设置、订阅、线路和用户下载的 mihomo 内核。
en.WelcomeLabel2=This will install [name/ver] for everyone on this PC. Your existing settings, subscriptions and routes will be preserved.%n%nExit daffy-loong from the system tray first. Setup does not include or download mihomo or turn on a proxy.
en.FinishedLabel=To install mihomo, open Settings in daffy-loong and find the mihomo core under Window and maintenance.%n%nStarting the app will reuse existing settings.
en.ConfirmUninstall=Uninstall %1?%n%nThis removes the application, shortcuts and the machine-wide TUN service for all users of this PC.%n%nPersonal settings, subscriptions, routes and user-installed copies of mihomo will be kept.

[CustomMessages]
zh.Launch=启动 daffy-loong
en.Launch=Start daffy-loong
zh.UpdateWelcome=即将为这台电脑更新 daffy-loong。%n%n请保持程序运行，点击「安装」后程序会自行退出。更新将保留设置、订阅、线路和已下载的 mihomo 内核。
en.UpdateWelcome=This will update daffy-loong for everyone on this PC.%n%nLeave the app open. It will exit when you click Install. Your settings, subscriptions, routes and downloaded mihomo core will be kept.
zh.UpdateExpired=更新请求无效或已过期。请回到 daffy-loong 重新发起更新。
en.UpdateExpired=This update request is invalid or expired. Start the update again in daffy-loong.
zh.UpdateVersion=无法确认安装包比已安装的版本更新。请检查已安装的版本，必要时手动修复。
en.UpdateVersion=Setup could not confirm that this update is newer. Check your installed version and repair it manually if needed.
zh.UpdateBusy=程序还未完全退出。请确认所有用户都已退出 daffy-loong，再重试。
en.UpdateBusy=The app is still running. Exit daffy-loong in all sessions and try again.
zh.BadDirectory=安装目录必须是系统程序目录下的 daffy-loong 文件夹。请检查目录是否被重定向。
en.BadDirectory=Setup requires the daffy-loong directory under Program Files. Check for a redirected directory.
zh.Newer=已安装较新版本。请使用相同或更新版本的安装包。
en.Newer=A newer version is installed. Use the same or a newer installer.
zh.InUse=请从系统托盘退出 daffy-loong，再重新操作。
en.InUse=Exit daffy-loong from the system tray and try again.
zh.UninstallInUse=请先在程序中解除网络保护、断开代理和 TUN，再从系统托盘退出。
en.UninstallInUse=Turn off protection, disconnect the proxy and TUN, then exit from the system tray.
zh.Locked=网络保护仍在生效。请先在 daffy-loong 中解除保护，再退出程序并卸载。为保留修复工具，本次卸载已停止。
en.Locked=Network protection is active. Turn it off in daffy-loong and exit before uninstalling. The recovery tool has been kept.
zh.Unverified=无法确认网络保护已解除，已停止卸载。请检查 Windows 筛选平台和管理员权限，再重试。
en.Unverified=Could not verify that network protection is off. Check Windows Filtering Platform and administrator permissions before retrying.
zh.Damaged=卸载组件缺失或已更改。请先用同一版本安装包修复，再重新卸载。
en.Damaged=An uninstall component is missing or changed. Repair with the same installer before uninstalling.
zh.TunBusy=未能安全移除 TUN 服务。请确认所有用户均已断开 TUN 并退出软件，再重试。程序文件已保留。
en.TunBusy=Could not safely remove the TUN service. Disconnect TUN and exit the app in all sessions before retrying. Program files were kept.

#ifndef FixtureRoot
[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Icons]
Name: "{commonprograms}\daffy-loong"; Filename: "{app}\daffy-loong.exe"; WorkingDir: "{app}"
Name: "{commondesktop}\daffy-loong"; Filename: "{app}\daffy-loong.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\daffy-loong.exe"; Description: "{cm:Launch}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent unchecked runasoriginaluser; Check: not IsDesktopUpdate
Filename: "{app}\daffy-loong.exe"; Description: "{cm:Launch}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: IsDesktopUpdate
#endif

[Files]
#include PayloadInclude

[Code]
const
  ReparsePoint = $400;
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  EntryName = 'FuckingClash';
  UpdateOption = '/DAFFYUPDATE';
  EventModifyState = $0002;
  MutexSynchronize = $00100000;
  ObjectNotFound = 2;
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#ProductKey}_is1';

var
  UpdateNonce: String;

function OpenReadyEvent(Access: Cardinal; Inherit: Integer; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SignalReadyEvent(Event: THandle): Integer;
  external 'SetEvent@kernel32.dll stdcall';
function WaitForPermit(Event: THandle; Milliseconds: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function OpenInstanceMutex(Access: Cardinal; Inherit: Integer; Name: String): THandle;
  external 'OpenMutexW@kernel32.dll stdcall';
function CloseKernelHandle(Handle: THandle): Integer;
  external 'CloseHandle@kernel32.dll stdcall';

function DesktopInUse: Boolean;
var
  Instance: THandle;
begin
  { UAC may switch to a different administrator in this session. Treat an
    inaccessible mutex as busy, not as evidence that the desktop exited. }
  Instance := OpenInstanceMutex(MutexSynchronize, 0, '{#InstanceName}');
  if Instance = 0 then Result := DLLGetLastError <> ObjectNotFound
  else begin
    CloseKernelHandle(Instance);
    Result := True;
  end;
end;

function IsDesktopUpdate: Boolean;
begin
  Result := UpdateNonce <> '';
end;

function ParseUpdate: Boolean;
var
  I, J: Integer;
  Arg: String;
begin
  Result := False;
  for I := 1 to ParamCount do begin
    Arg := ParamStr(I);
    if CompareText(Copy(Arg, 1, Length(UpdateOption)), UpdateOption) = 0 then begin
      if IsDesktopUpdate or (Length(Arg) <> Length(UpdateOption) + 33) then Exit;
      if Arg[Length(UpdateOption) + 1] <> '=' then Exit;
      UpdateNonce := Copy(Arg, Length(UpdateOption) + 2, 32);
      for J := 1 to 32 do
        if Pos(UpdateNonce[J], '0123456789ABCDEF') = 0 then Exit;
    end;
  end;
  Result := not IsDesktopUpdate or not WizardSilent;
#ifdef FixtureRoot
  { Exercise the interactive handoff with inert files in the hidden fixture. }
  if ExpandConstant('{param:FixtureInteractive|}') = '1' then Result := True;
#endif
end;

function InitializeSetup: Boolean;
begin
  Result := ParseUpdate;
  if not Result then
    SuppressibleMsgBox(CustomMessage('UpdateExpired'), mbError, MB_OK, IDOK)
  else if not IsDesktopUpdate and DesktopInUse then begin
    Result := False;
    SuppressibleMsgBox(CustomMessage('InUse'), mbError, MB_OK, IDOK);
  end;
end;

procedure InitializeWizard;
begin
  if IsDesktopUpdate then
    WizardForm.WelcomeLabel2.Caption := CustomMessage('UpdateWelcome');
end;

function InitializeUninstall: Boolean;
begin
  Result := not DesktopInUse;
  if not Result then
    SuppressibleMsgBox(CustomMessage('UninstallInUse'), mbError, MB_OK, IDOK);
end;

function RequestDesktopExit: Boolean;
var
  Ready, Permit: THandle;
begin
  { A vanishing desktop mutex alone is not consent. Require a fresh decision
    from the application even on a retry after a failed handoff. }
  Result := False;
  Permit := OpenReadyEvent(MutexSynchronize, 0, 'Local\daffy-loong.Permit.' + UpdateNonce);
  if Permit = 0 then Exit;
  Ready := OpenReadyEvent(EventModifyState, 0, 'Local\daffy-loong.Update.' + UpdateNonce);
  if Ready <> 0 then begin
    if SignalReadyEvent(Ready) <> 0 then
      Result := WaitForPermit(Permit, 10000) = 0;
    CloseKernelHandle(Ready);
  end;
  CloseKernelHandle(Permit);
end;

function Attributes(Name: String): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function PlainPath(const Name: String): Boolean;
var
  Attr: Cardinal;
begin
  Attr := Attributes(Name);
  Result := (Attr = $FFFFFFFF) or ((Attr and ReparsePoint) = 0);
end;

function ValidLocation: Boolean;
var
  Path: String;
begin
  Path := ExpandConstant('{app}');
  Result := (CompareText(Path, ExpandConstant('{#InstallDir}')) = 0) and
    PlainPath(Path) and PlainPath(Path + '\mcp');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Existing: String;
  OldVersion, NewVersion: Int64;
  I: Integer;
begin
  Result := '';
  if not ValidLocation then begin
    Result := CustomMessage('BadDirectory');
    Exit;
  end;
#ifdef FixtureRoot
  Existing := ExpandConstant('{param:FixtureVersion|}');
#else
  if not RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Existing) then Existing := '';
  if IsDesktopUpdate and (Existing = '') and RegKeyExists(HKLM64, UninstallKey) then begin
    Result := CustomMessage('UpdateVersion');
    Exit;
  end;
#endif
  if Existing <> '' then begin
    if StrToVersion(Existing, OldVersion) and StrToVersion('{#AppSemVer}', NewVersion) then begin
      if ComparePackedVersion(OldVersion, NewVersion) > 0 then
        Result := CustomMessage('Newer')
      else if IsDesktopUpdate and (OldVersion = NewVersion) then
        Result := CustomMessage('UpdateVersion');
    end else if IsDesktopUpdate then Result := CustomMessage('UpdateVersion');
    if Result <> '' then Exit;
  end;

  { User has now clicked Install. Cancelling before this point leaves the app
    alive. Never terminate processes or try to release another process's lock. }
  if IsDesktopUpdate then begin
    if not RequestDesktopExit then begin
      Result := CustomMessage('UpdateExpired');
      Exit;
    end;
    for I := 1 to 600 do begin
      if not DesktopInUse then Break;
      Sleep(100);
    end;
  end;
  if DesktopInUse then begin
    if IsDesktopUpdate then Result := CustomMessage('UpdateBusy')
    else Result := CustomMessage('InUse');
  end else if not ValidLocation then Result := CustomMessage('BadDirectory');
end;

function Verified(const FileName, Expected: String): Boolean;
var
  Path: String;
begin
  Path := ExpandConstant('{app}\') + FileName;
  Result := FileExists(Path) and PlainPath(Path) and
    (CompareText(GetSHA256OfFile(Path), Expected) = 0);
end;

function RunHelper(const FileName, Arguments: String): Integer;
#ifndef FixtureRoot
var
  Code: Integer;
#endif
begin
  Result := -1;
#ifdef FixtureRoot
  { Inert test files only. Never start a product binary or a network operation. }
  if not SaveStringToFile('{#FixtureRoot}\events.txt', Arguments + #13#10, True) then Exit;
  Result := 0;
  if FileExists('{#FixtureRoot}\locked') and (Arguments = '--check-fc-strict') then Result := 3;
  if FileExists('{#FixtureRoot}\unknown') and (Arguments = '--check-fc-strict') then Result := 1;
  if FileExists('{#FixtureRoot}\busy') and (Arguments = '--uninstall') then Result := 4;
#else
  if Exec(ExpandConstant('{app}\') + FileName, Arguments, ExpandConstant('{app}'),
          SW_HIDE, ewWaitUntilTerminated, Code) then Result := Code;
#endif
end;

procedure StopUninstall(const MessageKey: String);
begin
  Log('Uninstall stopped: ' + MessageKey);
  SuppressibleMsgBox(CustomMessage(MessageKey), mbError, MB_OK, IDOK);
  Abort;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Check: Integer;
#ifndef FixtureRoot
  Command: String;
#endif
begin
  { usUninstall follows the user's confirmation and precedes deletion. }
  if CurUninstallStep <> usUninstall then Exit;
  if not ValidLocation then StopUninstall('BadDirectory');
  if DesktopInUse then StopUninstall('InUse');
  if not (Verified('fc-strict-unlock.exe', '{#UnlockHash}') and
          Verified('daffy-loong-tun-service.exe', '{#ServiceHash}') and
          Verified('msvcp140.dll', '{#MsvcpHash}') and
          Verified('msvcp140_atomic_wait.dll', '{#AtomicWaitHash}') and
          Verified('vcruntime140.dll', '{#RuntimeHash}') and
          Verified('vcruntime140_1.dll', '{#Runtime1Hash}')) then StopUninstall('Damaged');
  Check := RunHelper('fc-strict-unlock.exe', '--check-fc-strict');
  if Check = 3 then StopUninstall('Locked');
  if Check <> 0 then StopUninstall('Unverified');
  if RunHelper('daffy-loong-tun-service.exe', '--uninstall') <> 0 then StopUninstall('TunBusy');
#ifndef FixtureRoot
  { Preserve StartupApproved and entries owned by other paths or arguments. }
  if RegQueryStringValue(HKCU, RunKey, EntryName, Command) and
     (Command = '"' + ExpandConstant('{app}\daffy-loong.exe') + '"') then
    if not RegDeleteValue(HKCU, RunKey, EntryName) then Log('Could not remove app startup entry');
#endif
end;

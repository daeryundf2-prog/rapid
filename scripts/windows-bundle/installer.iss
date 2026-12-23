; Per-user installer over the folder scripts/build-windows-bundle.py builds. No administrator rights.
;   iscc /DAppVersion=<version> /DBundleDir=<absolute path of build\windows-bundle\RapidTriage-<version>> scripts\windows-bundle\installer.iss
; Uninstalling removes only {app}. Case data is elsewhere (%LOCALAPPDATA%\RapidTriage,
; %USERPROFILE%\.rapidtriage and the result folders the analyst chose) and is kept.

#ifndef AppVersion
  #error AppVersion is required: /DAppVersion=0.2.0
#endif
#ifndef BundleDir
  #error BundleDir is required: the folder built by scripts/build-windows-bundle.py
#endif

[Setup]
AppId={{6E0B4C1D-6C0B-4B6E-9C5C-2F1C7A0E5D43}
AppName=RapidTriage
AppVersion={#AppVersion}
; Held by launcher.py while the console runs: neither an update nor an uninstall starts during an analysis.
AppMutex=RapidTriage-Console
DefaultDirName={localappdata}\Programs\RapidTriage
DefaultGroupName=RapidTriage
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
OutputBaseFilename=rapidtriage-{#AppVersion}-windows-x64-setup

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"

[InstallDelete]
; An update must not leave modules of the previous version. Only folders of these exact names: the
; analyst may have chosen a folder that already holds other files.
Type: filesandordirs; Name: "{app}\app\python"
Type: filesandordirs; Name: "{app}\app\site-packages"

[Files]
Source: "{#BundleDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\RapidTriage 시작"; Filename: "{app}\start-rapidtriage.bat"; WorkingDir: "{app}"
Name: "{group}\RapidTriage 점검"; Filename: "{app}\check-rapidtriage.bat"; WorkingDir: "{app}"
Name: "{group}\RapidTriage 제거"; Filename: "{uninstallexe}"

[Messages]
korean.ConfirmUninstall=%1 프로그램을 제거합니다. 사건 데이터와 분석 결과, 사용자 설정은 지우지 않습니다. 계속할까요?

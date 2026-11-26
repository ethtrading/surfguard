; Single-file SurfGuard installer for Windows.
; The setup contains the app (Python included) and the official WireGuard MSI.
; Installing it does not need this repo or pip. WireGuard is installed only
; when wireguard.exe is not already on the machine.

#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#ifndef AppDist
  #error Build with build-windows.ps1 so AppDist points at dist\SurfGuard.
#endif
#ifndef WireGuardMsi
  #error Build with build-windows.ps1 so WireGuardMsi points at the official MSI.
#endif
#ifndef ArchitecturesAllowed
  #define ArchitecturesAllowed "x64compatible"
#endif
#ifndef ArchitecturesInstallIn64BitMode
  #define ArchitecturesInstallIn64BitMode "x64compatible"
#endif

#define WireGuardMsiName ExtractFileName(WireGuardMsi)

[Setup]
AppId={{8F4E2C1A-6B7D-4E9A-9C3F-1D5A7B2E4F60}
AppName=SurfGuard
AppVersion={#AppVersion}
AppPublisher=SurfGuard
DefaultDirName={autopf}\SurfGuard
DefaultGroupName=SurfGuard
DisableProgramGroupPage=yes
OutputDir=..\..\dist
OutputBaseFilename=SurfGuard-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed={#ArchitecturesAllowed}
ArchitecturesInstallIn64BitMode={#ArchitecturesInstallIn64BitMode}
MinVersion=10.0
UninstallDisplayName=SurfGuard
InfoBeforeFile=THIRD-PARTY.txt
CloseApplications=no

[Files]
Source: "{#AppDist}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#WireGuardMsi}"; DestDir: "{tmp}"; DestName: "{#WireGuardMsiName}"; Flags: deleteafterinstall

[Icons]
Name: "{autoprograms}\SurfGuard"; Filename: "{app}\SurfGuard.exe"
Name: "{autodesktop}\SurfGuard"; Filename: "{app}\SurfGuard.exe"

[Run]
Filename: "msiexec.exe"; Parameters: "/i ""{tmp}\{#WireGuardMsiName}"" /quiet /norestart DO_NOT_LAUNCH=1"; StatusMsg: "Installing WireGuard..."; Flags: waituntilterminated; Check: not WireGuardPresent
Filename: "{app}\SurfGuard.exe"; Description: "{cm:LaunchProgram,SurfGuard}"; Flags: postinstall nowait skipifsilent

[Code]
function WireGuardPresent: Boolean;
begin
  Result :=
    FileExists(ExpandConstant('{commonpf64}\WireGuard\wireguard.exe')) or
    FileExists(ExpandConstant('{commonpf}\WireGuard\wireguard.exe')) or
    FileExists(ExpandConstant('{commonpf32}\WireGuard\wireguard.exe'));
end;

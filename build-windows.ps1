# Build a single SurfGuard-Setup.exe for Windows.
# The setup contains the app and Python, plus the official WireGuard MSI.
# Installing it does not need this repo or pip. WireGuard is installed only
# when it is not already present.
#Requires -Version 5.1
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Version = "2.0.0"
$Venv = Join-Path $Root "build\windows-venv"
$DistDir = Join-Path $Root "dist\SurfGuard"
$Setup = Join-Path $Root "dist\SurfGuard-Setup.exe"

function Find-Python {
    $candidates = @()
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $candidates += @(
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"
    )
    foreach ($candidate in $candidates) {
        if (-not $candidate -or -not (Test-Path $candidate)) { continue }
        & $candidate -c "import sys, tkinter; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
        if ($LASTEXITCODE -eq 0) { return $candidate }
    }
    throw "Python 3.10+ with tkinter was not found. Install it from https://www.python.org/downloads/ and enable 'tcl/tk and IDLE'."
}

function Find-Iscc {
    $known = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        (Join-Path $Root "build\innosetup\ISCC.exe")
    )
    foreach ($path in $known) {
        if (Test-Path $path) { return $path }
    }
    $local = Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"
    if (Test-Path $local) { return $local }
    return $null
}

function Install-InnoSetup {
    $existing = Find-Iscc
    if ($existing) { return $existing }

    Write-Host "Installing Inno Setup..."
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        # winget writes its progress to the success stream. Leaving that
        # uncaptured makes it part of this function's return value.
        & winget install --id JRSoftware.InnoSetup -e --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Host
        $existing = Find-Iscc
        if ($existing) { return $existing }
    }

    $installer = Join-Path $Root "build\innosetup-installer.exe"
    $urls = @(
        "https://github.com/jrsoftware/issrc/releases/download/is-6_4_3/innosetup-6.4.3.exe",
        "https://files.jrsoftware.org/is/6/innosetup-6.4.3.exe"
    )
    $downloaded = $false
    foreach ($url in $urls) {
        try {
            Write-Host "Downloading $url"
            Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing
            if ((Get-Item $installer).Length -gt 1MB) {
                $downloaded = $true
                break
            }
        } catch {
            Write-Host "Download failed: $($_.Exception.Message)"
        }
    }
    if (-not $downloaded) {
        throw "Inno Setup could not be downloaded. Install it from https://jrsoftware.org/isdl.php and run this script again."
    }

    $target = Join-Path $Root "build\innosetup"
    Write-Host "Installing Inno Setup into $target"
    $proc = Start-Process -FilePath $installer -ArgumentList @(
        "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/DIR=$target"
    ) -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Inno Setup installer exited with code $($proc.ExitCode)."
    }
    $existing = Find-Iscc
    if (-not $existing) {
        throw "Inno Setup installed but ISCC.exe was not found."
    }
    return $existing
}

function Get-WireGuardMsi([string]$MsiArch) {
    $cache = Join-Path $Root "build\wireguard"
    New-Item -ItemType Directory -Force -Path $cache | Out-Null
    Write-Host "Looking up the current WireGuard for Windows MSI ($MsiArch)..."
    $page = Invoke-WebRequest -Uri "https://download.wireguard.com/windows-client/" -UseBasicParsing
    $pattern = "wireguard-$MsiArch-(\d+\.\d+\.\d+)\.msi"
    $versions = [regex]::Matches($page.Content, $pattern) |
        ForEach-Object { $_.Groups[1].Value } |
        Select-Object -Unique
    if (-not $versions) {
        throw "No wireguard-$MsiArch MSI was listed at https://download.wireguard.com/windows-client/"
    }
    $best = $versions | Sort-Object { [version]$_ } -Descending | Select-Object -First 1
    $name = "wireguard-$MsiArch-$best.msi"
    $dest = Join-Path $cache $name
    $url = "https://download.wireguard.com/windows-client/$name"
    if (-not (Test-Path $dest) -or (Get-Item $dest).Length -lt 1MB) {
        Write-Host "Downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    }
    $stream = [IO.File]::OpenRead($dest)
    try {
        $header = New-Object byte[] 8
        [void]$stream.Read($header, 0, 8)
    } finally {
        $stream.Close()
    }
    $ole = [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
    for ($i = 0; $i -lt 8; $i++) {
        if ($header[$i] -ne $ole[$i]) {
            throw "$dest is not a Windows Installer package."
        }
    }
    if ((Get-Item $dest).Length -lt 1MB) {
        throw "$dest is too small to be the WireGuard installer."
    }
    return $dest
}

function Invoke-SelfTest([string]$Exe) {
    $dataHome = Join-Path ([IO.Path]::GetTempPath()) ("surfguard-selftest-" + [guid]::NewGuid().ToString("n"))
    New-Item -ItemType Directory -Force -Path $dataHome | Out-Null
    $report = Join-Path $dataHome "result.txt"
    $env:SURFGUARD_SELFTEST = "1"
    $env:SURFGUARD_HOME = $dataHome
    $env:SURFGUARD_SELFTEST_FILE = $report
    try {
        Write-Host "Checking the bundled app starts..."
        $proc = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path $Exe) -PassThru -WindowStyle Hidden
        if (-not $proc.WaitForExit(180000)) {
            try { $proc.Kill() } catch { }
            throw "The bundled app did not finish the startup check within 3 minutes."
        }
        if ($proc.ExitCode -ne 0 -or -not (Test-Path $report)) {
            throw "The bundled app failed the startup check (exit $($proc.ExitCode))."
        }
        $text = Get-Content -Raw -Path $report
        if ($text -notmatch "^ok ") {
            throw "The bundled app failed the startup check:`n$text"
        }
        $seeded = Join-Path $dataHome "confs\jp-tok.conf"
        if (-not (Test-Path $seeded)) {
            throw "The bundled app did not copy the location configs into its data folder."
        }
        Write-Host $text.Trim()
    } finally {
        Remove-Item Env:SURFGUARD_SELFTEST -ErrorAction SilentlyContinue
        Remove-Item Env:SURFGUARD_HOME -ErrorAction SilentlyContinue
        Remove-Item Env:SURFGUARD_SELFTEST_FILE -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $dataHome -ErrorAction SilentlyContinue
    }
}

$Python = Find-Python
Write-Host "Using Python: $Python"

if (-not (Test-Path (Join-Path $Venv "Scripts\python.exe"))) {
    Write-Host "Creating the build environment..."
    & $Python -m venv $Venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create $Venv" }
}

$VenvPython = Join-Path $Venv "Scripts\python.exe"
Write-Host "Installing build tools..."
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip could not be upgraded." }
& $VenvPython -m pip install -r (Join-Path $Root "requirements.txt") "pyinstaller>=6.16"
if ($LASTEXITCODE -ne 0) { throw "Could not install the build dependencies." }

Write-Host "Running tests..."
& $VenvPython -m unittest tests.test_link_logic
if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }

Write-Host "Building the SurfGuard application..."
Remove-Item -Recurse -Force $DistDir -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $Root "build\pyinstaller") -ErrorAction SilentlyContinue
& $VenvPython -m PyInstaller --noconfirm --windowed --onedir --name SurfGuard `
    --specpath (Join-Path $Root "build\pyinstaller") `
    --distpath (Join-Path $Root "dist") `
    --workpath (Join-Path $Root "build\pyinstaller\work") `
    --hidden-import ping3 `
    --hidden-import icmplib `
    --collect-submodules ping3 `
    (Join-Path $Root "surfguard.py")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }

$Exe = Join-Path $DistDir "SurfGuard.exe"
if (-not (Test-Path $Exe)) { throw "PyInstaller did not produce $Exe" }

$confDest = Join-Path $DistDir "confs"
New-Item -ItemType Directory -Force -Path $confDest | Out-Null
Copy-Item (Join-Path $Root "confs\*.conf") $confDest
$copiedKey = $false
$keySrc = Join-Path $Root "confs\private_key.txt"
if (Test-Path $keySrc) {
    Copy-Item $keySrc (Join-Path $confDest "private_key.txt")
    $copiedKey = $true
}

Invoke-SelfTest $Exe

$pyArch = (& $VenvPython -c "import platform; print(platform.machine().lower())").Trim()
switch ($pyArch) {
    "arm64" { $msiArch = "arm64"; $archAllowed = "arm64"; $archMode = "arm64" }
    "aarch64" { $msiArch = "arm64"; $archAllowed = "arm64"; $archMode = "arm64" }
    "x86" { $msiArch = "x86"; $archAllowed = "x86"; $archMode = "x86" }
    default { $msiArch = "amd64"; $archAllowed = "x64compatible"; $archMode = "x64compatible" }
}

$msi = Get-WireGuardMsi $msiArch
$iscc = Install-InnoSetup
Write-Host "Using Inno Setup: $iscc"
Write-Host "Building the setup..."
& $iscc @(
    "/DAppVersion=$Version",
    "/DAppDist=$DistDir",
    "/DWireGuardMsi=$msi",
    "/DArchitecturesAllowed=$archAllowed",
    "/DArchitecturesInstallIn64BitMode=$archMode",
    (Join-Path $Root "packaging\windows\surfguard.iss")
)
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed." }
if (-not (Test-Path $Setup)) { throw "The setup file was not created: $Setup" }

$sizeMb = [math]::Round((Get-Item $Setup).Length / 1MB, 1)
Write-Host ""
Write-Host "Built $Setup ($sizeMb MB)"
Write-Host "Double-click that file to install. It does not need this folder or pip."
Write-Host "When WireGuard is missing, the setup installs the official MSI from this build."
if ($copiedKey) {
    Write-Host "The setup includes your confs and private key from this build. Do not share it."
}

[CmdletBinding()]
param(
    [string]$HostName = "127.0.0.1",
    [int]$Port = 8765,
    [switch]$Reinstall,
    [switch]$DoctorOnly,
    [switch]$NoBrowser,
    # CI-built platform wheel (rapidtriage-*-cp3XX-win_amd64.whl) whose Rust engines to install.
    [string]$NativeWheel = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$WebUrl = "http://${HostName}:${Port}"
# Relative to where the script was started, not the repo root it moves to.
if ($NativeWheel) {
    $NativeWheel = (Resolve-Path -LiteralPath $NativeWheel).Path
}

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

# Python children write UTF-8 and the console decodes it as UTF-8; otherwise Korean
# paths and messages piped through Out-Host are shown as CP949 mojibake.
$env:PYTHONIOENCODING = "utf-8"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# The python.org per-user installer leaves py.exe/python.exe off PATH unless the
# PATH box is ticked, and %LOCALAPPDATA%\Microsoft\WindowsApps\python.exe is the
# Microsoft Store alias that only prints "Python was not found" (exit 9009).
function Find-SystemPython {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) {
        $py = Get-Item (Join-Path $env:LOCALAPPDATA "Programs\Python\Launcher\py.exe") -ErrorAction SilentlyContinue
    }
    if ($py) {
        return @{ Exe = $(if ($py -is [System.IO.FileInfo]) { $py.FullName } else { $py.Source }); Args = @("-3") }
    }
    $python = Get-Command python -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike "*\WindowsApps\*" } |
        Select-Object -First 1
    if ($python) {
        return @{ Exe = $python.Source; Args = @() }
    }
    # Python312, Python312-32, Python313-arm64: order by the minor version, not every digit
    # in the folder name, and skip interpreters older than the 3.11 floor of the web extra (Pillow 13).
    $installed = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe") -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -match "^Python3(\d+)" -and [int]$Matches[1] -ge 11 } |
        Sort-Object { [int]($_.Directory.Name -replace "^Python3(\d+).*$", '$1') } -Descending |
        Select-Object -First 1
    if ($installed) {
        return @{ Exe = $installed.FullName; Args = @() }
    }
    throw "Python was not found. Install Python 3.11+ from https://www.python.org/downloads/windows/ and enable 'Add python.exe to PATH'."
}

# Native command output is sent to the host (Out-Host), never to the
# function's output stream: a PowerShell function returns everything its
# body writes, so a child that prints a line would otherwise turn the
# returned exit code into an array and every caller check into a failure.
function Invoke-SystemPython {
    param([string[]]$PythonArgs)
    $python = Find-SystemPython
    $allArgs = @($python.Args) + $PythonArgs
    & $python.Exe @allArgs | Out-Host
    return [int]$LASTEXITCODE
}

function Invoke-VenvPython {
    param([string[]]$PythonArgs)
    & $VenvPython @PythonArgs | Out-Host
    return [int]$LASTEXITCODE
}

# An editable install names this checkout in a UTF-8 .pth file, which Python 3.11 reads in the ANSI
# code page: below a Korean folder that Python then does not start at all. The same folder written
# relative to site-packages is plain ASCII.
function Repair-EditablePath {
    if ($RepoRoot -notmatch "[^\x00-\x7F]") {
        return
    }
    $sitePackages = Join-Path $RepoRoot ".venv\Lib\site-packages"
    Get-ChildItem -LiteralPath $sitePackages -Filter "*rapidtriage.pth" -ErrorAction SilentlyContinue |
        ForEach-Object { Set-Content -LiteralPath $_.FullName -Value "..\..\.." -Encoding Ascii }
}

Set-Location $RepoRoot

if ($Reinstall -and (Test-Path $VenvPython)) {
    Write-Step "Removing existing virtual environment"
    Remove-Item -Recurse -Force (Join-Path $RepoRoot ".venv")
}

if (!(Test-Path $VenvPython)) {
    Write-Step "Creating Python virtual environment"
    $code = Invoke-SystemPython @("-m", "venv", ".venv")
    if ($code -ne 0) {
        exit $code
    }
}

Repair-EditablePath
# pip (and the internet) only when this checkout or one of its dependencies is not installed yet.
Write-Step "Checking the installed rapidtriage"
$code = Invoke-VenvPython @("scripts/project_requirements.py", "web")
if ($code -ne 0) {
    Write-Step "Installing rapidtriage web dependencies"
    $code = Invoke-VenvPython @("-m", "pip", "install", "-U", "pip")
    if ($code -ne 0) {
        exit $code
    }
    $code = Invoke-VenvPython @("-m", "pip", "install", "-e", ".[web]")
    if ($code -ne 0) {
        exit $code
    }
    Repair-EditablePath
}

# Rust engines: built when cargo is installed (also over a loading build, which may be stale), else
# copied from -NativeWheel when one does not load.
# Without them every parser still runs on its Python engine (same rows, slower) and doctor
# says so; the setup never blocks the install.
Write-Step "Installing Rust acceleration engines"
$nativeArgs = @("scripts/install-native-engines.py")
if ($NativeWheel) {
    $nativeArgs += @("--wheel", $NativeWheel)
}
$code = Invoke-VenvPython $nativeArgs
if ($code -ne 0) {
    Write-Host "Rust engine setup failed (exit $code); continuing with the Python engines." -ForegroundColor Yellow
}

Write-Step "Running rapidtriage doctor"
# WHY: handle_doctor exits nonzero only with --strict; without it the fatal-error stop below never fired.
$code = Invoke-VenvPython @("-m", "rapidtriage", "doctor", "--strict", "--host", $HostName, "--port", "$Port")
if ($code -ne 0) {
    Write-Host "Doctor reported a fatal error. Fix the issue above, then rerun this script." -ForegroundColor Red
    exit $code
}

if ($DoctorOnly) {
    exit 0
}

# The server opens the browser itself with a one-time token URL
# (http://host:port/#token=...). Opening $WebUrl here would race the
# token handoff and land the analyst on a token wall.
if ($NoBrowser) {
    $env:RAPIDTRIAGE_NO_BROWSER = "1"
} else {
    Remove-Item Env:RAPIDTRIAGE_NO_BROWSER -ErrorAction SilentlyContinue
}

Write-Step "Starting rapidtriage web UI"
Write-Host "The browser opens automatically with the API token. Press Ctrl+C in this window to stop the server."
# The server stays attached to this console (no pipe) so its output is live.
& $VenvPython @("-m", "rapidtriage", "web", "--host", $HostName, "--port", "$Port")
exit $LASTEXITCODE

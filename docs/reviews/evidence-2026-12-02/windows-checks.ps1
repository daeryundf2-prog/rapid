# Run in PowerShell with QC set to the disposable NTFS scratch directory.
param([Parameter(Mandatory)][ValidateSet('frontend', 'frontend-remaining', 'frontend-static', 'frontend-unit', 'pytest', 'e2e')][string]$Mode)

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$env:TMP = Join-Path $env:QC 'tmp'
$env:TEMP = $env:TMP
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:FORCE_COLOR = '0'
$env:RAPIDTRIAGE_PYTHON = (Get-Command python.exe).Source
$env:RAPIDTRIAGE_NO_BROWSER = '1'
Set-Location (Join-Path $env:QC 'native-repo')

if ($Mode -eq 'pytest') {
    $env:RAPIDTRIAGE_STATE_PATH = Join-Path $env:TMP 'pytest-runs.json'
    $env:RAPIDTRIAGE_CASES_DB = Join-Path $env:TMP 'pytest-cases.db'
    $selection = @(
        'tests/test_search_api.py',
        'tests/test_run_stage_progress.py',
        'tests/test_rapidtriage_source_paths.py',
        'tests/test_rapidtriage_korean_report.py',
        'tests/test_rapidtriage_api.py::RapidTriageApiTests::test_create_run_waits_and_exposes_outputs',
        'tests/test_rapidtriage_api.py::RapidTriageApiTests::test_create_run_rejects_a_missing_root_before_queueing',
        'tests/test_rapidtriage_api.py::RapidTriageApiTests::test_run_extract_copies_rows_builds_zip_and_rejects_outside_paths',
        'tests/test_rapidtriage_api.py::RapidTriageApiTests::test_bookmark_api_writes_run_case_file',
        'tests/test_rapidtriage_api.py::RapidTriageApiTests::test_source_search_sqlite_result_limit_discloses_resume_state'
    )
    $flags = @('-m', 'pytest', '-p', 'no:cacheprovider', '-v', '--durations=8')
    "> python $($flags -join ' ') $($selection -join ' ')"
    'selection: explicit files/node IDs; no marker expression'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    & python @flags @selection
    $code = $LASTEXITCODE
    "[exit=$code elapsed=$($watch.Elapsed.TotalSeconds.ToString('F3'))s]"
    exit $code
}

Set-Location frontend
if ($Mode -eq 'e2e') {
    # No reused server: the directly requested port must be free first.
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect('127.0.0.1', 8791)
        throw 'Port 8791 is occupied; did not contact a different server.'
    } catch [Net.Sockets.SocketException] {
        if ($_.Exception.SocketErrorCode -ne 'ConnectionRefused') { throw }
    } finally {
        $client.Dispose()
    }
    $env:CI = '1'
    $env:RAPIDTRIAGE_CASES_DB = Join-Path $env:TMP 'e2e-cases.db'
    # Only this TXT-only case; other specs generate synthetic image fixtures.
    $tasks = @(@{ name = 'e2e'; args = @('run', 'e2e', '--', 'case-intake.spec.ts', '--grep', 'Q-X1:', '--workers=1', '--retries=0', '--reporter=line') })
} else {
    $tasks = @(
        @{ name = 'install'; args = @('ci', '--no-audit', '--no-fund') },
        @{ name = 'typecheck'; args = @('run', 'typecheck') },
        @{ name = 'test'; args = @('test') },
        @{ name = 'lint'; args = @('run', 'lint') },
        @{ name = 'contrast'; args = @('run', 'check:contrast') },
        @{ name = 'build'; args = @('run', 'build') }
    )
    if ($Mode -eq 'frontend-remaining') {
        $tasks = $tasks | Where-Object { $_.name -notin @('install', 'typecheck') }
    }
    if ($Mode -eq 'frontend-static') {
        $tasks = $tasks | Where-Object { $_.name -in @('lint', 'contrast', 'build') }
    }
    if ($Mode -eq 'frontend-unit') {
        $tasks = $tasks | Where-Object { $_.name -eq 'test' }
    }
}

$failed = $false
foreach ($task in $tasks) {
    $argsForNpm = $task.args
    "> npm $($argsForNpm -join ' ')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    & npm.cmd @argsForNpm
    $code = $LASTEXITCODE
    "[exit=$code elapsed=$($watch.Elapsed.TotalSeconds.ToString('F3'))s task=$($task.name)]"
    if ($code -ne 0) {
        $failed = $true
        if ($task.name -eq 'install') { break }
    }
}
if ($failed) { exit 1 }

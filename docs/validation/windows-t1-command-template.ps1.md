# Windows T1 PowerShell Command Template

Status: template only, not executed
Date: 2026-06-18

This is a Markdown command template, not a PowerShell script. Commands that create, format, acquire, mount, or delete evidence require explicit operator approval before execution.

## Variables

```powershell
$ExternalCorpusRoot = "<external_corpus_root>"
$CaseId = "<case_id>"
$RepoRoot = "<rapid_repo_root>"
$Python = "python"
$RapidResultsPath = Join-Path $ExternalCorpusRoot "rapid-results\\<rapid_output>.json"
$TrustedResultsPath = Join-Path $ExternalCorpusRoot "trusted-exports\\<trusted_export>.csv"
$DiffPath = Join-Path $ExternalCorpusRoot "diffs\\cross-tool-validate.json"
```

## Preflight

```powershell
Set-Location $RepoRoot
git rev-parse HEAD
git status --short
$Python --version
$Python -m pip show rapidtriage
```

## Source Tree Creation

Create the synthetic source tree under `$ExternalCorpusRoot`. Do not use customer data.

```powershell
# Operator approval required before writing to external evidence storage.
# New-Item -ItemType Directory -Force ...
# Set-Content -Encoding UTF8 ...
# New-Item -ItemType File ...
```

## NTFS VHD/VHDX Creation

```powershell
# Operator approval required.
# These are placeholders only. Do not run without confirming target paths.
# New-VHD ...
# Mount-VHD ...
# Initialize-Disk ...
# New-Partition ...
# Format-Volume -FileSystem NTFS ...
```

## E01/Ex01 Acquisition

```powershell
# Operator approval required.
# Replace with approved acquisition tool commands.
# <acquisition_tool> <source_volume_or_disk> <output_e01_path>
# <ex01_capable_tool> <source_volume_or_disk> <output_ex01_path>
```

## Hash Recording

```powershell
Get-FileHash -Algorithm SHA256 <path> | Tee-Object -Append (Join-Path $ExternalCorpusRoot "hashes\\SHA256SUMS.txt")
```

## Trusted/Reference Export

```powershell
# Operator approval required.
# Replace with approved trusted/reference export command.
# Do not store license-restricted raw vendor output in public Git.
```

## Rapid Actual Run

```powershell
# Operator approval required.
# Replace with the approved Rapid command.
```

## Trusted Diff

```powershell
$Python -m rapidtriage cross-tool-validate --rapid-output $RapidResultsPath --reference-output "<tool>=$TrustedResultsPath" --output $DiffPath --json
```

## Not Completed By This Template

- Actual E01/Ex01 generation.
- Actual trusted export.
- Actual Rapid recovery run.
- Technical/methodology/operator/legal review.

Do not add binary evidence to Git.

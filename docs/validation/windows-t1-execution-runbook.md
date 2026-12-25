# Windows T1 E01/Ex01 Execution Runbook

Status: prepared, not executed
Date: 2026-06-18
Scope: External Windows T1 minimal E01/Ex01 evidence execution

This runbook prepares the operator workflow for a future external Windows run. It does not create E01/Ex01 images, run trusted forensic tools, or complete review signoff.

## Purpose

Produce a minimal, synthetic, Windows-generated NTFS T1 corpus outside Git and collect enough artifacts to evaluate Rapid against independent trusted/reference results.

## Preconditions

- Engineering Baseline is Green in a clean `/tmp` venv.
- External evidence storage path is approved.
- Windows host is approved for synthetic forensic validation.
- No customer data, PII, malware, contraband, secrets, or actual case data is used.
- Operator and reviewer identities are recorded.
- Dangerous acquisition or disk-formatting operations have explicit operator approval.

## External Evidence Storage Placeholder

Use an operator-provided path:

```text
<external_corpus_root>/
  source-tree/
  images/
    e01/
    ex01/
  manifests/
  trusted-exports/
  rapid-results/
  diffs/
  logs/
  hashes/
  reviews/
  bundle/
```

Do not place this directory inside the Git repository.

## Windows Host Requirements

- Windows 10/11 or Windows Server host/VM.
- NTFS volume available for the synthetic source tree.
- Python 3.11 or newer.
- Rapid checkout at the intended commit.
- Long path policy recorded.
- Timezone recorded.
- External trusted/reference tools installed only if approved.

## Required Tool Records

Record version and command output for:

- Python.
- Rapid / `rapidtriage` package.
- Acquisition tool.
- Ex01-capable tool, if used.
- Trusted/reference tools.
- PowerShell version.
- Windows build.

## T1 Source Tree Creation

Create only synthetic text fixtures:

```text
source-tree/
  hello.txt
  same-content-a.txt
  same-content-b.txt
  unicode/
    한글파일.txt
  spaces/
    file with spaces.txt
  nested/
    level1/
      level2/
        nested-example.txt
  duplicates/
    a/
      duplicate.txt
    b/
      duplicate.txt
  zero-byte/
    empty.txt
```

Record SHA-256 and size for every file before acquisition.

## NTFS VHD/VHDX Procedure

Creating, formatting, mounting, or detaching disks requires operator approval. Store all disk artifacts outside Git. Record command history, volume ID, filesystem type, and timestamps.

## E01 Acquisition Procedure

1. Confirm the source NTFS volume is no longer being modified.
2. Acquire E01 using the approved acquisition workflow.
3. Store segments under `<external_corpus_root>/images/e01/`.
4. Record acquisition command, version, operator, host, timestamp, and SHA-256.
5. Populate a truth manifest under `<external_corpus_root>/manifests/`.

## Ex01 Acquisition Procedure

1. Confirm an approved Ex01-capable workflow exists.
2. Record encryption/compression/container settings.
3. Store Ex01 artifacts under `<external_corpus_root>/images/ex01/`.
4. Record acquisition command, version, operator, host, timestamp, and SHA-256.
5. Populate a truth manifest under `<external_corpus_root>/manifests/`.

## Hash Recording

Record:

- Source file SHA-256 and size.
- Image segment SHA-256 and size.
- Trusted/reference export SHA-256.
- Rapid output SHA-256.
- Diff result SHA-256.
- SHA-256 of every file in the bundle.

## Trusted Tool Export

Trusted/reference tools must not be treated as absolute truth. Export results outside Git as CSV, JSON or JSONL, and document license restrictions.

## Rapid Run

Run Rapid against the external E01/Ex01 images only after operator approval. Write the outputs and logs to `<external_corpus_root>/rapid-results/` and `<external_corpus_root>/logs/`.

## Trusted Diff

```powershell
python -m rapidtriage cross-tool-validate --rapid-output <rapid_output_json> --reference-output "<tool>=<trusted_export>" --output <diff_json> --json
```

Critical differences require review before any release decision.

## Evidence Bundle

Lay out the bundle as in `release-evidence-bundle-structure.md`.

The bundle root must not contain raw image binaries, recovered outputs, customer data, secrets, or license-restricted vendor output.

## Review and Signoff

Release Evidence remains blocked until these reviews are complete:

- Technical review.
- Forensic methodology review.
- Operator review.
- Legal review.

## Files Never Allowed In Git

- `.E01`, `.Ex01`, `.dd`, `.raw`, `.img`, `.vhd`, `.vhdx`, `.aff`, `.001`.
- Recovered evidence output.
- Customer data.
- PII.
- Malware or suspicious payloads.
- Secrets and tokens.
- License-restricted vendor output.

## Stop Conditions

Stop before execution and report if:

- External storage path is missing.
- Windows host is unavailable.
- Acquisition tool is not approved.
- Trusted/reference tool output is license-restricted without storage policy.
- A command would format, mount, acquire, or delete data without explicit operator approval.
- Review completion is required for a release claim.

# E01/Ex01 Known-Answer Corpus Design

Status: designed only
Date: 2026-06-17
Scope: E01/Ex01 recovery validation design for future external evidence runs

This directory defines the known-answer corpus needed before Rapid can make report-defensible E01/Ex01 recovery claims.

It does not contain evidence images, recovered files, external tool exports, or executed validation results. Those artifacts must stay outside Git unless a future policy explicitly approves a tiny synthetic text fixture.

## Documents

| Document | Purpose |
| --- | --- |
| `e01-ex01-known-answer-corpus.md` | Corpus tiers, required cases, pass/fail status model, metrics, and evidence handling policy. |
| `truth-manifest-schema-v1.md` | Versioned schema for expected answers, evidence provenance, hashes, tool runs, and measurable outcomes. |
| [truth-manifest-schema-v1.schema.json](truth-manifest-schema-v1.schema.json) | Machine-readable JSON Schema for the designed truth manifest contract. |
| `trusted-tool-diff-protocol.md` | Protocol for comparing Rapid results with libewf, Sleuth Kit, and vendor or manual review exports. |
| `validation-matrix.md` | Pass/fail execution matrix for E01, Ex01, recovery, corruption, Unicode, SSD/TRIM, and scale cases. |
| `t1-minimal-e01-ex01-corpus-procedure.md` | External T1 E01/Ex01 execution procedure; documented only, not executed. |
| `templates/` | Schema-valid T1 manifest examples with dummy hashes; not release evidence. |

## Current Evidence Boundary

- This directory adds corpus design only.

The internal `core-forensics-022-e01-fixture` dataset is useful for smoke and contract checks, but it is not a replacement for real or approved lab E01/Ex01 known-answer evidence.

## Comparison Commands

- `rapidtriage known-answer-qc` reads a manifest with a `datasets` list, hashes the evidence paths it names, and compares it with an optional reference manifest. It does not read a truth manifest.
- `rapidtriage cross-tool-validate` compares a Rapid JSON, JSONL or CSV output with the export of another tool.
- `rapidtriage image-workflow-validate` compares the image workflow record with a reference tool.

A reference export is an independent reference, not absolute truth.

## Release State Labels

| Label | Meaning |
| --- | --- |
| Designed | Documentation defines what evidence is required. |
| Implemented | Commands can hash the evidence and compare the result files. |
| Executed | Approved corpora were run and output artifacts were produced. |
| Reviewed | Technical, forensic methodology, operator, and legal review records are attached. |

This directory currently satisfies `Designed` for external T1 E01/Ex01 execution.

## Release Checklist Connection

`docs/rapidtriage-release-checklist.md` links to this directory as the E01/Ex01 known-answer corpus design authority. That checklist link is not execution evidence. Release evidence still requires executed corpus runs, trusted/reference diffs, and independent review records.

## Next Implementation Path

1. Create one minimal synthetic E01 and one minimal synthetic Ex01 lab image outside Git.
2. Populate a `truth-manifest-schema-v1` JSON manifest for each image.
3. Run `rapidtriage run` and `rapidtriage e01-hash` against each image.
4. Export trusted reference rows using libewf, Sleuth Kit, and at least one independent reviewer or vendor workflow.
5. Run `rapidtriage image-workflow-validate`, `rapidtriage cross-tool-validate`, and `rapidtriage known-answer-qc`.
6. Attach pass/fail outputs and review signoffs before changing any release blocker status.

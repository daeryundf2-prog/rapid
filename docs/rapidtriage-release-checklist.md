# Rapid Release Checklist

## Required Checks

- Run `python -m unittest discover -s tests`.
- Run `python -m tests.pytest_style` (test functions unittest does not see).
- Run `python -m compileall -q rapidtriage`.
- Run `python -m ruff check rapidtriage tests scripts`.
- Run `python -m vulture rapidtriage tests scripts --min-confidence 80`.
- Run `python scripts/known-answer-qc.py --manifest tests/fixtures/known_answer/tier0-basic/manifest.json --check-files --fixture-root tests/fixtures/known_answer/tier0-basic/files --json`.
- Run `python scripts/trusted-diff.py --manifest tests/fixtures/known_answer/tier0-basic/manifest.json --rapid-results tests/fixtures/known_answer/tier0-basic/rapid-results.json --trusted-results tests/fixtures/known_answer/tier0-basic/trusted-results.json --json`.
- Run `python scripts/normalize-trusted-export.py --tool synthetic-tsv --input tests/fixtures/known_answer/tier0-basic/synthetic-trusted-export.tsv --json`.
- Run `python scripts/build-evidence-bundle.py --root tests/fixtures/known_answer/tier0-basic --json`.
- Run `cd frontend && npm ci && npm run build` and confirm `rapidtriage/web/static/v2` has no diff.
- Run `python -m build --wheel --sdist`.
- Run `rapidtriage sample --run --overwrite`.
- Run `rapidtriage benchmark --output-dir ./release-benchmark --file-count 1000 --overwrite`.
- Run `rapidtriage validation --output-dir ./release-validation --overwrite`.
- On Windows, run `.\scripts\windows\smoke-test-rapidtriage.ps1`.
- On macOS/Linux, run `sh scripts/smoke-test-rapidtriage.sh`.
- Build the Windows bundle from the release commit's CI wheel: `python scripts/build-windows-bundle.py --wheel <rapidtriage-*-cp312-cp312-win_amd64.whl>`.
- Run `python scripts/build-release.py --output-dir release --windows-bundle <rapidtriage-*-windows-x64.zip>` and attach `SHA256SUMS` plus `dependency-inventory.txt`. The build also emits `sbom.cyclonedx.json` (via `scripts/generate-sbom.py`) and `release-signature-manifest.json` (via `scripts/sign-release.py`); set `RAPIDTRIAGE_SIGNING_KEY` before the build to attach an HMAC-SHA256 manifest signature, then verify with `python scripts/sign-release.py --release-dir release --verify` (add `--require-signed` to reject unsigned manifests).
- Run `python scripts/build-release.py --output-dir release --verify`.
- Run `python scripts/check-dependencies.py --output logs/dependency-monitoring.json` and attach the dependency monitoring/SBOM evidence.
- Run `python scripts/verify-release-evidence.py --release-dir release --validation-dir release-validation --benchmark-dir release-benchmark --smoke-dir rapidtriage-windows-smoke --smoke-dir rapidtriage-macos-linux-smoke --require-smoke-platform windows --require-smoke-platform macos-linux --output-dir release-evidence`.
- Attach `release-manifest.json`, `smoke-summary.json`, and `smoke-summary.md` for each smoke-tested platform.
- If `release-evidence-report.md` fails, resolve its Next Actions before distributing the build.
- Run the Windows/macOS usability checklist in `docs/rapidtriage-fresh-machine-smoke-test.md` before calling the release analyst-ready.
- Attach SHA256 checksums, dependency inventory/SBOM, and signing/notarization verification output for every distributed artifact.
- Attach independent validation notes for parser corpus, large-case performance, and legal/report wording review.
- Designed: E01/Ex01 known-answer corpus requirements are documented in `docs/validation/known-answer-corpus/README.md`.
- Implemented: Tier 0 synthetic validation plumbing, observed-result normalization, trusted-diff skeleton, and bundle manifest generation are implemented for engineering checks only.
- Executed: Real E01/Ex01, Windows NTFS, trusted/reference tool, scale, and review evidence remains required before any E01/Ex01 recovery readiness claim.
- Reviewed: Technical, forensic methodology, operator, and legal review records must be attached before release suitability can be claimed.

## Artifact Build

```bash
python scripts/build-windows-bundle.py --wheel <rapidtriage-*-cp312-cp312-win_amd64.whl>
python scripts/build-release.py --output-dir release --windows-bundle <rapidtriage-*-windows-x64.zip>
```

Expected artifacts:

- Wheel and source distribution when build is not skipped.
- `rapidtriage-<version>-windows-x64.zip`: the self-contained Windows bundle with launchers, user docs, `THIRD-PARTY-NOTICES.txt` and its own `SHA256SUMS`.
- Release validation JSON/Markdown package.
- SHA256SUMS, `sbom.cyclonedx.json`, `release-signature-manifest.json` (HMAC-SHA256 signed when `RAPIDTRIAGE_SIGNING_KEY` is set), signing/notarization evidence, and dependency inventory/SBOM.
- `release-evidence-report.json` and `release-evidence-report.md` showing PASS/FAIL for the release folder, validation package, benchmark and smoke tests.
- Support contact/SLA document and emergency parser-fix policy.

## Release Notes Must Include

- Supported evidence inputs and limitations.
- E01/Ex01 external tool requirements.
- Test and benchmark result summary.
- Known parser coverage gaps.
- Security note for non-localhost web binding.
- Signing/notarization status for Windows/macOS artifacts.
- Independent validation scope, known false positives/false negatives, and support SLA/escalation contact.
- Migration notes for Case DB, report format, parser output, and deployment changes.

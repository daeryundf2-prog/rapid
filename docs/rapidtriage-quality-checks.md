# Rapid Quality Checks

Local quality infrastructure that complements the test suite and static
analysis gates. All commands assume an environment with the `test` extra
installed (`python -m pip install -e ".[web,test]"`).

## Test coverage

`coverage` is included in the `test` extra and configured in
`pyproject.toml` (`[tool.coverage.run]`, `[tool.coverage.report]`). Coverage
carries a **`fail_under = 80`** floor: `coverage report` exits non-zero
when total branch coverage drops below 80%. The measured baseline is 82%
(846 tests, 2026-09); the floor is deliberately a little below the
baseline so minor fluctuations do not break the build — raise it as
coverage grows rather than lowering it.

```bash
python -m coverage run -m unittest discover -s tests
python -m coverage combine   # merges parallel data files into .coverage
python -m coverage report    # per-file table; fails under 80% total
python -m coverage html      # optional browsable report in htmlcov/
```

The config measures `rapidtriage/` with branch coverage enabled and omits
`tests/` and package `__init__.py` files. `.coverage` data files and
`htmlcov/` are gitignored.

## API contract snapshot

`tests/test_rapidtriage_api_contract.py` pins the public API surface: every
path, HTTP method, and operationId from `create_app().openapi()` is compared
against the checked-in fixture `tests/fixtures/api_openapi_snapshot.json`.

The test fails when an endpoint is added, removed, or renamed without
regenerating the fixture. When the API change is intentional, regenerate:

```bash
python scripts/update-api-snapshot.py
# or inside the test run:
RAPIDTRIAGE_UPDATE_API_SNAPSHOT=1 python -m unittest tests.test_rapidtriage_api_contract
```

Commit the regenerated fixture together with the API change.

## Doc reference scanner

`scripts/check-doc-refs.py` scans `README.md` and `docs/**/*.md` for inline
code tokens and markdown link targets that reference repository paths
(`rapidtriage/core/run/` package, `scripts/build-release.py`, `api/app/factory/`-style
package-relative tokens, `tests/test_rapidtriage_api.py::test_name`,
`file.py:123` line-number suffixes) and
reports references that no longer resolve to a real file or directory.

```bash
python scripts/check-doc-refs.py            # exits 1 on stale refs in maintained docs
python scripts/check-doc-refs.py --json     # structured report
python scripts/check-doc-refs.py --warn-only # report only, always exits 0
```

Historical record documents — `docs/plans/`, `docs/validation/`, dated
`release-notes-*` files, and the `rapidtriage-core-forensics-*-validation.md`
batch records — are listed as informational `STALE (historical)` entries and
do not fail the check; they record what was true when written. A historical
doc whose stale paths are acknowledged records carries the banner

```markdown
> _Historical document — paths may reference pre-refactor layout._
```

directly after its first heading; the scanner detects that marker and
suppresses the file's findings entirely. CI runs the scanner as a real
gate — it exits 1 on stale refs in maintained docs (see the "Check doc
path references" step in `.github/workflows/rapidtriage-ci.yml`).

## CI stages

| Stage | When | What |
| --- | --- | --- |
| 1 | Each commit of a pull request that is no draft | All Python tests on Linux with Python 3.12, the frontend checks, the contract check; the Rust engines when `engines/` changed |
| 2 | Before the merge, by the label `windows-check` | All Python tests on Windows with Python 3.12 and its Rust engines |
| 3 | For a release, started by hand | All 25 checks: Python 3.11 and 3.12 on Linux and Windows, the frontend, the contracts, the Rust engines and the wheels; macOS when asked |

Stages 1 and 3 are in `.github/workflows/rapidtriage-ci.yml`, stage 2 is in `.github/workflows/before-merge.yml`.
A newer commit stops the older run of stages 1 and 2.

The label counts for the commit that is the last one when it is added. For a newer commit the job "Windows tests before the
merge" is shown as skipped, which is no pass. Take the label off and add it again:

```bash
gh pr edit <number> --remove-label windows-check
gh pr edit <number> --add-label windows-check
```

Stage 3 runs on the head of a branch or tag. It refuses to start when that is not the commit that was named, so its results always
stand on the commit they are for. For an older commit, point a branch or tag at it first.

```bash
gh workflow run rapidtriage-ci.yml --ref <branch or tag> -f commit=<full SHA>
gh workflow run rapidtriage-ci.yml --ref <branch or tag> -f commit=<full SHA> -f macos=true
```

What passed, failed or did not run on a commit; the exit status is 0 only when stages 1 and 2 passed:

```bash
python .github/scripts/already-checked.py <full SHA>
```

After a merge into main only the frontend checks run when the merged files are exactly those that passed stages 1 and 2. When they
differ, or when that cannot be told, both stages run again. The dependency audit runs every Monday.

A pull request is checked as merged into the main of that moment, so a branch may be behind main. But when main changed after stage 1 or 2,
both run again after the merge. To avoid that, bring the branch up to the new main right before the merge, and then add the label:

```bash
gh pr update-branch <number>
gh pr edit <number> --add-label windows-check
```

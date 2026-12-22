# Rapid Admin Deployment Guide

Rapid is local-first by default. Deploy it as a workstation tool unless a separately reviewed multi-user server is introduced.

## Deployment Checklist

- Install from a verified wheel, sdist, or portable ZIP only after checking the release `SHA256SUMS`.
- Verify `release-manifest.json`, `admin-guide-coverage-manifest.json`, and `update-manifest.json`.
- On Windows, run `scripts\windows\smoke-test-rapidtriage.ps1`; on macOS/Linux, run `sh scripts/smoke-test-rapidtriage.sh` before handing the build to analysts.
- Keep case output, logs, crash exports, and report bundles outside evidence roots.
- Use `rapidtriage web --auth-token ...` for any non-localhost bind and record who received the token.
- For several examiners, prefer per-user tokens (`RAPIDTRIAGE_TOKENS_FILE`, one `name=token` line per person, `chmod 600`): every write then records that person. The server re-reads the file when it changes, so add a person or delete their line (revoke) without a restart; a malformed edit is refused with a warning in the server log and the previous tokens stay in force. Each examiner can check the recorded name in the console's status bar ("기록 이름") or with `GET /api/whoami`.
- Use `rapidtriage web --crash-log-dir ...` for local-only crash report storage.
- Back up Case DB files with `rapidtriage case-backup CASE.db --output-dir BACKUP`.
- Restore with `rapidtriage case-restore BACKUP/rapidtriage-case-backup-manifest.json --output CASE-restored.db`.
- Run `scripts/check-dependencies.py` and keep the dependency inventory/SBOM with the release evidence.
- Run `python scripts/crash-export-smoke.py --output-dir logs/crash-export-smoke --json` and keep `crash-export-smoke.json` plus the generated ZIP bundle with release evidence.
- Run `python scripts/crash-redaction-review.py logs/crash-export-smoke/crash-export-smoke.json --json` and keep `crash-redaction-review.json` with the same release evidence folder.
- Run `python scripts/parser-sandbox-smoke.py --output logs/parser-sandbox-smoke.json --json` and keep the subprocess isolation smoke result with security evidence.
- Run `python scripts/security-hardening-review.py --output logs/security-hardening-review.json --json` to capture the release host's local hardening baseline, document hashes, auth/no-upload boundaries, and preserved AppSec/sandbox blockers.
- Pass those JSON files and `scripts/check-dependencies.py --output logs/dependency-monitoring.json` output to `scripts/verify-release-evidence.py` with `--crash-smoke-json`, `--crash-redaction-review-json`, `--parser-sandbox-smoke-json`, `--dependency-monitoring-json`, and `--security-hardening-review-json` so release evidence fails if the ZIP hash, redaction review, parser-isolation smoke result, dependency CI/SBOM contract, release-blocking dependency policy, or hardening self-review is missing.

## Install And Update Runbook

1. Create a clean workstation folder such as `C:\RapidTriage` or `/opt/rapidtriage`.
2. Copy the release package, `SHA256SUMS`, `release-manifest.json`, and update manifest into the folder.
3. Verify checksums before execution with `python scripts/build-release.py --output-dir release --verify` or a platform hash tool.
4. Start through the platform launcher instead of ad-hoc Python commands when analysts are using the workstation.
5. For updates, preserve `cases/`, `logs/`, local crash exports, backup manifests, and reviewer bundles before replacing application files.
6. After every update, rerun the smoke test and attach the resulting summary to the deployment record.

## Authentication And Network Boundary

- Keep the web UI bound to `127.0.0.1` for single-user workstation review.
- If remote access is unavoidable, bind only on an approved internal interface, require `--auth-token`, and record the operator, host, port, token owner, and expiry.
- Do not expose Rapid directly to the internet.
- Raise the open-file limit before starting a LAN server (`ulimit -n 4096` in the terminal, or `LimitNOFILE=4096` for a systemd service). `rapidtriage web` raises the soft limit toward the hard limit itself (at most 8192) and prints the limit in effect; at 256, the macOS terminal default, about 245 idle connections from any LAN device stalled the server.
- `rapidtriage web` caps concurrent connections at `RAPIDTRIAGE_LIMIT_CONCURRENCY` (default 1000, at most half the open-file limit; further requests get 503), closes idle keep-alive connections after 5 seconds, and gives in-flight requests 10 seconds on SIGTERM/Ctrl-C (waiting `wait: true` run requests answer at once; queued runs are marked `interrupted`).
- Request bodies are capped at 8 MiB (`RAPIDTRIAGE_MAX_BODY_BYTES`; hash-set uploads 50 MB). For office use put a reverse proxy (Caddy, nginx) in front with TLS, the same body limit (nginx `client_max_body_size 51m` for hash-set uploads), header/body read timeouts (nginx `client_header_timeout 10s`, `client_body_timeout 30s`), and an allow list of examiner IPs in the firewall: uvicorn itself does not close a connection that never sends a complete request.
- With API auth on, the API schema and docs pages (`/openapi.json`, `/docs`, `/redoc`) also need the token.
- Treat browser sessions as evidence-adjacent because source previews, reviewer notes, and report drafts may be visible.

## Backup, Restore, And Logging

- Back up the Case DB before upgrades, parser experiments, bulk imports, or report submission.
- Verify restore output with the backup manifest hash before deleting the previous case database.
- Keep `logs/`, crash reports, smoke summaries, validation packages, dependency reports, and release manifests together.
- Do not store logs inside the original evidence mount or extracted evidence root.
- For failed deployments, preserve stdout/stderr, smoke summary JSON, crash report JSON, and the release manifest.

## Security Hardening

- Do not expose the web UI to the internet.
- Usage telemetry is recorded on this computer only and is on by default. It holds durations, count ranges and feature names, never evidence content, paths or search terms (`docs/telemetry.md`). Turn it off with `rapidtriage telemetry disable`, or for every user with the environment variable `RAPIDTRIAGE_TELEMETRY=off`; `rapidtriage telemetry status` and `rapidtriage enterprise-policy --json` show the real state.
- Rapid does not upload evidence, telemetry or crash reports.
- Treat reviewer bundles as sensitive because they contain hashes, notes, selected evidence metadata, and reports.
- Run `scripts/check-dependencies.py` during release preparation.

## Evidence Handling And Handoff

- Preserve original evidence hashes outside Rapid and compare them with any source hash emitted by the tool.
- Keep generated reports, exhibit bundles, reviewer bundles, and case backups in a controlled output folder.
- Before handoff, include `release-manifest.json`, `SHA256SUMS`, dependency inventory/SBOM, smoke summaries, validation report, and known limitations.
- Mark any missing external evidence, such as Windows signing, macOS notarization, independent AppSec review, or fresh-machine deployment proof, as a release blocker rather than a completed commercial claim.

### 제한형 공유 서버의 사건 권한

단일 담당자의 작업공간과 공유 서버를 구분한다. 사용자별 토큰만 켜면 작업자 이름을
기록하지만 사건을 격리하지 않는다. 조회와 내보내기를 사건별로 제한할 서버에서는
`RAPIDTRIAGE_TOKENS_FILE`과 `RAPIDTRIAGE_CASE_ACCESS_FILE`을 **함께** 설정한다.
권한 파일은 서버 관리자가 통제하며, 콘솔 사용자가 쓸 수 있는 원본·산출물 경로
밖에 둔다. 권한 파일에 토큰이나 사건 내용을 넣지 않는다. 형식은 다음과 같다.

```json
{"cases":{"case-synthetic":{"reader":["read"],"examiner":["read","export"]}}}
```

- 키는 작업공간 사건 ID이며, 사용자 이름은 인증된 토큰 계정명과 정확히 일치해야 한다.
  실행은 작업공간의 기존 사건 연결을 따르며 연결이 없는 실행은 공유 모드에서 거부한다.
  사건·실행의 목록은 권한이 있는 항목만 반환한다.
- 원본 파일·추출 ZIP·서버 생성 CSV와 보고서 다운로드 등은 `export`가 필요하다.
  `export`에는 `read`도 필요하다. 파일이 미등록·손상·삭제된 경우 권한을 복원하지 않는다.
  다운로드 시마다 현재 권한을 확인하지만, 이미 전달한 데이터를 회수할 수는 없다.
- 초기 공유 모드는 명시된 조회와 내려받기만 지원한다. 등록·가져오기·미분류 API 및
  다중 사건 조회는 공유 모드에서 거부한다. 신뢰된 운영자가 기존 단일 담당자 관리 환경에서
  사건 등록과 실행 연결을 완료한다. 서로 다른 사건의 증거·산출물 경로는 겹치지 않게 운영한다.
- 브라우저에 조회로 보낸 행은 복사·저장을 막을 수 없다. 클라이언트가 이미 수신한 행으로
  만드는 비공식 복사까지 차단할 수는 없다. 콘솔의 공식 선택 행·보고서 초안 CSV 동작은
  클릭할 때마다 서버의 현재 내보내기 권한을 확인한다. 권한 모드는 저장소 접근 통제를
  대체하지 않으며, 별도 서비스가 같은 산출물을 직접 제공해서도 안 된다.

CLI의 `--remote`와 비루프백 바인딩에서 사용자별 토큰을 쓰려면 유효한 사건 권한 파일이
필수다. 설정하지 않았거나 파일이 잘못되면 실행을 시작하지 않는다. 루프백 뒤에
역방향 프록시를 붙여 공유할 때도 운영자가 이 설정을 명시해야 한다.

공유 조회는 기존 연결 레코드에 기록된 증거·런 입력 경로와 산출물 위치가 현재 런과
일치할 때만 제공한다. 연결 정보가 불완전한 예전 기록은 표시·다운로드를 보류하고,
신뢰된 운영자가 원본 기록을 검토한다. 경로 일치는 획득 당시 바이트 일치의 증거가 아니다.

# Rapid 전체 Moonshot — 기준선 조사 (미완료)

대상: `daeryundf2-prog/rapid`의 `origin/main` `32dbd1cb218e1f6f86c57ebb1bbdbae66e6eeb8a`. macOS arm64, Python 3.12, 합성 입력만 사용. 아래는 개선 후 수치가 아니라 초기 관측이다. 비교할 수 없는 지표는 0으로 치환하지 않았다.

| 목표 | 초기 관측 | 개선 후 | 완료 기준 및 남은 검증 |
|---|---|---|---|
| 증거 정확성 | 등록 수집기 키 44개 중 스냅샷 교체 픽스처 **31/44 (70.5%)**. 10개는 전체 파일 해시를 싣지 않는 유형으로 분류만 되고 3개는 이 행렬 밖. `tests/invariants` **124개 실행: 91개 통과, 33개 예상 실패, 예기치 않은 실패·오류 0**. | 미착수 | 31/44는 세 불변식 전부의 완전한 가족 커버리지 수치가 아니다. 실제 가족·등록 키를 매핑하고 행→출처·provenance·스냅샷 관측을 각각 채운다. 실패 0 및 모든 예상 실패 수정 또는 연결된 결함으로 정당화. |
| 검토 상태 무결성 | 기존 `test_property_review_versions` **4/4 통과**(오래된 편집 거부, 정확한 되돌리기, 배정·태그 변경). | 미착수 | 이 4개는 목표 전이와 별개다. 재개, 동일·변경 재수입, 병합/이관, 엔진 폴백을 실제 진입점에서 검증하고 판정·메모·북마크·보고 표시 손실을 센다. 현 기준선의 해당 전이 전수와 손실 건수는 미측정. |
| 수집 속도 | 이전 브랜치 보고서의 100,023개 합성 파일: **510 → 228.3초**(보고서 §1), 또는 다른 비교 **280.2 → 228.3초**(§5); 풀 최저 **122.9초**, 기본값 아님. 동일 벽 시간 비교가 아니며 최신 main 신규 실행 없음. | 미착수 | 공용 합성 트리 미생성, 생성기 `/tmp/moonshot/build_corpus.py` 확인. 같은 입력·경로·캐시 정책·완료 결과의 기준을 고정하고, 벽 시간 1/10 이하 및 시간 필드 외 바이트 동일성을 입증한다. 읽기 바이트·파일 open·디렉터리 walk를 같은 경계에서 센다. 이전 기본 동시성의 36파일 비교는 129개 중 3개 비동일이라 통과 증거가 아니다. |
| 콘솔 | 정적 기능맵 **1,043개 항목 = 조작 685, 패널 312, 다이얼로그 30, 화면 16**. 프로젝트 색상 토큰 검사 **7개 모드, 실패 0, 누락 0**. | 미착수 | 정적 맵과 토큰 검사는 실제 브라우저 조작이나 렌더링을 증명하지 않는다. 이 세션의 native Eval에 browser 프리루드가 없어서 실제 조작 수/콘솔 오류, 키보드, 320·390·768px, 렌더링 대비와 독립 시각 검토 미검증. |
| Windows 경로 | 기존 좁은 Python 테스트 **3/3 통과**(드라이브 루트, 대소문자 구분 디렉터리, DOS 8.3 별칭). Windows `ntpath`를 주입한 확장 경로 변환 **3/3 통과**(드라이브, UNC, 이미 접두사 있음). | 미착수 | 4개 경로 범주에서 좁은 시뮬레이션 증거만 있다. 전체 Python 스위트와 실제 Windows I/O·볼륨 동작은 돌리지 않았다. macOS 통과를 Windows 통과로 세지 않는다. |

## 재현 범위

- 정확성: `flock /tmp/saessak-rapid-suite.lock env RAPIDTRIAGE_NO_BROWSER=1 PYTHONDONTWRITEBYTECODE=1 uv run --no-project --python 3.12 --with pyyaml --with fastapi --with httpx --with hypothesis python -m unittest discover -s tests/invariants` (테스트 시간 3.954초). 픽스처와 등록·분류 숫자는 `tests/invariants/test_collector_snapshots.py`의 `CASES`, `_builtin_providers()`, `NO_FILE_DIGEST`에서 집계. `unittest expectedFailure` 33개는 실제 실패가 없다는 뜻이 아니다.
- 상태/Windows: 같은 Python 환경에서 `tests.test_property_review_versions`, `CollectPathTests.test_case_distinct_physical_entries_and_legacy_windows_glob`, `RapidTriageE01Tests.test_native_walk_dedupes_dos_aliases_and_keeps_dos_only_names`, `WindowsRootRulesTests.test_drive_root_overlaps_every_folder_on_its_drive`. 확장 경로는 `rapidtriage.core.extraction_failures.extended_length_path`를 `os.name='nt'`, `os.path=ntpath` 조건에서 세 가지 합성 입력으로 실행.
- 콘솔: `jq`로 `frontend/feature-map.json`의 `features`를 종류별 집계하고, `cd frontend && npm run check:contrast`를 실행. 색상 검사는 CSS 토큰 계산이다.
- 속도: 별도 브랜치 `moonshot/ds-collect`의 `7bf85bfb:MOONSHOT-REPORT.md` §§1, 3, 5, 8 및 보조 `shared/moonshot-codex1-report.md`를 참조. 예전 계측치는 새 기준선이나 후보 승리로 채택하지 않았다.

## 다음 단계와 제한

- 디스크 확인 당시 약 140GB 가용. `gh pr list`는 CLI 인증이 없어 실행 결과를 얻지 못했다. 지시서의 #215, #249, #250과 겹치는 변경은 피한다.
- 지정된 Astra 모델은 보이지만 이 세션에서는 로컬 작업 세션 도구가 잘못된 원격 배치 입력을 요구해 실행이 시작되지 않았다. 현재 숫자는 별도 작업 세션이 아닌 HEAD에서 확인한 부분 조사다.
- 현 상태에서 다섯 지표의 차이를 비교할 수 없으므로 개선 순위를 확정하지 않았다. 동일 100,023파일 속도 기준선과 실제 콘솔·검토 전이의 범위를 먼저 숫자로 확정한다. 제품 코드 변경, 원격 변경, 실행하지 않은 확인의 합격 판정은 없다.

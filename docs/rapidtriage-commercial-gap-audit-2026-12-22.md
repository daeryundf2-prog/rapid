# 상용화 점검 (2026-12-22)

기준 커밋 `434d1a193`(PR #330)의 소스를 읽어 정리했습니다. 점수나 게이트 값은 이 문서로 바뀌지 않습니다. `commercial_claim_allowed=false`는 그대로입니다.

고객은 인터넷이 끊긴 Windows 분석 PC를 쓰는 한국어 분석관으로 가정했습니다. 카카오톡 복호화와 메모리 분석 모듈은 점검하지 않았습니다.

표의 "부족한 점"은 이 문서를 쓴 시점입니다. 지금 상태는 아래와 같습니다.

## 지금 상태 (2026-12-23)

| 항목 | 상태 |
|---|---|
| A1, A2, A3, A5 | 닫힘 (#336). Python 없이 켜지는 Windows 배포본, 버전을 고정한 의존성 |
| A4 | 닫힘 (#336). 콘솔의 버전 표시는 #373 |
| A6 | 닫힘 (#338) |
| B1, B2, B3 | 닫힘 (#332) |
| C1, C4, C6, C7 | 닫힘 (#334, #358) |
| C2, C3, C8 | 닫힘 (#337) |
| C5 | 닫힘 (#338) |
| C9 | 닫힘 (#340) |
| D1, D2, D3 | 닫힘 (#335) |
| D4, D5 | 닫힘 (#335, #338). 콘솔 화면은 #373 |
| D6 | 닫힘 (#336) |
| E1, E2 | 닫힘 (#352) |
| E3 | #373 |
| F1, F2 | 닫힘 (#339) |
| F3, F4 | 닫힘 (#351) |

이 표에 없던 빈틈도 닫았습니다: 손상된 레코드 하나로 이미지 추출이 멈춤(#354), ZIP 안의 메일(#367), Sleuth Kit 없이 $MFT·USN·$LogFile(#369)과 FAT·exFAT(#370)과 대체 스트림(#371) 읽기.

아직 열려 있는 것은 "주인님이 정할 일"과 PR #258의 4번(하이브·ESE·이미지를 한 번만 읽고 해시)입니다. 4번은 100 MB당 0.2초가 채 안 걸려 급하지 않습니다.

## 코드로 닫을 수 있는 것

### A. 설치와 업데이트

| # | 부족한 점 | 근거 |
|---|---|---|
| A1 | 배포 ZIP(`rapidtriage-portable.zip`)에 프로그램이 없어 실행되지 않음 | `scripts/build-release.py`가 문서와 스크립트만 넣음 |
| A2 | 실행할 때마다 pip과 인터넷이 필요하고, Python을 따로 깔아야 함 | `scripts/windows/start-rapidtriage.ps1` |
| A3 | 기본 설치로는 E01을 열지 못함 | 런처가 `[web]`만 설치 |
| A4 | 버전을 볼 곳이 없음(CLI `--version`, 콘솔, `/api/health`) | `rapidtriage/cli/parser/top_level.py`, `rapidtriage/api/app/routes_meta.py` |
| A5 | 의존성 버전이 고정되지 않아 같은 릴리스라도 설치 결과가 다름 | `pyproject.toml` |
| A6 | 케이스 DB 스키마가 바뀌어도 번호가 그대로라, 옛 버전이 새 DB를 경고 없이 엶 | `rapidtriage/core/case_db/schema.py` |

### B. 라이선스

| # | 부족한 점 | 근거 |
|---|---|---|
| B1 | 외부 도구 없이 E01을 읽는 유일한 경로가 AGPL-3.0 패키지(`dissect.ntfs`)를 씀 | `rapidtriage/core/e01_native/media.py` |
| B2 | 배포물에 제3자 라이선스 고지가 없음 | `scripts/build-release.py` |
| B3 | 새 의존성의 라이선스를 막는 검사가 없음 | CI |

나머지 실행 의존성은 MIT, BSD, Apache-2.0, PSF, MIT-CMU이고 `libewf-python`은 LGPL-3.0입니다. 콘솔 번들은 MIT 패키지와 OFL 글꼴만 담습니다.

### C. 결과 신뢰도

| # | 부족한 점 | 근거 |
|---|---|---|
| C1 | PDF 보고서에서 SHA-256과 긴 한글 줄이 종이 밖으로 잘림 | `rapidtriage/core/case_report.py` |
| C2 | 메일, 클라우드 내보내기가 상한에서 잘려도 보고서에 표시되지 않음 | `rapidtriage/artifacts/cloud/collection.py`, `rapidtriage/artifacts/email/sources.py` |
| C3 | SRUM이 20,000행에서 표시 없이 멈춤 | `rapidtriage/artifacts/windows/execution/srum_schema_rows.py` |
| C4 | 케이스 보고서에 도구 버전, 엔진, 상한, 실패한 단계가 없음 | `rapidtriage/core/case_report.py` |
| C5 | 백업이 WAL에 남은 최근 판정을 잃고도 검증 통과로 표시 | `rapidtriage/core/backup.py` |
| C6 | 제출 ZIP을 제3자가 검증할 명령이 없음 | `rapidtriage/core/bundle/builder.py` |
| C7 | 감정서 양식이 확인하지 않은 사실("읽기 전용으로 처리")을 적음 | `rapidtriage/core/korean_report.py` |
| C8 | 접근이 거부된 사용자 폴더 하나가 수집기 전체를 멈춤 | `rapidtriage/artifacts/windows/browser/provider.py` |
| C9 | 실시간 PC의 SQLite 행이 실제로 읽은 사본이 아닌 원본의 해시를 인용 | `rapidtriage/artifacts/windows/browser/profile_records.py` |

### D. 오류 처리와 지원

| # | 부족한 점 | 근거 |
|---|---|---|
| D1 | 로그 파일이 없어, 실패한 실행의 원인을 지원팀에 넘길 수 없음 | `rapidtriage/cli/web.py`, `rapidtriage/core/jobs/store.py` |
| D2 | "가림 처리됨"이라고 적힌 오류 보고서에 경로와 사람 이름이 그대로 남음 | `rapidtriage/core/crash.py` |
| D3 | 디스크가 차면 실행 목록이 "실행 중"에 갇히고, 손상된 목록은 말없이 사라짐 | `rapidtriage/core/jobs/store.py` |
| D4 | 실패 문구가 영어 예외 그대로임 | `rapidtriage/core/jobs/store.py`, `rapidtriage/api/app/factory/auth.py` |
| D5 | 시작 전에 출력 위치의 여유 공간과 쓰기 권한을 확인하지 않음 | `rapidtriage/core/jobs/output_dirs.py` |
| D6 | 두 번 실행하면 토큰 입력 화면에서 막힘 | `rapidtriage/cli/web.py` |

### E. 콘솔

| # | 부족한 점 | 근거 |
|---|---|---|
| E1 | PR #258에만 있는 콘솔 수정 7건이 여전히 필요함 | 아래 "PR #258" |
| E2 | 2 MB가 넘는 텍스트에서 뒷부분을 찾지 않고 "일치 없음"이라고 함 | `frontend/src/features/viewer/views/SourceView.tsx` |
| E3 | 버전, 설명서, 진단 파일로 가는 길이 없음 | `frontend/src/shell/HelpOverlay.tsx` |

### F. 문서와 성능

| # | 부족한 점 | 근거 |
|---|---|---|
| F1 | 한국어 사용 설명서가 없고, 영어 설명서는 없는 화면을 설명함 | `docs/rapidtriage-user-guide.md` |
| F2 | 정책 출력은 텔레메트리가 꺼졌다고 하지만 로컬 기록은 기본으로 켜져 있음 | `rapidtriage/core/enterprise/policy.py` |
| F3 | 콘솔이 쓰지 않는 문서 색인 JSON을 매번 메모리에 만듦(이전 측정 5.2 GB) | `rapidtriage/core/docs/inverted_index.py` |
| F4 | 지문, 파일 단계가 취소와 진행률을 지원하지 않음 | `rapidtriage/core/run/incremental_indexing/fingerprint.py`, `rapidtriage/core/files/scan.py` |

## PR #258

병합하거나 리베이스하지 않습니다. 247개 커밋 대부분이 검증 기록이고, 한 번만 읽고 해시하는 문제는 main이 다른 방식(`rapidtriage/artifacts/_shared.py`의 `hashed_snapshot`)으로 이미 풀었습니다. 남은 수정만 새로 옮깁니다.

1. 콘솔 오동작 7건(E1): 바이트 위치 클릭, 행 복원, 뒤로 가기, 실행 삭제 오류, 마법사 선택 초기화, 원 이벤트 열기, 분리 뷰어
2. SQLite 사본 해시 인용(C9)
3. 중단된 실행의 부분 트리, 명령 팔레트 초점, 좁은 화면
4. 레지스트리 하이브, ESE, 이미지의 단일 읽기 해시

검색 세대 연결(`b928acb8a`)은 케이스 DB 열과 색인 재생성이 필요해 따로 설계해야 합니다.

## 주인님이 정할 일

| 결정 | 왜 필요한가 |
|---|---|
| 저장소와 제품의 라이선스 | 저장소가 공개인데 `LICENSE`가 없고, README는 "오픈소스", 서명 문서와 Rust 엔진은 "Proprietary"라고 적음 |
| `rapid-extract`의 법률 검토 | 이 Rust 엔진은 AGPL인 `dissect.ntfs`의 동작을 그대로 재현하도록 작성됨. 파생물인지는 변호사가 판단할 일임 |
| 코드 서명 인증서 구매 | 없으면 Windows가 "알 수 없는 게시자"로 경고함 |
| 독립 검증 | 외부 검토자의 서명된 보고서가 있어야 정확도를 주장할 수 있음 |
| 실물 E01 검증 자료 | 이전 QA 자료가 없어져 가장 강한 수치를 재현할 수 없음. 공개 이미지(NIST Data Leakage Case, Lone Wolf 2018)로 다시 잴 수 있음 |
| 지원 창구와 응답 시간 | 현재 SLA 문서는 양식임 |
| 감정서 문구의 법률 검토 | 법정 제출용 문장임 |
| 텔레메트리 기본값 | 로컬에만 기록하지만 기본으로 켜져 있음 |
| 업데이트 배포 위치 | 내려받을 곳이 정해져야 업데이트 기능을 만들 수 있음 |

# 콘솔 용어 개정안 — e-Discovery 용어 (2026-12-15)

현재 기준은 `docs/console-glossary.md`(2026-10-10)입니다. 처음 쓰는 사람이 "런", "아티팩트", "지표 후보", "미확인" 같은 말을 이해하지 못한다는 지적이 있어, 화면 용어를 e-Discovery(EDRM) 용어로 맞추는 개정안을 정리합니다. 이 문서는 **제안**이며, 승인되면 `docs/console-glossary.md`를 이 내용으로 바꾸고 화면 문구를 순서대로 고칩니다.

원칙은 셋입니다.

- 첫 화면과 요약에는 사실(무엇을 얼마나 처리했는지)만 둡니다. 자동 탐지 결과는 판단처럼 읽히므로 케이스 안의 접수·탐색 화면에 둡니다.
- 데이터·해시·검토 결과는 바꾸지 않습니다. 보여 주는 말만 바꿉니다.
- 포렌식 주의 문구(상한에서 잘림, 방문 증거 아님, 오탐 가능 등)는 줄이지 않습니다.

## 1. 단계 이름 (EDRM 대응)

| 지금 | 제안 | EDRM | 비고 |
|---|---|---|---|
| 접수 | 접수 | Identification · Collection | 유지 |
| 처리 | 처리 | Processing | 유지 |
| 탐색 | 탐색 | Analysis | 유지 |
| 검토 | 검토 | Review | 유지 |
| 보고 | 보고·내보내기 | Production · Presentation | "제출(Production)"이라고 부르지 않음 — Bates 번호가 붙은 제출 세트로 오해됨 |

## 2. 바꿀 용어

| 지금 | 제안 | EDRM / 근거 | 쓰이는 곳 (비테스트 소스 기준) | 주의 |
|---|---|---|---|---|
| 런 | 처리 작업 (번호는 "처리 ID") | Processing job | 약 185줄 (`frontend/src/commands/builtin.ts`, `frontend/src/shell/StatusBar.tsx` 등) | 명령 이름("런 취소" → "처리 작업 취소")까지 함께 |
| 아티팩트 | 추출 레코드 | Processing output | 약 83줄 | 파생 항목은 "파생 레코드"로 따로 표시 (원본에서 바로 나온 것처럼 읽히면 안 됨) |
| IOC/위험, 지표 후보 | 지표(IOC) 일치 — 미검토 | Analysis · search term hit | `frontend/src/app/collections.ts` | "미검토"를 빼면 확인된 지표로 읽힘. "위험"은 판단 표현이라 뺌 |
| 판정 | 검토 코딩 | Review coding | 약 116줄 (`frontend/src/commands/verdict.ts` 등) | 값은 그대로: 관련 있음 · 재검토 · 제외 · 보고서 포함 |
| 판정자 | 검토자 | Reviewer | 검토 화면 | |
| 검토 보드 / 리뷰보드 | 검토 목록 | Review set | `frontend/src/app/collections.ts`, `frontend/src/features/dashboard/cards.tsx` | 지금 두 가지로 섞여 쓰임 |
| 검증 문제 / 검증 이슈 / 처리 문제 | 처리 예외 | Processing exception | `frontend/src/features/dashboard/FirstLook.tsx`, `frontend/src/features/dashboard/caseCards.tsx` | 해시 불일치 같은 무결성 실패는 "처리 예외(무결성)"로 구분해 가볍게 보이지 않게 함 |
| 케이스 없음 | 케이스 미지정 | — | 첫 화면 (#291에서 적용) | |
| 전수 수집 | 전체 처리 | Processing profile | `frontend/src/app/collections.ts`, `frontend/src/features/case/runForm.ts` | 처리 범위가 한정된 프로필이면 범위를 함께 표시. "전수"·"전체"만으로는 완전성을 과장함 |
| 증거 소스 | 데이터 소스 | Data source (custodian) | 접수·탐색 트리 | |
| 특이사항 | 탐지 규칙 등급 (A–C) | — | 필터, 검토 화면 | "강한 단서" 같은 판단어를 쓰지 않음 |
| 카빙 | 복구(카빙) | Processing: carved | 처리·탐색 | 파일 시그니처 기반 복구임을 적음 |
| 메타 / 헥스 / 원본 | 메타데이터 / 16진수 / 원본 파일 | Native | 뷰어 탭 | |
| 지금까지로 마치기 | 부분 결과로 종료 | — | `frontend/src/commands/builtin.ts` | 보고서에 부분 결과임을 표시 |

## 3. 숫자 표시 규칙 (0과 "모름"을 구분)

지금은 같은 상태가 "미확인", "건수 미상", "알 수 없음", "—"로 섞여 있고, 오류는 0이면 줄이 사라집니다. 아래 네 가지로 통일합니다.

| 상태 | 표시 | 지금 예 |
|---|---|---|
| 세었고 0 | `0건` | |
| 세지 못함·읽지 못함 | `집계 안 됨` | "미확인"(`frontend/src/features/dashboard/FirstLook.tsx`), "건수 미상"(`frontend/src/features/tree/EvidenceTree.tsx`) |
| 아직 실행하지 않음 | `실행 안 함` | "미실행", "아직 실행하지 않았습니다"(`frontend/src/features/stages/stepLabels.ts`) |
| 상한에서 잘림 | `n건 이상 (상한)` | "0+" |

"미확인"은 "검증하지 않음"으로 읽히므로 값이 없다는 뜻으로는 쓰지 않습니다. 보고서 초안의 "증거 시각 미확인"처럼 실제로 확인하지 못했다는 뜻일 때만 남깁니다.

## 4. 첫 화면 (적용 중)

"먼저 볼 것" 카드를 **처리 현황** 카드로 바꿨습니다(#291). 선별(Culling) 순서로 보여 줍니다.

- 수집 파일: 이미지 전체 파일 수 (삭제 파일 포함)
- 처리 범위 파일: 스캔 범위 안의 파일 수와 그 범위
- 검토 대상 파일: 문서·이미지 등 검토 대상 유형의 파일 수
- 추출 레코드 · 타임라인 이벤트 · 처리 예외

## 5. 적용 순서

1. 이 개정안 승인 → `docs/console-glossary.md` 교체.
2. 숫자 표시 규칙(3절): 판단이 바뀌지 않는 표시 통일이라 먼저 적용.
3. 처리 예외 · 검토 목록 · 케이스 미지정: 같은 개념의 이름 통일.
4. 런 → 처리 작업, 아티팩트 → 추출 레코드, 판정 → 검토 코딩: 범위가 가장 넓어 화면 단위로 나눠 적용. 문구를 고정한 단위·E2E 테스트를 함께 고칩니다.
   - 적용함: 런 → 처리 작업("런 ID" → "처리 ID"). 화면 문구와 서버 안내 문구를 함께 바꾸었고, 코드 식별자·API 필드(`run_id`)와 NTFS의 "데이터 런"은 그대로 둡니다.
   - 남음: 아티팩트 → 추출 레코드, 판정 → 검토 코딩.

## 6. 결정이 필요한 것

- "전수 수집"의 새 이름: 전체 처리 / 전체 수집 중 선택, 범위 표시 방식.
- "지표 후보": "지표(IOC) 일치 — 미검토"가 길면 줄임말.
- "제외"를 "무관"으로 바꿀지: 지금 사전은 "무관"을 금지 동의어로 둡니다. 바꾸면 Non-responsive와 맞지만 기존 보고서 문구와 달라집니다. 이 개정안은 **유지**를 제안합니다.

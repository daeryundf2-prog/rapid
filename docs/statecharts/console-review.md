# 콘솔에서 선택한 행의 판정과 타임라인 탐색

## 행 선택, 판정, 되돌리기

```mermaid
stateDiagram-v2
    state Review {
        [*] --> Focus
        Focus --> Batch: 두 행 이상 체크
        Batch --> Focus: 체크가 한 행 이하이거나 목록 범위가 바뀜
        Batch --> Batch: 필터 변경 · 보이는 체크 행 다시 계산
        Focus --> Focus: R/I/X/B · 포커스 행 판정
        Batch --> Batch: R/I/X/B · 보이는 체크 행만 판정
        Batch --> Batch: 체크가 전부 숨겨짐 · 판정 거절
        --
        [*] --> Empty
        Empty --> Saved: 판정 성공 · 이전 행 상태 보관
        Saved --> Saved: 판정 성공 · 최근 20묶음 유지
        Saved --> Saved: Z · 최근 묶음 복원 후 기록이 남음
        Saved --> Empty: Z · 마지막 묶음 복원
        Empty --> Empty: Z 비활성
    }
```

같은 목록의 필터를 바꿔도 체크한 키는 기억한다. 화면에서 선택 표시가 붙는 집합과 일괄 판정 대상은 기억한 키와 현재 보이는 행의 교집합이다. 숨겨진 체크 행 수는 판정 알림에 따로 표시한다. 목록 범위가 바뀌면 기억한 키를 비운다. 한 행 이하를 체크했을 때 판정 키는 뷰어 행이나 목록의 포커스 행을 사용한다.

판정 기록과 선택은 독립적이다. ‘그대로’ 설정에서는 판정 후 선택과 포커스를 유지한다. R/I/X는 관련 있음·재검토·제외, B는 북마크다. 제외는 보고서 포함도 해제한다. 같은 런에서 충돌 없이 실행한 Z는 가장 최근에 판정한 행의 상태, 보고서 포함 여부, 태그를 판정 직전 값으로 복원한다. 알림의 건수는 해당 묶음의 행 수다. 재시도와 다른 검토자의 충돌은 기존 전용 테스트가 다룬다.

`visibleSelection.property.test.tsx`는 실제 그리드에서 필터, 전체 선택, 선택 전환, 해제를 조합한다. `verdict.property.test.ts`는 실제 명령, 그리드와 셸 간 선택 동기화, 실행 취소 기록, 공용 알림기의 결과를 독립적으로 계산한 행 상태와 대조한다.

## 타임라인 히스토그램

```mermaid
stateDiagram-v2
    [*] --> Cursor
    Cursor --> Cursor: 방향키 / Home / End
    Cursor --> Range: Shift와 이동 키 · 시작 막대 고정
    Range --> Range: Shift와 이동 키 · 끝 막대 이동
    Range --> Cursor: Escape 또는 Shift 없는 이동
    Cursor --> Cursor: Enter · 현재 막대 적용
    Range --> Range: Enter · 양 끝 사이 막대 적용
```

이동은 첫 막대와 마지막 막대에서 멈춘다. Shift로 거꾸로 이동해도 적용 구간은 시간순이다. 필터에는 첫 막대의 시작 시각과 마지막 막대 끝 시각보다 1밀리초 이른 시각을 넣는다. Enter를 누른 뒤의 알림은 해당 구간의 합성 이벤트 건수와 일치해야 한다. Escape는 적용 전 선택만 지운다.

`timelineDrilldown.property.test.tsx`는 합성 이벤트를 시간 경계 및 각 시간의 마지막 밀리초에 배치한다. 렌더링된 막대에 키를 보내고 선택 표시, 포커스 가능한 막대, 실제 필터로 선택된 이벤트 ID, 공용 알림 문구를 확인한다.

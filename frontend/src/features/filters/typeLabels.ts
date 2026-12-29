/**
 * Korean names of artifact types for the 유형 filter list (review #10): the domain tree already
 * names every node that maps to exactly one `artifact_type` ("작업 스케줄러" ↔
 * task-scheduler-task); a type no node names shows its id only. Groups list their types'
 * Korean names (`typeLabels`), which win over the shorter child labels ("메시지").
 */

import { DOMAINS, flattenDomainNodes } from "../tree/domains";

/**
 * Korean names of the analysis job row types (`<kind>-row`, R3 typed rows such as
 * `ntfs-timestamp-mismatch`): no tree node maps them as a type, so they are seeded here.
 */
export const ANALYSIS_TYPE_LABELS: Readonly<Record<string, string>> = {
  "ntfs-timestamp-mismatch": "NTFS 타임스탬프 불일치",
  "ntfs-logfile-transaction": "$LogFile 트랜잭션",
  "ntfs-meta-row": "MFT/USN 레코드",
  "carve-row": "카빙 결과",
  "vsc-discover-row": "볼륨 섀도우 후보",
  "vsc-compare-row": "볼륨 섀도우 비교",
  "vsc-extract-row": "볼륨 섀도우 추출",
  "ocr-batch-row": "OCR 결과",
  "cross-case-row": "교차 케이스 지표",
  "memory-import-row": "메모리 분석 가져오기",
  "triage-flags-row": "특이사항 계산",
  // R5 L3
  "carved-url-candidate": "URL 카빙 후보",
  "url-carve-row": "URL 카빙 결과",
};

/**
 * Artifact types no tree node names alone (core/timeline.py TIMELINE_FIELD_MAP keys of helper and
 * grouped rows): without a name here their timeline events read as raw ids
 * ("artifact-amcache-entry-last-written") in the 이벤트 column.
 */
export const UNLISTED_TYPE_LABELS: Readonly<Record<string, string>> = {
  "collection-error": "수집 오류",
  "amcache-entry": "Amcache 항목",
  "shimcache-entry": "ShimCache 항목",
  "bam-entry": "BAM 실행 기록",
  "userassist-entry": "UserAssist 실행 기록",
  "srum-app-usage": "SRUM 앱 사용량",
  "srum-network-usage": "SRUM 네트워크 사용량",
  "srum-app-resource-usage": "SRUM 앱 자원 사용량",
  "shellbag-native-candidate": "ShellBags 후보",
  "windows-account-lifecycle": "Windows 계정 수명 주기",
  "memory-minidump": "메모리 미니덤프",
  "mobile-contact": "모바일 연락처",
  "mobile-call": "모바일 통화",
  "mobile-media": "모바일 사진·동영상",
  "mobile-file": "모바일 파일",
  "mobile-app": "모바일 앱",
  "mobile-account": "모바일 계정",
  "mobile-browser": "모바일 웹 기록",
  "mobile-location": "모바일 위치",
  "mobile-health": "모바일 건강 기록",
  "mobile-screen-time": "모바일 사용 시간",
  "mobile-mail": "모바일 메일",
  "mobile-calendar": "모바일 일정",
  "mobile-bank": "모바일 계좌 거래",
  "windows-search-index-entry": "Windows 검색 색인 항목",
  "windows-search-edb-file": "Windows 검색 색인 DB",
  "windows-search-edb-pivot": "Windows 검색 색인 DB 단서",
  "windows-search-edb-page-candidate": "Windows 검색 색인 페이지 후보",
  "windows-search-edb-table-candidate": "Windows 검색 색인 표 후보",
  "windows-search-edb-row-candidate": "Windows 검색 색인 행 후보",
  "windows-backup-exclusion": "백업·섀도 복사본 제외 목록",
  "windows-filesystem-usn": "USN 저널 레코드",
  "usn-journal-inventory": "USN 저널 목록",
  "browser-history-visit": "브라우저 방문 기록",
  "macos-quarantine-event": "macOS 격리(다운로드) 기록",
  "cloud-export-archive": "클라우드 내보내기 아카이브",
  "cloud-message": "클라우드 메시지",
  "kakaotalk-memory-message-residue": "카카오톡 메모리 메시지 잔존",
  "kakaotalk-memory-dump": "카카오톡 메모리 덤프",
  "kakaotalk-memory-dump-skipped": "카카오톡 메모리 덤프(건너뜀)",
  "kakaotalk-memory-key-residue": "카카오톡 메모리 키 잔존",
  "kakaotalk-memory-sqlite-carve": "카카오톡 메모리 SQLite 카빙",
  "kakaotalk-memory-residue-source": "카카오톡 메모리 잔존 출처",
  "kakaotalk-memory-analysis-summary": "카카오톡 메모리 분석 요약",
  "sticky-note": "스티커 메모",
};

/**
 * Names that win over the tree's node labels: a type listed by two nodes (registry row + file
 * row) needs a neutral name, and P2P node labels ("전송 기록", "읽기 오류") read ambiguously
 * out of their tree group in the 유형 list.
 */
export const TYPE_LABEL_OVERRIDES: Readonly<Record<string, string>> = {
  "agent-message": "코딩 에이전트 메시지",
  "agent-tool-call": "코딩 에이전트 도구 호출",
  "agent-tool-result": "코딩 에이전트 도구 결과",
  "agent-settings": "코딩 에이전트 설정",
  "agent-mcp-server": "MCP 서버 설정",
  "agent-log": "코딩 에이전트 로그",
  "agent-parse-note": "코딩 에이전트 읽기 제한·오류",
  "agent-lane": "에이전트 허브 레인",
  "agent-lane-history": "에이전트 허브 레인 상태 이력",
  "agent-request": "에이전트 허브 요청 기록",
  "agent-question": "에이전트 허브 질문·답",
  "agent-stream-job": "에이전트 허브 stream job",
  "agent-hub-event": "에이전트 허브 이벤트",
  "agent-hub-job": "에이전트 허브 작업 정의",
  "agent-hosted-session": "에이전트 허브가 띄운 세션",
  "agent-install": "에이전트 허브 설치 기록",
  "agent-service": "에이전트 허브 서비스 등록",
  "agent-secret-file": "에이전트 허브 토큰 파일(존재만)",
  "agent-lane-report": "에이전트 레인 보고",
  "agent-lane-checkpoint": "에이전트 레인 체크포인트",
  "agent-lane-usage": "에이전트 레인 사용량",
  "agent-brief": "에이전트 레인 브리프(제목만)",
  "agent-worklog": "에이전트 리드 워크로그",
  "agent-lesson": "에이전트 리드 교훈",
  "agent-queued-message": "에이전트 세션 전달 대기 메시지",
  "agent-messenger-thread": "에이전트 메신저 스레드",
  "agent-messenger-offset": "에이전트 메신저 수신 위치",
  "agent-review-receipt": "에이전트 PR 리뷰 판정",
  "agent-backlog-item": "에이전트 백로그 항목",
  "agent-loop-run": "에이전트 정기 루프 실행",
  "agent-pause": "에이전트 루프 일시 정지",
  "agent-migration": "에이전트 세션 이전 기록",
  "agent-terminal-pane": "에이전트 터미널 패널",
  "agent-terminal-history": "에이전트 터미널 화면 기록",
  "agent-pane-spawned": "에이전트 터미널 패널 시작",
  "agent-pane-exited": "에이전트 터미널 패널 종료",
  "agent-terminal-event": "에이전트 터미널 로그 이벤트",
  "agent-terminal-plugin": "에이전트 터미널 플러그인",
  "agent-terminal-update-check": "에이전트 감지 규칙 업데이트 확인",
  "agent-bot": "에이전트 봇",
  "agent-bot-work": "에이전트 봇 작업 연결",
  "agent-bot-item": "에이전트 봇 작업 항목",
  "agent-bot-item-event": "에이전트 봇 작업 항목 이력",
  "agent-bot-request": "에이전트 봇 요청",
  "agent-bot-dispatch": "에이전트 봇 worker 실행",
  "agent-bot-memory-file": "에이전트 봇 기억 파일",
  "agent-bot-memory-change": "에이전트 봇 기억 변경 이력",
  "agent-bot-run": "에이전트 봇 백그라운드 실행",
  "agent-bot-suggestion": "에이전트 봇 제안",
  "agent-cloud-profile": "에이전트 클라우드 계정 연결",
  "startup-item": "시작 프로그램 항목",
  "desktop-wallpaper": "바탕 화면 배경",
  "p2p-transfer": "P2P 전송 기록",
  "p2p-torrent": "P2P 토렌트 파일",
  "p2p-shared-file": "P2P eMule 공유·완료 파일",
  "p2p-search-term": "P2P 검색어",
  "p2p-client-config": "P2P 클라이언트 설정",
  "p2p-parse-error": "P2P 읽기 오류",
  // 실제 사건 수집에서 행이 나왔는데 유형 열에 기계 ID 가 그대로 찍히던 것들.
  // 뜻은 전부 수집기 소스에서 확인했다.
  "desktop-ai-app-artifact": "데스크톱 AI 앱 흔적", // generic.py:2460 desktop-ai-app-inventory
  "ai-service-export-conversation": "AI 서비스 내보내기 대화", // browser.py:1547
  "local-llm-artifact": "로컬 LLM 흔적", // generic.py:2253 (Ollama·LM Studio·GPT4All)
  "local-llm-prompt-candidate": "로컬 LLM 프롬프트 후보", // generic.py:2308
  "wer-report": "오류 보고(WER)", // system.py:4427
  "windows-execution-summary": "실행 흔적 요약", // execution.py:3899
  "sticky-note-recovery-candidate": "스티커 메모 복구 후보", // generic.py:2000
  "android-apk": "안드로이드 앱(APK)", // android.py:140
};

let cache: Map<string, string> | null = null;

function labels(): Map<string, string> {
  if (cache) return cache;
  const out = new Map<string, string>(Object.entries(TYPE_LABEL_OVERRIDES));
  for (const domain of DOMAINS) {
    // Sub-nodes too (이메일 › 메일함 문자열 …); a group's typeLabels come before its children.
    for (const node of flattenDomainNodes(domain.nodes)) {
      const types = node.target.types;
      if (types?.length === 1 && types[0] && !out.has(types[0])) out.set(types[0], node.label);
      for (const [type, label] of Object.entries(node.typeLabels ?? {}))
        if (!out.has(type)) out.set(type, label);
    }
  }
  for (const [type, label] of Object.entries(ANALYSIS_TYPE_LABELS)) if (!out.has(type)) out.set(type, label);
  for (const [type, label] of Object.entries(UNLISTED_TYPE_LABELS)) if (!out.has(type)) out.set(type, label);
  cache = out;
  return out;
}

/** Korean label of an artifact type, or null when none is known. */
export function artifactTypeLabel(type: string): string | null {
  return labels().get(type) ?? null;
}

export interface TypeOption {
  id: string;
  label: string | null;
  /** Loaded rows of this type (undefined = not counted). */
  count?: number;
}

/** 유형 list rows narrowed by the search text (Korean label or id, case-insensitive). */
export function typeOptionsFor(
  types: readonly string[],
  counts: Readonly<Record<string, number>>,
  query = "",
): TypeOption[] {
  const needle = query.trim().toLocaleLowerCase("ko-KR");
  return (
    types
      .map((id) => ({ id, label: artifactTypeLabel(id), count: counts[id] }))
      .filter(
        (option) =>
          !needle ||
          option.id.toLocaleLowerCase("ko-KR").includes(needle) ||
          (option.label ?? "").toLocaleLowerCase("ko-KR").includes(needle),
      )
      // Korean names in Korean order (never by the English id, AXIOM 7.3-3); unnamed ids after them.
      .sort((a, b) =>
        a.label && b.label
          ? a.label.localeCompare(b.label, "ko") || a.id.localeCompare(b.id)
          : a.label
            ? -1
            : b.label
              ? 1
              : a.id.localeCompare(b.id),
      )
  );
}

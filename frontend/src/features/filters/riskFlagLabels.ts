/**
 * 위험 표시(`details.risk_flags`)의 한국어 이름.
 *
 * 실제 사건 수집(아티팩트 255,422건)의 행을 받아 보니 위험 표시가 전부 영어 기계 코드로
 * 찍히고 있었다 — `weak-or-open-wifi-profile`, `dirty-hive-sequence` 같은 값을 분석관이
 * 그대로 읽는다. 유형 열에서 같은 문제를 고친 것과 같은 자리다(`typeLabels.ts`).
 *
 * **이름이 없는 표시는 숨기지 않고 원문 그대로 보여준다.** 포렌식 도구가 모르는 값을
 * 지우면 증거가 사라진다. 원문은 언제나 title 로 남는다.
 *
 * 뜻은 전부 백엔드 소스에서 확인했다. 추측으로 번역한 것은 넣지 않는다.
 */

/** `etl-family:execution` 처럼 접두사 뒤에 값이 붙는 표시. */
const PREFIX_LABELS: ReadonlyArray<readonly [string, string]> = [
  ["etl-family:", "ETL 계열"],
  ["signature-mismatch-class:", "불일치 갈래"],
  ["signature-mismatch:", "불일치 방향"],
  ["cloud-sync-", "클라우드 동기화"],
];

export const RISK_FLAG_LABELS: Readonly<Record<string, string>> = {
  // 무선 (system.py collect_wifi_profile_artifacts)
  "wifi-profile": "무선 프로필",
  "wifi-enterprise-profile": "기업용 무선(802.1X)",
  "wifi-personal-or-shared-profile": "개인·공유 키 무선",
  "weak-or-open-wifi-profile": "약하거나 개방된 무선",
  "hidden-wifi-profile": "숨긴 무선(비표시 SSID)",
  "wifi-credential-material-present-redacted": "무선 자격 자료 있음(가림)",
  // 탐색기·아이콘 캐시 (system.py collect_explorer_cache_artifacts)
  "explorer-cache-entry-candidate": "탐색기 캐시 항목 후보",
  "icon-cache-entry-candidate": "아이콘 캐시 항목 후보",
  "thumbnail-cache-entry-candidate": "썸네일 캐시 항목 후보",
  "embedded-media-near-entry": "항목 근처에 내장 이미지",
  "explorer-cache-embedded-media-candidate": "탐색기 캐시 내장 이미지 후보",
  "icon-cache-media-candidate": "아이콘 캐시 이미지 후보",
  "thumbnail-cache-media-candidate": "썸네일 캐시 이미지 후보",
  // ETL · 레지스트리 (eventlog.py / registry.py)
  "etl-trace-file": "ETL 추적 파일",
  "dirty-hive-sequence": "하이브 미정리 종료(시퀀스 불일치)",
  "ntfs-volume-dirty": "NTFS 볼륨 더티 비트",
  // 확장자-내용 불일치 (filesystem.py collect_signature_mismatch_artifacts)
  "signature-extension-mismatch": "확장자와 내용 불일치",
  "extension-signature-mismatch": "확장자와 내용 불일치",
  "signature-mismatch-class:storage-reused": "삭제 파일의 저장 자리를 다른 파일이 씀",
  "deleted-storage-possibly-reused": "삭제 파일이 덮였을 가능성",
  // 다운로드 출처 (system.py collect_zone_identifier_ads)
  "ads-zone-identifier-download-provenance": "다운로드 출처 표식",
  "ads-suspicious-stream-extension": "의심스러운 대체 스트림 확장자",
  "ads-script-payload-candidate": "대체 스트림 스크립트 후보",
  "ads-suspicious-stream-name": "의심스러운 대체 스트림 이름",
  "ads-host-file-not-present-in-export": "원본 파일이 내보내기에 없음",
  "ads-embedded-file-signature": "대체 스트림에 파일 서명",
  "internet-zone-download": "인터넷 영역에서 받음",
  "wifi-mac-randomization-enabled": "무선 MAC 무작위화 켜짐",
  "network-indicator": "네트워크 지표",
  "hash-indicator": "해시 지표",
  "global-ip": "공인 IP",
  "url-ip-host": "주소에 IP 직접 사용",
  "cleartext-url": "암호화 안 된 주소(http)",
  "ti-enriched": "위협 정보 대조됨",
};

/** 위험 표시 하나의 한국어 이름. 모르는 값이면 null — 원문을 그대로 쓰라는 뜻이다. */
export function riskFlagLabel(flag: string): string | null {
  const value = flag.trim();
  if (!value) return null;
  const exact = RISK_FLAG_LABELS[value];
  if (exact) return exact;
  for (const [prefix, label] of PREFIX_LABELS) {
    if (value.startsWith(prefix) && value.length > prefix.length) {
      return `${label}: ${value.slice(prefix.length)}`;
    }
  }
  return null;
}

/** 표시 목록을 읽을 수 있는 한 줄로. 모르는 값은 원문 그대로 남는다. */
export function riskFlagsText(flags: readonly string[]): string {
  return flags
    .map((flag) => flag.trim())
    .filter((flag) => flag.length > 0)
    .map((flag) => riskFlagLabel(flag) ?? flag)
    .join(", ");
}

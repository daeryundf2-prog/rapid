import { MEDIA_PLAYER_TYPE_LABELS, pickLabels } from "./labels";
import { a, CARVED_KINDS, CARVED_LABEL, CLOUD_SYNC_CROSS_NOTE, carved, type DomainDef, run } from "./targets";

export const CLOUD_DOMAIN: DomainDef = {
  id: "cloud",
  label: "클라우드",
  icon: "cloud",
  // Korean-sorted (localeCompare "ko": Hangul before Latin). Desktop sync clients: R2 M4, kind cloud-sync.
  nodes: [
    {
      id: "cloud-sync-accounts",
      label: "동기화 계정·폴더",
      target: a("cloud-sync", ["cloud-sync-account"]),
    },
    {
      id: "cloud-sync-events",
      label: "동기화 이벤트(업로드·삭제)",
      target: a("cloud-sync", ["cloud-sync-event"]),
    },
    {
      id: "cloud-sync-inventory",
      label: "동기화 클라이언트 인벤토리",
      target: a("cloud-sync", ["cloud-sync-inventory"]),
      detail: true,
    },
    {
      id: "cloud-sync-files",
      label: "동기화 파일",
      target: a("cloud-sync", ["cloud-sync-file"]),
    },
    {
      // The browser provider's own sync-DB rows (web domain primary): same question, other source.
      id: "cloud-sync-browser",
      label: "브라우저 측 동기화 DB",
      target: a("browser", ["desktop-cloud-sync-db", "desktop-cloud-sync-row-candidate"]),
      crossRef: true,
      note: CLOUD_SYNC_CROSS_NOTE,
    },
    {
      id: "cloud-sync-deleted-rows",
      label: "지워진 DB 행",
      target: a("cloud-sync", ["sqlite-deleted-record"]),
      note: "DB에서 지워졌지만 파일의 빈 자리에 남아 있던 행입니다. 지금의 기록이 아니며, 일부 값이 덮어써진 행은 확인할 수 없는 값을 따로 적습니다",
    },
    { id: "cloud-export", label: "Takeout/iCloud/M365 내보내기", target: a("cloud-export") },
  ],
};

export const MEDIA_DOMAIN: DomainDef = {
  id: "media",
  label: "미디어·문서",
  icon: "image",
  nodes: [
    { id: "media-all", label: "미디어 전체", target: a("media-image") },
    {
      id: "media-images",
      label: "이미지",
      target: a("media-image", ["media-image", "media-image-unreadable"]),
      typeLabels: { "media-image": "이미지", "media-image-unreadable": "읽을 수 없는 이미지" },
    },
    { id: "media-video", label: "동영상", target: a("media-image", ["media-video"]) },
    { id: "media-audio", label: "오디오", target: a("media-image", ["media-audio"]) },
    {
      id: "media-images-carved",
      label: `이미지 ${CARVED_LABEL}`,
      target: carved([...CARVED_KINDS.images]),
    },
    { id: "media-video-carved", label: `동영상 ${CARVED_LABEL}`, target: carved([...CARVED_KINDS.video]) },
    { id: "media-audio-carved", label: `오디오 ${CARVED_LABEL}`, target: carved([...CARVED_KINDS.audio]) },
    { id: "media-ocr", label: "OCR 텍스트", target: run("ocr-batch") },
    {
      id: "media-doc-risk",
      label: "문서 메타데이터 위험",
      target: a("generic-documents", ["document-metadata-risk"]),
    },
    {
      id: "media-doc-lock",
      label: "문서 잠금 파일(편집자)",
      target: a("generic-documents", ["document-lock-owner"]),
    },
    {
      id: "media-archives",
      label: "압축 파일 목록",
      target: a("generic-documents", ["archive-file-inventory"]),
    },
    { id: "media-documents", label: "문서 전체", target: a("generic-documents") },
    {
      id: "media-documents-carved",
      label: `문서 ${CARVED_LABEL}`,
      target: carved([...CARVED_KINDS.documents]),
    },
    {
      id: "media-archives-carved",
      label: `압축 ${CARVED_LABEL}`,
      target: carved([...CARVED_KINDS.archives]),
    },
    { id: "media-synthetic", label: "합성 미디어", target: a("synthetic-media") },
    {
      id: "media-synthetic-status",
      label: "합성 미디어 스캔 상태",
      target: a("synthetic-media", [
        "synthetic-media-scan-status",
        "synthetic-media-scan-summary",
        "synthetic-media-scan-error",
      ]),
      detail: true,
      typeLabels: {
        "synthetic-media-scan-status": "스캔 상태",
        "synthetic-media-scan-summary": "스캔 요약",
        "synthetic-media-scan-error": "스캔 오류",
      },
    },
    // R5 L1: media player recent-play lists (VLC, PotPlayer, GOM Player, KMPlayer).
    {
      id: "media-player-recent",
      label: "미디어 플레이어 재생 기록",
      target: a("media-player", ["media-player-recent"]),
    },
    {
      id: "media-player-inventory",
      label: "미디어 플레이어 인벤토리·오류",
      target: a("media-player", ["media-player-inventory", "media-player-parse-error"]),
      detail: true,
      typeLabels: pickLabels(MEDIA_PLAYER_TYPE_LABELS, [
        "media-player-inventory",
        "media-player-parse-error",
      ]),
    },
  ],
};

import {
  a,
  CARVED_KINDS,
  CARVED_LABEL,
  carved,
  type DomainDef,
  files,
  inventory,
  ntfsMismatchRows,
  ntfsRows,
  run,
} from "./targets";

export const FILESYSTEM_DOMAIN: DomainDef = {
  id: "filesystem",
  label: "파일시스템",
  icon: "hard-drive",
  nodes: [
    {
      id: "fs-explorer",
      label: "폴더 탐색기",
      target: { collection: "files", dir: "" },
      lead: true,
      note: "볼륨 → 폴더 계층으로 내려가며 폴더의 파일을 목록에 표시합니다(←/→ 펼침, Enter 열기)",
    },
    { id: "fs-all", label: "전체 파일", target: { collection: "files" } },
    { id: "fs-inventory", label: "후보 외 파일(인벤토리)", target: inventory() },
    { id: "fs-documents", label: "문서", target: files("documents") },
    { id: "fs-images", label: "이미지", target: files("images") },
    { id: "fs-archives", label: "압축", target: files("archives") },
    { id: "fs-databases", label: "데이터베이스", target: files("databases") },
    { id: "fs-emails", label: "이메일 파일", target: files("emails") },
    // Files outside the selected scan categories: inventory rows only (no hash / content scan).
    { id: "fs-other", label: "기타 (스캔 제외)", target: inventory("other") },
    // MFT/USN records only (source=mft,usn): 타임스탬프 불일치 / $LogFile rows have their own nodes.
    { id: "fs-mft", label: "MFT/USN", target: ntfsRows(["mft", "usn"]) },
    // R3 §3.3: $SI/$FN disagreement rows of the ntfs-meta analysis (AXIOM "NTFS Timestamp Mismatch").
    {
      id: "fs-timestamp-mismatch",
      label: "타임스탬프 불일치",
      target: ntfsMismatchRows(true),
      note: "사용 중인 MFT 레코드에서 $STANDARD_INFORMATION과 $FILE_NAME 시각이 서로 다르거나 시각이 지워진(1601년 부근) 파일입니다. 운영체제·프로그램 폴더의 파일은 시각이 지워졌거나 미래일 때만 여기에 있고, 나머지는 '타임스탬프 불일치(운영체제·프로그램 폴더)'에 있습니다. 특이사항 지표는 이 목록과 따로 모든 폴더의 MFT 행에 표시합니다. ntfs.si_before_fn은 USN 저널에 생성과 그 뒤의 속성 변경이 남아 있고 시각이 과거로 되돌려진 파일만, ntfs.zero_subsecond는 $SI 생성·수정의 초 미만이 0인 파일을 표시합니다.",
    },
    {
      id: "fs-timestamp-mismatch-deleted",
      label: "타임스탬프 불일치(삭제된 레코드)",
      target: ntfsMismatchRows(false),
      detail: true,
      note: "삭제된(미사용) MFT 레코드의 $SI/$FN 시각 불일치입니다. 레코드에 남아 있는 삭제 전 값으로 판정합니다. 휴지통에서 시각이 지워진 파일도 여기에서 확인합니다. 운영체제·프로그램 폴더의 삭제된 파일은 '타임스탬프 불일치(운영체제·프로그램 폴더)'에 있습니다.",
    },
    {
      id: "fs-timestamp-mismatch-system",
      label: "타임스탬프 불일치(운영체제·프로그램 폴더)",
      target: ntfsRows(["timestamp-mismatch-system"]),
      detail: true,
      note: "Windows·Program Files 같은 운영체제·프로그램 폴더의 시각 불일치입니다(사용 중·삭제된 레코드 모두). 설치 프로그램과 업데이트는 파일의 옛 생성 시각을 그대로 두므로 대부분 정상입니다. 다만 시각을 조작한 시스템 파일이 있다면 여기에 나타납니다. 특이사항 지표는 폴더와 관계없이 MFT 행에 표시합니다.",
    },
    {
      id: "fs-logfile",
      label: "$LogFile 트랜잭션",
      target: ntfsRows(["logfile-transaction"]),
    },
    {
      id: "fs-carve",
      label: "복구/카빙",
      target: run("carve"),
      note: "카빙 작업의 모든 후보 행: 오탐으로 거부된 후보(복구 방법: 거부됨)도 포함합니다. 복구된 파일만 보려면 '복구됨(카빙) 전체(오탐 제외)'",
    },
    {
      id: "fs-carved",
      label: `${CARVED_LABEL} 전체(오탐 제외)`,
      target: carved([]),
      note: "카빙으로 복구된 파일만(복구 방법: 카빙): 계열별 '복구됨(카빙)' 노드의 합. 거부된 후보까지 보려면 '복구/카빙'",
    },
    {
      id: "fs-databases-carved",
      label: `데이터베이스 ${CARVED_LABEL}`,
      target: carved([...CARVED_KINDS.databases]),
    },
    { id: "fs-vsc", label: "볼륨 섀도우", target: run("vsc") },
    {
      id: "fs-vss-shadow-copy",
      label: "볼륨 쉐도 복사본",
      target: a("windows-filesystem", ["vss-shadow-copy"]),
      note: "이미지 안 \\System Volume Information의 VSS 카탈로그가 알려주는 과거 시점 목록: 생성 시각·식별자·스토어 파일과, 안의 파일을 읽었는지를 보여 줍니다",
    },
    {
      id: "fs-vss-file",
      label: "쉐도 복사본의 옛 파일",
      target: a("windows-filesystem", ["vss-file"]),
      note: "쉐도 복사본을 만든 때에는 있었는데 지금 볼륨에서는 지워졌거나 내용이 달라진 파일입니다. 지금의 파일이 아니라 그때의 내용이며, 옛 내용이라고 확인되지 않은 파일은 목록에만 있습니다",
    },
    {
      id: "fs-deleted-rows",
      label: "지워진 DB 행",
      target: a("deleted-db-rows"),
      note: "브라우저 방문 기록과 구글 드라이브 DB의 빈 자리에 남은 행입니다. 지금의 기록이 아니며 다른 목록의 건수에 들어가지 않습니다. 표를 확인할 수 없는 행은 열 이름 없이 값의 순서만 보여 줍니다",
    },
    {
      id: "fs-vss-record",
      label: "쉐도 복사본에만 있는 기록",
      target: a("shadow-copy-records"),
      note: "옛 파일을 브라우저·클라우드 동기화·레지스트리·이벤트 로그 등의 분석기로 읽어, 지금 파일에는 없는 기록만 모은 목록입니다. 현재 기록의 목록과 건수, 타임라인에는 들어가지 않습니다",
    },
    {
      id: "fs-vss-catalog",
      label: "볼륨 쉐도 카탈로그",
      target: a("windows-filesystem", ["vss-store-catalog"]),
      detail: true,
      note: "VSS 카탈로그 파일을 읽은 결과: 쉐도 복사본이 없거나 카탈로그가 깨졌을 때도 그 사유를 이 행에서 확인합니다",
    },
    { id: "fs-recycle", label: "휴지통", target: a("windows-filesystem", ["recycle-bin-entry"]) },
    // R5 L2: $Boot VBR + $Volume record (VSN pivots with LNK/Prefetch volume serials).
    {
      id: "fs-volume-info",
      label: "NTFS 볼륨 정보(VSN)",
      target: a("windows-filesystem", ["ntfs-volume-information"]),
    },
    {
      id: "fs-volume-info-analysis",
      label: "NTFS 볼륨 정보(NTFS 메타 분석)",
      target: ntfsRows(["volume-information"]),
      detail: true,
      note: "NTFS 메타 분석이 $Boot(VBR)·$Volume 레코드에서 읽은 볼륨 일련번호(VSN)·클러스터 크기·레이블: $MFT를 읽지 못해도 $Boot만으로 만듭니다",
    },
    {
      id: "fs-mismatch",
      label: "시그니처 불일치",
      target: a("windows-filesystem", ["file-signature-mismatch"]),
    },
    {
      id: "fs-ntfs-records",
      label: "NTFS 레코드(처리 작업)",
      target: a("windows-filesystem", ["mft-record", "usn-record"]),
      typeLabels: {
        "mft-record": "MFT 레코드",
        "usn-record": "USN 레코드",
      },
    },
    // 디렉터리 인덱스($I30): 노드 슬랙에 남은 삭제 파일 이름 + 사용 중 항목.
    {
      id: "fs-indx",
      label: "디렉터리 인덱스($I30) 삭제 이름",
      target: a("windows-filesystem", ["indx-slack-entry", "indx-allocated-entry"]),
      typeLabels: {
        "indx-slack-entry": "$I30 슬랙(삭제 후보)",
        "indx-allocated-entry": "$I30 사용 중 항목",
      },
      note: "디렉터리 인덱스 노드의 슬랙에 남은 $FILE_NAME 항목: MFT 레코드가 재사용된 뒤에도 이름과 네 가지 시각이 남습니다",
    },
    {
      id: "fs-strings",
      label: "문자열 후보(증거 아님)",
      target: a("windows-filesystem", ["full-path-string-candidate"]),
      nonEvidence: true,
    },
    {
      id: "fs-artifacts-all",
      label: "파일시스템 아티팩트 전체",
      target: a("windows-filesystem"),
      catchAll: true,
    },
  ],
};

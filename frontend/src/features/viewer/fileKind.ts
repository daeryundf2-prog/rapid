/** WHY: taken from the file name alone, not its bytes, so the viewer says "파일 이름 기준" beside it. */

const HIVE_NAMES = new Set([
  "ntuser.dat",
  "usrclass.dat",
  "sam",
  "security",
  "software",
  "system",
  "default",
]);

const KIND_BY_EXTENSION: Record<string, string> = {
  ".7z": "7-Zip 압축 파일",
  ".alz": "알집 압축 파일",
  ".bat": "명령 파일",
  ".com": "실행 파일",
  ".dll": "프로그램 라이브러리",
  ".dmp": "메모리 덤프",
  ".e01": "디스크 이미지",
  ".egg": "알집 압축 파일",
  ".etl": "Windows 추적 로그",
  ".evt": "Windows 이벤트 로그",
  ".evtx": "Windows 이벤트 로그",
  ".exe": "실행 파일",
  ".gz": "GZIP 압축 파일",
  ".iso": "디스크 이미지",
  ".lnk": "바로 가기",
  ".msi": "설치 파일",
  ".pf": "프리페치",
  ".rar": "RAR 압축 파일",
  ".sys": "드라이버",
  ".tar": "TAR 묶음 파일",
  ".vhd": "가상 디스크",
  ".vhdx": "가상 디스크",
  ".zip": "ZIP 압축 파일",
};

export function fileKind(name: string, extension: string): string | null {
  const base = name.toLowerCase();
  if (HIVE_NAMES.has(base)) return "레지스트리 하이브";
  if (base.endsWith(".automaticdestinations-ms") || base.endsWith(".customdestinations-ms"))
    return "점프 목록";
  return KIND_BY_EXTENSION[extension.toLowerCase()] ?? null;
}

const RECORDS_BY_KIND: Record<string, string> = {
  "레지스트리 하이브": "windows-registry",
  "바로 가기": "recent-files",
  "점프 목록": "recent-files",
  프리페치: "windows-prefetch",
  "Windows 이벤트 로그": "eventlog",
};

/** The artifact kind that lists the records read out of this file; `null` for a file no list reads. */
export function recordsKind(path: string): string | null {
  const name = path.split(/[\\/]/).pop() ?? "";
  const kind = fileKind(name, name.slice(name.lastIndexOf(".")));
  return (kind && RECORDS_BY_KIND[kind]) ?? null;
}

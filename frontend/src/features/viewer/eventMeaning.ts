import { parseInstant } from "../../utils/time";

interface EventMeaning {
  readonly meaning: string;
  readonly trigger: string;
  readonly fields: Readonly<Record<string, string>>;
}

const securityAccount = {
  targetusername: "로그온 성공 또는 실패의 대상 계정. 요청 주체와는 다를 수 있습니다.",
  logontype: "Windows가 분류한 로그온 방식. 유형 3은 네트워크, 10은 원격 대화형입니다.",
  ipaddress:
    "이 이벤트에 기록된 네트워크 출발지 주소. 대화형·서비스 로그온처럼 네트워크 출발지가 없는 로컬 로그온은 ‘-’(또는 ::1·127.0.0.1)로 기록됩니다.",
};

// Microsoft Learn, Windows Security Auditing: event-4624, -4625, -4672, -4688, -4697, -4698, -1102.
// An ID alone is not a schema key: different providers use the same ID for unrelated events.
const SECURITY: Readonly<Record<string, EventMeaning>> = {
  "4624": {
    meaning: "이 컴퓨터에 로그온 세션이 만들어졌습니다.",
    trigger:
      "로그온 성공 감사가 켜진 컴퓨터에서 계정 로그온이 성공할 때 남습니다. 대화형 로그인만을 뜻하지는 않습니다.",
    fields: {
      ...securityAccount,
      targetlogonid: "대상 로그온 세션 식별자. 같은 컴퓨터의 로그오프·권한 할당 이벤트와 대조할 수 있습니다.",
      subjectusername: "로그온을 요청하거나 보고한 계정. 로그인한 대상 계정과는 구분합니다.",
    },
  },
  "4625": {
    meaning: "이 컴퓨터에서 계정 로그온 시도가 실패했습니다.",
    trigger:
      "실패 감사가 활성화된 상태에서 로그온이 거부되면 남습니다. 시도 자체를 보여 주며 성공을 뜻하지 않습니다.",
    fields: {
      ...securityAccount,
      status: "Windows가 기록한 실패의 주 상태 코드(NTSTATUS).",
      substatus: "주 상태의 추가 사유 코드. 0은 구체적인 추가 코드가 없음을 뜻합니다.",
      failurereason: "실패 사유의 메시지 또는 메시지 리소스 번호.",
    },
  },
  "4672": {
    meaning: "새 로그온 세션에 민감한 권한이 할당됐습니다.",
    trigger:
      "특수 로그온 감사에서 지정된 권한을 가진 새 세션이 만들어질 때 남습니다. 권한이 실제 사용됐다는 뜻은 아닙니다.",
    fields: {
      privilegelist: "세션에 할당된 권한 이름 목록.",
      subjectlogonid: "권한을 받은 세션 식별자. 같은 컴퓨터의 4624와 대조하세요.",
    },
  },
  "4688": {
    meaning: "새 프로세스가 시작됐습니다.",
    trigger:
      "프로세스 생성 감사가 켜진 상태에서 Windows가 프로세스를 만들 때 남습니다. 명령줄은 별도 정책에 따라 기록되지 않을 수 있습니다.",
    fields: {
      newprocessname: "새 프로세스의 실행 파일 경로.",
      newprocessid: "새 프로세스의 PID(일반적으로 16진수). PID는 이후 재사용될 수 있습니다.",
      processid: "새 프로세스를 만든 프로세스의 PID.",
      parentprocessname: "새 프로세스를 만든 프로세스의 실행 파일 경로.",
      commandline: "기록된 실행 파일명과 인수. 비어 있다고 인수가 없었다고 단정할 수 없습니다.",
    },
  },
  "4697": {
    meaning: "Windows 서비스가 설치됐습니다.",
    trigger:
      "보안 시스템 확장 감사가 켜진 컴퓨터에서 새 서비스가 등록될 때 남습니다. 서비스 시작까지 입증하지는 않습니다.",
    fields: {
      servicename: "서비스 제어 관리자에 등록된 이름.",
      servicefilename: "등록 당시 서비스의 바이너리 경로와 실행 인수.",
      serviceaccount: "서비스 실행에 사용할 계정. 서비스 설치를 요청한 계정과는 구분합니다.",
    },
  },
  "4698": {
    meaning: "Windows 작업 스케줄러에 새 작업이 등록됐습니다.",
    trigger:
      "기타 개체 액세스 감사에서 예약 작업을 새로 만들 때 남습니다. 이 레코드만으로 작업이 실행됐다고 볼 수 없습니다.",
    fields: {
      taskname: "작업 스케줄러 라이브러리 안의 경로와 이름.",
      taskcontent: "등록된 작업 정의 XML. 트리거·실행 계정·동작을 담으며 실제 실행 결과는 아닙니다.",
      subjectusername: "예약 작업 등록을 요청한 계정.",
    },
  },
};

const AUDIT_LOG_CLEAR: EventMeaning = {
  meaning: "Windows Security 감사 로그가 지워졌습니다.",
  trigger:
    "Security 감사 로그를 지우는 동작이 일어나면 Windows Event Log가 기록합니다. 이 기록만으로 동기는 알 수 없습니다.",
  fields: {
    subjectusername: "감사 로그를 지운 계정 이름.",
    subjectusersid: "감사 로그를 지운 계정의 보안 식별자(SID).",
    subjectlogonid: "로그를 지운 세션 식별자. 같은 컴퓨터의 로그온 기록과 대조하세요.",
  },
};

// Microsoft Learn about_Logging (Windows PowerShell) and about_Logging_Windows (PowerShell Core).
const SCRIPT_BLOCK: EventMeaning = {
  meaning: "PowerShell이 처리한 스크립트 블록 내용입니다.",
  trigger:
    "스크립트 블록 로깅으로 PowerShell 코드가 기록될 때 남습니다. 정책이 꺼져 있어도 의심 키워드가 든 블록은 자동으로(경고 수준) 기록될 수 있으므로, 이 기록만으로 정책이 켜져 있었다고 볼 수 없습니다. 스크립트의 결과도 이 기록만으로는 알 수 없습니다.",
  fields: {
    scriptblocktext: "처리한 스크립트 내용 또는 여러 기록으로 나뉜 조각.",
    scriptblockid: "같은 스크립트 블록에 속한 조각을 대조할 식별자.",
    messagenumber: "분할된 조각의 순번.",
    messagetotal: "이 블록을 구성하는 전체 조각 수.",
    path: "파일에서 처리한 경우의 스크립트 경로. 대화형 입력이면 없을 수 있습니다.",
  },
};

const SYSMON: Readonly<Record<string, EventMeaning>> = {
  "1": {
    meaning: "Sysmon이 프로세스 생성을 관찰했습니다.",
    trigger: "Sysmon이 설치돼 있고 설정 규칙에 포함된 프로세스가 시작될 때 남습니다.",
    fields: {
      processguid: "PID가 재사용되어도 같은 프로세스를 대조할 수 있는 Sysmon 식별자.",
      image: "시작된 프로세스의 실행 파일 경로.",
      parentimage: "부모 프로세스의 실행 파일 경로.",
      hashes: "Sysmon이 설정된 알고리즘으로 계산한 실행 파일 해시.",
      utctime: "Sysmon이 EventData에 기록한 활동 시각(UTC). System/TimeCreated와는 별개입니다.",
    },
  },
  "3": {
    meaning: "Sysmon이 프로세스의 TCP 또는 UDP 연결을 기록했습니다.",
    trigger:
      "네트워크 연결 수집이 활성화되고 설정에 부합한 연결이 발생하면 남습니다. 기본 설정에서는 이 수집이 꺼져 있습니다.",
    fields: {
      processguid: "연결과 프로세스 생성 레코드를 대조할 Sysmon 식별자.",
      image: "연결과 연관된 실행 파일 경로.",
      sourceip: "레코드의 출발지 주소.",
      destinationip: "레코드의 목적지 주소.",
      destinationport: "레코드의 목적지 포트.",
      initiated: "기록한 프로세스 쪽에서 연결을 시작했는지 나타내는 값.",
    },
  },
};

function recordField(fields: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const value = fields[key];
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number" && Number.isFinite(value)) return String(value);
  }
  return "";
}

/**
 * Provider · channel · EventID of a native EVTX row, only when they came from the decoded System
 * section. Full-detail rows keep that section as `binxml_system_fields`; default (triage) event and
 * detection rows keep only the top-level copies, trusted when the record was decoded and the
 * channel was read from System rather than guessed from the file name.
 */
function nativeSystemIdentity(fields: Record<string, unknown>): Record<string, unknown> | undefined {
  const system = fields.binxml_system_fields;
  if (system && typeof system === "object" && !Array.isArray(system))
    return system as Record<string, unknown>;
  const decoded =
    recordField(fields, "evtx_binxml_status") === "decoded" &&
    recordField(fields, "evtx_channel_hint_source") === "binxml-system";
  return decoded ? fields : undefined;
}

function needsNativeSystem(fields: Record<string, unknown>): boolean {
  return (
    "binxml_system_fields" in fields ||
    recordField(fields, "source_format") === "evtx" ||
    recordField(fields, "parser") === "windows-eventlog-evtx-native"
  );
}

export function eventMeaning(fields: Record<string, unknown>): EventMeaning | undefined {
  const identity = needsNativeSystem(fields) ? nativeSystemIdentity(fields) : fields;
  if (!identity) return undefined;
  const id = recordField(identity, "event_id", "eventId", "EventID");
  if (!/^\d+$/.test(id)) return undefined;
  const channel = recordField(identity, "channel", "Channel").toLowerCase();
  const provider = recordField(identity, "provider_name", "ProviderName", "provider").toLowerCase();
  if (channel === "security" && provider === "microsoft-windows-security-auditing") return SECURITY[id];
  if (channel === "security" && provider === "microsoft-windows-eventlog" && id === "1102")
    return AUDIT_LOG_CLEAR;
  if (channel === "microsoft-windows-sysmon/operational" && provider === "microsoft-windows-sysmon")
    return SYSMON[id];
  if (
    id === "4104" &&
    ((channel === "microsoft-windows-powershell/operational" &&
      provider === "microsoft-windows-powershell") ||
      (channel === "powershellcore/operational" && provider === "powershellcore"))
  )
    return SCRIPT_BLOCK;
  return undefined;
}

export function eventHeaderTime(fields: Record<string, unknown>): string | undefined {
  const status = recordField(fields, "timestamp_status");
  if (recordField(fields, "timestamp_source") !== "record-header" || (status && status !== "ok"))
    return undefined;
  const header = recordField(fields, "record_header_filetime");
  const ticks = recordField(fields, "timestamp_filetime");
  const precise = recordField(fields, "timestamp_100ns");
  // WHY: historical EVTX display fields used recovered System text, but these evidence ticks track the header.
  return header && ticks === header && parseInstant(precise) ? precise : undefined;
}

export function eventTimestampMeaning(fields: Record<string, unknown>): string {
  const status = recordField(fields, "timestamp_status");
  if (status && status !== "ok")
    return "이 레코드의 시각은 파서가 검증하지 못했습니다. 시간 순서의 확정 근거로 쓰지 마세요.";
  const source = recordField(fields, "timestamp_source");
  if (source === "record-header") {
    return needsNativeSystem(fields) && !eventHeaderTime(fields)
      ? "표시된 시각의 원본 위치를 확인할 수 없습니다. 수집 시각이나 파일 수정 시각으로 해석하지 마세요."
      : "EVTX 레코드 헤더의 시각입니다. System/TimeCreated 본문에서 확인한 값은 아닙니다.";
  }
  // Before the native parser fixed timestamp_source, a decoded row could label the
  // header fallback as System time. Full-detail rows retain the original System field.
  const system = fields.binxml_system_fields;
  const storedTime = recordField(fields, "timestamp_100ns");
  const nativeSystemTime =
    source === "System/TimeCreated" &&
    (!("binxml_system_fields" in fields) ||
      (storedTime &&
        system &&
        typeof system === "object" &&
        "TimeCreated" in system &&
        system.TimeCreated === storedTime));
  const xmlSystemTime =
    recordField(fields, "parser") === "windows-eventlog-xml" && recordField(fields, "event_created_at");
  if (nativeSystemTime || xmlSystemTime) {
    return "이벤트가 로그에 기록된 시스템 시각입니다. 같은 행의 활동 시각이나 파일 수정 시각과는 다를 수 있습니다.";
  }
  return "표시된 시각의 원본 위치를 확인할 수 없습니다. 수집 시각이나 파일 수정 시각으로 해석하지 마세요.";
}

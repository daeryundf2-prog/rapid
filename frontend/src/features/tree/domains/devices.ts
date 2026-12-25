import {
  PHONE_LINK_EVIDENCE_TYPES,
  PHONE_LINK_TYPE_LABELS,
  pickLabels,
  SSH_FILE_TYPES,
  SSH_TYPE_LABELS,
} from "./labels";
import { a, type DomainDef, orderGroup } from "./targets";

export const MOBILE_DOMAIN: DomainDef = {
  id: "mobile",
  label: "모바일",
  icon: "smartphone",
  nodes: [
    {
      id: "mobile-ios",
      label: "iOS 백업",
      target: a("mobile-export", ["ios-backup-file", "ios-backup-metadata", "ios-backup-source"]),
      typeLabels: {
        "ios-backup-file": "iOS 백업 파일",
        "ios-backup-metadata": "iOS 백업 메타데이터(plist)",
        "ios-backup-source": "iOS 백업 매니페스트(Manifest.db)",
      },
    },
    { id: "mobile-android", label: "Android", target: a("android-apk") },
    // R5 L3: adb backup (.ab) header and its unpacked tar members.
    {
      id: "mobile-adb-backup",
      label: "Android adb 백업",
      target: a("mobile-export", ["android-backup", "android-backup-member"]),
      typeLabels: { "android-backup": "adb 백업 파일", "android-backup-member": "adb 백업 항목" },
    },
    { id: "mobile-all", label: "통합 뷰", target: a("mobile-export") },
    // WHY: evidence tree: Phone databases read directly (mobile_native): messages live in 메신저·메일 › 휴대폰 원본 메시지.
    {
      id: "mobile-native",
      label: "휴대폰 원본 데이터베이스",
      target: a("mobile-native"),
      children: [
        { id: "mobile-native-calls", label: "통화", target: a("mobile-native", ["mobile-call"]) },
        { id: "mobile-native-contacts", label: "연락처", target: a("mobile-native", ["mobile-contact"]) },
        { id: "mobile-native-apps", label: "앱 설치·삭제", target: a("mobile-native", ["mobile-app"]) },
        { id: "mobile-native-accounts", label: "계정", target: a("mobile-native", ["mobile-account"]) },
        { id: "mobile-native-media", label: "사진·영상", target: a("mobile-native", ["mobile-media"]) },
        { id: "mobile-native-wifi", label: "와이파이", target: a("mobile-native", ["mobile-wifi"]) },
        {
          id: "mobile-native-bluetooth",
          label: "블루투스",
          target: a("mobile-native", ["mobile-bluetooth"]),
        },
        {
          id: "mobile-native-sources",
          label: "읽은 원본",
          target: a("mobile-native", ["mobile-native-source"]),
          detail: true,
        },
      ],
    },
    // R5 L1: Phone Link / Your Phone (휴대폰과 연결) rows synced to the PC.
    {
      id: "mobile-phone-link",
      label: "휴대폰과 연결(Phone Link)",
      target: a("windows-phone-link", PHONE_LINK_EVIDENCE_TYPES),
      typeLabels: PHONE_LINK_TYPE_LABELS,
      children: orderGroup([
        {
          // Primary node: 메신저·메일 › 휴대폰과 연결 문자 (artifact_domains routes phone-link-message there).
          id: "mobile-phone-link-messages",
          label: "문자(SMS·MMS)",
          target: a("windows-phone-link", ["phone-link-message"]),
          lead: true,
          crossRef: true,
        },
        {
          id: "mobile-phone-link-calls",
          label: "통화",
          target: a("windows-phone-link", ["phone-link-call"]),
        },
        {
          id: "mobile-phone-link-contacts",
          label: "연락처",
          target: a("windows-phone-link", ["phone-link-contact"]),
        },
        {
          id: "mobile-phone-link-photos",
          label: "사진",
          target: a("windows-phone-link", ["phone-link-photo"]),
        },
        {
          id: "mobile-phone-link-devices",
          label: "기기·처리 오류",
          target: a("windows-phone-link", ["phone-link-device", "phone-link-parse-error"]),
          detail: true,
          typeLabels: pickLabels(PHONE_LINK_TYPE_LABELS, ["phone-link-device", "phone-link-parse-error"]),
        },
      ]),
    },
  ],
};

export const DEVICES_DOMAIN: DomainDef = {
  id: "devices",
  label: "연결 장치·원격",
  icon: "monitor",
  nodes: [
    {
      id: "dev-usb",
      label: "USB 설치 기록",
      target: a("windows-system", ["usb-setupapi-device-install-candidate"]),
    },
    {
      id: "dev-usb-registry",
      label: "USB·마운트 장치(레지스트리)",
      target: a("windows-registry", ["windows-usb-device", "windows-mounted-device"]),
      typeLabels: { "windows-usb-device": "USB 장치", "windows-mounted-device": "마운트된 장치" },
    },
    {
      id: "dev-usb-mounted",
      label: "USB·마운트 장치(reg 내보내기)",
      target: a("windows-os-account", ["windows-mounted-device", "windows-usb-device"]),
    },
    { id: "dev-rdp", label: "RDP", target: a("windows-remote-access") },
    {
      id: "dev-remote-tools",
      label: "원격 제어 도구",
      target: a("windows-remote-access", ["third-party-remote-control-artifact"]),
    },
    {
      id: "dev-remote-tools-system",
      label: "원격 제어 도구(시스템 흔적)",
      target: a("windows-system", ["third-party-remote-control-artifact"]),
    },
    { id: "dev-wifi", label: "Wi-Fi 프로필", target: a("windows-system", ["wifi-profile"]) },
    {
      // The server tree routes these to 연결 장치 (api/app/tree.py); primary: 실행 흔적 › Amcache › 장치.
      id: "dev-amcache",
      label: "Amcache 장치(PnP·컨테이너)",
      target: a("windows-execution", ["amcache-device-pnp", "amcache-device-container"]),
      crossRef: true,
    },
    // R5 L2: SSH / PuTTY / WinSCP (file rows of windows-system, saved sessions of NTUSER).
    {
      id: "dev-ssh",
      label: "SSH·파일 전송(파일)",
      target: a("windows-system", SSH_FILE_TYPES),
      typeLabels: SSH_TYPE_LABELS,
      children: [
        {
          id: "dev-ssh-known-hosts",
          label: "알려진 호스트(known_hosts)",
          target: a("windows-system", ["ssh-known-host"]),
        },
        {
          id: "dev-ssh-authorized-keys",
          label: "허용 공개키(authorized_keys)",
          target: a("windows-system", ["ssh-authorized-key"]),
        },
        {
          id: "dev-ssh-sessions",
          label: "접속 설정·세션(config·WinSCP.ini)",
          target: a("windows-system", ["ssh-client-session"]),
        },
        {
          id: "dev-ssh-keys",
          label: "키 파일(개인키는 존재만)",
          target: a("windows-system", ["ssh-key-file"]),
        },
        {
          id: "dev-ssh-server",
          label: "OpenSSH 서버 설정",
          target: a("windows-system", ["ssh-server-config"]),
        },
      ],
    },
    {
      id: "dev-ssh-registry",
      label: "PuTTY·WinSCP 세션·호스트 키(레지스트리)",
      target: a("windows-registry", ["ssh-client-session", "ssh-known-host"]),
      typeLabels: pickLabels(SSH_TYPE_LABELS, ["ssh-client-session", "ssh-known-host"]),
    },
  ],
};

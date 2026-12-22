"""PuTTY and WinSCP host keys and sessions; password values are never copied."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping

from .rows import DepthRow
from .sources import HiveKeySource, KeySource
from .values import as_int, text, value_ci

# Value names that hold a (DPAPI-less, reversibly obfuscated) password: never copied into a row.
SECRET_VALUE_NAMES = frozenset({"password", "proxypassword", "tunnelpassword", "passphrase", "encryptedpassword"})
WINSCP_PROTOCOLS = {0: "SCP", 1: "SFTP(SCP 대체)", 2: "SFTP", 5: "FTP", 6: "WebDAV", 7: "S3"}
PUTTY_HOST_KEY_NAME = re.compile(r"^(?P<type>[^@]+)@(?P<port>\d+):(?P<host>.+)$")


SECRET_CLIENT_KEYS = (r"software\simontatham\putty", r"software\martin prikryl\winscp 2")
SECRET_PLACEHOLDER = "(비밀번호 값 — 저장하지 않음)"


def is_secret_value(key_path: str, value_name: str) -> bool:
    """A PuTTY/WinSCP password value (``Password``, ``ProxyPassword`` …): never copied into any row."""
    folded = key_path.replace("/", "\\").casefold()
    return value_name.strip('"').casefold() in SECRET_VALUE_NAMES and any(marker in folded for marker in SECRET_CLIENT_KEYS)


def hive_secret_strings(hive: object) -> set[str]:
    """Data of the PuTTY/WinSCP password values of one hive, so the hive string scan can drop them."""
    source = HiveKeySource(hive, "NTUSER")
    secrets: set[str] = set()
    for base in (r"Software\SimonTatham\PuTTY", r"Software\Martin Prikryl\WinSCP 2"):
        try:
            sessions = source.key(f"{base}\\Sessions")
            for session in source.subkeys(sessions) if sessions is not None else []:
                for name, value in session.values.items():
                    secret = text(value).strip()
                    if name.casefold() in SECRET_VALUE_NAMES and len(secret) >= 4:
                        secrets.add(secret)
        except Exception:  # pragma: no cover - a corrupt key never stops the hive walk
            continue
    return secrets


def percent_decoded(name: str) -> str:
    """PuTTY/WinSCP session key names are %XX-encoded (``My%20Server``)."""
    from urllib.parse import unquote

    return unquote(name)


def _session_fields(values: Mapping[str, object]) -> dict[str, object]:
    port = as_int(value_ci(values, "PortNumber"))
    saved = {name.casefold() for name, value in values.items() if name.casefold() in SECRET_VALUE_NAMES and text(value)}
    return {
        "host_name": text(value_ci(values, "HostName")).strip(),
        "user_name": text(value_ci(values, "UserName")).strip(),
        "port": port,
        "public_key_file": text(value_ci(values, "PublicKeyFile")).strip(),
        "proxy_host": text(value_ci(values, "ProxyHost")).strip(),
        "password_saved": "password" in saved or "encryptedpassword" in saved,
        "proxy_password_saved": "proxypassword" in saved,
        "secret_values_stored": False,
    }


def ssh_client_rows(source: KeySource) -> Iterable[DepthRow]:
    clients = (
        ("putty", "PuTTY", r"Software\SimonTatham\PuTTY"),
        ("winscp", "WinSCP", r"Software\Martin Prikryl\WinSCP 2"),
    )
    for client, client_label, base in clients:
        host_keys = source.key(f"{base}\\SshHostKeys")
        if host_keys is not None:
            for name, value in sorted(host_keys.values.items()):
                match = PUTTY_HOST_KEY_NAME.match(name or "")
                material = text(value)
                yield DepthRow(
                    artifact_type="ssh-known-host",
                    label=f"SSH 호스트 키({client_label})",
                    view=host_keys,
                    fields={
                        "client": client,
                        "client_label": client_label,
                        "host": match.group("host") if match else name,
                        "port": int(match.group("port")) if match else None,
                        "key_type": match.group("type") if match else "",
                        "key_sha256": hashlib.sha256(material.encode("utf-8")).hexdigest() if material else "",
                        "fingerprint_sha256": "",
                        "value_name": name,
                        "evidence_note": "SSH 서버에 처음 접속할 때 저장한 서버 공개키입니다(접속 이력). 시각은 키 단위 마지막 기록입니다.",
                    },
                    timestamp=host_keys.last_written,
                    timestamp_label="last_written" if host_keys.last_written else "",
                    preview=f"{client_label} {name}",
                )
        sessions = source.key(f"{base}\\Sessions")
        for session in source.subkeys(sessions) if sessions is not None else []:
            fields = _session_fields(session.values)
            if not fields["host_name"]:
                continue  # "Default Settings" and other templates without a host
            protocol_raw = value_ci(session.values, "Protocol") if client == "putty" else as_int(value_ci(session.values, "FSProtocol"))
            protocol = text(protocol_raw) if client == "putty" else WINSCP_PROTOCOLS.get(protocol_raw, "") if isinstance(protocol_raw, int) else ""
            yield DepthRow(
                artifact_type="ssh-client-session",
                label=f"저장된 접속 세션({client_label})",
                view=session,
                fields={
                    "client": client,
                    "client_label": client_label,
                    "session_name": percent_decoded(session.name),
                    "protocol": protocol,
                    **fields,
                    "evidence_note": "저장된 세션 설정입니다. 비밀번호 값은 복사하지 않고 저장 여부만 표시합니다.",
                },
                timestamp=session.last_written,
                timestamp_label="last_written" if session.last_written else "",
                preview=f"{client_label} {fields['user_name']}@{fields['host_name']}:{fields['port'] or ''}".rstrip(":"),
                risk_flags=("ssh-password-saved",) if fields["password_saved"] else (),
            )

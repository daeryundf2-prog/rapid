"""OpenSSH, WinSCP and PuTTY files; private keys are recorded by presence and public fingerprint only."""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote_to_bytes

from ....core.evidence_json import decimal_number
from ....core.evidence_volumes import windows_volumes
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows
from ..._shared import read_prefix
from ..common import collect_user_homes
from .values import (
    APPDATA_ROAMING,
    MAX_KEY_FILE_BYTES,
    base_details,
    file_size,
    folder_entries,
    iter_lines,
    make_record,
    read_text,
    sha256_of,
)

SSH_PRIVATE_HEADERS = (
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "openssh", ""),
    ("-----BEGIN RSA PRIVATE KEY-----", "pem-rsa", "ssh-rsa"),
    ("-----BEGIN DSA PRIVATE KEY-----", "pem-dsa", "ssh-dss"),
    ("-----BEGIN EC PRIVATE KEY-----", "pem-ec", "ecdsa"),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "pkcs8-encrypted", ""),
    ("-----BEGIN PRIVATE KEY-----", "pkcs8", ""),
)
SSH_KEY_TYPES = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")
SSHD_DIRECTIVES = (
    "port",
    "listenaddress",
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "authorizedkeysfile",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "allowtcpforwarding",
    "gatewayports",
    "subsystem",
    "match",
    "loglevel",
)
SSH_CONFIG_KEYS = {
    "hostname": "host_name",
    "user": "user_name",
    "port": "port",
    "identityfile": "identity_file",
    "proxyjump": "proxy_jump",
    "proxycommand": "proxy_command",
    "localforward": "local_forward",
    "remoteforward": "remote_forward",
    "dynamicforward": "dynamic_forward",
}
WINSCP_PROTOCOLS = {"0": "SCP", "1": "SFTP(SCP 대체)", "2": "SFTP", "5": "FTP", "6": "WebDAV", "7": "S3"}
SECRET_INI_KEYS = frozenset({"password", "proxypassword", "tunnelpassword", "passphrase", "encryptedpassword"})


KEY_LINE_FIELD = re.compile(r'(?:[^\s"]|"(?:\\.|[^"\\])*"|")+')


def winscp_text(value: str) -> str:
    """A WinSCP storage string: ``%XX`` escapes, UTF-8 behind an escaped byte order mark, else the ANSI code page
    (WinSCP ``HierarchicalStorage.cpp`` ``UnMungeStr``)."""
    raw = unquote_to_bytes(value)
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8) :].decode("utf-8", errors="replace")
    return raw.decode("cp949", errors="replace") if "%" in value else value


def openssh_fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=") if blob else ""


def b64_blob(text: str) -> bytes:
    try:
        return base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        return b""


def ssh_string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated ssh string length")
    length = int.from_bytes(data[offset : offset + 4], "big")
    end = offset + 4 + length
    if length > len(data) or end > len(data):
        raise ValueError("truncated ssh string")
    return data[offset + 4 : end], end


def blob_key_type(blob: bytes) -> str:
    try:
        name, _ = ssh_string(blob, 0)
    except ValueError:
        return ""
    try:
        return name.decode("ascii") if len(name) <= 64 else ""
    except UnicodeDecodeError:
        return ""


def parse_public_key_line(line: str) -> dict[str, object]:
    """``[options] <type> <base64> [comment]`` -> type, fingerprint, comment (the key text itself is public)."""
    # WHY: format rule (sshd(8), AUTHORIZED_KEYS FILE FORMAT): options hold spaces only inside double quotes.
    parts = KEY_LINE_FIELD.findall(line)
    index = next((position for position, part in enumerate(parts) if part.startswith(SSH_KEY_TYPES)), -1)
    if index < 0 or index + 1 >= len(parts):
        return {"key_type": "", "fingerprint_sha256": "", "key_comment": "", "options": "", "parse_status": "unrecognized"}
    blob = b64_blob(parts[index + 1])
    return {
        "key_type": parts[index],
        "fingerprint_sha256": openssh_fingerprint(blob),
        "key_type_matches_blob": blob_key_type(blob) == parts[index] if blob else False,
        "key_comment": " ".join(parts[index + 2 :])[:200],
        "options": " ".join(parts[:index])[:500],
        "parse_status": "parsed" if blob else "invalid-base64",
    }



def collect_ssh_files(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    yield from collect_user_homes(provider, root, lambda home: _user_ssh_files(home, provider))
    for volume in windows_volumes(root):
        program_ssh = volume.path / "ProgramData" / "ssh"
        yield from isolated_rows(
            provider,
            program_ssh,
            lambda folder=program_ssh: _ssh_directory(folder, provider, user="", scope="machine"),
            subject_ko="SSH 폴더를",
        )


def _user_ssh_files(home: Path, provider: str) -> Iterable[ArtifactRecord]:
    ssh_dir = home / ".ssh"
    yield from isolated_rows(
        provider, ssh_dir, lambda: _ssh_directory(ssh_dir, provider, user=home.name, scope="user"), subject_ko="SSH 폴더를"
    )
    ini = home.joinpath(*APPDATA_ROAMING, "WinSCP.ini")
    if ini.is_file():
        yield from parse_winscp_ini(ini, provider, user=home.name)


def _ssh_directory(directory: Path, provider: str, *, user: str, scope: str) -> Iterable[ArtifactRecord]:
    for path in folder_entries(directory) if directory.is_dir() else ():
        if not path.is_file():
            continue
        name = path.name.lower()
        try:
            if name in {"known_hosts", "known_hosts2", "known_hosts.old"}:
                yield from parse_known_hosts(path, provider, user=user)
            elif name in {"authorized_keys", "authorized_keys2", "administrators_authorized_keys"}:
                yield from parse_authorized_keys(path, provider, user=user, scope=scope)
            elif name == "config" and scope == "user":
                yield from parse_ssh_config(path, provider, user=user)
            elif name == "sshd_config":
                yield from parse_sshd_config(path, provider)
            elif name.startswith(("id_", "ssh_host_")) or name.endswith((".pub", ".ppk", ".pem", ".key")):
                record = ssh_key_file_record(path, provider, user=user, scope=scope)
                if record is not None:
                    yield record
        except Exception as exc:  # one corrupt file never stops the directory
            details = base_details(path, source_format="ssh-file", hashes=False)
            details.update({"parse_status": "error", "parse_error": f"{type(exc).__name__}: {exc}"[:200], "user": user, "label": "SSH 파일(해석 오류)"})
            yield make_record(provider, "ssh-key-file", path, details)


def parse_known_hosts(path: Path, provider: str, *, user: str) -> Iterable[ArtifactRecord]:
    hashes = sha256_of(path)
    for number, raw in iter_lines(read_text(path)):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        marker = parts[0] if parts and parts[0].startswith("@") else ""
        if marker:
            parts = parts[1:]
        if len(parts) < 3:
            continue
        hosts, key_type, key_text = parts[0], parts[1], parts[2]
        blob = b64_blob(key_text)
        hashed = hosts.startswith("|1|")
        details = base_details(path, source_format="openssh-known-hosts", hashes=False)
        details.update(
            {
                "source_hashes": hashes,
                "source_offset": number,
                "source_offset_unit": "line",
                "client": "openssh",
                "client_label": "OpenSSH",
                "user": user,
                "host": "" if hashed else _without_port(hosts.split(",")[0]),
                "host_patterns": "" if hashed else hosts[:500],
                "host_hashed": hashed,
                "port": _bracket_port(hosts),
                "key_type": key_type,
                "fingerprint_sha256": openssh_fingerprint(blob),
                "key_sha256": hashlib.sha256(blob).hexdigest() if blob else "",
                "marker": marker,
                "label": "SSH 알려진 호스트(known_hosts)",
                "evidence_note": "이 계정이 SSH로 접속해 서버 키를 저장한 호스트입니다. 해시된 항목(|1|)은 호스트 이름을 복원하지 않습니다.",
                "raw_preview": f"{'(해시됨)' if hashed else hosts[:200]} {key_type} {openssh_fingerprint(blob)}",
            }
        )
        yield make_record(provider, "ssh-known-host", path, details)


def _without_port(host: str) -> str:
    match = re.match(r"^\[(?P<host>[^\]]+)\]:\d+$", host)
    return match.group("host") if match else host


def _bracket_port(hosts: str) -> int | None:
    match = re.match(r"^\[(?P<host>[^\]]+)\]:(?P<port>\d+)", hosts)
    return int(match.group("port")) if match else None


def parse_authorized_keys(path: Path, provider: str, *, user: str, scope: str) -> Iterable[ArtifactRecord]:
    hashes = sha256_of(path)
    for number, raw in iter_lines(read_text(path)):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = parse_public_key_line(line)
        options = str(parsed.get("options") or "").lower()
        flags = []
        if not options:
            flags.append("unrestricted-authorized-key")
        if "command=" in options:
            flags.append("forced-command-key")
        if path.name.lower() == "administrators_authorized_keys":
            flags.append("administrators-authorized-key")
        details = base_details(path, source_format="openssh-authorized-keys", hashes=False)
        details.update(
            {
                "source_hashes": hashes,
                "source_offset": number,
                "source_offset_unit": "line",
                "user": user,
                "scope": scope,
                "scope_label": "관리자 계정 공통(administrators_authorized_keys)" if path.name.lower() == "administrators_authorized_keys" else "사용자",
                **parsed,
                "label": "SSH 허용 공개키(authorized_keys)",
                "risk_flags": flags,
                "evidence_note": "이 키를 가진 사람은 비밀번호 없이 이 컴퓨터에 SSH로 로그온할 수 있습니다(서버 측).",
                "raw_preview": f"{parsed.get('options') or ''} {parsed.get('key_type') or ''} {parsed.get('fingerprint_sha256') or ''} {parsed.get('key_comment') or ''}".strip(),
            }
        )
        yield make_record(provider, "ssh-authorized-key", path, details)


def parse_ssh_config(path: Path, provider: str, *, user: str) -> Iterable[ArtifactRecord]:
    hashes = sha256_of(path)
    blocks: list[tuple[int, str, dict[str, str]]] = []
    current: tuple[int, str, dict[str, str]] | None = None
    for number, raw in iter_lines(read_text(path)):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^(?P<key>[A-Za-z]+)\s*(?:=\s*|\s+)(?P<value>.*)$", line)
        if not match:
            continue
        key = match.group("key").lower()
        value = match.group("value").strip().strip('"')
        if key in {"host", "match"}:
            current = (number, f"{'Match ' if key == 'match' else ''}{value}", {})
            blocks.append(current)
        elif key in SSH_CONFIG_KEYS:
            if current is None:
                # WHY: format rule (ssh_config(5)): a setting before the first Host or Match line applies to every host.
                current = (number, "*", {})
                blocks.append(current)
            current[2].setdefault(SSH_CONFIG_KEYS[key], value[:500])
    for number, alias, values in blocks:
        port = values.get("port", "")
        details = base_details(path, source_format="openssh-config", hashes=False)
        details.update(
            {
                "source_hashes": hashes,
                "source_offset": number,
                "source_offset_unit": "line",
                "client": "openssh",
                "client_label": "OpenSSH",
                "user": user,
                "session_name": alias[:200],
                "host_name": values.get("host_name", "") or ("" if any(char in alias for char in "*?") else alias.split()[0]),
                "user_name": values.get("user_name", ""),
                "port": decimal_number(port),
                "identity_file": values.get("identity_file", ""),
                "proxy_jump": values.get("proxy_jump", ""),
                "proxy_command": values.get("proxy_command", ""),
                "port_forwarding": ", ".join(values[key] for key in ("local_forward", "remote_forward", "dynamic_forward") if key in values),
                "protocol": "SSH",
                "password_saved": False,
                "secret_values_stored": False,
                "label": "SSH 클라이언트 설정(config)",
                "raw_preview": f"Host {alias} → {values.get('user_name', '')}@{values.get('host_name', '')}".strip(),
            }
        )
        yield make_record(provider, "ssh-client-session", path, details)


def parse_sshd_config(path: Path, provider: str) -> Iterable[ArtifactRecord]:
    settings: dict[str, list[str]] = {}
    for _number, raw in iter_lines(read_text(path)):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        lowered = parts[0].lower()
        if lowered in SSHD_DIRECTIVES:
            settings.setdefault(lowered, []).append((parts[1] if len(parts) > 1 else "").strip()[:300])
    flags = []
    if any(value.lower() == "yes" for value in settings.get("permitemptypasswords", [])):
        flags.append("sshd-empty-passwords-permitted")
    details = base_details(path, source_format="openssh-sshd-config")
    details.update(
        {
            "scope": "machine",
            "settings": {key: values[:20] for key, values in sorted(settings.items())},
            "port": ", ".join(settings.get("port", [])) or "22(기본값)",
            "password_authentication": ", ".join(settings.get("passwordauthentication", [])),
            "permit_root_login": ", ".join(settings.get("permitrootlogin", [])),
            "allow_users": ", ".join(settings.get("allowusers", [])),
            "label": "OpenSSH 서버 설정(sshd_config)",
            "risk_flags": flags,
            "evidence_note": "Windows OpenSSH 서버 설정입니다. 기본값과 다른 지시어만 파일에 적혀 있습니다.",
            "raw_preview": "; ".join(f"{key}={','.join(values[:3])}" for key, values in sorted(settings.items()))[:500],
        }
    )
    yield make_record(provider, "ssh-server-config", path, details)


def classify_private_key(data: bytes) -> dict[str, object] | None:
    """Format / encryption / public half of a private key file; ``None`` = not a private key.

    Only headers and the *public* part are read: for OpenSSH keys the cipher name and the
    public key blob precede the (possibly encrypted) private section, which is never touched.
    """
    head = data[:200].decode("ascii", errors="replace")
    for header, key_format, key_type in SSH_PRIVATE_HEADERS:
        if header in head:
            info: dict[str, object] = {"key_role": "private", "key_format": key_format, "key_type": key_type, "fingerprint_sha256": ""}
            text_value = data.decode("ascii", errors="replace")
            if key_format == "openssh":
                body = "".join(line.strip() for line in text_value.splitlines() if line and not line.startswith("-----"))
                blob = b64_blob(body)
                info.update(_openssh_private_public_half(blob))
            elif key_format.startswith("pem"):
                info["encrypted"] = "Proc-Type: 4,ENCRYPTED" in text_value
            else:
                info["encrypted"] = key_format == "pkcs8-encrypted"
            return info
    if data.startswith(b"PuTTY-User-Key-File-"):
        return _ppk_info(data.decode("utf-8", errors="replace"))
    return None


def _openssh_private_public_half(blob: bytes) -> dict[str, object]:
    if not blob.startswith(b"openssh-key-v1\x00"):
        return {"encrypted": None, "parse_status": "invalid-openssh-body"}
    try:
        offset = len(b"openssh-key-v1\x00")
        cipher, offset = ssh_string(blob, offset)
        kdf, offset = ssh_string(blob, offset)
        _kdf_options, offset = ssh_string(blob, offset)
        if offset + 4 > len(blob):
            raise ValueError("truncated key count")
        count = int.from_bytes(blob[offset : offset + 4], "big")
        offset += 4
        public = b""
        if count >= 1:
            public, offset = ssh_string(blob, offset)
    except ValueError:
        return {"encrypted": None, "parse_status": "truncated-openssh-body"}
    cipher_name = cipher.decode("ascii", errors="replace")[:40]
    return {
        "encrypted": cipher_name != "none",
        "cipher": cipher_name,
        "kdf": kdf.decode("ascii", errors="replace")[:40],
        "key_type": blob_key_type(public),
        "fingerprint_sha256": openssh_fingerprint(public),
        "key_count": count,
    }


def _ppk_info(text_value: str) -> dict[str, object]:
    header: dict[str, str] = {}
    public_lines: list[str] = []
    lines = text_value.splitlines()
    index = 0
    while index < len(lines) and index < 400:
        key, _, value = lines[index].partition(":")
        key = key.strip().lower()
        if key == "public-lines":
            count = decimal_number(value.strip()) or 0
            public_lines = [line.strip() for line in lines[index + 1 : index + 1 + min(count, 64)]]
            index += 1 + min(count, 64)
            continue
        if key == "private-lines":
            break  # the private part is never read
        if key.startswith("putty-user-key-file-") or key in {"encryption", "comment"}:
            header[key] = value.strip()
        index += 1
    version = next((name.rsplit("-", 1)[-1] for name in header if name.startswith("putty-user-key-file-")), "")
    blob = b64_blob("".join(public_lines))
    encryption = header.get("encryption", "")
    return {
        "key_role": "private",
        "key_format": f"putty-ppk-v{version}" if version else "putty-ppk",
        "key_type": header.get(f"putty-user-key-file-{version}", "") or blob_key_type(blob),
        "encrypted": encryption.lower() != "none" if encryption else None,
        "cipher": encryption,
        "key_comment": header.get("comment", "")[:200],
        "fingerprint_sha256": openssh_fingerprint(blob),
    }


def ssh_key_file_record(path: Path, provider: str, *, user: str, scope: str) -> ArtifactRecord | None:
    size = file_size(path)
    if size is None or size > MAX_KEY_FILE_BYTES:
        return None
    data = read_prefix(path, MAX_KEY_FILE_BYTES)
    info = classify_private_key(data)
    if info is None:
        line = data.decode("utf-8", errors="replace").strip().splitlines()[0] if data.strip() else ""
        if not line.startswith(SSH_KEY_TYPES):
            return None
        info = {"key_role": "public", "key_format": "openssh-public", **parse_public_key_line(line)}
    private = info.get("key_role") == "private"
    if private:
        pair = path.with_name(path.name + ".pub")
        if not info.get("fingerprint_sha256") and pair.is_file():
            pub_line = read_text(pair, MAX_KEY_FILE_BYTES).strip().splitlines()
            if pub_line:
                public = parse_public_key_line(pub_line[0])
                info["fingerprint_sha256"] = public.get("fingerprint_sha256", "")
                info["key_type"] = info.get("key_type") or public.get("key_type", "")
    host_key = path.name.lower().startswith("ssh_host_")
    role_label = ("서버 호스트 개인키" if host_key else "개인키") if private else ("서버 호스트 공개키" if host_key else "공개키")
    # Private key files: no content hash either (a hash of a key is a key oracle); presence and size only.
    details = base_details(path, source_format="ssh-key-file", recovery_method="inventory", hashes=not private)
    details.update(
        {
            "user": user,
            "scope": scope,
            "file_name": path.name,
            "file_size": size,
            **file_modified(path).fields("source_file_mtime"),
            **info,
            "key_role_label": role_label,
            "private_key_present": private,
            "secret_values_stored": False,
            "label": f"SSH 키 파일({role_label})",
            "evidence_note": "개인키는 존재·형식·암호화 여부와 공개키 지문만 기록합니다(본문·해시 저장 안 함)." if private else "공개키 지문(SHA256)으로 서버 authorized_keys와 대조할 수 있습니다.",
            "raw_preview": f"{path.name} {info.get('key_format', '')} {info.get('key_type', '')} {info.get('fingerprint_sha256', '')}".strip(),
            "risk_flags": ["ssh-private-key-unencrypted"] if private and info.get("encrypted") is False else [],
        }
    )
    return make_record(provider, "ssh-key-file", path, details)


def parse_ini_sections(text_value: str) -> list[tuple[str, int, dict[str, str]]]:
    sections: list[tuple[str, int, dict[str, str]]] = []
    current: dict[str, str] | None = None
    for number, raw in iter_lines(text_value):
        line = raw.strip()
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = {}
            sections.append((line[1:-1], number, current))
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    return sections


def parse_winscp_ini(path: Path, provider: str, *, user: str) -> Iterable[ArtifactRecord]:
    hashes = sha256_of(path)
    for section, number, values in parse_ini_sections(read_text(path)):
        lowered = section.lower()
        folded = {key.lower(): value for key, value in values.items()}
        if lowered.startswith("sessions\\"):
            host = winscp_text(folded.get("hostname", ""))
            user_name = winscp_text(folded.get("username", ""))
            if not host:
                continue
            port = folded.get("portnumber", "")
            saved = {key for key, value in folded.items() if key in SECRET_INI_KEYS and value}
            details = base_details(path, source_format="winscp-ini", hashes=False)
            details.update(
                {
                    "source_hashes": hashes,
                    "source_offset": number,
                    "source_offset_unit": "line",
                    "client": "winscp",
                    "client_label": "WinSCP(INI)",
                    "user": user,
                    "session_name": winscp_text(section.split("\\", 1)[1]),
                    "host_name": host,
                    "user_name": user_name,
                    "port": decimal_number(port),
                    "protocol": WINSCP_PROTOCOLS.get(folded.get("fsprotocol", ""), folded.get("fsprotocol", "")),
                    "public_key_file": winscp_text(folded.get("publickeyfile", "")),
                    "proxy_host": winscp_text(folded.get("proxyhost", "")),
                    "password_saved": bool(saved & {"password", "encryptedpassword"}),
                    "proxy_password_saved": "proxypassword" in saved,
                    "secret_values_stored": False,
                    "label": "저장된 접속 세션(WinSCP.ini)",
                    "risk_flags": ["ssh-password-saved"] if saved & {"password", "encryptedpassword"} else [],
                    "raw_preview": f"WinSCP {user_name}@{host}:{port}".strip(":"),
                }
            )
            yield make_record(provider, "ssh-client-session", path, details)
        elif lowered == "sshhostkeys":
            for stored_name, value in values.items():
                name = winscp_text(stored_name)
                match = re.match(r"^(?P<type>[^@]+)@(?P<port>\d+):(?P<host>.+)$", name)
                details = base_details(path, source_format="winscp-ini", hashes=False)
                details.update(
                    {
                        "source_hashes": hashes,
                        "source_offset": number,
                        "source_offset_unit": "line",
                        "client": "winscp",
                        "client_label": "WinSCP(INI)",
                        "user": user,
                        "host": match.group("host") if match else name,
                        "port": int(match.group("port")) if match else None,
                        "key_type": match.group("type") if match else "",
                        # WHY: evidence value: the INI holds key numbers as text, so no digest of the key blob is known here.
                        "key_text_sha256": hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest() if value else "",
                        "fingerprint_sha256": "",
                        "label": "SSH 호스트 키(WinSCP.ini)",
                        "raw_preview": f"WinSCP {name}",
                    }
                )
                yield make_record(provider, "ssh-known-host", path, details)

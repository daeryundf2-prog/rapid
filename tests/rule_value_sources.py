"""Producer domains for fields compared by the triage rules.

Each closed domain points at row construction, a helper that supplies the
field, or a lookup used there. A new compared field needs a producer here.
The default domains cover the producers compared by the shipped rules.
Register a type-specific domain when another row type uses a different
vocabulary for the same field. The rule catalog never supplies these domains.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from collections.abc import Callable, Iterator

from rapidtriage.artifacts import cloud_sync, linux, p2p
from rapidtriage.artifacts.windows import (
    browser,
    eventlog,
    filesystem,
    messenger,
    os_account,
    registry_depth,
    remote_access,
    system,
    system_extras,
    web_upload,
)
from rapidtriage.artifacts.windows.registry import software_hive
from rapidtriage.artifacts.windows.system_extras import startup
from rapidtriage.core.models import ArtifactRecord
from tests.rule_value_reads import Comparison

Domains = dict[str | tuple[str, str], set[str]]

# These fields preserve evidence text. Adding a dynamic field requires a
# producer that copies an input rather than a guess about possible spellings.
DYNAMIC_FIELDS = frozenset(
    {
        "host_name",  # system.collect_hosts_file splits the input hosts line.
        "actual_extension",  # filesystem.collect_signature_mismatch_artifacts uses path.suffix.
        "direction",
        "deleted_state",  # mobile.normalize copies the source table columns.
        "channel",
        "event_id",
        "Channel",
        "eventId",
        "EventID",
        "ProviderName",
        "provider_name",
        "provider",  # Imported event metadata and raw EventData names (eventlog.details_from_mapping).
        "TargetServerName",
        "TargetSid",
        "SubjectUserSid",  # Named fields of the input EventData.
        "TargetUserOrGroupType",  # Cloud audit rows retain the input object in details.raw.
        "responseElements.ConsoleLogin",  # WHY: format of AWS CloudTrail, kept verbatim in details.raw.
        "name",
        "value_name",  # Registry key/value names come from the hive.
        "user_id",  # system.collect_task_scheduler retains XML UserId verbatim.
        "zone_id",
        "app_zone_id",  # filesystem.parse_zone_identifier reads the stream's INI values.
    }
)


# These fields are free text only on the named type. In particular, an input
# torrent label cannot vouch for the category of a web-upload candidate.
DYNAMIC_BY_TYPE = frozenset(
    {
        ("p2p-transfer", "category"),  # p2p._transfer_fields reads qBt-category / label.
        ("memory-network", "state"),  # memory.normalize_row copies the external network state.
    }
)


# These raw integer columns retain values outside their companion label tables.
BROWSER_INTEGERS = {
    ("browser-extension", "location"),
    ("browser-extension", "state"),
    ("browser-download", "state"),
    ("browser-visit", "transition"),
}


def can_emit(item: Comparison, known: Domains) -> bool:
    """A fallback reader can return any one field of any selected row type."""
    if item.value == "" and item.empty_text:
        return True
    for key in item.keys:
        for kind in item.types or ("",):
            if key in DYNAMIC_FIELDS or (kind, key) in DYNAMIC_BY_TYPE:
                if item.normalize(item.value) == item.value:
                    return True
            elif (kind, key) in BROWSER_INTEGERS:
                number = browser.browser_int(item.value)
                if number is not None and str(number) == item.value:
                    return True
            elif any(item.normalize(v) == item.value for v in known.get((kind, key), known.get(key, ()))):
                return True
    return False


def _nodes(producer: Callable) -> Iterator[ast.AST]:
    return ast.walk(ast.parse(textwrap.dedent(inspect.getsource(producer))))


def _choices(node: ast.AST | None) -> Iterator[ast.AST]:
    """Enumerate conditional result arms, without counting the predicates."""
    if isinstance(node, ast.IfExp):
        yield from _choices(node.body)
        yield from _choices(node.orelse)
    elif node is not None:
        yield node


def _strings(nodes: Iterator[ast.AST]) -> set[str]:
    return {node.value for node in nodes if isinstance(node, ast.Constant) and isinstance(node.value, str)}


def literal_field_values(producer: Callable, key: str) -> set[str]:
    """Read only literals written to this field in a producer's row dictionaries."""
    return _strings(
        result
        for node in _nodes(producer)
        if isinstance(node, ast.Dict)
        for field, value in zip(node.keys, node.values)
        if isinstance(field, ast.Constant) and field.value == key
        for result in _choices(value)
    )


def _field_strings(producer: Callable, key: str) -> set[str]:
    """``key`` 에 쓰이는 문자열. 딕셔너리 항목이든 키워드 인자든 본다.

    ``literal_field_values`` 와 다른 점은 **담는 그릇 안까지 들어간다**는 것이다.
    표시는 보통 조건 뒤의 튜플·리스트로 들어간다.

        risk_flags=("ssh-password-saved",) if fields["password_saved"] else ()
        "risk_flags": ["ssh-password-saved"] if saved else []

    리터럴만 읽으면 그 둘은 빈손으로 끝나고, 멀쩡한 규칙이 "수집기가 내지 않는 값과
    비교한다"고 잘못 지목된다.
    """
    found: set[str] = set()
    for node in _nodes(producer):
        if isinstance(node, ast.Dict):
            values = [
                value
                for field, value in zip(node.keys, node.values)
                if isinstance(field, ast.Constant) and field.value == key
            ]
        elif isinstance(node, ast.Call):
            values = [keyword.value for keyword in node.keywords if keyword.arg == key]
        else:
            continue
        for value in values:
            for arm in _choices(value):
                found |= _strings(ast.walk(arm))
    return found


def _returns(producer: Callable) -> set[str]:
    return _strings(
        result for node in _nodes(producer) if isinstance(node, ast.Return) for result in _choices(node.value)
    )


def _startup_kinds() -> set[str]:
    producer = startup._startup_folder_rows
    kinds = literal_field_values(producer, "item_kind")
    # Non-shortcuts assign (kind, label) before writing item_kind=kind.
    for node in _nodes(producer):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Tuple):
            first = node.targets[0].elts[0]
            if isinstance(first, ast.Name) and first.id == "kind":
                kinds.update(_strings(arm.elts[0] for arm in _choices(node.value) if isinstance(arm, ast.Tuple)))
    return kinds


def _upload_domains() -> dict[str, set[str]]:
    # A producer-side YAML spec feeds the row builder. Verify the actual field
    # projections so a pattern ID cannot accidentally become a category.
    source = ArtifactRecord(
        "probe",
        "browser-history",
        "fixture",
        True,
        {"url": "https://example.invalid/upload"},
    )
    domains: dict[str, set[str]] = {
        "category": set(),
        "match_pattern_id": set(),
        "strength": set(),
    }
    for pattern in web_upload.load_upload_patterns():
        strengths = {pattern.strength}
        if not pattern.post_only:
            # match_upload_url promotes a POST/PUT by one step up to the limit.
            index = web_upload.STRENGTHS.index(pattern.strength)
            strengths.update(web_upload.STRENGTHS[index + 1 : index + 2])
        for strength in strengths:
            row = web_upload.build_upload_candidate(source, pattern, strength, "POST")
            for key, values in domains.items():
                values.add(str(row.details[key]))
    return domains


def _signature_domains() -> dict[str, set[str]]:
    # ADS detection and the signature-mismatch collector use two magic tables.
    # sniff_content_kind also returns heuristic kinds for unmatched prefixes.
    sniff = filesystem.sniff_content_kind
    ads_kinds = {str(entry["kind"]) for entry in filesystem.FILE_SIGNATURES}
    kinds = {kind for kind, _, _ in filesystem.CONTENT_MAGIC_RULES} | ads_kinds | literal_field_values(sniff, "kind")
    kinds.update(
        _strings(
            arm
            for node in _nodes(sniff)
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "kind" for target in node.targets)
            for arm in _choices(node.value)
        )
    )
    # collect_signature_mismatch_artifacts skips an empty prefix before sniffing it.
    kinds.discard(str(sniff(b"")["kind"]))
    families = _returns(filesystem.ads_stream_family)
    families.update(filesystem.ads_stream_family("stream", {"kind": kind}, {}) for kind in ads_kinds)
    return {
        "detected_signature_kind": kinds,
        "detected_content_basis": literal_field_values(sniff, "basis"),
        "stream_family": families,
        "mismatch_class": set(filesystem.signature_mismatch.SIGNATURE_MISMATCH_CLASS_LABELS_KO),
    }


def _cloud_keywords(key: str) -> set[str]:
    # CloudSyncCollector.record is shared by the parsed and carved row builders.
    builders = (cloud_sync.collector, cloud_sync.onedrive, cloud_sync.dropbox, cloud_sync.google_drive)
    return _strings(
        arm
        for builder in builders
        for node in _nodes(builder)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"record", "account_row"}
        for keyword in node.keywords
        if keyword.arg == key
        for arm in _choices(keyword.value)
    )


def collector_values() -> Domains:
    privilege_flags = set(os_account.privilege_risk_flags({"privilege": next(iter(os_account.HIGH_RISK_PRIVILEGES))}))
    profile = dict.fromkeys(
        (
            "session_candidates",
            "remote_id_candidates",
            "file_transfer_indicators",
            "ip_candidates",
        ),
        True,
    )
    remote_flags = {
        flag
        for product in system.REMOTE_CONTROL_PRODUCTS
        for flag in system.remote_control_risk_flags(product, profile)
    }
    remote_flags.update(
        _strings(
            node.args[0]
            for node in _nodes(remote_access.collect_third_party_remote_control_artifacts)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "risk_flags"
            and node.args
        )
    )

    # PuTTY(레지스트리)와 WinSCP(ini)가 각자 같은 표시를 단다. 손으로 적지 않고 양쪽
    # 소스에서 읽는다 — 한쪽만 적으면 다른 쪽이 늘어났을 때 목록이 조용히 낡는다.
    ssh_session_flags = _field_strings(registry_depth.ssh_client_rows, "risk_flags") | _field_strings(
        system_extras.parse_winscp_ini, "risk_flags"
    )

    # _client_of classifies paths; the eMule collector supplies the client
    # positionally when building its part.met transfer record.
    clients = _returns(p2p._client_of)
    clients.update(
        _strings(
            node.args[2]
            for node in _nodes(p2p.part_met_rows)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_record"
        )
    )
    confidence = inspect.signature(cloud_sync.CloudSyncCollector.record).parameters["confidence"].default
    # WMI 영속화 행의 marker_class 는 이 짝 목록의 왼쪽 이름이 그대로 들어간다
    # (system.py 의 candidate 조립). 규칙은 casefold 해서 비교하므로 normalize 가
    # 대소문자를 맞춘다.
    wmi_markers = {name for name, _ in system.WMI_PERSISTENCE_CLASS_MARKERS}

    # 리눅스·로그온 세션 표시는 전부 함수가 만든다. 함수를 직접 불러 받는다 —
    # 목록을 베껴 적으면 수집기가 늘어난 날 이 파일만 옛날 것이 된다.
    logon_flags = set(
        eventlog.logon_session_risk_flags("10", "198.51.100.9", ["4624", "4634", "4672", "4778"])
    ) | set(eventlog.logon_session_risk_flags("3", "", ["4624"]))
    linux_user_flags = set(linux.linux_user_risk_flags(uid="0", shell="/bin/bash")) | set(
        linux.linux_user_risk_flags(uid="1000", shell="/usr/sbin/nologin")
    )
    linux_command_flags = set(linux.command_risk_flags("curl http://x | sh /tmp/a"))
    linux_auth_flags = {
        flag
        for program, message in (
            ("sshd", "Accepted password for a from 192.0.2.1 port 22 ssh2"),
            ("sshd", "Failed password for a from 192.0.2.1 port 22 ssh2"),
            ("sudo", "a : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/tmp/a"),
            ("sudo", "a : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/tmp/a"),
            ("useradd", "new user: name=a, UID=1001, GID=1001, home=/home/a, shell=/bin/sh"),
            ("cron", "(a) CMD (/tmp/a)"),
        )
        for flag in linux.auth_log_risk_flags(linux.auth_event(program, message))
    }
    # 기본 계정 이름은 규칙이 직접 적는다(root 를 뺀다). 수집기는 passwd 를 그대로 읽으므로
    # 이름의 목록이 없다 — 리눅스가 정한 이름이다.
    linux_account_names = {"root"}

    parse_errors = literal_field_values(system_extras.collect_walk_dispatched, "parse_status")
    wallet_status = parse_errors | literal_field_values(system_extras.electrum_wallet_record, "parse_status")
    ssh_status = (
        parse_errors
        | literal_field_values(system_extras.parse_public_key_line, "parse_status")
        | literal_field_values(system_extras._openssh_private_public_half, "parse_status")
    )
    hosts_flags = set(system.hosts_risk_flags("127.0.0.1", ["localhost"])) | set(
        system.hosts_risk_flags("192.0.2.10", [])
    )
    return {
        **_upload_domains(),
        **_signature_domains(),
        "parser": literal_field_values(filesystem.build_filesystem_record, "parser"),
        "redirect_kind": _returns(system.hosts_redirect_kind),
        "state_source": literal_field_values(registry_depth.install_state_rows, "state_source"),
        "mount_kind": literal_field_values(software_hive.volume_label_records, "mount_kind"),
        "scope": literal_field_values(registry_depth.startup_approved_rows, "scope"),
        ("vm-config", "parse_status"): parse_errors,
        ("crypto-wallet-presence", "parse_status"): wallet_status,
        ("ssh-key-file", "parse_status"): ssh_status,
        "parse_status": wallet_status | ssh_status,
        "contact_role": literal_field_values(messenger.sqlite_stores._generic_tables, "contact_role"),
        "client": clients,
        "state": literal_field_values(p2p._transfer_fields, "state") | literal_field_values(p2p.part_met_rows, "state"),
        "item_kind": _startup_kinds(),
        "parser_confidence": {confidence} | _cloud_keywords("confidence"),
        "recovery_method": _cloud_keywords("recovery_method"),
        ("hosts-entry", "risk_flags"): hosts_flags,
        ("windows-privilege-assignment", "risk_flags"): privilege_flags,
        ("third-party-remote-control-artifact", "risk_flags"): remote_flags,
        ("ssh-client-session", "risk_flags"): ssh_session_flags,
        "risk_flags": privilege_flags
        | remote_flags
        | hosts_flags
        | ssh_session_flags
        | logon_flags
        | linux_user_flags
        | linux_command_flags
        | linux_auth_flags,
        ("linux-user-profile", "user"): linux_account_names,
        ("wmi-persistence-candidate", "marker_class"): wmi_markers,
        ("wmi-persistence-candidate", "entry_name"): wmi_markers,
        "channel_family": {family for _, family in eventlog.CHANNEL_FAMILY_HINTS} | _returns(eventlog.channel_family),
        "evtx_record_state": {
            eventlog.EVTX_RECORD_STATE_LIVE,
            eventlog.EVTX_RECORD_STATE_SLACK,
            eventlog.EVTX_RECORD_STATE_INACTIVE,
            eventlog.EVTX_RECORD_STATE_UNCHUNKED,
            eventlog.EVTX_RECORD_STATE_UNKNOWN,
        },
        "location_name": set(browser.CHROMIUM_EXTENSION_LOCATIONS.values()),
        "location": {str(code) for code in browser.CHROMIUM_EXTENSION_LOCATIONS},
        "transition_core": {str(browser.chromium_transition_profile(code)["transition_core"]) for code in range(256)}
        | set(browser.FIREFOX_VISIT_TYPES.values()),
        "transition": {str(code) for code in browser.CHROMIUM_TRANSITION_CORE},
    }

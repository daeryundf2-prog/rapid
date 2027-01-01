"""PC 정보: every value with the records that say so, records that differ side by side, and what is not known said as such."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.pc_info import pc_info, read_pc_info
from rapidtriage.core.report_evidence import evidence_facts
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "rapidtriage-test-token"
CONFIG = "C:\\ev\\Windows\\System32\\config"
SID = "S-1-5-21-1-2-3"


def _row(artifact_type: str, path: str, **details: object) -> dict[str, object]:
    return {"artifact_type": artifact_type, "path": path, "details": details}


def _account(rid: int, name: str, hive: str = f"{CONFIG}\\SAM", **details: object) -> dict[str, object]:
    return _row("windows-sam-account", hive, sid=f"{SID}-{rid}", rid=rid, user_name=name, **details)


REGISTRY = [
    _row("registry-key-tree-node", f"{CONFIG}\\SYSTEM", note='"artifact_type":"windows-computer-name"'),
    _row("windows-computer-name", f"{CONFIG}\\SYSTEM", computer_name="KIM-PC", tcpip_hostname="kim-pc", key_path="HKLM\\SYSTEM\\X"),
    _row("windows-os-version", f"{CONFIG}\\SOFTWARE", os_name="Windows 11 Pro", display_version="23H2", current_build="22631", install_date="2024-03-02T01:00:00+00:00"),
    _row("windows-control-set", f"{CONFIG}\\SYSTEM", last_shutdown_at="2024-05-01T00:00:00+00:00"),
    _row("windows-control-set", f"{CONFIG}\\RegBack\\SYSTEM", last_shutdown_at="2024-04-01T00:00:00+00:00"),
    _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid="S-1-5-18", profile_image_path="C:\\Windows\\system32\\config\\systemprofile"),
    _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid=f"{SID}-1001", profile_image_path="C:\\Users\\kim"),
    _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid="S-1-5-21-9-9-9-500", profile_image_path="C:\\Users\\domainuser"),
]
ACCOUNTS = [
    _account(1001, "old", f"{CONFIG}\\RegBack\\SAM", last_logon_at="2024-01-01T00:00:00+00:00", logon_count=1),
    _account(1001, "kim", last_logon_at="2024-04-30T00:00:00+00:00", logon_count=7, admin_member=True, acb_flag_names=["ACB_NORMAL"]),
    _account(501, "Guest", acb_flag_names=["ACB_DISABLED"]),
    _row("windows-user-profile", "C:\\ev\\Users\\kim", user_name="kim"),
    _row("windows-user-profile", "C:\\ev\\Users\\left", user_name="left"),
]


def _found(*rows: dict[str, object]) -> list[dict]:
    return pc_info(("windows-registry", index, row) for index, row in enumerate(rows)).windows  # type: ignore[return-value]


def _users(*rows: dict[str, object]) -> dict[str, dict]:
    [windows] = _found(*rows)
    return {(user["names"] or user["folders"])[0]["text"]: user for user in windows["users"]}


def _values(windows: dict, name: str) -> list[tuple[str, bool]]:
    fact = next(fact for fact in windows["facts"] if fact["id"] == name)
    return [(value["text"], value["backup_only"]) for value in fact["values"]]


def test_values_name_their_records_and_an_older_copy_is_told_apart() -> None:
    [windows] = _found(*REGISTRY, *ACCOUNTS)

    assert _values(windows, "computer_name") == [("KIM-PC", False)]
    assert _values(windows, "os") == [("Windows 11 Pro 23H2 (빌드 22631)", False)]
    assert _values(windows, "last_shutdown") == [("2024-05-01T00:00:00+00:00", False), ("2024-04-01T00:00:00+00:00", True)]
    assert _values(windows, "domain") == []
    facts = {fact["id"]: fact for fact in windows["facts"]}
    [source] = facts["computer_name"]["values"][0]["sources"]
    assert (source["kind"], source["index"], source["key_path"]) == ("windows-registry", 1, "HKLM\\SYSTEM\\X")
    assert "큰 업데이트" in facts["install_date"]["note"]


def test_users_join_account_profile_and_folder() -> None:
    users = _users(*REGISTRY, *ACCOUNTS)

    kim = users["kim"]
    assert [value["text"] for value in kim["names"]] == ["kim", "old"]
    assert (kim["last_logon_at"], kim["logon_count"], kim["admin"], kim["disabled"]) == ("2024-04-30T00:00:00+00:00", 7, True, False)
    assert len(kim["folders"][0]["sources"]) == 2
    assert (users["Guest"]["builtin"], users["Guest"]["disabled"]) == (True, True)
    assert "도메인 계정" in users["C:\\Users\\domainuser"]["note"]
    assert users["left"]["note"] == "사용자 폴더만 있음"
    assert len(users) == 4


def test_two_records_that_differ_are_both_shown() -> None:
    [windows] = _found(REGISTRY[1], _row("windows-computer-name", f"{CONFIG}\\SYSTEM", computer_name="LEE-PC"))
    assert _values(windows, "computer_name") == [("KIM-PC", False), ("LEE-PC", False)]


def test_two_windows_are_not_mixed() -> None:
    other = _row("windows-computer-name", "D:\\old\\Windows\\System32\\config\\SYSTEM", computer_name="OLD-PC")
    found = _found(*REGISTRY, other)
    assert [(windows["root"], _values(windows, "computer_name")[0][0]) for windows in found] == [("C:\\ev", "KIM-PC"), ("D:\\old", "OLD-PC")]


def test_the_running_windows_comes_before_an_earlier_one() -> None:
    old = "C:\\ev\\Windows.old\\Windows\\System32\\config\\"
    earlier = [
        _row("windows-computer-name", f"{old}SYSTEM", computer_name="OLD", tcpip_domain="corp.local"),
        _row("windows-os-version", f"{old}SOFTWARE", os_name="Windows 7", registered_owner="x", install_date="2012-01-01T00:00:00+00:00"),
    ]
    assert [windows["root"] for windows in _found(*earlier, REGISTRY[1])] == ["C:\\ev", "C:\\ev\\Windows.old"]


def test_a_profile_set_aside_belongs_to_its_user() -> None:
    profiles = [_row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid=f"{SID}-1001{end}", profile_image_path=f"C:\\Users\\{folder}") for end, folder in ((".bak", "kim"), ("", "TEMP"))]
    users = _users(*profiles, ACCOUNTS[1])
    assert [value["text"] for value in users["kim"]["folders"]] == ["C:\\Users\\kim", "C:\\Users\\TEMP"]
    assert len(users) == 1


def test_a_folder_called_like_an_account_is_said_to_match_by_name_only() -> None:
    users = _users(ACCOUNTS[1], ACCOUNTS[3])
    assert [(value["text"], value["by_name"]) for value in users["kim"]["folders"]] == [("kim", True)]


@pytest.mark.parametrize(
    ("sid", "accounts", "note"),
    [
        (f"{SID}-1009", True, "지운 계정"),
        ("S-1-5-21-9-9-9-1009", True, "도메인 계정"),
        ("S-1-12-1-5-6-7-8", True, "Entra ID"),
        ("S-1-5-82-1-2-3-4-5", True, "서비스 계정"),
        (f"{SID}-1009", False, "알 수 없음"),
    ],
)
def test_a_user_without_an_account_record_is_told_by_its_sid(sid: str, accounts: bool, note: str) -> None:
    profile = _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid=sid, profile_image_path="C:\\Users\\someone")
    users = _users(profile, *(ACCOUNTS[1:2] if accounts else ()))
    assert note in users["C:\\Users\\someone"]["note"]


def test_an_account_is_not_called_deleted_when_the_list_was_not_read(tmp_path: Path) -> None:
    profile = _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid=f"{SID}-1009", profile_image_path="C:\\Users\\new")
    users = _users(profile, ACCOUNTS[0])
    assert "알 수 없음" in users["C:\\Users\\new"]["note"]
    assert users["old"]["note"] == "백업본에서 읽은 계정 기록"

    info = read_pc_info({"windows-registry": _write(tmp_path, "windows-registry", [profile]), "windows-os-account": _write(tmp_path, "windows-os-account", ACCOUNTS[1:2], record_count=5)})
    notes = [user["note"] for user in info.windows[0]["users"] if user["note"]]  # type: ignore[attr-defined]
    assert notes == ["계정 목록(SAM)을 읽지 못해 어떤 계정인지 알 수 없음"]


def test_a_sign_on_before_the_installation_is_said_to_be_one() -> None:
    users = _users(REGISTRY[2], _account(500, "Administrator", last_logon_at="2021-01-01T00:00:00+00:00"))
    assert "설치일보다 앞선" in users["Administrator"]["note"]


def test_a_folder_beside_the_users_own_one_is_not_given_to_the_user() -> None:
    profile = _row("windows-profile-list-entry", f"{CONFIG}\\SOFTWARE", sid=f"{SID}-1001", profile_image_path="C:\\Users\\kim.PC")
    [windows] = _found(profile, ACCOUNTS[1], ACCOUNTS[3])
    assert [(user["account"], [value["text"] for value in user["folders"]]) for user in windows["users"]] == [(True, ["C:\\Users\\kim.PC"]), (False, ["kim"])]


def test_a_short_network_name_does_not_differ_from_the_whole_name() -> None:
    [windows] = _found(_row("windows-computer-name", f"{CONFIG}\\SYSTEM", computer_name="LONGCOMPUTERNAM", tcpip_hostname="LongComputerName-24"))
    assert _values(windows, "computer_name") == [("LongComputerName-24", False)]
    [korean] = _found(_row("windows-computer-name", f"{CONFIG}\\SYSTEM", computer_name="김철수의노트북", tcpip_hostname="김철수의노트북컴퓨터"))
    assert _values(korean, "computer_name") == [("김철수의노트북컴퓨터", False)]


def test_one_drive_collected_in_two_ways_is_one_windows() -> None:
    uploads = "D:\\c\\uploads\\"
    found = _found(
        _row("windows-computer-name", f"{uploads}ntfs\\%5C%5C.%5CC%3A\\Windows\\System32\\config\\SYSTEM", computer_name="KIM-PC"),
        _row("windows-user-profile", f"{uploads}auto\\C%3A\\Users\\kim", user_name="kim"),
    )
    assert len(found) == 1


def test_names_in_files_outside_a_windows_folder_are_kept_apart() -> None:
    log = _row("eventlog-event", "C:\\ev\\backup\\Security.evtx", computer="OTHER")
    exported = _row("windows-os-account-summary", "C:\\ev\\x.reg", computer_names=["REG-PC"])
    zone = _row("windows-timezone", "C:\\ev\\x.reg", time_zone_label_ko="한국 표준시", utc_offset="+09:00")
    info = pc_info([("eventlog", 4, log), ("windows-os-account", 0, exported), ("windows-registry", 2, zone)], ["windows-os-account"])
    assert info.windows == []
    assert [(fact["id"], fact["values"][0]["text"]) for fact in info.elsewhere] == [("log_name", "OTHER"), ("reg_name", "REG-PC"), ("reg_zone", "한국 표준시 (기록 당시 UTC+09:00)")]  # type: ignore[index]
    assert info.silent == ["windows-os-account"]


def _write(folder: Path, kind: str, rows: list[dict[str, object]], **head: object) -> str:
    path = folder / f"rapidtriage-artifacts-{kind}.json"
    records = path.with_suffix(".jsonl")
    records.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows), encoding="utf-8")
    path.write_text(json.dumps({"command": "artifacts", "kind": kind, "artifacts": [], "records_path": records.name, "record_count": len(rows), **head}), encoding="utf-8")
    return str(path)


LOG = "C:\\ev\\Windows\\System32\\winevt\\Logs\\System.evtx"


def test_the_names_in_the_event_logs_are_counted(tmp_path: Path) -> None:
    rows = [_row("eventlog-event", LOG, computer=name) for name in ("OLD-NAME", "KIM-PC", "KIM-PC")]
    info = read_pc_info({"eventlog": _write(tmp_path, "eventlog", rows), "windows-registry": _write(tmp_path, "windows-registry", REGISTRY)})

    assert (info.unread, info.silent) == ({}, [])
    [fact] = [fact for fact in info.windows[0]["facts"] if fact["id"] == "log_name"]  # type: ignore[attr-defined, index]
    assert [(value["text"], value["count"], value["sources"][0]["index"]) for value in fact["values"]] == [("KIM-PC", 2, 1), ("OLD-NAME", 1, 0)]


def test_rows_that_are_missing_are_not_taken_for_absent(tmp_path: Path) -> None:
    info = read_pc_info({"windows-registry": _write(tmp_path, "windows-registry", REGISTRY[:3], record_count=9)})
    assert set(info.unread) == {"windows-registry"}
    assert _values(info.windows[0], "computer_name") == [("KIM-PC", False)]  # type: ignore[arg-type]


def test_a_broken_row_does_not_hide_the_others(tmp_path: Path) -> None:
    outputs = {
        "eventlog": _write(tmp_path, "eventlog", [_row("eventlog-event", LOG, computer="KIM-PC")]),
        "windows-registry": _write(tmp_path, "windows-registry", REGISTRY[:2]),
    }
    for path in outputs.values():
        with open(Path(path).with_suffix(".jsonl"), "a", encoding="utf-8") as rows:
            rows.write(json.dumps(_row("eventlog-event", LOG, computer="KIM-PC"), separators=(",", ":"))[:-2] + '\n{"artifact_type":"windows-os-version","path"\n')
            rows.write(json.dumps(REGISTRY[2], separators=(",", ":")) + "\n")
    info = read_pc_info(outputs)
    assert set(info.unread) == {"eventlog", "windows-registry"}
    [windows] = info.windows
    assert _values(windows, "log_name") == [("KIM-PC", False)]
    assert next(fact for fact in windows["facts"] if fact["id"] == "log_name")["values"][0]["count"] == 1  # type: ignore[attr-defined, index]
    assert _values(windows, "os") == [("Windows 11 Pro 23H2 (빌드 22631)", False)]


def test_evidence_that_is_no_windows_pc_gives_nothing_and_lacks_nothing(tmp_path: Path) -> None:
    info = read_pc_info({"windows-registry": _write(tmp_path, "windows-registry", [])})
    assert (info.windows, info.silent, info.unread) == ([], [], {})
    mac = read_pc_info({"windows-os-account": _write(tmp_path, "windows-os-account", [_row("windows-user-profile", "/ev/Users/kim", user_name="kim")])})
    assert (mac.silent, mac.unread) == ([], {})


def test_an_output_that_is_no_object_is_unread(tmp_path: Path) -> None:
    path = tmp_path / "rapidtriage-artifacts-windows-registry.json"
    path.write_text("[]", encoding="utf-8")
    assert set(read_pc_info({"windows-registry": str(path)}).unread) == {"windows-registry"}


def _summary(output: Path, outputs: dict[str, str]) -> dict[str, object]:
    root = output.parent / "evidence"
    root.mkdir(exist_ok=True)
    return {
        "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(root), "output_dir": str(output),
        "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)}, "outputs": outputs,
    }


@pytest.fixture
def run(tmp_path: Path) -> Iterator[tuple[TestClient, str, Path]]:
    output = tmp_path / "run"
    output.mkdir()
    path = output / "rapidtriage-run-summary.json"
    outputs = {"summary": str(path), "artifacts_windows-registry": _write(output, "windows-registry", REGISTRY), "artifacts_windows-os-account": _write(output, "windows-os-account", ACCOUNTS)}
    path.write_text(json.dumps(_summary(output, outputs)), encoding="utf-8")
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        yield client, store.import_completed_run(output).run_id, output
    store._executor.shutdown()


def test_the_card_says_what_was_not_collected_or_read(run: tuple[TestClient, str, Path]) -> None:
    client, run_id, output = run
    answer = client.get(f"/api/runs/{run_id}/pc-info")
    assert answer.status_code == 200, answer.text
    assert (answer.json()["not_collected"], answer.json()["unreadable_outputs"]) == (["eventlog"], [])
    assert _values(answer.json()["windows"][0], "computer_name") == [("KIM-PC", False)]

    (output / "rapidtriage-artifacts-windows-os-account.json").unlink()
    again = client.get(f"/api/runs/{run_id}/pc-info").json()
    assert [item["kind"] for item in again["unreadable_outputs"]] == ["windows-os-account"]


def test_the_report_gives_the_install_date_and_the_users(tmp_path: Path) -> None:
    output = tmp_path / "run"
    output.mkdir()
    outputs = {"artifacts_windows-registry": _write(output, "windows-registry", REGISTRY), "artifacts_windows-os-account": _write(output, "windows-os-account", ACCOUNTS)}
    facts = dict(evidence_facts(_summary(output, outputs), None))

    assert "2024-03-02" in facts["Windows 설치일"]
    assert "큰 업데이트" in facts["Windows 설치일"]
    assert "kim (마지막 로그온 2024-04-30" in facts["사용자 계정"]
    assert "Guest" not in facts["사용자 계정"]
    assert "설치일과 사용자의 한계" not in facts


def test_the_report_names_accounts_that_were_used_and_records_that_are_lacking(tmp_path: Path) -> None:
    output = tmp_path / "run"
    output.mkdir()
    accounts = [_account(500, "Administrator", last_logon_at="2024-04-30T00:00:00+00:00"), _account(1005, "gone", f"{CONFIG}\\RegBack\\SAM")]
    facts = dict(evidence_facts(_summary(output, {"artifacts_windows-os-account": _write(output, "windows-os-account", accounts)}), None))
    assert "Administrator" in facts["사용자 계정"]
    assert "gone (백업본에만 있는 계정)" in facts["사용자 계정"]
    assert facts["설치일과 사용자의 한계"] == "레지스트리: 이 처리에서 모으지 않음"

    older = _write(output, "windows-registry", [_row("registry-key", f"{CONFIG}\\SYSTEM")])
    facts = dict(evidence_facts(_summary(output, {"artifacts_windows-registry": older}), None))
    assert "예전 버전" in facts["설치일과 사용자의 한계"]

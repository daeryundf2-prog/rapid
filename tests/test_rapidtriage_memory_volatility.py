from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.memory import is_memory_dump_candidate
from rapidtriage.artifacts.memory.dump_record import collect_memory_dump_indicators
from rapidtriage.artifacts.memory.volatility import (
    collect_volatility_output,
    infer_plugin,
    is_local_address,
)
from rapidtriage.cli import build_parser, main


class RapidTriageMemoryVolatilityTests(unittest.TestCase):
    def test_parser_exposes_memory_volatility_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        help_text = commands["artifacts"].format_help()

        self.assertIn("memory-volatility", help_text)

    def test_memory_volatility_collects_process_network_and_malfind_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_volatility_fixtures(root)
            output = root / "memory-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "memory-volatility", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "memory-volatility")
            self.assertEqual(payload["provider"]["name"], "memory-volatility-artifacts")
            self.assertEqual(payload["summary"]["artifact_count"], 3)
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            self.assertEqual(artifact_types, {"memory-process", "memory-network", "memory-malfind"})

            process = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "memory-process")
            self.assertEqual(process["details"]["process_name"], "powershell.exe")
            self.assertEqual(process["details"]["process_key"], "4242:powershell.exe")
            self.assertEqual(process["details"]["parent_process_key"], "888")
            self.assertIn("encoded-command", process["details"]["command_line_indicators"])
            self.assertIn("suspicious-command-line", process["details"]["risk_flags"])
            self.assertIn("sha256", process["details"]["source_hashes"])

            network = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "memory-network")
            self.assertIn("external-network-connection", network["details"]["risk_flags"])
            self.assertEqual(network["details"]["foreign_address"], "203.0.113.10:443")

            malfind = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "memory-malfind")
            self.assertIn("malfind-row", malfind["details"]["risk_flags"])
            self.assertIn("writable-executable-memory", malfind["details"]["risk_flags"])

    def test_netscan_ipv6_loopback_and_unspecified_addresses_are_local(self) -> None:
        for value in ("::", "::1", "[::1]:443", "[::]:0", "127.0.0.1:443", "*:*", "localhost:80"):
            self.assertTrue(is_local_address(value), value)
        for value in ("203.0.113.10:443", "2001:db8::10", "[2001:db8::10]:443"):
            self.assertFalse(is_local_address(value), value)

    def test_memory_dump_scan_finds_bitlocker_and_network_pivots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            key = "000000-000011-000022-000033-000044-000055-000066-000077"
            (root / "incident.raw").write_bytes(
                b"RAM\x00"
                + key.encode("ascii")
                + b"\x00powershell.exe -ExecutionPolicy Bypass -enc SQBFAFgA\x00https://c2.example.test/task\x00198.51.100.44"
            )
            (root / "Cache0000.bin").write_bytes(b"BM not a memory dump")
            output = root / "memory-dump-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "memory-volatility", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["artifact_count"], 1)
            artifact = payload["artifacts"][0]
            self.assertEqual(artifact["artifact_type"], "memory-dump-indicators")
            details = artifact["details"]
            self.assertIn("bitlocker-recovery-key-validated", details["risk_flags"])
            self.assertIn("process-string-candidate", details["risk_flags"])
            self.assertIn("suspicious-memory-string", details["risk_flags"])
            self.assertIn("network-indicator", details["risk_flags"])
            pivots = details["indicator_pivots"]
            self.assertTrue(any(pivot["type"] == "bitlocker-recovery-key" for pivot in pivots))
            self.assertTrue(any(pivot["type"] == "process-candidate" for pivot in pivots))
            self.assertTrue(any(pivot.get("value") == "https://c2.example.test/task" for pivot in pivots))
            self.assertTrue(any(pivot.get("value") == "198.51.100.44" for pivot in pivots))
            key_pivot = next(pivot for pivot in pivots if pivot["type"] == "bitlocker-recovery-key")
            self.assertEqual(key_pivot["value_redacted"], "000000-***-000077")
            self.assertEqual(key_pivot["validation"]["status"], "valid")
            process_pivot = next(pivot for pivot in pivots if pivot["type"] == "process-candidate")
            self.assertEqual(process_pivot["value"]["process_name"], "powershell.exe")
            self.assertIn("encoded-command", process_pivot["value"]["command_line_indicators"])
            self.assertNotIn(key, json.dumps(payload))

    def test_disk_memory_files_and_crash_dumps_are_scanned_as_visible_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "pagefile.sys").write_bytes(
                b"Chrome Incognito page cache "
                b"https://www.google.com/search?q=secret+plan "
                b"https://chatgpt.com/c/abc123 powershell.exe -enc AAAA"
            )
            (root / "MEMORY.DMP").write_bytes(b"crash dump cmd.exe /c whoami 203.0.113.77")
            output = root / "memory-disk-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "memory-volatility", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            self.assertIn("disk-memory-file-indicators", artifact_types)
            self.assertIn("crash-dump-indicators", artifact_types)

            pagefile = next(
                artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "disk-memory-file-indicators"
            )
            self.assertEqual(pagefile["details"]["memory_file_kind"], "pagefile")
            self.assertIn("network-indicator", pagefile["details"]["risk_flags"])
            self.assertIn("private-browsing-url-candidate", pagefile["details"]["risk_flags"])
            self.assertIn("ai-service-url-candidate", pagefile["details"]["risk_flags"])
            self.assertIn("search-query-url-candidate", pagefile["details"]["risk_flags"])
            self.assertTrue(
                any(pivot.get("value") == "https://www.google.com/search?q=secret+plan" for pivot in pagefile["details"]["indicator_pivots"])
            )
            web_profile = pagefile["details"]["web_recovery_profile"]
            self.assertEqual(web_profile["profile_version"], "memory-web-recovery-profile-v1")
            self.assertEqual(web_profile["private_browsing_candidate_count"], 2)
            self.assertEqual(web_profile["ai_service_candidate_count"], 1)
            self.assertEqual(web_profile["search_query_candidate_count"], 1)
            self.assertIn("ChatGPT", web_profile["ai_services"])
            self.assertEqual(web_profile["query_term_samples"][0]["value_preview"], "secret plan")
            google_pivot = next(
                pivot for pivot in pagefile["details"]["indicator_pivots"] if "google.com/search" in str(pivot.get("value"))
            )
            self.assertIn("private-browsing-context", google_pivot["classification"]["categories"])
            self.assertIn("search-query", google_pivot["classification"]["categories"])

            crash = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "crash-dump-indicators")
            self.assertEqual(crash["details"]["memory_file_kind"], "crash-dump")
            self.assertIn("process-string-candidate", crash["details"]["risk_flags"])

    def test_memory_rows_get_their_own_columns_not_the_crash_dump_ones(self) -> None:
        """메모리 이미지에서 뽑은 행은 크래시 덤프가 아니다: 프로세스·PID·명령줄·연결 주소가 열이어야 한다."""
        from rapidtriage.core.triage_rules.engine import load_catalog

        families = {family["id"]: family for family in load_catalog().families}
        memory = families["memory-row"]
        self.assertEqual(
            memory["types"],
            ["memory-process", "memory-cmdline", "memory-network", "memory-malfind", "memory-artifact"],
        )
        core = [column["key"] for column in memory["core_columns"]]
        # normalize_row(artifacts/memory.py) 가 채우는 값들이 기본 열이어야 한다.
        for key in ("process_name", "pid", "ppid", "command_line", "local_address", "foreign_address", "risk_flags"):
            self.assertIn(key, core, key)
        # 덤프 전용 키는 여기 없다 — 메모리 행에서는 언제나 빈칸이었다.
        for key in ("exception_code", "exception_address", "exception_thread_id", "module_count"):
            self.assertNotIn(key, core, key)

        crash = families["crash-dump"]
        # 크래시 덤프 계열은 prefix 로 memory-* 를 쓸어 담지 않고 자기 유형만 가진다.
        self.assertIsNone(crash.get("prefixes"))
        self.assertIn("crash-dump-indicators", crash["types"])
        self.assertIn("memory-dump-indicators", crash["types"])
        self.assertNotIn("memory-process", crash["types"])

        # 페이지파일·하이버네이션도 자기 계열을 갖는다: 어떤 파일인지와 안에서 찾은 후보 수가 열이다.
        disk = families["disk-memory-file"]
        self.assertEqual(disk["types"], ["disk-memory-file-indicators"])
        disk_core = [column["key"] for column in disk["core_columns"]]
        for key in (
            "memory_file_kind",
            "url_candidate_count",
            "private_browsing_candidate_count",
            "search_query_candidate_count",
            "risk_flags",
        ):
            self.assertIn(key, disk_core, key)

        # 메모리에서 복원한 카카오톡 메시지도 계열을 갖는다: 본문·대화방·보낸이·삭제 표시.
        kakao = families["kakaotalk-memory"]
        self.assertEqual(kakao["prefixes"], ["kakaotalk-memory-"])
        self.assertIn("kakaotalk-memory", kakao["kinds"])
        kakao_core = [column["key"] for column in kakao["core_columns"]]
        for key in ("message", "chat_id", "author_id", "deleted"):
            self.assertIn(key, kakao_core, key)


class VolatilityExportShapeTests(unittest.TestCase):
    """Real Volatility 2/3 export shapes, not the combined forms of the fixtures above."""

    def rows(self, name: str, text: str) -> list[dict]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return [record.details for record in collect_volatility_output(path, plugin=infer_plugin(path))]

    def test_volatility2_column_rows_become_processes(self) -> None:
        export = {
            "columns": ["Offset(V)", "Name", "PID", "PPID"],
            "rows": [["0x823c8830", "System", 4, 0], ["0x81e8f020", "cmd.exe", 1880, 1640]],
        }
        rows = self.rows("pslist.json", json.dumps(export))
        self.assertEqual([(row["process_name"], row["pid"], row["ppid"]) for row in rows], [("System", "4", "0"), ("cmd.exe", "1880", "1640")])
        self.assertEqual(rows[1]["offset"], "0x81e8f020")

    def test_pstree_children_are_rows_of_their_own(self) -> None:
        def node(pid: int, name: str, ppid: int, *children: dict) -> dict:
            return {"PID": pid, "PPID": ppid, "ImageFileName": name, "__children": list(children)}

        tree = [node(4, "System", 0, node(368, "smss.exe", 4)), node(3200, "explorer.exe", 3100, node(4100, "powershell.exe", 3200, node(4200, "cmd.exe", 4100)))]
        for name, text in (("windows.pstree.json", json.dumps(tree)), ("windows.pstree.jsonl", "\n".join(json.dumps(item) for item in tree))):
            with self.subTest(name=name):
                rows = self.rows(name, text)
                self.assertEqual([row["process_name"] for row in rows], ["System", "smss.exe", "explorer.exe", "powershell.exe", "cmd.exe"])
                self.assertEqual(rows[4]["ppid"], "4100")
                self.assertTrue(all("__children" not in row["raw"] for row in rows))

    def test_ipv6_listeners_and_loopback_are_not_external(self) -> None:
        for value in ("::", "::1", "fe80::1c2b:3a4d:5e6f:7a8b", "[::]:135", "0.0.0.0", "10.0.0.5:51512", "*"):
            with self.subTest(value=value):
                self.assertTrue(is_local_address(value))
        for value in ("2001:4860:4860::8888", "[2001:4860:4860::8888]:443", "203.0.113.10:443"):
            with self.subTest(value=value):
                self.assertFalse(is_local_address(value))

    def test_volatility3_netscan_owner_and_ports(self) -> None:
        row = {"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 51512, "ForeignAddr": "203.0.113.10", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 4242, "Owner": "powershell.exe"}
        (details,) = self.rows("windows.netscan.json", json.dumps([row]))
        self.assertEqual(details["process_name"], "powershell.exe")
        self.assertEqual(details["process_key"], "4242:powershell.exe")
        self.assertEqual((details["local_address"], details["foreign_address"]), ("10.0.0.5:51512", "203.0.113.10:443"))


class MemoryDumpScanBoundsTests(unittest.TestCase):
    def test_a_key_past_the_pivot_limit_is_found_and_the_cut_is_stated(self) -> None:
        """약한 후보가 한도를 채운 뒤에도 BitLocker 키는 끝까지 찾고, 다 읽지 못한 범위는 그렇다고 적는다."""
        emails = b" ".join(f"user{index}@example.test".encode() for index in range(120))
        key = b"-".join([b"111111"] * 8)
        blob = bytearray(4 * 1024 * 1024)
        blob[: len(emails)] = emails
        blob[3 * 1024 * 1024 : 3 * 1024 * 1024 + len(key)] = key
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "host.mem"
            path.write_bytes(bytes(blob))
            details = collect_memory_dump_indicators(path).details
        keys = [pivot for pivot in details["indicator_pivots"] if pivot["type"] == "bitlocker-recovery-key"]
        self.assertEqual([pivot["offset"] for pivot in keys], [3 * 1024 * 1024])
        self.assertIn("bitlocker-recovery-key-validated", details["risk_flags"])
        self.assertTrue(details["scan_truncated"])
        self.assertLess(sum(item["end"] - item["start"] for item in details["scan_ranges"]), len(blob))
        self.assertEqual(details["bitlocker_key_scan_ranges"], [{"start": 0, "end": len(blob)}])

    def test_bin_names_match_hints_as_whole_words(self) -> None:
        for name in ("program.bin", "parameters.bin", "frame.bin", "telegram_cache.bin", "TelegramCache.bin", "ProgramData.bin"):
            with self.subTest(name=name):
                self.assertFalse(is_memory_dump_candidate(Path(name)))
        for name in (
            "ram.bin",
            "WIN10_RAM_2024.bin",
            "memorydump.bin",
            "RAMdump.bin",
            "host-memdump.bin",
            "dump.bin",
            "PhysicalMemory.bin",
            "MemoryImage.bin",
            "RamCapture.bin",
            "CrashDump.bin",
            "CoreDump.bin",
        ):
            with self.subTest(name=name):
                self.assertTrue(is_memory_dump_candidate(Path(name)))


def write_volatility_fixtures(root: Path) -> None:
    (root / "windows.pslist.json").write_text(
        json.dumps(
            {
                "rows": [
                    {
                        "PID": 4242,
                        "PPID": 888,
                        "ImageFileName": "powershell.exe",
                        "CommandLine": "powershell.exe -ExecutionPolicy Bypass -enc SQBFAFgA",
                        "Offset(V)": "0xffffaa0011223344",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (root / "windows.netscan.jsonl").write_text(
        json.dumps(
            {
                "PID": 4242,
                "ImageFileName": "powershell.exe",
                "LocalAddr": "10.0.0.5:51512",
                "ForeignAddr": "203.0.113.10:443",
                "State": "ESTABLISHED",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "windows.malfind.json").write_text(
        json.dumps(
            [
                {
                    "PID": 4242,
                    "Process": "powershell.exe",
                    "Protection": "PAGE_EXECUTE_READWRITE",
                    "Offset": "0x000001234000",
                }
            ]
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    unittest.main()

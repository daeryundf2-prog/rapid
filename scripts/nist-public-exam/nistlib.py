"""Shared parts of the scoring scripts: rows of a Rapid run, the answer PDF and the result table."""
import collections
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

RIGHT, CHECK = "맞음", "확인 필요"
STATED = "알리고 못 함"


def use_rapid(checkout):
    sys.path.insert(0, str(Path(checkout).resolve()))


def slash(path):
    return str(path).replace("\\", "/")


def text(value):
    return json.dumps(value, ensure_ascii=False, default=str)


def near(stamp, stamps, seconds=1):
    """Whether an ISO second is in ``stamps``, give or take ``seconds``."""
    base = dt.datetime.fromisoformat(stamp)
    return any((base + dt.timedelta(seconds=k)).isoformat() in stamps for k in range(-seconds, seconds + 1))


class Run:
    """One output folder of ``rapidtriage run``."""

    def __init__(self, folder):
        self.root = Path(folder)
        self._rows = {}
        report = self.root / "rapidtriage-run-report.md"
        self.report = report.read_text(encoding="utf-8") if report.is_file() else ""

    def json(self, name):
        return json.loads((self.root / name).read_text(encoding="utf-8"))

    def rows(self, kind, *types):
        """``(path with forward slashes, details)`` of the rows of a collector."""
        if kind not in self._rows:
            from rapidtriage.core.artifact_profiles.output_rows import iter_artifact_output_rows

            table = collections.defaultdict(list)
            skipped = ("registry-key-tree-node", "registry-deleted-cell-candidate", "registry-value-recovery-candidate",
                       "registry-key-recovery-candidate", "registry-hive-strings", "superfetch-path-candidate",
                       "prefetch-reference", "mft-record")
            for row in iter_artifact_output_rows(self.root / "artifacts" / f"rapidtriage-artifacts-{kind}.json"):
                kept = row["artifact_type"]
                # The key tree is huge; only the CD burning key is needed (question 33).
                if kept in skipped and not (kept == skipped[0] and str(row["details"].get("key_path")).endswith("CD Burning")):
                    continue
                table[kept].append((slash(row["path"]), row["details"]))
            self._rows[kind] = table
        table = self._rows[kind]
        return [row for name in (types or table) for row in table.get(name, ())]

    def live(self, kind, *types):
        """Details without the backup hives (RegBack, repair), which are not the current state."""
        return [d for p, d in self.rows(kind, *types) if "regback" not in p.lower() and "/repair/" not in p.lower()]

    def files(self):
        listing = self.json("rapidtriage-files.json")
        return [row for part in ("candidates", "inventory") for row in listing.get(part) or ()]

    def lines(self, *words):
        return [line.strip()[:300] for line in self.report.splitlines() if any(word in line for word in words)]

    def folder(self, *parts):
        return self.root.joinpath("_e01", *parts)


class Answers:
    """The text of leakage-answers.pdf; its local times are UTC-4."""

    def __init__(self, path):
        path = Path(path)
        if path.suffix.lower() == ".pdf":
            data = subprocess.run(["pdftotext", "-layout", str(path), "-"], capture_output=True, check=True).stdout
        else:
            data = path.read_bytes()
        whole = data.decode("utf-8", "replace")
        self.text = whole[whole.index("1) What are the hash values"):]

    def section(self, number):
        start, end = (re.search(rf"(?m)^ {{2,8}}{n}\) ", self.text) for n in (number, number + 1))
        return re.sub(r"(?m)^\f?Last Saved.*$", "", self.text[start.start():end.start()])


def utc(day, clock):
    return (dt.datetime.fromisoformat(f"{day}T{clock}") + dt.timedelta(hours=4)).isoformat()


class Score:
    def __init__(self):
        self.results = {}

    def ask(self, number, check):
        """``check()`` returns ``(ok, evidence)`` or ``(ok, evidence, verdict when ok)``."""
        try:
            ok, evidence, *verdict = check()
        except Exception as exc:  # noqa: BLE001 - a renamed field must not stop the other questions
            ok, evidence, verdict = False, f"스크립트가 읽지 못함: {type(exc).__name__}: {exc}", []
        self.results[number] = ((verdict[0] if verdict else RIGHT) if ok else CHECK, evidence)

    def show(self, output=None):
        for number, (verdict, evidence) in sorted(self.results.items()):
            shown = evidence if isinstance(evidence, str) else text(evidence)
            print(f"{number:>2} | {verdict} | {shown[:400]}")
        print(dict(collections.Counter(verdict for verdict, _ in self.results.values())))
        if output:
            Path(output).write_text(text({str(k): v for k, v in sorted(self.results.items())}), encoding="utf-8")

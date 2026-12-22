"""Check new Python and TypeScript comments against their Git merge base."""

import argparse
import io
import json
import os
import re
import subprocess
import tokenize
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON_SUFFIXES = (".py", ".pyi")
SUFFIXES = (*PYTHON_SUFFIXES, ".ts", ".tsx", ".mts", ".cts")
ISSUE = re.compile(r"(?:#|/(?:issues|pull)/|\b(?:issue|PR)\s+|\bGH-)\d+\b", re.IGNORECASE)
TODO = re.compile(r"\b(?:TODO|FIXME)\b", re.IGNORECASE)
WORKAROUND = re.compile(
    r"work.?around|bandaid|band-aid|quick.?fix|timing hack|paper over|우회|임시방편|땜질|"
    r"(?:timer|timeout|retry|retries|broad except|delay).{0,60}"
    r"(?:until .*ready|\brace\b|\bflak|give .*time|avoid .*fail)|"
    r"(?:wait|delay).{0,30}(?:for .*render|for .*mount)|"
    r"(?:catch|swallow|ignore) (?:all|any|every) (?:errors?|exceptions?).{0,55}"
    r"(?:just in case|to keep going|to avoid|so .*continues?)|"
    r"(?:타이머|재시도|예외).{0,40}(?:시간을 벌|일단 무시|임시로)",
    re.IGNORECASE | re.DOTALL,
)
EVIDENCE = re.compile(
    r"evidence|artifact|forensic|provenance|verdict|receipt|byte|offset|encoding|digest|"
    r"timestamp|row identity|chain of custody|source record|schema|\bformats?\b|specification|"
    r"\b(?:sha-?256|RFC\s*\d+|ISO\s*\d+|NTFS|FAT|EWF|EVTX|UTC|SQLite|ZIP|PDF|JSONL)\b|"
    r"https?://|docs/|증거|아티팩트|바이트|수집|영수증|포맷|명세|서식|출처|해시|시간대|판정",
    re.IGNORECASE,
)
DIRECTIVE = re.compile(
    r"^(?:!/|(?:-\*-\s*)?coding[:=]|(?:noqa|type:\s*ignore|pyright:|ruff:|fmt:|"
    r"pragma:|biome-ignore|@ts-(?:check|nocheck|ignore|expect-error)|eslint-|/\s*<reference\b))"
)
NOTICE = re.compile(r"SPDX-License-Identifier:|^@license\b|^copyright\b", re.IGNORECASE)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def classify(raw):
    body = re.sub(r"^(?:#|//|/\*)\s*", "", raw).removesuffix("*/").strip()
    body = " ".join(re.sub(r"(?m)^\s*\* ?", "", body).split())
    if TODO.search(body) and not ISSUE.search(body):
        return "todo-without-issue"
    if WORKAROUND.search(body):
        return "workaround"
    if DIRECTIVE.search(body) or NOTICE.search(body):
        return "directive-or-notice"
    if body.startswith("WHY:") and EVIDENCE.search(body[4:]):
        return "why"
    return "missing-evidence-rationale"


def python_comments(source):
    entries = []
    continuation_at = None
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        line, column = token.start
        body = token.string[1:].strip()
        standalone = not token.line[:column].strip()
        rationale = body.startswith("WHY:")
        if (
            standalone
            and token.start == continuation_at
            and body
            and not rationale
            and not (DIRECTIVE.search(body) or NOTICE.search(body) or TODO.match(body))
        ):
            start, raw = entries[-1]
            entries[-1] = (start, f"{raw}\n{body}")
            continuation_at = (line + 1, column)
        else:
            entries.append((line, token.string))
            continuation_at = (line + 1, column) if standalone and rationale else None
    return entries


def comments(documents):
    parsed = {}
    typescript = []
    for key, (path, source) in documents.items():
        if path.endswith(PYTHON_SUFFIXES):
            parsed[key] = python_comments(source)
        else:
            typescript.append(key)
    if typescript:
        groups = subprocess.check_output(
            ["node", "frontend/scripts/read-comments.mjs"],
            cwd=ROOT,
            input=json.dumps([documents[key] for key in typescript]).encode(),
        )
        parsed.update(zip(typescript, json.loads(groups), strict=True))
    return parsed


def added(before, after):
    remaining = Counter(raw for _, raw in before)
    for line, raw in after:
        if remaining[raw]:
            remaining[raw] -= 1
        else:
            yield line, raw


def new_comments(before, after):
    for line, raw in added(before, after):
        yield line, classify(raw)


def without_moves(parsed):
    """Per file, the added comments that no changed file lost: splitting a module adds none."""
    removed = Counter()
    for (path, side), entries in parsed.items():
        if side == "before":
            removed.update(raw for _, raw in added(parsed.get((path, "after"), ()), entries))
    for (path, side), entries in parsed.items():
        if side != "after":
            continue
        fresh = []
        for line, raw in added(parsed.get((path, "before"), ()), entries):
            if removed[raw]:
                removed[raw] -= 1
            else:
                fresh.append((line, raw))
        yield path, fresh


def paths(*args):
    return [os.fsdecode(name) for name in git(*args, "-z").split(b"\0") if name]


def changed_paths(base):
    changes = iter(
        paths("diff", "--find-renames", "--diff-filter=AMRT", "--name-status", base)
    )
    result = {}
    for status in changes:
        path = next(changes)
        if status.startswith("R"):
            result[next(changes)] = path
        else:
            result[path] = None if status == "A" else path
    return result


def deleted_paths(base):
    return paths("diff", "--find-renames", "--diff-filter=D", "--name-only", base)


def decode_source(path, data):
    encoding = (
        tokenize.detect_encoding(io.BytesIO(data).readline)[0]
        if path.endswith(PYTHON_SUFFIXES)
        else "utf-8-sig"
    )
    return data.decode(encoding)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base", default=os.environ.get("GARDEN_BASE") or "origin/main"
    )
    parser.add_argument(
        "--inventory", action="store_true", help="count existing comments by class"
    )
    args = parser.parse_args()
    if args.inventory:
        files = dict.fromkeys(paths("ls-files", "--cached"))
        deleted = []
    else:
        base = git("merge-base", "HEAD", args.base).decode().strip()
        files = changed_paths(base)
        deleted = deleted_paths(base)
    files.update(dict.fromkeys(paths("ls-files", "--others", "--exclude-standard")))
    documents = {}
    for path, previous in sorted(files.items()):
        current = ROOT / path
        if not path.endswith(SUFFIXES) or current.is_symlink() or not current.is_file():
            continue
        documents[(path, "after")] = (path, decode_source(path, current.read_bytes()))
        if previous and previous.endswith(SUFFIXES):
            documents[(path, "before")] = (
                previous,
                decode_source(previous, git("show", f"{base}:{previous}")),
            )
    for path in deleted:
        if path.endswith(SUFFIXES):
            documents[(path, "before")] = (path, decode_source(path, git("show", f"{base}:{path}")))
    parsed = comments(documents)
    counts = Counter()
    failed = False
    for path, entries in without_moves(parsed):
        for line, raw in entries:
            kind = classify(raw)
            counts[kind] += 1
            if not args.inventory and kind not in ("directive-or-notice", "why"):
                print(f"{path}:{line}: {kind}")
                failed = True
    print(json.dumps(counts, sort_keys=True))
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())

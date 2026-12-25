from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

BUILTIN_KEYWORD_PACKS: dict[str, list[str]] = {
    "credentials": [
        "password",
        "passwd",
        "credential",
        "secret",
        "token",
        "apikey",
        "api_key",
        "mnemonic",
        "recovery key",
    ],
    "execution": [
        "powershell",
        "cmd.exe",
        "wmic",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "schtasks",
        "mshta",
        "encodedcommand",
    ],
    "network": [
        "http://",
        "https://",
        "ftp://",
        "download",
        "upload",
        "proxy",
        "vpn",
        "tor",
        "onion",
        "webhook",
    ],
    "browser-ai": [
        "chatgpt",
        "openai",
        "claude",
        "anthropic",
        "gemini",
        "perplexity",
        "copilot",
        "prompt",
        "assistant",
        "conversation",
    ],
    "windows-ir": [
        "4624",
        "4625",
        "4688",
        "7045",
        "4698",
        "powershell",
        "script block",
        "defender",
        "firewall",
        "rdp",
        "runonce",
    ],
    "exfiltration": [
        "mega.nz",
        "dropbox",
        "drive.google.com",
        "onedrive",
        "rclone",
        "winscp",
        "scp",
        "sftp",
        "archive",
        "7z",
    ],
}


class KeywordPackError(ValueError):
    """Raised when keyword pack input cannot be resolved."""


def resolve_keyword_packs(
    keywords: Sequence[str],
    *,
    pack_names: Sequence[str] | None = None,
    pack_files: Sequence[Path] | None = None,
) -> list[str]:
    output = []
    seen = set()
    for keyword in keywords:
        add_keyword(output, seen, keyword)
    for pack_name in pack_names or []:
        name = pack_name.strip()
        if not name:
            continue
        try:
            values = BUILTIN_KEYWORD_PACKS[name]
        except KeyError as exc:
            supported = ", ".join(sorted(BUILTIN_KEYWORD_PACKS))
            raise KeywordPackError(f"unknown keyword pack: {name} (supported: {supported})") from exc
        for keyword in values:
            add_keyword(output, seen, keyword)
    for pack_file in pack_files or []:
        texts = [text for text in keywords_from_payload(read_keyword_pack_file(pack_file)) if text.strip()]
        if not texts:
            raise KeywordPackError(f"keyword pack file has no keywords: {pack_file}")
        for keyword in texts:
            add_keyword(output, seen, keyword)
    return output


def list_keyword_packs() -> list[dict[str, object]]:
    return [
        {"name": name, "keyword_count": len(keywords), "keywords": keywords}
        for name, keywords in sorted(BUILTIN_KEYWORD_PACKS.items())
    ]


def keyword_pack_selection_profile(
    *, pack_names: Sequence[str], keyword_count: int, custom_file_count: int = 0
) -> dict[str, object]:
    """Which packs a search used and how many keywords they expanded to."""
    selected = [name.strip() for name in pack_names if name.strip()]
    return {
        "selected_pack_names": selected,
        "selected_pack_count": len(selected),
        "expanded_keyword_count": keyword_count,
        "custom_file_count": custom_file_count,
    }


def add_keyword(output: list[str], seen: set[str], keyword: object) -> None:
    text = str(keyword or "").strip()
    if not text:
        return
    key = text.lower()
    if key in seen:
        return
    seen.add(key)
    output.append(text)


def read_keyword_pack_file(path: Path) -> object:
    resolved = path.expanduser().resolve()
    try:
        return json.loads(resolved.read_text(encoding="utf-8-sig"), parse_float=str)
    except FileNotFoundError as exc:
        raise KeywordPackError(f"keyword pack file not found: {resolved}") from exc
    except UnicodeDecodeError as exc:
        raise KeywordPackError(f"keyword pack file must be UTF-8: {resolved}") from exc
    except json.JSONDecodeError as exc:
        raise KeywordPackError(f"keyword pack file must be JSON: {resolved}") from exc


def keywords_from_payload(payload: object) -> Iterable[str]:
    if isinstance(payload, list):
        yield from _keyword_texts(payload)
        return
    if isinstance(payload, Mapping):
        keywords = payload.get("keywords")
        if isinstance(keywords, list):
            yield from _keyword_texts(keywords)
        packs = payload.get("packs")
        if isinstance(packs, Mapping):
            for name, values in packs.items():
                if not isinstance(values, list):
                    raise KeywordPackError(f"keyword pack {name!r} must be a list of keywords")
                yield from _keyword_texts(values)
        return
    raise KeywordPackError("keyword pack JSON must be a list or object with a keywords list")


def _keyword_texts(items: Iterable[object]) -> Iterable[str]:
    """Text entries, and numbers (an account or phone number written without quotes) as their digits."""
    for item in items:
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            yield str(item)

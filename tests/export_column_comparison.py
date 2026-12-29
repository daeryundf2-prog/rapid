"""Run separately with the baseline and current package. Compare every serialized field at the same input path."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from dataclasses import asdict
from pathlib import Path

if __name__ == "__main__" and len(sys.argv) == 3:
    sys.path.insert(0, sys.argv[1])

from rapidtriage.artifacts.cloud.collection import normalize_scoped_row
from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export
from rapidtriage.artifacts.windows.eventlog.exports import (
    collect_csv_events,
    collect_json_like_events,
)
from rapidtriage.artifacts.windows.filesystem.imports import build_filesystem_record
from rapidtriage.artifacts.windows.search_index.exports import build_search_index_entry

ENGLISH = {
    "contacts": [
        "Name|Phone", "Display Name|Email", "First Name|Last Name|Mobile", "Full Name|Phone Number",
        "Contact Name|Mobile Phone", "Given Name|Family Name|E-mail Address", "Name|Cell Phone|Organization",
    ],
    "calls": [
        "Number|Duration", "Phone|Call Type", "Phone Number|Duration Seconds", "Name|Number|Type",
        "CallType|Remote|Date", "Direction|Duration|Timestamp", "Phone|Answered|Time",
    ],
    "sms": [
        "Sender|Recipient|Message", "From|To|Text|Time", "Address|Body|Date", "Direction|Content",
        "Author|Message Text|Chat ID", "Date|User|Message", "From Phone|To Phone|Message Body",
        "Sender|Message|Attachment Name", "Sender|Body|Message ID|Status", "Sender|Text|Date|Time",
    ],
    "files": ["File Name|Size", "File Path|File Size", "Path|SHA256", "Original Path|MD5"],
    "history": ["URL|Title", "URI|Visit Count", "Download URL|Browser", "URL|Last Visited"],
    "accounts": ["Account ID|Account Name", "User ID|Service"],
    "apps": ["Package Name|App Name|Version", "Bundle ID|Application"],
    "media": ["Media Path|MIME Type", "Media File Name|Width|Height"],
    "events": ["Event ID|Channel", "EventRecordID|Provider", "Time Created|Event ID|Computer", "EventID|Level|Task"],
    "mft": ["File Name|Record Number", "File Path|File Size"],
    "search": ["ItemPath|Title", "FileName|Size"],
    "cloud-mail": ["Subject|From|To", "Sender|Subject|SentDateTime|Body"],
    "cloud-file": ["FileName|FileId|Size"],
    "cloud-message": ["ChatId|MessageText|Sender"],
}


def sample_row(headers):
    values = {
        "Date": "2026-12-29", "Time": "15:04:05", "Timestamp": "2026-12-29T15:04:05Z",
        "Time Created": "2026-12-29T15:04:05Z", "Last Visited": "2026-12-29T15:04:05Z",
        "SentDateTime": "2026-12-29T15:04:05Z", "Email": "x@test.invalid", "E-mail Address": "x@test.invalid",
        "Phone": "01000000000", "Number": "01000000000", "Mobile": "01000000000",
        "Duration": "00:03:20", "Duration Seconds": "200", "Direction": "incoming", "Call Type": "missed",
        "URL": "https://test.invalid/", "File Name": "a.txt", "Path": "/a.txt", "File Path": "/a.txt",
        "Event ID": "42", "EventID": "43", "EventRecordID": "44",
    }
    return {key: values.get(key, str(100 + index)) for index, key in enumerate(headers.split("|"))}


def samples(directory):
    directory.mkdir(exist_ok=True)
    index = 0
    for family, cases in ENGLISH.items():
        for headers in cases:
            index += 1
            suffix = ".csv" if index % 2 else ".json"
            path = directory / (family + suffix)
            row = sample_row(headers)
            if suffix == ".csv":
                with path.open("w", newline="", encoding="utf-8") as handle:
                    csv.writer(handle).writerows((row.keys(), row.values()))
            else:
                path.write_text(json.dumps([row]), encoding="utf-8")
            if family in {"mft", "search"} or family.startswith("cloud-"):
                with path.open(encoding="utf-8", newline="") as handle:
                    row = next(csv.DictReader(handle)) if suffix == ".csv" else json.load(handle)[0]
            if family.startswith("cloud-"):
                result = normalize_scoped_row(family, row, source_path=path.name, scope=None)
            elif family == "search":
                result = asdict(build_search_index_entry(path, row, 0, {}, "utf-8"))
            elif family == "mft":
                result = asdict(build_filesystem_record(path, "mft", row, 0, source_hashes={}))
            else:
                collector = collect_mobile_export
                if family == "events":
                    collector = collect_csv_events if suffix == ".csv" else collect_json_like_events
                result = [asdict(record) for record in collector(path)]
            if not result:
                raise ValueError((family, headers))
            digest = hashlib.sha256(json.dumps(result, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
            print(path.name, headers.replace("|", ", "), digest, sep="\t", flush=True)
    if index != 50:
        raise ValueError(index)


if __name__ == "__main__":
    samples(Path(sys.argv[2]))

"""What to do after an E01/Ex01 failure, and the commands for one image."""

from __future__ import annotations

import json
from pathlib import Path

E01_FAILURE_GUIDANCE: dict[str, dict[str, object]] = {
    "missing-tool": {
        "title": "Required E01 tool is missing",
        "analyst_message": "Direct E01 extraction cannot start until libewf/Sleuth Kit tools are available.",
        "next_actions": [
            "Install a Sleuth Kit build with EWF support (native Windows builds read E01 directly), libewf/ewf-tools, or use WSL2 which provides both.",
            "Or mount/export the image read-only with a trusted forensic suite and scan the exported folder.",
        ],
    },
    "unsupported-image": {
        "title": "Unsupported or missing E01 input",
        "analyst_message": "The selected path is not a readable E01/Ex01 image.",
        "next_actions": [
            "Confirm the path exists and has a supported .E01 or .Ex01 suffix.",
            "For split EWF sets, keep all segments together and select the first image segment.",
        ],
    },
    "encrypted-volume": {
        "title": "Encrypted or locked volume suspected",
        "analyst_message": "The image may contain an encrypted volume that needs a lawful unlock workflow before filesystem recovery.",
        "next_actions": [
            "Record the encryption indicator in case notes.",
            "Unlock or export the decrypted filesystem with an authorized forensic workflow, then scan that folder.",
        ],
    },
    "corrupt-image": {
        "title": "Corrupt or damaged image suspected",
        "analyst_message": "The image or exposed raw stream appears damaged, truncated, or unreadable.",
        "next_actions": [
            "Run ewfverify or the acquisition tool's validation workflow and preserve the transcript.",
            "Try a trusted forensic suite export and attach the export log if direct recovery fails.",
        ],
    },
    "unsupported-filesystem": {
        "title": "Unsupported filesystem or volume layout",
        "analyst_message": "RapidForensic did not find a supported filesystem partition for direct recovery.",
        "next_actions": [
            "Review the partition table manually and confirm the correct start sector.",
            "If the filesystem is unsupported, export the filesystem with a trusted tool and scan the exported folder.",
        ],
    },
    "partition-ambiguity": {
        "title": "Partition selection needs analyst review",
        "analyst_message": "RapidForensic could not confidently select a supported filesystem partition.",
        "next_actions": [
            "Review the partition table with mmls or a trusted forensic suite.",
            "Retry with --e01-partition-start-sector when the correct filesystem start sector is known.",
        ],
    },
    "permission": {
        "title": "Permission or mount access problem",
        "analyst_message": "The workstation could not access the image, mount point, or recovered output path.",
        "next_actions": [
            "Check filesystem permissions and confirm the output directory is writable.",
            "On macOS/Linux, verify FUSE/libewf permissions; on Windows, a Sleuth Kit build with EWF support can read the image directly, otherwise use WSL2 or a trusted export.",
        ],
    },
    "external-tool-failure": {
        "title": "External forensic tool failed",
        "analyst_message": "libewf or Sleuth Kit returned an error during mount, partition enumeration, or recovery.",
        "next_actions": [
            "Review the captured command history and stderr in the E01 output JSON.",
            "Validate the image with a trusted tool and retry using a mounted/exported folder if needed.",
        ],
    },
}


def e01_failure_guidance(message: str) -> dict[str, object]:
    lowered = message.lower()
    if "requires external tools" in lowered or "missing e01 tools" in lowered:
        category = "missing-tool"
    elif any(token in lowered for token in ("bitlocker", "encrypted", "locked volume", "decrypt")):
        category = "encrypted-volume"
    elif any(token in lowered for token in ("corrupt", "damaged", "truncated", "checksum", "bad sector", "read error")):
        category = "corrupt-image"
    elif any(token in lowered for token in ("unsupported filesystem", "supported filesystem", "unsupported fs", "unsupported volume")):
        category = "unsupported-filesystem"
    elif any(token in lowered for token in ("could not find", "requested partition", "partition start sector")):
        category = "partition-ambiguity"
    elif "not found" in lowered or "unsupported e01 image extension" in lowered:
        category = "unsupported-image"
    elif any(token in lowered for token in ("permission", "operation not permitted", "access denied")):
        category = "permission"
    else:
        category = "external-tool-failure"
    profile = E01_FAILURE_GUIDANCE[category]
    return {
        "profile_version": "e01-failure-guidance-v1",
        "category": category,
        "title": profile["title"],
        "analyst_message": profile["analyst_message"],
        "next_actions": list(profile["next_actions"]),
        "raw_error": message,
    }


def e01_recommended_commands(source_path: Path, *, output_dir: str = "./rapidtriage-run-e01") -> dict[str, str]:
    """The commands that check, run and review one E01/Ex01 image."""
    source = json.dumps(str(source_path))
    return {
        "preflight": f"rapidtriage evidence {source} --json --output {output_dir}/rapidtriage-evidence-preflight.json",
        "run": f"rapidtriage run {source} --mode hacking --output-dir {output_dir} --resume",
        "review": f"rapidtriage web --root {output_dir}",
    }

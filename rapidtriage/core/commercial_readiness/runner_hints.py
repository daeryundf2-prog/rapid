"""Trusted-diff runner hints per backlog item."""

from __future__ import annotations

TRUSTED_DIFF_RUNNER_HINTS_BY_ITEM: dict[int, dict[str, object]] = {
    1: {
        "artifact_family": "evtx",
        "runner_group_item": 77,
        "trusted_tools": ["EvtxECmd", "Hayabusa"],
        "rapid_output_hint": "rapidtriage artifacts --kind eventlog --output rapid-evtx.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-evtx.json "
            "--reference-output evtxecmd=<EvtxECmd.csv> --reference-output hayabusa=<hayabusa.csv> "
            "--source-evidence <source.evtx> --tool-version evtxecmd=<version> --tool-command evtxecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 1 --backlog-item 2 --backlog-item 3"
        ),
    },
    2: {
        "artifact_family": "evtx",
        "runner_group_item": 77,
        "trusted_tools": ["EvtxECmd", "Hayabusa"],
        "rapid_output_hint": "rapidtriage artifacts --kind eventlog --output rapid-evtx.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-evtx.json "
            "--reference-output evtxecmd=<EvtxECmd.csv> --reference-output hayabusa=<hayabusa.csv> "
            "--source-evidence <source.evtx> --tool-version evtxecmd=<version> --tool-command evtxecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 1 --backlog-item 2 --backlog-item 3"
        ),
    },
    3: {
        "artifact_family": "evtx",
        "runner_group_item": 77,
        "trusted_tools": ["EvtxECmd", "Hayabusa"],
        "rapid_output_hint": "rapidtriage artifacts --kind eventlog --output rapid-evtx.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-evtx.json "
            "--reference-output evtxecmd=<EvtxECmd.csv> --reference-output hayabusa=<hayabusa.csv> "
            "--source-evidence <source.evtx> --tool-version evtxecmd=<version> --tool-command evtxecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 1 --backlog-item 2 --backlog-item 3"
        ),
    },
    4: {
        "artifact_family": "registry",
        "runner_group_item": 78,
        "trusted_tools": ["RECmd", "Registry Explorer"],
        "rapid_output_hint": "rapidtriage artifacts --kind registry --output rapid-registry.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-registry.json "
            "--reference-output recmd=<RECmd.csv> --reference-output registryexplorer=<RegistryExplorer.csv> "
            "--source-evidence <hive> --tool-version recmd=<version> --tool-command recmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 4 --backlog-item 5"
        ),
    },
    5: {
        "artifact_family": "registry",
        "runner_group_item": 78,
        "trusted_tools": ["RECmd", "Registry Explorer"],
        "rapid_output_hint": "rapidtriage artifacts --kind registry --output rapid-registry.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-registry.json "
            "--reference-output recmd=<RECmd.csv> --reference-output registryexplorer=<RegistryExplorer.csv> "
            "--source-evidence <hive> --tool-version recmd=<version> --tool-command recmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 4 --backlog-item 5"
        ),
    },
    6: {
        "artifact_family": "os-account-execution",
        "runner_group_item": 82,
        "trusted_tools": ["RECmd", "RegRipper"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-os-account --output rapid-os-account.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-os-account.json "
            "--reference-output recmd=<RECmd.csv> --reference-output regripper=<RegRipper.csv> "
            "--source-evidence <SAM-or-SECURITY-or-SYSTEM> --tool-version recmd=<version> "
            "--tool-command recmd=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 6"
        ),
    },
    7: {
        "artifact_family": "os-account-execution",
        "runner_group_item": 82,
        "trusted_tools": ["AmcacheParser", "RECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-execution --output rapid-execution.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-execution.json "
            "--reference-output amcacheparser=<AmcacheParser.csv> --reference-output recmd=<RECmd.csv> "
            "--source-evidence <Amcache.hve> --tool-version amcacheparser=<version> "
            "--tool-command amcacheparser=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 7"
        ),
    },
    8: {
        "artifact_family": "os-account-execution",
        "runner_group_item": 82,
        "trusted_tools": ["AppCompatCacheParser", "RECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-execution --output rapid-execution.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-execution.json "
            "--reference-output appcompatcacheparser=<AppCompatCacheParser.csv> --reference-output recmd=<RECmd.csv> "
            "--source-evidence <SYSTEM> --tool-version appcompatcacheparser=<version> "
            "--tool-command appcompatcacheparser=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 8"
        ),
    },
    9: {
        "artifact_family": "os-account-execution",
        "runner_group_item": 82,
        "trusted_tools": ["RECmd", "RegRipper"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-execution --output rapid-execution.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-execution.json "
            "--reference-output recmd=<RECmd.csv> --reference-output regripper=<RegRipper.csv> "
            "--source-evidence <SYSTEM> --tool-version recmd=<version> --tool-command recmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 9"
        ),
    },
    10: {
        "artifact_family": "ese",
        "runner_group_item": 80,
        "trusted_tools": ["SrumECmd", "libesedb esedbexport"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-srum --output rapid-srum.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-srum.json "
            "--reference-output srumecmd=<SrumECmd.csv> --reference-output libesedb=<esedbexport.csv> "
            "--source-evidence <SRUDB.dat> --tool-version srumecmd=<version> --tool-command srumecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 10"
        ),
    },
    11: {
        "artifact_family": "ese",
        "runner_group_item": 80,
        "trusted_tools": ["Windows Search DB Analyzer", "libesedb esedbexport"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-search --output rapid-windows-edb.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-windows-edb.json "
            "--reference-output winsearchdbanalyzer=<WinSearchDBAnalyzer.csv> "
            "--reference-output libesedb=<esedbexport.csv> --source-evidence <Windows.edb> "
            "--tool-version winsearchdbanalyzer=<version> --tool-command winsearchdbanalyzer=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 11"
        ),
    },
    12: {
        "artifact_family": "ntfs",
        "runner_group_item": 79,
        "trusted_tools": ["MFTECmd", "analyzeMFT"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-filesystem --output rapid-mft.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-mft.json "
            "--reference-output mftecmd=<MFTECmd.csv> --reference-output analyzemft=<analyzeMFT.csv> "
            "--source-evidence <$MFT> --tool-version mftecmd=<version> --tool-command mftecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 12"
        ),
    },
    13: {
        "artifact_family": "ntfs",
        "runner_group_item": 79,
        "trusted_tools": ["UsnJrnl2Csv", "MFTECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-filesystem --output rapid-usn.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-usn.json "
            "--reference-output usnjrnl2csv=<UsnJrnl2Csv.csv> --reference-output mftecmd=<MFTECmd.csv> "
            "--source-evidence <$UsnJrnl> --tool-version usnjrnl2csv=<version> "
            "--tool-command usnjrnl2csv=<command> --independent-report <review.md> --corpus-scope <scope> "
            "--backlog-item 13"
        ),
    },
    14: {
        "artifact_family": "execution-user-activity",
        "runner_group_item": 81,
        "trusted_tools": ["JLECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind execution --kind recent-files --output rapid-jumplist.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-jumplist.json "
            "--reference-output jlecmd=<JLECmd.csv> --source-evidence <AutomaticDestinations-or-CustomDestinations> "
            "--tool-version jlecmd=<version> --tool-command jlecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 14"
        ),
    },
    15: {
        "artifact_family": "execution-user-activity",
        "runner_group_item": 81,
        "trusted_tools": ["ShellBagsExplorer/SBECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind shellbags --output rapid-shellbags.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-shellbags.json "
            "--reference-output shellbagsexplorer=<ShellBagsExplorer.csv> --source-evidence <NTUSER.DAT-or-UsrClass.dat> "
            "--tool-version shellbagsexplorer=<version> --tool-command shellbagsexplorer=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 15"
        ),
    },
    16: {
        "artifact_family": "execution-user-activity",
        "runner_group_item": 81,
        "trusted_tools": ["PECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-prefetch --output rapid-prefetch.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-prefetch.json "
            "--reference-output pecmd=<PECmd.csv> --source-evidence <Prefetch-directory> "
            "--tool-version pecmd=<version> --tool-command pecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 16"
        ),
    },
    17: {
        "artifact_family": "execution-user-activity",
        "runner_group_item": 81,
        "trusted_tools": ["LECmd", "JLECmd"],
        "rapid_output_hint": "rapidtriage artifacts --kind recent-files --output rapid-lnk.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-lnk.json "
            "--reference-output lecmd=<LECmd.csv> --reference-output jlecmd=<JLECmd.csv> "
            "--source-evidence <LNK-directory> --tool-version lecmd=<version> --tool-command lecmd=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 17"
        ),
    },
    18: {
        "artifact_family": "windows-system-ir",
        "runner_group_item": 83,
        "trusted_tools": ["Velociraptor", "Chainsaw", "Autoruns"],
        "rapid_output_hint": "rapidtriage artifacts --kind windows-system --output rapid-windows-system.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-windows-system.json "
            "--reference-output velociraptor=<Velociraptor.jsonl> --reference-output chainsaw=<Chainsaw.json> "
            "--reference-output autoruns=<Autoruns.csv> --source-evidence <Windows-system-artifact-root> "
            "--tool-version velociraptor=<version> --tool-command velociraptor=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 18"
        ),
    },
    19: {
        "artifact_family": "browser-ai",
        "runner_group_item": 84,
        "trusted_tools": ["Hindsight", "DB Browser for SQLite", "Velociraptor"],
        "rapid_output_hint": "rapidtriage artifacts --kind browser --output rapid-browser-storage.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-browser-storage.json "
            "--reference-output hindsight=<Hindsight-storage.csv-or-json> --reference-output sqlitebrowser=<SQLite-export.csv> "
            "--source-evidence <browser-profile-root> --tool-version hindsight=<version> "
            "--tool-command hindsight=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 19"
        ),
    },
    20: {
        "artifact_family": "browser-ai",
        "runner_group_item": 84,
        "trusted_tools": ["Hindsight", "BrowserHistoryView", "Velociraptor"],
        "rapid_output_hint": "rapidtriage artifacts --kind browser --output rapid-browser-timeline.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-browser-timeline.json "
            "--reference-output hindsight=<Hindsight-history.csv-or-json> "
            "--reference-output browserhistoryview=<BrowserHistoryView.csv> --source-evidence <browser-profile-root> "
            "--tool-version browserhistoryview=<version> --tool-command browserhistoryview=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 20"
        ),
    },
    21: {
        "artifact_family": "browser-ai",
        "runner_group_item": 84,
        "trusted_tools": ["Service export", "Hindsight", "DB Browser for SQLite"],
        "rapid_output_hint": "rapidtriage artifacts --kind browser --output rapid-ai-transcripts.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-ai-transcripts.json "
            "--reference-output serviceexport=<ChatGPT-Claude-Gemini-Perplexity-export.json> "
            "--reference-output hindsight=<Hindsight-ai-storage.csv-or-json> --source-evidence <browser-profile-or-service-export> "
            "--tool-version serviceexport=<export-version-or-date> --tool-command serviceexport=<export-command-or-procedure> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 21"
        ),
    },
    22: {
        "artifact_family": "evidence-image-workflow",
        "runner_group_item": 85,
        "trusted_tools": ["libewf ewfverify", "Sleuth Kit", "FTK Imager"],
        "rapid_output_hint": "rapidtriage evidence <case.E01> --json; rapidtriage run <case.E01> --output-dir <run-dir>",
        "cross_tool_template": (
            "rapidtriage image-workflow-validate --item-number 22 --rapid-output <rapid-e01-workflow.json> "
            "--trusted-output <ewfverify-or-suite-reference.json> --trusted-tool ewfverify --output e01-image-diff.json --json"
        ),
    },
    23: {
        "artifact_family": "evidence-image-workflow",
        "runner_group_item": 85,
        "trusted_tools": ["Sleuth Kit", "FTK Imager", "X-Ways/EnCase/AXIOM vendor export"],
        "rapid_output_hint": "rapidtriage evidence <case.001-or-dd> --json; rapidtriage run <case.001-or-dd> --output-dir <run-dir>",
        "cross_tool_template": (
            "rapidtriage image-workflow-validate --item-number 23 --rapid-output <rapid-raw-workflow.json> "
            "--trusted-output <tsk-or-suite-reference.csv> --trusted-tool tsk_recover --output raw-image-diff.json --json"
        ),
    },
    24: {
        "artifact_family": "evidence-image-workflow",
        "runner_group_item": 85,
        "trusted_tools": ["qemu-img", "Sleuth Kit", "X-Ways/EnCase/AXIOM vendor export"],
        "rapid_output_hint": "rapidtriage evidence <disk.vmdk-or-vhdx> --json; rapidtriage run <disk.vmdk-or-vhdx> --output-dir <run-dir>",
        "cross_tool_template": (
            "rapidtriage image-workflow-validate --item-number 24 --rapid-output <rapid-virtual-disk-workflow.json> "
            "--trusted-output <qemu-or-suite-reference.json> --trusted-tool qemu-img --output virtual-disk-diff.json --json"
        ),
    },
    25: {
        "artifact_family": "evidence-image-workflow",
        "runner_group_item": 85,
        "trusted_tools": ["FTK Imager", "X-Ways/EnCase/AXIOM vendor export", "AFF/AFF4 tooling"],
        "rapid_output_hint": "rapidtriage evidence <case.AD1-or-AFF-or-XVA> --json; scan the verified vendor export folder after export",
        "cross_tool_template": (
            "rapidtriage image-workflow-validate --item-number 25 --rapid-output <rapid-container-preflight.json> "
            "--trusted-output <vendor-export-manifest.json> --trusted-tool 'vendor export manifest' "
            "--output container-export-diff.json --json"
        ),
    },
    26: {
        "artifact_family": "mobile-app-export",
        "runner_group_item": 86,
        "trusted_tools": ["Cellebrite Physical Analyzer/UFED", "MSAB XRY", "GrayKey/GrayKey FFS export", "Magnet AXIOM"],
        "rapid_output_hint": "rapidtriage artifacts <mobile-export-root> --kind mobile-export --output rapid-mobile-vendor.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-mobile-vendor.json "
            "--reference-output cellebrite=<Cellebrite-export.csv> --reference-output xry=<XRY-export.csv> "
            "--reference-output graykey=<GrayKey-export.json> --reference-output axiom=<AXIOM-export.csv> "
            "--source-evidence <authorized-mobile-export-root> --tool-version cellebrite=<version> "
            "--tool-command cellebrite=<export-procedure> --independent-report <review.md> "
            "--corpus-scope <scope> --backlog-item 26"
        ),
    },
    27: {
        "artifact_family": "mobile-app-export",
        "runner_group_item": 86,
        "trusted_tools": ["iLEAPP", "Cellebrite Physical Analyzer/UFED", "Magnet AXIOM"],
        "rapid_output_hint": "rapidtriage artifacts <ios-backup-root> --kind ios-backup --output rapid-ios-backup.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-ios-backup.json "
            "--reference-output ileapp=<iLEAPP-ios-backup.csv-or-json> --reference-output cellebrite=<Cellebrite-ios.csv> "
            "--source-evidence <Manifest.db-or-backup-root> --tool-version ileapp=<version> "
            "--tool-command ileapp=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 27"
        ),
    },
    28: {
        "artifact_family": "mobile-app-export",
        "runner_group_item": 86,
        "trusted_tools": ["iLEAPP", "GrayKey/GrayKey FFS export", "Cellebrite Physical Analyzer/UFED"],
        "rapid_output_hint": "rapidtriage artifacts <ios-keychain-export> --kind ios-backup --output rapid-ios-keychain.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-ios-keychain.json "
            "--reference-output ileapp=<iLEAPP-keychain-redacted.csv> --reference-output graykey=<GrayKey-keychain-redacted.json> "
            "--source-evidence <authorized-keychain-export-or-inventory> --tool-version ileapp=<version> "
            "--tool-command ileapp=<command> --independent-report <review.md> --corpus-scope <scope> --backlog-item 28"
        ),
    },
    29: {
        "artifact_family": "mobile-app-export",
        "runner_group_item": 86,
        "trusted_tools": ["ALEAPP", "Mobile Verification Toolkit", "Magnet AXIOM", "Cellebrite Physical Analyzer/UFED"],
        "rapid_output_hint": "rapidtriage artifacts <android-export-root> --kind android --output rapid-android-artifacts.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-android-artifacts.json "
            "--reference-output aleapp=<ALEAPP-android.csv-or-json> --reference-output mvt=<MVT-android.json> "
            "--reference-output axiom=<AXIOM-android.csv> --source-evidence <authorized-android-export-root> "
            "--tool-version aleapp=<version> --tool-command aleapp=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 29"
        ),
    },
    30: {
        "artifact_family": "mobile-app-export",
        "runner_group_item": 86,
        "trusted_tools": ["apktool/aapt/jadx", "ALEAPP", "Mobile Verification Toolkit", "Magnet AXIOM"],
        "rapid_output_hint": "rapidtriage artifacts <apk-or-app-data-root> --kind android-apk --kind android --output rapid-android-app.json",
        "cross_tool_template": (
            "rapidtriage cross-tool-validate --rapid-output rapid-android-app.json "
            "--reference-output apktool=<apktool-aapt-jadx-normalized.csv> --reference-output aleapp=<ALEAPP-app-data.csv> "
            "--source-evidence <APK-or-app-data-root> --tool-version apktool=<version> --tool-command apktool=<command> "
            "--independent-report <review.md> --corpus-scope <scope> --backlog-item 30"
        ),
    },
}


def trusted_diff_runner_hint(item_number: int) -> dict[str, object]:
    hint = TRUSTED_DIFF_RUNNER_HINTS_BY_ITEM.get(item_number)
    if not hint:
        return {}
    return {
        "profile_version": "trusted-diff-runner-hint-v1",
        "artifact_family": hint["artifact_family"],
        "validation_diff_runner_group_item": hint["runner_group_item"],
        "trusted_tools": list(hint["trusted_tools"]),
        "rapid_output_hint": hint["rapid_output_hint"],
        "cross_tool_template": hint["cross_tool_template"],
        "preflight_command": "rapidtriage validation-diff-runners --json",
        "claim_rule": "Runner hints prepare validation only; they do not pass trusted-diff gates until outputs and signoff are attached.",
    }

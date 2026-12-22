"""Deployment gaps, release requirements, support terms and required documents."""

from __future__ import annotations

from ..forensic_accuracy import build_accuracy_gate
from .constants import DEPLOYMENT_OPERATIONS_GAP_IDS


def build_deployment_operations_assessment() -> dict[str, object]:
    return {
        "status": "repo-evidence-and-operator-gates-present",
        "commercial_gap_ids": DEPLOYMENT_OPERATIONS_GAP_IDS,
        "core_accuracy_gates": deployment_operations_core_accuracy_gates(),
        "code_owned_items": ["#104", "#105", "#106", "#107", "#108", "#110", "#111", "#112", "#113", "#115", "#116", "#117", "#118", "#119", "#120"],
        "external_operator_items": ["#101", "#102", "#103", "#109", "#114"],
        "release_guidance": [
            "Attach signing/notarization/package smoke evidence before claiming native installer parity.",
            "Keep telemetry and crash reporting local-only unless a separately reviewed enterprise service is deployed.",
            "Run backup/restore, dependency monitoring, validation package, benchmark, and smoke checks for each release.",
        ],
    }


def deployment_operations_core_accuracy_gates() -> list[dict[str, object]]:
    checks_by_item = {
        101: ["windows installer target declared", "authenticode evidence requirement recorded", "timestamp authority requirement recorded", "windows smoke test requirement recorded", "external signing blocker disclosed"],
        102: ["macos package target declared", "codesign evidence requirement recorded", "notarization requirement recorded", "gatekeeper smoke requirement recorded", "external notarization blocker disclosed"],
        103: ["linux package targets declared", "portable zip or python distribution generated", "dependency inventory generated", "linux smoke requirement recorded", "package wrapper blocker disclosed"],
        104: ["update manifest generated", "artifact hashes recorded", "enterprise disable recorded", "rollback guidance recorded", "public hosting/signing blocker disclosed"],
        105: ["local crash report written", "sensitive context redacted", "runtime metadata captured", "no-upload policy recorded", "operator export limitation disclosed"],
        106: ["local telemetry recording state recorded", "evidence/crash upload disabled recorded", "localhost default recorded", "remote auth token requirement recorded", "local-only limitation disclosed"],
        107: ["license requirement state recorded", "offline license hash captured when present", "network activation disabled recorded", "evidence-touch false recorded", "paid activation blocker disclosed"],
        108: ["role matrix emitted", "active role evaluated", "active permissions emitted", "export controls recorded", "per-action enforcement blocker disclosed"],
        109: ["multi-user disabled state recorded", "network guardrails emitted", "identity provider requirement recorded", "locking/conflict requirement recorded", "security review blocker disclosed"],
        110: ["audit trail scope recorded", "recorded fields listed", "tamper evidence linkage recorded", "identity model caveat recorded", "multi-user conflict blocker disclosed"],
        111: ["backup manifest generated", "database hashes captured", "schema inventory captured", "restore hash verified", "migration rehearsal requirement recorded"],
        112: ["release notes template packaged", "known limits section required", "validation state section required", "migration notes section required", "CI changelog blocker disclosed"],
        113: ["LTS policy document packaged", "hotfix criteria documented", "backport validation documented", "emergency patch gate documented", "operator maintenance blocker disclosed"],
        114: ["support SLA document packaged", "severity levels emitted", "response targets emitted", "secure intake requirement emitted", "staffed support blocker disclosed"],
        115: ["training curriculum packaged", "analyst curriculum documented", "admin curriculum documented", "validation exercise documented", "training delivery blocker disclosed"],
        116: ["quickstart lab documented", "sample workflow command recorded", "ingest/search/review/report steps documented", "bundle verification documented", "real training run blocker disclosed"],
        117: ["admin guide packaged", "install/update guidance documented", "auth/network guidance documented", "backup/restore guidance documented", "deployment proof blocker disclosed"],
        118: ["security baseline emitted", "auth/network hardening documented", "export rendering safety documented", "crash redaction documented", "independent AppSec blocker disclosed"],
        119: ["preview sandboxing documented", "active content blocking documented", "parser crash isolation documented", "hostile evidence guidance documented", "OS sandbox blocker disclosed"],
        120: ["dependency inventory emitted", "vulnerability scan attempted", "release blocking policy recorded", "dependency monitoring script packaged", "CI scheduled scan blocker disclosed"],
    }
    return [
        build_accuracy_gate(
            number,
            satisfied_checks=checks,
            evidence_refs=["rapidtriage validation deployment_operations_assessment"],
        )
        for number, checks in checks_by_item.items()
    ]


def build_commercial_gap_assessment() -> list[dict[str, object]]:
    return [
        {
            "area": "native-evidence-acquisition",
            "severity": "high",
            "current_status": "E01/Ex01 direct extraction works only when external libewf/Sleuth Kit tools are present; other image families are detected with guidance.",
            "needed_for_commercial_parity": "Read-only native or orchestrated handling for raw/split images, AD1/L01/Lx01, AFF/AFF4, VHD/VHDX, VMDK, VDI, XVA, QCOW/QCOW2, ISO, DMG, WIM/SWM, and reliable partition/filesystem selection.",
            "operator_workaround": "Mount or export with validated forensic tooling and scan the resulting folder.",
        },
        {
            "area": "binary-windows-artifact-depth",
            "severity": "high",
            "current_status": "EVTX native scanning is partial but now preserves common BinXML scalar values, SIDs, TemplateInstance IDs, message-rendering provenance, native chunk structure rows, and cautious slack/deleted/corrupt record candidate metadata; MFT/USN support includes imports plus bounded native inventory/USN record recovery; registry/OS-account support includes exports, inventory-level native hive parsing, hbin-aware bounded key-tree rows, key/value recovery candidates, SAM account/RID candidates, service/mounted-device/LSA/privilege export rows, and first-pass NTUSER/UsrClass user-activity pivots; execution support includes Amcache/ShimCache/BAM/UserAssist exports, native Amcache path/hash candidates, SRUM imports, and SRUDB table/string pivots; Windows.edb includes direct ESE header and bounded string-pivot inventory but not full table decoding.",
            "needed_for_commercial_parity": "Full EVTX BinXML/provider message resource rendering, native Registry hive transaction-log replay, deep NTUSER.DAT/UsrClass.dat binary value decoding and deleted-value testimony validation, full SAM F/V and SECURITY secret decoding, native Amcache/ShimCache/BAM binary decoding, SRUDB ESE table/page row decoding, Windows.edb ESE, $MFT, $UsnJrnl, JumpList, ShellBags, and Prefetch parsers with validation corpora.",
            "operator_workaround": "Import exports from trusted tools such as EvtxECmd, Hayabusa, Chainsaw, Velociraptor, PECmd, MFTECmd, and SRUM/EDB export utilities.",
        },
        {
            "area": "mobile-cloud-memory-depth",
            "severity": "high",
            "current_status": "APK triage includes permissions, dex/native inventory, and bounded string/URL/IP pivots; cloud export imports, Volatility-style output imports, and bounded direct memory dump indicator scans exist; direct acquisition and deep native analysis are not implemented.",
            "needed_for_commercial_parity": "Vendor package importers, app database parsers, direct cloud/API acquisition workflows, full raw memory process reconstruction, validated BitLocker key workflows, and malware process scoring.",
            "operator_workaround": "Use Cellebrite/XRY/GrayKey/AXIOM/cloud provider exports and Volatility outputs, then import the resulting folder/files; validate direct memory string/key candidates before reporting.",
        },
        {
            "area": "cross-platform-release",
            "severity": "medium",
            "current_status": "Source/wheel build and launchers exist, but signed Windows/macOS installers and notarization are outside the repo.",
            "needed_for_commercial_parity": "Signed installers, notarized macOS packages, update channel, repeatable release artifacts, and fresh-machine test evidence.",
            "operator_workaround": "Run fresh-machine smoke tests and distribute through an internally controlled packaging process.",
        },
        {
            "area": "legal-validation-support",
            "severity": "medium",
            "current_status": "Validation package and deterministic fixtures exist, but independent legal validation, training, and SLA are operator-owned.",
            "needed_for_commercial_parity": "Third-party validation datasets, documented support process, training material, release notes, and escalation SLA.",
            "operator_workaround": "Attach validation output, benchmark output, known limitations, and analyst verification notes to every internal release.",
        },
    ]


def build_recommended_commands() -> list[dict[str, str]]:
    return [
        {"name": "unit-tests", "command": "python -m unittest discover -s tests"},
        {"name": "compile", "command": "python -m compileall -q rapidtriage"},
        {"name": "web-console-build", "command": "cd frontend && npm ci && npm run build"},
        {"name": "build", "command": "python -m build --wheel --sdist"},
        {"name": "release-zip", "command": "python scripts/build-release.py --output-dir release"},
        {"name": "windows-signature-verify", "command": "Get-AuthenticodeSignature .\\release\\*.exe | Format-List"},
        {"name": "macos-notarization-verify", "command": "codesign --verify --deep --strict APP && spctl --assess --type execute APP"},
        {"name": "doctor", "command": "rapidtriage doctor --json"},
        {"name": "sample", "command": "rapidtriage sample --run --overwrite --read-only --json"},
        {
            "name": "benchmark",
            "command": "rapidtriage benchmark --output-dir ./release-benchmark --file-count 1000 --overwrite --json",
        },
        {
            "name": "validation-package",
            "command": "rapidtriage validation --output-dir ./release-validation --overwrite --json",
        },
        {
            "name": "windows-smoke-test",
            "command": ".\\scripts\\windows\\smoke-test-rapidtriage.ps1",
        },
        {
            "name": "macos-linux-smoke-test",
            "command": "sh scripts/smoke-test-rapidtriage.sh",
        },
        {
            "name": "release-checksums",
            "command": "python scripts/build-release.py --output-dir release",
        },
        {
            "name": "verify-release-checksums",
            "command": "python scripts/build-release.py --output-dir release --verify",
        },
        {
            "name": "smoke-summary",
            "command": "python scripts/summarize-smoke.py ./rapidtriage-macos-linux-smoke",
        },
        {
            "name": "release-evidence",
            "command": "python scripts/verify-release-evidence.py --release-dir release --validation-dir release-validation --benchmark-dir release-benchmark --smoke-dir rapidtriage-windows-smoke --smoke-dir rapidtriage-macos-linux-smoke --require-smoke-platform windows --require-smoke-platform macos-linux",
        },
    ]


def build_release_artifact_requirements() -> list[dict[str, object]]:
    return [
        {
            "id": "windows-installer",
            "platform": "windows",
            "required_evidence": [
                "installer_or_portable_zip_sha256",
                "authenticode_signature_status",
                "timestamp_authority",
                "fresh_windows_smoke_test",
            ],
            "operator_owned": True,
            "release_gate": "must-pass-before-public-release",
        },
        {
            "id": "macos-app-or-package",
            "platform": "macos",
            "required_evidence": [
                "artifact_sha256",
                "codesign_verify_output",
                "notarization_ticket_or_staple_output",
                "gatekeeper_assessment",
                "fresh_macos_smoke_test",
            ],
            "operator_owned": True,
            "release_gate": "must-pass-before-public-release",
        },
        {
            "id": "source-wheel-sdist",
            "platform": "cross-platform",
            "required_evidence": [
                "wheel_sha256",
                "sdist_sha256",
                "python_version",
                "dependency_inventory",
                "unit_test_output",
            ],
            "operator_owned": False,
            "release_gate": "required-for-internal-release",
        },
    ]


def build_support_sla_template() -> dict[str, object]:
    return {
        "status": "documented-template",
        "document": "docs/rapidtriage-support-sla.md",
        "severity_levels": [
            {
                "level": "sev1",
                "example": "data loss, evidence mutation risk, crash blocking urgent case",
                "target_response": "4 business hours",
                "patch_target": "emergency hotfix or validated workaround",
            },
            {
                "level": "sev2",
                "example": "parser regression or incorrect high-value artifact field",
                "target_response": "1 business day",
                "patch_target": "next hotfix after fixture and validation note",
            },
            {
                "level": "sev3",
                "example": "usability issue, missing parser coverage, documentation gap",
                "target_response": "3 business days",
                "patch_target": "next regular release",
            },
            {
                "level": "sev4",
                "example": "feature request or training question",
                "target_response": "5 business days",
                "patch_target": "roadmap review",
            },
        ],
        "required_channels": ["support_contact", "secure_evidence-sharing_process", "release_notes", "known_limitations_update"],
        "required_intake": ["version", "release_manifest", "doctor_json", "minimal_reproduction", "crash_report_or_logs", "evidence_type_without_raw_evidence"],
        "emergency_patch_policy": "Do not claim a parser fix as report-grade until a fixture and validation note are attached.",
    }


def build_required_documents() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "purpose": "Install, run, evidence support, and command entry points."},
        {"path": "docs/rapidtriage-user-guide.md", "purpose": "Analyst workflow and limitations from a user view."},
        {"path": "docs/rapidtriage-known-limitations.md", "purpose": "Clear non-claims and parser/acquisition gaps."},
        {"path": "docs/rapidtriage-parser-coverage.md", "purpose": "Implemented artifact and extension coverage."},
        {
            "path": "docs/rapidtriage-core-forensics-accuracy-profiles.md",
            "purpose": "#1-#120 parser/legal/operations accuracy profile gates and pass/fail evidence requirements.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-001-005-validation.md",
            "purpose": "#1-#5 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-006-010-validation.md",
            "purpose": "#6-#10 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-011-015-validation.md",
            "purpose": "#11-#15 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-016-020-validation.md",
            "purpose": "#16-#20 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-021-025-validation.md",
            "purpose": "#21-#25 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-026-030-validation.md",
            "purpose": "#26-#30 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-031-040-validation.md",
            "purpose": "#31-#40 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-041-050-validation.md",
            "purpose": "#41-#50 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-051-060-validation.md",
            "purpose": "#51-#60 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-061-070-validation.md",
            "purpose": "#61-#70 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-071-080-validation.md",
            "purpose": "#71-#80 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-081-090-validation.md",
            "purpose": "#81-#90 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-091-100-validation.md",
            "purpose": "#91-#100 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {
            "path": "docs/rapidtriage-core-forensics-101-120-validation.md",
            "purpose": "#101-#120 internal fixture validation manifest and commercial-readiness attachment workflow.",
        },
        {"path": "docs/rapidtriage-release-checklist.md", "purpose": "Repeatable release verification checklist."},
        {"path": "docs/rapidtriage-release-notes-template.md", "purpose": "Release communication template."},
        {"path": "docs/rapidtriage-support-sla.md", "purpose": "Support severity, escalation, secure evidence intake, and patch target template."},
        {"path": "docs/rapidtriage-lts-hotfix-policy.md", "purpose": "LTS branch and emergency hotfix policy."},
        {"path": "docs/rapidtriage-training-curriculum.md", "purpose": "Analyst/admin training labs and validation exercises."},
        {"path": "docs/rapidtriage-admin-deployment-guide.md", "purpose": "Enterprise deployment, backup, update, and hardening guide."},
        {"path": "docs/rapidtriage-output-schemas.md", "purpose": "Machine-readable output contracts."},
        {"path": "docs/rapidtriage-score-improvement-plan.md", "purpose": "Score target rationale and remaining external work."},
    ]


def build_known_limits() -> list[str]:
    return [
        "RapidTriage is still a triage/review tool, not a full AXIOM/WISDOM replacement.",
        "Native acquisition, deep carving, signed installers, and legal validation require external release processes.",
        "Some direct image formats are detected but require mounting/exporting or external tools before scanning.",
        "OCR, perceptual hashing, APK risk flags, memory imports, and cloud imports are analyst triage aids.",
    ]

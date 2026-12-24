"""APK contents: manifest, permissions, entry hashes, signing inventory, string pivots and risk."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
import zipfile

from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS, TextTooLarge, read_zip_member
from ...core.safe_xml import UnsafeXmlError, safe_xml_fromstring
from .._shared import local_name
from .constants import (
    ANDROID_NAMESPACE,
    ANDROID_NATIVE_CAPABILITIES,
    APK_ENTRY_HASH_LIMIT,
    APK_STRING_SCAN_LIMIT,
    APK_SUSPICIOUS_STRING_TERMS,
    DANGEROUS_PERMISSION_KEYWORDS,
    IP_RE,
    URL_RE,
)
from .reporting import android_report_grade_assessment, android_validation_matrix

SU_COMMAND_RE = re.compile(r"(?<![0-9a-z_])su(?![0-9a-z_])")


def parse_apk_zip(archive: zipfile.ZipFile) -> dict[str, object]:
    names = archive.namelist()
    dex_entries = sorted(name for name in names if name.endswith(".dex"))
    native_libraries = sorted(name for name in names if name.startswith("lib/") and name.endswith(".so"))
    certificate_entries = sorted(name for name in names if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")))
    unreadable_entries: set[str] = set()
    signing_inventory = build_apk_signing_inventory(archive, names, unreadable_entries)
    manifest = parse_manifest(archive, unreadable_entries)
    permissions = sorted(manifest.get("permissions", []))
    string_pivots = scan_apk_string_pivots(archive, [*dex_entries, *native_libraries], unreadable_entries)
    risk_flags = build_risk_flags(
        permissions=permissions,
        dex_entries=dex_entries,
        native_libraries=native_libraries,
        certificate_entries=certificate_entries,
        manifest_format=str(manifest.get("manifest_format", "")),
        string_pivots=string_pivots,
        accessibility_service=bool(manifest.get("declares_accessibility_service")),
    )
    validation_checks = apk_validation_checks(names, manifest, permissions, dex_entries, certificate_entries)
    apk_profile = build_apk_analysis_profile(
        names=names,
        manifest=manifest,
        permissions=permissions,
        dex_entries=dex_entries,
        native_libraries=native_libraries,
        certificate_entries=certificate_entries,
        signing_inventory=signing_inventory,
        string_pivots=string_pivots,
    )
    entry_hashes = apk_entry_hashes(
        archive, [*dex_entries[:25], *native_libraries[:25], *certificate_entries[:10]], unreadable_entries
    )
    return {
        "valid_zip": True,
        **({"unreadable_entries": sorted(unreadable_entries)} if unreadable_entries else {}),
        "zip_entry_count": len(names),
        "dex_count": len(dex_entries),
        "dex_entries": dex_entries[:25],
        "native_library_count": len(native_libraries),
        "native_libraries": native_libraries[:25],
        "certificate_entries": certificate_entries[:10],
        "apk_signing_inventory": signing_inventory,
        "entry_hashes": entry_hashes,
        "native_architectures": native_architectures(native_libraries),
        "permissions": permissions,
        "dangerous_permissions": dangerous_permissions(permissions),
        "string_pivots": string_pivots,
        "risk_flags": risk_flags,
        "risk_score": score_risk(risk_flags, permissions, native_libraries, dex_entries, string_pivots),
        "apk_analysis_profile": apk_profile,
        "validation_checks": validation_checks,
        "android_validation_matrix": android_validation_matrix(validation_checks),
        "android_report_grade_assessment": android_report_grade_assessment(["#30"]),
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#30"],
        "android_native_capabilities": dict(ANDROID_NATIVE_CAPABILITIES),
        "commercial_grade_blockers": apk_blockers(),
        **manifest,
    }


def read_apk_entry(archive: zipfile.ZipFile, entry: str, unreadable_entries: set[str]) -> bytes | None:
    """The bytes of one entry; a damaged, encrypted or oversized one is added to ``unreadable_entries`` and skipped."""
    try:
        return read_zip_member(archive, entry)
    except ZIP_MEMBER_ERRORS:
        unreadable_entries.add(entry)
        return None


def hash_apk_entry(archive: zipfile.ZipFile, entry: str) -> tuple[int, str]:
    """``(size, SHA-256)`` of one entry, read in pieces because native libraries are large."""
    if archive.getinfo(entry).file_size > APK_ENTRY_HASH_LIMIT:
        raise TextTooLarge(entry)
    digest = hashlib.sha256()
    size = 0
    with archive.open(entry) as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def parse_manifest(archive: zipfile.ZipFile, unreadable_entries: set[str]) -> dict[str, object]:
    if "AndroidManifest.xml" not in archive.namelist():
        return {"manifest_format": "missing", "package": "", "permissions": []}
    raw = read_apk_entry(archive, "AndroidManifest.xml", unreadable_entries)
    if raw is None:
        return {"manifest_format": "unreadable", "package": "", "permissions": []}
    text = decode_text_manifest(raw)
    if not text:
        return {
            "manifest_format": "binary-or-unsupported",
            "package": "",
            "permissions": [],
            "raw_manifest_preview": raw[:80].hex(),
        }
    try:
        root = safe_xml_fromstring(text)
    except (ET.ParseError, UnsafeXmlError):
        return {
            "manifest_format": "text-unparseable",
            "package": "",
            "permissions": [],
            "raw_manifest_preview": text[:400],
        }
    package = root.attrib.get("package", "")
    permissions = []
    uses_features = []
    components: dict[str, list[dict[str, str]]] = {
        "activity": [],
        "service": [],
        "receiver": [],
        "provider": [],
    }
    for element in root.iter():
        tag = local_name(element.tag)
        if tag in {"uses-permission", "uses-permission-sdk-23"}:
            name = element.attrib.get(f"{ANDROID_NAMESPACE}name") or element.attrib.get("name")
            if name:
                permissions.append(name)
            continue
        if tag == "uses-feature":
            name = element.attrib.get(f"{ANDROID_NAMESPACE}name") or element.attrib.get("name")
            if name:
                uses_features.append(name)
            continue
        if tag in components:
            components[tag].append(component_summary(element))
            continue
    uses_sdk = next((element for element in root.iter() if local_name(element.tag) == "uses-sdk"), None)
    application = next((element for element in root.iter() if local_name(element.tag) == "application"), None)
    return {
        "manifest_format": "xml",
        "package": package,
        "version_name": root.attrib.get(f"{ANDROID_NAMESPACE}versionName", ""),
        "version_code": root.attrib.get(f"{ANDROID_NAMESPACE}versionCode", ""),
        "min_sdk": sdk_attr(uses_sdk, "minSdkVersion"),
        "target_sdk": sdk_attr(uses_sdk, "targetSdkVersion"),
        "application_label": sdk_attr(application, "label"),
        "permissions": permissions,
        # WHY: in the manifest format the app's service demands this permission; the app itself never requests it.
        "declares_accessibility_service": any(
            item["permission"].endswith("BIND_ACCESSIBILITY_SERVICE") for item in components["service"]
        ),
        "uses_features": sorted(uses_features)[:50],
        "components": {key: value[:50] for key, value in components.items()},
        "component_counts": {key: len(value) for key, value in components.items()},
        "raw_manifest_preview": text[:400],
    }


def decode_text_manifest(raw: bytes) -> str:
    for encoding in ("utf-8", "utf-16"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        stripped = text.lstrip("\ufeff\x00\r\n\t ")
        if stripped.startswith("<"):
            return stripped
    return ""


def sdk_attr(element: ET.Element | None, name: str) -> str:
    if element is None:
        return ""
    return element.attrib.get(f"{ANDROID_NAMESPACE}{name}") or element.attrib.get(name, "")


def component_summary(element: ET.Element) -> dict[str, str]:
    return {
        "name": sdk_attr(element, "name"),
        "exported": sdk_attr(element, "exported"),
        "permission": sdk_attr(element, "permission"),
        "enabled": sdk_attr(element, "enabled"),
    }


def dangerous_permissions(permissions: list[str]) -> list[str]:
    hits = []
    for permission in permissions:
        suffix = permission.rsplit(".", 1)[-1]
        if suffix in DANGEROUS_PERMISSION_KEYWORDS:
            hits.append(permission)
    return hits


def build_risk_flags(
    *,
    permissions: list[str],
    dex_entries: list[str],
    native_libraries: list[str],
    certificate_entries: list[str],
    manifest_format: str,
    string_pivots: list[dict[str, str]],
    accessibility_service: bool = False,
) -> list[str]:
    flags: list[str] = []
    dangerous = dangerous_permissions(permissions)
    if dangerous:
        flags.append("dangerous-permissions")
    if any(permission.endswith("REQUEST_INSTALL_PACKAGES") for permission in permissions):
        flags.append("can-install-packages")
    if accessibility_service or any(permission.endswith("BIND_ACCESSIBILITY_SERVICE") for permission in permissions):
        flags.append("accessibility-service-capability")
    if any(permission.endswith("RECEIVE_BOOT_COMPLETED") for permission in permissions):
        flags.append("boot-persistence-capability")
    if len(dex_entries) > 1:
        flags.append("multiple-dex-files")
    if native_libraries:
        flags.append("native-code")
    if not certificate_entries:
        flags.append("missing-certificate-entry")
    if manifest_format != "xml":
        flags.append("manifest-not-decoded")
    if any(permission.endswith("READ_SMS") or permission.endswith("SEND_SMS") for permission in permissions):
        flags.append("sms-access")
    if any(permission.endswith("READ_CONTACTS") or permission.endswith("READ_CALL_LOG") for permission in permissions):
        flags.append("personal-data-access")
    pivot_types = {item["type"] for item in string_pivots}
    if "suspicious-string" in pivot_types:
        flags.append("suspicious-code-strings")
    if "url" in pivot_types or "ip" in pivot_types:
        flags.append("network-indicators")
    return flags


def build_apk_analysis_profile(
    *,
    names: list[str],
    manifest: dict[str, object],
    permissions: list[str],
    dex_entries: list[str],
    native_libraries: list[str],
    certificate_entries: list[str],
    signing_inventory: dict[str, object],
    string_pivots: list[dict[str, str]],
) -> dict[str, object]:
    pivot_counts: dict[str, int] = {}
    for pivot in string_pivots:
        pivot_type = str(pivot.get("type") or "")
        pivot_counts[pivot_type] = pivot_counts.get(pivot_type, 0) + 1
    return {
        "profile_version": "apk-analysis-profile-v1",
        "zip_entry_count": len(names),
        "manifest_format": str(manifest.get("manifest_format") or ""),
        "package": str(manifest.get("package") or ""),
        "permission_count": len(permissions),
        "dangerous_permission_count": len(dangerous_permissions(permissions)),
        "dex_count": len(dex_entries),
        "native_library_count": len(native_libraries),
        "certificate_entry_count": len(certificate_entries),
        "signing_block_entry_count": int(signing_inventory.get("entry_count") or 0),
        "signing_inventory_status": str(signing_inventory.get("validation_status") or "review-required"),
        "string_pivot_counts": dict(sorted(pivot_counts.items())),
        "binary_manifest_decode_status": "decoded" if manifest.get("manifest_format") == "xml" else "not-decoded",
        "signature_chain_validation_status": "signature-entry-inventory-only",
        "dex_control_flow_status": "not-performed",
        "reporting_status": "apk-risk-inventory-validation-required",
    }


def apk_entry_hashes(archive: zipfile.ZipFile, entries: list[str], unreadable_entries: set[str]) -> list[dict[str, object]]:
    hashes: list[dict[str, object]] = []
    for entry in entries[:75]:
        try:
            size, sha256 = hash_apk_entry(archive, entry)
        except ZIP_MEMBER_ERRORS:
            unreadable_entries.add(entry)
            continue
        hashes.append({"entry": entry, "size": size, "sha256": sha256})
    return hashes


def build_apk_signing_inventory(archive: zipfile.ZipFile, names: list[str], unreadable_entries: set[str]) -> dict[str, object]:
    signing_entries = sorted(
        name
        for name in names
        if name.startswith("META-INF/")
        and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF", "MANIFEST.MF"))
    )
    entry_profiles: list[dict[str, object]] = []
    for entry in signing_entries[:25]:
        blob = read_apk_entry(archive, entry, unreadable_entries)
        if blob is None:
            continue
        upper = entry.upper()
        if upper.endswith((".RSA", ".DSA", ".EC")):
            entry_type = "signature-block"
        elif upper.endswith(".SF"):
            entry_type = "signature-file"
        elif upper.endswith("MANIFEST.MF"):
            entry_type = "jar-manifest"
        else:
            entry_type = "other-meta-inf"
        entry_profiles.append(
            {
                "entry": entry,
                "entry_type": entry_type,
                "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
            }
        )
    entry_types = sorted({str(profile.get("entry_type")) for profile in entry_profiles})
    return {
        "profile_version": "apk-signing-inventory-v1",
        "entry_count": len(entry_profiles),
        "entry_types": entry_types,
        "entries": entry_profiles,
        "signature_block_present": any(profile.get("entry_type") == "signature-block" for profile in entry_profiles),
        "signature_file_present": any(profile.get("entry_type") == "signature-file" for profile in entry_profiles),
        "jar_manifest_present": any(profile.get("entry_type") == "jar-manifest" for profile in entry_profiles),
        "certificate_chain_parsed": False,
        "signer_lineage_verified": False,
        "validation_status": "entry-inventory-ready" if entry_profiles else "missing-or-v2-v3-only-review-required",
        "required_before_report": [
            "verify signer certificate chain and APK signing scheme with apksigner or apkanalyzer",
            "compare signer digest, certificate subject, and signing lineage against trusted tool output",
            "do not infer APK trust or malware status from META-INF entry presence alone",
        ],
    }


def native_architectures(native_libraries: list[str]) -> list[str]:
    architectures = set()
    for entry in native_libraries:
        parts = entry.split("/")
        if len(parts) >= 3 and parts[0] == "lib":
            architectures.add(parts[1])
    return sorted(architectures)


def apk_validation_checks(
    names: list[str],
    manifest: dict[str, object],
    permissions: list[str],
    dex_entries: list[str],
    certificate_entries: list[str],
) -> dict[str, object]:
    components = manifest.get("component_counts")
    return {
        "valid_zip": True,
        "manifest_present": "AndroidManifest.xml" in names,
        "manifest_decoded": manifest.get("manifest_format") == "xml",
        "package_present": bool(manifest.get("package")),
        "dex_present": bool(dex_entries),
        "certificate_entry_present": bool(certificate_entries),
        "permission_count": len(permissions),
        "component_counts": components if isinstance(components, dict) else {},
        "binary_manifest_decoder_available": False,
        "commercial_validation_corpus": False,
    }


def apk_blockers() -> list[str]:
    return [
        "Binary AndroidManifest.xml is not fully decoded without an external validated decoder.",
        "DEX bytecode is scanned for bounded strings only; code flow, packed payloads, and native behavior are not analyzed.",
        "Signature/certificate trust, malware verdicts, and app-specific data schemas require independent validated tooling.",
    ]


def scan_apk_string_pivots(archive: zipfile.ZipFile, entries: list[str], unreadable_entries: set[str]) -> list[dict[str, str]]:
    pivots: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in entries[:50]:
        try:
            with archive.open(entry) as handle:
                blob = handle.read(APK_STRING_SCAN_LIMIT)
        except ZIP_MEMBER_ERRORS:
            unreadable_entries.add(entry)
            continue
        lowered_text = blob.decode("latin-1", errors="ignore").lower()
        for term in APK_SUSPICIOUS_STRING_TERMS:
            # WHY: "su" is also part of result and issue, which the string table of every DEX format file contains.
            found = SU_COMMAND_RE.search(lowered_text) if term == "su" else term.lower() in lowered_text
            if found:
                add_pivot(pivots, seen, entry, "suspicious-string", term)
        for match in URL_RE.finditer(blob):
            add_pivot(pivots, seen, entry, "url", match.group(0).decode("latin-1", errors="ignore"))
        for match in IP_RE.finditer(blob):
            value = match.group(0).decode("ascii", errors="ignore")
            if valid_ipv4(value):
                add_pivot(pivots, seen, entry, "ip", value)
        if len(pivots) >= 50:
            break
    return pivots[:50]


def add_pivot(
    pivots: list[dict[str, str]],
    seen: set[tuple[str, str, str]],
    entry: str,
    pivot_type: str,
    value: str,
) -> None:
    key = (entry, pivot_type, value)
    if key in seen:
        return
    seen.add(key)
    pivots.append({"entry": entry, "type": pivot_type, "value": value})


def valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def score_risk(
    risk_flags: list[str],
    permissions: list[str],
    native_libraries: list[str],
    dex_entries: list[str],
    string_pivots: list[dict[str, str]],
) -> int:
    score = len(dangerous_permissions(permissions)) * 8
    score += len(risk_flags) * 7
    if native_libraries:
        score += 10
    if len(dex_entries) > 1:
        score += 8
    score += min(20, len(string_pivots) * 3)
    return min(score, 100)

"""Installed-program state, KnownDLLs, PCA, FeatureUsage, RecentApps and taskbar pins."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from ..taskband import decode_taskband_value
from .constants import EXPLORER
from .rows import DepthRow
from .sources import KeySource
from .values import as_bytes, as_int, base_name, filetime_text, text

# HKCU\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps (Windows 10 1607-1709).
RECENT_APPS = r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps"
RECENT_ITEMS_SUBKEY = "RecentItems"
# Windows keeps at most 10 RecentItems per program; the cap only bounds a tampered subkey list.
MAX_RECENT_ITEMS_PER_APP = 64
FEATURE_USAGE_LABELS = {
    "appswitched": "작업 표시줄 앱 전환",
    "showjumpview": "점프 목록 열기",
    "applaunch": "작업 표시줄 고정 앱 실행",
    "appbadgeupdated": "앱 배지 갱신",
    "traybuttonclicked": "트레이 단추 클릭",
}
# KnownDLLs of a default Windows 10/11 install (x64; ARM64 adds the xtajit/wowarmhw entries).
# A value outside this list is a review lead (third-party or tampered KnownDLLs), not a verdict.
KNOWN_DLL_BASELINE = frozenset(
    name.casefold()
    for name in (
        "_wow64cpu.dll", "_wowarmhw.dll", "_xtajit.dll", "advapi32.dll", "clbcatq.dll", "combase.dll",
        "COMDLG32.dll", "coml2.dll", "DifxApi.dll", "gdi32.dll", "gdiplus.dll", "IMAGEHLP.dll",
        "IMM32.dll", "kernel32.dll", "MSCTF.dll", "MSVCRT.dll", "NORMALIZ.dll", "NSI.dll", "ole32.dll",
        "OLEAUT32.dll", "PSAPI.DLL", "rpcrt4.dll", "sechost.dll", "Setupapi.dll", "SHCORE.dll",
        "SHELL32.dll", "SHLWAPI.dll", "user32.dll", "WLDAP32.dll", "wow64.dll", "wow64base.dll",
        "wow64con.dll", "wow64cpu.dll", "wow64win.dll", "WS2_32.dll", "xtajit.dll", "xtajit64.dll",
        "xtajit64se.dll",
        "wowarmhw.dll", "lz32.dll", "url.dll", "urlmon.dll", "wininet.dll", "wintrust.dll",
        "crypt32.dll", "gdi32full.dll", "msvcp_win.dll", "ucrtbase.dll", "kernelbase.dll",
        "ntdll.dll", "win32u.dll", "imagehlp.dll", "ws2_32.dll", "cfgmgr32.dll", "bcrypt.dll",
        "bcryptprimitives.dll", "shcore.dll", "windows.storage.dll", "profapi.dll", "powrprof.dll",
        "kernel.appcore.dll", "umpdc.dll", "msasn1.dll", "cryptbase.dll", "wldp.dll",
    )
)
KNOWN_DLL_DIRECTORY_VALUES = frozenset({"dlldirectory", "dlldirectory32", "dlldirectoryarm", "dlldirectorychpe32"})


def install_state_rows(source: KeySource) -> Iterable[DepthRow]:
    prefix = "Software\\" if source.hive_kind == "NTUSER" else ""
    bases = [f"{prefix}Microsoft\\Windows\\CurrentVersion\\App Paths"]
    if not prefix:
        bases.append(r"Wow6432Node\Microsoft\Windows\CurrentVersion\App Paths")
    for base in bases:
        parent = source.key(base)
        for app in source.subkeys(parent) if parent is not None else []:
            executable = text(app.values.get("")).strip().strip('"')
            yield DepthRow(
                "registry-install-state",
                "설치 상태(App Paths)",
                app,
                {
                    "state_source": "app-paths",
                    "state_source_label": "App Paths 등록",
                    "application_name": app.name,
                    "executable_path": executable,
                    "app_path_dir": text(app.values.get("Path")),
                    "display_name": app.name,
                    "wow6432": base.startswith("Wow6432Node"),
                },
                timestamp=app.last_written,
                timestamp_label="last_written" if app.last_written else "",
                preview=f"{app.name} → {executable}",
            )
    if prefix:
        return
    user_data = source.key(r"Microsoft\Windows\CurrentVersion\Installer\UserData")
    for sid_key in source.subkeys(user_data) if user_data is not None else []:
        products = source.key(f"{sid_key.rel}\\Products")
        for product in source.subkeys(products) if products is not None else []:
            properties = source.key(f"{product.rel}\\InstallProperties")
            if properties is None:
                continue
            values = properties.values
            name = text(values.get("DisplayName"))
            yield DepthRow(
                "registry-install-state",
                "설치 상태(MSI 제품)",
                properties,
                {
                    "state_source": "msi-product",
                    "state_source_label": "Windows Installer 제품",
                    "product_code": product.name,
                    "installer_sid": sid_key.name,
                    "display_name": name,
                    "application_name": name,
                    "display_version": text(values.get("DisplayVersion")),
                    "publisher": text(values.get("Publisher")),
                    "install_date": text(values.get("InstallDate")),
                    "install_location": text(values.get("InstallLocation")),
                    "install_source": text(values.get("InstallSource")),
                    "local_package": text(values.get("LocalPackage")),
                    "uninstall_string": text(values.get("UninstallString")),
                },
                timestamp=properties.last_written,
                timestamp_label="last_written" if properties.last_written else "",
                preview=f"{name or product.name} {text(values.get('DisplayVersion'))}".strip(),
            )


# ---------------------------------------------------------------------------
# Decoders: SYSTEM
# ---------------------------------------------------------------------------


def known_dll_rows(source: KeySource) -> Iterable[DepthRow]:
    ccs = source.control_set()
    key = source.key(f"{ccs}\\Control\\Session Manager\\KnownDLLs")
    if key is None:
        return
    for name, value in sorted(key.values.items(), key=lambda item: item[0].casefold()):
        dll = text(value).strip()
        directory = name.casefold() in KNOWN_DLL_DIRECTORY_VALUES
        in_baseline = directory or dll.casefold() in KNOWN_DLL_BASELINE
        flags = () if in_baseline else ("known-dll-not-in-baseline",)
        yield DepthRow(
            "registry-known-dll",
            "알려진 DLL(KnownDLLs)",
            key,
            {
                "value_name": name or "(default)",
                "dll_name": dll,
                "entry_kind": "directory" if directory else "dll",
                "in_default_baseline": in_baseline,
                "control_set": ccs,
                "baseline_note": "기본 목록에 없는 항목은 검토 단서입니다(서드파티·변조 가능성).",
            },
            timestamp=key.last_written,
            timestamp_label="last_written" if key.last_written else "",
            preview=f"{name} = {dll}",
            risk_flags=flags,
        )


def pca_registry_rows(source: KeySource) -> Iterable[DepthRow]:
    base = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant"
    for leaf, kind, label in (("Store", "pca-store", "PCA Store"), ("Persisted", "pca-persisted", "PCA Persisted")):
        key = source.key(f"{base}\\{leaf}")
        if key is None:
            continue
        for name, value in sorted(key.values.items()):
            if not name:
                continue
            data = as_bytes(value)
            yield DepthRow(
                "execution-pca",
                f"프로그램 호환성 도우미({label})",
                key,
                {
                    "source_kind": kind,
                    "source_kind_label": f"레지스트리 {label}",
                    "executable_path": name,
                    "executable_name": base_name(name),
                    "value_size": len(data) if data else None,
                    "value_sha256": hashlib.sha256(data).hexdigest() if data else "",
                    "evidence_note": "PCA 레지스트리 항목은 실행 시도 흔적입니다(키 마지막 기록 시각은 키 전체에 공통).",
                },
                timestamp=key.last_written,
                timestamp_label="last_written" if key.last_written else "",
                preview=name,
            )


def feature_usage_rows(source: KeySource) -> Iterable[DepthRow]:
    base = source.key(f"{EXPLORER}\\FeatureUsage")
    for feature in source.subkeys(base) if base is not None else []:
        label = FEATURE_USAGE_LABELS.get(feature.name.casefold(), feature.name)
        for name, value in sorted(feature.values.items()):
            if not name:
                continue
            count = value if isinstance(value, int) and 0 <= value <= 0xFFFFFFFF else None
            yield DepthRow(
                "execution-feature-usage",
                f"FeatureUsage({label})",
                feature,
                {
                    "feature": feature.name,
                    "feature_label": label,
                    "application": name,
                    "user": source.user,
                    "value_name": name,
                    "key_last_written_filetime": feature.last_written_filetime,
                    "executable_name": base_name(name) if "\\" in name else name,
                    "count": count,
                    "evidence_note": "횟수는 작업 표시줄 상호작용 누적 값이며 시각은 키 단위입니다.",
                },
                timestamp=feature.last_written,
                timestamp_label="last_written" if feature.last_written else "",
                preview=f"{label}: {name} ({count if count is not None else '-'}회)",
            )


def recent_apps_rows(source: KeySource) -> Iterable[DepthRow]:
    """``Search\\RecentApps``: one row per executed program and per file opened with it.

    Value names follow the documented RecentApps layout (``AppId``, ``AppPath``,
    ``LaunchCount``, ``LastAccessedTime`` on the program GUID subkey; ``Path``,
    ``DisplayName``, ``LastAccessedTime`` on ``RecentItems\\<GUID>``). The key is only
    written by Windows 10 1607-1709, so rows left behind on a newer build are stale.
    """
    base = source.key(RECENT_APPS)
    for app in source.subkeys(base) if base is not None else []:
        app_id = text(app.values.get("AppId"))
        app_path = text(app.values.get("AppPath"))
        launch_count = as_int(app.values.get("LaunchCount"))
        run_ticks = as_int(app.values.get("LastAccessedTime"))
        last_run_at = filetime_text(run_ticks) if run_ticks else ""
        items_key = next(
            (child for child in source.subkeys(app) if child.name.casefold() == RECENT_ITEMS_SUBKEY.casefold()),
            None,
        )
        all_items = source.subkeys(items_key) if items_key is not None else []
        items = all_items[:MAX_RECENT_ITEMS_PER_APP]
        identity = app_path or app_id or app.name
        common = {
            "user": source.user,
            "app_guid": app.name,
            "app_id": app_id,
            "source_kind": "recent-apps",
            "source_kind_label": "RecentApps(검색 최근 실행 앱)",
        }
        yield DepthRow(
            "recent-apps-entry",
            "RecentApps 실행 프로그램",
            app,
            {
                **common,
                "executable_path": app_path,
                "executable_name": base_name(identity),
                "launch_count": launch_count,
                "last_run_at": last_run_at,
                "last_run_filetime": str(run_ticks) if run_ticks else "",
                "recent_item_count": len(items),
                "recent_items_truncated": len(all_items) > MAX_RECENT_ITEMS_PER_APP,
                "key_last_written_at": app.last_written,
                "key_last_written_filetime": app.last_written_filetime,
                "evidence_note": (
                    "RecentApps는 Windows 10 1607~1709에서만 기록됩니다. LaunchCount·LastAccessedTime은 "
                    "UserAssist/Prefetch/Amcache와 교차 검증하십시오."
                ),
            },
            timestamp=last_run_at or app.last_written,
            timestamp_label=("last_run" if last_run_at else "last_written" if app.last_written else ""),
            preview=f"{base_name(identity)} ({launch_count if launch_count is not None else '-'}회)",
        )
        for item in items:
            item_path = text(item.values.get("Path"))
            display_name = text(item.values.get("DisplayName"))
            item_ticks = as_int(item.values.get("LastAccessedTime"))
            item_accessed_at = filetime_text(item_ticks) if item_ticks else ""
            yield DepthRow(
                "recent-apps-item",
                "RecentApps 최근 항목",
                item,
                {
                    **common,
                    "application": base_name(identity),
                    "item_guid": item.name,
                    "item_path": item_path,
                    "display_name": display_name,
                    "file_name": base_name(item_path) if item_path else display_name,
                    "last_accessed_at": item_accessed_at,
                    "last_accessed_filetime": str(item_ticks) if item_ticks else "",
                    "key_last_written_at": item.last_written,
                    "key_last_written_filetime": item.last_written_filetime,
                    "evidence_note": (
                        "해당 프로그램으로 연 파일입니다. 항목은 최대 10개까지만 유지되며 GUID 알파벳 순으로 "
                        "교체되므로 가장 최근 10개가 아닐 수 있습니다."
                    ),
                },
                timestamp=item_accessed_at or item.last_written,
                timestamp_label=("item_last_accessed" if item_accessed_at else "last_written" if item.last_written else ""),
                preview=item_path or display_name or item.name,
            )


def taskband_rows(source: KeySource) -> Iterable[DepthRow]:
    key = source.key(f"{EXPLORER}\\Taskband")
    if key is None:
        return
    for value_name, value in key.values.items():
        if value_name.casefold() not in {"favorites", "favoritesresolve"} or not isinstance(value, bytes):
            continue
        common = {"user": source.user, "value_name": value_name, "key_last_written_filetime": key.last_written_filetime}
        pins, coverage = decode_taskband_value(value_name, value)
        for fields in pins:
            yield DepthRow(
                "registry-taskband-pin",
                "작업 표시줄 고정 항목",
                key,
                {**common, **fields},
                timestamp=key.last_written,
                timestamp_label="last_written" if key.last_written else "",
                preview=str(fields["application"]),
            )
        # Every walk is disclosed: undecoded frames, a lost boundary or a cap leave fewer pins than entries.
        yield DepthRow(
            "registry-taskband-summary",
            "작업 표시줄 고정 항목 해석 요약",
            key,
            {**common, **coverage},
            preview=f"{value_name}: {coverage['pins_decoded']}/{coverage['frames_seen']} ({coverage['end_status']})",
        )

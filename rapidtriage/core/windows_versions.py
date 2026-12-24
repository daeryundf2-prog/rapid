"""The Windows version a registry ``ProductName`` and build number stand for."""

from __future__ import annotations

# WHY: evidence: Windows 11 still writes "Windows 10 ..." to ProductName; the build number tells them apart
# (https://learn.microsoft.com/en-us/answers/questions/555857/windows-11-product-name-in-registry).
WINDOWS_11_FIRST_BUILD = 22000


def windows_os_name(product_name: str, build: str) -> str:
    """``product_name`` with "Windows 10" corrected to "Windows 11" from build 22000 on; otherwise unchanged."""
    if product_name.startswith("Windows 10") and build.strip().isdecimal() and int(build) >= WINDOWS_11_FIRST_BUILD:
        return "Windows 11" + product_name[len("Windows 10") :]
    return product_name

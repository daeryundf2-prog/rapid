"""Create a private Windows directory even on Python versions without secure mkdir(0o700)."""

from __future__ import annotations

import errno
from pathlib import Path

_FILE_PERSISTENT_ACLS = 0x00000008
_SDDL_REVISION_1 = 1
_PRIVATE_DACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"


def mkdir_private(path: Path) -> None:
    """Create with the owner, Administrators, and SYSTEM ACL used by CPython's Windows mkdir."""
    import ctypes as c
    from ctypes import wintypes as w

    class SecurityAttributes(c.Structure):
        _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit_handle", w.BOOL)]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    volume_path = kernel.GetVolumePathNameW
    volume_path.argtypes = (w.LPCWSTR, w.LPWSTR, w.DWORD)
    volume_path.restype = w.BOOL
    volume_info = kernel.GetVolumeInformationW
    volume_info.argtypes = (w.LPCWSTR, w.LPWSTR, w.DWORD, w.LPDWORD, w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD)
    volume_info.restype = w.BOOL
    volume = c.create_unicode_buffer(32768)
    if not volume_path(str(path.parent), volume, len(volume)):
        raise c.WinError(c.get_last_error())
    flags = w.DWORD()
    if not volume_info(volume.value, None, 0, None, None, c.byref(flags), None, 0):
        raise c.WinError(c.get_last_error())
    if not flags.value & _FILE_PERSISTENT_ACLS:
        raise PermissionError(errno.EACCES, "report staging volume does not support persistent ACLs", str(path.parent))

    advapi = c.WinDLL("advapi32", use_last_error=True)
    parse_descriptor = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    parse_descriptor.argtypes = (w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), w.LPDWORD)
    parse_descriptor.restype = w.BOOL
    create_directory = kernel.CreateDirectoryW
    create_directory.argtypes = (w.LPCWSTR, c.POINTER(SecurityAttributes))
    create_directory.restype = w.BOOL
    free = kernel.LocalFree
    free.argtypes = (w.HLOCAL,)
    free.restype = w.HLOCAL

    descriptor = w.LPVOID()
    if not parse_descriptor(_PRIVATE_DACL, _SDDL_REVISION_1, c.byref(descriptor), None):
        raise c.WinError(c.get_last_error())
    try:
        attrs = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
        if not create_directory(str(path), c.byref(attrs)):
            raise c.WinError(c.get_last_error())
    finally:
        free(descriptor)

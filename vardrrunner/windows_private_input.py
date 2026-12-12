"""Create temporary input directories with an explicit Windows ACL."""

import ctypes
from ctypes import wintypes
from pathlib import Path
from uuid import uuid4


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("descriptor", ctypes.c_void_p),
        ("inherit", wintypes.BOOL),
    ]


def create_private_directory(root: Path, prefix: str) -> Path:
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)  # type: ignore[attr-defined]
    security = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)  # type: ignore[attr-defined]
    volume = ctypes.create_unicode_buffer(32768)
    flags = wintypes.DWORD()
    kernel.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    if not (
        kernel.GetVolumePathNameW(str(root), volume, len(volume))
        and kernel.GetVolumeInformationW(volume, None, 0, None, None, ctypes.byref(flags), None, 0)
        and flags.value & 0x8  # FS_PERSISTENT_ACLS
    ):
        raise OSError("Windows temporary input requires a volume with persistent ACLs")
    convert = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    descriptor = ctypes.c_void_p()
    # Protect the directory from inherited permissions. Files inherit owner and SYSTEM access.
    if not convert("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)", 1, ctypes.byref(descriptor), None):
        raise OSError("could not set permissions for Windows temporary input")
    try:
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        directory = root / (prefix + uuid4().hex)
        if not kernel.CreateDirectoryW(str(directory), ctypes.byref(attributes)):
            raise OSError("could not create a private Windows temporary directory")
        return directory
    finally:
        kernel.LocalFree(descriptor)

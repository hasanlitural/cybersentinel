"""Offline Windows Event Log API. No channel subscription or provider loading."""

import ctypes
import os
import stat
from collections.abc import Iterator
from pathlib import Path


def check(path: Path) -> None:
    if os.name != "nt":
        raise ValueError("Native EVTX requires Windows. Import a JSON export here.")
    if str(path).startswith(("//", chr(92) * 2)):
        raise ValueError("Choose a local EVTX file.")
    drive = ctypes.WinDLL("kernel32.dll", winmode=0x800).GetDriveTypeW
    drive.argtypes = [ctypes.c_wchar_p]
    drive.restype = ctypes.c_uint
    if drive(path.absolute().anchor) not in (2, 3, 6):
        raise ValueError("Choose an EVTX archive on a local data drive.")
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or info.st_size > 256 * 1024**2
    ):
        raise ValueError("Choose a regular EVTX file up to 256 MiB.")
    with path.open("rb") as stream:
        if stream.read(8) != b"ElfFile\x00":
            raise ValueError("Invalid EVTX signature.")


def records(path: Path, limit: int) -> Iterator[str]:
    check(path)
    from ctypes import wintypes as win

    # Restrict DLL resolution to the OS directory.
    api = ctypes.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)
    handle = win.HANDLE
    number = win.DWORD
    ref = ctypes.POINTER(number)
    query = api.EvtQuery
    query.argtypes = [handle, win.LPCWSTR, win.LPCWSTR, number]
    query.restype = handle
    advance = api.EvtNext
    advance.argtypes = [handle, number, ctypes.POINTER(handle), number, number, ref]
    advance.restype = win.BOOL
    render = api.EvtRender
    render.argtypes = [handle, handle, number, number, win.LPVOID, ref, ref]
    render.restype = win.BOOL
    close = api.EvtClose
    close.argtypes = [handle]
    close.restype = win.BOOL

    xml = ctypes.create_unicode_buffer(limit + 1)
    count, used, properties = number(), number(), number()
    event = handle()
    # EvtQueryFilePath | EvtQueryForwardDirection, local session only.
    result = query(None, str(path.absolute()), None, 0x102)
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        while True:
            if not advance(
                result, 1, ctypes.byref(event), 5000, 0, ctypes.byref(count)
            ):
                error = ctypes.get_last_error()
                if error == 259:  # ERROR_NO_MORE_ITEMS
                    return
                raise ctypes.WinError(error)
            try:
                # EvtRenderEventXml. Reject oversized records without reallocating.
                if not render(
                    None,
                    event,
                    1,
                    ctypes.sizeof(xml),
                    xml,
                    ctypes.byref(used),
                    ctypes.byref(properties),
                ):
                    error = ctypes.get_last_error()
                    if error == 122:
                        raise ValueError("EVTX record exceeds 65,536 UTF-16 units.")
                    raise ctypes.WinError(error)
                text = xml.value
            finally:
                close(event)
            yield text
    finally:
        close(result)

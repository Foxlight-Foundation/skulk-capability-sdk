"""Windows file custody, directory locks, and named-pipe local streams.

Mirrors the Rust shared kernel (`kernel/src/windows_os.rs`) and Skulk's Windows
runtime transport/file seams (`utils/_runtime_files_windows.py` and
`utils/_local_transport_windows.py`) using the Python standard library only.
"""

# ruff: noqa: E402
from __future__ import annotations

import sys

assert sys.platform == "win32"

import ctypes
import ctypes.wintypes as wt
import errno
import msvcrt
import os
import stat
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast, final

if TYPE_CHECKING:
    import asyncio
    from asyncio import windows_utils

type ClientConnected = Callable[
    [asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None] | None
]

_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"

_ERROR_ALREADY_EXISTS = 183
_ERROR_PIPE_BUSY = 231
_ERROR_LOCK_VIOLATION = 33
_ERROR_IO_PENDING = 997

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_READ_CONTROL = 0x00020000
_SYNCHRONIZE = 0x00100000
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_APPEND_DATA = 0x00000004
_FILE_GENERIC_READ = 0x00120089
_FILE_GENERIC_WRITE = 0x00120116

_FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
_CREATE_NEW = 1
_OPEN_EXISTING = 3
_OPEN_ALWAYS = 4

_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OVERLAPPED = 0x40000000
_FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000

_FILE_TYPE_DISK = 0x0001

_PIPE_ACCESS_DUPLEX = 0x00000003
_PIPE_TYPE_BYTE = 0x00000000
_PIPE_READMODE_BYTE = 0x00000000
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_PIPE_UNLIMITED_INSTANCES = 255
_PIPE_BUFFER_BYTES = 65536

_LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
_LOCKFILE_EXCLUSIVE_LOCK = 0x00000002

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_ADJUST_DEFAULT = 0x0080
_TOKEN_USER_CLASS = 1
_TOKEN_OWNER_CLASS = 4

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_SE_DACL_PROTECTED = 0x1000
_ACL_SIZE_INFORMATION = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_SDDL_REVISION_1 = 1

_BUSY_RETRY_FIRST_SECONDS = 0.001
_BUSY_RETRY_LONGEST_SECONDS = 0.05
_ACCEPT_RETRY_SECONDS = 0.1


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (
        ("nLength", wt.DWORD),
        ("lpSecurityDescriptor", wt.LPVOID),
        ("bInheritHandle", wt.BOOL),
    )


class _Overlapped(ctypes.Structure):
    _fields_ = (
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wt.DWORD),
        ("OffsetHigh", wt.DWORD),
        ("hEvent", wt.HANDLE),
    )


class _TokenOwner(ctypes.Structure):
    _fields_ = (("Owner", wt.LPVOID),)


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_INVALID_HANDLE = wt.HANDLE(-1).value

_kernel32.GetCurrentProcess.restype = wt.HANDLE
_kernel32.GetCurrentProcess.argtypes = ()
_kernel32.OpenProcess.restype = wt.HANDLE
_kernel32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
_kernel32.CloseHandle.restype = wt.BOOL
_kernel32.CloseHandle.argtypes = (wt.HANDLE,)
_kernel32.LocalFree.restype = wt.LPVOID
_kernel32.LocalFree.argtypes = (wt.LPVOID,)
_kernel32.GetFileType.restype = wt.DWORD
_kernel32.GetFileType.argtypes = (wt.HANDLE,)
_kernel32.CreateDirectoryW.restype = wt.BOOL
_kernel32.CreateDirectoryW.argtypes = (
    wt.LPCWSTR,
    ctypes.POINTER(_SecurityAttributes),
)
_kernel32.CreateFileW.restype = wt.HANDLE
_kernel32.CreateFileW.argtypes = (
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ctypes.c_void_p,
    wt.DWORD,
    wt.DWORD,
    wt.HANDLE,
)
_kernel32.CreateNamedPipeW.restype = wt.HANDLE
_kernel32.CreateNamedPipeW.argtypes = (
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(_SecurityAttributes),
)
_kernel32.GetNamedPipeServerProcessId.restype = wt.BOOL
_kernel32.GetNamedPipeServerProcessId.argtypes = (wt.HANDLE, ctypes.POINTER(wt.ULONG))
_kernel32.LockFileEx.restype = wt.BOOL
_kernel32.LockFileEx.argtypes = (
    wt.HANDLE,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(_Overlapped),
)
_kernel32.UnlockFileEx.restype = wt.BOOL
_kernel32.UnlockFileEx.argtypes = (
    wt.HANDLE,
    wt.DWORD,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(_Overlapped),
)

_advapi32.OpenProcessToken.restype = wt.BOOL
_advapi32.OpenProcessToken.argtypes = (wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE))
_advapi32.GetTokenInformation.restype = wt.BOOL
_advapi32.GetTokenInformation.argtypes = (
    wt.HANDLE,
    wt.DWORD,
    wt.LPVOID,
    wt.DWORD,
    ctypes.POINTER(wt.DWORD),
)
_advapi32.SetTokenInformation.restype = wt.BOOL
_advapi32.SetTokenInformation.argtypes = (wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD)
_advapi32.ConvertSidToStringSidW.restype = wt.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = (wt.LPVOID, ctypes.POINTER(wt.LPWSTR))
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
    wt.LPCWSTR,
    wt.DWORD,
    ctypes.POINTER(wt.LPVOID),
    ctypes.POINTER(wt.ULONG),
)
_advapi32.GetSecurityInfo.restype = wt.DWORD
_advapi32.GetSecurityInfo.argtypes = (
    wt.HANDLE,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(wt.LPVOID),
    ctypes.POINTER(wt.LPVOID),
    ctypes.POINTER(wt.LPVOID),
    ctypes.POINTER(wt.LPVOID),
    ctypes.POINTER(wt.LPVOID),
)
_advapi32.GetSecurityDescriptorControl.restype = wt.BOOL
_advapi32.GetSecurityDescriptorControl.argtypes = (
    wt.LPVOID,
    ctypes.POINTER(wt.WORD),
    ctypes.POINTER(wt.DWORD),
)
_advapi32.GetAclInformation.restype = wt.BOOL
_advapi32.GetAclInformation.argtypes = (wt.LPVOID, wt.LPVOID, wt.DWORD, wt.DWORD)
_advapi32.GetAce.restype = wt.BOOL
_advapi32.GetAce.argtypes = (wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.LPVOID))

_get_current_process: Callable[[], int] = _kernel32.GetCurrentProcess
_open_process: Callable[..., int | None] = _kernel32.OpenProcess
_close_handle: Callable[[int], int] = _kernel32.CloseHandle
_local_free: Callable[[object], object] = _kernel32.LocalFree
_get_file_type: Callable[[int], int] = _kernel32.GetFileType
_create_directory: Callable[..., int] = _kernel32.CreateDirectoryW
_create_file: Callable[..., int | None] = _kernel32.CreateFileW
_create_named_pipe: Callable[..., int | None] = _kernel32.CreateNamedPipeW
_get_server_process_id: Callable[..., int] = _kernel32.GetNamedPipeServerProcessId
_lock_file_ex: Callable[..., int] = _kernel32.LockFileEx
_unlock_file_ex: Callable[..., int] = _kernel32.UnlockFileEx

_open_process_token: Callable[..., int] = _advapi32.OpenProcessToken
_get_token_information: Callable[..., int] = _advapi32.GetTokenInformation
_set_token_information: Callable[..., int] = _advapi32.SetTokenInformation
_sid_to_string: Callable[..., int] = _advapi32.ConvertSidToStringSidW
_sddl_to_sd: Callable[..., int] = (
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
)
_get_security_info: Callable[..., int] = _advapi32.GetSecurityInfo
_get_sd_control: Callable[..., int] = _advapi32.GetSecurityDescriptorControl
_get_acl_info: Callable[..., int] = _advapi32.GetAclInformation
_get_ace: Callable[..., int] = _advapi32.GetAce

_account_sid: str | None = None


def _sid_text(sid_ptr: int) -> str | None:
    if not sid_ptr:
        return None
    text_ptr = wt.LPWSTR()
    if not _sid_to_string(sid_ptr, ctypes.byref(text_ptr)):
        return None
    try:
        return text_ptr.value
    finally:
        _local_free(text_ptr)


def _process_sid(process_handle: int) -> str:
    token = wt.HANDLE()
    if not _open_process_token(process_handle, _TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    token_value = token.value
    assert token_value is not None
    try:
        needed = wt.DWORD(0)
        _get_token_information(
            token_value, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
        )
        if needed.value == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(needed.value)
        if not _get_token_information(
            token_value, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        sid_ptr = ctypes.c_void_p.from_buffer(buf).value
        if sid_ptr is None:
            raise OSError("TokenUser returned null SID")
        text = _sid_text(sid_ptr)
        if not text:
            raise OSError("ConvertSidToStringSidW failed")
        return text
    finally:
        _close_handle(token_value)


def _ensure_default_token_owner() -> None:
    token = wt.HANDLE()
    if not _open_process_token(
        _get_current_process(),
        _TOKEN_QUERY | _TOKEN_ADJUST_DEFAULT,
        ctypes.byref(token),
    ):
        return
    token_value = token.value
    if token_value is None:
        return
    try:
        needed = wt.DWORD(0)
        _get_token_information(
            token_value, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
        )
        if needed.value == 0:
            return
        buf = ctypes.create_string_buffer(needed.value)
        if not _get_token_information(
            token_value, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            return
        sid_ptr = ctypes.c_void_p.from_buffer(buf).value
        if sid_ptr is None:
            return
        owner = _TokenOwner(sid_ptr)
        _set_token_information(
            token_value,
            _TOKEN_OWNER_CLASS,
            ctypes.byref(owner),
            ctypes.sizeof(_TokenOwner),
        )
    finally:
        _close_handle(token_value)


def this_account_sid() -> str:
    """Return this process's user SID and align TokenOwner to TokenUser once."""
    global _account_sid
    if _account_sid is None:
        _ensure_default_token_owner()
        _account_sid = _process_sid(_get_current_process())
    return _account_sid


_ensure_default_token_owner()


def _check_handle_acl(
    handle: int,
    *,
    require_protected: bool,
    allowed_sids: set[str],
    allowed_owners: set[str],
) -> bool:
    owner_sid = wt.LPVOID()
    dacl = wt.LPVOID()
    sd = wt.LPVOID()
    rc = _get_security_info(
        handle,
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner_sid),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(sd),
    )
    if rc != 0:
        return False
    try:
        if not sd.value or not owner_sid.value or not dacl.value:
            return False
        owner_text = _sid_text(owner_sid.value)
        if owner_text not in allowed_owners:
            return False
        if require_protected:
            control = wt.WORD(0)
            revision = wt.DWORD(0)
            if not _get_sd_control(sd, ctypes.byref(control), ctypes.byref(revision)):
                return False
            if (control.value & _SE_DACL_PROTECTED) == 0:
                return False
        size_buf = ctypes.create_string_buffer(12)
        if not _get_acl_info(dacl, size_buf, 12, _ACL_SIZE_INFORMATION):
            return False
        ace_count = int.from_bytes(size_buf.raw[:4], sys.byteorder)
        for index in range(ace_count):
            ace = wt.LPVOID()
            if not _get_ace(dacl, index, ctypes.byref(ace)) or not ace.value:
                return False
            kind = ctypes.c_ubyte.from_address(ace.value).value
            if kind == _ACCESS_DENIED_ACE_TYPE:
                continue
            if kind != _ACCESS_ALLOWED_ACE_TYPE:
                return False
            trustee = _sid_text(ace.value + 8)
            if trustee not in allowed_sids:
                return False
        return True
    finally:
        if sd.value:
            _local_free(sd)


def is_handle_owner_only(handle: int) -> bool:
    """Whether an open handle is owned by this user with a protected DACL."""
    sid = this_account_sid()
    return _check_handle_acl(
        handle,
        require_protected=True,
        allowed_sids={sid, _SYSTEM_SID},
        allowed_owners={sid},
    )


def is_descriptor_owner_only(descriptor: int) -> bool:
    """Whether an open C file descriptor is a regular non-link owner-only disk file."""
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or (info.st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
    ):
        return False
    handle = msvcrt.get_osfhandle(descriptor)
    if _get_file_type(handle) != _FILE_TYPE_DISK:
        return False
    return is_handle_owner_only(handle)


def is_descriptor_trusted_runtime_file(descriptor: int) -> bool:
    """Whether only this user, SYSTEM, or Administrators own/may modify an open file."""
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or (info.st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
    ):
        return False
    handle = msvcrt.get_osfhandle(descriptor)
    if _get_file_type(handle) != _FILE_TYPE_DISK:
        return False
    sid = this_account_sid()
    trusted = {sid, _SYSTEM_SID, _ADMINISTRATORS_SID}
    return _check_handle_acl(
        handle,
        require_protected=False,
        allowed_sids=trusted,
        allowed_owners=trusted,
    )


def is_existing_trusted_directory(path: Path) -> bool:
    """Whether `path` is an existing non-reparse trusted directory."""
    handle = _create_file(
        str(path),
        _READ_CONTROL | _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except BaseException:
        _close_handle(handle)
        raise
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
        ):
            return False
        sid = this_account_sid()
        trusted = {sid, _SYSTEM_SID, _ADMINISTRATORS_SID}
        return _check_handle_acl(
            msvcrt.get_osfhandle(descriptor),
            require_protected=False,
            allowed_sids=trusted,
            allowed_owners=trusted,
        )
    finally:
        os.close(descriptor)


def is_existing_private_directory(path: Path) -> bool:
    """Validate an existing owner-only directory without creating missing state."""
    handle = _create_file(
        str(path),
        _READ_CONTROL | _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except BaseException:
        _close_handle(handle)
        raise
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
        ):
            return False
        return is_handle_owner_only(msvcrt.get_osfhandle(descriptor))
    finally:
        os.close(descriptor)


def secure_directory(path: Path) -> None:
    """Create or validate a private owner-only directory without accepting links."""
    sid = this_account_sid()
    sd = wt.LPVOID()
    sddl = f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
    if not _sddl_to_sd(sddl, _SDDL_REVISION_1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        sa = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), sd.value, False)
        missing: list[Path] = []
        cursor = path
        while str(cursor) and cursor != cursor.parent:
            if cursor.exists():
                break
            missing.append(cursor)
            cursor = cursor.parent
        if not missing:
            missing.append(path)
        for item in reversed(missing):
            if not _create_directory(str(item), ctypes.byref(sa)):
                err = ctypes.get_last_error()
                if err != _ERROR_ALREADY_EXISTS:
                    raise ctypes.WinError(err)
    finally:
        if sd.value:
            _local_free(sd)
    if not is_existing_private_directory(path):
        raise ValueError("directory must be owner-only and owned by this user")


def open_private_file(
    path: Path,
    *,
    create: bool = False,
    exclusive: bool = False,
    write: bool = False,
    append: bool = False,
) -> int:
    """Open or create an owner-only regular file without following links."""
    sid = this_account_sid()
    sd = wt.LPVOID()
    if create:
        sddl = f"O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"
        if not _sddl_to_sd(sddl, _SDDL_REVISION_1, ctypes.byref(sd), None):
            raise ctypes.WinError(ctypes.get_last_error())
    try:
        sa = (
            _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), sd.value, False)
            if create
            else None
        )
        if append:
            desired = (
                _FILE_APPEND_DATA | _READ_CONTROL | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
            )
        elif write:
            desired = _FILE_GENERIC_READ | _FILE_GENERIC_WRITE
        else:
            desired = _FILE_GENERIC_READ
        if exclusive and create:
            disposition = _CREATE_NEW
        elif create:
            disposition = _OPEN_ALWAYS
        else:
            disposition = _OPEN_EXISTING
        handle = _create_file(
            str(path),
            desired,
            _FILE_SHARE_ALL,
            ctypes.byref(sa) if sa is not None else None,
            disposition,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if sd.value:
            _local_free(sd)
    os_flags = (
        os.O_APPEND | os.O_WRONLY if append else (os.O_RDWR if write else os.O_RDONLY)
    )
    try:
        descriptor = msvcrt.open_osfhandle(handle, os_flags)
    except BaseException:
        _close_handle(handle)
        raise
    try:
        if not is_descriptor_owner_only(descriptor):
            raise ValueError("file must be owner-only and owned by this user")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def try_lock_exclusive(descriptor: int) -> None:
    """Acquire the non-blocking 1-byte exclusive fence at 0x7FFF_FFFF_FFFF_FFFF."""
    overlapped = _Overlapped(None, None, 0xFFFFFFFF, 0x7FFFFFFF, None)
    handle = msvcrt.get_osfhandle(descriptor)
    if _lock_file_ex(
        handle,
        _LOCKFILE_EXCLUSIVE_LOCK | _LOCKFILE_FAIL_IMMEDIATELY,
        0,
        1,
        0,
        ctypes.byref(overlapped),
    ):
        return
    error = ctypes.get_last_error()
    if error in (_ERROR_LOCK_VIOLATION, _ERROR_IO_PENDING):
        raise BlockingIOError(errno.EAGAIN, "supervisor lock held by another process")
    raise ctypes.WinError(error)


def unlock_exclusive(descriptor: int) -> None:
    """Release the 1-byte exclusive fence at 0x7FFF_FFFF_FFFF_FFFF."""
    overlapped = _Overlapped(None, None, 0xFFFFFFFF, 0x7FFFFFFF, None)
    handle = msvcrt.get_osfhandle(descriptor)
    _unlock_file_ex(handle, 0, 1, 0, ctypes.byref(overlapped))


class _Proactor(Protocol):
    def accept_pipe(
        self, pipe: windows_utils.PipeHandle
    ) -> asyncio.Future[windows_utils.PipeHandle]: ...


class _ProactorLoop(Protocol):
    _proactor: _Proactor

    def _make_duplex_pipe_transport(
        self,
        sock: windows_utils.PipeHandle,
        protocol: asyncio.StreamReaderProtocol,
        waiter: asyncio.Future[None] | None = None,
        extra: dict[str, str] | None = None,
    ) -> asyncio.Transport: ...


def _proactor_loop() -> _ProactorLoop:
    import asyncio

    loop = asyncio.get_running_loop()
    if not isinstance(loop, asyncio.ProactorEventLoop):
        raise RuntimeError("local endpoints need the proactor event loop")
    return cast("_ProactorLoop", cast(object, loop))


def pipe_name(endpoint: str | Path) -> str:
    """Map `<parent>/<dir>/<name>` to the account-scoped Win32 named-pipe path."""
    path = Path(endpoint)
    directory, name = path.parent.name, path.name
    if (
        not directory
        or not name
        or "\\" in directory + name
        or "/" in directory + name
        or "\x00" in directory + name
    ):
        raise ValueError("local endpoint address is not valid")
    return rf"\\.\pipe\{directory}-{this_account_sid()}-{name}"


def _server_account(handle: int) -> str:
    pid = wt.ULONG(0)
    if not _get_server_process_id(handle, ctypes.byref(pid)):
        raise ctypes.WinError(ctypes.get_last_error())
    process = _open_process(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return _process_sid(process)
    finally:
        _close_handle(process)


async def open_local_connection(
    endpoint: str | Path, *, limit: int = 65536
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect to an account-private named pipe at identification QoS."""
    import asyncio
    from asyncio import windows_utils

    name = pipe_name(endpoint)
    loop = _proactor_loop()
    delay = _BUSY_RETRY_FIRST_SECONDS
    while True:
        handle = _create_file(
            name,
            _GENERIC_READ | _GENERIC_WRITE,
            0,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OVERLAPPED | _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION,
            None,
        )
        if handle is not None and handle != _INVALID_HANDLE:
            break
        err = ctypes.get_last_error()
        if err != _ERROR_PIPE_BUSY:
            raise ctypes.WinError(err)
        await asyncio.sleep(delay)
        delay = min(delay * 2, _BUSY_RETRY_LONGEST_SECONDS)
    try:
        if _server_account(handle) != this_account_sid():
            raise PermissionError("local endpoint belongs to another account")
        pipe = windows_utils.PipeHandle(handle)
    except BaseException:
        _close_handle(handle)
        raise
    reader = asyncio.StreamReader(limit=limit)
    protocol = asyncio.StreamReaderProtocol(reader)
    try:
        transport = loop._make_duplex_pipe_transport(  # pyright: ignore[reportPrivateUsage]
            pipe, protocol, extra={"addr": name}
        )
    except BaseException:
        pipe.close()
        raise
    return reader, asyncio.StreamWriter(
        transport, protocol, reader, asyncio.get_running_loop()
    )


@final
class PipeServer:
    """Async context-managed private named-pipe listener matching `asyncio.Server`."""

    def __init__(
        self, name: str, client_connected: ClientConnected, limit: int
    ) -> None:
        self._name: str | None = name
        self._client_connected = client_connected
        self._limit = limit
        self._loop = _proactor_loop()
        self._waiting: set[windows_utils.PipeHandle] = set()
        self._transports: set[asyncio.Transport] = set()
        self._accepting: asyncio.Future[windows_utils.PipeHandle] | None = None
        self._accepting_pipe: windows_utils.PipeHandle | None = None
        self._next: windows_utils.PipeHandle | None = self._instance(first=True)

    def _instance(self, *, first: bool) -> windows_utils.PipeHandle | None:
        from asyncio import windows_utils

        if self._name is None:
            return None
        sid = this_account_sid()
        sd = wt.LPVOID()
        if not _sddl_to_sd(
            f"O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})",
            _SDDL_REVISION_1,
            ctypes.byref(sd),
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sa = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), sd.value, False
            )
            handle = _create_named_pipe(
                self._name,
                _PIPE_ACCESS_DUPLEX
                | _FILE_FLAG_OVERLAPPED
                | (_FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0),
                _PIPE_TYPE_BYTE
                | _PIPE_READMODE_BYTE
                | _PIPE_WAIT
                | _PIPE_REJECT_REMOTE_CLIENTS,
                _PIPE_UNLIMITED_INSTANCES,
                _PIPE_BUFFER_BYTES,
                _PIPE_BUFFER_BYTES,
                0,
                ctypes.byref(sa),
            )
            if handle is None or handle == _INVALID_HANDLE:
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            if sd.value:
                _local_free(sd)
        pipe = windows_utils.PipeHandle(handle)
        self._waiting.add(pipe)
        return pipe

    def start(self) -> None:
        import asyncio

        asyncio.get_running_loop().call_soon(self._accept)

    def _drop(self, pipe: windows_utils.PipeHandle | None) -> None:
        if pipe is not None:
            self._waiting.discard(pipe)
            pipe.close()

    def _accept(
        self, accepted: asyncio.Future[windows_utils.PipeHandle] | None = None
    ) -> None:
        import asyncio

        loop = asyncio.get_running_loop()
        pipe: windows_utils.PipeHandle | None = None
        try:
            if accepted is not None:
                pipe, self._accepting_pipe = self._accepting_pipe, None
                accepted.result()
                if pipe is None or self._name is None:
                    self._drop(pipe)
                    return
                self._waiting.discard(pipe)
                protocol = asyncio.StreamReaderProtocol(
                    asyncio.StreamReader(limit=self._limit), self._client_connected
                )
                transport = self._loop._make_duplex_pipe_transport(  # pyright: ignore[reportPrivateUsage]
                    pipe, protocol, extra={"addr": self._name}
                )
                self._transports.add(transport)
                pipe = None
            pipe, self._next = self._next, self._instance(first=False)
            if pipe is None:
                return
            pending = self._loop._proactor.accept_pipe(pipe)  # pyright: ignore[reportPrivateUsage]
        except BrokenPipeError:
            self._drop(pipe)
            loop.call_soon(self._accept)
        except OSError as error:
            loop.call_exception_handler(
                {"message": "Local endpoint accept failed", "exception": error}
            )
            self._drop(pipe)
            loop.call_later(_ACCEPT_RETRY_SECONDS, self._accept)
        except asyncio.CancelledError:
            self._drop(pipe)
        else:
            self._accepting = pending
            self._accepting_pipe = pipe
            pending.add_done_callback(self._accept)

    def close(self) -> None:
        if self._name is None:
            return
        self._name = None
        if self._accepting is not None:
            self._accepting.cancel()
            self._accepting = None
        for pipe in tuple(self._waiting):
            self._drop(pipe)
        self._next = None
        self._accepting_pipe = None

    def close_clients(self) -> None:
        for transport in tuple(self._transports):
            transport.close()
        self._transports.clear()

    async def wait_closed(self) -> None:
        return

    async def __aenter__(self) -> PipeServer:
        return self

    async def __aexit__(self, *_: object) -> None:
        self.close()
        await self.wait_closed()


async def start_local_server(
    client_connected: ClientConnected, endpoint: str | Path, *, limit: int = 65536
) -> PipeServer:
    """Serve an account-private named pipe matching `asyncio.start_unix_server`."""
    server = PipeServer(pipe_name(endpoint), client_connected, limit)
    server.start()
    return server

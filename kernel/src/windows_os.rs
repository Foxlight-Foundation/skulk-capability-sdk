//! Windows owner-only file custody and named-pipe primitives.
//!
//! Mirrors Skulk's `utils/_runtime_files_windows.py` and `utils/_local_transport_windows.py`
//! plus Sovereign's `safefs` (`_winfs.py`):
//! - Private folders and files carry an explicit owner (`TokenUser`) and a protected DACL
//!   (`SE_DACL_PROTECTED`) naming only that user SID and `SYSTEM` (`S-1-5-18`).
//! - Every open passes `FILE_FLAG_OPEN_REPARSE_POINT` and refuses symlinks, junctions,
//!   mount points, non-disk handles, and unowned or non-protected ACLs on the opened handle.
//! - Local IPC endpoints map `<parent>/<dir>/<name>` to `\\.\pipe\<dir>-<sid>-<name>`,
//!   reject remote clients, require `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first server
//!   instance, connect at `SECURITY_IDENTIFICATION` QoS, and verify the server process SID.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS, ERROR_IO_PENDING,
    ERROR_LOCK_VIOLATION, ERROR_PIPE_BUSY, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAclInformation,
    GetSecurityDescriptorControl, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    GetFileInformationByHandle, GetFileType, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, OPEN_ALWAYS, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, READ_CONTROL,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, UnlockFileEx,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::journal::JournalError;

const SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
const PIPE_BUFFER_BYTES: u32 = 16_384;

struct LocalHeapGuard(HLOCAL);
impl Drop for LocalHeapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && !ptr::eq(self.0, INVALID_HANDLE_VALUE) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn wide_null(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut encoded: Vec<u16> = text.encode_wide().collect();
    if encoded.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an interior NUL",
        ));
    }
    encoded.push(0);
    Ok(encoded)
}

unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "null SID"));
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) } == FALSE || wide_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalHeapGuard(wide_ptr.cast());
    let mut len = 0usize;
    while unsafe { *wide_ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
    Ok(String::from_utf16_lossy(slice))
}

fn query_token_user_sid(process: HANDLE) -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    unsafe { sid_to_string(token_user.User.Sid) }
}

fn ensure_process_default_owner() {
    let mut token: HANDLE = ptr::null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        )
    } == FALSE
    {
        return;
    }
    let _token_guard = HandleGuard(token);
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return;
    }
    let mut buffer = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == FALSE
    {
        return;
    }
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let owner = TOKEN_OWNER {
        Owner: token_user.User.Sid,
    };
    unsafe {
        let _ = SetTokenInformation(
            token,
            TokenOwner,
            (&raw const owner).cast(),
            u32::try_from(std::mem::size_of::<TOKEN_OWNER>()).unwrap_or(0),
        );
    }
}

pub(crate) fn current_process_sid() -> io::Result<&'static str> {
    static SID: OnceLock<String> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.as_str());
    }
    ensure_process_default_owner();
    let sid = query_token_user_sid(unsafe { GetCurrentProcess() })?;
    Ok(SID.get_or_init(|| sid).as_str())
}

fn build_security_descriptor(sddl: &str) -> io::Result<(PSECURITY_DESCRIPTOR, LocalHeapGuard)> {
    let wide = wide_null(OsStr::new(sddl))?;
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == FALSE
        || sd.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    Ok((sd, LocalHeapGuard(sd)))
}

fn check_handle_acl(
    raw_handle: RawHandle,
    require_protected: bool,
    allow_administrators: bool,
) -> bool {
    let Ok(expected_sid) = current_process_sid() else {
        return false;
    };
    let is_allowed = |sid: &str| {
        sid == expected_sid
            || sid == SYSTEM_SID
            || (allow_administrators && sid == ADMINISTRATORS_SID)
    };
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            raw_handle as HANDLE,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return false;
    }
    let _sd_guard = LocalHeapGuard(sd);
    let Ok(actual_owner) = (unsafe { sid_to_string(owner_sid) }) else {
        return false;
    };
    let owner_ok = if allow_administrators {
        is_allowed(&actual_owner)
    } else {
        actual_owner == expected_sid
    };
    if !owner_ok || dacl.is_null() {
        return false;
    }
    if require_protected {
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == FALSE {
            return false;
        }
        if (control & SE_DACL_PROTECTED) == 0 {
            return false;
        }
    }
    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    } == FALSE
    {
        return false;
    }
    if !(8..=65_536).contains(&size_info.AclBytesInUse) {
        return false;
    }
    let acl_len = size_info.AclBytesInUse as usize;
    let acl_bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), acl_len) }.to_vec();
    let mut offset = 8usize;
    for _ in 0..size_info.AceCount {
        let Some(header) = acl_bytes.get(offset..offset + 4) else {
            return false;
        };
        let ace_type = header[0];
        let ace_size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if ace_size < 8 || offset.saturating_add(ace_size) > acl_bytes.len() {
            return false;
        }
        if ace_type == ACCESS_DENIED_ACE_TYPE_U8 {
            offset += ace_size;
            continue;
        }
        if ace_type != ACCESS_ALLOWED_ACE_TYPE_U8 || ace_size < 16 {
            return false;
        }
        let Some(sid_slice) = acl_bytes.get(offset + 8..offset + ace_size) else {
            return false;
        };
        let sub_authorities = usize::from(sid_slice[1]);
        if 8usize.saturating_add(sub_authorities.saturating_mul(4)) > sid_slice.len() {
            return false;
        }
        let mut sid_copy = sid_slice.to_vec();
        let trustee_sid: PSID = sid_copy.as_mut_ptr().cast();
        if unsafe { IsValidSid(trustee_sid) } == FALSE {
            return false;
        }
        let Ok(trustee) = (unsafe { sid_to_string(trustee_sid) }) else {
            return false;
        };
        if !is_allowed(&trustee) {
            return false;
        }
        offset += ace_size;
    }
    true
}

fn is_handle_owner_only(raw_handle: RawHandle) -> bool {
    check_handle_acl(raw_handle, true, false)
}

fn is_handle_trusted_runtime_file(raw_handle: RawHandle) -> bool {
    check_handle_acl(raw_handle, false, true)
}

pub(crate) fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    if let Some(text) = path.to_str()
        && let Some(stripped) = text.strip_prefix(r"\\?\")
        && stripped.len() < 240
        && stripped.as_bytes().get(1) == Some(&b':')
    {
        return PathBuf::from(stripped);
    }
    path
}

pub(crate) fn private_directory(path: &Path) -> Result<(), JournalError> {
    let sid = current_process_sid().map_err(JournalError::Io)?;
    let sddl = format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)");
    let (sd, _sd_guard) = build_security_descriptor(&sddl).map_err(JournalError::Io)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    let mut missing = Vec::new();
    let mut cursor = Some(path);
    while let Some(dir) = cursor {
        if dir.as_os_str().is_empty() || dir.exists() {
            break;
        }
        missing.push(dir);
        cursor = dir.parent();
    }
    if missing.is_empty() {
        missing.push(path);
    }
    for dir in missing.into_iter().rev() {
        let wide = wide_null(dir.as_os_str()).map_err(JournalError::Io)?;
        if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const sa) } == FALSE {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(JournalError::Io(err));
            }
        }
    }
    let wide = wide_null(path.as_os_str()).map_err(JournalError::Io)?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    let owned = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(owned.as_raw_handle() as HANDLE, &mut info) } == FALSE {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        || !is_handle_owner_only(owned.as_raw_handle())
    {
        return Err(JournalError::PrivateDirectory);
    }
    Ok(())
}

pub(crate) fn open_private_file(
    path: &Path,
    limit: Option<u64>,
    create: bool,
    write: bool,
    append: bool,
) -> Result<File, JournalError> {
    let sid = current_process_sid().map_err(JournalError::Io)?;
    let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)");
    let (sd, _sd_guard) = build_security_descriptor(&sddl).map_err(JournalError::Io)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    let wide = wide_null(path.as_os_str()).map_err(JournalError::Io)?;
    let access = if append {
        FILE_APPEND_DATA | SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES
    } else if write {
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES
    } else {
        FILE_GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES
    };
    let disposition = if create { OPEN_ALWAYS } else { OPEN_EXISTING };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            if create { &raw const sa } else { ptr::null() },
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let raw = file.as_raw_handle();
    if unsafe { GetFileType(raw as HANDLE) } != FILE_TYPE_DISK {
        return Err(JournalError::PrivateFile);
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw as HANDLE, &mut info) } == FALSE {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        || !is_handle_owner_only(raw)
    {
        return Err(JournalError::PrivateFile);
    }
    if let Some(limit) = limit {
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if size > limit {
            return Err(JournalError::FileSize);
        }
    }
    Ok(file)
}

pub(crate) fn pipe_name(endpoint_path: &Path) -> io::Result<String> {
    let directory = endpoint_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let name = endpoint_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if directory.is_empty()
        || name.is_empty()
        || directory.contains(['\\', '/', '\0'])
        || name.contains(['\\', '/', '\0'])
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local endpoint address is not valid",
        ));
    }
    let sid = current_process_sid()?;
    Ok(format!(r"\\.\pipe\{directory}-{sid}-{name}"))
}

pub(crate) fn create_private_pipe_instance(
    pipe_path: &str,
    first_instance: bool,
) -> io::Result<OwnedHandle> {
    let sid = current_process_sid()?;
    let sddl = format!("O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})");
    let (sd, _sd_guard) = build_security_descriptor(&sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    let wide = wide_null(OsStr::new(pipe_path))?;
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &raw const sa,
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
}

pub(crate) fn open_private_pipe_client_once(pipe_path: &str) -> io::Result<Option<OwnedHandle>> {
    let wide = wide_null(OsStr::new(pipe_path))?;
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
            return Ok(None);
        }
        return Err(err);
    }
    let owned = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
    verify_pipe_server_account(owned.as_raw_handle())?;
    Ok(Some(owned))
}

pub(crate) fn verify_pipe_server_account(raw_handle: RawHandle) -> io::Result<()> {
    let expected = current_process_sid()?;
    let mut server_pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(raw_handle as HANDLE, &mut server_pid) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _proc_guard = HandleGuard(process);
    let actual = query_token_user_sid(process)?;
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local endpoint belongs to another account",
        ));
    }
    Ok(())
}

pub(crate) fn pipe_server_from_handle(
    owned: OwnedHandle,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let raw = std::os::windows::io::IntoRawHandle::into_raw_handle(owned);
    unsafe { tokio::net::windows::named_pipe::NamedPipeServer::from_raw_handle(raw) }
}

pub(crate) fn pipe_client_from_handle(
    owned: OwnedHandle,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let raw = std::os::windows::io::IntoRawHandle::into_raw_handle(owned);
    unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw) }
}

pub(crate) fn cancel_pipe_io(raw_handle: RawHandle, disconnect_server: bool) {
    unsafe {
        let _ = CancelIoEx(raw_handle as HANDLE, ptr::null());
        if disconnect_server {
            let _ = DisconnectNamedPipe(raw_handle as HANDLE);
        }
    }
}

pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    // Match `safefs.lock` / `RuntimeLock`: lock 1 byte at offset 0x7FFF_FFFF_FFFF_FFFF
    // so reading the lock file is never blocked while still enforcing process exclusion.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = 0xFFFF_FFFF;
    overlapped.Anonymous.Anonymous.OffsetHigh = 0x7FFF_FFFF;
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &raw mut overlapped,
        )
    };
    if ok != FALSE {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(code) if code == ERROR_LOCK_VIOLATION as i32 || code == ERROR_IO_PENDING as i32
    ) {
        return Ok(false);
    }
    Err(err)
}

pub(crate) fn unlock_exclusive(file: &File) {
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = 0xFFFF_FFFF;
    overlapped.Anonymous.Anonymous.OffsetHigh = 0x7FFF_FFFF;
    let _ = unsafe { UnlockFileEx(file.as_raw_handle() as HANDLE, 0, 1, 0, &raw mut overlapped) };
}

pub(crate) fn create_exclusive_private_file(path: &Path) -> Result<File, JournalError> {
    let sid = current_process_sid().map_err(JournalError::Io)?;
    let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)");
    let (sd, _sd_guard) = build_security_descriptor(&sddl).map_err(JournalError::Io)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    let wide = wide_null(path.as_os_str()).map_err(JournalError::Io)?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let raw = file.as_raw_handle();
    if unsafe { GetFileType(raw as HANDLE) } != FILE_TYPE_DISK || !is_handle_owner_only(raw) {
        return Err(JournalError::PrivateFile);
    }
    Ok(file)
}

fn read_bounded_private_file(
    mut file: File,
    limit: u64,
    seek_start: bool,
) -> Result<Vec<u8>, JournalError> {
    let raw = file.as_raw_handle();
    if unsafe { GetFileType(raw as HANDLE) } != FILE_TYPE_DISK {
        return Err(JournalError::PrivateFile);
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw as HANDLE, &mut info) } == FALSE {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        || !is_handle_owner_only(raw)
    {
        return Err(JournalError::PrivateFile);
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size > limit {
        return Err(JournalError::FileSize);
    }
    if seek_start {
        file.seek(SeekFrom::Start(0))?;
    }
    let cap = usize::try_from(size.min(limit)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    (&mut file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(JournalError::FileSize);
    }
    Ok(bytes)
}

pub(crate) fn read_private_stdin(limit: u64) -> Result<Vec<u8>, JournalError> {
    let raw = io::stdin().as_raw_handle();
    if raw.is_null() || ptr::eq(raw, INVALID_HANDLE_VALUE) {
        return Err(JournalError::PrivateFile);
    }
    let current = unsafe { GetCurrentProcess() };
    let mut duplicated: HANDLE = ptr::null_mut();
    if unsafe {
        DuplicateHandle(
            current,
            raw as HANDLE,
            current,
            &mut duplicated,
            0,
            FALSE,
            DUPLICATE_SAME_ACCESS,
        )
    } == FALSE
        || duplicated.is_null()
        || ptr::eq(duplicated, INVALID_HANDLE_VALUE)
    {
        return Err(JournalError::PrivateFile);
    }
    let file = unsafe { File::from_raw_handle(duplicated.cast()) };
    read_bounded_private_file(file, limit, false)
}

pub(crate) fn consume_private_handle(raw_handle: u64, limit: u64) -> Result<Vec<u8>, JournalError> {
    let Ok(value) = usize::try_from(raw_handle) else {
        return Err(JournalError::PrivateFile);
    };
    let handle = value as HANDLE;
    if value == 0 || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(JournalError::PrivateFile);
    }
    let file = unsafe { File::from_raw_handle(value as RawHandle) };
    read_bounded_private_file(file, limit, true)
}

pub(crate) fn measure_trusted_file(
    path: &Path,
    limit: u64,
    follow_final_link: bool,
) -> Result<String, JournalError> {
    let wide = wide_null(path.as_os_str()).map_err(JournalError::Io)?;
    let flags = FILE_ATTRIBUTE_NORMAL
        | if follow_final_link {
            0
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || ptr::eq(handle, INVALID_HANDLE_VALUE) {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_handle(handle.cast()) };
    let raw = file.as_raw_handle();
    if unsafe { GetFileType(raw as HANDLE) } != FILE_TYPE_DISK {
        return Err(JournalError::PrivateFile);
    }
    let mut before: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw as HANDLE, &mut before) } == FALSE {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    if (before.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        || !is_handle_trusted_runtime_file(raw)
    {
        return Err(JournalError::PrivateFile);
    }
    let before_size = (u64::from(before.nFileSizeHigh) << 32) | u64::from(before.nFileSizeLow);
    if before_size > limit {
        return Err(JournalError::FileSize);
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut consumed = 0u64;
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        consumed = consumed.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if consumed > limit {
            return Err(JournalError::FileSize);
        }
        hasher.update(&buf[..count]);
    }
    let mut after: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw as HANDLE, &mut after) } == FALSE {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    let after_size = (u64::from(after.nFileSizeHigh) << 32) | u64::from(after.nFileSizeLow);
    if consumed != before_size
        || (
            before.dwVolumeSerialNumber,
            before.nFileIndexHigh,
            before.nFileIndexLow,
            before_size,
            before.ftLastWriteTime.dwLowDateTime,
            before.ftLastWriteTime.dwHighDateTime,
        ) != (
            after.dwVolumeSerialNumber,
            after.nFileIndexHigh,
            after.nFileIndexLow,
            after_size,
            after.ftLastWriteTime.dwLowDateTime,
            after.ftLastWriteTime.dwHighDateTime,
        )
    {
        return Err(JournalError::PrivateFile);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

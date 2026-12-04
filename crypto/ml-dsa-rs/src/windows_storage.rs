use super::*;
use std::{
    ffi::c_void,
    os::windows::io::{AsRawHandle, FromRawHandle},
    os::windows::{ffi::OsStrExt, fs::MetadataExt, io::OwnedHandle},
    ptr::null_mut,
    slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, LocalFree},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        DACL_SECURITY_INFORMATION, GetFileSecurityW, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const SECURITY_INFO: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: these allocations are produced by the Win32 conversion routines.
        unsafe { LocalFree(self.0) };
    }
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let mut value: Vec<_> = path.as_os_str().encode_wide().collect();
    if value.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    value.push(0);
    Ok(value)
}

fn current_user_descriptor() -> io::Result<LocalAllocation> {
    // SAFETY: Win32 outputs are checked before use. The aligned token buffer and
    // the two allocated strings/descriptors outlive each call that borrows them.
    unsafe {
        let mut handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let handle = handle.as_raw_handle();
        let mut bytes = 0;
        GetTokenInformation(handle, TokenUser, null_mut(), 0, &mut bytes);
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(
            handle,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token_user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut sid = null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid_owner = LocalAllocation(sid.cast());
        let len = (0..).find(|&index| *sid.add(index) == 0).unwrap();
        let sid = String::from_utf16_lossy(slice::from_raw_parts(sid, len));
        drop(sid_owner);
        let sddl = format!("O:{sid}D:P(A;OICI;FA;;;{sid})");
        let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalAllocation(descriptor))
    }
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    let descriptor = current_user_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: both parameters remain live for the call; the DACL is applied at creation.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
    }
    Ok(())
}

fn descriptor_sddl(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<Vec<u16>> {
    // SAFETY: the caller owns a valid security descriptor; the API returns an
    // allocated UTF-16 string with its length.
    unsafe {
        let mut sddl = null_mut();
        let mut len = 0;
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            SECURITY_INFO,
            &mut sddl,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let allocation = LocalAllocation(sddl.cast());
        let value = slice::from_raw_parts(sddl, len as usize).to_vec();
        drop(allocation);
        Ok(value)
    }
}

pub(super) fn check_directory(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = wide(path)?;
    let expected = current_user_descriptor()?;
    // SAFETY: the size query writes only to bytes. The aligned buffer remains
    // valid through the subsequent read and canonical SDDL conversion.
    unsafe {
        let mut bytes = 0;
        GetFileSecurityW(path.as_ptr(), SECURITY_INFO, null_mut(), 0, &mut bytes);
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        let actual = buffer.as_mut_ptr().cast();
        if GetFileSecurityW(path.as_ptr(), SECURITY_INFO, actual, bytes, &mut bytes) == 0 {
            return Err(io::Error::last_os_error());
        }
        if descriptor_sddl(actual)? != descriptor_sddl(expected.0)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

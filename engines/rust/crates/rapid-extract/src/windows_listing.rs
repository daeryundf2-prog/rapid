//! Metadata from one Win32 directory search, in the order returned by the filesystem.
//! The caller decides which directories (including reparse points) it may descend into.
use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_NO_MORE_FILES: i32 = 18;
const FIND_EX_INFO_BASIC: i32 = 1;
const FIND_EX_SEARCH_NAME_MATCH: i32 = 0;
const FIND_FIRST_EX_LARGE_FETCH: u32 = 2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

// WIN32_FIND_DATAW (minwinbase.h). FILETIME is two DWORDs, low part first,
// aligned on a DWORD boundary on both 32- and 64-bit Windows.
#[repr(C)]
struct FindData {
    attributes: u32,
    creation: [u32; 2],
    last_access: [u32; 2],
    last_write: [u32; 2],
    size_high: u32,
    size_low: u32,
    reserved: [u32; 2],
    name: [u16; 260],
    alternate_name: [u16; 14],
}
const _: () = assert!(std::mem::size_of::<FindData>() == 592);

#[link(name = "kernel32")]
extern "system" {
    fn FindFirstFileExW(
        pattern: *const u16,
        info_level: i32,
        data: *mut FindData,
        search: i32,
        filter: *mut c_void,
        flags: u32,
    ) -> *mut c_void;
    fn FindNextFileW(handle: *mut c_void, data: *mut FindData) -> i32;
    fn FindClose(handle: *mut c_void) -> i32;
}

struct FindHandle(*mut c_void);

impl Drop for FindHandle {
    fn drop(&mut self) {
        // SAFETY: only a successful FindFirstFileExW constructs this owner.
        unsafe { FindClose(self.0) };
    }
}

pub type Entry = (OsString, bool, bool, u64, i128);

/// Return (name, is_directory, is_reparse_point, size_bytes, mtime_ns) for each
/// entry. No file handle is opened for any child.
pub fn list_directory(path: &Path) -> io::Result<Vec<Entry>> {
    let mut pattern: Vec<u16> = path.join("*").as_os_str().encode_wide().collect();
    if pattern.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in directory path",
        ));
    }
    pattern.push(0);
    // SAFETY: all fields accept zero. Initialize the buffer even though the
    // basic information level does not populate short names.
    let mut data: FindData = unsafe { std::mem::zeroed() };
    // SAFETY: the pattern is NUL-terminated, and data has the required Win32 layout.
    let raw = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FIND_EX_INFO_BASIC,
            &mut data,
            FIND_EX_SEARCH_NAME_MATCH,
            ptr::null_mut(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if raw as isize == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) {
            return Ok(Vec::new()); // The directory exists but "*" matched no entries.
        }
        return Err(err);
    }
    let handle = FindHandle(raw);
    let mut rows = Vec::new();
    loop {
        let end = data.name.iter().position(|&c| c == 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated directory entry name",
            )
        })?;
        let name = OsString::from_wide(&data.name[..end]);
        if name != "." && name != ".." {
            let size = u64::from(data.size_high) << 32 | u64::from(data.size_low);
            let ticks = u64::from(data.last_write[1]) << 32 | u64::from(data.last_write[0]);
            rows.push((
                name,
                data.attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                data.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                size,
                (i128::from(ticks) - FILETIME_UNIX_EPOCH) * 100,
            ));
        }
        // SAFETY: the search handle and output buffer remain valid throughout iteration.
        if unsafe { FindNextFileW(handle.0, &mut data) } == 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(ERROR_NO_MORE_FILES) {
                Ok(rows)
            } else {
                Err(err)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enumerates_metadata_even_when_file_denies_sharing() -> io::Result<()> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rapid-dir-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir)?;
        struct TempDir<'a>(&'a Path);
        impl Drop for TempDir<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(self.0);
            }
        }
        let _cleanup = TempDir(&dir);
        assert!(list_directory(&dir)?.is_empty());
        assert!(list_directory(&dir.join("absent")).is_err());
        let name = "samples-Ω.txt";
        let path = dir.join(name);
        fs::write(&path, b"synthetic")?;
        let time = fs::metadata(&path)?
            .modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let _exclusive = fs::OpenOptions::new().read(true).share_mode(0).open(path)?;
        assert_eq!(
            list_directory(&dir)?,
            vec![(name.into(), false, false, 9, time as i128)]
        );
        Ok(())
    }
}

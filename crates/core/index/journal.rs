//! Read the local NTFS change journal with ordinary directory permissions.
//! Only file IDs and reason masks are needed. No names outside the walk are
//! collected, and the journal is never enabled, resized or modified here.
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};

use anyhow::{Result, ensure};
use windows_sys::Win32::{
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType,
    },
    System::{IO::DeviceIoControl, Ioctl::*},
};

pub(super) fn redirected() -> bool {
    // SAFETY: stdout owns its handle throughout this call.
    unsafe { GetFileType(io::stdout().as_raw_handle()) == FILE_TYPE_DISK }
}

/// An indexed file is immutable while we read it. Sharing violations use
/// the normal search path instead, without publishing a partial index.
pub(super) fn source(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .open(path)
}

fn identity(file: &File) -> Result<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is borrowed and the output is an initialized struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) }
        == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "reparse point"
    );
    let id =
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    ensure!(id != 0, "missing file ID");
    Ok((info.dwVolumeSerialNumber, id))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    pub root: u64,
    pub serial: u32,
    pub journal: u64,
    pub next: i64,
}

pub(super) struct Journal {
    dir: File,
    pub stamp: Stamp,
    first: i64,
}

pub(super) struct Change {
    pub id: u64,
    pub parent: u64,
    reason: u32,
    attributes: u32,
}

impl Change {
    /// Anything that can affect walk membership needs a fresh walk.
    pub fn content_only(&self) -> bool {
        let data = USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_CLOSE
            | USN_REASON_BASIC_INFO_CHANGE;
        self.reason & !data == 0
            && self.attributes
                & (FILE_ATTRIBUTE_DIRECTORY
                    | FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_HIDDEN)
                == 0
    }
}

impl Journal {
    pub fn open(root: &Path) -> Result<Journal> {
        let dir = directory(root)?;
        let (serial, root) = identity(&dir)?;
        let mut buf = [0u8; 128];
        let n = control(&dir, FSCTL_QUERY_USN_JOURNAL, &[], &mut buf)?;
        ensure!(n >= 56, "short journal information");
        let journal = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let first = i64::from_le_bytes(buf[8..16].try_into().unwrap());
        let next = i64::from_le_bytes(buf[16..24].try_into().unwrap());
        let lowest = i64::from_le_bytes(buf[24..32].try_into().unwrap());
        ensure!(next >= 0 && journal != 0, "unavailable journal");
        Ok(Journal {
            dir,
            stamp: Stamp { root, serial, journal, next },
            first: first.max(lowest),
        })
    }

    pub fn file_id(&self, file: &File) -> Result<u64> {
        let (serial, id) = identity(file)?;
        ensure!(serial == self.stamp.serial, "volume boundary");
        Ok(id)
    }

    pub fn dir_id(&self, path: &Path) -> Result<u64> {
        self.file_id(&directory(path)?)
    }

    /// Never trust a missing range, a reset journal or an unknown record
    /// format. A bounded replay also keeps a cold scan preferable to reading
    /// a long history after the repository has been idle.
    pub fn replay(
        &self,
        from: Stamp,
        mut change: impl FnMut(Change) -> Result<()>,
    ) -> Result<()> {
        let mut pos = from.next;
        ensure!(
            from.root == self.stamp.root
                && from.serial == self.stamp.serial
                && from.journal == self.stamp.journal
                && pos >= self.first
                && pos <= self.stamp.next
                && self.stamp.next - pos <= 16 << 20,
            "change journal gap"
        );
        if pos == self.stamp.next {
            return Ok(());
        }
        let mut input = [0u8; 48];
        input[8..12].fill(0xFF); // all reasons, including writes before close
        input[32..40].copy_from_slice(&from.journal.to_le_bytes());
        input[40] = 2;
        input[42] = 2;
        let mut buf = vec![0u8; 64 * 1024];
        while pos < self.stamp.next {
            input[..8].copy_from_slice(&pos.to_le_bytes());
            let n = control(
                &self.dir,
                FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                &input,
                &mut buf,
            )?;
            ensure!(n >= 8, "missing journal cursor");
            let next = i64::from_le_bytes(buf[..8].try_into().unwrap());
            ensure!(next > pos, "journal stalled");
            let mut rest = &buf[8..n];
            while !rest.is_empty() {
                ensure!(rest.len() >= 60, "truncated journal record");
                let size =
                    u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                ensure!(
                    (60..=rest.len()).contains(&size) && rest[4..6] == [2, 0],
                    "unsupported journal record"
                );
                change(Change {
                    id: u64::from_le_bytes(rest[8..16].try_into().unwrap()),
                    parent: u64::from_le_bytes(
                        rest[16..24].try_into().unwrap(),
                    ),
                    reason: u32::from_le_bytes(
                        rest[40..44].try_into().unwrap(),
                    ),
                    attributes: u32::from_le_bytes(
                        rest[52..56].try_into().unwrap(),
                    ),
                })?;
                rest = &rest[size..];
            }
            pos = next;
        }
        Ok(())
    }
}

fn control(
    dir: &File,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> io::Result<usize> {
    let mut written = 0;
    // SAFETY: Both slices are live for this synchronous call. No pointers
    // are retained, and the lengths are bounded by the fixed buffers above.
    let ok = unsafe {
        DeviceIoControl(
            dir.as_raw_handle(),
            code,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(written as usize)
}

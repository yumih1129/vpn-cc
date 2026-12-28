use std::path::Path;
use std::time::{Duration, Instant};

use crate::error::{AppError, AppResult};

#[cfg(unix)]
mod file_lock {
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    pub fn try_lock(file: &File) -> io::Result<bool> {
        let result = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock
            || error.kind() == io::ErrorKind::Interrupted
        {
            Ok(false)
        } else {
            Err(error)
        }
    }

    pub fn unlock(file: &File) {
        let _ = unsafe { flock(file.as_raw_fd(), LOCK_UN) };
    }
}

#[cfg(windows)]
mod file_lock {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::mem::zeroed;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            file: *mut c_void,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    pub fn try_lock(file: &File) -> io::Result<bool> {
        let mut overlapped = unsafe { zeroed::<Overlapped>() };
        let locked = unsafe {
            LockFileEx(
                file.as_raw_handle() as *mut c_void,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if locked != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(32) | Some(33) => Ok(false),
            _ => Err(error),
        }
    }

    pub fn unlock(file: &File) {
        let mut overlapped = unsafe { zeroed::<Overlapped>() };
        let _ = unsafe {
            UnlockFileEx(
                file.as_raw_handle() as *mut c_void,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
    }
}

#[cfg(not(any(unix, windows)))]
mod file_lock {
    use std::fs::File;
    use std::io;

    pub fn try_lock(_file: &File) -> io::Result<bool> {
        Ok(true)
    }

    pub fn unlock(_file: &File) {}
}

pub struct RuntimeFileLockGuard {
    file: std::fs::File,
}

impl Drop for RuntimeFileLockGuard {
    fn drop(&mut self) {
        file_lock::unlock(&self.file);
    }
}

fn open_lock_file(path: &Path) -> AppResult<std::fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;
    crate::paths::apply_helper_owner(path);
    Ok(file)
}

pub fn try_acquire_runtime_file_lock(
    path: &Path,
) -> AppResult<Option<RuntimeFileLockGuard>> {
    let file = open_lock_file(path)?;
    if file_lock::try_lock(&file)? {
        Ok(Some(RuntimeFileLockGuard { file }))
    } else {
        Ok(None)
    }
}

pub fn acquire_runtime_file_lock(
    path: &Path,
    timeout_message: &str,
) -> AppResult<RuntimeFileLockGuard> {
    let file = open_lock_file(path)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut delay = Duration::from_millis(1);
    loop {
        if file_lock::try_lock(&file)? {
            return Ok(RuntimeFileLockGuard { file });
        }
        if Instant::now() >= deadline {
            return Err(AppError::conflict(timeout_message));
        }
        std::thread::sleep(delay);
        delay = (delay * 2).min(Duration::from_millis(10));
    }
}

pub async fn acquire_runtime_file_lock_async(
    path: &Path,
    timeout: Duration,
    timeout_message: &str,
) -> AppResult<RuntimeFileLockGuard> {
    let file = open_lock_file(path)?;
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(1);
    loop {
        if file_lock::try_lock(&file)? {
            return Ok(RuntimeFileLockGuard { file });
        }
        if Instant::now() >= deadline {
            return Err(AppError::conflict(timeout_message));
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_millis(20));
    }
}

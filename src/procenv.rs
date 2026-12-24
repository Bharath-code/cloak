//! macOS lets any process read the starting environment of the user's other processes, and no
//! Seatbelt rule stops it. So Cloak wipes its own copy and reports other programs holding a key.
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr::null_mut;

const CTL_KERN: c_int = 1;
const KERN_PROCARGS2: c_int = 49;

extern "C" {
    static mut environ: *mut *mut c_char;
    fn sysctl(mib: *mut c_int, n: c_uint, old: *mut c_void, len: *mut usize, new: *mut c_void, newlen: usize) -> c_int;
    fn proc_listallpids(buf: *mut c_void, size: c_int) -> c_int;
}

/// Move the environment to private memory and zero the original.
///
/// # Safety
/// Call once, before any other thread exists.
pub unsafe fn hide_own_env() {
    let mut slot = environ;
    while !slot.is_null() && !(*slot).is_null() {
        let old = *slot;
        let len = CStr::from_ptr(old).to_bytes().len();
        *slot = CStr::from_ptr(old).to_owned().into_raw();
        for i in 0..len {
            old.add(i).write_volatile(0);
        }
        slot = slot.add(1);
    }
}

fn start_args(pid: c_int, buf: &mut [u8]) -> &[u8] {
    let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
    let mut len = buf.len();
    let rc = unsafe { sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut len, null_mut(), 0) };
    if rc == 0 { &buf[..len] } else { &[] }
}

/// "name (pid)" of every other process whose arguments or environment expose one of `secrets`.
pub fn exposed_by<'a>(secrets: impl Iterator<Item = &'a str>) -> Vec<String> {
    let secrets: Vec<&[u8]> = secrets.map(str::as_bytes).filter(|s| s.len() >= 8).collect();
    if secrets.is_empty() {
        return Vec::new();
    }
    let mut pids = vec![0 as c_int; 16384];
    let n = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * size_of::<c_int>()) as c_int) };
    pids.truncate(n.max(0) as usize);
    let me = std::process::id() as c_int;
    let mut buf = vec![0u8; 1 << 20];
    let mut found = Vec::new();
    for pid in pids.into_iter().filter(|p| *p != me) {
        let data = start_args(pid, &mut buf);
        if secrets.iter().any(|s| data.windows(s.len()).any(|w| w == *s)) {
            let path = data[4..].split(|b| *b == 0).next().unwrap_or_default();
            let path = String::from_utf8_lossy(path);
            found.push(format!("{} ({pid})", path.rsplit('/').next().unwrap_or_default()));
        }
    }
    found
}

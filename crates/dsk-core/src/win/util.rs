//! Helpers shared by the Win32 modules: wide strings, error codes, and RAII handle guards.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, HANDLE, INVALID_HANDLE_VALUE,
    RPC_E_CHANGED_MODE, S_FALSE, S_OK, WIN32_ERROR,
};
use windows::Win32::System::Com::{
    COINIT, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Registry::{HKEY, RegCloseKey};
use windows::Win32::System::Threading::GetProcessId;
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SHOW_WINDOW_CMD;
use windows::core::PCWSTR;

use crate::error::{DskError, Result};

const BACKSLASH: u16 = b'\\' as u16;
/// `\\?\`
const VERBATIM: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];
/// `\\.\`
const DEVICE: [u16; 4] = [BACKSLASH, BACKSLASH, b'.' as u16, BACKSLASH];
/// `\\?\UNC\`
const VERBATIM_UNC: [u16; 8] = [
    BACKSLASH,
    BACKSLASH,
    b'?' as u16,
    BACKSLASH,
    b'U' as u16,
    b'N' as u16,
    b'C' as u16,
    BACKSLASH,
];

/// Null-terminated UTF-16 copy of `s`.
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Absolute, backslash-delimited, null-terminated UTF-16 path prefixed with `\\?\` (or
/// `\\?\UNC\` for network shares), so Win32 calls accept paths longer than `MAX_PATH`.
pub(crate) fn path_to_wide_null(p: &Path) -> Vec<u16> {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut wide: Vec<u16> = abs.as_os_str().encode_wide().collect();

    for c in &mut wide {
        if *c == u16::from(b'/') {
            *c = BACKSLASH;
        }
    }

    let mut out = if wide.starts_with(&VERBATIM) || wide.starts_with(&DEVICE) {
        wide
    } else if wide.starts_with(&[BACKSLASH, BACKSLASH]) {
        let mut v = VERBATIM_UNC.to_vec();
        v.extend_from_slice(&wide[2..]);
        v
    } else {
        let mut v = VERBATIM.to_vec();
        v.extend_from_slice(&wide);
        v
    };

    // A trailing backslash is only meaningful on a drive root like `\\?\C:\`.
    let is_drive_root = out.len() == 7
        && (out[4] as u8).is_ascii_alphabetic()
        && out[5] == u16::from(b':')
        && out[6] == BACKSLASH;
    if !is_drive_root {
        while out.len() > 1 && out.last() == Some(&BACKSLASH) {
            out.pop();
        }
    }
    out.push(0);
    out
}

/// Win32 error for `ctx`. `HRESULT_FROM_WIN32` values (`0x8007xxxx`) are unwrapped to the plain
/// Win32 code so callers can compare against `ERROR_*` constants.
pub(crate) fn win32_err(ctx: &'static str, code: u32) -> DskError {
    let code = if (code & 0xFFFF_0000) == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    };
    DskError::Win32 { ctx, code }
}

/// Closes a Win32 `HANDLE` when leaving scope.
#[derive(Debug)]
pub(crate) struct HandleGuard(pub(crate) HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: the guard uniquely owns an open HANDLE, closed exactly once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Closes a registry key when leaving scope.
pub(crate) struct RegKeyGuard(pub(crate) HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the guard uniquely owns an open HKEY, closed exactly once here.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Single-threaded COM apartment for Shell and VolumeCache COM objects, balanced on drop.
pub(crate) struct ComApartmentGuard {
    need_uninit: bool,
}

impl ComApartmentGuard {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: CoInitializeEx is called with standard STA flags and no reserved pointer.
        let hr = unsafe {
            CoInitializeEx(
                None,
                COINIT(COINIT_APARTMENTTHREADED.0 | COINIT_DISABLE_OLE1DDE.0),
            )
        };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self { need_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            // The thread already belongs to an MTA: CoUninitialize must not be called on drop.
            Ok(Self { need_uninit: false })
        } else {
            Err(win32_err("CoInitializeEx", hr.0 as u32))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.need_uninit {
            // SAFETY: balances the successful S_OK/S_FALSE CoInitializeEx call above.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Starts `file` through the shell, which can ask for administrator rights (`CreateProcess`
/// cannot). `verb` is `Some("runas")` to always elevate, or `None` for the program's own
/// manifest to decide. Declining the UAC prompt is [`DskError::Cancelled`].
///
/// Returns the process id, or `None` when Windows reports no new process.
pub(crate) fn shell_execute(
    verb: Option<&str>,
    file: &Path,
    params: &str,
    show: SHOW_WINDOW_CMD,
) -> Result<Option<u32>> {
    let verb_w = verb.map(to_wide);
    let file_w: Vec<u16> = file.as_os_str().encode_wide().chain(Some(0)).collect();
    let params_w = to_wide(params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: core::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb_w
            .as_ref()
            .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr())),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: show.0,
        ..Default::default()
    };

    // SAFETY: `info` and every string it points to outlive the call.
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        let code = WIN32_ERROR::from_error(&e).unwrap_or(WIN32_ERROR(e.code().0 as u32));
        return Err(if code == ERROR_CANCELLED || code == ERROR_ACCESS_DENIED {
            DskError::Cancelled
        } else {
            win32_err("ShellExecuteExW", code.0)
        });
    }
    if info.hProcess.is_invalid() {
        return Ok(None);
    }
    let process = HandleGuard(info.hProcess);
    // SAFETY: SEE_MASK_NOCLOSEPROCESS makes hProcess a valid handle owned by us.
    Ok(Some(unsafe { GetProcessId(process.0) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide_str(p: &str) -> String {
        let w = path_to_wide_null(Path::new(p));
        assert_eq!(w.last(), Some(&0));
        String::from_utf16(&w[..w.len() - 1]).unwrap()
    }

    #[test]
    fn wide_paths_are_verbatim_and_normalized() {
        assert_eq!(wide_str(r"C:\a\b"), r"\\?\C:\a\b");
        assert_eq!(wide_str("C:/a/b/"), r"\\?\C:\a\b");
        assert_eq!(wide_str(r"C:\"), r"\\?\C:\");
        assert_eq!(wide_str(r"\\?\C:\a\"), r"\\?\C:\a");
        assert_eq!(wide_str(r"\\server\share\x"), r"\\?\UNC\server\share\x");
        assert_eq!(
            wide_str(r"\\?\UNC\server\share\x"),
            r"\\?\UNC\server\share\x"
        );
        assert_eq!(wide_str(r"\\.\PhysicalDrive0"), r"\\.\PhysicalDrive0");
        assert_eq!(wide_str(r"C:\əlnur\qovluq"), r"\\?\C:\əlnur\qovluq");
    }

    #[test]
    fn hresult_from_win32_is_unwrapped() {
        let code = |e: DskError| match e {
            DskError::Win32 { code, .. } => code,
            other => panic!("unexpected error {other:?}"),
        };
        assert_eq!(code(win32_err("x", 0x8007_0005)), 5);
        assert_eq!(code(win32_err("x", 5)), 5);
        assert_eq!(code(win32_err("x", 0x8000_4005)), 0x8000_4005);
    }
}

//! Job objects: stop an external tool together with everything it started.

use std::os::windows::io::AsRawHandle;
use std::process::Child;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject,
};

use crate::win::util::HandleGuard;

/// A running child process and its descendants.
///
/// Killing only the direct child is not enough for wrappers such as `npm.cmd` or `flutter.bat`:
/// the tool they started would carry on in the background. Dropping the value stops nothing, so
/// helpers a tool deliberately leaves running (build daemons) survive a normal finish.
pub struct ProcessTree(HandleGuard);

impl ProcessTree {
    /// Tracks `child` and every process it starts from now on. `None` when Windows refuses; the
    /// caller can still kill the child itself.
    pub fn attach(child: &Child) -> Option<Self> {
        // SAFETY: Creates an unnamed job object with default security; the guard owns the handle.
        let job = HandleGuard(unsafe { CreateJobObjectW(None, None) }.ok()?);
        // SAFETY: Both handles are valid: the job was just created and `child` is borrowed.
        unsafe { AssignProcessToJobObject(job.0, HANDLE(child.as_raw_handle())) }.ok()?;
        Some(Self(job))
    }

    /// Ends every process still in the tree.
    pub fn terminate(&self) {
        // SAFETY: The job handle stays valid for the lifetime of the guard.
        let _ = unsafe { TerminateJobObject(self.0.0, 1) };
    }
}

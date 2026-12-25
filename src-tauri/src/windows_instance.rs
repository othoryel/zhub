//! Coordinate before starting Tauri. A named mutex can outlive its owner when
//! another process still has a handle. Existence alone is not a liveness test.
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    EVENT_MODIFY_STATE, INFINITE,
};

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut core::ffi::c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

struct OwnedSecurityAttributes {
    sd: *mut core::ffi::c_void,
    sa: SECURITY_ATTRIBUTES,
}

impl OwnedSecurityAttributes {
    fn from_sddl(sddl_str: &str) -> Option<Self> {
        let sddl: Vec<u16> = format!("{sddl_str}\0").encode_utf16().collect();
        let mut sd: *mut core::ffi::c_void = null_mut();
        const SDDL_REVISION_1: u32 = 1;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return None;
        }
        Some(Self {
            sd,
            sa: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
        })
    }

    fn privileged_or_default() -> Option<Self> {
        if !zhub_core::platform::is_elevated() {
            return None;
        }
        // Restrict kernel objects to SYSTEM + Administrators with High Mandatory Integrity
        // so Medium-integrity processes in the same user session cannot DoS or terminate ZHub.
        Self::from_sddl("D:(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;HI)")
    }

    fn privileged_open_event_or_default() -> Option<Self> {
        if !zhub_core::platform::is_elevated() {
            return None;
        }
        // Allow Medium-IL interactive launches (e.g. desktop shortcut) to signal window focus
        // via EVENT_MODIFY_STATE (0x0002), while blocking Low/Untrusted processes.
        Self::from_sddl("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0002;;;IU)S:(ML;;NW;;;ME)")
    }

    fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.sa
    }
}

impl Drop for OwnedSecurityAttributes {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe {
                LocalFree(self.sd);
            }
        }
    }
}

fn owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // All callers pass a newly created or opened, non-inheritable handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

pub enum Launch {
    Primary(OwnedHandle, OwnedHandle),
    Forwarded,
    Legacy,
}

fn forward_to_existing_instance(event_name: *const u16) -> io::Result<Launch> {
    let event = match owned(unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_name) }) {
        Ok(handle) => handle,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Launch::Legacy),
        Err(e) => return Err(e),
    };
    if !std::env::args_os().any(|a| a == "--minimized")
        && unsafe { SetEvent(event.as_raw_handle()) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Launch::Forwarded)
}

pub fn claim() -> io::Result<Launch> {
    // Use the same per-session mutex as tauri-plugin-single-instance 2.5.5.
    let mutex_name = windows_sys::w!("io.github.othoryel.zhub-sim");
    let event_name = windows_sys::w!("io.github.othoryel.zhub-open");
    let sa = OwnedSecurityAttributes::privileged_or_default();
    let sa_ptr = sa.as_ref().map_or(null(), OwnedSecurityAttributes::as_ptr);
    let mutex = match owned(unsafe { CreateMutexW(sa_ptr, 0, mutex_name) }) {
        Ok(handle) => handle,
        // If an elevated primary instance owns the High-IL mutex, a Medium-IL
        // relaunch gets ERROR_ACCESS_DENIED; forward focus to the running window.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return forward_to_existing_instance(event_name);
        }
        Err(e) => return Err(e),
    };
    // Give an exiting owner time to release the mutex. Windows transfers
    // ownership on WAIT_ABANDONED, including after Task Manager termination.
    match unsafe { WaitForSingleObject(mutex.as_raw_handle(), 350) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            let open_sa = OwnedSecurityAttributes::privileged_open_event_or_default();
            let open_sa_ptr = open_sa
                .as_ref()
                .map_or(null(), OwnedSecurityAttributes::as_ptr);
            let event = owned(unsafe { CreateEventW(open_sa_ptr, 0, 0, event_name) })?;
            Ok(Launch::Primary(mutex, event))
        }
        WAIT_TIMEOUT => forward_to_existing_instance(event_name),
        _ => Err(io::Error::last_os_error()),
    }
}

fn create_exit_signal() -> io::Result<OwnedHandle> {
    let sa = OwnedSecurityAttributes::privileged_or_default();
    let sa_ptr = sa.as_ref().map_or(null(), OwnedSecurityAttributes::as_ptr);
    let name: Vec<_> = format!("io.github.othoryel.zhub-exit-{}\0", std::process::id())
        .encode_utf16()
        .collect();
    owned(unsafe { CreateEventW(sa_ptr, 0, 0, name.as_ptr()) })
}

pub fn listen(event: OwnedHandle, app: tauri::AppHandle) {
    use tauri::Manager;
    let exit = create_exit_signal()
        .map_err(|e| {
            tracing::warn!("setup exit signal unavailable: {e}");
        })
        .ok();
    std::thread::spawn(move || {
        let mut handles = vec![event.as_raw_handle()];
        if let Some(signal) = &exit {
            handles.push(signal.as_raw_handle());
        }
        loop {
            let result = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };
            if app
                .state::<super::ShutdownFlag>()
                .0
                .load(super::Ordering::SeqCst)
            {
                break;
            }
            if result == WAIT_OBJECT_0 + 1 {
                // RunEvent::Exit performs the same managed-service cleanup as tray Quit.
                app.exit(0);
                break;
            }
            if result != WAIT_OBJECT_0 {
                break;
            }
            super::window_log("second launch");
            super::request_open_main_window(app.clone());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_exit_signal_targets_the_current_process() {
        let signal = create_exit_signal().unwrap();
        let name: Vec<_> = format!("io.github.othoryel.zhub-exit-{}\0", std::process::id())
            .encode_utf16()
            .collect();
        let sender = owned(unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) }).unwrap();
        assert_ne!(unsafe { SetEvent(sender.as_raw_handle()) }, 0);
        assert_eq!(
            unsafe { WaitForSingleObject(signal.as_raw_handle(), 500) },
            WAIT_OBJECT_0
        );
        assert_eq!(
            unsafe { WaitForSingleObject(signal.as_raw_handle(), 0) },
            WAIT_TIMEOUT
        );
    }
}

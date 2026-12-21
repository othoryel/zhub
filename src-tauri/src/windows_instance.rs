//! Coordinate before starting Tauri. A named mutex can outlive its owner when
//! another process still has a handle. Existence alone is not a liveness test.
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;
use windows_sys::Win32::Foundation::{HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    EVENT_MODIFY_STATE, INFINITE,
};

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

pub fn claim() -> io::Result<Launch> {
    // Use the same per-session mutex as tauri-plugin-single-instance 2.5.5.
    let mutex_name = windows_sys::w!("io.github.othoryel.zhub-sim");
    let event_name = windows_sys::w!("io.github.othoryel.zhub-open");
    let mutex = owned(unsafe { CreateMutexW(null(), 0, mutex_name) })?;
    // Give an exiting owner time to release the mutex. Windows transfers
    // ownership on WAIT_ABANDONED, including after Task Manager termination.
    match unsafe { WaitForSingleObject(mutex.as_raw_handle(), 350) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            let event = owned(unsafe { CreateEventW(null(), 0, 0, event_name) })?;
            Ok(Launch::Primary(mutex, event))
        }
        WAIT_TIMEOUT => {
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
        _ => Err(io::Error::last_os_error()),
    }
}

fn create_exit_signal() -> io::Result<OwnedHandle> {
    let name: Vec<_> = format!("io.github.othoryel.zhub-exit-{}\0", std::process::id())
        .encode_utf16()
        .collect();
    owned(unsafe { CreateEventW(null(), 0, 0, name.as_ptr()) })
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

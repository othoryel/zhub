// Read-only Windows service status for the native AmneziaWG backend.
use vstd::prelude::*;
#[cfg(test)]
use windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;

verus! {

const ERROR_SERVICE_SPECIFIC_CODE: u32 = 1066;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Running,
    StartPending,
    Stopped(u32),
    StoppedSpecific { win32: u32, service: u32 },
    Missing,
    Other(u32),
    Unavailable(i32),
}

impl State {
    pub(super) fn from_stopped_status(win32: u32, service: u32) -> (r: Self)
        ensures
            (win32 == 1066u32 && service != 0u32) ==> r == (State::StoppedSpecific { win32, service }),
            !(win32 == 1066u32 && service != 0u32) ==> r == State::Stopped(win32),
    {
        if win32 == ERROR_SERVICE_SPECIFIC_CODE && service != 0 {
            Self::StoppedSpecific { win32, service }
        } else {
            Self::Stopped(win32)
        }
    }

    pub(super) fn verified_exit(self) -> (r: bool)
        ensures
            r <==> (
                matches!(self, State::Missing)
                || matches!(self, State::Stopped(_))
                || matches!(self, State::StoppedSpecific { .. })
            ),
    {
        matches!(
            self,
            Self::Missing | Self::Stopped(_) | Self::StoppedSpecific { .. }
        )
    }
}

} // verus!

pub(super) fn wait_for_start(
    attempts: usize,
    mut query: impl FnMut() -> State,
    mut pause: impl FnMut(),
) -> Result<(), State> {
    let mut last = State::Missing;
    let mut saw_pending = false;
    for i in 0..attempts {
        last = query();
        match last {
            State::Running => return Ok(()),
            State::StartPending => saw_pending = true,
            State::Stopped(_) | State::StoppedSpecific { .. } if saw_pending || i >= 3 => {
                return Err(last);
            }
            _ => {}
        }
        if i + 1 < attempts {
            pause();
        }
    }
    Err(last)
}

// Query the local SCM by its numeric status, not localized sc.exe output.
// Both handles grant read-only access. Access errors are NOT proof of exit.
pub(super) fn query(tunnel: &str) -> State {
    use std::{io, mem::MaybeUninit, ptr::null};
    use windows_sys::Win32::{
        Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
        System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
        },
    };

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: constructed only from successful SCM calls and closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    // SAFETY: null machine/database selects the local active services database.
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return State::Unavailable(io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    let manager = Handle(manager);
    let name: Vec<u16> = format!("AmneziaWGTunnel${tunnel}")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: name is NUL-terminated; manager is open for SC_MANAGER_CONNECT.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return if code == ERROR_SERVICE_DOES_NOT_EXIST as i32 {
            State::Missing
        } else {
            State::Unavailable(code)
        };
    }
    let service = Handle(service);
    let mut status = MaybeUninit::<SERVICE_STATUS_PROCESS>::uninit();
    let mut needed = 0;
    // SAFETY: the aligned writable buffer holds the exact structure required by
    // SC_STATUS_PROCESS_INFO and the open handle grants SERVICE_QUERY_STATUS.
    let ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            status.as_mut_ptr().cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return State::Unavailable(io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    // SAFETY: QueryServiceStatusEx succeeded and initialized the whole structure.
    let status = unsafe { status.assume_init() };
    match status.dwCurrentState {
        SERVICE_RUNNING => State::Running,
        SERVICE_START_PENDING => State::StartPending,
        SERVICE_STOPPED => {
            State::from_stopped_status(status.dwWin32ExitCode, status.dwServiceSpecificExitCode)
        }
        state => State::Other(state),
    }
}

impl State {
    pub(super) fn startup_failure(self) -> String {
        match self {
            Self::Stopped(code) => {
                format!("AmneziaWG service stopped during startup (Windows error {code})")
            }
            Self::StoppedSpecific { win32, service } => format!(
                "AmneziaWG service stopped during startup (Windows error {win32}, service-specific error {service})"
            ),
            Self::Missing => "AmneziaWG service was not found after tunnel installation".into(),
            Self::StartPending => {
                "Timed out waiting for the AmneziaWG service to finish starting".into()
            }
            Self::Unavailable(code) => {
                format!("Could not verify AmneziaWG service state (Windows error {code})")
            }
            Self::Other(code) => {
                format!("AmneziaWG service did not reach running state (service state {code})")
            }
            Self::Running => "AmneziaWG service state unexpectedly changed".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use State::*;

    fn startup(samples: &[State]) -> (Result<(), State>, usize) {
        let mut iter = samples.iter().copied();
        let mut pauses = 0;
        let result = wait_for_start(samples.len(), || iter.next().unwrap(), || pauses += 1);
        (result, pauses)
    }

    #[test]
    fn stopped_service_preserves_specific_code_only_for_scm_marker() {
        let specific = State::from_stopped_status(ERROR_SERVICE_SPECIFIC_ERROR, 8123);
        assert!(specific.verified_exit());
        assert_eq!(startup(&[StartPending, specific]), (Err(specific), 1));
        let message = specific.startup_failure();
        assert!(message.contains("1066") && message.contains("8123"));
        assert_eq!(State::from_stopped_status(5, 8123), Stopped(5));
        assert_eq!(
            State::from_stopped_status(ERROR_SERVICE_SPECIFIC_ERROR, 0),
            Stopped(1066)
        );
    }

    #[test]
    fn only_a_confirmed_exit_disconnects_an_existing_session() {
        for observed in [Missing, Stopped(0), Stopped(1)] {
            assert!(observed.verified_exit(), "{observed:?}");
        }
        for observed in [Running, StartPending, Other(3), Other(7), Unavailable(5)] {
            assert!(!observed.verified_exit(), "{observed:?}");
        }
    }

    #[test]
    fn start_accepts_delayed_registration_and_confirmed_running() {
        assert_eq!(
            startup(&[Missing, Stopped(0), StartPending, Running]),
            (Ok(()), 3)
        );
        assert_eq!(startup(&[Unavailable(5), Running]), (Ok(()), 1));
    }

    #[test]
    fn failure_after_pending_returns_service_exit_code() {
        assert_eq!(
            startup(&[StartPending, Stopped(42), Running]),
            (Err(Stopped(42)), 1)
        );
    }

    #[test]
    fn timeout_never_claims_connection_and_retains_reason() {
        for reason in [Missing, StartPending, Unavailable(5), Other(7)] {
            assert_eq!(startup(&[reason; 5]), (Err(reason), 4));
        }
    }

    #[test]
    fn error_service_specific_constant_matches_windows_sys() {
        assert_eq!(ERROR_SERVICE_SPECIFIC_CODE, ERROR_SERVICE_SPECIFIC_ERROR);
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    verus! {
    /// pdd_spot: Running is never treated as a verified exit.
    #[test]
    fn spot_running_not_exited() {
        runtime_assert(!State::Running.verified_exit());
    }
    /// pdd_spot: Unavailable is never treated as a verified exit.
    #[test]
    fn spot_unavailable_not_exited() {
        runtime_assert(!State::Unavailable(5).verified_exit());
    }
    /// pdd_spot: StoppedSpecific from error 1066 with nonzero service code is a verified exit.
    #[test]
    fn spot_stopped_specific_is_exited() {
        let s = State::from_stopped_status(1066u32, 42u32);
        runtime_assert(s.verified_exit());
    }
    /// pdd_refute: Unavailable must not count as a verified exit.
    #[cfg(pdd_refute = "unavailable_counts_as_exit")]
    #[test]
    fn refute_unavailable_counts_as_exit() {
        runtime_assert(State::Unavailable(5).verified_exit());
    }
    } // verus!
}

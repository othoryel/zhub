use std::future::Future;

#[derive(Debug)]
pub(crate) enum Failure {
    NotSent(String),
    Disconnected(String),
    Timeout(String),
}

impl Failure {
    fn detail(self) -> String {
        match self {
            Self::NotSent(text) | Self::Disconnected(text) | Self::Timeout(text) => text,
        }
    }
}

pub(crate) async fn dispatch<T, Attempt, Fut>(
    method: &str,
    mut attempt: Attempt,
) -> Result<T, String>
where
    Attempt: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Failure>>,
{
    // A daemon can commit a request before the transport reports a lost reply.
    // Unknown methods are never replayed: only explicitly reviewed reads qualify.
    let safe_read = matches!(method, "ping" | "get_state" | "get_zapret_config");
    match attempt().await {
        Err(Failure::Disconnected(_)) if safe_read => attempt().await.map_err(Failure::detail),
        Err(Failure::Disconnected(text) | Failure::Timeout(text)) if !safe_read => {
            Err(format!("{text}; '{method}' may have completed. It was not retried; check the current state before trying again."))
        }
        result => result.map_err(Failure::detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{ready, Future};
    use std::task::{Context, Poll, Waker};

    // Test transports in this suite return ready futures; no runtime or daemon is needed.
    fn finish<T>(f: impl Future<Output = T>) -> T {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("test transport was not ready"),
        }
    }

    #[test]
    fn lost_reply_never_replays_a_mutation_or_an_unknown_method() {
        for method in [
            "toggle_favorite_service",
            "regenerate_tg_proxy_secret",
            "undo_strategy",
            "future_command",
        ] {
            let mut executions = 0;
            let outcome: Result<(), _> = finish(dispatch(method, || {
                executions += 1; // peer committed, then closed before delivering its reply
                ready(Err(Failure::Disconnected("reply was lost".into())))
            }));
            assert_eq!(executions, 1, "{method} executed twice");
            let message = outcome.unwrap_err();
            assert!(message.contains("check") && message.contains("not retried"));
        }
    }

    #[test]
    fn read_recovers_once_but_does_not_loop_forever() {
        for method in ["ping", "get_state", "get_zapret_config"] {
            let mut calls = 0;
            let response = finish(dispatch(method, || {
                calls += 1;
                ready(if calls == 1 {
                    Err(Failure::Disconnected("closed".into()))
                } else {
                    Ok(7u32)
                })
            }));
            assert_eq!((calls, response), (2, Ok(7)));
        }
        let mut calls = 0;
        let failure: Result<(), _> = finish(dispatch("get_state", || {
            calls += 1;
            ready(Err(Failure::Disconnected("closed".into())))
        }));
        assert_eq!((calls, failure), (2, Err("closed".into())));
    }

    #[test]
    fn timeout_and_preflight_failure_are_not_replayed() {
        for method in ["get_state", "toggle_favorite_service"] {
            let mut calls = 0;
            let outcome: Result<(), _> = finish(dispatch(method, || {
                calls += 1;
                ready(Err(Failure::Timeout("timed out".into())))
            }));
            assert_eq!(calls, 1);
            let detail = outcome.unwrap_err();
            assert!(detail.contains("timed out"));
            assert_eq!(
                detail.contains("not retried"),
                method == "toggle_favorite_service"
            );
        }
        let outcome: Result<(), _> = finish(dispatch("undo_strategy", || {
            ready(Err(Failure::NotSent("connect failed".into())))
        }));
        assert_eq!(outcome, Err("connect failed".into()));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_peer_commits_once_even_if_it_closes_without_reply() {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
        };
        let mut executions = 0;
        let outcome: Result<(), _> = finish(dispatch("toggle_favorite_strategy", || {
            let (mut client, mut peer) = UnixStream::pair().unwrap();
            client.write_all(b"toggle\n").unwrap();
            let mut request = [0; 7];
            peer.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"toggle\n");
            executions += 1;
            drop(peer);
            let mut reply = [0; 1];
            assert_eq!(client.read(&mut reply).unwrap(), 0);
            ready(Err(Failure::Disconnected("peer closed".into())))
        }));
        assert!(outcome.is_err());
        assert_eq!(executions, 1);
    }
}

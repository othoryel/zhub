//! Cancellation-safe framing for one local daemon RPC on an already-open connection.
use super::retry::Failure;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, Mutex as AsyncMutex, MutexGuard};
use tokio::time::{timeout_at, Instant};

type Pending<T> = Mutex<HashMap<u64, oneshot::Sender<T>>>;

struct Claim<'a, T> {
    map: &'a Pending<T>,
    id: u64,
}
impl<T> Drop for Claim<'_, T> {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

struct Frame<'a, W, T> {
    writer: MutexGuard<'a, Option<W>>,
    pending: &'a Pending<T>,
    closed: &'a AtomicBool,
    retire_on_drop: bool,
}
impl<W, T> Drop for Frame<'_, W, T> {
    fn drop(&mut self) {
        if self.retire_on_drop {
            // While still holding writer.lock(), discard this incomplete stream.
            // Queued writers cannot append a different request to its partial frame.
            self.closed.store(true, Ordering::Release);
            self.writer.take();
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }
}

pub(super) async fn send<W: AsyncWrite + Unpin, T>(
    writer: &AsyncMutex<Option<W>>,
    pending: &Pending<T>,
    closed: &AtomicBool,
    id: u64,
    method: &str,
    bytes: &[u8],
    deadline: Instant,
) -> Result<T, Failure> {
    // The daemon closes a stream on an oversized line. Reject locally so an ordinary
    // large import cannot invalidate unrelated pending requests on a healthy connection.
    if bytes.len() > zhub_core::DAEMON_RPC_MAX_REQUEST_BYTES {
        return Err(Failure::NotSent(
            "Request exceeds the Linux daemon's 2 MiB limit including JSON framing. It was not sent."
                .to_owned(),
        ));
    }
    let (tx, rx) = oneshot::channel();
    pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, tx);
    let _claim = Claim { map: pending, id };

    let timeout = || format!("daemon RPC '{method}' timed out");
    {
        let writer = timeout_at(deadline, writer.lock())
            .await
            .map_err(|_| Failure::NotSent(format!("{} before writing the request", timeout())))?;
        if closed.load(Ordering::Acquire) || writer.is_none() {
            return Err(Failure::NotSent(
                "daemon connection closed before writing the request".into(),
            ));
        }
        let mut frame = Frame {
            writer,
            pending,
            closed,
            retire_on_drop: false,
        };
        let mut sent = 0;
        let result = timeout_at(deadline, async {
            while sent < bytes.len() {
                // Tokio may poll a ready inner future even at an elapsed deadline.
                if Instant::now() >= deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                // AsyncWriteExt::write is cancellation-safe. Record each accepted
                // prefix before the next await, rather than cancelling write_all.
                let n = frame
                    .writer
                    .as_mut()
                    .expect("writer present")
                    .write(&bytes[sent..])
                    .await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                sent += n;
                frame.retire_on_drop = true;
            }
            frame.writer.as_mut().expect("writer present").flush().await
        })
        .await;
        match result {
            Ok(Ok(())) => frame.retire_on_drop = false,
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::TimedOut => {
                return if sent == 0 {
                    Err(Failure::NotSent(format!(
                        "{} before writing the request",
                        timeout()
                    )))
                } else {
                    Err(Failure::Timeout(timeout()))
                };
            }
            Ok(Err(err)) => {
                // A failed writer must not be handed to the next caller.
                frame.retire_on_drop = true;
                let detail = format!("daemon write failed: {err}");
                return if sent == 0 {
                    Err(Failure::NotSent(detail))
                } else {
                    Err(Failure::Disconnected(detail))
                };
            }
            Err(_) if sent == 0 => {
                return Err(Failure::NotSent(format!(
                    "{} before writing the request",
                    timeout()
                )))
            }
            Err(_) => return Err(Failure::Timeout(timeout())),
        }
    }
    match timeout_at(deadline, rx).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) => Err(Failure::Disconnected(
            "daemon disconnected while awaiting response".into(),
        )),
        Err(_) => Err(Failure::Timeout(timeout())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    use tokio::io::{AsyncReadExt, DuplexStream};

    struct Transport {
        writer: AsyncMutex<Option<DuplexStream>>,
        pending: Pending<u32>,
        closed: AtomicBool,
    }
    impl Transport {
        fn pair(capacity: usize) -> (Arc<Self>, DuplexStream) {
            let (a, b) = tokio::io::duplex(capacity);
            (
                Arc::new(Self {
                    writer: AsyncMutex::new(Some(a)),
                    pending: Mutex::default(),
                    closed: AtomicBool::new(false),
                }),
                b,
            )
        }
        async fn send(&self, id: u64, bytes: &[u8], ms: u64) -> Result<u32, Failure> {
            send(
                &self.writer,
                &self.pending,
                &self.closed,
                id,
                "set_mode",
                bytes,
                Instant::now() + Duration::from_millis(ms),
            )
            .await
        }
        async fn registered(&self, id: u64) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !self.pending.lock().unwrap().contains_key(&id) {
                    tokio::task::yield_now().await
                }
            })
            .await
            .unwrap()
        }
        fn has(&self, id: u64) -> bool {
            self.pending.lock().unwrap().contains_key(&id)
        }
        fn sibling(&self, id: u64) -> oneshot::Receiver<u32> {
            let (tx, rx) = oneshot::channel();
            self.pending.lock().unwrap().insert(id, tx);
            rx
        }
    }

    #[tokio::test]
    async fn request_frame_limit_counts_newline_and_preserves_a_healthy_connection() {
        const LIMIT: usize = zhub_core::DAEMON_RPC_MAX_REQUEST_BYTES;
        let (conn, mut peer) = Transport::pair(LIMIT + 16);
        let (prefix, suffix) = (
            b"{\"id\":1,\"method\":\"import_vpn_smart\",\"params\":{\"text\":\"".as_slice(),
            b"\"}}\n".as_slice(),
        );
        let make_frame = |len: usize| {
            let mut frame = prefix.to_vec();
            frame.resize(len - suffix.len(), b' ');
            frame.extend_from_slice(suffix);
            frame
        };
        let oversized = make_frame(LIMIT + 1);
        let _sibling = conn.sibling(99);
        let outcome = conn.send(1, &oversized, 100).await;
        assert!(
            matches!(outcome, Err(Failure::NotSent(ref message)) if message.contains("2 MiB")),
            "a file larger than the daemon frame limit must fail before transmission"
        );
        assert!(!conn.has(1) && conn.has(99));
        assert!(!conn.closed.load(Ordering::Acquire));

        // The same connection must still accept a frame exactly at the boundary, including LF.
        let allowed = make_frame(LIMIT);
        let (result, ()) = tokio::join!(conn.send(2, &allowed, 5000), async {
            let mut bytes = vec![0; LIMIT];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(
                bytes, allowed,
                "an oversized request sent bytes or corrupted the next frame"
            );
            conn.pending
                .lock()
                .unwrap()
                .remove(&2)
                .unwrap()
                .send(7)
                .unwrap();
        });
        assert_eq!(result.unwrap(), 7);
    }

    #[tokio::test]
    async fn cancellation_waiting_for_writer_removes_only_own_claim() {
        let (conn, _peer) = Transport::pair(32);
        let _sibling = conn.sibling(99);
        let _hold = conn.writer.lock().await;
        let c = conn.clone();
        let task = tokio::spawn(async move { c.send(1, b"one\n", 5000).await });
        conn.registered(1).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!conn.has(1) && conn.has(99));
        assert!(!conn.closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn already_expired_budget_never_writes_to_a_ready_transport() {
        let (conn, mut peer) = Transport::pair(32);
        let result = send(
            &conn.writer,
            &conn.pending,
            &conn.closed,
            1,
            "set_mode",
            b"one\n",
            Instant::now(),
        )
        .await;
        assert!(matches!(result, Err(Failure::NotSent(_))));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), peer.read_u8())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn writer_queue_timeout_is_not_sent_without_retiring_connection() {
        let (conn, _peer) = Transport::pair(32);
        let _hold = conn.writer.lock().await;
        let result = tokio::time::timeout(Duration::from_secs(1), conn.send(1, b"one\n", 20))
            .await
            .unwrap();
        assert!(matches!(result, Err(Failure::NotSent(_))));
        assert!(!conn.has(1) && !conn.closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn cancellation_after_full_frame_keeps_sibling_and_next_response() {
        let (conn, mut peer) = Transport::pair(32);
        let _sibling = conn.sibling(99);
        let c = conn.clone();
        let task = tokio::spawn(async move { c.send(1, b"one\n", 5000).await });
        let mut frame = [0; 4];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"one\n");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!conn.has(1) && conn.has(99) && !conn.closed.load(Ordering::Acquire));
        let c = conn.clone();
        let task = tokio::spawn(async move { c.send(2, b"two\n", 5000).await });
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"two\n");
        conn.pending
            .lock()
            .unwrap()
            .remove(&2)
            .unwrap()
            .send(7)
            .unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 7);
    }

    #[tokio::test]
    async fn aborted_partial_frame_is_retired_before_queued_writer_can_append() {
        let (conn, mut peer) = Transport::pair(1);
        let sibling = conn.sibling(99);
        let c = conn.clone();
        let first = tokio::spawn(async move { c.send(1, b"first request\n", 5000).await });
        assert_eq!(peer.read_u8().await.unwrap(), b'f');
        let c = conn.clone();
        let queued = tokio::spawn(async move { c.send(2, b"second request\n", 5000).await });
        conn.registered(2).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(matches!(queued.await.unwrap(), Err(Failure::NotSent(_))));
        assert!(sibling.await.is_err() && conn.closed.load(Ordering::Acquire));
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert!(tail.len() <= 1 && !tail.contains(&b'\n'));
        assert!(conn.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn partial_write_timeout_is_ambiguous_but_reply_timeout_keeps_transport() {
        let (stalled, _peer) = Transport::pair(1);
        assert!(matches!(
            stalled.send(1, b"long request\n", 20).await,
            Err(Failure::Timeout(_))
        ));
        assert!(stalled.closed.load(Ordering::Acquire) && !stalled.has(1));
        let (healthy, _peer) = Transport::pair(32);
        assert!(matches!(
            healthy.send(2, b"short\n", 20).await,
            Err(Failure::Timeout(_))
        ));
        assert!(!healthy.closed.load(Ordering::Acquire) && !healthy.has(2));
    }
}

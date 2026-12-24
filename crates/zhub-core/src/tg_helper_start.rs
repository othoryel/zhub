//! Local subprocess configuration and startup acknowledgement; no network I/O.
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout};

type Output = Lines<BufReader<ChildStdout>>;

async fn exchange<W: AsyncWrite + Unpin, R: AsyncBufRead + Unpin>(
    input: &mut W,
    output: &mut Lines<R>,
    payload: &[u8],
    budget: Duration,
) -> Result<serde_json::Value, String> {
    let line = tokio::time::timeout(budget, async {
        let write_error = |err| format!("Failed to configure tg-ws-proxy helper: {err}");
        input.write_all(payload).await.map_err(write_error)?;
        input.write_all(b"\n").await.map_err(write_error)?;
        input.flush().await.map_err(write_error)?;
        output
            .next_line()
            .await
            .ok()
            .flatten()
            .ok_or_else(|| "tg-ws-proxy helper did not report readiness".to_owned())
    })
    .await
    .map_err(|_| "tg-ws-proxy helper startup timed out".to_owned())??;
    let value: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
    if value.get("event").and_then(|v| v.as_str()) != Some("ready") {
        return Err(value
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("tg-ws-proxy helper failed to start")
            .to_owned());
    }
    Ok(value)
}

pub(super) async fn initialize(
    child: &mut Child,
    payload: &[u8],
    budget: Duration,
) -> Result<(ChildStdin, Output, serde_json::Value), String> {
    let init = async {
        let mut input = child
            .stdin
            .take()
            .ok_or("tg-ws-proxy helper stdin is unavailable")?;
        let mut output = BufReader::new(
            child
                .stdout
                .take()
                .ok_or("tg-ws-proxy helper stdout is unavailable")?,
        )
        .lines();
        let ready = exchange(&mut input, &mut output, payload, budget).await?;
        Ok::<_, String>((input, output, ready))
    }
    .await;
    match init {
        Ok(started) => Ok(started),
        Err(detail) => {
            // The error path dropped both pipes. Only the child of this attempt
            // may be terminated. The caller also sets kill_on_drop for cancellation.
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.start_kill();
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(1), child.wait()).await,
                    Ok(Ok(_))
                ) {
                    return Err(format!("{detail}; could not confirm helper exit"));
                }
            }
            Err(detail)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::Path, process::Stdio};
    use tokio::{
        io::{duplex, AsyncReadExt},
        process::Command,
    };

    #[tokio::test]
    async fn ready_malformed_error_and_early_eof_preserve_start_contract() {
        for (message, expected) in [
            (
                "{\"event\":\"ready\",\"bound_addr\":\"127.0.0.1:1234\"}\n",
                None,
            ),
            ("not json\n", Some("failed to start")),
            (
                "{\"event\":\"error\",\"detail\":\"fixture rejected\"}\n",
                Some("fixture rejected"),
            ),
            ("", Some("did not report readiness")),
        ] {
            let (mut input, mut fake_stdin) = duplex(64);
            let (mut fake_stdout, output) = duplex(128);
            let mut lines = BufReader::new(output).lines();
            let peer = async {
                let mut wire = [0; 8];
                fake_stdin.read_exact(&mut wire).await.unwrap();
                assert_eq!(&wire, b"fixture\n");
                fake_stdout.write_all(message.as_bytes()).await.unwrap();
                fake_stdout.shutdown().await.unwrap();
            };
            let (result, _) = tokio::join!(
                exchange(&mut input, &mut lines, b"fixture", Duration::from_secs(2)),
                peer
            );
            match expected {
                Some(error) => assert!(result.unwrap_err().contains(error)),
                None => assert_eq!(result.unwrap()["bound_addr"], "127.0.0.1:1234"),
            }
        }
    }

    #[tokio::test]
    async fn blocked_pipe_and_silent_ready_both_respect_startup_deadline() {
        for block_write in [true, false] {
            let (mut input, _held_stdin) = duplex(8);
            let (_held_stdout, output) = duplex(8);
            let mut lines = BufReader::new(output).lines();
            let payload = vec![b'x'; if block_write { 256 } else { 1 }];
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                exchange(&mut input, &mut lines, &payload, Duration::from_millis(40)),
            )
            .await
            .unwrap();
            assert!(result.unwrap_err().contains("timed out"));
        }
    }

    const MARKER: &str = "ZHUB_FIXTURE_TG_START_WITNESS";

    #[test]
    fn inert_process_fixture() {
        let Some(path) = std::env::var_os(MARKER) else {
            return;
        };
        #[cfg(windows)]
        let _owned = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(path)
                .unwrap()
        };
        #[cfg(not(windows))]
        std::fs::write(path, b"ready").unwrap();
        std::thread::sleep(Duration::from_secs(6)); // hard ceiling if the parent is lost
    }

    async fn own_inert_child(marker: &Path) -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "tg_proxy::helper_start::tests::inert_process_fixture",
                "--nocapture",
            ])
            .env(MARKER, marker)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(0x0800_0000);
        let child = command.spawn().unwrap();
        tokio::time::timeout(Duration::from_secs(4), async {
            while !marker.is_file() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("inert child never acquired its witness");
        child
    }

    #[tokio::test]
    async fn failed_start_reaps_only_the_child_being_initialized() {
        let dir = tempfile::tempdir().unwrap();
        let mut other = own_inert_child(&dir.path().join("unrelated")).await;
        let mut child = own_inert_child(&dir.path().join("starting")).await;
        let result = initialize(
            &mut child,
            &vec![b'x'; 1024 * 1024],
            Duration::from_millis(80),
        )
        .await;
        assert!(result.err().unwrap().contains("timed out"));
        assert!(child.try_wait().unwrap().is_some());
        assert!(other.try_wait().unwrap().is_none());
        other.kill().await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cancelling_caller_drops_child_and_releases_owned_handle() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("starting");
        let mut child = own_inert_child(&marker).await;
        let started = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let bytes = vec![b'x'; 1024 * 1024];
            let _ = started.0.send(());
            let _ = initialize(&mut child, &bytes, Duration::from_secs(4)).await;
        });
        started.1.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), async {
            while std::fs::OpenOptions::new()
                .write(true)
                .open(&marker)
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cancelled startup retained child's exclusive handle");
    }
}

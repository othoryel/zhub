//! Supervise the short-lived VPN profile validator, not a tunnel process.
use crate::{ZhubError, ZhubResult};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

fn spawn_checker(command: &mut Command) -> std::io::Result<Child> {
    #[cfg(windows)]
    command.creation_flags(super::CREATE_NO_WINDOW);
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(super) async fn validate(
    command: &mut Command,
    config: &[u8],
    budget: Duration,
) -> ZhubResult<()> {
    let mut child = spawn_checker(command)?;
    check_child(&mut child, config, budget).await
}

async fn check_child(child: &mut Child, config: &[u8], budget: Duration) -> ZhubResult<()> {
    let result = tokio::time::timeout(budget, async {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("checker stdin missing"))?;
        input.write_all(config).await?;
        input.flush().await?;
        drop(input); // EOF tells the checker its entire configuration has arrived.
        child.wait().await
    })
    .await;
    const REJECTED: &str =
        "sing-box rejected the VPN profile. Check the profile and sing-box version.";
    match result {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(_)) => Err(ZhubError::Config(REJECTED.into())),
        failure => {
            // Never inspect or return child output: it can contain profile credentials.
            let exited = if matches!(child.try_wait(), Ok(Some(_))) {
                true
            } else {
                let _ = child.start_kill();
                matches!(
                    tokio::time::timeout(Duration::from_secs(1), child.wait()).await,
                    Ok(Ok(_))
                )
            };
            if !exited {
                return Err(ZhubError::Platform(
                    "VPN profile validation failed; could not confirm checker exit.".into(),
                ));
            }
            if failure.is_err() {
                Err(ZhubError::Platform(
                    "sing-box profile validation timed out.".into(),
                ))
            } else {
                Err(ZhubError::Config(REJECTED.into()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    const MODE: &str = "ZHUB_FIXTURE_VALIDATOR_MODE";
    const READY: &str = "ZHUB_FIXTURE_VALIDATOR_READY";
    const SECRET: &str = "NOT-A-REAL-PROFILE-SECRET";

    fn fixture_cmd(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "platform::profile_preflight::tests::checker_fixture",
                "--nocapture",
            ])
            .env(MODE, mode);
        command
    }

    #[test]
    fn checker_fixture() {
        let Ok(mode) = std::env::var(MODE) else {
            return;
        };
        #[cfg(windows)]
        let _witness = std::env::var_os("ZHUB_FIXTURE_VALIDATOR_WITNESS").map(|path| {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(path)
                .unwrap()
        });
        if let Some(path) = std::env::var_os(READY) {
            fs::write(path, b"ready").unwrap();
        }
        if mode != "no-read" {
            let input = std::io::read_to_string(std::io::stdin()).unwrap();
            assert_eq!(input, SECRET);
        }
        match mode.as_str() {
            "valid" => {}
            "invalid" => {
                eprintln!("{SECRET}");
                std::process::exit(19);
            }
            "no-read" | "late-exit" => std::thread::sleep(Duration::from_secs(6)),
            _ => panic!("unknown test mode"),
        }
    }

    async fn wait_ready(path: &Path) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !path.is_file() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("test process did not start");
    }

    #[tokio::test]
    async fn valid_and_invalid_checkers_preserve_result_without_disclosing_output() {
        validate(
            &mut fixture_cmd("valid"),
            SECRET.as_bytes(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let err = validate(
            &mut fixture_cmd("invalid"),
            SECRET.as_bytes(),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rejected"));
        assert!(!err.to_string().contains(SECRET));
    }

    #[tokio::test]
    async fn deadline_includes_blocked_stdin_and_wait_and_reaps_only_owned_checker() {
        for mode in ["no-read", "late-exit"] {
            let temp = tempfile::tempdir().unwrap();
            let ready = temp.path().join("ready");
            let mut command = fixture_cmd(mode);
            command.env(READY, &ready);
            let mut child = spawn_checker(&mut command).unwrap();
            wait_ready(&ready).await;
            let data = if mode == "no-read" {
                vec![b'x'; 2 * 1024 * 1024]
            } else {
                SECRET.as_bytes().to_vec()
            };
            let started = tokio::time::Instant::now();
            let error = check_child(&mut child, &data, Duration::from_millis(150))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("timed out"), "{error}");
            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(
                child.try_wait().unwrap().is_some(),
                "checker still running after deadline"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn aborted_validation_releases_the_owning_checker_handle() {
        let temp = tempfile::tempdir().unwrap();
        let ready = temp.path().join("ready");
        let witness = temp.path().join("witness");
        let mut command = fixture_cmd("no-read");
        command
            .env(READY, &ready)
            .env("ZHUB_FIXTURE_VALIDATOR_WITNESS", &witness);
        let work = tokio::spawn(async move {
            validate(
                &mut command,
                &vec![0; 2 * 1024 * 1024],
                Duration::from_secs(5),
            )
            .await
        });
        wait_ready(&ready).await;
        assert!(
            fs::File::open(&witness).is_err(),
            "test child did not hold witness exclusively"
        );
        work.abort();
        assert!(work.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(3), async {
            while fs::File::open(&witness).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("aborted checker outlived validation");
    }
}

use std::error::Error;
use std::io::{self, BufRead, Write};
use std::time::Duration;

use zhub_core::tg_proxy::TgProxyRuntime;
use zhub_core::TgProxySettings;

#[tokio::main]
async fn main() {
    zhub_core::init_crypto_provider();
    if let Err(err) = run().await {
        eprintln!("tg-ws-proxy: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err("missing TG WS Proxy settings on stdin".into());
    }
    let settings: TgProxySettings = serde_json::from_str(&line)?;
    let runtime = TgProxyRuntime::new();
    let bound = match runtime.start(&settings).await {
        Ok(bound) => bound,
        Err(err) => {
            println!(
                "{}",
                serde_json::json!({
                    "event": "error",
                    "detail": err.to_string(),
                })
            );
            io::stdout().flush()?;
            return Err(err.to_string().into());
        }
    };
    println!(
        "{}",
        serde_json::json!({
            "event": "ready",
            "bound_addr": bound.to_string(),
        })
    );
    io::stdout().flush()?;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        let mut buffer = String::new();
        loop {
            buffer.clear();
            match locked.read_line(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = shutdown_tx.send(());
    });

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let term_sig = terminate_signal();
    tokio::pin!(term_sig);
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.tick().await;

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => break,
            _ = &mut ctrl_c => break,
            _ = &mut term_sig => break,
            _ = interval.tick() => {
                let status = runtime.status(&settings);
                let mut line = serde_json::json!({
                    "event": "stats",
                    "running": status.running,
                    "active_connections": status.active_connections,
                    "total_connections": status.total_connections,
                    "ws_connections": status.ws_connections,
                    "cf_connections": status.cf_connections,
                    "tcp_connections": status.tcp_connections,
                    "bytes_up": status.bytes_up,
                    "bytes_down": status.bytes_down,
                    "last_error": status.last_error,
                })
                .to_string();
                line.push('\n');
                let write_res = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    let mut out = io::stdout().lock();
                    out.write_all(line.as_bytes())?;
                    out.flush()
                })
                .await
                .map_err(|e| io::Error::other(format!("stdout task failed: {e}")))?;
                write_res?;
                if !status.running {
                    break;
                }
            }
        }
    }

    runtime.stop().await;
    Ok(())
}

#[cfg(unix)]
async fn terminate_signal() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut signal) => {
            signal.recv().await;
        }
        Err(_) => {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn terminate_signal() {
    std::future::pending::<()>().await;
}

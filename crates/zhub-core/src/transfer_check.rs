use std::time::{Duration, Instant};

#[derive(serde::Serialize, Debug)]
pub struct Sample {
    bytes: usize,
    status: Option<u16>,
    ms: u128,
    result: &'static str,
}

#[derive(serde::Serialize, Debug)]
pub struct Check {
    host: &'static str,
    samples: Vec<Sample>,
}

async fn sample(client: &reqwest::Client, url: &str) -> Sample {
    let start = Instant::now();
    let mut bytes = 0;
    let mut status = None;
    let result = async {
        let mut response = match client
            .get(url)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache")
            .header("Range", "bytes=0-65535")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return "timeout",
            Err(_) => return "network",
        };
        status = Some(response.status().as_u16());
        if !matches!(status, Some(200 | 206)) {
            return "http";
        }
        if response
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v != "identity")
        {
            return "encoded";
        }
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    bytes += chunk.len();
                    if bytes >= 65536 {
                        return "ok";
                    }
                }
                Ok(None) => return "short",
                Err(_) if (16000..=20480).contains(&bytes) => return "stall",
                Err(e) if e.is_timeout() => return "timeout",
                Err(_) => return "network",
            }
        }
    }
    .await;
    Sample {
        bytes,
        status,
        ms: start.elapsed().as_millis(),
        result,
    }
}

async fn check(client: &reqwest::Client, host: &'static str, url: &str) -> Check {
    let samples = vec![sample(client, url).await, sample(client, url).await];
    Check { host, samples }
}

pub async fn run() -> Result<Vec<Check>, String> {
    let c = reqwest::Client::builder()
        .no_proxy()
        .no_gzip()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(9))
        .build()
        .map_err(|e| e.to_string())?;
    let (cf, google, js) = tokio::join!(
        check(
            &c,
            "Cloudflare",
            "https://speed.cloudflare.com/__down?bytes=65536"
        ),
        check(
            &c,
            "Google CDN",
            "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"
        ),
        check(
            &c,
            "jsDelivr",
            "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"
        ),
    );
    Ok(vec![cf, google, js])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn distinguishes_truncation_from_success_and_short_resource() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::init_crypto_provider();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let task = tokio::spawn(async move {
            for (len, actual) in [(65536, 16384), (16384, 16384), (65536, 65536)] {
                let (mut conn, _) = server.accept().await.unwrap();
                conn.read(&mut [0; 2048]).await.unwrap();
                conn.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                conn.write_all(&vec![1; actual]).await.unwrap();
            }
        });
        let c = reqwest::Client::builder().no_proxy().build().unwrap();
        for expected in ["stall", "short", "ok"] {
            assert_eq!(sample(&c, &url).await.result, expected);
        }
        task.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires public HTTPS"]
    async fn live_transfer_diagnostic() {
        crate::init_crypto_provider();
        for row in run().await.unwrap() {
            println!("{row:?}");
            assert_eq!(row.samples.len(), 2);
        }
    }
}

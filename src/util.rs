//! Shared async/I/O, time, and HTTP response utilities.

use anyhow::Result;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use serde::Serialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Write all bytes to an async stream within `timeout`, returning an explicit labeled error on timeout.
pub async fn write_all_timed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &[u8],
    timeout: Duration,
    label: &str,
) -> Result<()> {
    tokio::time::timeout(timeout, stream.write_all(buf))
        .await
        .map_err(|_| anyhow::anyhow!("{label} write timeout"))??;
    Ok(())
}

/// Cancel `tok` and await `jh` up to `grace` before aborting and reaping it.
pub async fn stop_task_grace<T>(tok: CancellationToken, mut jh: JoinHandle<T>, grace: Duration) {
    tok.cancel();
    if tokio::time::timeout(grace, &mut jh).await.is_err() {
        jh.abort();
        let _ = jh.await;
    }
}

/// Current wall-clock time in whole seconds since `UNIX_EPOCH` (saturates to 0 if clock precedes epoch).
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current wall-clock time in milliseconds since `UNIX_EPOCH` (saturates to 0 if clock precedes epoch).
pub fn unix_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Build an HTTP `Response<Full<Bytes>>` without panicking on header validation.
pub fn http_response(
    status: StatusCode,
    content_type: &str,
    body: impl Into<Bytes>,
    extra_headers: &[(&str, &str)],
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(content_type) {
            builder = builder.header("content-type", hv);
        }
    }
    for (k, v) in extra_headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// Serialize `val` as JSON with standard security headers (`no-store`, `nosniff`).
pub fn json_resp<T: Serialize + ?Sized>(status: StatusCode, val: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    http_response(
        status,
        "application/json; charset=utf-8",
        bytes,
        &[
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ],
    )
}

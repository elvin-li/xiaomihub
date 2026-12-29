//! Official JSONZ file format.
//!
//! `file = u32le(uncompressed_len) ‖ rawDEFLATE(utf8(JSON)) ‖ u64le(XXH3_64(seed 0, all preceding bytes))`
//!
//! Verified against files written by the production hub (the spec's §1.1 omits the 4-byte
//! length prefix; the hash covers prefix + deflate). The official writer uses libdeflate
//! level 6; we use flate2 level 6, which produces a different but equally valid stream.

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::Path;
use xxhash_rust::xxh3::xxh3_64;

/// Upper bound for one decoded JSONZ document (graphs are a few KiB).
pub const MAX_JSONZ_BYTES: usize = 4 * 1024 * 1024;

/// Error texts of the official loader.
pub const ERR_WRONG_LENGTH: &str = "Wrong file length";
/// Trailer hash mismatch.
pub const ERR_CORRUPTED: &str = "Data corrupted";

/// Encode a JSON text into JSONZ bytes.
pub fn encode_bytes(json: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(json.len() / 2 + 16);
    body.extend_from_slice(&(json.len() as u32).to_le_bytes());
    let mut enc = DeflateEncoder::new(body, Compression::new(6));
    // Writing into a Vec cannot fail.
    let _ = enc.write_all(json);
    let mut body = enc.finish().unwrap_or_default();
    let h = xxh3_64(&body);
    body.extend_from_slice(&h.to_le_bytes());
    body
}

/// Encode a JSON value (`JSON.stringify` with JS number formatting).
pub fn encode(v: &Value) -> Vec<u8> {
    encode_bytes(super::js::json_stringify(v).as_bytes())
}

/// Decode JSONZ bytes into the JSON text, verifying length and trailer.
pub fn decode_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() <= 8 {
        return Err(ERR_WRONG_LENGTH.into());
    }
    let (body, trailer) = raw.split_at(raw.len() - 8);
    let mut t = [0u8; 8];
    t.copy_from_slice(trailer);
    if xxh3_64(body) != u64::from_le_bytes(t) {
        return Err(ERR_CORRUPTED.into());
    }
    if body.len() < 4 {
        return Err(ERR_CORRUPTED.into());
    }
    let expected = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if expected > MAX_JSONZ_BYTES {
        return Err(ERR_CORRUPTED.into());
    }
    let mut out = Vec::with_capacity(expected.min(64 * 1024));
    DeflateDecoder::new(&body[4..])
        .take(MAX_JSONZ_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("Decompress error: {e}"))?;
    if out.len() != expected {
        return Err(ERR_CORRUPTED.into());
    }
    Ok(out)
}

/// Decode JSONZ bytes into a JSON value.
pub fn decode(raw: &[u8]) -> Result<Value, String> {
    let txt = decode_bytes(raw)?;
    serde_json::from_slice(&txt).map_err(|e| format!("SyntaxError: {e}"))
}

/// `fs.loadJSONZ(path)`; `shown` is the path printed in error messages.
pub fn load(path: &Path, shown: &str) -> Result<Value, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Load file {shown} error: {}", neg_errno(&e)))?;
    if meta.len() as usize > MAX_JSONZ_BYTES + 16 {
        return Err(ERR_CORRUPTED.into());
    }
    let raw = std::fs::read(path).map_err(|_| format!("Open file {shown} error"))?;
    decode(&raw)
}

/// `fs.saveJSONZ(path, v)`: plain write (callers delete the old file first, like official).
pub fn save(path: &Path, v: &Value) -> std::io::Result<()> {
    std::fs::write(path, encode(v))
}

/// The negative errno QuickJS `os.stat` reports (`-2` for ENOENT).
pub fn neg_errno(e: &std::io::Error) -> i32 {
    match e.raw_os_error() {
        Some(n) => -n,
        None if e.kind() == std::io::ErrorKind::NotFound => -2,
        None => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `holiday/settings.jsonz` exactly as synced from a production hub (public holiday data).
    const REAL_HOLIDAY: &[u8] = include_bytes!("testdata/holiday_settings.jsonz");

    #[test]
    fn decodes_real_holiday_file() {
        let v = decode(REAL_HOLIDAY).expect("real file decodes");
        let y = v.get("2026").expect("year 2026");
        assert!(y["holiday"].as_array().unwrap().iter().any(|d| d == "20260101"));
        assert!(y.get("workday").is_some());
        // Re-encoding round-trips.
        assert_eq!(decode(&encode(&v)).unwrap(), v);
    }

    #[test]
    fn rejects_bad_trailer_and_short_files() {
        let mut b = REAL_HOLIDAY.to_vec();
        let n = b.len();
        b[n - 1] ^= 0xff;
        assert_eq!(decode(&b), Err(ERR_CORRUPTED.into()));
        let mut b = REAL_HOLIDAY.to_vec();
        b[6] ^= 0x55;
        assert_eq!(decode(&b), Err(ERR_CORRUPTED.into()));
        assert_eq!(decode(&[0u8; 8]), Err(ERR_WRONG_LENGTH.into()));
    }

    #[test]
    fn round_trip_and_layout() {
        let v = json!({"homeId": "123", "n": 1, "x": [true, null, 1.5]});
        let b = encode(&v);
        let txt = super::super::js::json_stringify(&v);
        assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize, txt.len());
        let h = xxh3_64(&b[..b.len() - 8]);
        assert_eq!(&b[b.len() - 8..], &h.to_le_bytes());
        assert_eq!(decode(&b).unwrap(), v);
    }

    #[test]
    fn load_reports_official_errors() {
        let dir = std::env::temp_dir().join(format!("geek-jsonz-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("missing.jsonz");
        assert_eq!(load(&p, "/x/missing.jsonz"), Err("Load file /x/missing.jsonz error: -2".into()));
        let p2 = dir.join("ok.jsonz");
        save(&p2, &json!({"a": 1})).unwrap();
        assert_eq!(load(&p2, "ok").unwrap(), json!({"a": 1}));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Optional check against the real `config.jsonz` (it holds a home id, so it is not
    /// committed): set `XH_GEEK_REAL_AUTOLOCAL_DIR` to a synced `autoLocal` directory.
    #[test]
    fn decodes_real_config_if_available() {
        let Ok(dir) = std::env::var("XH_GEEK_REAL_AUTOLOCAL_DIR") else {
            return;
        };
        let p = std::path::Path::new(&dir).join("config.jsonz");
        let raw = std::fs::read(&p).expect("config.jsonz readable");
        let v = decode(&raw).expect("real config decodes");
        assert!(v.get("homeId").and_then(Value::as_str).is_some());
    }
}

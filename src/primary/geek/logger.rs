//! Rule log, format v3 (spec §5.8 / §7).
//!
//! `<dir>/0.log` grows to [`LOG_FILE_TH`] bytes, then rotates. Official rotation compresses
//! `0.log` into `1.log.zst` with the `zstd` binary; this crate has no zstd encoder, so rotated
//! files are kept as plain `N.log` (`1.log` = newest archive, at most `LOG_FILE_MAX_NUM - 1`
//! archives). `get_log(n)` returns the raw content of `<n>.log` (or `""`).

use super::js;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Log format version (first field of every line).
pub const LOG_VERSION: u32 = 3;
/// Rotation threshold in bytes.
pub const LOG_FILE_TH: u64 = 2_000_000;
/// Most bytes `getLog` returns for one file. A log file rotates once it passes
/// [`LOG_FILE_TH`], so a healthy file never reaches this; it only bounds memory when rotation
/// broke (the official engine reads the whole file into one result).
pub const LOG_READ_MAX: u64 = LOG_FILE_TH + 256 * 1024;
/// Number of files kept (`0.log` + archives).
pub const LOG_FILE_MAX_NUM: u32 = 25;

/// One log entry, mirroring the official `Logger.log` argument shapes.
#[derive(Debug, Clone, PartialEq)]
pub enum LogEntry {
    /// `l`: emission over a typed link. `value` is the JS concatenation text.
    Link { graph: String, src: String, dst: String, value: String },
    /// `e`: node error.
    Error { graph: String, node: String, code: i64, msg: Option<String> },
    /// `i`: node info.
    Info { graph: String, node: String, info: String },
    /// `r`: rule enable/disable.
    Rule { graph: String, info: String },
}

impl LogEntry {
    /// Format one line (without the trailing newline) at wall time `ms`.
    pub fn format(&self, ms: i64) -> String {
        match self {
            LogEntry::Link { graph, src, dst, value } => format!("{LOG_VERSION}|{ms}|l|{graph}|{src}|{dst}|{value}"),
            LogEntry::Error { graph, node, code, msg } => format!(
                "{LOG_VERSION}|{ms}|e|{graph}|{node}|{}|{}",
                js::number_to_string(*code as f64),
                msg.as_deref().unwrap_or("error")
            ),
            LogEntry::Info { graph, node, info } => format!("{LOG_VERSION}|{ms}|i|{graph}|{node}|{info}"),
            LogEntry::Rule { graph, info } => format!("{LOG_VERSION}|{ms}|r|{graph}|{info}"),
        }
    }
}

/// Appending rule logger with size-based rotation.
pub struct RuleLogger {
    dir: PathBuf,
    file: Option<File>,
    size: u64,
    threshold: u64,
    max_num: u32,
    /// Lines kept in memory for tests (`None` in production).
    capture: Option<Vec<String>>,
}

impl RuleLogger {
    /// Logger writing to `dir` (created if missing). Failures disable logging silently,
    /// like the official `tryLog`.
    pub fn open(dir: &Path) -> Self {
        Self::with_limits(dir, LOG_FILE_TH, LOG_FILE_MAX_NUM)
    }

    /// Logger that writes nothing (trial constructions of a graph).
    pub fn discard() -> Self {
        Self { dir: PathBuf::new(), file: None, size: 0, threshold: LOG_FILE_TH, max_num: LOG_FILE_MAX_NUM, capture: None }
    }

    /// Logger with custom rotation limits (tests).
    pub fn with_limits(dir: &Path, threshold: u64, max_num: u32) -> Self {
        let _ = std::fs::create_dir_all(dir);
        let mut l = Self { dir: dir.to_path_buf(), file: None, size: 0, threshold, max_num, capture: None };
        l.reopen(false);
        l
    }

    /// Keep a copy of every written line in memory (test harness).
    pub fn enable_capture(&mut self) {
        self.capture = Some(Vec::new());
    }

    /// Take captured lines.
    pub fn take_captured(&mut self) -> Vec<String> {
        self.capture.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Log directory (`getLogPath`).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, n: u32) -> PathBuf {
        self.dir.join(format!("{n}.log"))
    }

    fn reopen(&mut self, truncate: bool) {
        let p = self.path(0);
        let f = if truncate {
            File::create(&p)
        } else {
            OpenOptions::new().create(true).append(true).open(&p)
        };
        self.file = f.ok();
        self.size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
    }

    /// Write one entry at wall time `ms`.
    pub fn log(&mut self, e: &LogEntry, ms: i64) {
        let mut line = e.format(ms);
        if let Some(c) = self.capture.as_mut() {
            c.push(line.clone());
        }
        line.push('\n');
        let Some(f) = self.file.as_mut() else { return };
        if f.write_all(line.as_bytes()).is_err() {
            return;
        }
        self.size += line.len() as u64;
        if self.size > self.threshold {
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        self.file = None;
        let max = (1..self.max_num.max(2) + 8).filter(|k| self.path(*k).exists()).max().unwrap_or(0);
        for k in (1..=max).rev() {
            if k + 1 >= self.max_num {
                let _ = std::fs::remove_file(self.path(k));
            } else {
                let _ = std::fs::rename(self.path(k), self.path(k + 1));
            }
        }
        let _ = std::fs::rename(self.path(0), self.path(1));
        self.reopen(true);
    }

    /// `getLog {num}`: raw content of `<num>.log`, or `""` when it does not exist. At most
    /// [`LOG_READ_MAX`] bytes are read; a larger file yields its newest lines (cut at a line
    /// start).
    pub fn get_log(&self, num: &str) -> String {
        self.get_log_capped(num, LOG_READ_MAX)
    }

    fn get_log_capped(&self, num: &str, cap: u64) -> String {
        if num.contains('/') || num.contains("..") {
            return String::new();
        }
        let Ok(mut f) = File::open(self.dir.join(format!("{num}.log"))) else { return String::new() };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let skipped = len.saturating_sub(cap);
        if skipped > 0 && f.seek(SeekFrom::Start(skipped)).is_err() {
            return String::new();
        }
        let mut buf = Vec::with_capacity(len.min(cap) as usize);
        if f.take(cap).read_to_end(&mut buf).is_err() {
            return String::new();
        }
        if skipped > 0 {
            // The first line is cut in the middle: drop it.
            match buf.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    buf.drain(..=i);
                }
                None => buf.clear(),
            }
        }
        String::from_utf8(buf).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_formats_are_exact() {
        let g = "1767024000000".to_string();
        assert_eq!(
            LogEntry::Rule { graph: g.clone(), info: r#"{"enable":true}"#.into() }.format(1767024000100),
            r#"3|1767024000100|r|1767024000000|{"enable":true}"#
        );
        assert_eq!(
            LogEntry::Link { graph: g.clone(), src: "aLampOn001.output".into(), dst: "aDelay0001.input".into(), value: "null".into() }
                .format(1767024005000),
            "3|1767024005000|l|1767024000000|aLampOn001.output|aDelay0001.input|null"
        );
        assert_eq!(
            LogEntry::Error { graph: g.clone(), node: "aFanOn0001".into(), code: -704002023, msg: Some("device offline".into()) }
                .format(1767024016000),
            "3|1767024016000|e|1767024000000|aFanOn0001|-704002023|device offline"
        );
        assert_eq!(
            LogEntry::Error { graph: g.clone(), node: "n".into(), code: -1, msg: None }.format(1),
            "3|1|e|1767024000000|n|-1|error"
        );
        assert_eq!(
            LogEntry::Info { graph: g, node: "cnt1".into(), info: r#"{"n":3}"#.into() }.format(1767024017000),
            r#"3|1767024017000|i|1767024000000|cnt1|{"n":3}"#
        );
    }

    #[test]
    fn rotation_keeps_max_files() {
        let dir = std::env::temp_dir().join(format!("geek-log-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut l = RuleLogger::with_limits(&dir, 60, 4);
        for i in 0..40 {
            l.log(&LogEntry::Rule { graph: format!("g{i}"), info: "x".repeat(20) }, i);
        }
        assert!(dir.join("0.log").exists());
        assert!(dir.join("1.log").exists());
        assert!(dir.join("3.log").exists());
        assert!(!dir.join("4.log").exists(), "max_num=4 keeps 0..3");
        assert!(l.get_log("1").contains("|r|g"));
        assert_eq!(l.get_log("9"), "");
        assert_eq!(l.get_log("../x"), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reopen_appends_and_get_log_reads_current_file() {
        let dir = std::env::temp_dir().join(format!("geek-log2-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut l = RuleLogger::open(&dir);
            l.log(&LogEntry::Rule { graph: "g".into(), info: r#"{"enable":true}"#.into() }, 5);
        }
        let mut l = RuleLogger::open(&dir);
        l.enable_capture();
        l.log(&LogEntry::Info { graph: "g".into(), node: "n".into(), info: "x".into() }, 6);
        assert_eq!(l.get_log("0"), "3|5|r|g|{\"enable\":true}\n3|6|i|g|n|x\n");
        assert_eq!(l.take_captured(), vec!["3|6|i|g|n|x".to_string()]);
        assert_eq!(l.dir(), dir.as_path());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_log_reads_at_most_the_cap_and_keeps_the_newest_whole_lines() {
        let dir = std::env::temp_dir().join(format!("geek-log3-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut l = RuleLogger::open(&dir);
        for i in 0..50 {
            l.log(&LogEntry::Info { graph: "g".into(), node: "n".into(), info: format!("line-{i:02}") }, i);
        }
        let all = l.get_log("0");
        assert_eq!(all.lines().count(), 50);
        // Under the cap: whole file. Over it: the newest lines only, none of them cut.
        assert_eq!(l.get_log_capped("0", all.len() as u64), all);
        let tail = l.get_log_capped("0", 100);
        assert!(tail.len() <= 100, "{}", tail.len());
        assert!(tail.ends_with("|i|g|n|line-49\n"), "{tail:?}");
        assert!(tail.lines().all(|x| x.starts_with("3|") && x.contains("|i|g|n|line-")), "{tail:?}");
        assert!(all.ends_with(&tail));
        assert_eq!(l.get_log_capped("0", 3), "", "a cap inside one line leaves nothing");
        assert_eq!(l.get_log_capped("9", 100), "");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

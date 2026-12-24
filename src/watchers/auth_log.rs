use crate::event::{AuthOutcome, Event};
use crate::watchers::{Watcher, WatcherFuture};
use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const READ_CHUNK_BYTES: usize = 8192;
const MAX_PENDING_LINE_BYTES: usize = 64 * 1024;

static SSH_ACCEPTED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)")
        .expect("static SSH accepted regex must compile")
});

static SSH_FAILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    )
    .expect("static SSH failed regex must compile")
});

/// Parses a single auth.log line safely without slice indexing panics.
pub fn parse_auth_line(line: &str) -> Option<Event> {
    if let Some(caps) = SSH_ACCEPTED_RE.captures(line) {
        return Some(Event::AuthEvent {
            outcome: AuthOutcome::Accepted,
            method: caps["method"].to_string(),
            user: caps["user"].to_string(),
            ip: caps["ip"].to_string(),
        });
    }
    if let Some(caps) = SSH_FAILED_RE.captures(line) {
        return Some(Event::AuthEvent {
            outcome: AuthOutcome::Failed,
            method: caps["method"].to_string(),
            user: caps["user"].to_string(),
            ip: caps["ip"].to_string(),
        });
    }
    None
}

/// Non-destructive, rotation-aware file tailer that buffers incomplete lines across polls.
/// On Unix, retains an open handle and `(dev, ino)` identity so pre-rotation records are
/// drained before switching to a replacement file. On non-Unix platforms, reopens the
/// configured path on each poll and compares creation timestamp + size so replacements
/// of any size are detected cleanly without locking the file against rotation.
pub struct LogTailer {
    path: PathBuf,
    file: Option<File>,
    #[cfg(unix)]
    open_identity: Option<(u64, u64)>,
    #[cfg(not(unix))]
    last_created: Option<std::time::SystemTime>,
    offset: u64,
    pending: Vec<u8>,
    initialized: bool,
    start_at_end: bool,
}

impl LogTailer {
    pub fn new(path: PathBuf, start_at_end: bool) -> Self {
        Self {
            path,
            file: None,
            #[cfg(unix)]
            open_identity: None,
            #[cfg(not(unix))]
            last_created: None,
            offset: 0,
            pending: Vec::new(),
            initialized: false,
            start_at_end,
        }
    }

    /// Reads only newly appended complete lines since the previous poll.
    #[cfg(unix)]
    pub fn poll_new_lines(&mut self) -> std::io::Result<Vec<String>> {
        let mut lines = Vec::new();

        if self.file.is_none() {
            match File::open(&self.path) {
                Ok(mut f) => {
                    let meta = f.metadata()?;
                    self.open_identity = Some(file_identity(&meta));
                    if !self.initialized && self.start_at_end {
                        self.offset = meta.len();
                        f.seek(SeekFrom::Start(self.offset))?;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(lines);
                    }
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.file = Some(f);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(lines),
                Err(err) => return Err(err),
            }
        }

        // First read any newly appended bytes from the currently open handle (including
        // records written to a renamed file right before logrotate replaced the path).
        if let Some(ref mut open_file) = self.file {
            let handle_meta = open_file.metadata()?;
            if handle_meta.len() < self.offset {
                debug!(path = %self.path.display(), "Log file truncated in place; resetting offset to 0");
                self.offset = 0;
                self.pending.clear();
                open_file.seek(SeekFrom::Start(0))?;
            }
            read_available_lines(open_file, &mut self.offset, &mut self.pending, &mut lines)?;
        }

        // Check whether the path now points to a replaced file (logrotate).
        // If records were already collected from the old handle, deliver them even if the
        // subsequent path metadata lookup fails temporarily.
        let replaced = match std::fs::metadata(&self.path) {
            Ok(path_meta) => self.open_identity != Some(file_identity(&path_meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                if !lines.is_empty() {
                    warn!(
                        path = %self.path.display(),
                        error = %err,
                        "Metadata lookup failed after draining records; delivering collected lines"
                    );
                    return Ok(lines);
                }
                return Err(err);
            }
        };

        if replaced {
            debug!(path = %self.path.display(), "Log rotation detected; switching to replacement file at offset 0");
            self.file = None;
            self.offset = 0;
            self.pending.clear();
            self.open_identity = None;

            match File::open(&self.path) {
                Ok(mut fresh) => {
                    let fresh_meta = fresh.metadata()?;
                    self.open_identity = Some(file_identity(&fresh_meta));
                    read_available_lines(
                        &mut fresh,
                        &mut self.offset,
                        &mut self.pending,
                        &mut lines,
                    )?;
                    self.file = Some(fresh);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    if !lines.is_empty() {
                        warn!(
                            path = %self.path.display(),
                            error = %err,
                            "Failed opening replacement log after draining old records; delivering collected lines"
                        );
                        return Ok(lines);
                    }
                    return Err(err);
                }
            }
        }

        Ok(lines)
    }

    /// Reads only newly appended complete lines on non-Unix platforms. Retains the open
    /// handle so records written to the old file before rename are drained first, then checks
    /// the configured path's creation timestamp/length to detect replacements of any size.
    #[cfg(not(unix))]
    pub fn poll_new_lines(&mut self) -> std::io::Result<Vec<String>> {
        let mut lines = Vec::new();

        if self.file.is_none() {
            match File::open(&self.path) {
                Ok(mut f) => {
                    let meta = f.metadata()?;
                    self.last_created = meta.created().ok();
                    if !self.initialized && self.start_at_end {
                        self.offset = meta.len();
                        f.seek(SeekFrom::Start(self.offset))?;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(lines);
                    }
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.file = Some(f);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(lines),
                Err(err) => return Err(err),
            }
        }

        // 1. Drain any newly appended bytes from the retained handle first (including records
        //    written right before a rename/rotation).
        if let Some(ref mut open_file) = self.file {
            let handle_meta = open_file.metadata()?;
            if handle_meta.len() < self.offset {
                debug!(path = %self.path.display(), "Log file truncated in place; resetting offset to 0");
                self.offset = 0;
                self.pending.clear();
                open_file.seek(SeekFrom::Start(0))?;
            }
            read_available_lines(open_file, &mut self.offset, &mut self.pending, &mut lines)?;
        }

        // 2. Check configured path metadata to detect replacement of any size.
        let replaced = match std::fs::metadata(&self.path) {
            Ok(path_meta) => {
                let path_created = path_meta.created().ok();
                path_meta.len() < self.offset
                    || (self.last_created.is_some()
                        && path_created.is_some()
                        && self.last_created != path_created)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                if !lines.is_empty() {
                    warn!(
                        path = %self.path.display(),
                        error = %err,
                        "Metadata lookup failed after draining records; delivering collected lines"
                    );
                    return Ok(lines);
                }
                return Err(err);
            }
        };

        if replaced {
            debug!(path = %self.path.display(), "Log replacement detected; switching to replacement file at offset 0");
            self.file = None;
            self.offset = 0;
            self.pending.clear();
            self.last_created = None;

            match File::open(&self.path) {
                Ok(mut fresh) => {
                    let fresh_meta = fresh.metadata()?;
                    self.last_created = fresh_meta.created().ok();
                    read_available_lines(
                        &mut fresh,
                        &mut self.offset,
                        &mut self.pending,
                        &mut lines,
                    )?;
                    self.file = Some(fresh);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    if !lines.is_empty() {
                        warn!(
                            path = %self.path.display(),
                            error = %err,
                            "Failed opening replacement log after draining old records; delivering collected lines"
                        );
                        return Ok(lines);
                    }
                    return Err(err);
                }
            }
        }

        Ok(lines)
    }
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

fn read_available_lines(
    file: &mut File,
    offset: &mut u64,
    pending: &mut Vec<u8>,
    out_lines: &mut Vec<String>,
) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(*offset))?;
    let mut buf = [0u8; READ_CHUNK_BYTES];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        *offset = offset.saturating_add(n as u64);

        for &byte in &buf[..n] {
            if byte == b'\n' {
                let line = String::from_utf8_lossy(pending)
                    .trim_end_matches('\r')
                    .to_string();
                pending.clear();
                if !line.is_empty() {
                    out_lines.push(line);
                }
            } else if pending.len() < MAX_PENDING_LINE_BYTES {
                pending.push(byte);
            }
        }
    }

    Ok(())
}

pub struct AuthLogWatcher {
    pub path: PathBuf,
    pub poll_interval: Duration,
}

impl AuthLogWatcher {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            poll_interval: Duration::from_secs(2),
        }
    }
}

impl Watcher for AuthLogWatcher {
    fn name(&self) -> &'static str {
        "auth_log"
    }

    fn run<'a>(&'a self, tx: mpsc::Sender<Event>) -> WatcherFuture<'a> {
        Box::pin(async move {
            info!(path = %self.path.display(), "AuthLogWatcher active (non-destructive tail mode)");
            let mut tailer = LogTailer::new(self.path.clone(), true);
            let mut ticker = tokio::time::interval(self.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut warned_error = false;

            loop {
                ticker.tick().await;
                match tailer.poll_new_lines() {
                    Ok(lines) => {
                        warned_error = false;
                        for line in lines {
                            if let Some(event) = parse_auth_line(&line)
                                && tx.send(event).await.is_err()
                            {
                                return Ok(());
                            }
                        }
                    }
                    Err(err) => {
                        if !warned_error {
                            warn!(
                                path = %self.path.display(),
                                error = %err,
                                "Unable to read auth log; will keep retrying"
                            );
                            warned_error = true;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;

    #[test]
    fn parses_valid_ssh_lines_and_never_panics_on_malformed_token_counts() {
        let malformed_samples = [
            "",
            "Accepted password",
            "Dec 24 01:02:03 host sshd[1]: Accepted password for",
            "Dec 24 01:02:03 host sshd[1]: Accepted password for root",
            "Dec 24 01:02:03 host sshd[1]: Accepted password for root from",
            "a b c d e f g h Accepted password",
            "1 2 3 4 5 6 7 8 Accepted password",
        ];
        for sample in malformed_samples {
            assert!(
                parse_auth_line(sample).is_none(),
                "malformed line should return None safely: {sample}"
            );
        }

        let accepted = "Dec 24 19:10:00 prod-1 sshd[4212]: Accepted publickey for deploy from 203.0.113.10 port 51234 ssh2";
        match parse_auth_line(accepted) {
            Some(Event::AuthEvent {
                outcome,
                method,
                user,
                ip,
            }) => {
                assert_eq!(outcome, AuthOutcome::Accepted);
                assert_eq!(method, "publickey");
                assert_eq!(user, "deploy");
                assert_eq!(ip, "203.0.113.10");
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        let failed = "Dec 24 19:11:00 prod-1 sshd[4213]: Failed password for invalid user admin from 198.51.100.4 port 44312 ssh2";
        match parse_auth_line(failed) {
            Some(Event::AuthEvent {
                outcome,
                method,
                user,
                ip,
            }) => {
                assert_eq!(outcome, AuthOutcome::Failed);
                assert_eq!(method, "password");
                assert_eq!(user, "admin");
                assert_eq!(ip, "198.51.100.4");
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn tailer_retains_partial_lines_across_polls_and_never_deletes_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        std::fs::write(&path, "old line 1\n").expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("initial poll").is_empty());
        assert!(path.exists(), "tailer must NEVER delete auth.log");

        // Write first half of a line WITHOUT trailing newline.
        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("append");
            write!(
                file,
                "Dec 24 00:00:01 h sshd[1]: Accepted publickey for deploy from "
            )
            .expect("write half 1");
            file.flush().expect("flush");
        }
        assert!(
            tailer.poll_new_lines().expect("poll half 1").is_empty(),
            "incomplete line must wait for newline"
        );

        // Complete the line on next write.
        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(file, "203.0.113.10 port 51234 ssh2").expect("write half 2");
            file.flush().expect("flush");
        }
        let completed = tailer.poll_new_lines().expect("poll half 2");
        assert_eq!(completed.len(), 1);
        assert!(parse_auth_line(&completed[0]).is_some());
        assert!(path.exists());

        // Truncate in place and write a new complete line.
        std::fs::write(&path, "rotated\n").expect("truncate");
        let after_truncate = tailer.poll_new_lines().expect("post-truncate poll");
        assert_eq!(after_truncate, vec!["rotated".to_string()]);
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn tailer_drains_old_file_before_switching_on_rename_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.1");
        std::fs::write(&path, "initial\n").expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());

        // Append a record to the old file, then rotate via rename and create a replacement file.
        {
            let mut old_file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                old_file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for pre_rot from 10.0.0.1"
            )
            .expect("write pre-rot");
        }
        std::fs::rename(&path, &rotated_path).expect("rename rotate");
        std::fs::write(
            &path,
            "Dec 24 00:00:02 h sshd[2]: Accepted password for post_rot from 10.0.0.2\n",
        )
        .expect("write new file");

        let drained = tailer.poll_new_lines().expect("poll across rotation");
        assert_eq!(drained.len(), 2);
        assert!(drained[0].contains("pre_rot"));
        assert!(drained[1].contains("post_rot"));
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_tailer_switches_to_larger_replacement_file_after_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.old");
        std::fs::write(&path, "short\n").expect("write short initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());

        // Append an unread record to the old file, then rotate to a larger replacement file.
        {
            let mut old_file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                old_file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for win_pre_rot from 10.0.0.8"
            )
            .expect("write pre-rot");
        }
        std::thread::sleep(Duration::from_millis(25));
        std::fs::rename(&path, &rotated_path).expect("rename");
        std::fs::write(
            &path,
            "Dec 24 00:00:02 h sshd[2]: Accepted password for win_post_rot from 10.0.0.9\n",
        )
        .expect("write larger replacement");

        let read_lines = tailer.poll_new_lines().expect("poll after replacement");
        assert_eq!(read_lines.len(), 2);
        assert!(read_lines[0].contains("win_pre_rot"));
        assert!(read_lines[1].contains("win_post_rot"));
    }
}

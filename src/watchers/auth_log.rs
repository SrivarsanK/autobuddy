use crate::event::{AuthOutcome, Event};
use crate::watchers::{Watcher, WatcherFuture};
use regex::Regex;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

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

/// Non-destructive, rotation-aware file tailer. Never modifies or deletes the watched file.
pub struct LogTailer {
    path: PathBuf,
    offset: u64,
    #[cfg(unix)]
    last_inode: Option<u64>,
    initialized: bool,
    start_at_end: bool,
}

impl LogTailer {
    pub fn new(path: PathBuf, start_at_end: bool) -> Self {
        Self {
            path,
            offset: 0,
            #[cfg(unix)]
            last_inode: None,
            initialized: false,
            start_at_end,
        }
    }

    /// Reads only newly appended lines since the previous poll, handling truncation and logrotate.
    pub fn poll_new_lines(&mut self) -> std::io::Result<Vec<String>> {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let len = metadata.len();

        #[cfg(unix)]
        let current_inode = {
            use std::os::unix::fs::MetadataExt;
            Some(metadata.ino())
        };

        if !self.initialized {
            self.initialized = true;
            #[cfg(unix)]
            {
                self.last_inode = current_inode;
            }
            if self.start_at_end {
                self.offset = len;
                return Ok(Vec::new());
            }
        }

        // Detect log rotation or file truncation.
        #[cfg(unix)]
        let rotated = self.last_inode != current_inode || len < self.offset;
        #[cfg(not(unix))]
        let rotated = len < self.offset;

        if rotated {
            debug!(path = %self.path.display(), "Log rotation or truncation detected; resetting offset to 0");
            self.offset = 0;
            #[cfg(unix)]
            {
                self.last_inode = current_inode;
            }
        }

        if len == self.offset {
            return Ok(Vec::new());
        }

        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        let mut reader = BufReader::new(file);
        let mut lines = Vec::new();
        let mut buf = Vec::new();

        loop {
            buf.clear();
            let bytes_read = reader.read_until(b'\n', &mut buf)?;
            if bytes_read == 0 {
                break;
            }
            self.offset = self.offset.saturating_add(bytes_read as u64);
            let line = String::from_utf8_lossy(&buf)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            if !line.is_empty() {
                lines.push(line);
            }
        }

        Ok(lines)
    }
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
        // Previously crashed with index-out-of-bounds on 9- and 10-token lines!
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
    fn tailer_reads_appends_handles_rotation_and_never_deletes_log_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        std::fs::write(&path, "old line 1\n").expect("write initial");

        // Start at EOF: existing lines are skipped, file remains intact.
        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("initial poll").is_empty());
        assert!(path.exists(), "tailer must NEVER delete auth.log");

        // Append two new lines.
        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for alice from 10.0.0.5"
            )
            .expect("write line");
            writeln!(
                file,
                "Dec 24 00:00:02 h sshd[2]: Failed password for root from 10.0.0.6"
            )
            .expect("write line");
        }
        let appended = tailer.poll_new_lines().expect("poll appended");
        assert_eq!(appended.len(), 2);
        assert!(parse_auth_line(&appended[0]).is_some());
        assert!(parse_auth_line(&appended[1]).is_some());

        // Subsequent poll without new writes returns empty, file still intact.
        assert!(tailer.poll_new_lines().expect("idle poll").is_empty());
        assert!(path.exists());

        // Truncate/rotate file with shorter fresh content.
        std::fs::write(&path, "rotated\n").expect("truncate");
        let after_rotate = tailer.poll_new_lines().expect("post-rotation poll");
        assert_eq!(after_rotate, vec!["rotated".to_string()]);
        assert!(path.exists());
    }
}

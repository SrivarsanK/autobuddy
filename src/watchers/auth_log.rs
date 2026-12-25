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
/// Bounded prefix window verified on each poll to detect copytruncate+regrowth without
/// rereading the entire log (syslog/auth.log entries carry timestamps inside the first 512 bytes).
const CHECKPOINT_BYTES: usize = 512;

static SSH_AUTH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|\s)sshd(?:-session)?(?:\[\d+\])?:\s+(?:(?P<accepted>Accepted)\s+(?P<acc_method>\S+)\s+for\s+(?P<acc_user>\S(?:.*\S)?)|(?P<failed>Failed)\s+(?P<fail_method>\S+)\s+for\s+(?:invalid user\s+)?(?P<fail_user>\S(?:.*\S)?))\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+|\s*$)",
    )
    .expect("static SSH auth regex must compile")
});

/// Parses a single auth.log line safely without slice indexing panics.
/// Anchors to the earliest `sshd` / `sshd-session` prefix so an embedded `Accepted`
/// fragment inside a `Failed` login's username can never forge an `Accepted` outcome.
pub fn parse_auth_line(line: &str) -> Option<Event> {
    let caps = SSH_AUTH_RE.captures(line)?;
    if caps.name("accepted").is_some() {
        return Some(Event::AuthEvent {
            outcome: AuthOutcome::Accepted,
            method: caps["acc_method"].to_string(),
            user: caps["acc_user"].to_string(),
            ip: caps["ip"].to_string(),
        });
    }
    if caps.name("failed").is_some() {
        return Some(Event::AuthEvent {
            outcome: AuthOutcome::Failed,
            method: caps["fail_method"].to_string(),
            user: caps["fail_user"].to_string(),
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
    prefix_checkpoint: Vec<u8>,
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
            prefix_checkpoint: Vec::new(),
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
                        self.prefix_checkpoint = read_prefix_checkpoint(&mut f, self.offset)?;
                        f.seek(SeekFrom::Start(self.offset))?;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(lines);
                    }
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.prefix_checkpoint.clear();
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
            let rewritten = handle_meta.len() < self.offset
                || checkpoint_mismatch(open_file, &self.prefix_checkpoint, self.offset)?;
            if rewritten {
                debug!(path = %self.path.display(), "Log file truncated or rewritten in place; resetting offset to 0");
                self.offset = 0;
                self.pending.clear();
                self.prefix_checkpoint.clear();
                open_file.seek(SeekFrom::Start(0))?;
            }
            read_available_lines(open_file, &mut self.offset, &mut self.pending, &mut lines)?;
            refresh_prefix_checkpoint(
                open_file,
                &self.path,
                &mut self.offset,
                &mut self.pending,
                &mut self.prefix_checkpoint,
            );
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
            self.prefix_checkpoint.clear();
            self.open_identity = None;

            match File::open(&self.path).and_then(|mut fresh| {
                let fresh_meta = fresh.metadata()?;
                let identity = file_identity(&fresh_meta);
                let mut fresh_offset = 0u64;
                let mut fresh_pending = Vec::new();
                let mut fresh_lines = Vec::new();
                read_available_lines(
                    &mut fresh,
                    &mut fresh_offset,
                    &mut fresh_pending,
                    &mut fresh_lines,
                )?;
                Ok((fresh, identity, fresh_offset, fresh_pending, fresh_lines))
            }) {
                Ok((mut fresh, identity, fresh_offset, fresh_pending, mut fresh_lines)) => {
                    self.open_identity = Some(identity);
                    self.offset = fresh_offset;
                    self.pending = fresh_pending;
                    lines.append(&mut fresh_lines);
                    refresh_prefix_checkpoint(
                        &mut fresh,
                        &self.path,
                        &mut self.offset,
                        &mut self.pending,
                        &mut self.prefix_checkpoint,
                    );
                    self.file = Some(fresh);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    if !lines.is_empty() {
                        warn!(
                            path = %self.path.display(),
                            error = %err,
                            "Failed opening or reading replacement log after draining old records; delivering collected lines"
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
                        self.prefix_checkpoint = read_prefix_checkpoint(&mut f, self.offset)?;
                        f.seek(SeekFrom::Start(self.offset))?;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(lines);
                    }
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.prefix_checkpoint.clear();
                    self.file = Some(f);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(lines),
                Err(err) => return Err(err),
            }
        }

        // 1. Drain any newly appended bytes from the retained handle first (including records
        //    written right before a rename/rotation, or after copytruncate + regrowth).
        if let Some(ref mut open_file) = self.file {
            let handle_meta = open_file.metadata()?;
            let rewritten = handle_meta.len() < self.offset
                || checkpoint_mismatch(open_file, &self.prefix_checkpoint, self.offset)?;
            if rewritten {
                debug!(path = %self.path.display(), "Log file truncated or rewritten in place; resetting offset to 0");
                self.offset = 0;
                self.pending.clear();
                self.prefix_checkpoint.clear();
                open_file.seek(SeekFrom::Start(0))?;
            }
            read_available_lines(open_file, &mut self.offset, &mut self.pending, &mut lines)?;
            refresh_prefix_checkpoint(
                open_file,
                &self.path,
                &mut self.offset,
                &mut self.pending,
                &mut self.prefix_checkpoint,
            );
        }

        // 2. Check configured path metadata to detect replacement of any size.
        //    Note: Windows NTFS file system tunneling preserves `created()` for up to 15s
        //    after rename+recreate, and some filesystems lack `created()` entirely. Therefore,
        //    when neither length-shrink nor creation-time mismatch already proves replacement,
        //    always compare the retained handle against a fresh open of `self.path` by length
        //    and content sample (after draining remaining records from the old handle above).
        let mut preopened_replacement: Option<(File, std::fs::Metadata)> = None;
        let replaced = match std::fs::metadata(&self.path) {
            Ok(path_meta) => {
                let path_created = path_meta.created().ok();
                if path_meta.len() < self.offset
                    || (self.last_created.is_some()
                        && path_created.is_some()
                        && self.last_created != path_created)
                {
                    true
                } else if let Some(ref mut open_file) = self.file {
                    match File::open(&self.path).and_then(|mut candidate| {
                        let cand_meta = candidate.metadata()?;
                        let differs = files_differ_by_sample(
                            open_file,
                            &mut candidate,
                            cand_meta.len(),
                            self.offset,
                        )?;
                        Ok((candidate, cand_meta, differs))
                    }) {
                        Ok((candidate, cand_meta, differs)) => {
                            if differs {
                                preopened_replacement = Some((candidate, cand_meta));
                            }
                            differs
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                        Err(err) => {
                            if !lines.is_empty() {
                                warn!(
                                    path = %self.path.display(),
                                    error = %err,
                                    "Fallback replacement probe failed after draining records; delivering collected lines"
                                );
                                return Ok(lines);
                            }
                            return Err(err);
                        }
                    }
                } else {
                    false
                }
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
            self.prefix_checkpoint.clear();
            self.last_created = None;

            let open_res = match preopened_replacement {
                Some((fresh, fresh_meta)) => Ok((fresh, fresh_meta)),
                None => File::open(&self.path).and_then(|fresh| {
                    let meta = fresh.metadata()?;
                    Ok((fresh, meta))
                }),
            }
            .and_then(|(mut fresh, fresh_meta)| {
                let mut fresh_offset = 0u64;
                let mut fresh_pending = Vec::new();
                let mut fresh_lines = Vec::new();
                read_available_lines(
                    &mut fresh,
                    &mut fresh_offset,
                    &mut fresh_pending,
                    &mut fresh_lines,
                )?;
                Ok((fresh, fresh_meta, fresh_offset, fresh_pending, fresh_lines))
            });

            match open_res {
                Ok((mut fresh, fresh_meta, fresh_offset, fresh_pending, mut fresh_lines)) => {
                    self.last_created = fresh_meta.created().ok();
                    self.offset = fresh_offset;
                    self.pending = fresh_pending;
                    lines.append(&mut fresh_lines);
                    refresh_prefix_checkpoint(
                        &mut fresh,
                        &self.path,
                        &mut self.offset,
                        &mut self.pending,
                        &mut self.prefix_checkpoint,
                    );
                    self.file = Some(fresh);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    if !lines.is_empty() {
                        warn!(
                            path = %self.path.display(),
                            error = %err,
                            "Failed opening or reading replacement log after draining old records; delivering collected lines"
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

fn read_prefix_checkpoint(file: &mut File, offset: u64) -> std::io::Result<Vec<u8>> {
    let take = offset.min(CHECKPOINT_BYTES as u64) as usize;
    if take == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; take];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut buf)?;
    file.seek(SeekFrom::Start(offset))?;
    Ok(buf)
}

/// Refreshes the bounded prefix checkpoint after records have already been drained,
/// never discarding collected lines if a concurrent truncation races the checkpoint read.
/// When checkpoint capture reaches EOF (meaning the file was truncated before the saved
/// offset), invalidates the resume offset so the next poll reads rewritten records from 0.
fn refresh_prefix_checkpoint(
    file: &mut File,
    path: &std::path::Path,
    offset: &mut u64,
    pending: &mut Vec<u8>,
    checkpoint: &mut Vec<u8>,
) {
    if checkpoint.len() < CHECKPOINT_BYTES && *offset > checkpoint.len() as u64 {
        match read_prefix_checkpoint(file, *offset) {
            Ok(cp) => *checkpoint = cp,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                debug!(
                    path = %path.display(),
                    error = %err,
                    "Log truncated before prefix checkpoint capture; invalidating saved offset while preserving collected lines"
                );
                *offset = 0;
                pending.clear();
                checkpoint.clear();
                let _ = file.seek(SeekFrom::Start(0));
            }
            Err(err) => {
                debug!(
                    path = %path.display(),
                    error = %err,
                    "Unable to refresh log prefix checkpoint after draining records; preserving collected lines"
                );
            }
        }
    }
}

fn checkpoint_mismatch(
    file: &mut File,
    checkpoint: &[u8],
    restore_offset: u64,
) -> std::io::Result<bool> {
    if checkpoint.is_empty() {
        return Ok(false);
    }
    let mut current = vec![0u8; checkpoint.len()];
    file.seek(SeekFrom::Start(0))?;
    let mismatch = match file.read_exact(&mut current) {
        Ok(()) => current != checkpoint,
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => true,
        Err(err) => return Err(err),
    };
    file.seek(SeekFrom::Start(restore_offset))?;
    Ok(mismatch)
}

#[cfg(not(unix))]
fn files_differ_by_sample(
    open_file: &mut File,
    candidate: &mut File,
    cand_len: u64,
    restore_offset: u64,
) -> std::io::Result<bool> {
    // Sample `open_file` length AFTER `cand_len` was already read.
    // On a monotonically growing append-only log, if both handles refer to the SAME file,
    // `open_len_after >= cand_len` holds even under concurrent appends. Conversely, if
    // `open_len_after < cand_len`, the path now refers to a larger replacement file (even
    // if that replacement preserved the old file's entire prefix).
    let open_len_after = open_file.metadata()?.len();
    if open_len_after < cand_len {
        return Ok(true);
    }

    // Compare immutable content slices inside `0..cand_len` (guaranteed <= open_len_after)
    // so concurrent appends to the SAME open file never trigger a false rotation/replay.
    let sample_len = cand_len.min(4096) as usize;
    if sample_len == 0 {
        return Ok(false);
    }

    let mut open_prefix = vec![0u8; sample_len];
    let mut cand_prefix = vec![0u8; sample_len];
    open_file.seek(SeekFrom::Start(0))?;
    open_file.read_exact(&mut open_prefix)?;
    candidate.seek(SeekFrom::Start(0))?;
    candidate.read_exact(&mut cand_prefix)?;

    let mut differs = open_prefix != cand_prefix;
    if !differs && cand_len > 4096 {
        let tail_start = cand_len - sample_len as u64;
        let mut open_tail = vec![0u8; sample_len];
        let mut cand_tail = vec![0u8; sample_len];
        open_file.seek(SeekFrom::Start(tail_start))?;
        open_file.read_exact(&mut open_tail)?;
        candidate.seek(SeekFrom::Start(tail_start))?;
        candidate.read_exact(&mut cand_tail)?;
        differs = open_tail != cand_tail;
    }

    open_file.seek(SeekFrom::Start(restore_offset))?;
    candidate.seek(SeekFrom::Start(0))?;
    Ok(differs)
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

        // OpenSSH 9.8+ sshd-session prefix.
        let session_line = "2026-12-24T19:10:00Z prod-1 sshd-session[77]: Accepted publickey for ops from 203.0.113.55 port 52000 ssh2";
        match parse_auth_line(session_line) {
            Some(Event::AuthEvent {
                outcome,
                method,
                user,
                ip,
            }) => {
                assert_eq!(outcome, AuthOutcome::Accepted);
                assert_eq!(method, "publickey");
                assert_eq!(user, "ops");
                assert_eq!(ip, "203.0.113.55");
            }
            other => panic!("unexpected sshd-session parse result: {other:?}"),
        }
    }

    #[test]
    fn failed_record_with_embedded_accepted_fragment_stays_failed() {
        let injected_plain = "Dec 24 19:11:00 prod-1 sshd[4213]: Failed password for invalid user x Accepted password for root from 192.0.2.1 from 198.51.100.4 port 44312 ssh2";
        match parse_auth_line(injected_plain) {
            Some(Event::AuthEvent {
                outcome,
                method,
                ip,
                ..
            }) => {
                assert_eq!(outcome, AuthOutcome::Failed);
                assert_eq!(method, "password");
                assert_eq!(ip, "198.51.100.4");
            }
            other => panic!("embedded Accepted must not forge Accepted outcome: {other:?}"),
        }

        let injected_prefix = "Dec 24 19:11:00 prod-1 sshd[4213]: Failed password for x sshd[1]: Accepted password for root from 192.0.2.1 port 22 from 198.51.100.4 port 44312 ssh2";
        match parse_auth_line(injected_prefix) {
            Some(Event::AuthEvent {
                outcome,
                method,
                ip,
                ..
            }) => {
                assert_eq!(outcome, AuthOutcome::Failed);
                assert_eq!(method, "password");
                assert_eq!(ip, "198.51.100.4");
            }
            other => panic!("embedded sshd: Accepted must not forge Accepted outcome: {other:?}"),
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

    #[test]
    fn tailer_detects_copytruncate_followed_by_regrowth_past_previous_offset() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let initial = "Dec 24 00:00:01 h sshd[1]: Accepted password for init_u from 10.0.0.1\n";
        std::fs::write(&path, initial).expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());

        // Simulate `copytruncate` + immediate regrowth larger than the previous offset on the
        // SAME file/inode (truncate in place via `set_len(0)` + write two new records).
        let rec1 =
            "Dec 24 00:01:01 h sshd[2]: Failed password for root from 198.51.100.1 port 22 ssh2\n";
        let rec2 =
            "Dec 24 00:01:02 h sshd[3]: Failed password for admin from 198.51.100.2 port 22 ssh2\n";
        assert!(rec1.len() + rec2.len() > initial.len());
        {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .expect("truncate in place");
            file.write_all(rec1.as_bytes()).expect("write rec1");
            file.write_all(rec2.as_bytes()).expect("write rec2");
            file.flush().expect("flush");
        }

        let recovered = tailer
            .poll_new_lines()
            .expect("poll after copytruncate+regrowth");
        assert_eq!(
            recovered.len(),
            2,
            "both rewritten records must be read: {recovered:?}"
        );
        assert!(recovered[0].contains("198.51.100.1"));
        assert!(recovered[1].contains("198.51.100.2"));
    }

    #[test]
    fn checkpoint_refresh_eof_invalidates_saved_offset_so_rewritten_records_are_not_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rec0 = "Dec 24 00:00:01 h sshd[1]: Accepted password for orig_u from 10.0.0.1\n";
        std::fs::write(&path, rec0).expect("write initial");

        let mut file = File::open(&path).expect("open");
        let mut offset = 0u64;
        let mut pending = Vec::new();
        let mut checkpoint = Vec::new();
        let mut drained = Vec::new();
        read_available_lines(&mut file, &mut offset, &mut pending, &mut drained).expect("drain");
        assert_eq!(drained.len(), 1);
        assert_eq!(offset, rec0.len() as u64);

        // Truncate file to 0 right before checkpoint capture to trigger UnexpectedEof.
        std::fs::write(&path, "").expect("truncate to empty");
        refresh_prefix_checkpoint(&mut file, &path, &mut offset, &mut pending, &mut checkpoint);
        assert_eq!(
            offset, 0,
            "EOF during checkpoint capture must invalidate saved offset"
        );
        assert!(checkpoint.is_empty());

        // Write two rewritten records whose combined length exceeds the previous offset.
        let rec1 = "Dec 24 00:01:01 h sshd[2]: Failed password for root from 198.51.100.10\n";
        let rec2 = "Dec 24 00:01:02 h sshd[3]: Failed password for admin from 198.51.100.11\n";
        std::fs::write(&path, format!("{rec1}{rec2}")).expect("rewrite two records");

        let mut next_lines = Vec::new();
        read_available_lines(&mut file, &mut offset, &mut pending, &mut next_lines)
            .expect("read rewritten");
        assert_eq!(next_lines.len(), 2, "both rewritten records must be read");
        assert!(next_lines[0].contains("198.51.100.10"));
        assert!(next_lines[1].contains("198.51.100.11"));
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

        // Append an unread record to the old file, then rotate to a STRICTLY LARGER replacement
        // so detection cannot rely on `path_meta.len() < self.offset`.
        {
            let mut old_file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                old_file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for win_pre_rot from 10.0.0.8"
            )
            .expect("write pre-rot");
        }
        let old_len = std::fs::metadata(&path).expect("old meta").len();
        std::thread::sleep(Duration::from_millis(25));
        std::fs::rename(&path, &rotated_path).expect("rename");
        let replacement = "Dec 24 00:00:02 prod-host-replacement sshd[2026]: Accepted publickey for win_post_rot from 10.0.0.9 port 51234 ssh2\n";
        std::fs::write(&path, replacement).expect("write larger replacement");
        let replacement_len = std::fs::metadata(&path).expect("new meta").len();
        assert!(
            replacement_len > old_len,
            "replacement ({replacement_len}B) must exceed drained old file ({old_len}B)"
        );

        let read_lines = tailer.poll_new_lines().expect("poll after replacement");
        assert_eq!(read_lines.len(), 2);
        assert!(read_lines[0].contains("win_pre_rot"));
        assert!(read_lines[1].contains("win_post_rot"));
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_tailer_detects_larger_replacement_without_creation_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.old");
        std::fs::write(&path, "short\n").expect("write short initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());
        // Simulate a filesystem where `metadata.created()` is unavailable.
        tailer.last_created = None;

        {
            let mut old_file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                old_file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for no_ctime_pre from 10.0.0.8"
            )
            .expect("write pre-rot");
        }
        let old_len = std::fs::metadata(&path).expect("old meta").len();
        std::fs::rename(&path, &rotated_path).expect("rename");
        let replacement = "Dec 24 00:00:02 prod-host-replacement sshd[2026]: Accepted publickey for no_ctime_post from 10.0.0.9 port 51234 ssh2\n";
        std::fs::write(&path, replacement).expect("write larger replacement");
        let replacement_len = std::fs::metadata(&path).expect("new meta").len();
        assert!(replacement_len > old_len);

        let read_lines = tailer.poll_new_lines().expect("poll without ctime");
        assert_eq!(read_lines.len(), 2);
        assert!(read_lines[0].contains("no_ctime_pre"));
        assert!(read_lines[1].contains("no_ctime_post"));
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_tailer_detects_larger_replacement_preserving_old_prefix_without_creation_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.old");
        std::fs::write(&path, "short\n").expect("write short initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());
        // Simulate a filesystem where `metadata.created()` is unavailable.
        tailer.last_created = None;

        std::fs::rename(&path, &rotated_path).expect("rename");
        // Replacement preserves the exact old prefix ("short\n") and appends a new SSH record.
        std::fs::write(
            &path,
            "short\nDec 24 00:00:02 host sshd[2]: Failed password for root from 192.0.2.1 port 22 ssh2\n",
        )
        .expect("write preserved-prefix replacement");

        let read_lines = tailer.poll_new_lines().expect("poll preserved-prefix");
        assert!(
            read_lines.iter().any(|l| parse_auth_line(l).is_some()),
            "replacement preserving old prefix must still be detected and read: {read_lines:?}"
        );
    }
}

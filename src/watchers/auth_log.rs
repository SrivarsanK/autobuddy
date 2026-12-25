use crate::event::{AuthOutcome, Event};
use crate::watchers::{Watcher, WatcherFuture};
use regex::Regex;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const READ_CHUNK_BYTES: usize = 8192;
const MAX_PENDING_LINE_BYTES: usize = 64 * 1024;
/// Upper bound on bytes drained from a log file in a single poll batch so large bursts
/// apply event-channel backpressure incrementally instead of buffering unbounded memory.
const MAX_BYTES_PER_POLL: usize = 256 * 1024;
/// Bounded prefix window verified on each poll to detect copytruncate+regrowth without
/// rereading the entire log (syslog/auth.log entries carry timestamps inside the first 512 bytes).
const CHECKPOINT_BYTES: usize = 512;
/// Maximum number of rotated replacement handles retained simultaneously while an older
/// file finishes draining bounded batches, preventing FD exhaustion under rotation storms.
const MAX_QUEUED_ROTATIONS: usize = 8;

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

/// Bounded batch returned by [`LogTailer::poll_batch`].
pub(crate) struct PollBatch {
    pub lines: Vec<String>,
    /// True when unread bytes or queued rotated files remain so the caller can deliver
    /// `lines` through backpressured channels and immediately continue draining.
    pub has_more: bool,
}

impl PollBatch {
    fn empty() -> Self {
        Self {
            lines: Vec::new(),
            has_more: false,
        }
    }
}

enum DrainOutcome {
    /// Reached EOF on the front handle with `remaining_budget` bytes left in this poll.
    Eof { remaining_budget: usize },
    /// Exhausted `MAX_BYTES_PER_POLL` before EOF; deliver collected lines and poll again.
    BudgetExhausted,
    /// Encountered an I/O read error after already collecting at least one complete line.
    PartialError,
    /// Two consecutive mid-drain rewrites occurred; offset reset cleanly to 0 for next poll.
    RetryNextPoll,
}

struct TrackedFile {
    #[cfg(unix)]
    file: File,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(not(unix))]
    handle: same_file::Handle,
    offset: u64,
    pending: Vec<u8>,
    prefix_checkpoint: Vec<u8>,
}

impl TrackedFile {
    #[cfg(unix)]
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let identity = file_identity(&file.metadata()?);
        Ok(Self {
            file,
            identity,
            offset: 0,
            pending: Vec::new(),
            prefix_checkpoint: Vec::new(),
        })
    }

    #[cfg(not(unix))]
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let handle = same_file::Handle::from_file(file)?;
        Ok(Self {
            handle,
            offset: 0,
            pending: Vec::new(),
            prefix_checkpoint: Vec::new(),
        })
    }

    fn file_mut(&mut self) -> &mut File {
        #[cfg(unix)]
        {
            &mut self.file
        }
        #[cfg(not(unix))]
        {
            self.handle.as_file_mut()
        }
    }

    fn reset_to_start(&mut self) -> std::io::Result<()> {
        self.offset = 0;
        self.pending.clear();
        self.prefix_checkpoint.clear();
        self.file_mut().seek(SeekFrom::Start(0))?;
        Ok(())
    }

    fn is_rewritten(&mut self) -> std::io::Result<bool> {
        #[cfg(unix)]
        let file = &mut self.file;
        #[cfg(not(unix))]
        let file = self.handle.as_file_mut();

        if file.metadata()?.len() < self.offset {
            return Ok(true);
        }
        checkpoint_mismatch(file, &self.prefix_checkpoint, self.offset)
    }

    fn read_lines(
        &mut self,
        out_lines: &mut Vec<String>,
        max_bytes: usize,
    ) -> std::io::Result<bool> {
        #[cfg(unix)]
        let file = &mut self.file;
        #[cfg(not(unix))]
        let file = self.handle.as_file_mut();

        read_available_lines(
            file,
            &mut self.offset,
            &mut self.pending,
            &mut self.prefix_checkpoint,
            out_lines,
            max_bytes,
        )
    }
}

/// Non-destructive, rotation-aware file tailer that buffers incomplete lines across polls.
/// Retains a bounded FIFO queue of open handles identified by kernel file identity
/// (`(dev, ino)` on Unix, volume serial + file index via `same-file` on non-Unix) so
/// pre-rotation records are drained in order and replacement handles are retained before
/// returning bounded batches even if the path rotates again during channel backpressure.
///
/// Prefix checkpoint invariant: for every tracked handle, `prefix_checkpoint` holds the exact
/// bytes `[0 .. min(offset, CHECKPOINT_BYTES)]` observed on that file generation. New bytes
/// are appended inline as they are consumed from `offset == prefix_checkpoint.len()`, never
/// by re-seeking to byte 0, and each drained batch is verified against `prefix_checkpoint`
/// before publication so mid-drain copytruncate+regrowth never emits duplicate records.
pub struct LogTailer {
    path: PathBuf,
    handles: VecDeque<TrackedFile>,
    initialized: bool,
    start_at_end: bool,
    warned_read_error: bool,
    warned_probe_error: bool,
    warned_queue_full: bool,
}

impl LogTailer {
    pub fn new(path: PathBuf, start_at_end: bool) -> Self {
        Self {
            path,
            handles: VecDeque::new(),
            initialized: false,
            start_at_end,
            warned_read_error: false,
            warned_probe_error: false,
            warned_queue_full: false,
        }
    }

    /// Reads newly appended complete lines since the previous poll (bounded per poll to
    /// `MAX_BYTES_PER_POLL` bytes).
    pub fn poll_new_lines(&mut self) -> std::io::Result<Vec<String>> {
        self.poll_batch().map(|batch| batch.lines)
    }

    /// Reads newly appended complete lines up to `MAX_BYTES_PER_POLL` bytes and reports
    /// whether additional unread bytes or queued rotated files remain.
    pub(crate) fn poll_batch(&mut self) -> std::io::Result<PollBatch> {
        self.poll_batch_with_hook(|| {})
    }

    fn poll_batch_with_hook<F: FnMut()>(
        &mut self,
        mut after_precheck: F,
    ) -> std::io::Result<PollBatch> {
        let mut lines = Vec::new();

        if self.handles.is_empty() {
            match TrackedFile::open(&self.path) {
                Ok(mut tracked) => {
                    if !self.initialized && self.start_at_end {
                        let (offset, checkpoint) = init_start_at_end(tracked.file_mut())?;
                        tracked.offset = offset;
                        tracked.prefix_checkpoint = checkpoint;
                        self.initialized = true;
                        self.handles.push_back(tracked);
                        return Ok(PollBatch::empty());
                    }
                    self.initialized = true;
                    self.handles.push_back(tracked);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(PollBatch::empty());
                }
                Err(err) => return Err(err),
            }
        }

        let mut remaining_budget = MAX_BYTES_PER_POLL;
        let mut rotations_popped = 0usize;
        let mut hook_used = false;

        loop {
            let drain_result = if !hook_used {
                hook_used = true;
                self.drain_front_with_hook(&mut lines, remaining_budget, &mut after_precheck)
            } else {
                self.drain_front_with_hook(&mut lines, remaining_budget, || {})
            };

            match drain_result {
                Ok(DrainOutcome::BudgetExhausted) => {
                    // Retain any replacement file at `self.path` BEFORE returning the bounded
                    // batch so a subsequent rotation during channel backpressure cannot orphan it.
                    if let Err(err) = self.probe_and_enqueue_replacement() {
                        log_partial_error(
                            &mut self.warned_probe_error,
                            &self.path,
                            &err,
                            "Replacement probe failed after bounded batch; delivering collected lines",
                        );
                    }
                    return Ok(PollBatch {
                        lines,
                        has_more: true,
                    });
                }
                Ok(DrainOutcome::PartialError) | Ok(DrainOutcome::RetryNextPoll) => {
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                Ok(DrainOutcome::Eof {
                    remaining_budget: next_budget,
                }) => {
                    remaining_budget = next_budget;
                    let was_superseded = self.handles.len() > 1;

                    if let Err(err) = self.probe_and_enqueue_replacement() {
                        if was_superseded {
                            self.handles.pop_front();
                        }
                        if !lines.is_empty() {
                            log_partial_error(
                                &mut self.warned_probe_error,
                                &self.path,
                                &err,
                                "Replacement probe failed after draining records; delivering collected lines",
                            );
                            return Ok(PollBatch {
                                lines,
                                has_more: was_superseded,
                            });
                        }
                        return Err(err);
                    }

                    if self.handles.len() <= 1 {
                        return Ok(PollBatch {
                            lines,
                            has_more: false,
                        });
                    }

                    if !was_superseded {
                        // A replacement file was just detected after our EOF read on the old
                        // handle. Perform one final drain pass on the old handle before retiring
                        // it so tail records appended between EOF and rotation are captured.
                        if remaining_budget == 0 {
                            return Ok(PollBatch {
                                lines,
                                has_more: true,
                            });
                        }
                        continue;
                    }

                    // The front handle reached EOF AFTER a replacement handle was already queued.
                    // Retire it and continue draining the next handle with the remaining budget.
                    self.handles.pop_front();
                    rotations_popped += 1;
                    if remaining_budget == 0 || rotations_popped >= MAX_QUEUED_ROTATIONS {
                        return Ok(PollBatch {
                            lines,
                            has_more: true,
                        });
                    }
                }
                Err(err) => {
                    if !lines.is_empty() {
                        log_partial_error(
                            &mut self.warned_read_error,
                            &self.path,
                            &err,
                            "Read error after draining prior records; delivering collected lines",
                        );
                        return Ok(PollBatch {
                            lines,
                            has_more: false,
                        });
                    }
                    return Err(err);
                }
            }
        }
    }

    fn drain_front_with_hook<F: FnMut()>(
        &mut self,
        lines: &mut Vec<String>,
        budget: usize,
        mut after_precheck: F,
    ) -> std::io::Result<DrainOutcome> {
        let Some(front) = self.handles.front_mut() else {
            return Ok(DrainOutcome::Eof {
                remaining_budget: budget,
            });
        };

        for attempt in 0..2 {
            if front.is_rewritten()? {
                debug!(
                    path = %self.path.display(),
                    "Log file truncated or rewritten in place; resetting offset to 0"
                );
                front.reset_to_start()?;
            }

            if attempt == 0 {
                after_precheck();
            }

            let before_offset = front.offset;
            let mut staged_lines = Vec::new();
            match front.read_lines(&mut staged_lines, budget) {
                Ok(drained_to_eof) => {
                    // Verify the file generation still matches `prefix_checkpoint` BEFORE
                    // publishing `staged_lines` so records read at a stale offset during a
                    // mid-drain copytruncate+regrowth are discarded and never emitted twice.
                    let post_rewritten = if !staged_lines.is_empty() || front.offset > before_offset
                    {
                        match front.is_rewritten() {
                            Ok(rewritten) => rewritten,
                            Err(err) => {
                                if !staged_lines.is_empty() {
                                    lines.append(&mut staged_lines);
                                    log_partial_error(
                                        &mut self.warned_read_error,
                                        &self.path,
                                        &err,
                                        "Post-read verification failed after draining records; delivering collected lines",
                                    );
                                    return Ok(DrainOutcome::PartialError);
                                }
                                return Err(err);
                            }
                        }
                    } else {
                        false
                    };

                    if post_rewritten {
                        debug!(
                            path = %self.path.display(),
                            discarded_lines = staged_lines.len(),
                            "Log file rewritten mid-drain; discarding stale-generation batch and resetting to offset 0"
                        );
                        front.reset_to_start()?;
                        continue;
                    }

                    self.warned_read_error = false;
                    lines.append(&mut staged_lines);
                    if !drained_to_eof {
                        return Ok(DrainOutcome::BudgetExhausted);
                    }
                    let consumed = front.offset.saturating_sub(before_offset) as usize;
                    return Ok(DrainOutcome::Eof {
                        remaining_budget: budget.saturating_sub(consumed),
                    });
                }
                Err(err) => {
                    if !staged_lines.is_empty() {
                        if front.is_rewritten().unwrap_or(false) {
                            let _ = front.reset_to_start();
                            return Err(err);
                        }
                        lines.append(&mut staged_lines);
                        log_partial_error(
                            &mut self.warned_read_error,
                            &self.path,
                            &err,
                            "Read error after draining records from retained handle; delivering collected lines",
                        );
                        return Ok(DrainOutcome::PartialError);
                    }
                    return Err(err);
                }
            }
        }

        Ok(DrainOutcome::RetryNextPoll)
    }

    fn probe_and_enqueue_replacement(&mut self) -> std::io::Result<bool> {
        if self.handles.len() >= MAX_QUEUED_ROTATIONS {
            if !self.warned_queue_full {
                warn!(
                    path = %self.path.display(),
                    queued = self.handles.len(),
                    "Queued rotated log handles reached limit; waiting for older files to drain"
                );
                self.warned_queue_full = true;
            } else {
                debug!(
                    path = %self.path.display(),
                    queued = self.handles.len(),
                    "Queued rotated log handles still at limit"
                );
            }
            return Ok(false);
        }
        self.warned_queue_full = false;

        let Some(newest) = self.handles.back() else {
            return Ok(false);
        };
        match probe_replacement_for(&self.path, newest) {
            Ok(Some(replacement)) => {
                debug!(
                    path = %self.path.display(),
                    queued_handles = self.handles.len() + 1,
                    "Log replacement detected; retaining replacement handle in rotation queue"
                );
                self.warned_probe_error = false;
                self.handles.push_back(replacement);
                Ok(true)
            }
            Ok(None) => {
                self.warned_probe_error = false;
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
}

fn log_partial_error(warned: &mut bool, path: &Path, err: &std::io::Error, message: &str) {
    if !*warned {
        warn!(path = %path.display(), error = %err, "{message}");
        *warned = true;
    } else {
        debug!(path = %path.display(), error = %err, "{message}");
    }
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(unix)]
fn probe_replacement_for(
    path: &Path,
    newest: &TrackedFile,
) -> std::io::Result<Option<TrackedFile>> {
    let path_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if file_identity(&path_meta) == newest.identity {
        return Ok(None);
    }
    match TrackedFile::open(path) {
        Ok(fresh) if fresh.identity != newest.identity => Ok(Some(fresh)),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn probe_replacement_for(
    path: &Path,
    newest: &TrackedFile,
) -> std::io::Result<Option<TrackedFile>> {
    match TrackedFile::open(path) {
        Ok(candidate) if candidate.handle != newest.handle => Ok(Some(candidate)),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Initializes `(offset, prefix_checkpoint)` for `start_at_end = true` by reading up to
/// `CHECKPOINT_BYTES` from byte 0 before positioning at EOF. Guarantees
/// `prefix_checkpoint.len() == (offset as usize).min(CHECKPOINT_BYTES)` without relying on
/// a separate pre-read `metadata().len()` snapshot.
fn init_start_at_end(file: &mut File) -> std::io::Result<(u64, Vec<u8>)> {
    file.seek(SeekFrom::Start(0))?;
    let mut checkpoint = Vec::with_capacity(CHECKPOINT_BYTES);
    let mut buf = [0u8; CHECKPOINT_BYTES];

    while checkpoint.len() < CHECKPOINT_BYTES {
        let want = CHECKPOINT_BYTES - checkpoint.len();
        match file.read(&mut buf[..want]) {
            Ok(0) => {
                let offset = checkpoint.len() as u64;
                return Ok((offset, checkpoint));
            }
            Ok(n) => checkpoint.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let end_offset = file.seek(SeekFrom::End(0))?;
    if end_offset < CHECKPOINT_BYTES as u64 {
        file.seek(SeekFrom::Start(0))?;
        return Ok((0, Vec::new()));
    }
    Ok((end_offset, checkpoint))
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
    if !mismatch {
        file.seek(SeekFrom::Start(restore_offset))?;
    }
    Ok(mismatch)
}

/// Reads complete lines from `*offset` up to `max_bytes`, returning `Ok(true)` if EOF was
/// reached or `Ok(false)` if the byte budget was exhausted with more data remaining.
/// Extends `checkpoint` inline with the exact bytes consumed whenever
/// `checkpoint.len() < CHECKPOINT_BYTES && *offset == checkpoint.len() as u64`, preserving
/// already-captured prefix bytes `[0 .. old_offset]` without ever re-seeking to byte 0.
fn read_available_lines(
    file: &mut File,
    offset: &mut u64,
    pending: &mut Vec<u8>,
    checkpoint: &mut Vec<u8>,
    out_lines: &mut Vec<String>,
    max_bytes: usize,
) -> std::io::Result<bool> {
    if max_bytes == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(*offset))?;
    let mut buf = [0u8; READ_CHUNK_BYTES];
    let mut remaining = max_bytes;

    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = match file.read(&mut buf[..to_read]) {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if checkpoint.len() < CHECKPOINT_BYTES && *offset == checkpoint.len() as u64 {
            let take = n.min(CHECKPOINT_BYTES - checkpoint.len());
            checkpoint.extend_from_slice(&buf[..take]);
        }
        *offset = offset.saturating_add(n as u64);
        remaining -= n;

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

    Ok(false)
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
            let mut has_more = false;

            loop {
                if has_more {
                    tokio::task::yield_now().await;
                } else {
                    ticker.tick().await;
                }
                if tx.is_closed() {
                    return Ok(());
                }

                let (returned_tailer, poll_result) = match tokio::task::spawn_blocking(move || {
                    let res = tailer.poll_batch();
                    (tailer, res)
                })
                .await
                {
                    Ok(pair) => pair,
                    Err(join_err) => {
                        warn!(
                            path = %self.path.display(),
                            error = %join_err,
                            "AuthLogWatcher blocking poll task terminated unexpectedly"
                        );
                        return Ok(());
                    }
                };
                tailer = returned_tailer;

                match poll_result {
                    Ok(batch) => {
                        warned_error = false;
                        has_more = batch.has_more;
                        for line in batch.lines {
                            if let Some(event) = parse_auth_line(&line)
                                && tx.send(event).await.is_err()
                            {
                                return Ok(());
                            }
                        }
                    }
                    Err(err) => {
                        has_more = false;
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
    fn inline_checkpoint_prevents_duplicate_delivery_when_copytruncate_races_drain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rec0 = "Dec 24 00:00:01 h sshd[1]: Accepted password for orig_u from 10.0.0.1\n";
        std::fs::write(&path, rec0).expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), false);
        let first = tailer.poll_new_lines().expect("first poll");
        assert_eq!(first.len(), 1);
        assert_eq!(tailer.handles[0].offset, rec0.len() as u64);
        assert_eq!(tailer.handles[0].prefix_checkpoint, rec0.as_bytes());

        // Inject copytruncate + regrowth AFTER pre-read checkpoint validation and BEFORE
        // `read_available_lines` runs, then assert the COMBINED records delivered across the
        // racing poll and the follow-up poll contain each rewritten record exactly once.
        let rew1 = "Dec 24 00:01:01 h sshd[2]: Failed password for root from 198.51.100.10\n";
        let rew2 = "Dec 24 00:01:02 h sshd[3]: Failed password for admin from 198.51.100.11\n";
        let rewritten_all = format!("{rew1}{rew2}");
        assert!(rewritten_all.len() > rec0.len());

        let race_batch = tailer
            .poll_batch_with_hook(|| {
                std::fs::write(&path, &rewritten_all).expect("rewrite file mid-poll");
            })
            .expect("racing poll");
        let followup_batch = tailer.poll_batch().expect("follow-up poll");

        let mut combined = race_batch.lines;
        combined.extend(followup_batch.lines);
        assert_eq!(
            combined,
            vec![rew1.trim_end().to_string(), rew2.trim_end().to_string()],
            "rewritten records must be delivered once total with zero duplicates"
        );
        assert_eq!(
            tailer.handles[0].prefix_checkpoint,
            rewritten_all.as_bytes()
        );
    }

    #[test]
    fn bounded_batch_retains_replacement_handle_across_double_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rot1 = dir.path().join("auth.log.1");
        let rot2 = dir.path().join("auth.log.2");

        // Write File A exceeding MAX_BYTES_PER_POLL (256 KiB).
        let a_lines = 4_000usize;
        let mut payload_a = String::with_capacity(a_lines * 96);
        for i in 0..a_lines {
            payload_a.push_str(&format!(
                "Dec 24 00:00:01 h sshd[{i}]: Failed password for fileA_{i} from 198.51.100.1 port 22 ssh2\n"
            ));
        }
        assert!(payload_a.len() > MAX_BYTES_PER_POLL);

        // Open File A via an initial seed record, then append >256 KiB and rotate A -> B.
        std::fs::write(
            &path,
            "Dec 24 00:00:00 h sshd[0]: Accepted password for seed from 10.0.0.1 port 22 ssh2\n",
        )
        .expect("write seed");
        let mut tailer = LogTailer::new(path.clone(), false);
        assert_eq!(tailer.poll_new_lines().expect("open A").len(), 1);

        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("append A");
            f.write_all(payload_a.as_bytes()).expect("write burst A");
            f.flush().expect("flush A");
        }
        // Rotate A -> auth.log.1 and create B while A has >256 KiB unread.
        std::fs::rename(&path, &rot1).expect("rotate A -> rot1");
        let rec_b = "Dec 24 00:05:00 h sshd[9001]: Accepted publickey for mid_rot_B from 203.0.113.20 port 22 ssh2\n";
        std::fs::write(&path, rec_b).expect("write file B");

        // Poll 1 hits MAX_BYTES_PER_POLL on A and MUST retain B's handle before returning.
        let batch1 = tailer.poll_batch().expect("poll 1 bounded batch");
        assert!(batch1.has_more);
        assert!(batch1.lines.len() < a_lines);
        assert_eq!(
            tailer.handles.len(),
            2,
            "replacement file B must be retained alongside draining file A before returning"
        );

        // Simulate a SECOND rotation (B -> auth.log.2, create C) while batch1 delivery waits.
        std::fs::rename(&path, &rot2).expect("rotate B -> rot2");
        let rec_c = "Dec 24 00:06:00 h sshd[9002]: Accepted publickey for final_rot_C from 203.0.113.21 port 22 ssh2\n";
        std::fs::write(&path, rec_c).expect("write file C");

        let mut all = batch1.lines;
        let mut has_more = batch1.has_more;
        let mut iterations = 1usize;
        while has_more {
            let batch = tailer.poll_batch().expect("follow-up bounded batch");
            all.extend(batch.lines);
            has_more = batch.has_more;
            iterations += 1;
            assert!(iterations < 32, "must drain cleanly in bounded batches");
        }

        assert_eq!(all.len(), a_lines + 2);
        assert!(all[0].contains("fileA_0"));
        assert!(all[a_lines - 1].contains(&format!("fileA_{}", a_lines - 1)));
        assert!(
            all[a_lines].contains("mid_rot_B"),
            "file B must not be skipped across double rotation: {:?}",
            &all[a_lines..]
        );
        assert!(all[a_lines + 1].contains("final_rot_C"));
    }

    #[test]
    fn bounded_poll_batch_drains_large_burst_incrementally_without_dropping_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let total_lines = 4_000usize;
        let mut payload = String::with_capacity(total_lines * 96);
        for i in 0..total_lines {
            payload.push_str(&format!(
                "Dec 24 00:00:01 h sshd[{i}]: Failed password for user{i} from 198.51.100.{} port 22 ssh2\n",
                (i % 250) + 1
            ));
        }
        assert!(
            payload.len() > MAX_BYTES_PER_POLL,
            "test payload ({}) must exceed MAX_BYTES_PER_POLL ({MAX_BYTES_PER_POLL})",
            payload.len()
        );
        std::fs::write(&path, &payload).expect("write burst");

        let mut tailer = LogTailer::new(path, false);
        let first = tailer.poll_batch().expect("first bounded batch");
        assert!(
            first.has_more,
            "first poll over >256 KiB burst must stop at budget and signal has_more=true"
        );
        assert!(first.lines.len() < total_lines);

        let mut collected = first.lines;
        let mut batches = 1usize;
        let mut has_more = first.has_more;
        while has_more {
            let batch = tailer.poll_batch().expect("follow-up batch");
            collected.extend(batch.lines);
            has_more = batch.has_more;
            batches += 1;
            assert!(batches < 32, "must terminate in bounded batches");
        }

        assert!(batches >= 2);
        assert_eq!(collected.len(), total_lines);
        assert!(collected[0].contains("sshd[0]:"));
        assert!(collected[total_lines - 1].contains(&format!("sshd[{}]:", total_lines - 1)));
    }

    #[test]
    fn partial_error_warning_logs_once_until_reset() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        std::fs::write(&path, "line1\n").expect("write initial");

        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let mut warned = false;
        log_partial_error(&mut warned, &path, &err, "first failure");
        assert!(warned);
        log_partial_error(&mut warned, &path, &err, "repeat failure");
        assert!(warned);

        let mut tailer = LogTailer::new(path, false);
        tailer.warned_probe_error = true;
        tailer.warned_read_error = true;
        let lines = tailer.poll_new_lines().expect("clean poll");
        assert_eq!(lines, vec!["line1".to_string()]);
        assert!(!tailer.warned_probe_error);
        assert!(!tailer.warned_read_error);
    }

    #[tokio::test]
    async fn auth_log_watcher_streams_large_burst_through_bounded_channel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        std::fs::write(&path, "").expect("create empty auth.log");

        let watcher = AuthLogWatcher {
            path: path.clone(),
            poll_interval: Duration::from_millis(15),
        };
        let (tx, mut rx) = mpsc::channel(4);
        let handle = tokio::spawn(async move { watcher.run(tx).await });

        let ready = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                {
                    let mut f = OpenOptions::new().append(true).open(&path).expect("append");
                    writeln!(
                        f,
                        "Dec 24 00:00:00 h sshd[1]: Accepted publickey for probe from 203.0.113.1 port 22 ssh2"
                    )
                    .expect("write probe");
                    f.flush().expect("flush probe");
                }
                if let Ok(Some(Event::AuthEvent { user, .. })) =
                    tokio::time::timeout(Duration::from_millis(40), rx.recv()).await
                    && user == "probe"
                {
                    break;
                }
            }
        })
        .await;
        assert!(ready.is_ok(), "watcher should emit readiness probe");

        let burst_lines = 3_500usize;
        let mut burst = String::with_capacity(burst_lines * 96);
        for i in 0..burst_lines {
            burst.push_str(&format!(
                "Dec 24 00:01:00 h sshd[{i}]: Failed password for burst_{i} from 198.51.100.9 port 22 ssh2\n"
            ));
        }
        assert!(burst.len() > MAX_BYTES_PER_POLL);
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("append");
            f.write_all(burst.as_bytes()).expect("write burst");
            f.flush().expect("flush burst");
        }

        let mut received_burst = 0usize;
        let drained = tokio::time::timeout(Duration::from_secs(10), async {
            while received_burst < burst_lines {
                match rx.recv().await {
                    Some(Event::AuthEvent { user, .. }) if user.starts_with("burst_") => {
                        received_burst += 1;
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        })
        .await;
        assert!(
            drained.is_ok() && received_burst == burst_lines,
            "expected {burst_lines} burst events through bounded channel, received {received_burst}"
        );

        drop(rx);
        let exit = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("watcher should exit promptly after channel closes")
            .expect("join watcher");
        assert!(exit.is_ok());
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

        {
            let mut old_file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(
                old_file,
                "Dec 24 00:00:01 h sshd[1]: Accepted password for win_pre_rot from 10.0.0.8"
            )
            .expect("write pre-rot");
        }
        let old_len = std::fs::metadata(&path).expect("old meta").len();
        std::fs::rename(&path, &rotated_path).expect("rename");
        let replacement = "Dec 24 00:00:02 prod-host-replacement sshd[2026]: Accepted publickey for win_post_rot from 10.0.0.9 port 51234 ssh2\n";
        std::fs::write(&path, replacement).expect("write larger replacement");
        let replacement_len = std::fs::metadata(&path).expect("new meta").len();
        assert!(replacement_len > old_len);

        let read_lines = tailer.poll_new_lines().expect("poll after replacement");
        assert_eq!(read_lines.len(), 2);
        assert!(read_lines[0].contains("win_pre_rot"));
        assert!(read_lines[1].contains("win_post_rot"));
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_tailer_detects_larger_replacement_preserving_old_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.old");
        std::fs::write(&path, "short\n").expect("write short initial");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());

        std::fs::rename(&path, &rotated_path).expect("rename");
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

    #[cfg(not(unix))]
    #[test]
    fn windows_tailer_detects_same_length_middle_only_replacement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rotated_path = dir.path().join("auth.log.old");

        let head = format!("{}\n", "H".repeat(5_000));
        let tail = format!("{}\n", "T".repeat(5_000));
        let orig_mid = "Dec 24 00:00:01 h sshd[1]: Accepted password for orig_mid_u from 10.0.0.10 port 22 ssh2\n";
        let repl_mid = "Dec 24 00:00:01 h sshd[1]: Accepted password for repl_mid_u from 10.0.0.11 port 22 ssh2\n";
        assert_eq!(orig_mid.len(), repl_mid.len());

        let orig_content = format!("{head}{orig_mid}{tail}");
        let repl_content = format!("{head}{repl_mid}{tail}");
        assert_eq!(orig_content.len(), repl_content.len());
        std::fs::write(&path, &orig_content).expect("write original");

        let mut tailer = LogTailer::new(path.clone(), true);
        assert!(tailer.poll_new_lines().expect("init").is_empty());

        std::fs::rename(&path, &rotated_path).expect("rename");
        std::fs::write(&path, &repl_content).expect("write same-length middle-only replacement");

        let read_lines = tailer
            .poll_new_lines()
            .expect("poll same-length middle-only replacement");
        assert!(
            read_lines.iter().any(|l| l.contains("repl_mid_u")),
            "same-length middle-only replacement must be detected via kernel file identity: {read_lines:?}"
        );
    }
}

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
/// Upper bound on bytes drained from a log file in a single poll batch so large bursts
/// apply event-channel backpressure incrementally instead of buffering unbounded memory.
const MAX_BYTES_PER_POLL: usize = 256 * 1024;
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

/// Bounded batch returned by [`LogTailer::poll_batch`].
pub(crate) struct PollBatch {
    pub lines: Vec<String>,
    /// True when the per-poll byte budget (`MAX_BYTES_PER_POLL`) was reached before EOF so
    /// the caller can deliver `lines` through backpressured channels and immediately continue.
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
    /// Reached EOF on the retained handle with `remaining_budget` bytes left in this poll.
    Eof { remaining_budget: usize },
    /// Exhausted `MAX_BYTES_PER_POLL` before EOF; deliver collected lines and poll again.
    BudgetExhausted,
    /// Encountered an I/O read error after already collecting at least one complete line.
    PartialError,
}

/// Non-destructive, rotation-aware file tailer that buffers incomplete lines across polls.
/// On Unix, retains an open handle and `(dev, ino)` identity so pre-rotation records are
/// drained before switching to a replacement file. On non-Unix platforms, keeps the open
/// handle to drain pre-rotation records and compares creation timestamp, length, and
/// immutable prefix/tail samples against the configured path to detect replacements of any size.
///
/// Prefix checkpoint invariant: whenever `file.is_some()`, `prefix_checkpoint` holds the exact
/// bytes `[0 .. min(offset, CHECKPOINT_BYTES)]` previously observed on the open handle. New
/// bytes are appended to `prefix_checkpoint` only inline as they are consumed from `offset ==
/// prefix_checkpoint.len()`, never by re-seeking to byte 0 after draining.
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
    warned_read_error: bool,
    warned_probe_error: bool,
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
            warned_read_error: false,
            warned_probe_error: false,
        }
    }

    /// Reads newly appended complete lines since the previous poll (bounded per poll to
    /// `MAX_BYTES_PER_POLL` bytes).
    pub fn poll_new_lines(&mut self) -> std::io::Result<Vec<String>> {
        self.poll_batch().map(|batch| batch.lines)
    }

    fn drain_open_handle(
        &mut self,
        lines: &mut Vec<String>,
        budget: usize,
    ) -> std::io::Result<DrainOutcome> {
        let Some(ref mut open_file) = self.file else {
            return Ok(DrainOutcome::Eof {
                remaining_budget: budget,
            });
        };

        let handle_meta = open_file.metadata()?;
        let rewritten = handle_meta.len() < self.offset
            || checkpoint_mismatch(open_file, &self.prefix_checkpoint, self.offset)?;
        if rewritten {
            debug!(
                path = %self.path.display(),
                "Log file truncated or rewritten in place; resetting offset to 0"
            );
            self.offset = 0;
            self.pending.clear();
            self.prefix_checkpoint.clear();
            open_file.seek(SeekFrom::Start(0))?;
        }

        let before_offset = self.offset;
        match read_available_lines(
            open_file,
            &mut self.offset,
            &mut self.pending,
            &mut self.prefix_checkpoint,
            lines,
            budget,
        ) {
            Ok(drained_to_eof) => {
                self.warned_read_error = false;
                if !drained_to_eof {
                    return Ok(DrainOutcome::BudgetExhausted);
                }
                let consumed = self.offset.saturating_sub(before_offset) as usize;
                Ok(DrainOutcome::Eof {
                    remaining_budget: budget.saturating_sub(consumed),
                })
            }
            Err(err) => {
                if !lines.is_empty() {
                    log_partial_error(
                        &mut self.warned_read_error,
                        &self.path,
                        &err,
                        "Read error after draining records from retained handle; delivering collected lines",
                    );
                    return Ok(DrainOutcome::PartialError);
                }
                Err(err)
            }
        }
    }

    fn finish_replacement_open(
        &mut self,
        mut fresh: File,
        lines: &mut Vec<String>,
        budget: usize,
    ) -> std::io::Result<PollBatch> {
        if budget == 0 {
            self.warned_probe_error = false;
            self.file = Some(fresh);
            return Ok(PollBatch {
                lines: std::mem::take(lines),
                has_more: true,
            });
        }

        match read_available_lines(
            &mut fresh,
            &mut self.offset,
            &mut self.pending,
            &mut self.prefix_checkpoint,
            lines,
            budget,
        ) {
            Ok(fresh_eof) => {
                self.warned_probe_error = false;
                self.warned_read_error = false;
                self.file = Some(fresh);
                Ok(PollBatch {
                    lines: std::mem::take(lines),
                    has_more: !fresh_eof,
                })
            }
            Err(err) => {
                self.file = Some(fresh);
                if !lines.is_empty() {
                    log_partial_error(
                        &mut self.warned_probe_error,
                        &self.path,
                        &err,
                        "Failed reading replacement log after draining records; delivering collected lines",
                    );
                    return Ok(PollBatch {
                        lines: std::mem::take(lines),
                        has_more: false,
                    });
                }
                Err(err)
            }
        }
    }

    /// Reads newly appended complete lines up to `MAX_BYTES_PER_POLL` bytes and reports
    /// whether additional unread bytes remain in the file.
    #[cfg(unix)]
    pub(crate) fn poll_batch(&mut self) -> std::io::Result<PollBatch> {
        let mut lines = Vec::new();

        if self.file.is_none() {
            match File::open(&self.path) {
                Ok(mut f) => {
                    let meta = f.metadata()?;
                    let identity = file_identity(&meta);
                    if !self.initialized && self.start_at_end {
                        let (offset, checkpoint) = init_start_at_end(&mut f)?;
                        self.open_identity = Some(identity);
                        self.offset = offset;
                        self.prefix_checkpoint = checkpoint;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(PollBatch::empty());
                    }
                    self.open_identity = Some(identity);
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.prefix_checkpoint.clear();
                    self.file = Some(f);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(PollBatch::empty());
                }
                Err(err) => return Err(err),
            }
        }

        // First drain newly appended bytes from the currently open handle (including records
        // written to a renamed file right before logrotate replaced the path).
        let remaining_budget = match self.drain_open_handle(&mut lines, MAX_BYTES_PER_POLL)? {
            DrainOutcome::Eof { remaining_budget } => remaining_budget,
            DrainOutcome::BudgetExhausted => {
                return Ok(PollBatch {
                    lines,
                    has_more: true,
                });
            }
            DrainOutcome::PartialError => {
                return Ok(PollBatch {
                    lines,
                    has_more: false,
                });
            }
        };

        // Check whether the path now points to a replaced file (logrotate).
        // If records were already collected from the old handle, deliver them even if the
        // subsequent path metadata lookup fails temporarily.
        let replaced = match std::fs::metadata(&self.path) {
            Ok(path_meta) => self.open_identity != Some(file_identity(&path_meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                if !lines.is_empty() {
                    log_partial_error(
                        &mut self.warned_probe_error,
                        &self.path,
                        &err,
                        "Metadata lookup failed after draining records; delivering collected lines",
                    );
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                return Err(err);
            }
        };

        if !replaced {
            self.warned_probe_error = false;
            return Ok(PollBatch {
                lines,
                has_more: false,
            });
        }

        debug!(
            path = %self.path.display(),
            "Log rotation detected; switching to replacement file at offset 0"
        );
        self.file = None;
        self.offset = 0;
        self.pending.clear();
        self.prefix_checkpoint.clear();
        self.open_identity = None;

        match File::open(&self.path).and_then(|fresh| {
            let identity = file_identity(&fresh.metadata()?);
            Ok((fresh, identity))
        }) {
            Ok((fresh, identity)) => {
                self.open_identity = Some(identity);
                self.finish_replacement_open(fresh, &mut lines, remaining_budget)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.warned_probe_error = false;
                Ok(PollBatch {
                    lines,
                    has_more: false,
                })
            }
            Err(err) => {
                if !lines.is_empty() {
                    log_partial_error(
                        &mut self.warned_probe_error,
                        &self.path,
                        &err,
                        "Failed opening replacement log after draining old records; delivering collected lines",
                    );
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                Err(err)
            }
        }
    }

    /// Reads newly appended complete lines on non-Unix platforms up to `MAX_BYTES_PER_POLL`
    /// bytes. Retains the open handle so records written to the old file before rename are
    /// drained first, then checks the configured path's creation timestamp/length/samples to
    /// detect replacements of any size.
    #[cfg(not(unix))]
    pub(crate) fn poll_batch(&mut self) -> std::io::Result<PollBatch> {
        let mut lines = Vec::new();

        if self.file.is_none() {
            match File::open(&self.path) {
                Ok(mut f) => {
                    let meta = f.metadata()?;
                    let created = meta.created().ok();
                    if !self.initialized && self.start_at_end {
                        let (offset, checkpoint) = init_start_at_end(&mut f)?;
                        self.last_created = created;
                        self.offset = offset;
                        self.prefix_checkpoint = checkpoint;
                        self.initialized = true;
                        self.file = Some(f);
                        return Ok(PollBatch::empty());
                    }
                    self.last_created = created;
                    self.initialized = true;
                    self.offset = 0;
                    self.pending.clear();
                    self.prefix_checkpoint.clear();
                    self.file = Some(f);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(PollBatch::empty());
                }
                Err(err) => return Err(err),
            }
        }

        // 1. Drain newly appended bytes from the retained handle first (bounded per poll).
        let remaining_budget = match self.drain_open_handle(&mut lines, MAX_BYTES_PER_POLL)? {
            DrainOutcome::Eof { remaining_budget } => remaining_budget,
            DrainOutcome::BudgetExhausted => {
                return Ok(PollBatch {
                    lines,
                    has_more: true,
                });
            }
            DrainOutcome::PartialError => {
                return Ok(PollBatch {
                    lines,
                    has_more: false,
                });
            }
        };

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
                                log_partial_error(
                                    &mut self.warned_probe_error,
                                    &self.path,
                                    &err,
                                    "Fallback replacement probe failed after draining records; delivering collected lines",
                                );
                                return Ok(PollBatch {
                                    lines,
                                    has_more: false,
                                });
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
                    log_partial_error(
                        &mut self.warned_probe_error,
                        &self.path,
                        &err,
                        "Metadata lookup failed after draining records; delivering collected lines",
                    );
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                return Err(err);
            }
        };

        if !replaced {
            self.warned_probe_error = false;
            return Ok(PollBatch {
                lines,
                has_more: false,
            });
        }

        debug!(
            path = %self.path.display(),
            "Log replacement detected; switching to replacement file at offset 0"
        );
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
        };

        match open_res {
            Ok((fresh, fresh_meta)) => {
                self.last_created = fresh_meta.created().ok();
                self.finish_replacement_open(fresh, &mut lines, remaining_budget)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.warned_probe_error = false;
                Ok(PollBatch {
                    lines,
                    has_more: false,
                })
            }
            Err(err) => {
                if !lines.is_empty() {
                    log_partial_error(
                        &mut self.warned_probe_error,
                        &self.path,
                        &err,
                        "Failed opening replacement log after draining old records; delivering collected lines",
                    );
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                Err(err)
            }
        }
    }
}

fn log_partial_error(
    warned: &mut bool,
    path: &std::path::Path,
    err: &std::io::Error,
    message: &str,
) {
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
        // File shrank below the prefix window while opening; start cleanly at 0.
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
    fn inline_checkpoint_stays_bound_to_consumed_bytes_and_catches_mid_poll_rewrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rec0 = "Dec 24 00:00:01 h sshd[1]: Accepted password for orig_u from 10.0.0.1\n";
        std::fs::write(&path, rec0).expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), false);
        let first = tailer.poll_new_lines().expect("first poll");
        assert_eq!(first.len(), 1);
        assert_eq!(tailer.offset, rec0.len() as u64);
        assert_eq!(tailer.prefix_checkpoint, rec0.as_bytes());

        // Simulate copytruncate + regrowth racing AFTER checkpoint validation (i.e. bytes
        // 0..rec0.len() already live in `prefix_checkpoint`, then the file is rewritten to
        // a larger size and a subsequent drain reads bytes starting at `offset`).
        let rew1 = "Dec 24 00:01:01 h sshd[2]: Failed password for root from 198.51.100.10\n";
        let rew2 = "Dec 24 00:01:02 h sshd[3]: Failed password for admin from 198.51.100.11\n";
        let rewritten_all = format!("{rew1}{rew2}");
        assert!(rewritten_all.len() > rec0.len());
        std::fs::write(&path, &rewritten_all).expect("rewrite file in place");

        // Even if read_available_lines advances from old `offset` during that race window,
        // it must never overwrite `prefix_checkpoint[0..rec0.len()]`, so the next poll's
        // `checkpoint_mismatch` still detects the rewrite and recovers both rewritten lines.
        {
            let open_file = tailer.file.as_mut().expect("open handle");
            let mut race_lines = Vec::new();
            read_available_lines(
                open_file,
                &mut tailer.offset,
                &mut tailer.pending,
                &mut tailer.prefix_checkpoint,
                &mut race_lines,
                MAX_BYTES_PER_POLL,
            )
            .expect("mid-race drain");
            assert!(tailer.prefix_checkpoint.starts_with(rec0.as_bytes()));
            assert_eq!(tailer.offset, rewritten_all.len() as u64);
        }

        let recovered = tailer
            .poll_new_lines()
            .expect("next poll must detect preserved prefix mismatch");
        assert_eq!(
            recovered.len(),
            2,
            "both rewritten records must be recovered: {recovered:?}"
        );
        assert!(recovered[0].contains("198.51.100.10"));
        assert!(recovered[1].contains("198.51.100.11"));
        assert_eq!(tailer.prefix_checkpoint, rewritten_all.as_bytes());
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

        // Wait deterministically for initial `start_at_end` open by appending a probe record
        // until the watcher emits it.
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

        // Append a >256 KiB burst and drain every event through the 4-slot bounded channel.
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

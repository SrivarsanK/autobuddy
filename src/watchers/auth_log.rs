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
/// Upper bound on total bytes read from a log file in a single poll batch (including any
/// bytes read before a mid-drain rewrite retry) so large bursts apply event-channel
/// backpressure incrementally without exceeding bounded memory or I/O per poll.
const MAX_BYTES_PER_POLL: usize = 256 * 1024;
/// Bounded prefix window verified on each poll to detect copytruncate+regrowth without
/// rereading the entire log (syslog/auth.log entries carry timestamps inside the first 512 bytes).
const CHECKPOINT_BYTES: usize = 512;
/// Maximum number of rotated replacement handles retained simultaneously while an older
/// file finishes draining bounded batches. Trade-off: caps open file descriptors under
/// rotation storms; if additional files rotate away while full, the tailer records an
/// explicit warning and increments `skipped_rotations` instead of growing FDs unboundedly.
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

enum ChunkOutcome {
    Eof,
    /// Chunk verified against the active generation (`bytes_read` consumed).
    Verified {
        bytes_read: usize,
    },
    /// Mid-chunk copytruncate/rewrite detected (`bytes_read` consumed against budget;
    /// old-generation lines preserved when attributable, and handle reset to offset 0).
    Rewritten {
        bytes_read: usize,
    },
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

    /// Reads a single bounded chunk (`<= READ_CHUNK_BYTES`) and immediately validates it
    /// against `prefix_checkpoint` before advancing state or publishing lines.
    ///
    /// If copytruncate/rewrite raced this atomic OS read:
    /// - If disk at `[chunk_start .. new_end)` still matches the read bytes, those bytes came
    ///   from the NEW generation (pre-read rewrite) and are discarded so re-reading from 0
    ///   delivers them once without duplicates.
    /// - Otherwise (truncated shorter or bytes on disk differ), the chunk came from the OLD
    ///   generation (post-read copytruncate) and its complete lines are preserved before
    ///   resetting the handle to offset 0.
    fn read_chunk_verified(
        &mut self,
        max_bytes: usize,
        lines: &mut Vec<String>,
        mut after_read: impl FnMut(),
    ) -> std::io::Result<ChunkOutcome> {
        #[cfg(unix)]
        let file = &mut self.file;
        #[cfg(not(unix))]
        let file = self.handle.as_file_mut();

        let mut buf = [0u8; READ_CHUNK_BYTES];
        let to_read = max_bytes.min(buf.len());
        let chunk_start = self.offset;
        let n = loop {
            match file.read(&mut buf[..to_read]) {
                Ok(0) => return Ok(ChunkOutcome::Eof),
                Ok(n) => break n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        };

        after_read();

        let new_end = chunk_start.saturating_add(n as u64);
        let verify_cp: &[u8] = if !self.prefix_checkpoint.is_empty() {
            &self.prefix_checkpoint
        } else {
            &buf[..n.min(CHECKPOINT_BYTES)]
        };

        let post_rewritten = match file.metadata().and_then(|meta| {
            if meta.len() < new_end {
                Ok(true)
            } else {
                checkpoint_mismatch(file, verify_cp, new_end)
            }
        }) {
            Ok(rewritten) => rewritten,
            Err(err) => {
                append_bytes_to_state(
                    &buf[..n],
                    &mut self.offset,
                    &mut self.pending,
                    &mut self.prefix_checkpoint,
                    lines,
                );
                return Err(err);
            }
        };

        if post_rewritten {
            let from_new_generation = disk_matches_slice(file, chunk_start, &buf[..n])?;
            if !from_new_generation {
                append_bytes_to_state(
                    &buf[..n],
                    &mut self.offset,
                    &mut self.pending,
                    &mut self.prefix_checkpoint,
                    lines,
                );
            }
            self.offset = 0;
            self.pending.clear();
            self.prefix_checkpoint.clear();
            file.seek(SeekFrom::Start(0))?;
            return Ok(ChunkOutcome::Rewritten { bytes_read: n });
        }

        append_bytes_to_state(
            &buf[..n],
            &mut self.offset,
            &mut self.pending,
            &mut self.prefix_checkpoint,
            lines,
        );
        Ok(ChunkOutcome::Verified { bytes_read: n })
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
/// by re-seeking to byte 0, and every read chunk is verified against `prefix_checkpoint`
/// before committing so mid-drain copytruncate+regrowth preserves pre-truncation records
/// without emitting duplicates from the rewritten generation.
pub struct LogTailer {
    path: PathBuf,
    handles: VecDeque<TrackedFile>,
    initialized: bool,
    start_at_end: bool,
    warned_read_error: bool,
    warned_probe_error: bool,
    warned_queue_full: bool,
    skipped_rotations: u64,
    #[cfg(unix)]
    last_skipped_identity: Option<(u64, u64)>,
    #[cfg(not(unix))]
    last_skipped_handle: Option<same_file::Handle>,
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
            skipped_rotations: 0,
            #[cfg(unix)]
            last_skipped_identity: None,
            #[cfg(not(unix))]
            last_skipped_handle: None,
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
        self.poll_batch_with_hooks(|| {}, || {})
    }

    fn poll_batch_with_hooks<F1: FnMut(), F2: FnMut()>(
        &mut self,
        mut after_precheck: F1,
        mut after_read: F2,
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
        let mut hooks_used = false;

        loop {
            let drain_result = if !hooks_used {
                hooks_used = true;
                self.drain_front_with_hooks(
                    &mut lines,
                    remaining_budget,
                    &mut after_precheck,
                    &mut after_read,
                )
            } else {
                self.drain_front_with_hooks(&mut lines, remaining_budget, || {}, || {})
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
                Ok(DrainOutcome::PartialError) => {
                    let _ = self.probe_and_enqueue_replacement();
                    return Ok(PollBatch {
                        lines,
                        has_more: false,
                    });
                }
                Ok(DrainOutcome::RetryNextPoll) => {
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
                    // Check whether a replacement file is already queued or now exists at
                    // `self.path` before returning an error; if so, retire the failing front
                    // handle so a persistent read error on a rotated-away file never stalls
                    // subsequent auth log generations.
                    let _ = self.probe_and_enqueue_replacement();
                    if self.handles.len() > 1 {
                        self.handles.pop_front();
                        rotations_popped += 1;
                        log_partial_error(
                            &mut self.warned_read_error,
                            &self.path,
                            &err,
                            "Retiring failing front log handle because a replacement file is available",
                        );
                        if remaining_budget == 0 || rotations_popped >= MAX_QUEUED_ROTATIONS {
                            return Ok(PollBatch {
                                lines,
                                has_more: true,
                            });
                        }
                        continue;
                    }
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

    fn drain_front_with_hooks<F1: FnMut(), F2: FnMut()>(
        &mut self,
        lines: &mut Vec<String>,
        budget: usize,
        mut after_precheck: F1,
        mut after_read: F2,
    ) -> std::io::Result<DrainOutcome> {
        let Some(front) = self.handles.front_mut() else {
            return Ok(DrainOutcome::Eof {
                remaining_budget: budget,
            });
        };

        let initial_lines_len = lines.len();
        let mut remaining = budget;
        let mut after_read_fired = false;

        for attempt in 0..2 {
            if remaining == 0 {
                self.warned_read_error = false;
                return Ok(DrainOutcome::BudgetExhausted);
            }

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

            let resume_offset = front.offset;
            front.file_mut().seek(SeekFrom::Start(resume_offset))?;

            let mut restarted = false;
            while remaining > 0 {
                let fire_hook = attempt == 0 && !after_read_fired;
                let chunk_res = if fire_hook {
                    after_read_fired = true;
                    front.read_chunk_verified(remaining, lines, &mut after_read)
                } else {
                    front.read_chunk_verified(remaining, lines, || {})
                };

                match chunk_res {
                    Ok(ChunkOutcome::Eof) => {
                        self.warned_read_error = false;
                        return Ok(DrainOutcome::Eof {
                            remaining_budget: remaining,
                        });
                    }
                    Ok(ChunkOutcome::Verified { bytes_read }) => {
                        remaining = remaining.saturating_sub(bytes_read);
                    }
                    Ok(ChunkOutcome::Rewritten { bytes_read }) => {
                        remaining = remaining.saturating_sub(bytes_read);
                        debug!(
                            path = %self.path.display(),
                            remaining_budget = remaining,
                            "Log file rewritten mid-drain; reset to offset 0 for recovery"
                        );
                        restarted = true;
                        break;
                    }
                    Err(err) => {
                        if lines.len() > initial_lines_len {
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

            if !restarted {
                self.warned_read_error = false;
                return Ok(DrainOutcome::BudgetExhausted);
            }
        }

        Ok(DrainOutcome::RetryNextPoll)
    }

    fn probe_and_enqueue_replacement(&mut self) -> std::io::Result<bool> {
        let Some(newest) = self.handles.back() else {
            return Ok(false);
        };

        if self.handles.len() >= MAX_QUEUED_ROTATIONS {
            // Bounded-queue trade-off: never retain more than MAX_QUEUED_ROTATIONS open FDs,
            // but explicitly detect and record any newer generation rotating through `self.path`
            // while full so operators see a concrete data-loss warning rather than silent skip.
            let skipped_new_gen = probe_skipped_when_full(
                &self.path,
                newest,
                #[cfg(unix)]
                &mut self.last_skipped_identity,
                #[cfg(not(unix))]
                &mut self.last_skipped_handle,
            )?;
            if skipped_new_gen {
                self.skipped_rotations = self.skipped_rotations.saturating_add(1);
                warn!(
                    path = %self.path.display(),
                    queued = self.handles.len(),
                    skipped_rotations = self.skipped_rotations,
                    "Rotation queue full (MAX_QUEUED_ROTATIONS={MAX_QUEUED_ROTATIONS}); skipping newly rotated auth log generation to bound open file descriptors"
                );
            } else if !self.warned_queue_full {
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
            self.warned_probe_error = false;
            return Ok(false);
        }

        self.warned_queue_full = false;
        #[cfg(unix)]
        {
            self.last_skipped_identity = None;
        }
        #[cfg(not(unix))]
        {
            self.last_skipped_handle = None;
        }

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

fn append_bytes_to_state(
    bytes: &[u8],
    offset: &mut u64,
    pending: &mut Vec<u8>,
    checkpoint: &mut Vec<u8>,
    out_lines: &mut Vec<String>,
) {
    if checkpoint.len() < CHECKPOINT_BYTES && *offset == checkpoint.len() as u64 {
        let take = bytes.len().min(CHECKPOINT_BYTES - checkpoint.len());
        checkpoint.extend_from_slice(&bytes[..take]);
    }
    *offset = offset.saturating_add(bytes.len() as u64);

    for &byte in bytes {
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

fn disk_matches_slice(file: &mut File, start: u64, expected: &[u8]) -> std::io::Result<bool> {
    let mut actual = vec![0u8; expected.len()];
    file.seek(SeekFrom::Start(start))?;
    match file.read_exact(&mut actual) {
        Ok(()) => Ok(actual == expected),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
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

#[cfg(unix)]
fn probe_skipped_when_full(
    path: &Path,
    newest: &TrackedFile,
    last_skipped_identity: &mut Option<(u64, u64)>,
) -> std::io::Result<bool> {
    let path_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let id = file_identity(&path_meta);
    if id != newest.identity && *last_skipped_identity != Some(id) {
        *last_skipped_identity = Some(id);
        return Ok(true);
    }
    Ok(false)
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

#[cfg(not(unix))]
fn probe_skipped_when_full(
    path: &Path,
    newest: &TrackedFile,
    last_skipped_handle: &mut Option<same_file::Handle>,
) -> std::io::Result<bool> {
    if let Some(candidate) = probe_replacement_for(path, newest)?
        && last_skipped_handle.as_ref() != Some(&candidate.handle)
    {
        *last_skipped_handle = Some(candidate.handle);
        return Ok(true);
    }
    Ok(false)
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

        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("append");
            writeln!(file, "203.0.113.10 port 51234 ssh2").expect("write half 2");
            file.flush().expect("flush");
        }
        let completed = tailer.poll_new_lines().expect("poll half 2");
        assert_eq!(completed.len(), 1);
        assert!(parse_auth_line(&completed[0]).is_some());
        assert!(path.exists());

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
        // `file.read()` runs, then assert the COMBINED records delivered across the racing
        // poll and follow-up poll contain each rewritten record exactly once.
        let rew1 = "Dec 24 00:01:01 h sshd[2]: Failed password for root from 198.51.100.10\n";
        let rew2 = "Dec 24 00:01:02 h sshd[3]: Failed password for admin from 198.51.100.11\n";
        let rewritten_all = format!("{rew1}{rew2}");
        assert!(rewritten_all.len() > rec0.len());

        let race_batch = tailer
            .poll_batch_with_hooks(
                || {
                    std::fs::write(&path, &rewritten_all).expect("rewrite file mid-poll");
                },
                || {},
            )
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
    fn post_read_copytruncate_preserves_captured_old_records_and_recovers_new_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rec0 = "Dec 24 00:00:01 h sshd[1]: Accepted password for seed_u from 10.0.0.1\n";
        std::fs::write(&path, rec0).expect("write initial");

        let mut tailer = LogTailer::new(path.clone(), false);
        assert_eq!(tailer.poll_new_lines().expect("first poll").len(), 1);

        // Append a genuine old-generation record, then inject copytruncate + regrowth AFTER
        // `file.read()` captures `old_rec` and BEFORE post-read verification runs.
        let old_rec = "Dec 24 00:00:59 h sshd[2]: Accepted publickey for old_gen from 10.0.0.2\n";
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("append");
            f.write_all(old_rec.as_bytes()).expect("write old_rec");
            f.flush().expect("flush");
        }
        let new_rec1 =
            "Dec 24 00:01:01 h sshd[3]: Failed password for new_gen1 from 198.51.100.20\n";
        let new_rec2 =
            "Dec 24 00:01:02 h sshd[4]: Failed password for new_gen2 from 198.51.100.21\n";
        let rewritten = format!("{new_rec1}{new_rec2}");

        let race_batch = tailer
            .poll_batch_with_hooks(
                || {},
                || {
                    std::fs::write(&path, &rewritten).expect("copytruncate after read");
                },
            )
            .expect("poll with post-read copytruncate");
        let followup = tailer.poll_batch().expect("follow-up poll");

        let mut combined = race_batch.lines;
        combined.extend(followup.lines);
        assert_eq!(
            combined,
            vec![
                old_rec.trim_end().to_string(),
                new_rec1.trim_end().to_string(),
                new_rec2.trim_end().to_string(),
            ],
            "post-read copytruncate must preserve captured old record AND deliver new records once"
        );

        // Also test pure truncation to empty right after `file.read()` returns.
        let tail_rec =
            "Dec 24 00:02:00 h sshd[5]: Accepted publickey for pre_trunc from 10.0.0.5\n";
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("append");
            f.write_all(tail_rec.as_bytes()).expect("write tail_rec");
            f.flush().expect("flush");
        }
        let trunc_batch = tailer
            .poll_batch_with_hooks(
                || {},
                || {
                    std::fs::write(&path, "").expect("truncate to empty after read");
                },
            )
            .expect("poll with post-read truncate to empty");
        assert_eq!(trunc_batch.lines, vec![tail_rec.trim_end().to_string()]);
    }

    #[test]
    fn persistently_failing_front_handle_retires_when_replacement_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_path = dir.path().join("auth.log.broken");
        let active_path = dir.path().join("auth.log");
        std::fs::write(&old_path, "old\n").expect("write broken file");
        let replacement_rec =
            "Dec 24 00:10:00 h sshd[99]: Accepted publickey for recovered_u from 203.0.113.99\n";
        std::fs::write(&active_path, replacement_rec).expect("write active replacement");

        // Construct a write-only handle so reading from it deterministically returns an I/O error
        // on both Unix (EBADF) and Windows (AccessDenied).
        let write_only = OpenOptions::new()
            .write(true)
            .open(&old_path)
            .expect("open write-only");
        #[cfg(unix)]
        let failing_tracked = TrackedFile {
            identity: file_identity(&write_only.metadata().expect("meta")),
            file: write_only,
            offset: 0,
            pending: Vec::new(),
            prefix_checkpoint: Vec::new(),
        };
        #[cfg(not(unix))]
        let failing_tracked = TrackedFile {
            handle: same_file::Handle::from_file(write_only).expect("handle"),
            offset: 0,
            pending: Vec::new(),
            prefix_checkpoint: Vec::new(),
        };

        let mut tailer = LogTailer::new(active_path, false);
        tailer.initialized = true;
        tailer.handles.push_back(failing_tracked);

        let lines = tailer
            .poll_new_lines()
            .expect("failing front handle must retire in favor of available replacement");
        assert_eq!(lines, vec![replacement_rec.trim_end().to_string()]);
        assert_eq!(tailer.handles.len(), 1);
    }

    #[test]
    fn full_rotation_queue_records_skipped_generation_explicitly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let mut tailer = LogTailer::new(path.clone(), false);
        tailer.initialized = true;

        for i in 0..MAX_QUEUED_ROTATIONS {
            let p = dir.path().join(format!("auth.log.q{i}"));
            std::fs::write(&p, format!("q{i}\n")).expect("write queued file");
            tailer
                .handles
                .push_back(TrackedFile::open(&p).expect("open queued"));
        }
        assert_eq!(tailer.handles.len(), MAX_QUEUED_ROTATIONS);

        // Create a distinct unseen generation I at `path` while the queue is full.
        std::fs::write(&path, "unseen_i\n").expect("write unseen generation I");
        let enqueued = tailer
            .probe_and_enqueue_replacement()
            .expect("probe generation I while full");
        assert!(!enqueued);
        assert_eq!(tailer.handles.len(), MAX_QUEUED_ROTATIONS);
        assert_eq!(
            tailer.skipped_rotations, 1,
            "skipped generation I while queue is full must be explicitly counted"
        );

        // Repeated probe of the SAME generation I must not double-count.
        assert!(
            !tailer
                .probe_and_enqueue_replacement()
                .expect("repeat probe generation I")
        );
        assert_eq!(tailer.skipped_rotations, 1);

        // Rotate I -> J while the queue is STILL full; J must increment `skipped_rotations` to 2.
        let rotated_i = dir.path().join("auth.log.skipped_i");
        std::fs::rename(&path, &rotated_i).expect("rotate skipped I");
        std::fs::write(&path, "unseen_j\n").expect("write unseen generation J");
        assert!(
            !tailer
                .probe_and_enqueue_replacement()
                .expect("probe generation J while full")
        );
        assert_eq!(
            tailer.skipped_rotations, 2,
            "second unseen generation J while queue is full must increment skipped_rotations"
        );
    }

    #[test]
    fn bounded_batch_retains_replacement_handle_across_double_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth.log");
        let rot1 = dir.path().join("auth.log.1");
        let rot2 = dir.path().join("auth.log.2");

        let a_lines = 4_000usize;
        let mut payload_a = String::with_capacity(a_lines * 96);
        for i in 0..a_lines {
            payload_a.push_str(&format!(
                "Dec 24 00:00:01 h sshd[{i}]: Failed password for fileA_{i} from 198.51.100.1 port 22 ssh2\n"
            ));
        }
        assert!(payload_a.len() > MAX_BYTES_PER_POLL);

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
        std::fs::rename(&path, &rot1).expect("rotate A -> rot1");
        let rec_b = "Dec 24 00:05:00 h sshd[9001]: Accepted publickey for mid_rot_B from 203.0.113.20 port 22 ssh2\n";
        std::fs::write(&path, rec_b).expect("write file B");

        let batch1 = tailer.poll_batch().expect("poll 1 bounded batch");
        assert!(batch1.has_more);
        assert!(batch1.lines.len() < a_lines);
        assert_eq!(
            tailer.handles.len(),
            2,
            "replacement file B must be retained alongside draining file A before returning"
        );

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
        assert!(payload.len() > MAX_BYTES_PER_POLL);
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

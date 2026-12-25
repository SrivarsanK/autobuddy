use crate::alert::oracle_diagnose;
use crate::config::Rules;
use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const MAX_TAIL_LINES: usize = 30;
const MAX_LINE_BYTES: usize = 512;
const STREAM_CHUNK_BYTES: usize = 4096;
const TIMEOUT_DRAIN_DEADLINE: Duration = Duration::from_millis(500);

/// Autobuddy administrative credentials scrubbed from wrapped child process environments.
const SCRUBBED_AUTOBUDDY_ENV_VARS: &[&str] = &[
    "TELEGRAM_BOT_TOKEN",
    "MASTER_PIN",
    "TELEGRAM_ALLOWED_CHAT_IDS",
    "TELEGRAM_CHAT_ID",
];

#[derive(Debug, Clone)]
pub struct WatchResult {
    pub command_display: String,
    pub exit_code: i32,
    pub duration_secs: u64,
    pub timed_out: bool,
    pub blocked_by_rule: Option<String>,
    pub log_tail: String,
    pub hint: Option<&'static str>,
}

/// Checks if the command string matches any configured dangerous command rule.
pub fn match_dangerous_rule<'a>(command_display: &str, rules: &'a Rules) -> Option<&'a str> {
    let lower = command_display.to_lowercase();
    rules
        .dangerous_commands
        .iter()
        .find(|pattern| !pattern.is_empty() && lower.contains(&pattern.to_lowercase()))
        .map(String::as_str)
}

/// Executes a command directly (no shell interpolation), streams raw bytes from stdout/stderr
/// with bounded memory even on newline-free or non-UTF-8 output, terminates the full process
/// tree on timeout, and returns the exact exit code and diagnostics.
pub async fn run_watched_command(
    program: &str,
    args: &[String],
    rules: &Rules,
    timeout: Option<Duration>,
) -> anyhow::Result<WatchResult> {
    let command_display = if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    };

    if let Some(matched) = match_dangerous_rule(&command_display, rules)
        && rules.block_on_match
    {
        return Ok(WatchResult {
            command_display,
            exit_code: 126,
            duration_secs: 0,
            timed_out: false,
            blocked_by_rule: Some(matched.to_string()),
            log_tail: format!("Blocked by dangerous command rule: `{matched}`"),
            hint: None,
        });
    }

    let started = Instant::now();
    let interactive_stdin = std::io::stdin().is_terminal();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if interactive_stdin {
            Stdio::piped()
        } else {
            // Inherit non-terminal pipes/files so shared stdin is never eagerly consumed
            // when the watched command does not read stdin.
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Never expose Autobuddy's own Telegram/PIN credentials to wrapped child programs.
    for var in SCRUBBED_AUTOBUDDY_ENV_VARS {
        cmd.env_remove(var);
    }

    // Put child into its own process group on Unix so timeout and interruption signals
    // terminate all descendants cleanly. Piping interactive TTY stdin prevents POSIX
    // SIGTTIN stops in the background process group.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.as_std_mut().process_group(0);
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(
        MAX_TAIL_LINES,
    )));

    // Forward interactive TTY stdin only; non-terminal stdin is inherited directly.
    let stdin_task = if interactive_stdin {
        child.stdin.take().map(|mut child_stdin| {
            let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
            std::thread::spawn(move || {
                use std::io::Read;
                let mut parent_stdin = std::io::stdin();
                let mut buf = [0u8; STREAM_CHUNK_BYTES];
                while let Ok(n) = parent_stdin.read(&mut buf) {
                    if n == 0 || stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                while let Some(bytes) = stdin_rx.recv().await {
                    if child_stdin.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let _ = child_stdin.flush().await;
                }
            })
        })
    } else {
        None
    };

    let stdout_task = child.stdout.take().map(|stdout| {
        let tail_clone = Arc::clone(&tail);
        tokio::spawn(async move {
            let mut out = std::io::stdout();
            drain_stream(stdout, &mut out, tail_clone).await;
        })
    });

    let stderr_task = child.stderr.take().map(|stderr| {
        let tail_clone = Arc::clone(&tail);
        tokio::spawn(async move {
            let mut err = std::io::stderr();
            drain_stream(stderr, &mut err, tail_clone).await;
        })
    });

    let deadline_at = timeout.map(|limit| tokio::time::Instant::now() + limit);

    let (mut exit_code, mut timed_out, mut interrupted) = match deadline_at {
        Some(until) => {
            let deadline = tokio::time::sleep_until(until);
            tokio::pin!(deadline);
            tokio::select! {
                status_res = child.wait() => {
                    let status = status_res?;
                    (status.code().unwrap_or(1), false, false)
                }
                () = &mut deadline => {
                    terminate_process_tree(&mut child, child_pid).await;
                    (124, true, false)
                }
                sig_code = wait_interrupt_signal() => {
                    terminate_process_tree(&mut child, child_pid).await;
                    (sig_code, false, true)
                }
            }
        }
        None => {
            tokio::select! {
                status_res = child.wait() => {
                    let status = status_res?;
                    (status.code().unwrap_or(1), false, false)
                }
                sig_code = wait_interrupt_signal() => {
                    terminate_process_tree(&mut child, child_pid).await;
                    (sig_code, false, true)
                }
            }
        }
    };

    if let Some(handle) = stdin_task {
        handle.abort();
    }

    // Keep timeout and interruption handling active while draining output pipes so a
    // lingering descendant holding stdout/stderr open cannot hang past deadline or Ctrl-C.
    // Clear each JoinHandle immediately upon completion so cleanup never polls a completed handle.
    let mut stdout_task = stdout_task;
    let mut stderr_task = stderr_task;
    if timed_out || interrupted {
        join_stream_task(stdout_task.take(), true).await;
        join_stream_task(stderr_task.take(), true).await;
    } else {
        let mut remaining = deadline_at.map(|until| Box::pin(tokio::time::sleep_until(until)));
        while stdout_task.is_some() || stderr_task.is_some() {
            tokio::select! {
                _ = async {
                    if let Some(h) = stdout_task.as_mut() {
                        let _ = h.await;
                    }
                }, if stdout_task.is_some() => {
                    stdout_task = None;
                }
                _ = async {
                    if let Some(h) = stderr_task.as_mut() {
                        let _ = h.await;
                    }
                }, if stderr_task.is_some() => {
                    stderr_task = None;
                }
                () = async {
                    if let Some(sleep) = remaining.as_mut() {
                        sleep.await;
                    }
                }, if remaining.is_some() => {
                    terminate_pid_tree(child_pid).await;
                    abort_stream_tasks(stdout_task.take(), stderr_task.take()).await;
                    timed_out = true;
                    exit_code = 124;
                    break;
                }
                sig_code = wait_interrupt_signal() => {
                    terminate_pid_tree(child_pid).await;
                    abort_stream_tasks(stdout_task.take(), stderr_task.take()).await;
                    interrupted = true;
                    exit_code = sig_code;
                    break;
                }
            }
        }
    }
    let _ = interrupted;

    let duration_secs = started.elapsed().as_secs();
    let log_tail = {
        let guard = tail.lock().await;
        guard.iter().cloned().collect::<Vec<_>>().join("\n")
    };
    let hint = if exit_code != 0 {
        oracle_diagnose(&log_tail)
    } else {
        None
    };

    Ok(WatchResult {
        command_display,
        exit_code,
        duration_secs,
        timed_out,
        blocked_by_rule: None,
        log_tail,
        hint,
    })
}

async fn wait_interrupt_signal() -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 143,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        130
    }
}

async fn terminate_pid_tree(pid: Option<u32>) {
    if let Some(pid) = pid {
        #[cfg(unix)]
        {
            let pgid_arg = format!("-{pid}");
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("kill")
                    .args(["-KILL", "--", &pgid_arg])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }

        #[cfg(windows)]
        {
            let pid_str = pid.to_string();
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("taskkill")
                    .args(["/PID", &pid_str, "/T", "/F"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
    }
}

async fn terminate_process_tree(child: &mut Child, retained_pid: Option<u32>) {
    terminate_pid_tree(child.id().or(retained_pid)).await;
    let _ = child.kill().await;
    let _ = tokio::time::timeout(TIMEOUT_DRAIN_DEADLINE, child.wait()).await;
}

async fn abort_stream_tasks(
    stdout_task: Option<tokio::task::JoinHandle<()>>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
) {
    join_stream_task(stdout_task, true).await;
    join_stream_task(stderr_task, true).await;
}

async fn join_stream_task(handle: Option<tokio::task::JoinHandle<()>>, timed_out: bool) {
    let Some(mut handle) = handle else {
        return;
    };
    if timed_out {
        if tokio::time::timeout(TIMEOUT_DRAIN_DEADLINE, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    } else {
        let _ = handle.await;
    }
}

async fn drain_stream<R: AsyncRead + Unpin, W: Write>(
    mut reader: R,
    sink: &mut W,
    tail: Arc<Mutex<VecDeque<String>>>,
) {
    let mut chunk = [0u8; STREAM_CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::with_capacity(MAX_LINE_BYTES);
    let mut line_truncated = false;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let data = &chunk[..n];
                // Preserve exact raw bytes (including non-UTF-8) when forwarding to host stream.
                let _ = sink.write_all(data);
                let _ = sink.flush();

                for &byte in data {
                    if byte == b'\n' {
                        flush_diagnostic_line(&tail, &mut line_buf, &mut line_truncated).await;
                    } else if byte != b'\r' {
                        if line_buf.len() < MAX_LINE_BYTES {
                            line_buf.push(byte);
                        } else {
                            line_truncated = true;
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    if !line_buf.is_empty() || line_truncated {
        flush_diagnostic_line(&tail, &mut line_buf, &mut line_truncated).await;
    }
}

async fn flush_diagnostic_line(
    tail: &Arc<Mutex<VecDeque<String>>>,
    line_buf: &mut Vec<u8>,
    truncated: &mut bool,
) {
    let mut text = String::from_utf8_lossy(line_buf).into_owned();
    if *truncated {
        text.push_str("...");
    }
    line_buf.clear();
    *truncated = false;

    let mut guard = tail.lock().await;
    if guard.len() >= MAX_TAIL_LINES {
        guard.pop_front();
    }
    guard.push_back(text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_dangerous_commands_before_spawning() {
        let rules = Rules {
            dangerous_commands: vec!["rm -rf".to_string()],
            block_on_match: true,
        };
        let res = run_watched_command(
            "rm",
            &["-rf".to_string(), "/tmp/does-not-matter".to_string()],
            &rules,
            None,
        )
        .await
        .expect("watch should return blocked result");
        assert_eq!(res.exit_code, 126);
        assert_eq!(res.blocked_by_rule.as_deref(), Some("rm -rf"));
    }

    #[tokio::test]
    async fn preserves_zero_and_nonzero_exit_codes_cross_platform() {
        let rules = Rules::default();

        #[cfg(windows)]
        let (ok_prog, ok_args, fail_prog, fail_args) = (
            "cmd",
            vec!["/C".to_string(), "echo autobuddy-ok".to_string()],
            "cmd",
            vec![
                "/C".to_string(),
                "echo cannot find value x 1>&2 & exit /B 7".to_string(),
            ],
        );

        #[cfg(not(windows))]
        let (ok_prog, ok_args, fail_prog, fail_args) = (
            "sh",
            vec!["-c".to_string(), "echo autobuddy-ok".to_string()],
            "sh",
            vec![
                "-c".to_string(),
                "echo 'cannot find value x' >&2; exit 7".to_string(),
            ],
        );

        let ok_res = run_watched_command(ok_prog, &ok_args, &rules, Some(Duration::from_secs(10)))
            .await
            .expect("ok command");
        assert_eq!(ok_res.exit_code, 0);
        assert!(ok_res.log_tail.contains("autobuddy-ok"));
        assert!(ok_res.hint.is_none());

        let fail_res =
            run_watched_command(fail_prog, &fail_args, &rules, Some(Duration::from_secs(10)))
                .await
                .expect("failing command");
        assert_eq!(fail_res.exit_code, 7);
        assert!(fail_res.hint.is_some());
    }

    #[tokio::test]
    async fn drain_stream_handles_non_utf8_and_caps_newline_free_output() {
        let mut payload = vec![0xFF, 0xFE, b'o', b'k', b'\n'];
        payload.extend(std::iter::repeat_n(b'A', 10_000));

        let tail = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_TAIL_LINES)));
        let mut captured_raw = Vec::new();
        drain_stream(payload.as_slice(), &mut captured_raw, Arc::clone(&tail)).await;

        assert_eq!(
            captured_raw, payload,
            "raw non-UTF-8 bytes must pass through unchanged"
        );
        let lines: Vec<String> = tail.lock().await.iter().cloned().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("ok"));
        assert!(lines[1].ends_with("..."));
        assert!(lines[1].len() <= MAX_LINE_BYTES + 3);
    }

    #[tokio::test]
    async fn timeout_terminates_process_tree_and_returns_124_promptly() {
        let rules = Rules::default();
        let started = Instant::now();

        #[cfg(unix)]
        let (prog, args) = ("sh", vec!["-c".to_string(), "sleep 30 & wait".to_string()]);
        #[cfg(windows)]
        let (prog, args) = (
            "cmd",
            vec!["/C".to_string(), "ping -n 30 127.0.0.1 >NUL".to_string()],
        );

        let res = run_watched_command(prog, &args, &rules, Some(Duration::from_secs(1)))
            .await
            .expect("timed out watch");
        assert!(res.timed_out);
        assert_eq!(res.exit_code, 124);
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "timeout cleanup took too long: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_with_split_stdout_closed_and_stderr_held_open_returns_124_without_panic() {
        let rules = Rules::default();
        let res = run_watched_command(
            "sh",
            &[
                "-c".to_string(),
                "sleep 30 >/dev/null & sleep 0.1".to_string(),
            ],
            &rules,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect("split stdout/stderr timeout must not panic");
        assert!(res.timed_out);
        assert_eq!(res.exit_code, 124);
    }
}

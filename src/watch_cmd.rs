use crate::alert::oracle_diagnose;
use crate::config::Rules;
use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

const MAX_TAIL_LINES: usize = 30;
const MAX_LINE_CHARS: usize = 512;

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

/// Executes a command directly (no shell interpolation), streams its stdout/stderr,
/// captures a bounded tail buffer, and returns the exact exit code and diagnostics.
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
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(
        MAX_TAIL_LINES,
    )));

    let stdout_task = child.stdout.take().map(|stdout| {
        let tail_clone = Arc::clone(&tail);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                println!("{line}");
                push_bounded_line(&tail_clone, line).await;
            }
        })
    });

    let stderr_task = child.stderr.take().map(|stderr| {
        let tail_clone = Arc::clone(&tail);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("{line}");
                push_bounded_line(&tail_clone, line).await;
            }
        })
    });

    let (exit_code, timed_out) = match timeout {
        Some(limit) => match tokio::time::timeout(limit, child.wait()).await {
            Ok(status_res) => {
                let status = status_res?;
                (status.code().unwrap_or(1), false)
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                (124, true)
            }
        },
        None => {
            let status = child.wait().await?;
            (status.code().unwrap_or(1), false)
        }
    };

    if let Some(handle) = stdout_task {
        let _ = handle.await;
    }
    if let Some(handle) = stderr_task {
        let _ = handle.await;
    }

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

async fn push_bounded_line(tail: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let trimmed = if line.chars().count() > MAX_LINE_CHARS {
        let truncated: String = line.chars().take(MAX_LINE_CHARS).collect();
        format!("{truncated}...")
    } else {
        line
    };
    let mut guard = tail.lock().await;
    if guard.len() >= MAX_TAIL_LINES {
        guard.pop_front();
    }
    guard.push_back(trimmed);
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
}

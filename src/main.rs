#![forbid(unsafe_code)]

use autobuddy::cli::{Cli, SubCommand, dispatch};
use clap::Parser;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

fn init_logging() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("autobuddy=info,warn"));

    #[cfg(target_os = "linux")]
    {
        if let Ok(journald_layer) = tracing_journald::layer() {
            tracing_subscriber::registry()
                .with(filter)
                .with(journald_layer)
                .init();
            return;
        }
    }

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // Do NOT mutate process environment from `.env` before `watch`, so wrapped commands
    // never inherit `.env` secrets. `handle_watch` reads `.env` in memory only for `--notify`.
    if !matches!(cli.command, Some(SubCommand::Watch { .. })) {
        dotenvy::dotenv().ok();
    }
    init_logging();

    match dispatch(cli).await {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(err) => {
            eprintln!("autobuddy error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

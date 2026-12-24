pub mod auth_log;
pub mod service;
pub mod syshealth;

use crate::event::Event;
use std::future::Future;
use std::pin::Pin;
use tokio::sync::mpsc;

pub type WatcherFuture<'a> = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

pub trait Watcher: Send + Sync {
    fn name(&self) -> &'static str;
    fn run<'a>(&'a self, tx: mpsc::Sender<Event>) -> WatcherFuture<'a>;
}

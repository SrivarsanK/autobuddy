use crate::event::Event;
use crate::telemetry::TelemetryCollector;
use crate::watchers::{Watcher, WatcherFuture};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error};

pub struct SysHealthWatcher {
    pub interval: Duration,
    pub disk_mounts: Vec<String>,
}

impl Watcher for SysHealthWatcher {
    fn name(&self) -> &'static str {
        "syshealth"
    }

    fn run<'a>(&'a self, tx: mpsc::Sender<Event>) -> WatcherFuture<'a> {
        Box::pin(async move {
            let mut collector = TelemetryCollector::new()?;
            // Wait the minimum CPU sampling interval once so the first reading is accurate.
            tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await;

            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                ticker.tick().await;
                let snapshot = collector.sample(&self.disk_mounts);
                debug!(
                    cpu_pct = snapshot.cpu_pct,
                    ram_pct = snapshot.ram_pct,
                    disk_pct = snapshot.max_disk_pct,
                    disk_mount = ?snapshot.max_disk_mount,
                    "Sampled system health"
                );

                let event = Event::SysHealth {
                    cpu_pct: snapshot.cpu_pct,
                    ram_pct: snapshot.ram_pct,
                    disk_pct: snapshot.max_disk_pct,
                    disk_mount: snapshot.max_disk_mount,
                };

                if let Err(err) = tx.send(event).await {
                    error!(error = %err, "SysHealthWatcher channel closed");
                    break;
                }
            }

            Ok(())
        })
    }
}

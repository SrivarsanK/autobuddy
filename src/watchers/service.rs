use crate::config::HttpProbeConfig;
use crate::event::{Event, ServiceKind};
use crate::healer::{ServiceExecutor, SystemctlExecutor, UnitState, is_valid_unit_name};
use crate::telemetry::TelemetryCollector;
use crate::watchers::{Watcher, WatcherFuture};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    Healthy { status: u16 },
    Unhealthy { reason: String },
}

/// Builds an HTTP probe client that never follows redirects so probes test the exact configured endpoint.
pub fn build_probe_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("autobuddy/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Checks a single HTTP health probe endpoint using async reqwest with strict timeout.
pub async fn check_http_probe(client: &reqwest::Client, probe: &HttpProbeConfig) -> ProbeStatus {
    let timeout = Duration::from_secs(probe.timeout_secs.max(1));
    match client.get(&probe.url).timeout(timeout).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code == probe.expected_status {
                ProbeStatus::Healthy { status: code }
            } else {
                ProbeStatus::Unhealthy {
                    reason: format!("expected HTTP {}, got HTTP {code}", probe.expected_status),
                }
            }
        }
        Err(err) => ProbeStatus::Unhealthy {
            // Strip probe URL (including any query string or credentials) from transport error text.
            reason: err.without_url().to_string(),
        },
    }
}

pub struct ServiceWatcher<E: ServiceExecutor = SystemctlExecutor> {
    pub interval: Duration,
    pub critical_processes: Vec<String>,
    pub systemd_units: Vec<String>,
    pub http_probes: Vec<HttpProbeConfig>,
    pub executor: Arc<E>,
}

impl ServiceWatcher<SystemctlExecutor> {
    pub fn new(
        interval: Duration,
        critical_processes: Vec<String>,
        systemd_units: Vec<String>,
        http_probes: Vec<HttpProbeConfig>,
    ) -> Self {
        Self {
            interval,
            critical_processes,
            systemd_units,
            http_probes,
            executor: Arc::new(SystemctlExecutor),
        }
    }
}

impl<E: ServiceExecutor + 'static> Watcher for ServiceWatcher<E> {
    fn name(&self) -> &'static str {
        "service"
    }

    fn run<'a>(&'a self, tx: mpsc::Sender<Event>) -> WatcherFuture<'a> {
        Box::pin(async move {
            let mut collector = TelemetryCollector::new()?;
            let http_client = build_probe_client()?;

            let mut down_processes: HashSet<String> = HashSet::new();
            let mut down_units: HashSet<String> = HashSet::new();
            let mut down_probes: HashMap<String, String> = HashMap::new();

            info!(
                processes = self.critical_processes.len(),
                systemd_units = self.systemd_units.len(),
                http_probes = self.http_probes.len(),
                "ServiceWatcher active"
            );

            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                ticker.tick().await;

                // 1. Local process checks (cross-platform via sysinfo).
                if !self.critical_processes.is_empty() {
                    let missing: HashSet<String> = collector
                        .find_missing_processes(&self.critical_processes)
                        .into_iter()
                        .collect();

                    for proc_name in &self.critical_processes {
                        if missing.contains(proc_name) {
                            if down_processes.insert(proc_name.clone()) {
                                let event = Event::ServiceDown {
                                    name: proc_name.clone(),
                                    kind: ServiceKind::Process,
                                    reason: "process not found".to_string(),
                                };
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        } else if down_processes.remove(proc_name) {
                            let event = Event::ServiceRecovered {
                                name: proc_name.clone(),
                                kind: ServiceKind::Process,
                            };
                            if tx.send(event).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }

                // 2. Systemd unit checks (async non-blocking `systemctl is-active --quiet`).
                // Only confirmed `UnitState::Inactive` transitions emit ServiceDown; transient
                // probe timeouts/errors (`UnitState::Unknown`) never authorize restarts.
                for unit in &self.systemd_units {
                    if !is_valid_unit_name(unit) {
                        warn!(unit = %unit, "Skipping invalid systemd unit name");
                        continue;
                    }
                    match self.executor.unit_state(unit, Duration::from_secs(5)).await {
                        UnitState::Inactive => {
                            if down_units.insert(unit.clone()) {
                                let event = Event::ServiceDown {
                                    name: unit.clone(),
                                    kind: ServiceKind::SystemdUnit,
                                    reason: "systemd unit inactive or failed".to_string(),
                                };
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        UnitState::Active => {
                            if down_units.remove(unit) {
                                let event = Event::ServiceRecovered {
                                    name: unit.clone(),
                                    kind: ServiceKind::SystemdUnit,
                                };
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        UnitState::Unknown(reason) => {
                            warn!(
                                unit = %unit,
                                reason = %reason,
                                "Unable to determine systemd unit state; skipping transition"
                            );
                        }
                    }
                }

                // 3. HTTP health endpoint probes.
                for probe in &self.http_probes {
                    match check_http_probe(&http_client, probe).await {
                        ProbeStatus::Healthy { status } => {
                            debug!(probe = %probe.name, status, "HTTP probe healthy");
                            if down_probes.remove(&probe.name).is_some() {
                                let event = Event::HttpProbeRecovered {
                                    name: probe.name.clone(),
                                    url: probe.url.clone(),
                                    status,
                                };
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        ProbeStatus::Unhealthy { reason } => {
                            let newly_down = down_probes
                                .insert(probe.name.clone(), reason.clone())
                                .is_none();
                            if newly_down {
                                let event = Event::HttpProbeFailed {
                                    name: probe.name.clone(),
                                    url: probe.url.clone(),
                                    reason,
                                };
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

/// Sends a lightweight dead-man's-switch heartbeat GET request to `url`.
pub async fn send_heartbeat(client: &reqwest::Client, url: &str) -> anyhow::Result<()> {
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("heartbeat endpoint returned HTTP {}", resp.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn http_probe_detects_healthy_and_unhealthy_status_codes() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local test server");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            for response_line in [
                "HTTP/1.1 200 OK",
                "HTTP/1.1 503 Service Unavailable",
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login",
            ] {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let reply = format!("{response_line}\r\nContent-Length: 2\r\n\r\nok");
                stream.write_all(reply.as_bytes()).await.expect("write");
            }
        });

        let client = build_probe_client().expect("probe client");
        let probe = HttpProbeConfig {
            name: "local-health".to_string(),
            url: format!("http://{addr}/healthz"),
            expected_status: 200,
            timeout_secs: 3,
        };

        assert_eq!(
            check_http_probe(&client, &probe).await,
            ProbeStatus::Healthy { status: 200 }
        );
        assert!(matches!(
            check_http_probe(&client, &probe).await,
            ProbeStatus::Unhealthy { reason } if reason.contains("503")
        ));
        assert!(matches!(
            check_http_probe(&client, &probe).await,
            ProbeStatus::Unhealthy { reason } if reason.contains("302")
        ));

        server.await.expect("server join");
    }
}

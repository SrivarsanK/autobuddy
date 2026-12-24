use anyhow::Context;
use sysinfo::{
    CpuRefreshKind, DiskRefreshKind, Disks, MemoryRefreshKind, ProcessRefreshKind,
    ProcessesToUpdate, RefreshKind, System,
};

#[derive(Debug, Clone)]
pub struct DiskSnapshot {
    pub mount_point: String,
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub used_pct: f32,
}

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub cpu_pct: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub ram_pct: f32,
    pub max_disk_pct: f32,
    pub max_disk_mount: Option<String>,
    pub disks: Vec<DiskSnapshot>,
    pub uptime_secs: u64,
}

/// Targeted system telemetry collector using `sysinfo` 0.40 without expensive `refresh_all()`.
pub struct TelemetryCollector {
    sys: System,
    disks: Disks,
}

impl TelemetryCollector {
    pub fn new() -> anyhow::Result<Self> {
        let refresh = RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_usage())
            .with_memory(MemoryRefreshKind::nothing().with_ram());
        let sys =
            System::new_with_specifics(refresh).context("failed to initialize sysinfo::System")?;
        let disks =
            Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage())
                .context("failed to initialize sysinfo::Disks")?;
        Ok(Self { sys, disks })
    }

    pub fn sample(&mut self, mount_filters: &[String]) -> SystemSnapshot {
        self.sys.refresh_cpu_usage();
        self.sys
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        self.disks
            .refresh_specifics(true, DiskRefreshKind::nothing().with_storage());

        let cpu_pct = self.sys.global_cpu_usage().clamp(0.0, 100.0);
        let ram_used_bytes = self.sys.used_memory();
        let ram_total_bytes = self.sys.total_memory();
        let ram_pct = compute_percent(ram_used_bytes, ram_total_bytes);

        let disks = collect_disk_snapshots(&self.disks, mount_filters);
        let (max_disk_pct, max_disk_mount) = highest_disk_usage(&disks);
        let uptime_secs = System::uptime().unwrap_or(0);

        SystemSnapshot {
            cpu_pct,
            ram_used_bytes,
            ram_total_bytes,
            ram_pct,
            max_disk_pct,
            max_disk_mount,
            disks,
            uptime_secs,
        }
    }

    /// Checks whether a process matching `target` is currently running.
    pub fn find_missing_processes(&mut self, targets: &[String]) -> Vec<String> {
        if targets.is_empty() {
            return Vec::new();
        }
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );

        let running_names: Vec<String> = self
            .sys
            .processes()
            .values()
            .map(|p| p.name().to_string_lossy().to_lowercase())
            .collect();

        targets
            .iter()
            .filter(|target| !is_process_present(&running_names, target))
            .cloned()
            .collect()
    }
}

pub fn collect_one_shot_snapshot(mount_filters: &[String]) -> anyhow::Result<SystemSnapshot> {
    let mut collector = TelemetryCollector::new()?;
    // Wait briefly so sysinfo computes a real CPU delta instead of 0.0%.
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    Ok(collector.sample(mount_filters))
}

pub fn compute_percent(used: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
}

fn collect_disk_snapshots(disks: &Disks, mount_filters: &[String]) -> Vec<DiskSnapshot> {
    let mut out = Vec::new();
    for disk in disks {
        let total = disk.total_space();
        if total == 0 {
            continue;
        }
        let mount = disk.mount_point().to_string_lossy().into_owned();
        if !mount_filters.is_empty() && !mount_filters.iter().any(|f| mount_matches(&mount, f)) {
            continue;
        }
        let available = disk.available_space().min(total);
        let used = total - available;
        out.push(DiskSnapshot {
            mount_point: mount,
            used_bytes: used,
            total_bytes: total,
            used_pct: compute_percent(used, total),
        });
    }
    out
}

fn mount_matches(actual: &str, filter: &str) -> bool {
    #[cfg(windows)]
    {
        actual.eq_ignore_ascii_case(filter)
            || actual
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(filter.trim_end_matches('\\'))
    }
    #[cfg(not(windows))]
    {
        actual == filter
    }
}

fn highest_disk_usage(disks: &[DiskSnapshot]) -> (f32, Option<String>) {
    disks
        .iter()
        .max_by(|a, b| a.used_pct.total_cmp(&b.used_pct))
        .map(|d| (d.used_pct, Some(d.mount_point.clone())))
        .unwrap_or((0.0, None))
}

fn is_process_present(running_lowercase: &[String], target: &str) -> bool {
    let wanted = target.trim().to_lowercase();
    if wanted.is_empty() {
        return true;
    }
    let wanted_exe = format!("{wanted}.exe");
    running_lowercase
        .iter()
        .any(|name| name == &wanted || name == &wanted_exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_percent_handles_zero_total_without_nan() {
        assert_eq!(compute_percent(0, 0), 0.0);
        assert_eq!(compute_percent(100, 0), 0.0);
        assert!((compute_percent(50, 200) - 25.0).abs() < 0.01);
        assert_eq!(compute_percent(500, 100), 100.0);
    }

    #[test]
    fn real_system_telemetry_reads_ram_and_disks() {
        let mut collector = TelemetryCollector::new().expect("telemetry init");
        let snap = collector.sample(&[]);
        assert!(snap.ram_total_bytes > 0, "host must report non-zero RAM");
        assert!(snap.ram_pct.is_finite() && snap.ram_pct >= 0.0 && snap.ram_pct <= 100.0);
        assert!(snap.cpu_pct.is_finite() && snap.cpu_pct >= 0.0 && snap.cpu_pct <= 100.0);
        assert!(
            !snap.disks.is_empty(),
            "host must report at least one mounted disk"
        );
        assert!(snap.max_disk_mount.is_some());
        assert!(snap.max_disk_pct > 0.0 && snap.max_disk_pct <= 100.0);
    }

    #[test]
    fn process_matching_handles_exe_suffix() {
        let running = vec!["nginx".to_string(), "postgres.exe".to_string()];
        assert!(is_process_present(&running, "nginx"));
        assert!(is_process_present(&running, "postgres"));
        assert!(is_process_present(&running, "POSTGRES.EXE"));
        assert!(!is_process_present(&running, "redis"));
    }
}

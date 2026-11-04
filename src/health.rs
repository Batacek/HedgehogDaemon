//! Host figures for `DetailedHealth`.
//!
//! CPU usage is the change between two readings, so one taken on demand would
//! measure nothing. A background task therefore refreshes the figures on an
//! interval and publishes the latest reading; calls only read it and never wait
//! for a measurement.

use std::time::Duration;

use sysinfo::{MINIMUM_CPU_UPDATE_INTERVAL, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};

/// One reading of the host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostHealth {
    /// Load averaged over all cores, from 0 to 100.
    pub cpu_usage_percent: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    /// Processes the operating system lists, as `ps -e` would. The threads inside
    /// a process are not counted.
    pub processes: usize,
}

/// Handle to the latest [`HostHealth`]. Cheap to clone.
#[derive(Debug, Clone)]
pub struct HealthMonitor {
    latest: watch::Receiver<HostHealth>,
}

impl HealthMonitor {
    /// Takes a first reading, then refreshes it every `interval` in the background.
    ///
    /// Returns only once that reading exists, so no call ever sees a CPU figure
    /// measured over nothing. Sampling stops when the last handle is dropped.
    ///
    /// An interval shorter than [`MINIMUM_CPU_UPDATE_INTERVAL`] is raised to it,
    /// because a CPU figure over a shorter span is noise.
    pub async fn start(interval: Duration) -> Result<Self, sysinfo::Error> {
        let interval = interval.max(MINIMUM_CPU_UPDATE_INTERVAL);

        let mut system = System::new()?;
        // The first CPU reading has nothing to compare with, so this one only
        // sets the baseline for the reading below.
        system.refresh_cpu_usage();
        tokio::time::sleep(MINIMUM_CPU_UPDATE_INTERVAL).await;
        let (publish, latest) = watch::channel(sample(&mut system));

        tokio::spawn(refresh_every(interval, system, publish));
        Ok(Self { latest })
    }

    /// The most recent reading.
    pub fn latest(&self) -> HostHealth {
        *self.latest.borrow()
    }

    /// A monitor that always reports `host`, for tests of the code that serves it.
    #[cfg(test)]
    pub fn fixed(host: HostHealth) -> Self {
        // The sender goes away at once; the receiver keeps the last value.
        Self {
            latest: watch::channel(host).1,
        }
    }
}

#[cfg(test)]
impl HostHealth {
    /// A reading with distinct, easy to recognise figures.
    pub const EXAMPLE: HostHealth = HostHealth {
        cpu_usage_percent: 12.5,
        ram_used_bytes: 3 * 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        processes: 42,
    };
}

/// Publishes a fresh reading every `interval` until nobody is left to read it.
async fn refresh_every(
    interval: Duration,
    mut system: System,
    publish: watch::Sender<HostHealth>,
) {
    let mut ticks = tokio::time::interval_at(Instant::now() + interval, interval);
    // A slow refresh pushes the next one back instead of bunching them up afterwards.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = ticks.tick() => {}
            // Every handle is gone, so there is nobody to measure for.
            _ = publish.closed() => return,
        }

        // Listing processes is blocking I/O, so it stays off the async workers.
        let refreshed = tokio::task::spawn_blocking(move || {
            let reading = sample(&mut system);
            (system, reading)
        })
        .await;

        match refreshed {
            Ok((returned, reading)) => {
                system = returned;
                publish.send_replace(reading);
            }
            Err(e) => {
                tracing::error!("Host health sampling stopped: {}", e);
                return;
            }
        }
    }
}

fn sample(system: &mut System) -> HostHealth {
    system.refresh_cpu_usage();
    system.refresh_memory();
    // Only the list of processes is wanted, not what each one is doing, which
    // costs far more to read. `nothing()` still switches tasks on, and on Linux
    // those are the threads, each listed as a process of its own: that would
    // report several times the real number. Processes that have ended drop out
    // of the list.
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().without_tasks(),
    );

    HostHealth {
        cpu_usage_percent: system.global_cpu_usage(),
        ram_used_bytes: system.used_memory(),
        ram_total_bytes: system.total_memory(),
        processes: system.processes().len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_first_reading_is_already_sensible() {
        let monitor = HealthMonitor::start(Duration::from_secs(60)).await.unwrap();

        let host = monitor.latest();

        assert!((0.0..=100.0).contains(&host.cpu_usage_percent), "{host:?}");
        assert!(host.ram_total_bytes > 0, "{host:?}");
        assert!(host.ram_used_bytes <= host.ram_total_bytes, "{host:?}");
        // The test itself is a running process.
        assert!(host.processes >= 1, "{host:?}");
    }

    #[test]
    fn threads_are_not_counted_as_processes() {
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 64;

        let mut system = System::new().unwrap();
        let before = sample(&mut system).processes;

        // Park a crowd of threads inside this one process while it is counted.
        let started = Arc::new(Barrier::new(THREADS + 1));
        let release = Arc::new(Barrier::new(THREADS + 1));
        let crowd: Vec<_> = (0..THREADS)
            .map(|_| {
                let (started, release) = (started.clone(), release.clone());
                std::thread::spawn(move || {
                    started.wait();
                    release.wait();
                })
            })
            .collect();
        started.wait();
        let during = sample(&mut system).processes;
        release.wait();
        for thread in crowd {
            thread.join().unwrap();
        }

        // Counting threads would add all of them; other processes coming and
        // going stay far below that.
        assert!(
            during < before + THREADS / 2,
            "{before} processes before, {during} with {THREADS} extra threads"
        );
    }

    #[tokio::test]
    async fn the_reading_is_refreshed_in_the_background() {
        let monitor = HealthMonitor::start(MINIMUM_CPU_UPDATE_INTERVAL)
            .await
            .unwrap();
        let mut watcher = monitor.latest.clone();

        tokio::time::timeout(Duration::from_secs(10), watcher.changed())
            .await
            .expect("no new reading within 10 seconds")
            .unwrap();
    }

    #[tokio::test]
    async fn sampling_stops_once_every_handle_is_dropped() {
        let (publish, latest) = watch::channel(HostHealth::EXAMPLE);
        let task = tokio::spawn(refresh_every(
            MINIMUM_CPU_UPDATE_INTERVAL,
            System::new().unwrap(),
            publish,
        ));

        drop(latest);

        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("sampling kept running with nobody reading")
            .unwrap();
    }
}

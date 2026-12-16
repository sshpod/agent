use std::time::Duration;

use serde::Serialize;

use crate::telemetry::{Snapshot, percent};

const HYSTERESIS: u64 = 5;
const REMINDER: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Metric {
    Memory,
    Cpu,
    Disk,
    Inodes,
}

impl Metric {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Cpu => "cpu",
            Self::Disk => "disk",
            Self::Inodes => "inodes",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct Alert {
    pub(crate) metric: Metric,
    pub(crate) percent: u64,
    pub(crate) threshold_percent: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Thresholds {
    pub(crate) memory: u8,
    pub(crate) cpu: u8,
    pub(crate) disk: u8,
    pub(crate) inodes: u8,
}

#[derive(Debug, Serialize)]
pub(crate) struct Pressure {
    pub(crate) memory: Option<u64>,
    pub(crate) cpu: Option<u64>,
    pub(crate) disk: Option<u64>,
    pub(crate) inodes: Option<u64>,
}

impl Pressure {
    pub(crate) fn sample(snapshot: &Snapshot<'_>, cpu: Option<u64>) -> Self {
        Self {
            memory: snapshot.memory.as_ref().and_then(|memory| {
                percent(
                    u128::from(memory.current_bytes),
                    u128::from(memory.max_bytes?),
                )
            }),
            cpu,
            disk: snapshot.disk.as_ref().and_then(|disk| disk.bytes.percent()),
            inodes: snapshot
                .disk
                .as_ref()
                .and_then(|disk| disk.inodes.percent()),
        }
    }

    pub(crate) fn values(&self) -> [(Metric, Option<u64>); 4] {
        [
            (Metric::Memory, self.memory),
            (Metric::Cpu, self.cpu),
            (Metric::Disk, self.disk),
            (Metric::Inodes, self.inodes),
        ]
    }
}

#[derive(Default)]
struct State {
    consecutive_high: u8,
    active: bool,
    last_alert: Option<Duration>,
}

impl State {
    fn observe(&mut self, value: Option<u64>, threshold: u8, samples: u8, now: Duration) -> bool {
        let Some(value) = value else {
            self.consecutive_high = 0;
            return false;
        };
        let threshold = u64::from(threshold);
        if value < threshold {
            self.consecutive_high = 0;
            if value <= threshold.saturating_sub(HYSTERESIS) {
                self.active = false;
            }
            return false;
        }
        if !self.active {
            self.consecutive_high = self.consecutive_high.saturating_add(1);
            self.active = self.consecutive_high >= samples;
        }
        if self.active
            && self
                .last_alert
                .is_none_or(|last| now.saturating_sub(last) >= REMINDER)
        {
            self.last_alert = Some(now);
            return true;
        }
        false
    }
}

#[derive(Default)]
pub(crate) struct Evaluator {
    memory: State,
    cpu: State,
    disk: State,
    inodes: State,
}

impl Evaluator {
    pub(crate) fn observe(
        &mut self,
        pressure: &Pressure,
        thresholds: &Thresholds,
        once: bool,
        now: Duration,
    ) -> Vec<Alert> {
        let samples = if once { 1 } else { 2 };
        pressure
            .values()
            .into_iter()
            .filter_map(|(metric, value)| {
                let (state, threshold) = match metric {
                    Metric::Memory => (&mut self.memory, thresholds.memory),
                    Metric::Cpu => (&mut self.cpu, thresholds.cpu),
                    Metric::Disk => (&mut self.disk, thresholds.disk),
                    Metric::Inodes => (&mut self.inodes, thresholds.inodes),
                };
                state
                    .observe(value, threshold, samples, now)
                    .then_some(())?;
                Some(Alert {
                    metric,
                    percent: value?,
                    threshold_percent: threshold,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_hysteresis_and_rate_limit_apply_independently() {
        let mut state = State::default();
        assert!(!state.observe(Some(90), 90, 2, Duration::ZERO));
        assert!(!state.observe(None, 90, 2, Duration::from_secs(1)));
        assert!(!state.observe(Some(92), 90, 2, Duration::from_secs(2)));
        assert!(state.observe(Some(92), 90, 2, Duration::from_secs(3)));
        assert!(!state.observe(Some(86), 90, 2, Duration::from_secs(4)));
        assert!(state.active);
        assert!(!state.observe(Some(85), 90, 2, Duration::from_secs(5)));
        assert!(!state.active);
        assert!(!state.observe(Some(91), 90, 2, Duration::from_secs(6)));
        assert!(!state.observe(Some(91), 90, 2, Duration::from_secs(7)));
        assert!(state.active);
        assert!(!state.observe(Some(91), 90, 2, Duration::from_secs(302)));
        assert!(state.observe(Some(91), 90, 2, Duration::from_secs(303)));
    }

    #[test]
    fn once_alerts_immediately_for_available_pressure() {
        let pressure = Pressure {
            memory: Some(95),
            cpu: None,
            disk: Some(89),
            inodes: None,
        };
        let thresholds = Thresholds {
            memory: 90,
            cpu: 90,
            disk: 90,
            inodes: 90,
        };
        let alerts = Evaluator::default().observe(&pressure, &thresholds, true, Duration::ZERO);
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts.first().map(|alert| alert.metric),
            Some(Metric::Memory)
        );
    }
}

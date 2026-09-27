// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`MeterGate`]: at most one `meters` publish per device per interval.

use crate::model::DeviceKey;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// At most one `meters` publish per device per `interval`. Heartbeat and
/// metering arrive many times a second per device; the bus is not a meter
/// bridge, and a GUI redraws a bar fine at a few hertz.
#[derive(Debug)]
pub struct MeterGate {
    interval: Duration,
    last: HashMap<DeviceKey, Instant>,
}

impl MeterGate {
    pub fn new(interval: Duration) -> Self {
        Self { interval, last: HashMap::new() }
    }
    pub fn admit(&mut self, device: &str, now: Instant) -> bool {
        match self.last.get(device) {
            Some(prev) if now.saturating_duration_since(*prev) < self.interval => false,
            _ => {
                self.last.insert(device.to_string(), now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_meter_gate_opens_again_after_its_interval() {
        let mut g = MeterGate::new(Duration::from_millis(100));
        let t = Instant::now();
        assert!(g.admit("a", t));
        assert!(!g.admit("a", t + Duration::from_millis(50)));
        assert!(g.admit("b", t));
        assert!(g.admit("a", t + Duration::from_millis(150)));
    }
}

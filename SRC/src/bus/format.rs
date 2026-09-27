// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! How a value reads on a leaf: latency in milliseconds, `-` for nothing.

/// Nanoseconds -> milliseconds, kept human. Dante reports `latency_ns=1000000`;
/// "1 ms" is what an engineer thinks in.
pub fn latency_ms(ns: &str) -> String {
    match ns.trim().parse::<f64>() {
        Ok(v) if v > 0.0 => {
            let ms = v / 1_000_000.0;
            if (ms - ms.round()).abs() < 0.001 { format!("{}", ms.round() as i64) } else { format!("{ms:.3}") }
        }
        _ => "-".to_string(),
    }
}

/// Microseconds (as the controller holds latency) -> milliseconds, the same
/// words [`latency_ms`] gives for the nanosecond value.
pub(super) fn latency_ms_us(us: u32) -> String {
    latency_ms(&(u64::from(us) * 1000).to_string())
}

pub(super) fn dash(v: Option<&str>) -> String {
    match v {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_is_reported_in_milliseconds() {
        // Dante's own value from the bench.
        assert_eq!(latency_ms("1000000"), "1");
        assert_eq!(latency_ms("250000"), "0.250");
        assert_eq!(latency_ms(""), "-");
        assert_eq!(latency_ms("garbage"), "-");
    }
}

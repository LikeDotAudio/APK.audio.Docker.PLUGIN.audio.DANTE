// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante naming rules: device names and channel labels.

use super::super::ProtocolError;
use super::errors::malformed;

/// Dante device and channel names: at most 31 characters on the wire.
pub const NAME_MAX_LENGTH: usize = 31;

fn validate_name(name: &str, what: &str, extra: &[char]) -> Result<(), ProtocolError> {
    if name.chars().count() > NAME_MAX_LENGTH {
        return Err(malformed(format!("{what} exceeds {NAME_MAX_LENGTH} characters")));
    }
    if name.is_empty() {
        return Err(malformed(format!("{what} is empty")));
    }
    if name.starts_with('-') || name.ends_with('-') || (extra.contains(&':') && (name.starts_with(':') || name.ends_with(':'))) {
        return Err(malformed(format!("{what} cannot begin or end with a hyphen or colon")));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || extra.contains(&c)) {
        return Err(malformed(format!("{what} contains unsupported characters")));
    }
    Ok(())
}

/// Device names: 1–31 of `A-Z a-z 0-9 -`, no leading/trailing hyphen (the
/// mDNS-safe set Dante enforces).
pub fn validate_device_name(name: &str) -> Result<(), ProtocolError> {
    validate_name(name, "device name", &[])
}

/// Channel labels: as device names, plus `:` and `_` (never at the edges for
/// `:`), which controllers use for `mix:left`-style labels.
pub fn validate_channel_name(name: &str) -> Result<(), ProtocolError> {
    validate_name(name, "channel name", &[':', '_'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_names_allow_colon_and_underscore() {
        for ok in ["windows-gaming:left", "main-mix:right", "system:capture_13"] {
            assert!(validate_channel_name(ok).is_ok(), "{ok}");
        }
    }
}

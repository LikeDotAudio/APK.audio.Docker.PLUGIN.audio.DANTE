// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Every topic name this crate publishes or listens on, under [`ROOT`] —
//! including the two command doors.

use apkaudio_contracts::topics::sanitize_segment;

/// The module token — the `{proto}` segment and the `[section]` in config.ini.
pub const MODULE: &str = "dante";

/// Everything this crate publishes lives under here.
pub const ROOT: &str = "APK.audio/System/Protocols/dante";

/// `…/dante/Device/{sanitized name}`.
pub fn device_prefix(device: &str) -> String {
    format!("{ROOT}/Device/{}", sanitize_segment(device))
}

/// `…/dante/Device/{device}/Channel/{channel}`.
pub fn channel_prefix(device: &str, channel: &str) -> String {
    format!("{}/Channel/{}", device_prefix(device), sanitize_segment(channel))
}

pub fn snapshot_topic(device: &str) -> String {
    format!("{}/snapshot", device_prefix(device))
}

pub fn meters_topic(device: &str) -> String {
    format!("{}/meters", device_prefix(device))
}

pub fn routing_topic() -> String {
    format!("{ROOT}/Routing")
}

/// The whole network's flows, channel names resolved.
pub fn flows_topic() -> String {
    format!("{ROOT}/Flows")
}

/// `…/dante/Device/{device}/Flow/{tx|rx}-{id}`.
pub fn flow_prefix(device: &str, key: &str) -> String {
    format!("{}/Flow/{}", device_prefix(device), sanitize_segment(key))
}

pub fn event_topic() -> String {
    format!("{ROOT}/Event")
}

/// The contract's command topic. A JSON `model::Command` lands here.
pub fn command_topic() -> String {
    format!("{ROOT}/Command")
}

/// Where every command's outcome is answered — whichever door it came in by.
pub fn command_result_topic() -> String {
    format!("{ROOT}/Command/result")
}

/// The house form: `…/dante/outgoing/command`, from
/// `apkaudio_contracts::baremetal_io`, which classes `command` as a one-shot
/// (never retained). Both doors take the same JSON; the house one exists so a
/// generic bare-metal controller reaches this module without knowing Dante.
/// The house `incoming/` family has no `result` leaf, so both answer on
/// [`command_result_topic`].
pub fn house_command_topic() -> Option<String> {
    apkaudio_contracts::baremetal_io::module_outgoing(MODULE, "command").ok().map(|(t, _)| t)
}

/// Is `topic` one of the two command doors?
pub fn is_command_topic(topic: &str) -> bool {
    topic == command_topic() || house_command_topic().is_some_and(|t| t == topic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_follow_the_contract() {
        assert_eq!(snapshot_topic("Desk 1"), "APK.audio/System/Protocols/dante/Device/Desk_1/snapshot");
        assert_eq!(routing_topic(), "APK.audio/System/Protocols/dante/Routing");
        assert_eq!(event_topic(), "APK.audio/System/Protocols/dante/Event");
        assert_eq!(command_result_topic(), "APK.audio/System/Protocols/dante/Command/result");
        assert_eq!(house_command_topic().as_deref(), Some("APK.audio/System/Protocols/dante/outgoing/command"));
        assert!(is_command_topic("APK.audio/System/Protocols/dante/Command"));
        assert!(is_command_topic("APK.audio/System/Protocols/dante/outgoing/command"));
        assert!(!is_command_topic("APK.audio/System/Protocols/dante/Command/result"));
    }
}

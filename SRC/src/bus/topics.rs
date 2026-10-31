// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Every topic name this crate publishes or listens on, under [`root`] —
//! including the two command doors.

use apkaudio_contracts::topics::sanitize_segment;

/// The module token — the `{proto}` segment and the `[section]` in config.ini.
pub const MODULE: &str = "dante";

/// Everything this crate publishes lives under here:
/// `APK.audio/System/Protocols/dante`, built by the contract
/// (`topics::protocols`, RP-07) rather than typed, so the root cannot drift
/// from the grammar. Built once; every topic below hangs off it.
pub fn root() -> &'static str {
    static ROOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        apkaudio_contracts::topics::protocols(MODULE, &[]).expect("`dante` is a legal topic segment")
    })
}

/// `…/dante/Device/{sanitized name}`.
pub fn device_prefix(device: &str) -> String {
    format!("{}/Device/{}", root(), sanitize_segment(device))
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
    format!("{}/Routing", root())
}

/// The whole network's flows, channel names resolved.
pub fn flows_topic() -> String {
    format!("{}/Flows", root())
}

/// `…/dante/Device/{device}/Flow/{tx|rx}-{id}`.
pub fn flow_prefix(device: &str, key: &str) -> String {
    format!("{}/Flow/{}", device_prefix(device), sanitize_segment(key))
}

pub fn event_topic() -> String {
    format!("{}/Event", root())
}

/// The OLD command door, `…/dante/Command` — DEPRECATED (2026-10-30 audit).
///
/// The canonical door is [`house_command_topic`] (`…/dante/outgoing/command`,
/// the `baremetal_io` mailbox every module has). This one is still listened on
/// so nothing that learned it breaks, and a command arriving here is logged
/// once per process as deprecated. REMOVAL PLAN: drop it from the subscription
/// at this crate's 0.2.0, once a census (`grep -rn 'dante/Command'` over the
/// monorepo, excluding `Command/result`) finds no publisher — on 2026-10-30 it
/// found none outside this repo's own docs. `Command/result` is NOT deprecated:
/// it answers both doors.
pub fn command_topic() -> String {
    format!("{}/Command", root())
}

/// Where every command's outcome is answered — whichever door it came in by.
pub fn command_result_topic() -> String {
    format!("{}/Command/result", root())
}

/// THE CANONICAL command door: `…/dante/outgoing/command`, from
/// `apkaudio_contracts::baremetal_io`, which classes `command` as a one-shot
/// (never retained). Both doors take the same JSON; the house one exists so a
/// generic bare-metal controller reaches this module without knowing Dante.
/// The house `incoming/` family has no `result` leaf, so both answer on
/// [`command_result_topic`].
pub fn house_command_topic() -> Option<String> {
    apkaudio_contracts::baremetal_io::module_outgoing(MODULE, "command").ok().map(|(t, _)| t)
}

/// Is `topic` the deprecated door ([`command_topic`])?
pub fn is_deprecated_command_topic(topic: &str) -> bool {
    topic == command_topic()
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
        assert!(is_deprecated_command_topic("APK.audio/System/Protocols/dante/Command"));
        assert!(!is_deprecated_command_topic("APK.audio/System/Protocols/dante/outgoing/command"));
    }
}

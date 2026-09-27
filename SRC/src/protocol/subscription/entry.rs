// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The RX entry: one receive channel and what it listens to, the `.`
//! same-device shorthand, and entries → routing-matrix rows.

use crate::model::{Channel, Subscription, SubscriptionStatus};

/// One receive channel as the device reports it: the channel (with
/// `status` filled) and what it is subscribed to, if anything.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RxEntry {
    pub channel: Channel,
    /// The TX channel name on the far device (`Ch1` of `Ch1@Stagebox`).
    pub tx_channel: Option<String>,
    /// The TX device name. The wire's same-device shorthand `.` is resolved
    /// to the receiving device's own name by the parsers.
    pub tx_device: Option<String>,
}

/// The wire's same-device shorthand `.` → the receiving device's own name.
pub(super) fn resolve_self(device: String, rx_device: &str) -> String {
    if device == "." { rx_device.to_owned() } else { device }
}

/// The routing matrix rows for one receiver: every entry that names a TX
/// device becomes a `Subscription` (a `.` still left in is this device).
pub fn subscriptions_of(rx_device: &str, entries: &[RxEntry]) -> Vec<Subscription> {
    entries
        .iter()
        .filter_map(|e| {
            let tx_device = e.tx_device.as_deref()?;
            let tx_device = if tx_device == "." { rx_device } else { tx_device };
            Some(Subscription {
                rx_device: rx_device.to_owned(),
                rx_channel: e.channel.number,
                rx_channel_name: e.channel.name.clone(),
                tx_device: tx_device.to_owned(),
                tx_channel_name: e.tx_channel.clone().unwrap_or_else(|| e.channel.name.clone()),
                status: e.channel.status.unwrap_or(SubscriptionStatus::Unknown(0xFFFF)),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{encode_rx_channels_reply, parse_rx_channels};

    #[test]
    fn self_shorthand_resolves_to_the_receiver() {
        let e = RxEntry {
            channel: Channel { number: 1, name: "in".into(), status: Some(SubscriptionStatus::SelfLoop), ..Channel::default() },
            tx_channel: Some("out".into()),
            tx_device: Some(".".into()),
        };
        let reply = encode_rx_channels_reply(1, std::slice::from_ref(&e), false, 48_000, 24);
        let parsed = parse_rx_channels(&reply, "Desk").unwrap();
        assert_eq!(parsed.items[0].tx_device.as_deref(), Some("Desk"));
        assert_eq!(subscriptions_of("Desk", &[e])[0].tx_device, "Desk");
    }
}

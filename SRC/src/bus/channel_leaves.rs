// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Per-channel leaves ([`CHANNEL_KEYS`]) from a `_netaudio-chan` TXT.

use super::format::latency_ms;
use super::topics::channel_prefix;
use crate::model::Advertisement;
use apkaudio_contracts::presence;

/// Retained keys per Dante channel, from its `_netaudio-chan` TXT.
///
/// The per-channel TXT is genuinely useful — it is where the flow's real audio
/// parameters live, and they can differ from the device defaults. Summarising
/// channels to a count (as an earlier version did) threw that away.
pub const CHANNEL_KEYS: [&str; 11] = [
    "channel", "device", "id", "sample_rate", "bit_depth",
    "latency_ms", "frames_per_packet", "flow_channels", "redundancy",
    // A channel's presence is its device's — same sentinel, same reasoning.
    "last_online", "online_since",
];

/// The per-channel leaves from one `_netaudio-chan` TXT, in [`CHANNEL_KEYS`]
/// order. `None` for anything that is not a channel advertisement.
pub fn channel_leaves(ad: &Advertisement, online_since: u64) -> Option<(String, Vec<(&'static str, String)>)> {
    let Advertisement::Resolved { device, channel: Some(channel), txt, .. } = ad else {
        return None;
    };
    let get = |k: &str| txt.get(k).cloned().unwrap_or_default();
    let encoding = { let e = get("enc"); if e.is_empty() { get("en") } else { e } };
    let values = [
        channel.clone(),
        device.clone(),
        get("id"),
        get("rate"),
        encoding,
        latency_ms(&get("latency_ns")),
        get("fpp"),
        get("nchan"),
        get("nred"),
        presence::ONLINE_NOW.to_string(),
        online_since.to_string(),
    ];
    Some((channel_prefix(device, channel), CHANNEL_KEYS.iter().copied().zip(values).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn a_channel_advertisement_becomes_channel_leaves() {
        let mut txt = BTreeMap::new();
        txt.insert("rate".into(), "48000".into());
        txt.insert("en".into(), "24".into());
        txt.insert("latency_ns".into(), "1000000".into());
        let ad = Advertisement::Resolved {
            service: "chan".into(),
            fullname: "Ch10@Metro16._netaudio-chan._udp.local.".into(),
            device: "Metro16".into(),
            channel: Some("Ch10".into()),
            hostname: "metro.local".into(),
            addresses: vec![],
            port: 4455,
            txt,
        };
        let (prefix, leaves) = channel_leaves(&ad, 5).unwrap();
        assert_eq!(prefix, "APK.audio/System/Protocols/dante/Device/Metro16/Channel/Ch10");
        let leaves: BTreeMap<_, _> = leaves.into_iter().collect();
        assert_eq!(leaves["bit_depth"], "24");
        assert_eq!(leaves["latency_ms"], "1");
        assert_eq!(leaves["sample_rate"], "48000");
    }
}

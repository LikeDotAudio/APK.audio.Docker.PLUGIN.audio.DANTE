// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Per-flow and per-slot leaves ([`FLOW_KEYS`], [`SLOT_KEYS`]) and the
//! one-line [`FLOW_SUMMARY_KEY`] summary.

use super::format::latency_ms_us;
use super::topics::flow_prefix;
use crate::flowview::{direction_word, FlowView};
use crate::model::Direction;

/// Retained keys per flow, under `Device/{name}/Flow/{tx|rx}-{id}/`. Scalars
/// for the same reason as [`CONTROL_KEYS`]; `channels` / `channel_names` are
/// the slots in order, comma-joined (0 / `-` = empty slot).
pub const FLOW_KEYS: [&str; 10] = [
    "direction", "multicast", "address", "port", "sample_rate", "encoding",
    "latency_ms", "peer", "channels", "channel_names",
];

/// The per-device one-line flow summary leaf, `Device/{name}/flow_summary`
/// — what a one-leaf-per-field GUI panel can show of a variable number of
/// flows ([`flow_summary`]).
pub const FLOW_SUMMARY_KEY: &str = "flow_summary";

/// Retained keys per flow slot, under `…/Flow/{key}/Slot/{n}/`. RX slots
/// add `source` — the route feeding the channel, `Kick@Stagebox`.
pub const SLOT_KEYS: [&str; 2] = ["channel", "name"];

/// One device's flows as one line: `tx-1→Desk: Kick,Snare; rx-2←Stagebox:
/// 01,02` (`-` = empty slot or no name; `?` = the other end is unknown).
/// `-` when the device has no flows.
pub fn flow_summary(views: &[&FlowView]) -> String {
    let parts: Vec<String> = views
        .iter()
        .map(|v| {
            let arrow = if v.direction == Direction::Tx { "→" } else { "←" };
            let names: Vec<&str> = v.slots.iter().map(|s| s.name.as_deref().filter(|n| !n.is_empty()).unwrap_or("-")).collect();
            let names = if names.is_empty() { "-".to_string() } else { names.join(",") };
            format!("{}{arrow}{}: {names}", v.key, v.peer.as_deref().unwrap_or("?"))
        })
        .collect();
    if parts.is_empty() { "-".to_string() } else { parts.join("; ") }
}

/// Every retained leaf of one flow — its [`FLOW_KEYS`], then each slot's
/// [`SLOT_KEYS`] (+ `source` on RX) — as `(topic, value)`.
pub fn flow_leaves(v: &FlowView) -> Vec<(String, String)> {
    let prefix = flow_prefix(&v.device, &v.key);
    let opt = |o: Option<String>| o.filter(|s| !s.is_empty()).unwrap_or_else(|| "-".to_string());
    let names: Vec<String> = v.slots.iter().map(|s| opt(s.name.clone())).collect();
    let channels: Vec<String> = v.channels.iter().map(u16::to_string).collect();
    let values = [
        direction_word(v.direction).to_string(),
        v.multicast.to_string(),
        opt(v.address.map(|a| a.to_string())),
        opt(v.port.map(|p| p.to_string())),
        opt(v.sample_rate.map(|r| r.to_string())),
        opt(v.encoding.map(|e| e.to_string())),
        v.latency_us.map(latency_ms_us).unwrap_or_else(|| "-".to_string()),
        opt(v.peer.clone()),
        if channels.is_empty() { "-".to_string() } else { channels.join(",") },
        if names.is_empty() { "-".to_string() } else { names.join(",") },
    ];
    let mut out: Vec<(String, String)> =
        FLOW_KEYS.iter().zip(values).map(|(k, value)| (format!("{prefix}/{k}"), value)).collect();
    for s in &v.slots {
        let slot = format!("{prefix}/Slot/{}", s.slot);
        for (k, value) in SLOT_KEYS.iter().zip([s.channel.to_string(), opt(s.name.clone())]) {
            out.push((format!("{slot}/{k}"), value));
        }
        if v.direction == Direction::Rx {
            out.push((format!("{slot}/source"), opt(s.source.clone())));
        }
    }
    out
}

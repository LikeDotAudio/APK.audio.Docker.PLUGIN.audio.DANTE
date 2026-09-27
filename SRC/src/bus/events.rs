// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Event and meter payloads: [`event_kind`], [`event_json`], [`meters_json`].

use crate::flowview::direction_word;
use crate::hooks::Event;
use crate::model::Direction;
use serde_json::{Value, json};

/// The stable snake-case word for an event kind — what `Event` JSON's `kind`
/// carries and what a subscriber switches on.
pub fn event_kind(event: &Event) -> &'static str {
    match event {
        Event::DeviceAppeared(_) => "device_appeared",
        Event::DeviceUpdated(_) => "device_updated",
        Event::DeviceLeft(_) => "device_left",
        Event::DeviceRenamed { .. } => "device_renamed",
        Event::ChannelsChanged { .. } => "channels_changed",
        Event::SubscriptionChanged { .. } => "subscription_changed",
        Event::Metering { .. } => "metering",
        Event::CommandCompleted(_) => "command_completed",
        Event::ControlError { .. } => "control_error",
    }
}

/// One `Event` topic payload. `None` for `Metering`, which goes to `meters`.
///
/// Small on purpose: the device's whole state is on its retained `snapshot`,
/// so an event says WHAT happened and to whom, not everything about it.
pub fn event_json(event: &Event, ts: u64) -> Option<Value> {
    let kind = event_kind(event);
    let body = match event {
        Event::Metering { .. } => return None,
        Event::DeviceAppeared(d) | Event::DeviceUpdated(d) | Event::DeviceLeft(d) => {
            json!({ "device": d.name, "online": d.online })
        }
        Event::DeviceRenamed { old, device } => json!({ "device": device.name, "old": old }),
        Event::ChannelsChanged { device, direction } => {
            json!({ "device": device, "direction": direction_word(*direction) })
        }
        Event::SubscriptionChanged { before, now, rx_device, rx_channel } => {
            json!({ "device": rx_device, "rx_channel": rx_channel, "before": before, "now": now })
        }
        Event::CommandCompleted(o) => {
            json!({ "device": o.command.target(), "command": o.command, "ok": o.ok, "detail": o.detail })
        }
        Event::ControlError { device, detail } => json!({ "device": device, "detail": detail }),
    };
    let mut body = body;
    if let Value::Object(map) = &mut body {
        map.insert("kind".into(), json!(kind));
        map.insert("ts".into(), json!(ts));
    }
    Some(body)
}

/// The `meters` payload: `{device, ts, levels:[{direction, channel, dbfs}]}`.
pub fn meters_json(device: &str, levels: &[(Direction, u16, f32)], ts: u64) -> Value {
    let levels: Vec<Value> = levels
        .iter()
        .map(|(d, ch, db)| json!({ "direction": direction_word(*d), "channel": ch, "dbfs": db }))
        .collect();
    json!({ "device": device, "ts": ts, "levels": levels })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::test_support::*;
    use crate::model::{Command, CommandOutcome};

    #[test]
    fn every_event_but_metering_has_a_kind_and_a_device() {
        let events = [
            Event::DeviceAppeared(desk()),
            Event::DeviceRenamed { old: "A".into(), device: desk() },
            Event::ChannelsChanged { device: "Desk".into(), direction: Direction::Tx },
            Event::ControlError { device: "Desk".into(), detail: "timeout".into() },
            Event::CommandCompleted(CommandOutcome {
                command: Command::Identify { device: "Desk".into() },
                ok: false,
                detail: "read_only: no".into(),
            }),
        ];
        for e in &events {
            let v = event_json(e, 42).unwrap();
            assert_eq!(v["kind"], event_kind(e));
            assert_eq!(v["ts"], 42);
            assert_eq!(v["device"], "Desk");
        }
    }
}

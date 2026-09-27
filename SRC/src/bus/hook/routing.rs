// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The `Routing` matrix: [`routing_of`], and keeping it current as
//! subscriptions change.

use super::{BusHook, State};
use crate::bus::publication::Publication;
use crate::bus::topics::routing_topic;
use crate::model::Subscription;

/// The whole routing matrix, one list, in a stable order so an unchanged
/// matrix serialises to the same bytes and dedups away.
pub fn routing_of<'a>(per_device: impl IntoIterator<Item = &'a Vec<Subscription>>) -> Vec<Subscription> {
    let mut all: Vec<Subscription> = per_device.into_iter().flatten().cloned().collect();
    all.sort_by(|a, b| (&a.rx_device, a.rx_channel).cmp(&(&b.rx_device, b.rx_channel)));
    all
}

impl BusHook {
    pub(super) fn publish_routing(&self, st: &mut State) {
        let matrix = routing_of(st.routing.values());
        if let Ok(json) = serde_json::to_vec(&matrix) {
            self.send_changed(st, Publication::retained(routing_topic(), json));
        }
    }

    pub(super) fn subscription_changed(&self, st: &mut State, rx_device: &str, rx_channel: u16, now: Option<&Subscription>) {
        let list = st.routing.entry(rx_device.to_string()).or_default();
        list.retain(|s| s.rx_channel != rx_channel);
        if let Some(s) = now {
            list.push(s.clone());
        }
        self.publish_routing(st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::test_support::*;
    use crate::bus::topics::event_topic;
    use crate::hooks::{Event, Hook};
    use serde_json::Value;

    #[test]
    fn routing_is_the_whole_matrix_and_follows_subscription_changes() {
        let (h, rx) = hook();
        let mut d = desk();
        d.subscriptions = vec![sub(2), sub(1)];
        h.on_event(&Event::DeviceAppeared(d));
        let routing = drain(&rx).into_iter().find(|p| p.topic == routing_topic()).unwrap();
        let m: Vec<Subscription> = serde_json::from_slice(&routing.payload).unwrap();
        assert_eq!(m.iter().map(|s| s.rx_channel).collect::<Vec<_>>(), vec![1, 2]);
        h.on_event(&Event::SubscriptionChanged {
            before: Some(sub(1)),
            now: None,
            rx_device: "Desk".into(),
            rx_channel: 1,
        });
        let out = drain(&rx);
        let routing = out.iter().find(|p| p.topic == routing_topic()).unwrap();
        let m: Vec<Subscription> = serde_json::from_slice(&routing.payload).unwrap();
        assert_eq!(m.len(), 1);
        let ev = out.iter().find(|p| p.topic == event_topic()).unwrap();
        let v: Value = serde_json::from_slice(&ev.payload).unwrap();
        assert_eq!(v["kind"], "subscription_changed");
        assert_eq!(v["rx_channel"], 1);
        assert!(v["now"].is_null());
    }
}

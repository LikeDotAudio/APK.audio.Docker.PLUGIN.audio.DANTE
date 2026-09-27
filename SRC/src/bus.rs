// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The bus — the controller's findings onto MQTT, and MQTT's commands into the
//! controller.
//!
//! Owns: every topic this crate publishes under
//! `APK.audio/System/Protocols/dante/…`, what goes on each, and the decision
//! to publish it or not (dedup, rate limit, retain class). Also owns decoding a
//! command payload and the read-only veto. Must not: know how a device is
//! found or spoken to — it sees only [`Event`](crate::hooks::Event)s and
//! [`Advertisement`](crate::model::Advertisement)s.
//!
//! ```text
//!   APK.audio/System/Protocols/dante/
//!     Device/{name}/{device,manufacturer,…,online_since}   retained leaves (GUI)
//!     Device/{name}/Channel/{ch}/{channel,…}               retained, from mDNS TXT
//!     Device/{name}/snapshot                               retained JSON model::Device
//!     Device/{name}/meters                                 ephemeral, rate-limited
//!     Device/{name}/Flow/{tx|rx}-{id}/{direction,…}        retained, one per flow
//!     Device/{name}/Flow/{tx|rx}-{id}/Slot/{n}/{channel,…} retained, one per slot
//!     Routing                                              retained JSON [Subscription]
//!     Flows                                                retained JSON [FlowView]
//!     Event                                                ephemeral JSON, one per Event
//!     Command            ← JSON model::Command             (intake)
//!     outgoing/command   ← JSON model::Command             (house form, same thing)
//!     Command/result     → JSON CommandOutcome (+ "id")    ephemeral
//!   APK.audio/Discovery/dante/{deviceId}                   presence (runner)
//! ```
//!
//! WHY PURE BUILDERS AND A CHANNEL. Everything that decides a topic or a
//! payload is a plain function over model values ([`device_leaves`],
//! [`event_json`], [`parse_command`] …) so it is tested with no broker. The
//! [`BusHook`] itself only queues [`Publication`]s on an mpsc channel: a hook
//! runs on the controller's thread and must be quick, and rumqttc's `publish`
//! WAITS on a full queue — so the one thread that may block on the broker is
//! [`spawn_publisher`]'s, never the controller's.
//!
//! WHY THE OLD LEAVES STAY. The GUI panels (`gui/dante*.json`) and the
//! discovery engine's roster read the per-leaf tree today. The `snapshot` is
//! the whole truth for new readers; the leaves are kept, byte for byte where
//! the meaning did not change, so nothing downstream has to move at once.

mod channel_leaves;
mod command;
mod device_leaves;
mod events;
mod flow_leaves;
mod format;
mod hook;
mod meter_gate;
mod publication;
mod read_only;
#[cfg(test)]
mod test_support;
mod topics;

pub use channel_leaves::{channel_leaves, CHANNEL_KEYS};
pub use command::{parse_command, rejection_json, result_json};
pub use device_leaves::{control_leaves, device_leaves, manufacturer_of, model_of, sighting_of, CONTROL_KEYS, DEVICE_KEYS};
pub use events::{event_json, event_kind, meters_json};
pub use flow_leaves::{flow_leaves, flow_summary, FLOW_KEYS, FLOW_SUMMARY_KEY, SLOT_KEYS};
pub use format::latency_ms;
pub use hook::{routing_of, BusConfig, BusHook, MacResolver};
pub use meter_gate::MeterGate;
pub use publication::{spawn_publisher, Publication};
pub use read_only::{is_write, ReadOnly};
pub use topics::*;

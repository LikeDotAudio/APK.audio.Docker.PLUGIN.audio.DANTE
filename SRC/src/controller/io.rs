// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The controller's ONE seam onto the wire: [`DeviceIo`].
//!
//! WHY A SEAM. The controller's hard part is not bytes, it is bookkeeping —
//! which device is which, what changed, which hook hears what, what to re-read
//! after a command. That logic is tested here against a fake that answers in
//! plain values, in milliseconds, with no socket. The real implementation
//! (`wire::ProtocolIo`) is a thin adapter: build a `protocol::*` request, send
//! it through the `Transport`, parse the reply. Keeping the codec behind this
//! trait also means a protocol module can change shape without the state
//! machine noticing.
//!
//! Every method is blocking and is called on the device's own worker thread.

use crate::model::{Channel, ClockStatus, Command, DeviceSettings, Direction, Flow, Subscription};
use crate::protocol::Page;
use std::net::IpAddr;

/// Where a device is, as the controller last heard it. `name` is its current
/// Dante name (the key subscriptions are written against).
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub name: String,
    pub addr: IpAddr,
    /// The ARC port mDNS advertised; `None` means use the protocol default.
    pub arc_port: Option<u16>,
    /// mDNS `arc` TXT `arcp_vers` (e.g. `2.8.9`), when advertised — a hint
    /// to which flow command generation the device speaks.
    pub arc_version: Option<String>,
}

/// Why a read or a command did not work.
#[derive(Debug, Clone, PartialEq)]
pub enum IoError {
    /// Nothing answered (timeout, socket error). The rest of an interrogation
    /// is abandoned — waiting out six more timeouts on a dead box helps no one.
    Unreachable(String),
    /// The device answered and said no, or said something unparseable. Other
    /// reads may still work, so an interrogation carries on.
    Refused(String),
}

impl IoError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, IoError::Unreachable(_))
    }
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoError::Unreachable(why) | IoError::Refused(why) => f.write_str(why),
        }
    }
}

/// Identity as the device reports it over ARC. Mirrors `protocol::arc::DeviceInfo`
/// so the state machine does not depend on the codec's type.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Identity {
    pub model_id: Option<String>,
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub software_version: Option<String>,
    pub firmware_version: Option<String>,
    pub default_name: Option<String>,
}

/// One receive channel and the route it carries (already resolved to a
/// `Subscription` by the adapter, which knows the codec's self-subscription
/// conventions).
#[derive(Debug, Clone, PartialEq)]
pub struct RxReading {
    pub channel: Channel,
    pub subscription: Option<Subscription>,
}

/// Which parts of a device to (re-)read. Notifications, commands and the
/// refresh timer each name the parts they invalidated; the worker merges
/// queued requests so a burst of notifications costs one interrogation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Parts {
    pub count: bool,
    pub name: bool,
    pub identity: bool,
    pub settings: bool,
    pub tx: bool,
    pub rx: bool,
    pub flows: bool,
    pub clock: bool,
}

impl Parts {
    pub const ALL: Parts =
        Parts { count: true, name: true, identity: true, settings: true, tx: true, rx: true, flows: true, clock: true };
    pub const NONE: Parts =
        Parts { count: false, name: false, identity: false, settings: false, tx: false, rx: false, flows: false, clock: false };

    pub fn union(self, o: Parts) -> Parts {
        Parts {
            count: self.count || o.count,
            name: self.name || o.name,
            identity: self.identity || o.identity,
            settings: self.settings || o.settings,
            tx: self.tx || o.tx,
            rx: self.rx || o.rx,
            flows: self.flows || o.flows,
            clock: self.clock || o.clock,
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Parts::NONE
    }
}

/// A parsed heartbeat, reduced to what the controller keeps.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HeartbeatReading {
    pub mac: Option<[u8; 6]>,
    pub clock: Option<ClockStatus>,
    pub signal: Vec<(Direction, u16, bool)>,
}

/// A parsed conmon notification: who it is about, and what it made stale.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NotificationReading {
    pub mac: Option<[u8; 6]>,
    pub invalidates: Parts,
    /// A clock record carried in the notification itself.
    pub clock: Option<ClockStatus>,
}

/// Everything the controller asks of the wire. See the module doc.
pub trait DeviceIo: Send + Sync {
    /// `(tx, rx)` channel counts.
    fn channel_count(&self, t: &Target) -> Result<(u16, u16), IoError>;
    fn device_name(&self, t: &Target) -> Result<String, IoError>;
    fn device_info(&self, t: &Target) -> Result<Identity, IoError>;
    fn settings(&self, t: &Target) -> Result<DeviceSettings, IoError>;
    fn tx_channels(&self, t: &Target, page: u16) -> Result<Page<Channel>, IoError>;
    /// User labels for TX channels, `(number, name)`.
    fn tx_channel_names(&self, t: &Target, page: u16) -> Result<Page<(u16, String)>, IoError>;
    fn rx_channels(&self, t: &Target, page: u16) -> Result<Page<RxReading>, IoError>;
    /// TX flows from flow id `start` (1-based). Flows page by id, not by
    /// fixed windows: the next page starts after the highest id seen (see
    /// `worker::flow_pages`), as upstream reads them.
    fn tx_flows(&self, t: &Target, start: u16) -> Result<Page<Flow>, IoError>;
    /// RX flows from flow id `start` (1-based).
    fn rx_flows(&self, t: &Target, start: u16) -> Result<Page<Flow>, IoError>;
    /// The clock view. `Ok(None)` means "asked — the answer arrives as a
    /// notification" (conmon publishes rather than replies).
    fn clock(&self, t: &Target) -> Result<Option<ClockStatus>, IoError>;
    /// Put one command on the wire and wait for its acknowledgement.
    /// Never called with `Command::Refresh` — the controller handles that.
    fn execute(&self, t: &Target, command: &Command) -> Result<(), IoError>;
    /// True when `command` is fire-and-forget on the wire and its effect is
    /// confirmed by the device's next conmon publication (see `wire.rs`).
    fn confirmed_by_notification(&self, _command: &Command) -> bool {
        false
    }
    /// Ask the device to stream meter levels to us. Optional.
    fn start_metering(&self, _t: &Target) -> Result<(), IoError> {
        Ok(())
    }
    fn parse_heartbeat(&self, bytes: &[u8]) -> Result<HeartbeatReading, String>;
    fn parse_notification(&self, bytes: &[u8]) -> Result<NotificationReading, String>;
    fn parse_levels(&self, bytes: &[u8]) -> Result<Vec<(Direction, u16, f32)>, String>;
}

// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The real [`DeviceIo`]: `protocol::*` codecs over a [`Transport`].
//!
//! Owns: turning each controller question into a request, the port it goes
//! to (the mDNS-advertised ARC port wins over the default), retries with a
//! fresh transaction id, and mapping codec/transport failures onto
//! [`IoError`] — "nobody answered" (abandon the interrogation) vs "answered
//! no" (carry on). Also the passive listeners `start` spawns.
//!
//! TWO KINDS OF CONVERSATION. ARC (4440) and CMC answer requests with a reply
//! carrying our transaction id — `Transport::request`. Conmon settings (8700)
//! do NOT reply; the device PUBLISHES the resulting status on the 8702
//! multicast group (see `protocol::conmon`'s module doc). So identify, sample
//! rate, encoding, AES67, preferred leader and the clock query are
//! `Transport::send`, and their effect arrives through `feed_notification`.

use super::io::*;
use super::{ControllerConfig, ControllerHandle, Inner};
use crate::model::{Channel, ClockStatus, Command, DeviceSettings, Direction, Flow};
use crate::protocol::{
    CONTROLLER_METERING_PORT, DEVICE_ARC_PORT, DEVICE_HEARTBEAT_PORT, DEVICE_INFO_PORT,
    MULTICAST_GROUP_CONTROL_MONITORING, MULTICAST_GROUP_HEARTBEAT, Page, ProtocolError, Request,
    TransactionIds, arc, conmon, heartbeat, metering, subscription,
};
use crate::transport::{self, MulticastListener, Transport, TransportError};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub(super) struct ProtocolIo {
    transport: Arc<dyn Transport>,
    txn: TransactionIds,
    timeout: Duration,
    retries: u32,
    host_mac: Option<[u8; 6]>,
    /// Per device: which flow generation it speaks — see [`flows_adapter`].
    flow_memory: Mutex<HashMap<DeviceSpot, flows_adapter::Memory>>,
}

/// A device as the wire sees it: address + ARC port. Stable across renames,
/// which is why flow memory is keyed by it and not by name.
type DeviceSpot = (IpAddr, Option<u16>);

fn spot(t: &Target) -> DeviceSpot {
    (t.addr, t.arc_port)
}

fn refused(e: ProtocolError) -> IoError {
    IoError::Refused(e.to_string())
}

impl ProtocolIo {
    pub fn new(transport: Arc<dyn Transport>, config: &ControllerConfig) -> Self {
        Self {
            transport,
            txn: TransactionIds::new(),
            timeout: config.request_timeout,
            retries: config.retries,
            host_mac: config.host_mac,
            flow_memory: Mutex::new(HashMap::new()),
        }
    }

    fn memory(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceSpot, flows_adapter::Memory>> {
        self.flow_memory.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn port(t: &Target, req: &Request) -> u16 {
        if req.port == DEVICE_ARC_PORT { t.arc_port.unwrap_or(req.port) } else { req.port }
    }

    /// Request/reply with retries. `build` is called per attempt so each
    /// attempt carries a fresh transaction id (a late reply to attempt 1 can
    /// then never be mistaken for attempt 2's). Returns the request's opcode
    /// with the reply, for `arc::check`.
    fn call(
        &self,
        t: &Target,
        build: impl Fn(u16) -> Result<Request, ProtocolError>,
    ) -> Result<(u16, Vec<u8>), IoError> {
        let mut last = TransportError::Timeout;
        for _ in 0..=self.retries {
            let txn = self.txn.next();
            let req = build(txn).map_err(refused)?;
            match self.transport.request(t.addr, Self::port(t, &req), txn, &req.bytes, self.timeout) {
                Ok(reply) => return Ok((req.opcode, reply)),
                Err(TransportError::Timeout) => last = TransportError::Timeout,
                Err(e) => return Err(IoError::Unreachable(e.to_string())),
            }
        }
        Err(IoError::Unreachable(last.to_string()))
    }

    /// Fire and forget (conmon writes — see the module doc).
    fn post(&self, t: &Target, build: impl Fn(u16) -> Result<Request, ProtocolError>) -> Result<(), IoError> {
        let req = build(self.txn.next()).map_err(refused)?;
        self.transport.send(t.addr, Self::port(t, &req), &req.bytes).map_err(|e| IoError::Unreachable(e.to_string()))
    }

    fn read<T>(
        &self,
        t: &Target,
        build: impl Fn(u16) -> Request,
        parse: impl Fn(&[u8]) -> Result<T, ProtocolError>,
    ) -> Result<T, IoError> {
        let (_, reply) = self.call(t, |txn| Ok(build(txn)))?;
        parse(&reply).map_err(refused)
    }

    /// An ARC mutation: the reply must be the same opcode with a success code.
    fn arc_write(&self, t: &Target, build: impl Fn(u16) -> Result<Request, ProtocolError>) -> Result<(), IoError> {
        let (opcode, reply) = self.call(t, build)?;
        arc::check(&reply, opcode).map(|_| ()).map_err(refused)
    }

    fn host_mac(&self, t: &Target) -> Result<[u8; 6], IoError> {
        self.host_mac
            .or_else(|| transport::local_mac_for(t.addr))
            .ok_or_else(|| IoError::Refused("no local MAC for the interface that reaches this device".into()))
    }
}

impl DeviceIo for ProtocolIo {
    fn channel_count(&self, t: &Target) -> Result<(u16, u16), IoError> {
        let c = self.read(t, arc::request_channel_count, arc::parse_channel_count_detail)?;
        // The capability word is the device's own word on its flow commands.
        self.memory().entry(spot(t)).or_default().modern_capability = Some(c.modern_flow_authoring);
        Ok((c.tx, c.rx))
    }

    fn device_name(&self, t: &Target) -> Result<String, IoError> {
        self.read(t, arc::request_device_name, arc::parse_device_name)
    }

    fn device_info(&self, t: &Target) -> Result<Identity, IoError> {
        let i = self.read(t, arc::request_device_info, arc::parse_device_info)?;
        Ok(Identity {
            model_id: i.model_id,
            model: i.model,
            manufacturer: i.manufacturer,
            software_version: i.software_version,
            firmware_version: i.firmware_version,
            default_name: i.default_name,
        })
    }

    fn settings(&self, t: &Target) -> Result<DeviceSettings, IoError> {
        self.read(t, arc::request_device_settings, arc::parse_device_settings)
    }

    fn tx_channels(&self, t: &Target, page: u16) -> Result<Page<Channel>, IoError> {
        self.read(t, |txn| arc::request_tx_channels(txn, page), arc::parse_tx_channels)
    }

    fn tx_channel_names(&self, t: &Target, page: u16) -> Result<Page<(u16, String)>, IoError> {
        self.read(t, |txn| arc::request_tx_channel_names(txn, page), arc::parse_tx_channel_names)
    }

    fn rx_channels(&self, t: &Target, page: u16) -> Result<Page<RxReading>, IoError> {
        let p = self.read(
            t,
            |txn| subscription::request_rx_channels(txn, page),
            |b| subscription::parse_rx_channels(b, &t.name),
        )?;
        let items = p
            .items
            .iter()
            .map(|e| RxReading {
                channel: e.channel.clone(),
                subscription: subscription::subscriptions_of(&t.name, std::slice::from_ref(e)).pop(),
            })
            .collect();
        Ok(Page { items, more: p.more })
    }

    fn tx_flows(&self, t: &Target, start: u16) -> Result<Page<Flow>, IoError> {
        flows_adapter::tx(self, t, start)
    }

    fn rx_flows(&self, t: &Target, start: u16) -> Result<Page<Flow>, IoError> {
        flows_adapter::rx(self, t, start)
    }

    fn clock(&self, t: &Target) -> Result<Option<ClockStatus>, IoError> {
        // Conmon publishes the answer; a missing local MAC is not worth an
        // error on every refresh, so it simply is not asked.
        let Ok(mac) = self.host_mac(t) else { return Ok(None) };
        self.post(t, |txn| Ok(conmon::request_clock_status(txn, mac)))?;
        Ok(None)
    }

    fn execute(&self, t: &Target, command: &Command) -> Result<(), IoError> {
        match command {
            Command::Subscribe { rx_channel, tx_device, tx_channel, .. } => {
                // The wire's self-subscription shorthand is ".".
                let tx_device = if *tx_device == t.name { "." } else { tx_device.as_str() };
                let (_, reply) =
                    self.call(t, |txn| subscription::request_subscribe(txn, *rx_channel, tx_channel, tx_device))?;
                subscription::parse_ack(&reply).map_err(refused)
            }
            Command::Unsubscribe { rx_channel, .. } => {
                let (_, reply) = self.call(t, |txn| Ok(subscription::request_unsubscribe(txn, *rx_channel)))?;
                subscription::parse_ack(&reply).map_err(refused)
            }
            Command::SetDeviceName { name, .. } => self.arc_write(t, |txn| arc::request_set_device_name(txn, name)),
            Command::SetChannelName { direction, channel, name, .. } => {
                self.arc_write(t, |txn| arc::request_set_channel_name(txn, *direction, *channel, name.as_deref()))
            }
            Command::SetLatency { latency_us, .. } => {
                self.arc_write(t, |txn| Ok(arc::request_set_latency(txn, *latency_us)))
            }
            Command::SetSampleRate { sample_rate, .. } => {
                let mac = self.host_mac(t)?;
                self.post(t, |txn| conmon::request_set_sample_rate(txn, mac, *sample_rate))
            }
            Command::SetEncoding { encoding, .. } => {
                let mac = self.host_mac(t)?;
                self.post(t, |txn| conmon::request_set_encoding(txn, mac, *encoding))
            }
            Command::SetAes67 { enabled, .. } => {
                let mac = self.host_mac(t)?;
                self.post(t, |txn| Ok(conmon::request_set_aes67(txn, mac, *enabled)))
            }
            Command::SetPreferredLeader { enabled, .. } => {
                let mac = self.host_mac(t)?;
                self.post(t, |txn| Ok(conmon::request_set_preferred_leader(txn, mac, *enabled)))
            }
            Command::Identify { .. } => {
                let mac = self.host_mac(t).unwrap_or([0; 6]); // identify is sent with a zero sender anyway
                self.post(t, |txn| Ok(conmon::request_identify(txn, mac)))
            }
            Command::Refresh { .. } => Ok(()),
        }
    }

    fn confirmed_by_notification(&self, command: &Command) -> bool {
        matches!(
            command,
            Command::SetSampleRate { .. }
                | Command::SetEncoding { .. }
                | Command::SetAes67 { .. }
                | Command::SetPreferredLeader { .. }
                | Command::Identify { .. }
        )
    }

    fn start_metering(&self, t: &Target) -> Result<(), IoError> {
        let mac = self.host_mac(t)?;
        let IpAddr::V4(_) = t.addr else {
            return Err(IoError::Refused("metering needs an IPv4 path".into()));
        };
        let ip = transport::local_ipv4_for(t.addr).unwrap_or(Ipv4Addr::UNSPECIFIED);
        self.post(t, |txn| metering::request_metering_start(txn, mac, ip, CONTROLLER_METERING_PORT, &t.name))
    }

    fn parse_heartbeat(&self, bytes: &[u8]) -> Result<HeartbeatReading, String> {
        let hb = heartbeat::parse_heartbeat(bytes).map_err(|e| e.to_string())?;
        Ok(HeartbeatReading { mac: hb.mac, clock: hb.clock, signal: hb.signal })
    }

    fn parse_notification(&self, bytes: &[u8]) -> Result<NotificationReading, String> {
        let n = conmon::parse_notification(bytes).map_err(|e| e.to_string())?;
        let i = n.invalidates();
        let invalidates = Parts {
            count: i.tx || i.rx,
            name: i.name,
            identity: i.name,
            settings: i.settings,
            tx: i.tx,
            rx: i.rx,
            flows: i.flows,
            // The clock record itself is applied from `clock`; asking again
            // would only echo it.
            clock: i.clock && n.clock().is_none(),
        };
        Ok(NotificationReading { mac: n.device_mac(), invalidates, clock: n.clock() })
    }

    fn parse_levels(&self, bytes: &[u8]) -> Result<Vec<(Direction, u16, f32)>, String> {
        let l = metering::parse_levels(bytes).map_err(|e| e.to_string())?;
        Ok(l.tx
            .into_iter()
            .map(|(ch, db)| (Direction::Tx, ch, db))
            .chain(l.rx.into_iter().map(|(ch, db)| (Direction::Rx, ch, db)))
            .collect())
    }
}

mod flows_adapter {
    //! Flows, in whichever generation the device speaks.
    //!
    //! WHICH GENERATION. Legacy devices answer 0x2729 · 0x2200/0x3200; modern
    //! firmware (ARC 0x2809/0x280F) answers 0x2600/0x3600 and may refuse the
    //! legacy form. The first choice comes from what the device already said
    //! — `arcp_vers` in its mDNS TXT, the capability bit in its channel-count
    //! reply ([`FlowGeneration::preferred`]). If that is REFUSED (an error
    //! code, a reply of the other shape, bytes that do not parse) the other
    //! generations are tried in turn, and the one that answered is remembered
    //! per device so later reads (and later pages) go straight to it.
    //!
    //! A timeout on the FIRST attempt means the device is gone — reported as
    //! such, so the interrogation stops. A timeout on a FALLBACK means only
    //! "does not speak that one" (some firmware ignores unknown commands
    //! instead of refusing them): the device already answered the first try.
    //! When every generation fails the device is marked exhausted and asked
    //! only its preferred generation from then on, so a flowless box costs one
    //! round trip per refresh, not three.
    use super::*;
    use crate::protocol::flows::{self, FlowGeneration};

    #[derive(Debug, Clone, Default)]
    pub struct Memory {
        /// From the channel-count reply (`None` until it was read).
        pub modern_capability: Option<bool>,
        /// The generation that last answered, per direction.
        pub tx: Option<FlowGeneration>,
        pub rx: Option<FlowGeneration>,
        /// Every generation refused, per direction.
        pub tx_exhausted: bool,
        pub rx_exhausted: bool,
    }

    /// The generation that answered `t` last in `dir`.
    #[cfg(test)]
    pub fn learned(io: &ProtocolIo, t: &Target, dir: Direction) -> Option<FlowGeneration> {
        let m = io.memory();
        let m = m.get(&spot(t))?;
        match dir {
            Direction::Tx => m.tx,
            Direction::Rx => m.rx,
        }
    }

    fn order(io: &ProtocolIo, t: &Target, dir: Direction, start: u16) -> Vec<FlowGeneration> {
        let m = io.memory().get(&spot(t)).cloned().unwrap_or_default();
        let (learned, exhausted) = match dir {
            Direction::Tx => (m.tx, m.tx_exhausted),
            Direction::Rx => (m.rx, m.rx_exhausted),
        };
        let first = learned.unwrap_or_else(|| FlowGeneration::preferred(t.arc_version.as_deref(), m.modern_capability));
        // Later pages continue in the generation page 1 answered in.
        if start > 1 || exhausted { vec![first] } else { first.with_fallbacks() }
    }

    fn remember(io: &ProtocolIo, t: &Target, dir: Direction, answered: Option<FlowGeneration>) {
        let mut mem = io.memory();
        let m = mem.entry(spot(t)).or_default();
        let (slot, exhausted) = match dir {
            Direction::Tx => (&mut m.tx, &mut m.tx_exhausted),
            Direction::Rx => (&mut m.rx, &mut m.rx_exhausted),
        };
        match answered {
            Some(g) => {
                *slot = Some(g);
                *exhausted = false;
            }
            None => *exhausted = true,
        }
    }

    /// One flow read with generation choice + fallback. `ask` builds the
    /// request for a generation (`Ok(None)` = that generation has nothing
    /// more to ask, an empty page).
    fn read(
        io: &ProtocolIo,
        t: &Target,
        dir: Direction,
        start: u16,
        ask: impl Fn(FlowGeneration, u16) -> Result<Option<Request>, ProtocolError>,
        parse: impl Fn(&[u8]) -> Result<Page<Flow>, ProtocolError>,
    ) -> Result<Page<Flow>, IoError> {
        let mut first_error: Option<IoError> = None;
        for g in order(io, t, dir, start) {
            // Building is pure (no I/O): probe whether `g` has anything to ask.
            if ask(g, 0).map_err(refused)?.is_none() {
                return Ok(Page { items: Vec::new(), more: false });
            }
            let result = io.call(t, |txn| ask(g, txn)?.ok_or(ProtocolError::BadLength)).and_then(|(_, reply)| {
                parse(&reply).map_err(refused)
            });
            match result {
                Ok(page) => {
                    remember(io, t, dir, Some(g));
                    return Ok(page);
                }
                Err(e) if first_error.is_none() && e.is_unreachable() => return Err(e),
                Err(e) => {
                    let e = if e.is_unreachable() { IoError::Refused(format!("{g:?}: no answer")) } else { e };
                    first_error.get_or_insert(e);
                }
            }
        }
        if start <= 1 {
            remember(io, t, dir, None);
        }
        Err(first_error.unwrap_or_else(|| IoError::Refused("no flow generation answered".into())))
    }

    pub fn tx(io: &ProtocolIo, t: &Target, start: u16) -> Result<Page<Flow>, IoError> {
        read(io, t, Direction::Tx, start, |g, txn| flows::request_tx_flows_in(g, txn, start), flows::parse_tx_flows)
    }

    pub fn rx(io: &ProtocolIo, t: &Target, start: u16) -> Result<Page<Flow>, IoError> {
        read(io, t, Direction::Rx, start, |g, txn| flows::request_rx_flows_in(g, txn, start).map(Some), flows::parse_rx_flows)
    }
}

/// Start the passive listeners `config` asks for, feeding `handle`. Each
/// holds only a weak reference, so listeners never keep a dropped controller
/// alive, and each is stopped by `shutdown`. Failing to bind is reported and
/// survived — the controller still works by polling.
pub(super) fn spawn_listeners(handle: &ControllerHandle) {
    let config = handle.config().clone();
    let weak: Weak<Inner> = Arc::downgrade(&handle.inner);
    let multicast = |what: &str, group: [u8; 4], port: u16, feed: fn(&Inner, IpAddr, &[u8])| {
        let w = weak.clone();
        match MulticastListener::spawn(group, port, None, move |from, bytes| {
            if let Some(inner) = w.upgrade() {
                feed(&inner, from, bytes);
            }
        }) {
            Ok(l) => handle.on_shutdown(move || l.stop()),
            Err(e) => apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] {what} listener on {port} failed: {e}"),
        }
    };
    if config.heartbeat {
        multicast("heartbeat", MULTICAST_GROUP_HEARTBEAT, DEVICE_HEARTBEAT_PORT, Inner::feed_heartbeat);
    }
    if config.notifications {
        multicast("notification", MULTICAST_GROUP_CONTROL_MONITORING, DEVICE_INFO_PORT, Inner::feed_notification);
    }
    if config.metering {
        // Levels arrive UNICAST on 8751 once `start_metering` asked for them.
        match UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, CONTROLLER_METERING_PORT))) {
            Ok(socket) => {
                let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
                let stop = Arc::new(AtomicBool::new(false));
                let flag = stop.clone();
                let w = weak.clone();
                let _ = std::thread::Builder::new().name("dante-metering".into()).spawn(move || {
                    let mut buf = vec![0u8; 2048];
                    while !flag.load(Ordering::Relaxed) {
                        if let Ok((n, from)) = socket.recv_from(&mut buf) {
                            // TRAFFIC (ROAD-3478): one metering datagram from a device.
                            apk_plugin_runner::loopback::packet_received();
                            let Some(inner) = w.upgrade() else { break };
                            inner.feed_metering(from.ip(), &buf[..n]);
                        }
                    }
                });
                handle.on_shutdown(move || stop.store(true, Ordering::Relaxed));
            }
            Err(e) => apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] metering socket on {CONTROLLER_METERING_PORT} failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    //! The adapter over a scripted `MockTransport` on 127.0.0.1 — replies
    //! built with the codec's own encoders. Nothing leaves the host.
    use super::*;
    use crate::protocol::{PROTOCOL_ARC, RESULT_ERROR, RESULT_SUCCESS};
    use crate::transport::MockTransport;

    fn txn_of(req: &[u8]) -> u16 {
        u16::from_be_bytes([req[4], req[5]])
    }

    fn target(port: Option<u16>) -> Target {
        Target { name: "Desk".into(), addr: "127.0.0.1".parse().unwrap(), arc_port: port, arc_version: None }
    }

    fn io(mock: &Arc<MockTransport>) -> ProtocolIo {
        let config = ControllerConfig {
            request_timeout: Duration::from_millis(20),
            retries: 1,
            host_mac: Some([2, 0, 0, 0, 0, 1]),
            ..ControllerConfig::default()
        };
        ProtocolIo::new(mock.clone(), &config)
    }

    #[test]
    fn reads_go_to_the_advertised_arc_port_and_parse() {
        let mock = Arc::new(MockTransport::new());
        let op = arc::request_channel_count(1).opcode;
        mock.on(14440, op, move |req| {
            Some(arc::encode_reply(PROTOCOL_ARC, txn_of(req), op, RESULT_SUCCESS, &arc::encode_channel_count_body(2, 4)))
        });
        let io = io(&mock);
        assert_eq!(io.channel_count(&target(Some(14440))).unwrap(), (2, 4));
        // Nobody on the default port: unreachable after 1 + retries attempts.
        let err = io.channel_count(&target(None)).unwrap_err();
        assert!(err.is_unreachable(), "{err:?}");
        assert_eq!(mock.sent().iter().filter(|(_, p, _)| *p == DEVICE_ARC_PORT).count(), 2);
    }

    #[test]
    fn a_self_subscription_is_written_as_dot_and_a_nak_is_refused() {
        let mock = Arc::new(MockTransport::new());
        let req = subscription::request_subscribe(1, 3, "Ch1", ".").unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        mock.on(req.port, req.opcode, move |r| {
            s.lock().unwrap().extend(subscription::parse_subscribe_request(r).unwrap_or_default());
            subscription::encode_ack(r, RESULT_SUCCESS)
        });
        let io = io(&mock);
        let cmd = Command::Subscribe { rx_device: "Desk".into(), rx_channel: 3, tx_device: "Desk".into(), tx_channel: "Ch1".into() };
        io.execute(&target(None), &cmd).unwrap();
        assert_eq!(seen.lock().unwrap()[0], (3, "Ch1".to_string(), ".".to_string()));
        mock.on(req.port, req.opcode, |r| subscription::encode_ack(r, RESULT_ERROR));
        assert!(matches!(io.execute(&target(None), &cmd), Err(IoError::Refused(_))));
    }

    // ── Flows: generation choice, fallback, paging ─────────────────────────

    use crate::protocol::flows::{self, FlowGeneration};
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2809, RESULT_FRONTEND_UNAVAILABLE, RESULT_MORE_PAGES};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Captured 0x2809 · 0x2600 reply: unicast flow 1, channels 1,2 → lx-dante.
    const TX_2809: &str = "2809008329422600000100000000000002010020000031000000bb80000000181427000100000003000100000000001100000000001600180000000000000000000000000000000008130000007800810001000000000000040b0101007000000507000200010002000002000010000008023805c0a8016c6c782d64616e7465003300";
    /// Captured 0x2809 · 0x3600 reply: unicast RX flow 1 at 192.168.1.61:0x3801.
    const RX_2809: &str = "2809007401c93600000100000000000002010020000231000000bb8000000018142200010000000300010000000000010000000000160018000f42400000000000000000000000000a0e000000000000000000000001006c00000000040001010064000008023801c0a8013d0001000200000100";

    /// A capture re-stamped for the request it answers: its transaction id,
    /// optionally a flow id and a result code.
    fn stamp(capture: &str, req: &[u8], flow_id: Option<u16>, result: u16) -> Vec<u8> {
        let mut b = hex(capture);
        b[4..6].copy_from_slice(&txn_of(req).to_be_bytes());
        b[8..10].copy_from_slice(&result.to_be_bytes());
        if let Some(id) = flow_id {
            b[34..36].copy_from_slice(&id.to_be_bytes());
        }
        b
    }

    fn opcodes_sent(mock: &MockTransport) -> Vec<u16> {
        mock.sent().iter().map(|(_, _, b)| u16::from_be_bytes([b[6], b[7]])).collect()
    }

    fn refuse(pid: u16, opcode: u16) -> impl Fn(&[u8]) -> Option<Vec<u8>> {
        move |req| Some(arc::encode_reply(pid, txn_of(req), opcode, RESULT_FRONTEND_UNAVAILABLE, &[]))
    }

    #[test]
    fn the_capability_bit_sends_modern_flow_queries_first() {
        let mock = Arc::new(MockTransport::new());
        let count = arc::request_channel_count(1).opcode;
        mock.on(DEVICE_ARC_PORT, count, move |req| {
            let mut body = arc::encode_channel_count_body(2, 2);
            body[0..2].copy_from_slice(&0x1030u16.to_be_bytes());
            Some(arc::encode_reply(PROTOCOL_ARC, txn_of(req), count, RESULT_SUCCESS, &body))
        });
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_TX_FLOWS_2809, |req| Some(stamp(TX_2809, req, None, RESULT_SUCCESS)));
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_RX_FLOW_STATUS_2809, |req| Some(stamp(RX_2809, req, None, RESULT_SUCCESS)));
        let io = io(&mock);
        let t = target(None);
        io.channel_count(&t).unwrap();
        let tx = io.tx_flows(&t, 1).unwrap();
        assert_eq!(tx.items[0].channels, vec![1, 2]);
        assert_eq!(tx.items[0].peer.as_deref(), Some("lx-dante"));
        let rx = io.rx_flows(&t, 1).unwrap();
        assert_eq!(rx.items[0].port, Some(0x3801));
        // Straight to the modern opcodes — no legacy query was ever sent.
        assert_eq!(opcodes_sent(&mock)[1..], [flows::OPCODE_TX_FLOWS_2809, flows::OPCODE_RX_FLOW_STATUS_2809]);
        assert_eq!(flows_adapter::learned(&io, &t, Direction::Tx), Some(FlowGeneration::Modern(PROTOCOL_ARC_2809)));
        // A modern TX has only a first page: page 2 is empty, not asked.
        assert!(io.tx_flows(&t, 2).unwrap().items.is_empty());
        assert_eq!(mock.sent().len(), 3);
    }

    #[test]
    fn a_refused_legacy_query_falls_back_to_modern_and_is_remembered() {
        let mock = Arc::new(MockTransport::new());
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_TX_FLOWS, refuse(PROTOCOL_ARC_2729, flows::OPCODE_TX_FLOWS));
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_TX_FLOWS_2809, |req| Some(stamp(TX_2809, req, None, RESULT_SUCCESS)));
        let io = io(&mock);
        let t = target(None); // no arcp_vers, capability never read: legacy first
        assert_eq!(io.tx_flows(&t, 1).unwrap().items.len(), 1);
        assert_eq!(opcodes_sent(&mock), [flows::OPCODE_TX_FLOWS, flows::OPCODE_TX_FLOWS_2809]);
        mock.clear_sent();
        assert_eq!(io.tx_flows(&t, 1).unwrap().items.len(), 1);
        assert_eq!(opcodes_sent(&mock), [flows::OPCODE_TX_FLOWS_2809], "the answer was remembered");
    }

    #[test]
    fn a_modern_hint_falls_back_to_legacy_and_nothing_answering_is_refused() {
        let mock = Arc::new(MockTransport::new());
        let legacy_flow = Flow {
            id: 3,
            direction: Direction::Rx,
            multicast: false,
            address: Some("10.0.0.9".parse().unwrap()),
            port: Some(0x3803),
            channels: vec![5, 6],
            sample_rate: Some(48_000),
            encoding: Some(24),
            latency_us: Some(1000),
            peer: None,
        };
        let f = legacy_flow.clone();
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_RX_FLOW_STATUS_2809, refuse(PROTOCOL_ARC_2809, flows::OPCODE_RX_FLOW_STATUS_2809));
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_RX_FLOWS, move |req| {
            Some(flows::encode_rx_flows_reply(txn_of(req), std::slice::from_ref(&f), false))
        });
        let io = io(&mock);
        let t = Target { arc_version: Some("2.8.9".into()), ..target(None) };
        assert_eq!(io.rx_flows(&t, 1).unwrap().items, vec![legacy_flow]);
        assert_eq!(opcodes_sent(&mock), [flows::OPCODE_RX_FLOW_STATUS_2809, flows::OPCODE_RX_FLOWS]);
        assert_eq!(flows_adapter::learned(&io, &t, Direction::Rx), Some(FlowGeneration::Legacy));

        // TX: modern refused, legacy and 0x280F silent. The device DID answer
        // (a refusal), so the silence is "not spoken here", not "gone".
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_TX_FLOWS_2809, refuse(PROTOCOL_ARC_2809, flows::OPCODE_TX_FLOWS_2809));
        let err = io.tx_flows(&t, 1).unwrap_err();
        assert!(!err.is_unreachable(), "{err:?}");
        // Exhausted: next time only the preferred generation is asked.
        mock.clear_sent();
        assert!(io.tx_flows(&t, 1).is_err());
        assert_eq!(opcodes_sent(&mock), [flows::OPCODE_TX_FLOWS_2809]);
        // A silent FIRST attempt is a dead device (nothing answers port 1).
        let dead = target(Some(1));
        assert!(io.rx_flows(&dead, 1).unwrap_err().is_unreachable());
    }

    #[test]
    fn modern_rx_flows_page_by_the_highest_id_seen() {
        let mock = Arc::new(MockTransport::new());
        mock.on(DEVICE_ARC_PORT, flows::OPCODE_RX_FLOW_STATUS_2809, |req| {
            let start = u16::from_be_bytes([req[18], req[19]]);
            Some(match start {
                1 => stamp(RX_2809, req, Some(1), RESULT_MORE_PAGES),
                _ => stamp(RX_2809, req, Some(2), RESULT_SUCCESS),
            })
        });
        let io = io(&mock);
        let t = Target { arc_version: Some("2.8.9".into()), ..target(None) };
        let all = crate::controller::worker::flow_pages(|start| io.rx_flows(&t, start)).unwrap();
        assert_eq!(all.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1, 2]);
        let starts: Vec<u16> = mock.sent().iter().map(|(_, _, b)| u16::from_be_bytes([b[18], b[19]])).collect();
        assert_eq!(starts, [1, 2]);
    }

    #[test]
    fn conmon_writes_are_sent_not_awaited() {
        let mock = Arc::new(MockTransport::new());
        let io = io(&mock);
        io.execute(&target(None), &Command::Identify { device: "Desk".into() }).unwrap();
        assert_eq!(mock.sent().len(), 1);
        assert!(io.confirmed_by_notification(&Command::Identify { device: "Desk".into() }));
        assert!(!io.confirmed_by_notification(&Command::Unsubscribe { rx_device: "Desk".into(), rx_channel: 1 }));
    }
}

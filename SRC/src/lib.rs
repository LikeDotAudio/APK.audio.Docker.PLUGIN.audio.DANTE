// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `apkaudio-dante` — a Dante controller: discovery, interrogation, routing,
//! settings, clock and metering, with hooks and handles.
//!
//! ```text
//!   mDNS ──► browser ──► Advertisement ──┬─► BusHook::observe (channel TXT leaves)
//!                                        └─► ControllerHandle::feed
//!   224.0.0.233:8708 heartbeat ──────────────► feed_heartbeat
//!   224.0.0.231:8702 conmon notifications ───► feed_notification
//!                     ControllerHandle ──(UdpTransport: ARC 4440, CMC 8800…)──► devices
//!                          │ hooks::Event
//!                          ├─► ReadOnly  (veto, when control_enabled = false)
//!                          └─► BusHook ──► publisher thread ──► MQTT
//!   MQTT …/dante/Command, …/dante/outgoing/command ──► execute ──► …/Command/result
//! ```
//!
//! Each box is its own module and its own owner: `browser` (mDNS), `protocol`
//! (sans-IO codec), `transport` (the only sockets), `controller` (state and the
//! handles), `hooks` (the seam), `bus` (MQTT). This file only wires them —
//! [`run_controller_agent`] is the container's entry point.
//!
//! # Native Dante — mDNS, then ARC
//!
//! Dante announces itself over mDNS with Audinate's proprietary service tags
//! (`_netaudio-arc/-cmc/-dbc/-chan._udp`). That is enough to FIND a device;
//! everything else — names, channel lists, subscriptions, settings — is asked
//! for over ARC (UDP 4440), and changed the same way. An earlier version of
//! this crate stopped at mDNS and said so; the controller is what replaced it.
//!
//! # AES67 mode — SAP, and why it is NOT handled here
//!
//! Tick "Enable AES67" in Dante Controller and the device additionally pushes
//! SDP payloads to the SAP multicast group `239.255.255.255:9875`.
//!
//! That half lives in **`apkaudio-sap`**, not here, for two reasons:
//!
//! 1. **SAP is vendor-neutral.** Anything announcing AES67 over SAP lands on
//!    that group — RAVENNA gear, RAV2SAP translators, Dante in AES67 mode. A
//!    listener that filed all of it under "Dante" would be mislabelling most of
//!    it. What SAP tells you is *how it was announced*, never who made it.
//! 2. **One socket, one owner.** Two agents cannot both bind UDP 9875; the
//!    second silently gets nothing. This agent originally shipped its own
//!    listener and collided with `apkaudio-sap` — the Dante stream tab stayed
//!    empty while SAP quietly worked. Duplicated listeners fail this way.
//!
//! The heartbeat and conmon groups are different: [`transport::MulticastListener`]
//! binds them with SO_REUSEADDR/REUSEPORT, and on multicast every such socket
//! gets its own copy, so the discovery engine's sniffers and this agent coexist.

pub mod sap;

// ── The controller (see README: "Controller") ─────────────────────────────
pub mod browser;
pub mod bus;
pub mod controller;
pub mod flowview;
pub mod hooks;
pub mod model;
pub mod protocol;
pub mod sim;
pub mod transport;

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

/// This crate's `config.ini`, baked in — the image holds binaries, not source
/// trees. `APK_PLUGIN_CONFIG` overrides it with a file, exactly as the runner
/// does for the copy it publishes, so the two never disagree.
const CONFIG_INI: &str = include_str!("../config.ini");

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `[dante]` keys this agent reads. Every key in `config.ini` that is not
/// the runner's (`presence_*`) is read HERE and nowhere else — the workspace
/// rule is "declare a key only where a named function loads it", and this is
/// the named function.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// `control_enabled` — false makes the controller a watcher: the
    /// [`bus::ReadOnly`] veto refuses every write, and metering (which asks a
    /// device to start sending) is forced off.
    pub control_enabled: bool,
    /// `metering` — ask devices for level meters (a control request).
    pub metering: bool,
    /// `meter_interval_ms` — at most one `meters` publish per device per this.
    pub meter_interval: Duration,
    /// `heartbeat` — join 224.0.0.233:8708 (passive).
    pub heartbeat: bool,
    /// `notifications` — join 224.0.0.231:8702 (passive).
    pub notifications: bool,
    /// `refresh_interval_s` — re-interrogate every device this often; `None`
    /// keeps the controller's default.
    pub refresh_interval: Option<Duration>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            control_enabled: false,
            metering: false,
            meter_interval: Duration::from_millis(1000),
            heartbeat: true,
            notifications: true,
            refresh_interval: None,
        }
    }
}

fn truthy(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

impl Settings {
    /// Parse the `[dante]` section. A key that is absent or unreadable keeps
    /// its default — and the default for `control_enabled` is the safe one, so
    /// a typo can only ever make this agent do LESS.
    pub fn from_ini(text: &str) -> Self {
        let config = apk_plugin_runner::ini_to_json(text);
        let section = config
            .as_object()
            .and_then(|s| s.iter().find(|(name, _)| name.eq_ignore_ascii_case(bus::MODULE)))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let get = |k: &str| section.get(k).and_then(|v| v.as_str()).map(str::to_string);
        let flag = |k: &str, d: bool| get(k).and_then(|v| truthy(&v)).unwrap_or(d);
        let d = Settings::default();
        Settings {
            control_enabled: flag("control_enabled", d.control_enabled),
            metering: flag("metering", d.metering),
            meter_interval: get("meter_interval_ms")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_millis)
                .unwrap_or(d.meter_interval),
            heartbeat: flag("heartbeat", d.heartbeat),
            notifications: flag("notifications", d.notifications),
            refresh_interval: get("refresh_interval_s")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|s| *s > 0)
                .map(Duration::from_secs),
        }
    }

    /// The compiled-in config, or the file `APK_PLUGIN_CONFIG` names.
    pub fn load() -> Self {
        let text = std::env::var("APK_PLUGIN_CONFIG")
            .ok()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_else(|| CONFIG_INI.to_string());
        Self::from_ini(&text)
    }

    /// Metering asks a device to start sending, so it is a write: off when
    /// read-only whatever `metering` says.
    pub fn metering_effective(&self) -> bool {
        self.metering && self.control_enabled
    }
}

/// The hook chain, in veto order: `ReadOnly` first when the controller only
/// watches, then the bus. Split out so a test can prove the order.
pub fn build_hooks(settings: &Settings, bus: Arc<bus::BusHook>) -> hooks::Hooks {
    let hooks = hooks::Hooks::new();
    if !settings.control_enabled {
        hooks.add(Arc::new(bus::ReadOnly));
    }
    hooks.add(bus);
    hooks
}

/// Decode one command payload, run it, and say what happened.
///
/// Blocking — it runs on the intake's own worker thread, never on the MQTT
/// drain (which must keep pumping for the command's replies to be published).
pub fn handle_command(controller: &controller::ControllerHandle, payload: &[u8]) -> bus::Publication {
    let body = match bus::parse_command(payload) {
        Ok((command, id)) => {
            println!("   🎛️  [DANTE] command {} → {}", serde_json::to_string(&command).unwrap_or_default(), command.target());
            let outcome = controller.execute(command);
            if !outcome.ok {
                println!("   ⛔ [DANTE] refused/failed: {}", outcome.detail);
            }
            bus::result_json(&outcome, id.as_ref())
        }
        Err(why) => {
            let id = serde_json::from_slice::<serde_json::Value>(payload).ok().and_then(|v| v.get("id").cloned());
            bus::rejection_json(&why, id.as_ref())
        }
    };
    bus::Publication::ephemeral(bus::command_result_topic(), body.to_string())
}

/// The container's agent: browse, control, publish. Blocking; returns only on
/// a failure the runner should restart us for.
pub fn run_controller_agent(mqtt_host: &str, mqtt_port: u16) {
    let settings = Settings::load();
    println!(
        "🚀 [DANTE] controller — control {}, metering {}, heartbeat {}, notifications {}",
        if settings.control_enabled { "ENABLED" } else { "read-only" },
        settings.metering_effective(),
        settings.heartbeat,
        settings.notifications
    );

    // ── Broker ────────────────────────────────────────────────────────────
    // One session, the runner's (`apk_plugin_runner::session`): a client id
    // unique per node AND process (two sessions under one id kick each other
    // off, silently, for ever), APK_MQTT_USERNAME/PASSWORD, keep-alive 30 s,
    // and `paced` turning every connection error into a broker_backoff wait.
    let (mqtt_client, mut connection) =
        apk_plugin_runner::session::Session::new("dante", "controller").to(mqtt_host, mqtt_port).capacity(256).connect();
    let out = bus::spawn_publisher(mqtt_client.clone());

    // Command intake: the drain thread only forwards payloads; a worker runs
    // them, because `execute` blocks on the device and the drain must not.
    let (cmd_tx, cmd_rx) = mpsc::channel::<Vec<u8>>();
    {
        let client = mqtt_client.clone();
        let doors: Vec<String> = std::iter::once(bus::command_topic()).chain(bus::house_command_topic()).collect();
        std::thread::Builder::new()
            .name("dante:mqtt".into())
            .spawn(move || {
                let mut warned_old_door = false;
                for event in apk_plugin_runner::session::paced("dante:controller", &mut connection) {
                    match event {
                        rumqttc::Event::Incoming(rumqttc::Packet::ConnAck(_)) => {
                            for door in &doors {
                                let _ = client.try_subscribe(door.clone(), rumqttc::QoS::AtLeastOnce);
                            }
                        }
                        rumqttc::Event::Incoming(rumqttc::Packet::Publish(p)) => {
                            // A RETAINED command is refused: it would re-fire on
                            // every reconnect — the baremetal_io one-shot rule.
                            if bus::is_command_topic(&p.topic) && !p.retain {
                                if bus::is_deprecated_command_topic(&p.topic) && !warned_old_door {
                                    warned_old_door = true;
                                    apk_plugin_runner::elog!(
                                        warn,
                                        "⚠️  [DANTE] a command came in on the DEPRECATED door {} — publish to {} instead; the old door goes at 0.2.0",
                                        p.topic,
                                        bus::house_command_topic().unwrap_or_default()
                                    );
                                }
                                let _ = cmd_tx.send(p.payload.to_vec());
                            }
                        }
                        _ => {}
                    }
                }
            })
            .ok();
    }

    // ── Hooks and the controller ──────────────────────────────────────────
    let vendors = Arc::new(apkaudio_maclookup::MacVendors::start());
    let resolve: bus::MacResolver = {
        let vendors = vendors.clone();
        Box::new(move |addrs: &[String]| {
            let it = || addrs.iter().map(String::as_str);
            (vendors.mac_of_any(it()).map(|m| m.to_string()), vendors.vendor_of_any(it()))
        })
    };
    let bus_hook = Arc::new(bus::BusHook::new(
        out.clone(),
        bus::BusConfig { meter_interval: settings.meter_interval, presence: true },
        resolve,
    ));
    let hooks = build_hooks(&settings, bus_hook.clone());

    // The controller retries timeouts itself (`ControllerConfig.retries`), so
    // the transport must not also retry — the two would multiply.
    let transport: Arc<dyn transport::Transport> = match transport::UdpTransport::new() {
        Ok(t) => Arc::new(t.with_retries(0)),
        Err(e) => {
            apk_plugin_runner::elog!(error, "❌ [DANTE] could not open the control socket: {e}");
            apk_plugin_runner::loopback::fatal(format!("could not open the control socket: {e}"));
            return;
        }
    };
    let mut config = controller::ControllerConfig {
        heartbeat: settings.heartbeat,
        notifications: settings.notifications,
        metering: settings.metering_effective(),
        ..controller::ControllerConfig::default()
    };
    if let Some(every) = settings.refresh_interval {
        config.refresh_interval = every;
    }
    let ctl = controller::ControllerHandle::start(config, transport, hooks);

    // ── Commands ──────────────────────────────────────────────────────────
    {
        let ctl = ctl.clone();
        let out = out.clone();
        std::thread::Builder::new()
            .name("dante:commands".into())
            .spawn(move || {
                for payload in cmd_rx {
                    let _ = out.send(handle_command(&ctl, &payload));
                }
            })
            .ok();
    }

    // ── Passive multicast ─────────────────────────────────────────────────
    // Handles are held for the life of the agent: dropping one leaves the group.
    let mut listeners = Vec::new();
    if settings.heartbeat {
        let ctl = ctl.clone();
        match transport::MulticastListener::spawn(
            protocol::MULTICAST_GROUP_HEARTBEAT,
            protocol::DEVICE_HEARTBEAT_PORT,
            None,
            move |from, bytes| ctl.feed_heartbeat(from, bytes),
        ) {
            Ok(h) => listeners.push(h),
            Err(e) => apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] heartbeat 224.0.0.233:8708 not joined: {e}"),
        }
    }
    if settings.notifications {
        let ctl = ctl.clone();
        match transport::MulticastListener::spawn(
            protocol::MULTICAST_GROUP_CONTROL_MONITORING,
            protocol::DEVICE_INFO_PORT,
            None,
            move |from, bytes| ctl.feed_notification(from, bytes),
        ) {
            Ok(h) => listeners.push(h),
            Err(e) => apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] conmon 224.0.0.231:8702 not joined: {e}"),
        }
    }

    // Metering replies come back UNICAST to the controller's metering port —
    // only when this agent asked for them, i.e. only when writes are allowed.
    if settings.metering_effective() {
        spawn_metering_listener(ctl.clone());
    }

    // ── mDNS ──────────────────────────────────────────────────────────────
    let (ad_tx, ad_rx) = mpsc::channel::<model::Advertisement>();
    let browser = match browser::Browser::start(ad_tx) {
        Ok(b) => b,
        Err(e) => {
            apk_plugin_runner::elog!(error, "❌ [DANTE] could not start mDNS browsing: {e}");
            apk_plugin_runner::loopback::fatal(format!("could not start mDNS browsing: {e}"));
            ctl.shutdown();
            return;
        }
    };

    // The receive loop ticks the runner's watchdog: once it has ticked, going
    // quiet for the stall window is an exit, so a wedged browse restarts.
    loop {
        apk_plugin_runner::tick();
        match ad_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(ad) => {
                // TRAFFIC, counted for the loopback telemetry (ROAD-3478): one
                // mDNS advertisement (or its removal) the browser resolved.
                apk_plugin_runner::loopback::packet_received();
                bus_hook.observe(&ad);
                ctl.feed(ad);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                apk_plugin_runner::elog!(error, "❌ [DANTE] the mDNS browser stopped");
                apk_plugin_runner::loopback::fatal("the mDNS browser stopped");
                break;
            }
        }
    }
    browser.stop();
    for l in &listeners {
        l.stop();
    }
    ctl.shutdown();
}

/// Bind UDP `CONTROLLER_METERING_PORT` (8751) and hand every datagram to the
/// controller. A bind failure is a warning, not an exit: metering is the one
/// feature a controller can lose and still be a controller.
fn spawn_metering_listener(ctl: controller::ControllerHandle) {
    let socket = match std::net::UdpSocket::bind(("0.0.0.0", protocol::CONTROLLER_METERING_PORT)) {
        Ok(s) => s,
        Err(e) => {
            apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] metering port {} not bound: {e}", protocol::CONTROLLER_METERING_PORT);
            return;
        }
    };
    let _ = std::thread::Builder::new().name("dante:metering".into()).spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    // TRAFFIC (ROAD-3478): one metering datagram from a device.
                    apk_plugin_runner::loopback::packet_received();
                    ctl.feed_metering(from.ip(), &buf[..n])
                }
                Err(e) => {
                    apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] metering socket: {e}");
                    return;
                }
            }
        }
    });
}

/// The old entry point's name, kept so a binary or orchestrator roster that
/// still says `run_browse_agent` gets the controller rather than a link error.
/// Browsing is now the controller's first act, not a separate loop.
pub fn run_browse_agent(mqtt_host: &str, mqtt_port: u16) {
    run_controller_agent(mqtt_host, mqtt_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest the binary compiles in parses, declares the loopback port
    /// and lists every key of config.ini's [dante] that code reads (ROAD-3478).
    /// `enabled` is read by apk-plugin-runner (module_enabled), so none is unread.
    #[test]
    fn the_compiled_in_manifest_parses_and_reads_every_config_key() {
        let manifest = apkaudio_contracts::embedded_manifest!().expect("agent.toml parses");
        assert_eq!(manifest.name, "dante");
        assert_eq!(manifest.telemetry_port, 8197);
        let config = apk_plugin_runner::ini_to_json(include_str!("../config.ini"));
        let keys: Vec<&str> = config["dante"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(manifest.unread_config_keys(keys), Some(0), "every [dante] key is read — `enabled` by the runner (module_enabled)");
    }
    use apkaudio_contracts::topics::sanitize_segment;
    use apkaudio_ravenna::sdp;

    /// The bug this guards: a 16-channel interface produced 16 device rows.
    /// The splitter lives in the browser now; the guarantee is still this crate's.
    #[test]
    fn channel_advertisements_resolve_to_their_device() {
        assert_eq!(
            browser::split_instance("Ch10@Metro16-DANTE2AVB"),
            ("Metro16-DANTE2AVB".to_string(), Some("Ch10".to_string()))
        );
        // A device-level service has no channel part.
        assert_eq!(browser::split_instance("Metro16-DANTE2AVB"), ("Metro16-DANTE2AVB".to_string(), None));
    }

    #[test]
    fn sanitize_segment_neutralises_topic_metacharacters() {
        assert_eq!(sanitize_segment("Metro16-DANTE2AVB"), "Metro16-DANTE2AVB");
        assert_eq!(sanitize_segment("Digital inputs 1-2"), "Digital_inputs_1-2");
        assert_eq!(sanitize_segment("a/b+c#d"), "a_b_c_d");
    }

    /// End-to-end: a real SAP packet must yield usable stream properties.
    #[test]
    fn sap_packet_yields_stream_properties() {
        let sdp_text = "v=0\no=- 6 0 IN IP4 44.44.44.173\ns=Digital inputs 1-2\n\
                        c=IN IP4 239.5.44.173/1\nm=audio 5004 RTP/AVP 98\n\
                        a=rtpmap:98 L24/48000/2\na=ptime:1\n";
        let mut pkt = vec![0x20u8, 0, 0x12, 0x34, 44, 44, 44, 173];
        pkt.extend_from_slice(b"application/sdp\0");
        pkt.extend_from_slice(sdp_text.as_bytes());

        let ann = sap::parse(&pkt).expect("valid SAP");
        assert_eq!(ann.origin, "44.44.44.173");
        let stream = sdp::parse(&ann.sdp);
        assert!(stream.is_audio);
        assert_eq!(stream.sample_rate, 48000);
        assert_eq!(stream.channels, 2);
        assert_eq!(stream.destination, "239.5.44.173");
        assert_eq!(stream.format_summary(), "L24 48000Hz 2ch");
    }

    #[test]
    fn the_shipped_config_is_read_only_and_readable() {
        let s = Settings::from_ini(CONFIG_INI);
        assert!(!s.control_enabled, "the shipped default must only watch");
        assert!(!s.metering_effective());
        assert!(s.heartbeat && s.notifications);
    }

    #[test]
    fn settings_parse_and_a_typo_only_ever_does_less() {
        let s = Settings::from_ini(
            "[dante]\ncontrol_enabled = true\nmetering = yes\nmeter_interval_ms = 250\nrefresh_interval_s = 30\nheartbeat = off\n",
        );
        assert!(s.control_enabled && s.metering_effective());
        assert_eq!(s.meter_interval, Duration::from_millis(250));
        assert_eq!(s.refresh_interval, Some(Duration::from_secs(30)));
        assert!(!s.heartbeat);
        let typo = Settings::from_ini("[dante]\ncontrol_enabled = ture\nmetering = true\n");
        assert!(!typo.control_enabled);
        assert!(!typo.metering_effective(), "metering is a write; read-only forces it off");
    }

    #[test]
    fn read_only_puts_the_veto_first() {
        let (tx, _rx) = mpsc::channel();
        let bus = Arc::new(bus::BusHook::new(
            tx,
            bus::BusConfig { presence: false, ..bus::BusConfig::default() },
            Box::new(|_: &[String]| (None, None)),
        ));
        let ro = build_hooks(&Settings::default(), bus.clone());
        assert_eq!(ro.names(), vec!["read_only", "bus"]);
        let cmd = model::Command::SetLatency { device: "Desk".into(), latency_us: 1000 };
        assert!(ro.check(&cmd, None).is_err());
        let rw = build_hooks(&Settings { control_enabled: true, ..Settings::default() }, bus);
        assert_eq!(rw.names(), vec!["bus"]);
        assert!(rw.check(&cmd, None).is_ok());
    }

    /// The whole read-only promise, end to end through the real intake and a
    /// real controller: a write on the bus is answered with a refusal and NOT
    /// ONE datagram leaves. A mock transport records what would have.
    #[test]
    fn a_read_only_controller_answers_a_write_and_sends_nothing() {
        let (tx, rx) = mpsc::channel();
        let bus = Arc::new(bus::BusHook::new(
            tx,
            bus::BusConfig { presence: false, ..bus::BusConfig::default() },
            Box::new(|_: &[String]| (None, None)),
        ));
        let mock = Arc::new(transport::MockTransport::new());
        let config = controller::ControllerConfig {
            heartbeat: false,
            notifications: false,
            refresh_interval: Duration::ZERO,
            request_timeout: Duration::from_millis(5),
            retries: 0,
            ..controller::ControllerConfig::default()
        };
        let ctl = controller::ControllerHandle::start(config, mock.clone(), build_hooks(&Settings::default(), bus));
        // The device must be KNOWN, or the command fails as "unknown device"
        // before any veto is asked. Its interrogation reads go to the mock and
        // time out — reads are allowed in read-only mode; writes are not.
        ctl.feed(model::Advertisement::Resolved {
            service: "arc".into(),
            fullname: "Desk._netaudio-arc._udp.local.".into(),
            device: "Desk".into(),
            channel: None,
            hostname: "Desk.local.".into(),
            addresses: vec!["127.0.0.1".parse().unwrap()],
            port: 4440,
            txt: Default::default(),
        });
        for _ in 0..200 {
            if ctl.device("Desk").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let result = handle_command(
            &ctl,
            br#"{"op":"subscribe","id":7,"rx_device":"Desk","rx_channel":1,"tx_device":"Stagebox","tx_channel":"Ch1"}"#,
        );
        ctl.shutdown();
        assert_eq!(result.topic, bus::command_result_topic());
        assert!(!result.retain);
        let v: serde_json::Value = serde_json::from_slice(&result.payload).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["id"], 7);
        assert!(v["detail"].as_str().unwrap_or_default().contains("read_only"), "{v}");
        // A subscribe request carries the transmitter's name; no datagram did.
        let wrote = mock.sent().into_iter().any(|(_, _, bytes)| bytes.windows(8).any(|w| w == b"Stagebox"));
        assert!(!wrote, "a read-only controller transmitted a subscribe");
        // The veto is also an event on the bus.
        let events: Vec<bus::Publication> = rx.try_iter().filter(|p| p.topic == bus::event_topic()).collect();
        assert!(events.iter().any(|p| p.payload_str().contains("command_completed")));
    }

    #[test]
    fn a_payload_that_is_not_a_command_still_gets_an_answer() {
        let mock = Arc::new(transport::MockTransport::new());
        let config = controller::ControllerConfig {
            heartbeat: false,
            notifications: false,
            refresh_interval: Duration::ZERO,
            ..controller::ControllerConfig::default()
        };
        let ctl = controller::ControllerHandle::start(config, mock, hooks::Hooks::new());
        let r = handle_command(&ctl, br#"{"op":"reboot_everything","id":"x"}"#);
        ctl.shutdown();
        let v: serde_json::Value = serde_json::from_slice(&r.payload).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["id"], "x");
    }
}

/// This crate's own self test — what it can prove about itself with nothing
/// plugged in. Reached from the bus through `outgoing/selftest_run`; see
/// `apkaudio_contracts::self_test` for the two inputs and the withdrawal the
/// first of them performs. PLAN-459.01.
pub mod self_test;

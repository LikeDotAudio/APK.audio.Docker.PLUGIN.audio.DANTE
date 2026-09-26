// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! End to end, on loopback only: virtual Dante devices (`sim`) ← UDP ←
//! `PortMapTransport(UdpTransport)` ← `ControllerHandle`, with hooks watching.
//!
//! Each test builds its own pair of sims (each on its own 127.0.0.x) so a
//! failure in one never poisons another. No packet leaves the host: every
//! destination is an address the sims bound on loopback, and the controller's
//! multicast listeners are switched off.

use apkaudio_dante::controller::{ControllerConfig, ControllerHandle};
use apkaudio_dante::flowview::{self, FlowView};
use apkaudio_dante::hooks::{listener, Event, FnHook, Hooks};
use apkaudio_dante::model::{Command, Device, Direction};
use apkaudio_dante::sim::{self, PortMapTransport, VirtualDevice, VirtualDeviceConfig};
use apkaudio_dante::transport::{Transport, UdpTransport};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(8);

struct Rig {
    ctl: ControllerHandle,
    events: Arc<Mutex<Vec<Event>>>,
    read_only: Arc<AtomicBool>,
    stagebox: VirtualDevice,
    desk: VirtualDevice,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.ctl.shutdown();
    }
}

fn config() -> ControllerConfig {
    ControllerConfig {
        request_timeout: Duration::from_millis(400),
        retries: 1,
        refresh_interval: Duration::ZERO,
        heartbeat: false,
        notifications: false,
        metering: false,
        host_mac: Some([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
    }
}

fn rig_with(stagebox: VirtualDeviceConfig, desk: VirtualDeviceConfig) -> Rig {
    let stagebox = VirtualDevice::start(stagebox).expect("stagebox sim");
    let desk = VirtualDevice::start(desk).expect("desk sim");
    // One (loopback) network: a route on the desk sets up the stagebox's flow.
    sim::link(&[&stagebox, &desk]);
    let udp: Arc<dyn Transport> = Arc::new(UdpTransport::new().expect("udp").with_retries(0));
    let map = PortMapTransport::new(udp);
    map.add(&stagebox);
    map.add(&desk);

    let events = Arc::new(Mutex::new(Vec::new()));
    let read_only = Arc::new(AtomicBool::new(false));
    let hooks = Hooks::new();
    let sink = events.clone();
    hooks.add(listener("recorder", move |e| sink.lock().unwrap().push(e.clone())));
    let flag = read_only.clone();
    hooks.add(Arc::new(FnHook {
        name: "read-only".to_string(),
        on_event: |_: &Event| {},
        before_command: move |c: &Command, _: Option<&Device>| {
            if flag.load(Ordering::SeqCst) && !matches!(c, Command::Refresh { .. }) {
                Err("controller is read-only".to_string())
            } else {
                Ok(())
            }
        },
    }));

    let ctl = ControllerHandle::start(config(), Arc::new(map), hooks);
    // What each sim would multicast to 224.0.0.231:8702 goes to this
    // controller only — how conmon writes get confirmed.
    for sim in [&stagebox, &desk] {
        let c = ctl.clone();
        sim.set_notification_sink(move |from, bytes| c.feed_notification(from, bytes));
    }
    for adv in stagebox.advertisements().into_iter().chain(desk.advertisements()) {
        ctl.feed(adv);
    }
    Rig { ctl, events, read_only, stagebox, desk }
}

fn rig() -> Rig {
    rig_with(
        VirtualDeviceConfig::new("Stagebox", 4, 2).with_tx_names(&["Kick", "Snare", "Bass", "Vox"]),
        VirtualDeviceConfig::new("Desk", 2, 8).with_subscription(1, "Kick", "Stagebox"),
    )
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for: {what}");
}

impl Rig {
    fn device(&self, name: &str) -> Option<Device> {
        self.ctl.devices().into_iter().find(|d| d.name == name)
    }

    /// Both devices interrogated: channel tables filled.
    fn ready(&self) {
        wait_until("both devices interrogated", || {
            let ok = |name: &str, tx: usize, rx: usize| {
                self.device(name).is_some_and(|d| d.tx.len() == tx && d.rx.len() == rx && d.last_interrogated > 0)
            };
            ok("Stagebox", 4, 2) && ok("Desk", 2, 8)
        });
    }

    fn saw(&self, pred: impl Fn(&Event) -> bool) -> bool {
        self.events.lock().unwrap().iter().any(pred)
    }

    /// The network's flows as the controller last read them, resolved.
    fn flows(&self) -> Vec<FlowView> {
        flowview::resolve(&self.ctl.devices())
    }

    fn flow(&self, device: &str, pred: impl Fn(&FlowView) -> bool) -> Option<FlowView> {
        self.flows().into_iter().find(|v| v.device == device && pred(v))
    }
}

fn slot_names(v: &FlowView) -> Vec<String> {
    v.slots.iter().map(|s| s.name.clone().unwrap_or_default()).collect()
}

#[test]
fn devices_are_interrogated_and_channels_named() {
    let r = rig();
    r.ready();
    let stagebox = r.device("Stagebox").unwrap();
    let names: Vec<&str> = stagebox.tx.values().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Kick", "Snare", "Bass", "Vox"]);
    assert_eq!(stagebox.settings.sample_rate, Some(48_000));
    assert!(r.saw(|e| matches!(e, Event::DeviceAppeared(d) if d.name == "Desk")));

    // The route the desk powered up with is in the matrix.
    wait_until("initial route in the matrix", || {
        r.ctl.routing().iter().any(|s| {
            s.rx_device == "Desk" && s.rx_channel == 1 && s.tx_device == "Stagebox" && s.tx_channel_name == "Kick"
        })
    });
}

#[test]
fn subscribe_and_unsubscribe_change_the_device_and_fire_hooks() {
    let r = rig();
    r.ready();
    let desk = r.ctl.device("Desk").expect("desk handle");
    let rx2 = desk.rx(2).expect("rx 2 handle");
    let out = rx2.subscribe_to("Stagebox", "Snare");
    assert!(out.ok, "subscribe: {}", out.detail);
    assert_eq!(r.desk.subscription(2), Some(("Snare".into(), "Stagebox".into())));
    wait_until("SubscriptionChanged(now) for Desk rx 2", || {
        r.saw(|e| {
            matches!(e, Event::SubscriptionChanged { rx_device, rx_channel: 2, now: Some(s), .. }
                if rx_device == "Desk" && s.tx_channel_name == "Snare")
        })
    });

    let out = desk.unsubscribe(2);
    assert!(out.ok, "unsubscribe: {}", out.detail);
    assert_eq!(r.desk.subscription(2), None);
    wait_until("SubscriptionChanged(cleared) for Desk rx 2", || {
        r.saw(|e| matches!(e, Event::SubscriptionChanged { rx_device, rx_channel: 2, now: None, .. } if rx_device == "Desk"))
    });
}

#[test]
fn channel_rename_reaches_the_device_and_the_snapshot() {
    let r = rig();
    r.ready();
    let stagebox = r.ctl.device("Stagebox").unwrap();
    let out = stagebox.tx(3).expect("tx 3").rename(Some("Bass-DI"));
    assert!(out.ok, "rename channel: {}", out.detail);
    assert_eq!(r.stagebox.snapshot().tx[2].name(), "Bass-DI");
    wait_until("tx 3 renamed in the snapshot", || {
        r.device("Stagebox").is_some_and(|d| d.tx.get(&3).is_some_and(|c| c.name == "Bass-DI"))
    });
    let out = stagebox.set_channel_name(Direction::Tx, 3, None);
    assert!(out.ok, "reset channel name: {}", out.detail);
    assert_eq!(r.stagebox.snapshot().tx[2].name(), "Bass");
}

#[test]
fn device_rename_fires_device_renamed() {
    let r = rig();
    r.ready();
    let out = r.ctl.device("Desk").unwrap().rename("FOH-Desk");
    assert!(out.ok, "rename: {}", out.detail);
    assert_eq!(r.desk.name(), "FOH-Desk");
    // A real device re-announces under its new name.
    for adv in r.desk.advertisements() {
        r.ctl.feed(adv);
    }
    wait_until("DeviceRenamed Desk -> FOH-Desk", || {
        r.saw(|e| matches!(e, Event::DeviceRenamed { old, device } if old == "Desk" && device.name == "FOH-Desk"))
    });
}

#[test]
fn settings_writes_reach_the_device() {
    let r = rig();
    r.ready();
    let desk = r.ctl.device("Desk").unwrap();
    let out = desk.set_latency(2_000);
    assert!(out.ok, "latency: {}", out.detail);
    assert_eq!(r.desk.snapshot().latency_ns, 2_000_000);
    let out = desk.set_sample_rate(96_000);
    assert!(out.ok, "sample rate: {}", out.detail);
    assert_eq!(r.desk.snapshot().sample_rate, 96_000);
    assert!(out.detail.contains("confirmed"), "sample rate confirmed by publication: {}", out.detail);
    let out = desk.identify();
    assert!(out.ok, "identify: {}", out.detail);
    assert_eq!(r.desk.snapshot().identify_count, 1);
    let out = desk.set_preferred_leader(true);
    assert!(out.ok, "preferred leader: {}", out.detail);
    assert!(r.desk.snapshot().preferred_leader);
}

#[test]
fn a_read_only_hook_vetoes_before_the_wire() {
    let r = rig();
    r.ready();
    r.read_only.store(true, Ordering::SeqCst);
    let before = r.desk.snapshot().seen.len();
    let out = r.ctl.execute(Command::Subscribe {
        rx_device: "Desk".into(),
        rx_channel: 3,
        tx_device: "Stagebox".into(),
        tx_channel: "Vox".into(),
    });
    assert!(!out.ok);
    assert!(out.detail.contains("read-only"), "detail names the veto: {}", out.detail);
    assert_eq!(r.desk.subscription(3), None);
    assert_eq!(r.desk.snapshot().seen.len(), before, "nothing reached the device");
    assert!(r.saw(|e| matches!(e, Event::CommandCompleted(o) if !o.ok)));
}

#[test]
fn goodbyes_make_the_device_leave() {
    let r = rig();
    r.ready();
    for adv in r.stagebox.goodbyes() {
        r.ctl.feed(adv);
    }
    wait_until("DeviceLeft Stagebox", || r.saw(|e| matches!(e, Event::DeviceLeft(d) if d.name == "Stagebox")));
    assert!(r.device("Desk").is_some(), "the other device is untouched");
}

#[test]
fn paged_channel_tables_are_read_completely() {
    let r = rig_with(VirtualDeviceConfig::new("Stagebox", 40, 2), VirtualDeviceConfig::new("Desk", 2, 20));
    wait_until("40 tx and 20 rx read across pages", || {
        r.device("Stagebox").is_some_and(|d| d.tx.len() == 40 && d.tx.get(&40).is_some_and(|c| c.name == "40"))
            && r.device("Desk").is_some_and(|d| d.rx.len() == 20)
    });
}

#[test]
fn a_subscription_appears_as_a_flow_on_both_ends_legacy() {
    let r = rig();
    r.ready();
    // The power-on route (rx 1 <- Kick) already travels in a flow.
    wait_until("initial flows read", || r.flow("Desk", |v| v.channels == [1]).is_some());
    let out = r.ctl.device("Desk").unwrap().subscribe(2, "Stagebox", "Snare");
    assert!(out.ok, "subscribe: {}", out.detail);
    // Legacy RX records name their rx channels; the unicast TX record does
    // not, so the stagebox's slots are resolved from the desk's end.
    wait_until("desk rx flow carries rx 2", || {
        r.flow("Desk", |v| v.key == "rx-1").is_some_and(|v| {
            v.channels == [1, 2] && v.slots[1].source.as_deref() == Some("Snare@Stagebox") && v.peer.as_deref() == Some("Stagebox")
        })
    });
    wait_until("stagebox tx flow carries Snare", || {
        r.flow("Stagebox", |v| v.key == "tx-1").is_some_and(|v| slot_names(&v) == ["Kick", "Snare"] && v.inferred)
    });
    let stage = r.device("Stagebox").unwrap();
    let desk = r.device("Desk").unwrap();
    assert_eq!((stage.flows[0].address, stage.flows[0].port), (desk.flows[0].address, desk.flows[0].port));

    // Unsubscribe: both ends shrink back.
    assert!(r.ctl.device("Desk").unwrap().unsubscribe(2).ok);
    wait_until("flows shrink", || {
        r.flow("Stagebox", |v| v.key == "tx-1").is_some_and(|v| slot_names(&v) == ["Kick"])
            && r.flow("Desk", |v| v.key == "rx-1").is_some_and(|v| v.channels == [1])
    });
}

#[test]
fn a_subscription_appears_as_a_flow_on_both_ends_modern_found_by_fallback() {
    // The desk speaks only the modern flow commands and does not say so:
    // the controller asks legacy first, is refused, and falls back.
    let r = rig_with(
        VirtualDeviceConfig::new("Stagebox", 4, 2).with_tx_names(&["Kick", "Snare", "Bass", "Vox"]).modern_flows(),
        VirtualDeviceConfig::new("Desk", 2, 8).with_subscription(1, "Kick", "Stagebox").modern_flows().hide_flow_generation(),
    );
    r.ready();
    let out = r.ctl.device("Desk").unwrap().subscribe(3, "Stagebox", "Bass");
    assert!(out.ok, "subscribe: {}", out.detail);
    // Modern TX records name their channels; the RX record names none, so
    // the desk's slots come from the stagebox's end.
    wait_until("stagebox tx flow names Kick, Bass", || {
        r.flow("Stagebox", |v| v.key == "tx-1").is_some_and(|v| {
            v.channels == [1, 3] && slot_names(&v) == ["Kick", "Bass"] && !v.inferred && v.peer.as_deref() == Some("Desk")
        })
    });
    wait_until("desk rx flow resolved to rx 1 and 3", || {
        r.flow("Desk", |v| v.key == "rx-1").is_some_and(|v| {
            v.channels == [1, 3] && v.inferred && v.slots[1].source.as_deref() == Some("Bass@Stagebox")
        })
    });
    let desk = r.desk.snapshot();
    assert!(desk.saw(0x3200) && desk.saw(0x3600), "legacy asked, refused, modern asked");
    // The capability bit told the controller about the stagebox: no legacy flow query.
    assert!(!r.stagebox.snapshot().saw(0x2200) && r.stagebox.snapshot().saw(0x2600));
}

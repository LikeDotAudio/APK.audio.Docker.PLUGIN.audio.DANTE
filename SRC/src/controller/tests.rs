// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! State-machine tests over a fake [`DeviceIo`] — no sockets, no codec. The
//! fake keeps a tiny in-memory Dante network keyed by address and obeys the
//! commands it is sent, so "subscribe then re-read" is exercised for real.
//! End-to-end tests over the wire codec and a virtual device live in `tests/`.

use super::io::*;
use super::*;
use crate::hooks::{FnHook, listener};
use crate::model::{ClockStatus, DeviceSettings, Flow, SubscriptionStatus};
use crate::protocol::Page;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Condvar;
use std::time::Instant;

#[derive(Clone)]
struct FakeDev {
    name: String,
    tx: Vec<String>,
    /// rx channel -> (tx_channel, tx_device)
    routes: BTreeMap<u16, (String, String)>,
    rx_count: u16,
    sample_rate: u32,
}

#[derive(Default)]
struct FakeIo {
    devs: Mutex<HashMap<IpAddr, FakeDev>>,
    dead: Mutex<HashSet<IpAddr>>,
    executed: Mutex<Vec<Command>>,
}

impl FakeIo {
    fn add(&self, ip: &str, name: &str, tx: u16, rx: u16) {
        let d = FakeDev {
            name: name.into(),
            tx: (1..=tx).map(|i| format!("Ch{i}")).collect(),
            routes: BTreeMap::new(),
            rx_count: rx,
            sample_rate: 48000,
        };
        self.devs.lock().unwrap().insert(ip.parse().unwrap(), d);
    }
    fn with<T>(&self, t: &Target, f: impl FnOnce(&mut FakeDev) -> T) -> Result<T, IoError> {
        if self.dead.lock().unwrap().contains(&t.addr) {
            return Err(IoError::Unreachable("no reply (timeout)".into()));
        }
        let mut devs = self.devs.lock().unwrap();
        let d = devs.get_mut(&t.addr).ok_or_else(|| IoError::Unreachable("no such host".into()))?;
        Ok(f(d))
    }
}

/// A bare unicast flow.
fn flow(id: u16, direction: Direction) -> Flow {
    Flow {
        id,
        direction,
        multicast: false,
        address: None,
        port: None,
        channels: Vec::new(),
        sample_rate: None,
        encoding: None,
        latency_us: None,
        peer: None,
    }
}

fn page<T: Clone>(all: Vec<T>, p: u16) -> Page<T> {
    let start = p as usize * 16;
    let items: Vec<T> = all.iter().skip(start).take(16).cloned().collect();
    Page { more: start + 16 < all.len(), items }
}

impl DeviceIo for FakeIo {
    fn channel_count(&self, t: &Target) -> Result<(u16, u16), IoError> {
        self.with(t, |d| (d.tx.len() as u16, d.rx_count))
    }
    fn device_name(&self, t: &Target) -> Result<String, IoError> {
        self.with(t, |d| d.name.clone())
    }
    fn device_info(&self, t: &Target) -> Result<Identity, IoError> {
        self.with(t, |_| Identity { manufacturer: Some("Fake".into()), model: Some("Box".into()), ..Default::default() })
    }
    fn settings(&self, t: &Target) -> Result<DeviceSettings, IoError> {
        self.with(t, |d| DeviceSettings { sample_rate: Some(d.sample_rate), ..Default::default() })
    }
    fn tx_channels(&self, t: &Target, p: u16) -> Result<Page<Channel>, IoError> {
        self.with(t, |d| {
            let all = (1..=d.tx.len() as u16)
                .map(|n| Channel { number: n, name: format!("{n:02}"), ..Default::default() })
                .collect();
            page(all, p)
        })
    }
    fn tx_channel_names(&self, t: &Target, p: u16) -> Result<Page<(u16, String)>, IoError> {
        self.with(t, |d| page(d.tx.iter().enumerate().map(|(i, n)| (i as u16 + 1, n.clone())).collect(), p))
    }
    fn rx_channels(&self, t: &Target, p: u16) -> Result<Page<RxReading>, IoError> {
        self.with(t, |d| {
            let all = (1..=d.rx_count)
                .map(|n| {
                    let route = d.routes.get(&n);
                    let status = route.map(|_| SubscriptionStatus::ConnectedUnicast).unwrap_or(SubscriptionStatus::None);
                    RxReading {
                        channel: Channel { number: n, name: format!("{n:02}"), status: Some(status), ..Default::default() },
                        subscription: route.map(|(ch, dev)| Subscription {
                            rx_device: d.name.clone(),
                            rx_channel: n,
                            rx_channel_name: format!("{n:02}"),
                            tx_device: dev.clone(),
                            tx_channel_name: ch.clone(),
                            status,
                        }),
                    }
                })
                .collect();
            page(all, p)
        })
    }
    /// TX flows as a network would make them: one unicast flow per receiver
    /// that routes from this device, carrying the routed channels.
    fn tx_flows(&self, t: &Target, _start: u16) -> Result<Page<Flow>, IoError> {
        let me = self.with(t, |d| d.name.clone())?;
        let devs = self.devs.lock().unwrap();
        let mut receivers: Vec<&FakeDev> = devs.values().filter(|d| d.routes.values().any(|(_, tx)| *tx == me)).collect();
        receivers.sort_by(|a, b| a.name.cmp(&b.name));
        let items = receivers
            .iter()
            .enumerate()
            .map(|(i, rx)| Flow {
                peer: Some(rx.name.clone()),
                channels: rx
                    .routes
                    .values()
                    .filter(|(_, tx)| *tx == me)
                    .filter_map(|(ch, _)| ch.strip_prefix("Ch").and_then(|n| n.parse().ok()))
                    .collect(),
                ..flow(i as u16 + 1, Direction::Tx)
            })
            .collect();
        Ok(Page { items, more: false })
    }
    /// RX flows: one per transmitter this device routes from.
    fn rx_flows(&self, t: &Target, _start: u16) -> Result<Page<Flow>, IoError> {
        self.with(t, |d| {
            let mut by_tx: BTreeMap<&str, Vec<u16>> = BTreeMap::new();
            for (rx, (_, tx)) in &d.routes {
                by_tx.entry(tx.as_str()).or_default().push(*rx);
            }
            let items = by_tx
                .into_iter()
                .enumerate()
                .map(|(i, (_, channels))| Flow { channels, ..flow(i as u16 + 1, Direction::Rx) })
                .collect();
            Page { items, more: false }
        })
    }
    fn clock(&self, t: &Target) -> Result<Option<ClockStatus>, IoError> {
        self.with(t, |_| Some(ClockStatus { role: "follower".into(), ..Default::default() }))
    }
    fn execute(&self, t: &Target, c: &Command) -> Result<(), IoError> {
        self.executed.lock().unwrap().push(c.clone());
        self.with(t, |d| match c {
            Command::Subscribe { rx_channel, tx_device, tx_channel, .. } => {
                d.routes.insert(*rx_channel, (tx_channel.clone(), tx_device.clone()));
            }
            Command::Unsubscribe { rx_channel, .. } => {
                d.routes.remove(rx_channel);
            }
            Command::SetDeviceName { name, .. } => d.name = name.clone(),
            Command::SetChannelName { direction: Direction::Tx, channel, name, .. } => {
                if let Some(slot) = d.tx.get_mut(*channel as usize - 1) {
                    *slot = name.clone().unwrap_or_else(|| format!("{channel:02}"));
                }
            }
            Command::SetSampleRate { sample_rate, .. } => d.sample_rate = *sample_rate,
            _ => {}
        })
    }
    fn confirmed_by_notification(&self, c: &Command) -> bool {
        matches!(c, Command::SetAes67 { .. })
    }
    fn parse_heartbeat(&self, b: &[u8]) -> Result<HeartbeatReading, String> {
        // Test encoding: [mac x6][role byte: 1 = leader]
        let mac: [u8; 6] = b.get(..6).and_then(|m| m.try_into().ok()).ok_or("short")?;
        let role = if b.get(6) == Some(&1) { "leader" } else { "follower" };
        Ok(HeartbeatReading {
            mac: Some(mac),
            clock: Some(ClockStatus { role: role.into(), ..Default::default() }),
            signal: vec![],
        })
    }
    fn parse_notification(&self, b: &[u8]) -> Result<NotificationReading, String> {
        let mut p = Parts::NONE;
        p.rx = b.first() == Some(&1);
        p.flows = b.first() == Some(&3);
        let clock = (b.first() == Some(&2)).then(|| ClockStatus { role: "passive".into(), ..Default::default() });
        Ok(NotificationReading { mac: None, invalidates: p, clock })
    }
    fn parse_levels(&self, b: &[u8]) -> Result<Vec<(Direction, u16, f32)>, String> {
        Ok(b.iter().enumerate().map(|(i, v)| (Direction::Tx, i as u16 + 1, -(*v as f32))).collect())
    }
}

/// Every event, and a way to wait for one.
#[derive(Default)]
struct Seen {
    events: Mutex<Vec<Event>>,
    cv: Condvar,
}

impl Seen {
    fn hook(self: &Arc<Self>) -> Arc<dyn crate::hooks::Hook> {
        let me = self.clone();
        listener("seen", move |e| {
            me.events.lock().unwrap().push(e.clone());
            me.cv.notify_all();
        })
    }
    fn wait(&self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ev = self.events.lock().unwrap();
        loop {
            if let Some(e) = ev.iter().find(|e| pred(e)) {
                return e.clone();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}; saw {:#?}", *ev);
            ev = self.cv.wait_timeout(ev, left).unwrap().0;
        }
    }
    fn count(&self, pred: impl Fn(&Event) -> bool) -> usize {
        self.events.lock().unwrap().iter().filter(|e| pred(e)).count()
    }
}

fn quiet() -> ControllerConfig {
    ControllerConfig {
        refresh_interval: Duration::ZERO,
        heartbeat: false,
        notifications: false,
        ..ControllerConfig::default()
    }
}

fn adv(service: &str, instance: &str, device: &str, ip: &str) -> Advertisement {
    Advertisement::Resolved {
        service: service.into(),
        fullname: format!("{instance}._netaudio-{service}._udp.local."),
        device: device.into(),
        channel: None,
        hostname: format!("{device}.local."),
        addresses: vec![ip.parse().unwrap()],
        port: 4440,
        txt: BTreeMap::from([("mf".to_string(), "FakeCo".to_string())]),
    }
}

fn gone(service: &str, instance: &str, device: &str) -> Advertisement {
    Advertisement::Removed {
        service: service.into(),
        fullname: format!("{instance}._netaudio-{service}._udp.local."),
        device: device.into(),
    }
}

fn setup() -> (ControllerHandle, Arc<FakeIo>, Arc<Seen>) {
    let io = Arc::new(FakeIo::default());
    io.add("127.0.0.10", "Stage", 20, 0);
    io.add("127.0.0.11", "Desk", 0, 8);
    let seen = Arc::new(Seen::default());
    let hooks = Hooks::new();
    hooks.add(seen.hook());
    let ctl = ControllerHandle::start_with_io(quiet(), io.clone(), hooks);
    (ctl, io, seen)
}

fn interrogated(seen: &Seen, name: &str) {
    let n = name.to_string();
    seen.wait(&format!("{name} interrogated"), |e| {
        matches!(e, Event::DeviceUpdated(d) if d.name == n && d.last_interrogated > 0)
    });
}

#[test]
fn appear_interrogate_subscribe_and_leave() {
    let (ctl, _io, seen) = setup();
    ctl.feed(adv("arc", "Stage", "Stage", "127.0.0.10"));
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    ctl.feed(adv("chan", "Ch1@Desk", "Desk", "127.0.0.11"));
    seen.wait("appeared", |e| matches!(e, Event::DeviceAppeared(d) if d.name == "Desk"));
    interrogated(&seen, "Stage");
    interrogated(&seen, "Desk");
    seen.wait("tx channels", |e| {
        matches!(e, Event::ChannelsChanged { device, direction: Direction::Tx } if device == "Stage")
    });

    // Paged across two pages (20 channels, 16 per page), labels merged.
    let stage = ctl.device("Stage").unwrap().snapshot().unwrap();
    assert_eq!(stage.tx.len(), 20);
    assert_eq!(stage.tx[&20].name, "Ch20");
    assert_eq!(stage.tx[&20].default_name.as_deref(), Some("20"));
    assert_eq!(stage.manufacturer.as_deref(), Some("Fake"));
    assert_eq!(ctl.device("Desk").unwrap().snapshot().unwrap().rx.len(), 8);
    assert!(ctl.device("Stage").unwrap().tx_by_name("Ch3").is_some());

    let out = ctl.device("Desk").unwrap().rx(3).unwrap().subscribe_to("Stage", "Ch1");
    assert!(out.ok, "{out:?}");
    let ev = seen.wait("subscription", |e| matches!(e, Event::SubscriptionChanged { rx_channel: 3, .. }));
    let Event::SubscriptionChanged { before, now, .. } = ev else { unreachable!() };
    assert!(before.is_none());
    assert_eq!(now.unwrap().tx_channel_name, "Ch1");
    seen.wait("completed", |e| matches!(e, Event::CommandCompleted(o) if o.ok));
    assert_eq!(ctl.routing().len(), 1);
    assert_eq!(ctl.routing()[0].rx_device, "Desk");

    // Unsubscribe clears it with a precise event.
    assert!(ctl.device("Desk").unwrap().unsubscribe(3).ok);
    seen.wait("cleared", |e| matches!(e, Event::SubscriptionChanged { rx_channel: 3, now: None, .. }));
    assert!(ctl.routing().is_empty());

    // Leaves only when the LAST advertisement goes.
    ctl.feed(gone("arc", "Desk", "Desk"));
    assert!(ctl.device("Desk").is_some());
    assert_eq!(seen.count(|e| matches!(e, Event::DeviceLeft(_))), 0);
    ctl.feed(gone("chan", "Ch1@Desk", "Desk"));
    let left = seen.wait("left", |e| matches!(e, Event::DeviceLeft(d) if d.name == "Desk"));
    assert!(matches!(left, Event::DeviceLeft(d) if !d.online));
    assert!(ctl.device("Desk").is_none());
    assert_eq!(ctl.devices().len(), 1);
    ctl.shutdown();
}

#[test]
fn a_veto_stops_the_command_before_the_wire() {
    let (ctl, io, seen) = setup();
    ctl.hooks().add(Arc::new(FnHook {
        name: "showlock".into(),
        on_event: |_: &Event| {},
        before_command: |c: &Command, _: Option<&Device>| match c {
            Command::Subscribe { .. } => Err("show running".into()),
            _ => Ok(()),
        },
    }));
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    let out = ctl.device("Desk").unwrap().subscribe(1, "Stage", "Ch1");
    assert!(!out.ok);
    assert!(out.detail.contains("showlock: show running"), "{}", out.detail);
    assert!(io.executed.lock().unwrap().is_empty(), "nothing may reach the wire");
    seen.wait("veto reported", |e| matches!(e, Event::CommandCompleted(o) if !o.ok));
    // Not vetoed: goes through.
    assert!(ctl.device("Desk").unwrap().identify().ok);
    assert_eq!(io.executed.lock().unwrap().len(), 1);
}

#[test]
fn a_rename_moves_the_record_and_the_handle_follows() {
    let (ctl, _io, seen) = setup();
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    let desk = ctl.device("Desk").unwrap();
    let rx1 = desk.rx(1).unwrap();
    assert!(desk.subscribe(1, "Stage", "Ch2").ok);

    let out = desk.rename("FOH");
    assert!(out.ok, "{out:?}");
    let ev = seen.wait("renamed", |e| matches!(e, Event::DeviceRenamed { .. }));
    assert!(matches!(ev, Event::DeviceRenamed { old, device } if old == "Desk" && device.name == "FOH"));
    assert!(ctl.device("Desk").is_none());
    assert!(ctl.device("FOH").is_some());
    assert_eq!(desk.name(), "FOH", "the handle follows its device");
    assert_eq!(rx1.subscription().unwrap().rx_device, "FOH");
    assert_eq!(ctl.routing()[0].rx_device, "FOH");
    // A rename is not a subscription change.
    assert_eq!(seen.count(|e| matches!(e, Event::SubscriptionChanged { rx_device, .. } if rx_device == "FOH")), 0);

    // The new name's advertisement arrives: same record, no second device.
    ctl.feed(adv("arc", "FOH", "FOH", "127.0.0.11"));
    // The old name's goodbye does not take the renamed device offline.
    ctl.feed(gone("arc", "Desk", "Desk"));
    assert_eq!(ctl.devices().len(), 1);
    assert_eq!(seen.count(|e| matches!(e, Event::DeviceLeft(_))), 0);
}

#[test]
fn a_rename_seen_by_mdns_first_folds_the_two_records() {
    let (ctl, io, seen) = setup();
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    // Someone else renamed it; the new name advertises before we re-read.
    io.devs.lock().unwrap().get_mut(&"127.0.0.11".parse().unwrap()).unwrap().name = "FOH".into();
    ctl.feed(adv("arc", "FOH", "FOH", "127.0.0.11"));
    seen.wait("renamed", |e| matches!(e, Event::DeviceRenamed { old, .. } if old == "Desk"));
    let names: Vec<String> = ctl.devices().into_iter().map(|d| d.name).collect();
    assert_eq!(names, vec!["FOH".to_string()]);
    ctl.feed(gone("arc", "Desk", "Desk"));
    assert_eq!(ctl.devices().len(), 1);
}

#[test]
fn handles_answer_none_once_the_device_vanished() {
    let (ctl, io, seen) = setup();
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    let desk = ctl.device("Desk").unwrap();
    let ch = desk.rx(2).unwrap();
    ctl.feed(gone("arc", "Desk", "Desk"));
    assert!(desk.snapshot().is_none());
    assert!(ch.snapshot().is_none());
    assert!(desk.rx(2).is_none());
    let out = ch.subscribe_to("Stage", "Ch1");
    assert!(!out.ok);
    assert_eq!(desk.name(), "Desk");
    let out = ctl.execute(Command::Identify { device: "Desk".into() });
    assert!(!out.ok && out.detail.contains("unknown device"), "{out:?}");
    assert!(io.executed.lock().unwrap().is_empty());
    // And once the controller itself is gone.
    drop(ctl);
    assert!(!desk.identify().ok);
}

#[test]
fn an_unreachable_device_is_a_control_error_not_a_departure() {
    let (ctl, io, seen) = setup();
    io.dead.lock().unwrap().insert("127.0.0.11".parse().unwrap());
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    seen.wait("control error", |e| matches!(e, Event::ControlError { device, .. } if device == "Desk"));
    assert!(ctl.device("Desk").is_some());
    let out = ctl.device("Desk").unwrap().identify();
    assert!(!out.ok && out.detail.contains("timeout"), "{out:?}");
    assert!(ctl.device("Desk").unwrap().snapshot().unwrap().last_error.is_some());
}

#[test]
fn submit_reports_through_the_hook_and_bad_channels_never_reach_the_wire() {
    let (ctl, io, seen) = setup();
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    ctl.submit(Command::Subscribe { rx_device: "Desk".into(), rx_channel: 99, tx_device: "Stage".into(), tx_channel: "Ch1".into() });
    let ev = seen.wait("completed", |e| matches!(e, Event::CommandCompleted(_)));
    assert!(matches!(ev, Event::CommandCompleted(o) if !o.ok && o.detail.contains("no rx channel 99")));
    assert!(io.executed.lock().unwrap().is_empty());
}

#[test]
fn notifications_heartbeats_and_meters_are_routed_to_their_device() {
    let (ctl, io, seen) = setup();
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    ctl.feed(adv("arc", "Stage", "Stage", "127.0.0.10"));
    interrogated(&seen, "Desk");
    interrogated(&seen, "Stage");
    let desk_ip: IpAddr = "127.0.0.11".parse().unwrap();

    // Someone else routed channel 5; the notification makes us re-read rx.
    io.devs.lock().unwrap().get_mut(&desk_ip).unwrap().routes.insert(5, ("Ch9".into(), "Stage".into()));
    ctl.feed_notification(desk_ip, &[1]);
    seen.wait("sub 5", |e| matches!(e, Event::SubscriptionChanged { rx_channel: 5, now: Some(_), .. }));

    // Heartbeat: MAC learned, clock change is an update.
    ctl.feed_heartbeat(desk_ip, &[0, 1, 2, 3, 4, 5, 1]);
    let d = ctl.device("Desk").unwrap().snapshot().unwrap();
    assert_eq!(d.mac.as_deref(), Some("00:01:02:03:04:05"));
    assert_eq!(d.clock.role, "leader");
    // Found by MAC afterwards, even from another address.
    ctl.feed_heartbeat("127.9.9.9".parse().unwrap(), &[0, 1, 2, 3, 4, 5, 0]);
    assert_eq!(ctl.device("Desk").unwrap().snapshot().unwrap().clock.role, "follower");

    ctl.feed_metering("127.0.0.10".parse().unwrap(), &[12, 30]);
    seen.wait("meters", |e| matches!(e, Event::Metering { device, levels } if device == "Stage" && levels.len() == 2));
    assert_eq!(ctl.device("Stage").unwrap().tx(1).unwrap().snapshot().unwrap().level_dbfs, Some(-12.0));

    // A clock publication is applied directly.
    ctl.feed_notification(desk_ip, &[2]);
    assert_eq!(ctl.device("Desk").unwrap().snapshot().unwrap().clock.role, "passive");
}

#[test]
fn a_hook_may_call_back_into_the_controller_from_the_worker() {
    // Deadlock guard: a hook that runs a command on the same device, from
    // inside that device's worker, runs inline.
    let (ctl, _io, seen) = setup();
    let weak = Arc::downgrade(&ctl.inner);
    let fired = Arc::new(AtomicBool::new(false));
    let f = fired.clone();
    ctl.hooks().add(listener("echo", move |e| {
        if let Event::SubscriptionChanged { rx_device, now: Some(_), .. } = e {
            if !f.swap(true, Ordering::SeqCst) {
                if let Some(inner) = weak.upgrade() {
                    let o = inner.execute(Command::Identify { device: rx_device.clone() });
                    assert!(o.ok);
                }
            }
        }
    }));
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    assert!(ctl.device("Desk").unwrap().subscribe(1, "Stage", "Ch1").ok);
    assert!(fired.load(Ordering::SeqCst));
    seen.wait("identify done", |e| matches!(e, Event::CommandCompleted(o) if matches!(o.command, Command::Identify { .. })));
}

#[test]
fn a_published_answer_confirms_a_fire_and_forget_command() {
    let io = Arc::new(FakeIo::default());
    io.add("127.0.0.11", "Desk", 0, 2);
    let seen = Arc::new(Seen::default());
    let hooks = Hooks::new();
    hooks.add(seen.hook());
    let config = ControllerConfig { request_timeout: Duration::from_millis(300), ..quiet() };
    let ctl = ControllerHandle::start_with_io(config, io, hooks);
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Desk");
    // Nobody publishes: sent, but unconfirmed — still ok (nothing refused it).
    let out = ctl.device("Desk").unwrap().set_aes67(true);
    assert!(out.ok && out.detail == "sent, unconfirmed", "{out:?}");
    // The device publishes while we wait.
    let c = ctl.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        c.feed_notification("127.0.0.11".parse().unwrap(), &[0]);
    });
    let out = ctl.device("Desk").unwrap().set_aes67(false);
    t.join().unwrap();
    assert!(out.ok && out.detail == "success (confirmed)", "{out:?}");
}

/// The flows of `name` in its latest `DeviceUpdated`, once `pred` holds.
fn flows_until(seen: &Seen, name: &str, what: &str, pred: impl Fn(&[Flow]) -> bool) -> Vec<Flow> {
    let ev = seen.wait(what, |e| matches!(e, Event::DeviceUpdated(d) if d.name == name && pred(&d.flows)));
    let Event::DeviceUpdated(d) = ev else { unreachable!() };
    d.flows
}

#[test]
fn flows_are_read_at_interrogation_and_again_on_both_ends_of_a_route() {
    let (ctl, io, seen) = setup();
    ctl.feed(adv("arc", "Stage", "Stage", "127.0.0.10"));
    ctl.feed(adv("arc", "Desk", "Desk", "127.0.0.11"));
    interrogated(&seen, "Stage");
    interrogated(&seen, "Desk");
    assert!(ctl.device("Stage").unwrap().snapshot().unwrap().flows.is_empty());

    // Subscribing on the DESK changes the STAGE's flows too: both re-read.
    assert!(ctl.device("Desk").unwrap().subscribe(3, "Stage", "Ch2").ok);
    let rx = flows_until(&seen, "Desk", "desk rx flow", |f| !f.is_empty());
    assert_eq!((rx[0].direction, rx[0].channels.clone()), (Direction::Rx, vec![3]));
    let tx = flows_until(&seen, "Stage", "stage tx flow", |f| !f.is_empty());
    assert_eq!((tx[0].direction, tx[0].peer.as_deref(), tx[0].channels.clone()), (Direction::Tx, Some("Desk"), vec![2]));

    // Unsubscribe: the transmitter was named only by the OLD route, and is
    // still re-read.
    assert!(ctl.device("Desk").unwrap().unsubscribe(3).ok);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ctl.device("Stage").unwrap().snapshot().unwrap().flows.is_empty() {
        assert!(Instant::now() < deadline, "stage tx flow never went away");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ctl.device("Desk").unwrap().snapshot().unwrap().flows.is_empty());

    // A flows-only invalidation (conmon TX/RX flow change) re-reads flows.
    let desk_ip: IpAddr = "127.0.0.11".parse().unwrap();
    io.devs.lock().unwrap().get_mut(&desk_ip).unwrap().routes.insert(7, ("Ch4".into(), "Stage".into()));
    ctl.feed_notification(desk_ip, &[3]);
    let rx = flows_until(&seen, "Desk", "desk flow after notification", |f| f.iter().any(|f| f.channels == [7]));
    assert_eq!(rx.len(), 1);
    // …and only flows: the route itself was not re-read.
    assert!(ctl.routing().is_empty());
    ctl.shutdown();
}

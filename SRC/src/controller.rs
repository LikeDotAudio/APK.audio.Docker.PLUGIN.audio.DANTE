// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The controller — the heart: who is on the network, what each device is,
//! who listens to whom, and the one door commands go through.
//!
//! Owns: the device registry (fed by the browser's [`Advertisement`]s),
//! interrogation of each device, command execution with the hooks' veto, the
//! diffing that turns "read it again" into precise [`Event`]s, and the
//! handles ([`ControllerHandle`], [`DeviceHandle`], [`ChannelHandle`]) the bus,
//! the CLI and tests drive it through.
//!
//! THREADS, NOT TASKS (house style). One worker thread per device, fed by an
//! mpsc queue: a device that times out stalls only its own queue, and every
//! device's commands and reads are naturally serialised — no interleaving a
//! subscribe with the rx re-read of the same box. A ticker thread asks each
//! worker to refresh on `refresh_interval`. Hooks are called on whichever
//! thread produced the event, NEVER with the registry lock held.
//!
//! INTERROGATION ORDER (the contract, and the order the reference controller
//! uses): channel count → device info → name → settings → TX channels + TX
//! names (paged) → RX channels (paged) → flows → clock. A timeout abandons the
//! rest; a refusal only loses that part.
//!
//! LIFECYCLE. A device appears on its first advertisement and leaves only when
//! its LAST advertisement is removed (the rule `lib.rs` learned the hard way:
//! `arc`, `cmc`, `dbc` and each channel come and go independently).
//!
//! The wire is behind [`io::DeviceIo`]; [`ControllerHandle::start`] wires the
//! real protocol codec + [`Transport`] in (`wire.rs`).
//!
//! Reference: chris-ritsen/network-audio-controller (public domain) —
//! `packages/netaudio/src/netaudio/dante/device.py` and `netaudio-core/src/client.rs`.

pub mod io;
mod registry;
mod wire;
mod worker;

#[cfg(test)]
mod tests;

use crate::hooks::{Event, Hooks};
use crate::model::{
    Advertisement, Channel, Command, CommandOutcome, Device, Direction, Subscription,
};
use crate::transport::Transport;
use io::{DeviceIo, Parts};
use registry::{Job, Registry};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

/// How the controller behaves. `Default` is right for a live network.
#[derive(Debug, Clone, PartialEq)]
pub struct ControllerConfig {
    /// How long one request waits for its reply.
    pub request_timeout: Duration,
    /// Extra attempts after a timeout (fresh transaction id each time).
    pub retries: u32,
    /// Full re-read of every device this often; `Duration::ZERO` = never.
    pub refresh_interval: Duration,
    /// Listen to the heartbeat multicast (clock, signal presence).
    pub heartbeat: bool,
    /// Listen to conmon notifications and re-read what they invalidate.
    pub notifications: bool,
    /// Ask devices to stream meter levels to us.
    pub metering: bool,
    /// Our MAC for conmon packets; `None` = the MAC of the interface that
    /// routes to each device (`transport::local_mac_for`).
    pub host_mac: Option<[u8; 6]>,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_millis(1000),
            retries: 2,
            refresh_interval: Duration::from_secs(60),
            heartbeat: true,
            notifications: true,
            metering: false,
            host_mac: None,
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn outcome(command: Command, ok: bool, detail: impl Into<String>) -> CommandOutcome {
    CommandOutcome { command, ok, detail: detail.into() }
}

thread_local! {
    /// `(controller address, device id)` of the worker running on this thread,
    /// so a hook that calls `execute` for the same device from inside that
    /// worker runs inline instead of waiting on itself for ever.
    static CURRENT_WORKER: std::cell::Cell<Option<(usize, u64)>> = const { std::cell::Cell::new(None) };
}

pub(crate) struct Inner {
    config: ControllerConfig,
    io: Arc<dyn DeviceIo>,
    hooks: Hooks,
    registry: Mutex<Registry>,
    stopping: AtomicBool,
    ticker: Mutex<Option<Sender<()>>>,
    /// Things to stop on shutdown (multicast listeners).
    stoppers: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
    /// Workers waiting for a device's next conmon publication to confirm a
    /// fire-and-forget command, by device id.
    confirmations: Mutex<std::collections::HashMap<u64, Sender<()>>>,
    me: Weak<Inner>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Registry> {
        // A panic inside the lock leaves bookkeeping, not memory, suspect —
        // carry on with it rather than take every thread down.
        self.registry.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn emit_all(&self, events: &[Event]) {
        for e in events {
            self.hooks.emit(e);
        }
    }

    fn enqueue(&self, id: u64, job: Job) -> bool {
        let tx = self.lock().entries.get(&id).and_then(|e| e.worker.clone());
        tx.is_some_and(|tx| tx.send(job).is_ok())
    }

    fn spawn_worker(&self, id: u64) -> Sender<Job> {
        let (tx, rx) = mpsc::channel();
        let weak = self.me.clone();
        let _ = std::thread::Builder::new()
            .name(format!("dante-dev-{id}"))
            .spawn(move || worker::run(weak, id, rx));
        tx
    }

    fn stop_entry(entry: &mut registry::Entry) {
        if let Some(tx) = entry.worker.take() {
            let _ = tx.send(Job::Stop);
        }
    }

    fn feed(&self, adv: Advertisement) {
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        match adv {
            Advertisement::Resolved { service, fullname, device, hostname, addresses, port, txt, .. } => {
                let (events, interrogate, siblings) = {
                    let mut reg = self.lock();
                    let r = reg.resolve(&service, &fullname, &device, &hostname, &addresses, port, &txt, now_secs());
                    if r.is_new {
                        let tx = self.spawn_worker(r.id);
                        if let Some(e) = reg.entries.get_mut(&r.id) {
                            e.worker = Some(tx);
                        }
                    }
                    (r.events, r.interrogate.then_some(r.id), r.siblings)
                };
                self.emit_all(&events);
                if let Some(id) = interrogate {
                    self.enqueue(id, Job::Interrogate(Parts::ALL));
                }
                for id in siblings {
                    self.enqueue(id, Job::Interrogate(Parts { name: true, ..Parts::NONE }));
                }
            }
            Advertisement::Removed { fullname, device, .. } => {
                let left = self.lock().remove(&fullname, &device);
                if let Some(mut entry) = left {
                    Self::stop_entry(&mut entry);
                    self.hooks.emit(&Event::DeviceLeft(entry.device));
                }
            }
        }
    }

    fn feed_heartbeat(&self, from: IpAddr, bytes: &[u8]) {
        let Ok(hb) = self.io.parse_heartbeat(bytes) else { return };
        let events = {
            let mut reg = self.lock();
            let Some(id) = reg.find(hb.mac, from) else { return };
            let Some(entry) = reg.entries.get_mut(&id) else { return };
            let d = &mut entry.device;
            let before = d.clone();
            if let (None, Some(mac)) = (&d.mac, hb.mac) {
                d.mac = Some(apkaudio_maclookup::Mac::from_octets(mac).lower());
            }
            if let Some(c) = hb.clock {
                d.clock = c;
            }
            for (dir, ch, on) in hb.signal {
                let map = match dir {
                    Direction::Tx => &mut d.tx,
                    Direction::Rx => &mut d.rx,
                };
                if let Some(c) = map.get_mut(&ch) {
                    c.signal = Some(on);
                }
            }
            registry::diff(&before, d)
        };
        self.emit_all(&events);
    }

    fn feed_notification(&self, from: IpAddr, bytes: &[u8]) {
        let Ok(n) = self.io.parse_notification(bytes) else { return };
        let (id, events) = {
            let mut reg = self.lock();
            let Some(id) = reg.find(n.mac, from) else { return };
            // A clock record is its own answer (conmon publishes, it does not
            // reply) — fold it in now rather than asking again.
            let mut events = Vec::new();
            if let (Some(clock), Some(entry)) = (n.clock, reg.entries.get_mut(&id)) {
                let before = entry.device.clone();
                entry.device.clock = clock;
                events = registry::diff(&before, &entry.device);
            }
            (id, events)
        };
        if let Some(waiter) = self.confirmations.lock().unwrap_or_else(|p| p.into_inner()).get(&id) {
            let _ = waiter.send(());
        }
        self.emit_all(&events);
        if !n.invalidates.is_empty() {
            self.enqueue(id, Job::Interrogate(n.invalidates));
        }
    }

    fn feed_metering(&self, from: IpAddr, bytes: &[u8]) {
        let Ok(levels) = self.io.parse_levels(bytes) else { return };
        // Muted / unknown meters come back non-finite: "no level", which JSON
        // cannot carry anyway.
        let levels: Vec<(Direction, u16, f32)> = levels.into_iter().filter(|(_, _, db)| db.is_finite()).collect();
        let name = {
            let mut reg = self.lock();
            let Some(id) = reg.find_by_addr(from) else { return };
            let Some(entry) = reg.entries.get_mut(&id) else { return };
            for (dir, ch, db) in &levels {
                let map = match dir {
                    Direction::Tx => &mut entry.device.tx,
                    Direction::Rx => &mut entry.device.rx,
                };
                if let Some(c) = map.get_mut(ch) {
                    c.level_dbfs = Some(*db);
                }
            }
            entry.device.name.clone()
        };
        self.hooks.emit(&Event::Metering { device: name, levels });
    }

    /// Hand a command to its device's worker. `reply` is `None` for `submit`.
    fn dispatch(&self, command: Command, reply: Option<Sender<CommandOutcome>>) -> Result<(), CommandOutcome> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(outcome(command, false, "controller stopped"));
        }
        let worker = {
            let reg = self.lock();
            reg.id_of(command.target()).and_then(|id| reg.entries.get(&id)).and_then(|e| e.worker.clone())
        };
        let Some(worker) = worker else {
            let detail = format!("unknown device {}", command.target());
            return Err(outcome(command, false, detail));
        };
        worker.send(Job::Command(command, reply)).map_err(|mpsc::SendError(job)| match job {
            Job::Command(c, _) => outcome(c, false, "device left before the command ran"),
            _ => outcome(Command::Refresh { device: String::new() }, false, "device left"),
        })
    }

    fn execute(&self, command: Command) -> CommandOutcome {
        // Same device, same worker thread (a hook calling back): run inline.
        let here = CURRENT_WORKER.with(|c| c.get());
        if let Some((ctl, id)) = here {
            if ctl == self as *const _ as usize && self.lock().id_of(command.target()) == Some(id) {
                return self.run_command(id, command);
            }
        }
        let (tx, rx) = mpsc::channel();
        let target = command.target().to_string();
        match self.dispatch(command, Some(tx)) {
            Err(o) => {
                self.hooks.emit(&Event::CommandCompleted(o.clone()));
                o
            }
            Ok(()) => rx.recv().unwrap_or_else(|_| {
                let o = outcome(Command::Refresh { device: target }, false, "device left before the command ran");
                self.hooks.emit(&Event::CommandCompleted(o.clone()));
                o
            }),
        }
    }

    fn submit(&self, command: Command) {
        if let Err(o) = self.dispatch(command, None) {
            self.hooks.emit(&Event::CommandCompleted(o));
        }
    }

    fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(t) = self.ticker.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = t.send(());
        }
        for stop in std::mem::take(&mut *self.stoppers.lock().unwrap_or_else(|p| p.into_inner())) {
            stop();
        }
        let mut reg = self.lock();
        for e in reg.entries.values_mut() {
            Self::stop_entry(e);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The controller. Clone freely — every clone is the same controller.
#[derive(Clone)]
pub struct ControllerHandle {
    inner: Arc<Inner>,
}

impl ControllerHandle {
    /// Start a controller that talks through `transport` with the real codec,
    /// and — per `config` — listens to heartbeats and notifications itself.
    pub fn start(config: ControllerConfig, transport: Arc<dyn Transport>, hooks: Hooks) -> ControllerHandle {
        let io = Arc::new(wire::ProtocolIo::new(transport, &config));
        let handle = Self::start_with_io(config, io, hooks);
        wire::spawn_listeners(&handle);
        handle
    }

    /// Start over any [`DeviceIo`] — the seam tests and simulators use.
    pub fn start_with_io(config: ControllerConfig, io: Arc<dyn DeviceIo>, hooks: Hooks) -> ControllerHandle {
        let interval = config.refresh_interval;
        let inner = Arc::new_cyclic(|me| Inner {
            config,
            io,
            hooks,
            registry: Mutex::new(Registry::default()),
            stopping: AtomicBool::new(false),
            ticker: Mutex::new(None),
            stoppers: Mutex::new(Vec::new()),
            confirmations: Mutex::new(std::collections::HashMap::new()),
            me: me.clone(),
        });
        if !interval.is_zero() {
            let (tx, rx) = mpsc::channel::<()>();
            let weak = Arc::downgrade(&inner);
            let _ = std::thread::Builder::new().name("dante-refresh".into()).spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                    let Some(inner) = weak.upgrade() else { break };
                    let ids: Vec<u64> = inner.lock().entries.keys().copied().collect();
                    for id in ids {
                        inner.enqueue(id, Job::Interrogate(Parts::ALL));
                    }
                }
            });
            *inner.ticker.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
        }
        ControllerHandle { inner }
    }

    pub fn config(&self) -> &ControllerConfig {
        &self.inner.config
    }

    /// Register something to run on `shutdown` (a listener's stop).
    pub fn on_shutdown(&self, stop: impl FnOnce() + Send + 'static) {
        self.inner.stoppers.lock().unwrap_or_else(|p| p.into_inner()).push(Box::new(stop));
    }

    /// One mDNS observation from the browser.
    pub fn feed(&self, adv: Advertisement) {
        self.inner.feed(adv)
    }

    /// One heartbeat datagram (224.0.0.233:8708) from `from`.
    pub fn feed_heartbeat(&self, from: IpAddr, bytes: &[u8]) {
        self.inner.feed_heartbeat(from, bytes)
    }

    /// One conmon notification datagram (224.0.0.231:8702) from `from`.
    pub fn feed_notification(&self, from: IpAddr, bytes: &[u8]) {
        self.inner.feed_notification(from, bytes)
    }

    /// One metering datagram from `from`.
    pub fn feed_metering(&self, from: IpAddr, bytes: &[u8]) {
        self.inner.feed_metering(from, bytes)
    }

    /// Snapshots of every known device, by name.
    pub fn devices(&self) -> Vec<Device> {
        let mut all: Vec<Device> = self.inner.lock().entries.values().map(|e| e.device.clone()).collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    pub fn device(&self, name: &str) -> Option<DeviceHandle> {
        let id = self.inner.lock().id_of(name)?;
        Some(DeviceHandle { id, name: name.to_string(), inner: Arc::downgrade(&self.inner) })
    }

    /// The whole routing matrix — every receiver's subscriptions.
    pub fn routing(&self) -> Vec<Subscription> {
        self.inner.lock().routing()
    }

    /// Run a command and wait for its outcome (also emitted as `CommandCompleted`).
    pub fn execute(&self, command: Command) -> CommandOutcome {
        self.inner.execute(command)
    }

    /// Queue a command; its outcome arrives as `Event::CommandCompleted`.
    pub fn submit(&self, command: Command) {
        self.inner.submit(command)
    }

    pub fn hooks(&self) -> &Hooks {
        &self.inner.hooks
    }

    /// Stop the refresh timer, the listeners and every worker. Idempotent.
    pub fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// One device, by reference. Cheap to clone; holds no lock and does not keep
/// the controller alive. Follows the device through renames (it holds the
/// record's id), falls back to its name if the record was replaced, and
/// answers `None` / a failed outcome once the device is gone.
#[derive(Clone)]
pub struct DeviceHandle {
    id: u64,
    name: String,
    inner: Weak<Inner>,
}

impl std::fmt::Debug for DeviceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceHandle").field("name", &self.name).finish()
    }
}

impl DeviceHandle {
    fn resolve(&self) -> Option<(Arc<Inner>, u64)> {
        let inner = self.inner.upgrade()?;
        let id = {
            let reg = inner.lock();
            if reg.entries.contains_key(&self.id) { Some(self.id) } else { reg.id_of(&self.name) }
        }?;
        Some((inner, id))
    }

    /// The device's name now (the name it was opened by, once it is gone).
    pub fn name(&self) -> String {
        self.snapshot().map(|d| d.name).unwrap_or_else(|| self.name.clone())
    }

    pub fn snapshot(&self) -> Option<Device> {
        let (inner, id) = self.resolve()?;
        let d = inner.lock().device(id).cloned();
        d
    }

    fn run(&self, make: impl FnOnce(String) -> Command) -> CommandOutcome {
        match self.resolve() {
            Some((inner, id)) => {
                let name = inner.lock().device(id).map(|d| d.name.clone()).unwrap_or_else(|| self.name.clone());
                inner.execute(make(name))
            }
            None => outcome(make(self.name.clone()), false, "device is gone"),
        }
    }

    pub fn refresh(&self) -> CommandOutcome {
        self.run(|device| Command::Refresh { device })
    }

    pub fn subscribe(&self, rx_channel: u16, tx_device: &str, tx_channel: &str) -> CommandOutcome {
        self.run(|rx_device| Command::Subscribe {
            rx_device,
            rx_channel,
            tx_device: tx_device.to_string(),
            tx_channel: tx_channel.to_string(),
        })
    }

    pub fn unsubscribe(&self, rx_channel: u16) -> CommandOutcome {
        self.run(|rx_device| Command::Unsubscribe { rx_device, rx_channel })
    }

    pub fn rename(&self, new: &str) -> CommandOutcome {
        self.run(|device| Command::SetDeviceName { device, name: new.to_string() })
    }

    pub fn set_channel_name(&self, direction: Direction, channel: u16, name: Option<&str>) -> CommandOutcome {
        self.run(|device| Command::SetChannelName { device, direction, channel, name: name.map(str::to_string) })
    }

    pub fn set_sample_rate(&self, sample_rate: u32) -> CommandOutcome {
        self.run(|device| Command::SetSampleRate { device, sample_rate })
    }

    pub fn set_encoding(&self, encoding: u8) -> CommandOutcome {
        self.run(|device| Command::SetEncoding { device, encoding })
    }

    pub fn set_latency(&self, latency_us: u32) -> CommandOutcome {
        self.run(|device| Command::SetLatency { device, latency_us })
    }

    pub fn set_aes67(&self, enabled: bool) -> CommandOutcome {
        self.run(|device| Command::SetAes67 { device, enabled })
    }

    pub fn set_preferred_leader(&self, enabled: bool) -> CommandOutcome {
        self.run(|device| Command::SetPreferredLeader { device, enabled })
    }

    pub fn identify(&self) -> CommandOutcome {
        self.run(|device| Command::Identify { device })
    }

    fn channel(&self, direction: Direction, number: u16) -> Option<ChannelHandle> {
        let d = self.snapshot()?;
        let map = match direction {
            Direction::Tx => &d.tx,
            Direction::Rx => &d.rx,
        };
        map.contains_key(&number).then(|| ChannelHandle { device: self.clone(), direction, number })
    }

    pub fn tx(&self, number: u16) -> Option<ChannelHandle> {
        self.channel(Direction::Tx, number)
    }

    pub fn rx(&self, number: u16) -> Option<ChannelHandle> {
        self.channel(Direction::Rx, number)
    }

    /// A TX channel by its current name, or its factory name.
    pub fn tx_by_name(&self, name: &str) -> Option<ChannelHandle> {
        let d = self.snapshot()?;
        let c = d.tx.values().find(|c| c.name == name || c.default_name.as_deref() == Some(name))?;
        Some(ChannelHandle { device: self.clone(), direction: Direction::Tx, number: c.number })
    }
}

/// One channel on one device, by reference. Same rules as [`DeviceHandle`].
#[derive(Clone, Debug)]
pub struct ChannelHandle {
    device: DeviceHandle,
    direction: Direction,
    number: u16,
}

impl ChannelHandle {
    pub fn device(&self) -> DeviceHandle {
        self.device.clone()
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }

    pub fn number(&self) -> u16 {
        self.number
    }

    pub fn snapshot(&self) -> Option<Channel> {
        let d = self.device.snapshot()?;
        let map = match self.direction {
            Direction::Tx => d.tx,
            Direction::Rx => d.rx,
        };
        map.get(&self.number).cloned()
    }

    /// The route on this channel (RX only).
    pub fn subscription(&self) -> Option<Subscription> {
        if self.direction != Direction::Rx {
            return None;
        }
        self.device.snapshot()?.subscriptions.into_iter().find(|s| s.rx_channel == self.number)
    }

    /// `None` resets to the factory name.
    pub fn rename(&self, name: Option<&str>) -> CommandOutcome {
        self.device.set_channel_name(self.direction, self.number, name)
    }

    /// Route `tx_channel@tx_device` into this receive channel.
    pub fn subscribe_to(&self, tx_device: &str, tx_channel: &str) -> CommandOutcome {
        if self.direction != Direction::Rx {
            let c = Command::Subscribe {
                rx_device: self.device.name(),
                rx_channel: self.number,
                tx_device: tx_device.to_string(),
                tx_channel: tx_channel.to_string(),
            };
            return outcome(c, false, "only a receive channel can subscribe");
        }
        self.device.subscribe(self.number, tx_device, tx_channel)
    }

    pub fn unsubscribe(&self) -> CommandOutcome {
        if self.direction != Direction::Rx {
            let c = Command::Unsubscribe { rx_device: self.device.name(), rx_channel: self.number };
            return outcome(c, false, "only a receive channel has a subscription");
        }
        self.device.unsubscribe(self.number)
    }
}

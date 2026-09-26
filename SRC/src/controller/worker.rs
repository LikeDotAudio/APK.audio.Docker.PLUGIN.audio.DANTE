// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! One device's worker: its queue, its interrogation, its commands.
//!
//! Everything a device is asked happens here, one thing at a time, so a
//! command and the re-read that follows it can never interleave with another
//! command to the same box — and a box that times out delays nobody else.

use super::io::{DeviceIo, IoError, Parts, Target};
use super::registry::{Job, Reading};
use super::{CURRENT_WORKER, Inner, now_secs, outcome};
use crate::hooks::Event;
use crate::model::{Command, CommandOutcome, Direction, Flow};
use crate::protocol::Page;
use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Weak};

/// Channels per ARC page — the reference controller asks 16 at a time.
const PAGE_CHANNELS: u16 = 16;
/// A device claiming more pages than this is lying or broken.
const MAX_PAGES: u16 = 256;

/// The worker loop. Queued refreshes are MERGED (a burst of notifications
/// costs one interrogation); commands keep their order.
pub(super) fn run(weak: Weak<Inner>, id: u64, rx: Receiver<Job>) {
    if let Some(inner) = weak.upgrade() {
        let key = Arc::as_ptr(&inner) as usize;
        CURRENT_WORKER.with(|c| c.set(Some((key, id))));
    }
    let mut pending: VecDeque<Job> = VecDeque::new();
    loop {
        let job = match pending.pop_front() {
            Some(j) => j,
            None => match rx.recv() {
                Ok(j) => j,
                Err(_) => break,
            },
        };
        match job {
            Job::Stop => break,
            Job::Interrogate(mut parts) => {
                while let Ok(next) = rx.try_recv() {
                    match next {
                        Job::Interrogate(p) => parts = parts.union(p),
                        Job::Stop => return,
                        other => pending.push_back(other),
                    }
                }
                let Some(inner) = weak.upgrade() else { break };
                // Failures were already emitted as ControlError.
                let _ = inner.interrogate(id, parts);
            }
            Job::Command(command, reply) => {
                let Some(inner) = weak.upgrade() else { break };
                let result = inner.run_command(id, command);
                if let Some(reply) = reply {
                    let _ = reply.send(result);
                }
            }
        }
    }
}

/// Read every page of a paged list. Pages are numbered 0, 1, 2 … (16
/// channels each on ARC). The device's own "more pages" flag is honoured; a
/// device that does not set it is read until `expected` items have arrived,
/// a page comes back empty, or the count says there cannot be more.
pub(super) fn paged<T>(
    expected: u16,
    mut fetch: impl FnMut(u16) -> Result<Page<T>, IoError>,
) -> Result<Vec<T>, IoError> {
    let pages_hint = expected.div_ceil(PAGE_CHANNELS).max(1);
    let mut out = Vec::new();
    for page in 0..MAX_PAGES {
        // Some devices refuse a page past the end instead of answering empty;
        // once the count is satisfied that is the end, not a failure.
        let p = match fetch(page) {
            Ok(p) => p,
            Err(_) if page > 0 && expected > 0 && out.len() >= expected as usize => break,
            Err(e) => return Err(e),
        };
        let n = p.items.len();
        out.extend(p.items);
        if n == 0 {
            break;
        }
        if expected > 0 && out.len() >= expected as usize {
            break;
        }
        if p.more {
            continue;
        }
        if page + 1 >= pages_hint || out.len() >= expected as usize {
            break;
        }
    }
    Ok(out)
}

/// Most flows a device holds per direction (every capture and upstream's
/// checks cap flow ids at 32).
const MAX_FLOW_ID: u16 = 32;

/// Read every page of a device's flows. Flows page by ID: the first page
/// starts at flow 1, each next page after the highest id the last one
/// returned — upstream's `starting_flow = max(page ids) + 1`. A fixed
/// 16-wide window would skip flows whenever a page holds fewer than 16 (a
/// modern RX status page is bounded by datagram size, not by slots). Stops
/// when the device says no more, a page is empty, or ids stop advancing.
pub(super) fn flow_pages(
    mut fetch: impl FnMut(u16) -> Result<Page<Flow>, IoError>,
) -> Result<Vec<Flow>, IoError> {
    let mut out: Vec<Flow> = Vec::new();
    let mut start = 1u16;
    loop {
        let p = fetch(start)?;
        let top = p.items.iter().map(|f| f.id).max();
        for f in p.items {
            if !out.iter().any(|o| o.id == f.id) {
                out.push(f);
            }
        }
        match top {
            Some(top) if p.more && top >= start && top < MAX_FLOW_ID => start = top + 1,
            _ => break,
        }
    }
    out.sort_by_key(|f| f.id);
    Ok(out)
}

/// Record one step's result into the reading. Returns the value, and whether
/// the device is unreachable (the caller then stops asking).
fn step<T>(r: &mut Reading, what: &str, res: Result<T, IoError>) -> (Option<T>, bool) {
    match res {
        Ok(v) => {
            r.reached = true;
            (Some(v), false)
        }
        Err(e) => {
            r.errors.push(format!("{what}: {e}"));
            (None, e.is_unreachable())
        }
    }
}

/// Interrogate `parts` of a device, in the contract's order.
pub(super) fn read(io: &dyn DeviceIo, t: &Target, parts: Parts, known: (u16, u16)) -> Reading {
    let mut r = Reading::default();
    macro_rules! ask {
        ($what:expr, $call:expr) => {{
            let (v, dead) = step(&mut r, $what, $call);
            if dead {
                return r;
            }
            v
        }};
    }
    if parts.count || parts.tx || parts.rx {
        r.counts = ask!("channel count", io.channel_count(t));
    }
    if parts.identity {
        r.identity = ask!("device info", io.device_info(t));
    }
    if parts.name {
        r.name = ask!("device name", io.device_name(t));
    }
    if parts.settings {
        r.settings = ask!("settings", io.settings(t));
    }
    let (tx_count, rx_count) = r.counts.unwrap_or(known);
    if parts.tx {
        r.tx = if tx_count == 0 && r.counts.is_some() {
            Some(Vec::new())
        } else {
            ask!("tx channels", paged(tx_count, |p| io.tx_channels(t, p)))
        };
        if r.tx.as_ref().is_some_and(|tx| !tx.is_empty()) {
            // Labels are a nicety: a device that refuses them still has channels.
            let names = ask!("tx channel names", paged(tx_count, |p| io.tx_channel_names(t, p)));
            let names: BTreeMap<u16, String> = names.unwrap_or_default().into_iter().collect();
            for c in r.tx.iter_mut().flatten() {
                if let Some(label) = names.get(&c.number).filter(|l| !l.is_empty() && **l != c.name) {
                    if c.default_name.is_none() {
                        c.default_name = Some(c.name.clone());
                    }
                    c.name = label.clone();
                }
            }
        }
    }
    if parts.rx {
        r.rx = if rx_count == 0 && r.counts.is_some() {
            Some(Vec::new())
        } else {
            ask!("rx channels", paged(rx_count, |p| io.rx_channels(t, p)))
        };
    }
    if parts.flows {
        let tx = ask!("tx flows", flow_pages(|start| io.tx_flows(t, start)));
        let rx = ask!("rx flows", flow_pages(|start| io.rx_flows(t, start)));
        if let (Some(mut tx), Some(rx)) = (tx, rx) {
            tx.extend(rx);
            r.flows = Some(tx);
        }
    }
    if parts.clock {
        r.clock = ask!("clock", io.clock(t)).flatten();
    }
    r
}

/// What to read again after a command succeeded.
fn affected(command: &Command) -> Parts {
    let mut p = Parts::NONE;
    match command {
        Command::Subscribe { .. } | Command::Unsubscribe { .. } => {
            p.rx = true;
            p.flows = true;
        }
        Command::SetDeviceName { .. } => p.name = true,
        Command::SetChannelName { direction: Direction::Tx, .. } => p.tx = true,
        Command::SetChannelName { direction: Direction::Rx, .. } => p.rx = true,
        Command::SetSampleRate { .. } | Command::SetEncoding { .. } | Command::SetLatency { .. } => {
            p.settings = true;
            p.tx = true;
            p.flows = true;
        }
        Command::SetAes67 { .. } => {
            p.settings = true;
            p.flows = true;
        }
        Command::SetPreferredLeader { .. } => p.clock = true,
        Command::Identify { .. } => {}
        Command::Refresh { .. } => p = Parts::ALL,
    }
    p
}

impl Inner {
    fn target(&self, id: u64) -> Option<(Target, (u16, u16))> {
        let reg = self.lock();
        let d = reg.device(id)?;
        let addr = d.primary_address()?;
        let arc_version = d.txt.get("arc").and_then(|t| t.get("arcp_vers")).cloned();
        let target = Target { name: d.name.clone(), addr, arc_port: d.endpoints.arc_port, arc_version };
        Some((target, (d.tx_count, d.rx_count)))
    }

    /// Read `parts`, fold them in, emit what changed. Returns the first error
    /// when the device could not be reached at all.
    pub(super) fn interrogate(&self, id: u64, parts: Parts) -> Result<(), String> {
        let Some((t, known)) = self.target(id) else {
            return Err("device has no address yet".into());
        };
        let reading = read(self.io.as_ref(), &t, parts, known);
        let reached = reading.reached;
        let errors = reading.errors.clone();
        let (events, absorbed, start_metering) = {
            let mut reg = self.lock();
            let (events, mut absorbed) = reg.apply(id, reading, now_secs());
            if let Some(a) = absorbed.as_mut() {
                Self::stop_entry(a);
            }
            let start = self.config.metering
                && reached
                && reg.entries.get_mut(&id).is_some_and(|e| !std::mem::replace(&mut e.metering_started, true));
            (events, absorbed, start)
        };
        drop(absorbed);
        if !errors.is_empty() {
            self.hooks.emit(&Event::ControlError { device: t.name.clone(), detail: errors.join("; ") });
        }
        self.emit_all(&events);
        if start_metering {
            if let Some((t, _)) = self.target(id) {
                if let Err(e) = self.io.start_metering(&t) {
                    self.hooks.emit(&Event::ControlError { device: t.name, detail: format!("metering: {e}") });
                }
            }
        }
        if reached || errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    /// A route is carried by a flow on BOTH ends: the receiver's RX flow and
    /// the transmitter's (unicast) TX flow. The receiver re-reads its own
    /// side in `affected`; the transmitter's side changed too, so its flows
    /// are queued for re-reading on ITS worker (never inline — that worker
    /// may be busy, and waiting on it here could deadlock two devices routing
    /// to each other). `before` is the receiver as it was before the command:
    /// an unsubscribe names its old transmitter only there.
    fn reread_transmitter_flows(&self, before: &crate::model::Device, command: &Command) {
        let (rx_channel, new_tx) = match command {
            Command::Subscribe { rx_channel, tx_device, .. } => (*rx_channel, Some(tx_device.as_str())),
            Command::Unsubscribe { rx_channel, .. } => (*rx_channel, None),
            _ => return,
        };
        let old_tx = before.subscriptions.iter().find(|s| s.rx_channel == rx_channel).map(|s| s.tx_device.as_str());
        let mut names: Vec<&str> = [old_tx, new_tx].into_iter().flatten().filter(|n| *n != before.name && *n != ".").collect();
        names.dedup();
        let ids: Vec<u64> = {
            let reg = self.lock();
            names.iter().filter_map(|n| reg.id_of(n)).collect()
        };
        for id in ids {
            self.enqueue(id, Job::Interrogate(Parts { flows: true, ..Parts::NONE }));
        }
    }

    /// Veto, wire, re-read, report. Always emits `CommandCompleted`.
    pub(super) fn run_command(&self, id: u64, command: Command) -> CommandOutcome {
        let result = self.run_command_inner(id, command);
        self.hooks.emit(&Event::CommandCompleted(result.clone()));
        result
    }

    fn run_command_inner(&self, id: u64, command: Command) -> CommandOutcome {
        let snapshot = self.lock().device(id).cloned();
        let Some(device) = snapshot else {
            return outcome(command, false, "device is gone");
        };
        if let Err(why) = self.hooks.check(&command, Some(&device)) {
            return outcome(command, false, format!("vetoed by {why}"));
        }
        // Cheap sanity before the wire: a channel the device does not have.
        match &command {
            Command::Subscribe { rx_channel, .. } | Command::Unsubscribe { rx_channel, .. }
                if *rx_channel == 0 || (device.rx_count > 0 && *rx_channel > device.rx_count) =>
            {
                let detail = format!("{} has no rx channel {rx_channel}", device.name);
                return outcome(command, false, detail);
            }
            Command::Subscribe { tx_channel, tx_device, .. } if tx_channel.is_empty() || tx_device.is_empty() => {
                return outcome(command, false, "subscribe needs a tx channel and a tx device");
            }
            _ => {}
        }
        if let Command::Refresh { .. } = command {
            return match self.interrogate(id, Parts::ALL) {
                Ok(()) => outcome(command, true, "refreshed"),
                Err(e) => outcome(command, false, e),
            };
        }
        let Some((t, _)) = self.target(id) else {
            return outcome(command, false, "device has no address yet");
        };
        // Conmon writes are not answered, they are PUBLISHED: listen for the
        // device's next publication before sending, so it cannot slip past.
        let confirm = self.io.confirmed_by_notification(&command).then(|| {
            let (tx, rx) = std::sync::mpsc::channel();
            self.confirmations.lock().unwrap_or_else(|p| p.into_inner()).insert(id, tx);
            rx
        });
        let sent = self.io.execute(&t, &command);
        let detail = match (&sent, confirm) {
            (Ok(()), Some(rx)) => {
                let heard = rx.recv_timeout(self.config.request_timeout).is_ok();
                self.confirmations.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                if heard { "success (confirmed)" } else { "sent, unconfirmed" }
            }
            (_, Some(_)) => {
                self.confirmations.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                "success"
            }
            _ => "success",
        };
        match sent {
            Ok(()) => {
                let reread = affected(&command);
                if !reread.is_empty() {
                    let _ = self.interrogate(id, reread);
                }
                self.reread_transmitter_flows(&device, &command);
                outcome(command, true, detail)
            }
            Err(e) => {
                let detail = e.to_string();
                let events = {
                    let mut reg = self.lock();
                    match reg.entries.get_mut(&id) {
                        Some(entry) => {
                            let before = entry.device.clone();
                            entry.device.last_error = Some(detail.clone());
                            super::registry::diff(&before, &entry.device)
                        }
                        None => Vec::new(),
                    }
                };
                self.hooks.emit(&Event::ControlError { device: t.name.clone(), detail: detail.clone() });
                self.emit_all(&events);
                outcome(command, false, detail)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paging_follows_more_then_the_count() {
        let pages = |sizes: Vec<(usize, bool)>| {
            move |p: u16| -> Result<Page<u16>, IoError> {
                let (n, more) = sizes.get(p as usize).copied().unwrap_or((0, false));
                Ok(Page { items: (0..n as u16).map(|i| p * 16 + i).collect(), more })
            }
        };
        // Count unknown (flows): the more flag drives.
        assert_eq!(paged(0, pages(vec![(16, true), (4, false)])).unwrap().len(), 20);
        // Count satisfied: no wasted request, even if the parser says "more".
        assert_eq!(paged(16, pages(vec![(16, true), (4, false)])).unwrap().len(), 16);
        // A refusal past the end, once the count is met, is the end.
        let refuse = |p: u16| -> Result<Page<u16>, IoError> {
            if p == 0 { Ok(Page { items: (0..16).collect(), more: true }) } else { Err(IoError::Refused("no".into())) }
        };
        assert_eq!(paged(16, refuse).unwrap().len(), 16);
        assert!(paged(32, refuse).is_err());
        // No flag: the count decides.
        assert_eq!(paged(32, pages(vec![(16, false), (16, false), (16, false)])).unwrap().len(), 32);
        // An empty page ends it however many were promised.
        assert_eq!(paged(64, pages(vec![(16, false)])).unwrap().len(), 16);
    }
}

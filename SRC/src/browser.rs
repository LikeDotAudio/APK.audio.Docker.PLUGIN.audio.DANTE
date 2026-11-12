// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The mDNS half of the controller: hear Dante devices announce themselves and
//! hand each observation to the controller as a [`model::Advertisement`].
//!
//! The browser only *listens*. It never transmits anything to a device, holds
//! no device state beyond "what did I last forward for this instance", and
//! knows nothing about MQTT. Everything interesting (interrogation, identity
//! merging, presence) happens downstream in the controller; this file's job is
//! to turn mdns-sd's events into two plain shapes that are testable without a
//! network — which is why the conversion is the pure [`advertisement_from`] /
//! [`removal_from`] pair and [`Browser`] is only the plumbing around them.
//!
//! # The services
//!
//! Dante uses Audinate's proprietary DNS-SD service types. One device
//! advertises SEVERAL of them, all under the same instance name (its Dante
//! device name), plus one `_netaudio-chan` instance PER TRANSMIT CHANNEL:
//!
//! | Service type | Tag | Instance name | Meaning |
//! |---|---|---|---|
//! | `_netaudio-arc._udp` | `arc` | `Desk` | Audinate Routing Control — the control endpoint (ARC port, 4440) and the only service carrying identity |
//! | `_netaudio-cmc._udp` | `cmc` | `Desk` | Conmon control (8800); carries the device id |
//! | `_netaudio-dbc._udp` | `dbc` | `Desk` | Device browsing/config |
//! | `_netaudio-chan._udp` | `chan` | `Ch10@Desk` | One per TX channel: `{channel}@{device}` |
//! | `_dantevideo._udp` | `video` | `Desk` | Dante AV video endpoints |
//!
//! The device name is the join key for all of them — the controller folds
//! `arc`, `cmc`, `dbc`, `video` and every `chan` into one device. The device
//! name is what Dante Controller shows and what an operator renames
//! deliberately; addresses are DHCP's business and must not decide identity.
//!
//! # TXT keys that matter
//!
//! Keys are lower-cased here (DNS-SD keys are case-insensitive, RFC 6763 §6.4);
//! values are passed through verbatim, including any quotes a device puts in
//! them (`router_info="\"Dante Via\""` is literally quoted on the wire — the
//! upstream Python compares against the quoted form).
//!
//! | Key | Service | Meaning |
//! |---|---|---|
//! | `mf` | arc, cmc | Manufacturer as the device claims it (`mf=PreSonus`). Not the OUI vendor — an OEM module in someone else's chassis makes them differ. |
//! | `model` | arc, cmc | Model id — an opaque code (`_0000000000000e01`), not a product name |
//! | `router_info` | arc | The Dante platform (`Audinate DCM`, `Brooklyn II`…); `"Dante Via"` identifies Dante Via |
//! | `router_debug` | arc | Build tag (`Build :702`) |
//! | `router_vers` | arc | Router (firmware) protocol version, e.g. `4.0.2` |
//! | `arcp_vers`, `arcp_min` | arc | ARC protocol version / minimum; upstream switches to the "modern ARC" subscription records when `arcp_vers=2.8.15` |
//! | `id` | cmc | Device id: the MAC then `0000` (`000a9202775b0000` = `00:0a:92:02:77:5b`); see [`mac_from_cmc_id`] |
//! | `server_vers` | cmc | Conmon server version |
//! | `cmcp_vers`, `cmcp_min` | cmc | Conmon protocol version / minimum |
//! | `process` | cmc | Conmon process id (0 on hardware) |
//! | `channels` | cmc | Hex capability word (`0x6000017f`) — not a channel count |
//! | `id` | chan | The channel NUMBER (1-based) — same key as cmc, different meaning |
//! | `rate` | chan (arc on some) | Sample rate in Hz, `48000` |
//! | `enc` / `en` | chan | Encoding (bit depth: 16/24/32). Some firmware sends only one of the two — read `enc`, fall back to `en` |
//! | `latency_ns` | chan (arc on some) | Configured latency in NANOSECONDS (`1000000` = 1 ms) |
//! | `fpp` | chan | Frames per packet, `max,min` (`32,2`) |
//! | `nchan` | chan | Channels per flow |
//! | `nred` | chan | Redundancy (flows per channel) |
//! | `pcm` | chan | PCM capability (`3 e`), when the device reports one |
//! | `default` | chan | Present with an empty value on the bench unit; meaning unconfirmed (not relied on) |
//! | `txtvers`, `dbcp`, `dbcp1` | chan | TXT schema version / dbc protocol words |
//!
//! Observed on the bench (a PreSonus Metro16-DANTE2AVB, passive browse):
//! every service resolves to `hostname=Metro16D-02775b.local` — the FACTORY
//! name plus the MAC tail, not the current device name. The hostname
//! therefore survives a rename and the instance name does not: identity is the
//! instance's device name, the hostname is only an address hint.
//!
//! Only `arc` (and `cmc`) carry `mf`/`model`; `chan` advertisements carry
//! none. Consumers must keep the best identity seen so far and never let a
//! later channel advertisement blank it back to "Unknown" — an earlier version
//! of this agent did exactly that.
//!
//! # Credits
//!
//! The service list, the TXT key meanings and the `Ch@Device` convention were
//! cross-checked against `netaudio` (`dante/browser.py`, `const.py`,
//! `application.py`, `virtual_device.py`), released into the public domain
//! under the Unlicense.

use crate::model::{Advertisement, DeviceKey};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Every service type browsed, with its short tag. Order is cosmetic.
pub const SERVICES: [(&str, &str); 5] = [
    ("_netaudio-arc._udp.local.", "arc"),
    ("_netaudio-cmc._udp.local.", "cmc"),
    ("_netaudio-dbc._udp.local.", "dbc"),
    ("_netaudio-chan._udp.local.", "chan"),
    ("_dantevideo._udp.local.", "video"),
];

/// How often the plumbing threads look up from a blocking receive to check
/// whether [`Browser::stop`] was called. Bounds how long `stop()` can block.
const POLL: Duration = Duration::from_millis(250);

/// The short tag for a service type: `_netaudio-arc._udp.local.` -> `arc`.
///
/// Unknown types still get a readable tag (the first label, minus its leading
/// underscore and any `netaudio-` prefix) rather than being dropped.
pub fn service_tag(service_type: &str) -> String {
    if let Some((_, tag)) = SERVICES.iter().find(|(t, _)| t.eq_ignore_ascii_case(service_type)) {
        return (*tag).to_string();
    }
    let first = service_type.split('.').next().unwrap_or(service_type);
    let first = first.trim_start_matches('_');
    first.strip_prefix("netaudio-").unwrap_or(first).to_string()
}

/// The full service type for a short tag (`arc` -> `_netaudio-arc._udp.local.`).
pub fn service_type(tag: &str) -> Option<&'static str> {
    SERVICES.iter().find(|(_, t)| *t == tag).map(|(ty, _)| *ty)
}

/// Split a Dante mDNS instance name into (device, channel).
///
/// `_netaudio-chan` advertises ONE SERVICE PER CHANNEL, named
/// `Ch10@Metro16-DANTE2AVB`. Taking those at face value produced sixteen rows
/// for a single sixteen-channel interface — technically accurate, operationally
/// useless. The device is the part after `@`; the channel is counted instead.
///
/// The split is on the LAST `@`: a Dante device name is restricted to letters,
/// digits and `-`, so it can never contain one, while channel labels are far
/// more permissive. An instance with an empty side (`@Desk`, `Ch1@`) is not a
/// channel advertisement and is returned whole.
pub fn split_instance(instance: &str) -> (String, Option<String>) {
    match instance.rsplit_once('@') {
        Some((channel, device)) if !channel.is_empty() && !device.is_empty() => {
            (device.to_string(), Some(channel.to_string()))
        }
        _ => (instance.to_string(), None),
    }
}

/// The instance part of an mDNS fullname: `Ch10@Desk._netaudio-chan._udp.local.`
/// -> `Ch10@Desk`.
///
/// Strips the known service-type suffix when the tag names one (exact, so a
/// channel label containing `._` survives); otherwise falls back to cutting at
/// the first `._`, which is what the old browse loop did for everything.
pub fn instance_of(service_tag: &str, fullname: &str) -> String {
    if let Some(ty) = service_type(service_tag) {
        let suffix_len = ty.len() + 1; // ".{type}"
        if fullname.len() > suffix_len {
            let cut = fullname.len() - suffix_len;
            if fullname.is_char_boundary(cut)
                && fullname[cut..].starts_with('.')
                && fullname[cut + 1..].eq_ignore_ascii_case(ty)
            {
                return fullname[..cut].to_string();
            }
        }
    }
    fullname
        .split_once("._")
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| fullname.trim_end_matches('.').to_string())
}

/// The device a fullname belongs to — what a `Removed` event must carry, since
/// mdns-sd's `ServiceRemoved` gives only (type, fullname) and no TXT/host.
pub fn device_of(service_tag: &str, fullname: &str) -> DeviceKey {
    split_instance(&instance_of(service_tag, fullname)).0
}

/// Build a `Resolved` advertisement from the pieces of one mDNS resolution.
///
/// Pure, so the whole naming convention is testable with byte-free fixtures.
/// Normalisation done here, so every consumer sees the same shape:
/// - `hostname` loses its trailing dot (`Desk.local.` -> `Desk.local`);
/// - `addresses` are deduplicated and ordered IPv4 first, then by value —
///   mdns-sd hands them over in a `HashSet`, and a random order would make two
///   identical resolutions look different downstream;
/// - TXT keys are lower-cased; on a case-only duplicate the first wins.
pub fn advertisement_from(
    service_tag: &str,
    fullname: &str,
    hostname: &str,
    addrs: impl IntoIterator<Item = IpAddr>,
    port: u16,
    txt: impl IntoIterator<Item = (String, String)>,
) -> Advertisement {
    let instance = instance_of(service_tag, fullname);
    let (device, channel) = split_instance(&instance);
    let mut addresses: Vec<IpAddr> = addrs.into_iter().collect();
    addresses.sort_by_key(|a| (a.is_ipv6(), *a));
    addresses.dedup();
    let mut map = BTreeMap::new();
    for (k, v) in txt {
        let k = k.to_ascii_lowercase();
        if k.is_empty() {
            continue; // upstream skips empty keys too
        }
        map.entry(k).or_insert(v);
    }
    Advertisement::Resolved {
        service: service_tag.to_string(),
        fullname: fullname.to_string(),
        device,
        channel,
        hostname: hostname.trim_end_matches('.').to_string(),
        addresses,
        port,
        txt: map,
    }
}

/// Build a `Removed` advertisement from mdns-sd's `ServiceRemoved(type, fullname)`.
///
/// The device is derived from the fullname because that is all a removal
/// carries. A device has gone only when the LAST of its instances — `arc`,
/// `cmc`, `dbc`, every channel — has been removed (by goodbye packet or a
/// lapsed TTL); counting that down is the controller's job, not ours.
pub fn removal_from(service_tag: &str, fullname: &str) -> Advertisement {
    Advertisement::Removed {
        service: service_tag.to_string(),
        fullname: fullname.to_string(),
        device: device_of(service_tag, fullname),
    }
}

/// The MAC address inside a `cmc` TXT `id` (`000a9202775b0000` ->
/// `00:0a:92:02:77:5b`): the first six of its eight bytes. mDNS carries no
/// hardware address otherwise, so this is the cheapest reliable MAC a Dante
/// device offers. `None` unless it is exactly 16 hex digits.
pub fn mac_from_cmc_id(id: &str) -> Option<[u8; 6]> {
    let id = id.trim();
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(id.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(mac)
}

/// One mdns-sd event -> at most one advertisement. `SearchStarted`,
/// `ServiceFound` (not yet resolved) and `SearchStopped` carry nothing the
/// controller can use.
fn convert(tag: &str, event: ServiceEvent) -> Option<Advertisement> {
    match event {
        ServiceEvent::ServiceResolved(info) => {
            let txt = info.get_properties().iter().map(|p| {
                // Lossy, not `val_str()`: that returns "" for non-UTF-8, which
                // would silently erase a value rather than show it mangled.
                let v = p.val().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                (p.key().to_string(), v)
            });
            Some(advertisement_from(
                tag,
                info.get_fullname(),
                info.get_hostname(),
                info.get_addresses().iter().map(|a| a.to_ip_addr()),
                info.get_port(),
                txt,
            ))
        }
        ServiceEvent::ServiceRemoved(_, fullname) => Some(removal_from(tag, &fullname)),
        _ => None,
    }
}

/// Should `ad` be forwarded, given what was last forwarded per fullname?
///
/// A Dante box re-announces `arc`, `cmc`, `dbc` and every channel
/// continuously; mdns-sd mostly resolves again only when a record changes, but
/// cache refreshes and multi-interface hosts still repeat identical
/// resolutions. Dropping exact repeats here keeps a 64-channel desk from
/// waking the controller for nothing. A removal always goes through (and
/// forgets the instance), so a device that comes back is forwarded afresh.
fn is_news(last: &mut HashMap<String, Advertisement>, ad: &Advertisement) -> bool {
    match ad {
        Advertisement::Resolved { fullname, .. } => {
            if last.get(fullname) == Some(ad) {
                return false;
            }
            last.insert(fullname.clone(), ad.clone());
            true
        }
        Advertisement::Removed { fullname, .. } => {
            last.remove(fullname);
            true
        }
    }
}

/// A running mDNS browse of every Dante service type.
///
/// Dropping it stops it; [`Browser::stop`] does the same explicitly and is
/// idempotent.
pub struct Browser {
    daemon: ServiceDaemon,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Browser {
    /// Start browsing; advertisements arrive on `tx` until [`stop`](Self::stop)
    /// or until the receiving end is dropped.
    ///
    /// One forwarder thread per service type (mdns-sd gives one receiver per
    /// `browse`) fans into a single pump thread that converts and de-duplicates,
    /// so the order of events for one instance is preserved.
    pub fn start(tx: Sender<Advertisement>) -> Result<Browser, String> {
        let daemon = ServiceDaemon::new().map_err(|e| format!("could not start mDNS daemon: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let (inner_tx, inner_rx) = mpsc::channel::<(&'static str, ServiceEvent)>();
        let mut threads = Vec::new();
        let mut browsing = 0usize;
        for (stype, tag) in SERVICES {
            let receiver = match daemon.browse(stype) {
                Ok(r) => r,
                Err(e) => {
                    // One missing type is not fatal — the others still find devices.
                    apk_plugin_runner::elog!(warn, "   ⚠️  [DANTE] cannot browse {stype}: {e}");
                    continue;
                }
            };
            browsing += 1;
            let inner_tx = inner_tx.clone();
            let stop = stop.clone();
            threads.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match receiver.recv_timeout(POLL) {
                        Ok(ev) => {
                            if inner_tx.send((tag, ev)).is_err() {
                                break;
                            }
                        }
                        // Timeout or disconnect: the daemon has gone once
                        // its sender is dropped, and then there is nothing
                        // more to wait for.
                        Err(_) if receiver.is_disconnected() => break,
                        Err(_) => {}
                    }
                }
            }));
        }
        drop(inner_tx);
        if browsing == 0 {
            let _ = daemon.shutdown();
            return Err("could not browse any Dante service type".to_string());
        }
        {
            let stop = stop.clone();
            threads.push(std::thread::spawn(move || {
                let mut last: HashMap<String, Advertisement> = HashMap::new();
                while !stop.load(Ordering::Relaxed) {
                    let (tag, ev) = match inner_rx.recv_timeout(POLL) {
                        Ok(x) => x,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    let Some(ad) = convert(tag, ev) else { continue };
                    if is_news(&mut last, &ad) && tx.send(ad).is_err() {
                        // Nobody is listening any more; wind everything down.
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }));
        }
        Ok(Browser { daemon, stop, threads: Mutex::new(threads) })
    }

    /// Stop browsing and wait (at most about one poll interval) for the
    /// threads to finish. Safe to call more than once.
    pub fn stop(&self) {
        if self.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        for (stype, _) in SERVICES {
            let _ = self.daemon.stop_browse(stype);
        }
        let _ = self.daemon.shutdown();
        let threads = match self.threads.lock() {
            Ok(mut t) => std::mem::take(&mut *t),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for t in threads {
            let _ = t.join();
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// The bug this guards: a 16-channel interface produced 16 device rows.
    #[test]
    fn channel_advertisements_resolve_to_their_device() {
        assert_eq!(
            split_instance("Ch10@Metro16-DANTE2AVB"),
            ("Metro16-DANTE2AVB".to_string(), Some("Ch10".to_string()))
        );
        assert_eq!(split_instance("Metro16-DANTE2AVB"), ("Metro16-DANTE2AVB".to_string(), None));
        // Channel labels are free text; the device name never holds `@`.
        assert_eq!(
            split_instance("Kick In @ Stage@Y001-Yamaha-CL5-1a2b3c"),
            ("Y001-Yamaha-CL5-1a2b3c".to_string(), Some("Kick In @ Stage".to_string()))
        );
        // Degenerate halves are not channel advertisements.
        assert_eq!(split_instance("@Desk"), ("@Desk".to_string(), None));
        assert_eq!(split_instance("Ch1@"), ("Ch1@".to_string(), None));
    }

    #[test]
    fn service_types_map_to_short_tags_and_back() {
        assert_eq!(service_tag("_netaudio-arc._udp.local."), "arc");
        assert_eq!(service_tag("_netaudio-CHAN._udp.local."), "chan");
        assert_eq!(service_tag("_dantevideo._udp.local."), "video");
        assert_eq!(service_tag("_netaudio-xyz._udp.local."), "xyz");
        for (ty, tag) in SERVICES {
            assert_eq!(service_type(tag), Some(ty));
        }
        assert_eq!(service_type("nope"), None);
    }

    #[test]
    fn fullnames_reduce_to_instance_and_device() {
        let f = "Ch10@Metro16-DANTE2AVB._netaudio-chan._udp.local.";
        assert_eq!(instance_of("chan", f), "Ch10@Metro16-DANTE2AVB");
        assert_eq!(device_of("chan", f), "Metro16-DANTE2AVB");
        assert_eq!(device_of("arc", "AVIO-USB-0e5f21._netaudio-arc._udp.local."), "AVIO-USB-0e5f21");
        assert_eq!(device_of("video", "AV-HDMI-TX-12ab._dantevideo._udp.local."), "AV-HDMI-TX-12ab");
        // A channel label containing "._" survives the exact-suffix strip...
        assert_eq!(
            instance_of("chan", "Mix._L@Desk._netaudio-chan._udp.local."),
            "Mix._L@Desk"
        );
        // ...while an unknown tag falls back to the first "._".
        assert_eq!(instance_of("mystery", "Desk._foo._udp.local."), "Desk");
        assert_eq!(instance_of("arc", "Desk"), "Desk");
    }

    #[test]
    fn an_arc_resolution_carries_identity_and_normalised_fields() {
        let ad = advertisement_from(
            "arc",
            "Metro16-DANTE2AVB._netaudio-arc._udp.local.",
            "Metro16-DANTE2AVB.local.",
            [ip("fe80::21d:c1ff:fe0a:1b2c"), ip("169.254.12.7"), ip("169.254.12.7")],
            4440,
            kv(&[("MF", "PreSonus"), ("model", "_000000010000001a"), ("router_info", "\"Dante Via\""),
                ("arcp_vers", "2.8.15"), ("mf", "shadowed")]),
        );
        let Advertisement::Resolved { service, device, channel, hostname, addresses, port, txt, .. } = ad
        else {
            panic!("expected Resolved");
        };
        assert_eq!(service, "arc");
        assert_eq!(device, "Metro16-DANTE2AVB");
        assert_eq!(channel, None);
        assert_eq!(hostname, "Metro16-DANTE2AVB.local");
        assert_eq!(addresses, vec![ip("169.254.12.7"), ip("fe80::21d:c1ff:fe0a:1b2c")]);
        assert_eq!(port, 4440);
        assert_eq!(txt.get("mf").map(String::as_str), Some("PreSonus"));
        // Values verbatim, quotes included.
        assert_eq!(txt.get("router_info").map(String::as_str), Some("\"Dante Via\""));
    }

    #[test]
    fn a_chan_resolution_names_its_channel_and_keeps_its_audio_txt() {
        let ad = advertisement_from(
            "chan",
            "Ch10@Metro16-DANTE2AVB._netaudio-chan._udp.local.",
            "Metro16-DANTE2AVB.local.",
            [ip("10.0.0.21")],
            4455,
            kv(&[("txtvers", "2"), ("id", "10"), ("rate", "48000"), ("en", "24"),
                ("latency_ns", "1000000"), ("fpp", "32,2"), ("nchan", "8"), ("", "dropped")]),
        );
        let Advertisement::Resolved { device, channel, txt, .. } = ad else { panic!("expected Resolved") };
        assert_eq!(device, "Metro16-DANTE2AVB");
        assert_eq!(channel.as_deref(), Some("Ch10"));
        assert_eq!(txt.get("latency_ns").map(String::as_str), Some("1000000"));
        assert_eq!(txt.get("en").map(String::as_str), Some("24"));
        assert!(!txt.contains_key(""));
        // No identity on a channel advertisement — consumers must not blank it.
        assert!(!txt.contains_key("mf"));
    }

    /// Captured from a live PreSonus Metro16-DANTE2AVB (passive browse).
    #[test]
    fn real_cmc_txt_yields_the_device_mac() {
        let ad = advertisement_from(
            "cmc",
            "Metro16-DANTE2AVB._netaudio-cmc._udp.local.",
            "Metro16D-02775b.local.",
            [ip("44.44.44.152")],
            8800,
            kv(&[("channels", "0x6000017f"), ("cmcp_min", "1.0.0"), ("cmcp_vers", "1.2.0"),
                ("id", "000a9202775b0000"), ("mf", "PreSonus"), ("model", "_0000000000000e01"),
                ("process", "0"), ("server_vers", "4.0.0")]),
        );
        let Advertisement::Resolved { device, hostname, txt, .. } = ad else { panic!("expected Resolved") };
        // Hostname is the factory name + MAC tail; the device is the instance.
        assert_eq!(device, "Metro16-DANTE2AVB");
        assert_eq!(hostname, "Metro16D-02775b.local");
        let id = txt.get("id").map(String::as_str).unwrap_or_default();
        assert_eq!(mac_from_cmc_id(id), Some([0x00, 0x0a, 0x92, 0x02, 0x77, 0x5b]));
        assert_eq!(mac_from_cmc_id("16"), None); // a chan `id` is a channel number
        assert_eq!(mac_from_cmc_id("000a9202775b00zz"), None);
    }

    #[test]
    fn a_removal_carries_the_device_it_belongs_to() {
        assert_eq!(
            removal_from("chan", "Ch3@Desk-01._netaudio-chan._udp.local."),
            Advertisement::Removed {
                service: "chan".into(),
                fullname: "Ch3@Desk-01._netaudio-chan._udp.local.".into(),
                device: "Desk-01".into(),
            }
        );
        assert_eq!(
            removal_from("cmc", "Desk-01._netaudio-cmc._udp.local."),
            Advertisement::Removed {
                service: "cmc".into(),
                fullname: "Desk-01._netaudio-cmc._udp.local.".into(),
                device: "Desk-01".into(),
            }
        );
    }

    #[test]
    fn identical_resolutions_are_forwarded_once_until_removed() {
        let mut last = HashMap::new();
        let f = "Desk._netaudio-arc._udp.local.";
        let a = advertisement_from("arc", f, "Desk.local.", [ip("10.0.0.5")], 4440, kv(&[("mf", "Audinate")]));
        assert!(is_news(&mut last, &a));
        assert!(!is_news(&mut last, &a));
        // Address order from a HashSet must not make a repeat look new.
        let a2 = advertisement_from("arc", f, "Desk.local.", [ip("fe80::1"), ip("10.0.0.5")], 4440, kv(&[]));
        let a3 = advertisement_from("arc", f, "Desk.local.", [ip("10.0.0.5"), ip("fe80::1")], 4440, kv(&[]));
        assert!(is_news(&mut last, &a2));
        assert!(!is_news(&mut last, &a3));
        assert!(is_news(&mut last, &removal_from("arc", f)));
        assert!(is_news(&mut last, &a3));
    }

    /// Manual, passive sanity run on the real LAN (listens only, sends no
    /// control packet): `cargo test -p apkaudio-dante --lib browser -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs a LAN; passive mDNS only"]
    fn live_browse_prints_what_it_hears() {
        let (tx, rx) = mpsc::channel();
        let browser = Browser::start(tx).expect("mDNS daemon");
        let until = std::time::Instant::now() + Duration::from_secs(8);
        while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
            if let Ok(ad) = rx.recv_timeout(left) {
                println!("{ad:?}");
            }
        }
        browser.stop();
        browser.stop(); // idempotent
    }
}

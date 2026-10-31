// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Per-device leaves ([`DEVICE_KEYS`], [`CONTROL_KEYS`]) and the functions
//! that fill them; what the device says it is; its presence sighting.

use super::format::{dash, latency_ms_us};
use super::topics::MODULE;
use crate::model::{Device, Subscription};
use apkaudio_contracts::device_publish::Sighting;
use apkaudio_contracts::device_record::DeviceRecordStatus;
use apkaudio_contracts::presence;

/// Retained keys per Dante device.
/// `mac` and `vendor` are recovered, not advertised: Dante announces over mDNS,
/// which carries no hardware address, but a SLAAC IPv6 address holds the MAC in
/// its low 64 bits (or the ARP cache answers). `vendor` sits beside the
/// device's OWN `manufacturer` claim on purpose — `mf=PreSonus` is what the box
/// says, the OUI is what IEEE registered, and an OEM module in someone else's
/// chassis makes them differ.
pub const DEVICE_KEYS: [&str; 14] = [
    "device", "manufacturer", "model", "discovery", "services",
    "channels", "addresses", "mac", "vendor", "port", "hostname", "status",
    // `-1` while the device is advertising — see `apkaudio_contracts::presence`.
    "last_online", "online_since",
];

/// Retained keys per device that only the CONTROLLER knows — what ARC and
/// conmon answered. Scalars, beside the `snapshot` JSON, because a GUI panel
/// field binds one leaf to one string (`gui/dante/dante.json`). Additive: a
/// reader of [`DEVICE_KEYS`] sees nothing move.
pub const CONTROL_KEYS: [&str; 8] = [
    "rx_channels", "sample_rate", "encoding", "latency_ms", "clock_role",
    // `connected/subscribed` — e.g. `12/16`.
    "subscriptions",
    // `01←Ch1@Stagebox; 02←Ch2@Stagebox` — the device's receive routing as text.
    "routing",
    // How many flows (TX + RX) the device reported; detail under `Flow/`.
    "flows",
];

fn txt<'a>(device: &'a Device, service: &str, key: &str) -> Option<&'a str> {
    device.txt.get(service).and_then(|t| t.get(key)).map(String::as_str).filter(|s| !s.is_empty())
}

/// What the device says it is. The ARC answer when interrogation reached it;
/// the `arc` TXT (`mf=`) when it has not yet — so a device the controller
/// cannot talk to (read-only network, firewalled) still reads as today.
pub fn manufacturer_of(device: &Device) -> String {
    device
        .manufacturer
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| txt(device, "arc", "mf"))
        .unwrap_or("Unknown")
        .to_string()
}

/// The model — ARC's answer, else TXT `router_info`, else TXT `model`.
pub fn model_of(device: &Device) -> String {
    device
        .model
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| txt(device, "arc", "router_info"))
        .or_else(|| txt(device, "arc", "model"))
        .unwrap_or("Unknown")
        .to_string()
}

/// The per-device leaves, in [`DEVICE_KEYS`] order.
///
/// `advertised_channels` is how many `_netaudio-chan` instances mDNS named for
/// it — the count the old browse loop published, used until ARC answers with
/// the real TX count. `online_since` is the stamp from `presence::Presence`.
pub fn device_leaves(device: &Device, advertised_channels: usize, online_since: u64) -> Vec<(&'static str, String)> {
    let channels = if device.tx_count > 0 {
        device.tx_count.to_string()
    } else if advertised_channels > 0 {
        advertised_channels.to_string()
    } else {
        "-".to_string()
    };
    let addresses: Vec<String> = device.endpoints.addresses.iter().map(|a| a.to_string()).collect();
    let values = [
        device.name.clone(),
        manufacturer_of(device),
        model_of(device),
        "Dante (mDNS)".to_string(),
        device.endpoints.services.join(", "),
        channels,
        addresses.join(", "),
        dash(device.mac.as_deref()),
        dash(device.vendor.as_deref()),
        device.endpoints.arc_port.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string()),
        device.endpoints.hostname.clone(),
        if device.online { "identified" } else { "offline" }.to_string(),
        if device.online { presence::ONLINE_NOW.to_string() } else { device.last_seen.to_string() },
        online_since.to_string(),
    ];
    DEVICE_KEYS.iter().copied().zip(values).collect()
}

/// The [`CONTROL_KEYS`] leaves, in order. `-` for anything not yet read.
pub fn control_leaves(device: &Device) -> Vec<(&'static str, String)> {
    let num = |v: Option<u32>| v.map(|n| n.to_string()).unwrap_or_else(|| "-".to_string());
    let latency = device.settings.latency_us.map(latency_ms_us);
    let mut subs: Vec<&Subscription> = device.subscriptions.iter().collect();
    subs.sort_by_key(|s| s.rx_channel);
    let subscribed = subs.iter().filter(|s| s.status != crate::model::SubscriptionStatus::None).count();
    let connected = subs.iter().filter(|s| s.status.is_connected()).count();
    let routing: Vec<String> = subs
        .iter()
        .filter(|s| !s.tx_channel_name.is_empty())
        .map(|s| {
            let rx = if s.rx_channel_name.is_empty() { s.rx_channel.to_string() } else { s.rx_channel_name.clone() };
            format!("{rx}←{}@{}", s.tx_channel_name, s.tx_device)
        })
        .collect();
    let values = [
        if device.rx_count > 0 { device.rx_count.to_string() } else { "-".to_string() },
        num(device.settings.sample_rate),
        num(device.settings.encoding.map(u32::from)),
        latency.unwrap_or_else(|| "-".to_string()),
        dash(Some(device.clock.role.as_str())),
        if subscribed > 0 { format!("{connected}/{subscribed}") } else { "-".to_string() },
        if routing.is_empty() { "-".to_string() } else { routing.join("; ") },
        if device.flows.is_empty() && device.last_interrogated == 0 { "-".to_string() } else { device.flows.len().to_string() },
    ];
    CONTROL_KEYS.iter().copied().zip(values).collect()
}

/// The presence sighting for a device — identity is the Dante NAME, the join
/// key every advertisement folds into; the MAC is its serial once known.
pub fn sighting_of(device: &Device) -> Sighting {
    let channels = device.tx_count.max(device.tx.len() as u16);
    let mut sighting = Sighting::new(MODULE, &device.name)
        .class("Audio Interface")
        .made_by(&manufacturer_of(device), &model_of(device))
        .notes(&format!(
            "{channels} channel(s) @ {}; services: {}",
            device.endpoints.hostname,
            device.endpoints.services.join(", ")
        ))
        .status(DeviceRecordStatus::Identified);
    if let Some(mac) = device.mac.as_deref().filter(|m| !m.is_empty()) {
        sighting = sighting.serial(mac);
    }
    if let Some(fw) = device.firmware_version.as_deref().filter(|f| !f.is_empty()) {
        sighting = sighting.firmware(fw);
    }
    sighting
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::test_support::*;
    use crate::model::SubscriptionStatus;
    use std::collections::BTreeMap;

    #[test]
    fn device_leaves_keep_todays_shape() {
        let leaves: BTreeMap<_, _> = device_leaves(&desk(), 16, 1_700_000_000).into_iter().collect();
        assert_eq!(leaves.len(), DEVICE_KEYS.len());
        assert_eq!(leaves["manufacturer"], "Yamaha");
        assert_eq!(leaves["channels"], "64");
        assert_eq!(leaves["discovery"], "Dante (mDNS)");
        assert_eq!(leaves["services"], "arc, cmc");
        assert_eq!(leaves["port"], "4440");
        assert_eq!(leaves["status"], "identified");
        assert_eq!(leaves["last_online"], presence::ONLINE_NOW);
        assert_eq!(leaves["vendor"], "-");
    }

    #[test]
    fn control_leaves_summarise_settings_and_routing() {
        let mut d = desk();
        d.settings.sample_rate = Some(48000);
        d.settings.encoding = Some(24);
        d.settings.latency_us = Some(1000);
        d.clock.role = "follower".into();
        let mut unresolved = sub(2);
        unresolved.status = SubscriptionStatus::Unresolved;
        d.subscriptions = vec![unresolved, sub(1)];
        let leaves: BTreeMap<_, _> = control_leaves(&d).into_iter().collect();
        assert_eq!(leaves.len(), CONTROL_KEYS.len());
        assert_eq!(leaves["rx_channels"], "64");
        assert_eq!(leaves["sample_rate"], "48000");
        assert_eq!(leaves["latency_ms"], "1");
        assert_eq!(leaves["clock_role"], "follower");
        assert_eq!(leaves["subscriptions"], "1/2");
        assert_eq!(leaves["routing"], "01←Ch1@Stagebox; 02←Ch1@Stagebox");
        let bare: BTreeMap<_, _> = control_leaves(&Device::new("x")).into_iter().collect();
        assert!(bare.values().all(|v| v == "-"), "{bare:?}");
    }

    #[test]
    fn identity_falls_back_to_the_arc_txt_until_arc_answers() {
        let mut d = Device::new("Box");
        let mut t = BTreeMap::new();
        t.insert("mf".to_string(), "PreSonus".to_string());
        t.insert("router_info".to_string(), "Brooklyn II".to_string());
        d.txt.insert("arc".into(), t);
        assert_eq!(manufacturer_of(&d), "PreSonus");
        assert_eq!(model_of(&d), "Brooklyn II");
        assert_eq!(model_of(&Device::new("x")), "Unknown");
        // Before ARC, the channel count is the chan advertisements counted.
        let leaves: BTreeMap<_, _> = device_leaves(&d, 16, 0).into_iter().collect();
        assert_eq!(leaves["channels"], "16");
    }

    /// The presence document this plugin files (`Discovery/dante/{deviceId}`)
    /// is a DeviceRecord: it must survive the schema-generated type (which
    /// refuses a bad deviceId, protocol, status or timestamp), carry every key
    /// the schema REQUIRES and no key it does not declare. In the monorepo the
    /// schema file itself is read, so a schema change fails here; built alone
    /// (no `contracts/` above the repo) the typed round trip still runs.
    #[test]
    fn the_presence_document_is_a_contract_device_record() {
        use apkaudio_contracts::device_record::DeviceRecord;
        let mut d = desk();
        d.mac = Some("00:1d:c1:0a:0b:ff".into());
        d.firmware_version = Some("4.2.1".into());
        let record = sighting_of(&d).record(1_700_000_000_000).expect("a Dante sighting is a valid record");
        let doc = serde_json::to_value(&record).unwrap();
        let back: DeviceRecord = serde_json::from_value(doc.clone()).expect("round-trips the schema type");
        assert_eq!(serde_json::to_value(&back).unwrap(), doc);
        assert_eq!(doc["protocol"], "dante");
        assert_eq!(doc["serial"], "00:1d:c1:0a:0b:ff", "identity = MAC once known, never the IP");

        let schema = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../../contracts/schemas/DeviceRecord.schema.json");
        let Ok(text) = std::fs::read_to_string(&schema) else {
            eprintln!("(standalone: {} absent — typed check only)", schema.display());
            return;
        };
        let schema: serde_json::Value = serde_json::from_str(&text).unwrap();
        let fields = doc.as_object().unwrap();
        for key in schema["required"].as_array().unwrap() {
            assert!(fields.contains_key(key.as_str().unwrap()), "missing required {key}");
        }
        let declared = schema["properties"].as_object().unwrap();
        for key in fields.keys() {
            assert!(declared.contains_key(key), "{key} is not a DeviceRecord property");
        }
    }
}

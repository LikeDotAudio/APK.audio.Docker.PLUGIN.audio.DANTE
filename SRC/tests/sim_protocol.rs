// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator and the protocol codec, checked against EACH OTHER with no
//! sockets: every request the codec builds is fed to a `sim::DeviceState`,
//! and every reply the sim encodes is parsed by the codec. The two were
//! written independently from the same upstream captures, so agreement here
//! is evidence both read the wire the same way — and a disagreement names
//! exactly which layout one of them got wrong.

use apkaudio_dante::model::Direction;
use apkaudio_dante::protocol::{arc, conmon, subscription};
use apkaudio_dante::sim::{DeviceState, VirtualDeviceConfig};

fn device() -> DeviceState {
    DeviceState::new(
        &VirtualDeviceConfig::new("Stagebox", 40, 20)
            .with_subscription(1, "Kick", "Desk")
            .with_subscription(20, "02", "Stagebox"),
    )
}

fn ask(d: &mut DeviceState, bytes: &[u8]) -> Vec<u8> {
    d.handle(bytes).expect("the sim answers every request the codec builds")
}

#[test]
fn identity_reads_agree() {
    let mut d = device();
    let r = ask(&mut d, &arc::request_channel_count(1).bytes);
    assert_eq!(arc::parse_channel_count(&r).unwrap(), (40, 20));
    let r = ask(&mut d, &arc::request_device_name(2).bytes);
    assert_eq!(arc::parse_device_name(&r).unwrap(), "Stagebox");
    let r = ask(&mut d, &arc::request_device_info(3).bytes);
    let info = arc::parse_device_info(&r).expect("device info parses");
    assert_eq!(info.model_id.as_deref(), Some("APKSIM"), "{info:?}");
    let r = ask(&mut d, &arc::request_device_settings(4).bytes);
    let s = arc::parse_device_settings(&r).unwrap();
    assert_eq!(s.sample_rate, Some(48_000));
    assert_eq!(s.latency_us, Some(1_000));
}

#[test]
fn tx_pages_and_names_agree() {
    let mut d = device();
    let p0 = arc::parse_tx_channels(&ask(&mut d, &arc::request_tx_channels(1, 0).bytes)).unwrap();
    assert!(p0.more);
    assert_eq!(p0.items.len(), 32);
    assert_eq!(p0.items[0].number, 1);
    assert_eq!(p0.items[0].sample_rate, Some(48_000));
    let p1 = arc::parse_tx_channels(&ask(&mut d, &arc::request_tx_channels(2, 1).bytes)).unwrap();
    assert!(!p1.more);
    assert_eq!(p1.items.iter().map(|c| c.number).collect::<Vec<_>>(), (33..=40).collect::<Vec<_>>());

    let rename = arc::request_set_channel_name(5, Direction::Tx, 34, Some("Vox")).unwrap();
    arc::check(&ask(&mut d, &rename.bytes), rename.opcode).unwrap();
    let n1 = arc::parse_tx_channel_names(&ask(&mut d, &arc::request_tx_channel_names(6, 1).bytes)).unwrap();
    assert!(n1.items.contains(&(34, "Vox".to_string())), "{:?}", n1.items);

    let reset = arc::request_set_channel_name(7, Direction::Tx, 34, None).unwrap();
    arc::check(&ask(&mut d, &reset.bytes), reset.opcode).unwrap();
    assert_eq!(d.tx[33].name(), "34");
}

#[test]
fn rx_pages_and_routing_agree() {
    let mut d = device();
    let p0 = subscription::parse_rx_channels(&ask(&mut d, &subscription::request_rx_channels(1, 0).bytes), "Stagebox").unwrap();
    assert!(p0.more);
    assert_eq!(p0.items.len(), 16);
    assert_eq!(p0.items[0].tx_device.as_deref(), Some("Desk"));
    assert_eq!(p0.items[0].tx_channel.as_deref(), Some("Kick"));
    assert!(p0.items[0].channel.status.is_some_and(|s| s.is_connected()));
    let p1 = subscription::parse_rx_channels(&ask(&mut d, &subscription::request_rx_channels(2, 1).bytes), "Stagebox").unwrap();
    assert!(!p1.more);
    assert_eq!(p1.items.len(), 4);
    let all: Vec<_> = p0.items.into_iter().chain(p1.items).collect();
    let routes = subscription::subscriptions_of("Stagebox", &all);
    assert_eq!(routes.len(), 2, "{routes:?}");

    let sub = subscription::request_subscribe(3, 5, "Snare", "Desk").unwrap();
    subscription::parse_ack(&ask(&mut d, &sub.bytes)).unwrap();
    assert_eq!(d.subscriptions.get(&5), Some(&("Snare".to_string(), "Desk".to_string())));
    let unsub = subscription::request_unsubscribe(4, 5);
    subscription::parse_ack(&ask(&mut d, &unsub.bytes)).unwrap();
    assert!(!d.subscriptions.contains_key(&5));
}

#[test]
fn writes_agree() {
    let mut d = device();
    let r = arc::request_set_device_name(1, "Stagebox-2").unwrap();
    arc::check(&ask(&mut d, &r.bytes), r.opcode).unwrap();
    assert_eq!(d.name, "Stagebox-2");
    let r = arc::request_set_latency(2, 3_000);
    arc::check(&ask(&mut d, &r.bytes), r.opcode).unwrap();
    assert_eq!(d.latency_ns, 3_000_000);
}

#[test]
fn conmon_writes_and_publications_agree() {
    let mut d = device();
    let mac = [0x02, 1, 2, 3, 4, 5];
    let r = conmon::request_set_sample_rate(1, mac, 96_000).unwrap();
    let reply = ask(&mut d, &r.bytes);
    assert_eq!(d.sample_rate, 96_000);
    let s = conmon::parse_sample_rate_status(&reply).unwrap();
    assert_eq!(s.current, 96_000);
    assert!(s.available.contains(&48_000));
    assert_eq!(d.outbox.len(), 1, "the write is published, as real devices do");

    let r = conmon::request_set_encoding(2, mac, 32).unwrap();
    assert_eq!(conmon::parse_encoding_status(&ask(&mut d, &r.bytes)).unwrap().current, 32);

    let r = conmon::request_set_preferred_leader(3, mac, true);
    let clock = conmon::parse_clock_status(&ask(&mut d, &r.bytes)).unwrap();
    assert!(d.preferred_leader);
    assert_eq!(clock.preferred_leader, Some(true));

    let r = conmon::request_set_aes67(4, mac, true);
    let a = conmon::parse_aes67_status(&ask(&mut d, &r.bytes)).unwrap();
    assert!(d.aes67 && a.current && a.configured);

    let r = conmon::request_identify(5, mac);
    ask(&mut d, &r.bytes);
    assert_eq!(d.identify_count, 1);

    let r = conmon::request_lock_status(6, mac);
    assert!(!conmon::parse_lock_status(&ask(&mut d, &r.bytes)).unwrap());

    // Every publication parses as a notification naming this device.
    for packet in std::mem::take(&mut d.outbox) {
        let n = conmon::parse_notification(&packet).expect("publication parses");
        assert_eq!(n.device_mac(), Some(d.mac), "{n:?}");
    }
}

#[test]
fn arc_changes_publish_what_they_invalidate() {
    let mut d = device();
    let r = subscription::request_subscribe(1, 3, "Kick", "Desk").unwrap();
    ask(&mut d, &r.bytes);
    let n = conmon::parse_notification(&d.outbox.pop().unwrap()).unwrap();
    assert!(n.invalidates().rx, "{n:?}");
    let r = arc::request_set_channel_name(2, Direction::Tx, 1, Some("Kick")).unwrap();
    ask(&mut d, &r.bytes);
    let n = conmon::parse_notification(&d.outbox.pop().unwrap()).unwrap();
    assert!(n.invalidates().tx, "{n:?}");
}

#[test]
fn heartbeat_parses() {
    use apkaudio_dante::protocol::heartbeat;
    let mut d = device();
    let hb = heartbeat::parse_heartbeat(&d.heartbeat()).expect("heartbeat parses");
    assert_eq!(hb.mac, Some(d.mac));
}

#[test]
fn flow_tables_parse() {
    use apkaudio_dante::protocol::flows;
    let mut d = device();
    // Nobody routes from this device: no TX flows.
    let tx = flows::parse_tx_flows(&ask(&mut d, &flows::request_tx_flows(1, 0).bytes)).expect("tx flows parse");
    assert!(tx.items.is_empty() && !tx.more);
    // Its route from Desk travels in one RX flow; the route to itself in none.
    let rx = flows::parse_rx_flows(&ask(&mut d, &flows::request_rx_flows(2, 0).bytes)).expect("rx flows parse");
    assert!(!rx.more);
    assert_eq!(rx.items.len(), 1);
    assert_eq!(rx.items[0].channels, vec![1]);
}

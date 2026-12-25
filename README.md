# APK:plugin:DANTE

**Documentation:** [Manual](Documentation/%F0%9F%A7%A9Manual%20and%20Artifacts/MANUAL.md) · [Contracts](Documentation/%F0%9F%A4%9DStandards%20and%20Protocols/CONTRACTS.md) · [Character](Documentation/%F0%9F%8F%9BPhilosophy/CHARACTER.md) · [Development ideas](Documentation/%F0%9F%92%A1Notes%20and%20Ideas/DEVELOPMENT-IDEAS.md)

A Dante **controller** in Rust — discovery, interrogation, routing (subscriptions), device settings, clock/heartbeat and metering — with **hooks** (event callbacks + command veto) and **handles** (`ControllerHandle` / `DeviceHandle` / `ChannelHandle`). One container.

| | |
|---|---|
| **Recipe** | `Docker/docker-compose.yml` — no Dockerfile: it `extends:` the `plugin-host` service in `PODS/POD.THICK/DISCOVERY.Engine/Docker/plugin-base.yml` and runs one binary from the shared `apk-plugins:local` image (target `plugins` of `DISCOVERY.Engine/Docker/Dockerfile`) |
| **Container** | `Plugin-DANTE`, compose project `apk-audio`, `network_mode: host` |
| **Source** | `SRC/` (this repository — https://github.com/LikeDotAudio/APK.audio.Docker.PLUGIN.audio.DANTE.git) — crate `apkaudio-dante` (a member of the `DISCOVERY.Engine/SRC` Cargo workspace), lib `apkaudio_dante`, bins `apk-dante` (the container) and `dante-ctl` (CLI) |
| **Profile** | `discovery` |
| **Talks to** | the broker; Dante devices over UDP (ARC 4440, CMC 8800, settings 8700); multicast heartbeat 224.0.0.233:8708 and conmon 224.0.0.231:8702 (listen only) |
| **Default** | **read-only** — `control_enabled = false` in `SRC/config.ini` |

`src/bin/apk-dante.rs` is one line: `apk_plugin_runner::main!(token = "dante", …, run = [run_controller_agent])`. The runner (`DISCOVERY.Engine/SRC/RUNNER`) owns the broker session, the retained config, the last will, telemetry, the self test and the watchdog (an agent that returns or panics exits the container non-zero). The controller was a browse-loop thread in the old orchestrator; it moved into its own container by PLAN-3316.01 and grew into a controller since. Host networking: mDNS and multicast do not cross a bridge.

AES67/SAP **listening** is not here — `apkaudio-sap` owns 239.255.255.255:9875 and two binds on one port starve the second (`SRC/src/lib.rs` says why). `src/sap.rs` is kept as a socket-free RFC 2974 parser only, exercised by a unit test and the self test.

Protocol knowledge is ported from [chris-ritsen/network-audio-controller](https://github.com/chris-ritsen/network-audio-controller) (public domain), with its captured-byte fixtures as ground truth.

**Wiki:** [Documentation/README.md](Documentation/README.md) — principles (with the code that keeps each), architecture, delivery.

## Controller

```text
mDNS ─► browser ─► Advertisement ─┬─► BusHook::observe   (per-channel TXT leaves)
                                  └─► ControllerHandle::feed
heartbeat 224.0.0.233:8708 ───────────► feed_heartbeat
conmon    224.0.0.231:8702 ───────────► feed_notification
metering  UDP 8751 (only if enabled) ─► feed_metering
            ControllerHandle ──(Transport)──► devices
                 │ hooks::Event
                 ├─► ReadOnly  veto        (when control_enabled = false)
                 └─► BusHook ─► publisher thread ─► MQTT
MQTT …/dante/outgoing/command (+ deprecated …/dante/Command) ─► execute ─► …/Command/result
```

| Module | Owns |
|---|---|
| `browser` | mDNS browse of `_netaudio-arc/-cmc/-dbc/-chan._udp` + `_dantevideo._udp` → `model::Advertisement` |
| `protocol::*` | the sans-IO codec — ARC, subscriptions, flows, conmon, heartbeat, metering. Bytes in, values out; never a socket |
| `transport` | the only sockets: `UdpTransport` (request/reply by transaction id), `MulticastListener`, `MockTransport` |
| `controller` | device state, interrogation (channel count → info/name → settings → TX channels+names → RX channels → flows), commands, re-reads on conmon invalidations and on `refresh_interval` |
| `hooks` | the `Event` vocabulary, the `Hook` trait, the `Hooks` registry |
| `bus` | every MQTT topic and payload; `BusHook`, `ReadOnly`, command decoding |
| `flowview` | each flow with the channels inside it, names resolved across devices (`FlowView`) — what `Flows` and `dante-ctl flows` show |
| `sap` | an RFC 2974 SAP datagram parser — no socket, no listener (see above) |
| `sim` | a virtual device on loopback for tests and the CLI (legacy or modern flow generation; `sim::link` puts sims on one network so a route sets up the transmitter's flow) |

### Flows

A route travels in a **flow**: the receiver's RX flow and the transmitter's TX flow, both addressed to the receiver's address and receive port. Flows are read at interrogation, after every subscribe/unsubscribe (on the receiver **and** on the transmitter, old and new), and whenever a conmon notification invalidates them.

Two command generations exist. Legacy devices answer ARC `0x2729` · `0x2200`/`0x3200`; modern firmware answers `0x2809`/`0x280F` · `0x2600`/`0x3600` and may refuse the legacy form. The controller asks first in the generation the device already claimed — the channel-count capability bit `0x1000`, or mDNS `arcp_vers` (`2.8.9` → `0x2809`, `2.8.15` → `0x280F`) — falls back to the others when refused, and remembers per device the one that answered. Pages follow upstream: next start = highest flow id seen + 1 (a modern TX status has only its first page).

Each end decodes half: a legacy unicast TX record lists no channels, a modern RX record names none. `flowview` fills the gap from the other end of the flow (matched by address:port) through the receiver's routes and flags those channels `inferred`.

### Hooks

A `Hook` has two optional methods:

* `on_event(&Event)` — after the fact: `DeviceAppeared/Updated/Left`, `DeviceRenamed`, `ChannelsChanged`, `SubscriptionChanged`, `Metering`, `CommandCompleted`, `ControlError`.
* `before_command(&Command, Option<&Device>) -> Result<(), String>` — return `Err` to veto a command before it reaches the wire. The outcome's `detail` is `"{hook name}: {reason}"`.

Hooks run on the controller's thread; a panicking hook is contained. `BusHook` is itself just a hook — nothing in the controller knows MQTT exists.

```rust
use apkaudio_dante::{controller::*, hooks::*, transport::UdpTransport};
use std::sync::Arc;

let hooks = Hooks::new();
hooks.add(listener("print", |e| println!("{e:?}")));
hooks.add(Arc::new(FnHook {
    name: "showlock".into(),
    on_event: |_: &Event| {},
    before_command: |c: &apkaudio_dante::model::Command, _: Option<&apkaudio_dante::model::Device>| {
        if c.target() == "FOH" { Err("show in progress".into()) } else { Ok(()) }
    },
}));
let ctl = ControllerHandle::start(ControllerConfig::default(), Arc::new(UdpTransport::new()?), hooks);
```

### Handles

```rust
let desk = ctl.device("Desk").expect("known");            // DeviceHandle
desk.subscribe(3, "Stagebox", "Ch1");                     // rx 3 ← Ch1@Stagebox
desk.rx(3).unwrap().unsubscribe();                        // ChannelHandle
desk.set_sample_rate(48_000);
desk.tx_by_name("Ch1").unwrap().rename(Some("Kick"));
let matrix = ctl.routing();                               // Vec<Subscription>
```

Every write returns a `CommandOutcome { command, ok, detail }` and is also emitted as `Event::CommandCompleted`.

## MQTT topic contract

Everything under `APK.audio/System/Protocols/dante/`. `{name}` is the device name through `topics::sanitize_segment`.

| Topic | Retained | Payload |
|---|---|---|
| `Device/{name}/{device,manufacturer,model,discovery,services,channels,addresses,mac,vendor,port,hostname,status,last_online,online_since}` | yes | strings — the GUI's leaves, unchanged in meaning. `last_online` is `-1` while online, the last-seen unix time after departure; `status` is `identified` / `offline` |
| `Device/{name}/{rx_channels,sample_rate,encoding,latency_ms,clock_role,subscriptions,routing,flows}` | yes | strings — controller-only facts, for the GUI's *Settings & routing* block. `subscriptions` = `connected/subscribed`; `routing` = `01←Ch1@Stagebox; …`; `flows` = how many flows (TX + RX) the device reported, `-` before the first read |
| `Device/{name}/flow_summary` | yes | string — the device's flows on one line for the GUI's *Flows* block: `tx-1→Desk: Kick,Snare; rx-2←Stagebox: 01,02` (`-` = none) |
| `Device/{name}/Flow/{tx\|rx}-{id}/{direction,multicast,address,port,sample_rate,encoding,latency_ms,peer,channels,channel_names}` | yes | strings, one set per flow. `channels` / `channel_names` are the slots in order, comma-joined (`0` / `-` = empty slot); `peer` is the device at the other end. A flow that goes is cleared (zero-length retained publish), as are a departed device's flows; on rename with the rest of the old tree |
| `Device/{name}/Flow/{tx\|rx}-{id}/Slot/{n}/{channel,name}` (+ `source` on RX) | yes | strings, one set per slot (1-based): this device's channel number and name; `source` = the route feeding it, `Kick@Stagebox`. Cleared like the flow's leaves |
| `Device/{name}/Channel/{ch}/{channel,device,id,sample_rate,bit_depth,latency_ms,frames_per_packet,flow_channels,redundancy,last_online,online_since}` | yes | strings, from the channel's `_netaudio-chan` TXT |
| `Device/{name}/snapshot` | yes | JSON `model::Device` — the whole truth. On departure republished with `"online": false`; on rename the old one is cleared (zero-length retained publish), with every other retained leaf under the old name |
| `Device/{name}/meters` | no | `{"device","ts","levels":[{"direction":"rx","channel":1,"dbfs":-18.0}]}` — at most once per `meter_interval_ms` per device, QoS 0 |
| `Routing` | yes | JSON `[model::Subscription]` — the whole matrix, every online receiver, sorted by `(rx_device, rx_channel)` |
| `Flows` | yes | JSON `[flowview::FlowView]` — every online device's flows, channel names resolved: `{"device","key":"rx-1","id","direction","multicast","address","port","sample_rate","encoding","latency_us","peer","channels":[1,2],"inferred","slots":[{"slot":1,"channel":1,"name":"01","source":"Kick@Stagebox"}]}`, sorted by device, TX before RX, id |
| `Event` | no | `{"kind","device","ts",…}` one per hook event except metering. Kinds: `device_appeared`, `device_updated`, `device_left`, `device_renamed` (+`old`), `channels_changed` (+`direction`), `subscription_changed` (+`rx_channel`,`before`,`now`), `command_completed` (+`command`,`ok`,`detail`), `control_error` (+`detail`) |
| `outgoing/command` | **must not be** | JSON `model::Command` — THE command door (the house `baremetal_io` one-shot mailbox) |
| `Command` | **must not be** | DEPRECATED (2026-10-30): the same JSON, still accepted and logged once; removed at crate 0.2.0 once nothing publishes to it |
| `Command/result` | no | JSON `CommandOutcome` + your `id` if you sent one |

Presence, unchanged: `APK.audio/Discovery/dante/{deviceId}` through `apk_plugin_runner::presence` — seen on appear/update, gone on departure, the name-based id retired once the MAC (the device's serial) is known.

Every retained publish is deduplicated: a steady device puts nothing on the bus. All publishing happens on one publisher thread, so a slow broker never stalls the controller.

### Commands

One JSON object, `"op"` names the command; an optional `"id"` is echoed on the result. **A retained command is ignored** — it would re-fire on every reconnect.

```json
{"op":"subscribe","id":"q1","rx_device":"Desk","rx_channel":3,"tx_device":"Stagebox","tx_channel":"Ch1"}
{"op":"unsubscribe","rx_device":"Desk","rx_channel":3}
{"op":"set_device_name","device":"Desk","name":"FOH-Desk"}
{"op":"set_channel_name","device":"Desk","direction":"tx","channel":1,"name":"Kick"}
{"op":"set_channel_name","device":"Desk","direction":"rx","channel":1,"name":null}
{"op":"set_sample_rate","device":"Desk","sample_rate":48000}
{"op":"set_encoding","device":"Desk","encoding":24}
{"op":"set_latency","device":"Desk","latency_us":1000}
{"op":"set_aes67","device":"Desk","enabled":true}
{"op":"set_preferred_leader","device":"Desk","enabled":false}
{"op":"identify","device":"Desk"}
{"op":"refresh","device":"Desk"}
```

```sh
mosquitto_pub -t 'APK.audio/System/Protocols/dante/outgoing/command' \
  -m '{"op":"subscribe","id":"q1","rx_device":"Desk","rx_channel":3,"tx_device":"Stagebox","tx_channel":"Ch1"}'
mosquitto_sub -t 'APK.audio/System/Protocols/dante/Command/result'
# {"command":{…},"ok":true,"detail":"success","id":"q1"}
```

A payload that is not a command still gets an answer: `{"ok":false,"detail":"not a dante command: …"}`.

## Read-only mode

`control_enabled = false` (the shipped default) makes this a **watcher**:

* browsing, interrogation (ARC *reads* — the same questions Dante Controller asks), heartbeat and conmon listening, and every topic above carry on as normal;
* the `read_only` veto hook (`bus::ReadOnly`) refuses every write — subscribe, unsubscribe, rename, sample rate, encoding, latency, AES67, preferred leader, identify — **before it reaches the wire**, whichever door it came in by. `refresh` is still allowed;
* the refusal is answered on `Command/result` as `{"ok":false,"detail":"read_only: control_enabled = false in config.ini — this controller only watches"}` and appears on `Event` as `command_completed`;
* metering is forced off (starting it is a request that changes the device).

Why off by default: this container lands on networks it did not build, and Dante gear on a show network is often live. Turning control on is a deliberate act at the rig that owns the network. Set `control_enabled = true` in `SRC/config.ini` (or point `APK_PLUGIN_CONFIG` at a file that does).

## Configuration (`SRC/config.ini`, `[dante]`)

| Key | Default | Read by |
|---|---|---|
| `control_enabled` | `false` | `Settings::from_ini` (`src/lib.rs`) |
| `metering` | `false` | `Settings::from_ini` — effective only with control enabled |
| `meter_interval_ms` | `1000` | `Settings::from_ini` → `BusConfig::meter_interval` |
| `heartbeat`, `notifications` | `true` | `Settings::from_ini` |
| `refresh_interval_s` | `0` (controller default, 60 s) | `Settings::from_ini` |
| `presence_protocols`, `presence_inactive_after_s` | `dante`, `0` | `apk_plugin_runner::presence::settings_from_config` |

An unreadable value keeps its default, and every default does less — a typo cannot turn writing on.

## CLI

```sh
dante-ctl --sim flows            # every flow, a line per slot
dante-ctl --sim flows Desk       # one device
dante-ctl --sim --json flows     # the same FlowView JSON as the Flows topic
```

```text
Desk rx-1  unicast  127.0.0.11:14337  48000 Hz  24-bit  1000 µs  <- Stagebox
    slot 1   ch 1    01             <- Kick@Stagebox
    slot 2   ch 2    02             <- Snare@Stagebox
Stagebox tx-1  unicast  127.0.0.11:14337  48000 Hz  24-bit  -> Desk
    slot 1   ch 1    Kick
    slot 2   ch 2    Snare
```

## Tests

```sh
cd PODS/POD.THICK/DISCOVERY.Engine/SRC
cargo test -p apkaudio-dante            # codec against captured bytes, controller, bus, sim
```

The self test (`src/self_test.rs`, run through the runner's `outgoing/selftest_run`) checks, without a socket: the self-test topics and both command doors build, `config.ini` still names `dante`, the SAP parser refuses a short packet, a captured ARC device-name reply parses, a truncated one is refused, and the read-only veto refuses every write.

Last checked 2026-10-30: `cargo test -p apkaudio-dante` — 228 passed (2 ignored), `dante-ctl` 3, `sim_protocol` 8; `dante-ctl --sim flows` prints the example above.

## Console

`SRC/gui/manifest.json` declares two families in tree `7_Device_Consoles`: `dante` (tab `0_Dante`, `gui/dante/dante.json`) and `dante_channels` (tab `1_Dante_Channels`, `gui/dante_channels/dante_channels.json`). `apk-dante.rs` names `panels = [dante, dante_channels]`: each device's panel is retained at `APK.audio/System/Gui/Panels/dante-<device>` (`device_depth: 1`) and each channel's at `dante-<device>-Channel-<n>` (`device_path: "+/Channel/+"`); a channel whose `last_online` reads offline has its panel emptied.

## Philosophy

What this code actually does, and where it does it.

* **Read-only until someone at the rig says otherwise.** `control_enabled = false` ships, every unreadable setting falls back to the default that does less, and the veto sits in front of the wire for every door — `SRC/config.ini`, `Settings::from_ini` (`src/lib.rs`), `bus::ReadOnly` (`src/bus/read_only.rs`).
* **Sans-IO protocol, one owner of sockets.** `protocol::*` turns bytes into values and never opens a socket; `transport` is the only module that does — `src/protocol/`, `src/transport/`.
* **Captured bytes are ground truth.** Codec tests run against fixtures captured from devices and from network-audio-controller — `src/protocol/*/fixtures.rs`, with fuzz sweeps in `*/fuzz_tests.rs`.
* **Hooks are the seam; the controller does not know MQTT exists.** `BusHook` and `ReadOnly` are ordinary hooks; a panicking hook is contained — `src/hooks.rs`, `src/bus/hook/`.
* **A command is an event, never state.** Retained commands are ignored on both doors (`src/lib.rs`), and every payload is answered, a non-command included (`src/bus/command.rs`).
* **A steady device puts nothing on the bus.** Retained leaves are deduplicated, published from one thread, and cleared with a zero-length retained publish when a flow or a renamed device goes — `src/bus/hook/`, `src/bus/publication.rs`.
* **Ask in the generation the device claims, remember what answered.** Legacy and modern flow commands are tried in order of what the device advertised — `src/protocol/flows/generation.rs`.
* **One socket, one owner.** No SAP listener here; heartbeat and conmon are joined with SO_REUSEPORT so the discovery engine's sniffers keep their copy — `src/lib.rs`, `src/transport/multicast.rs`.
* **Fill the gap, and say it was filled.** Channels learned from the other end of a flow are flagged `inferred` — `src/flowview.rs`.
* **Identity is the MAC.** Presence retires the name-based id once the MAC (the device's serial) is known — `src/bus/hook/device.rs`.

---

*© 2026 — Written & Maintained by Anthony P. Kuzub. MIT Licence.*

<!-- wiki:smoke -->
**Smoke test** — ✅ PASS 2/2 since 2026-10-30 12:51 EDT — [results](Documentation/%F0%9F%A7%A9Manual%20and%20Artifacts/SMOKE.md)
<!-- /wiki:smoke -->

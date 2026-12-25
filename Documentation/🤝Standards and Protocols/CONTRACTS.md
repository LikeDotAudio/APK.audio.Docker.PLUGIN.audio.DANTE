# PLUGIN.DANTE contracts

← [Standards and Protocols](INDEX.md) · [Wiki home](../README.md) · [Repo README](../../README.md)

Every contract that this code keeps. Paths are under `SRC/`.

## MQTT topics

Root: `APK.audio/System/Protocols/dante` (`src/bus/topics.rs:9`, `:18`). Each name segment is sanitised.

| Topic under the root | Direction | Retained | Payload | Kept by |
|---|---|---|---|---|
| `Device/{name}/{key}` | publish | yes, only on change | 14 `DEVICE_KEYS` and 8 `CONTROL_KEYS` | `src/bus/device_leaves.rs:20`, `:31`; `hook/device.rs:19` |
| `Device/{name}/snapshot` | publish | yes | the device as JSON | `src/bus/topics.rs:33` |
| `Device/{name}/Channel/{channel}/{key}` | publish | yes | 11 `CHANNEL_KEYS` | `src/bus/channel_leaves.rs:15` |
| `Device/{name}/Flow/{key}/{field}` and `/Slot/{n}/…` | publish | yes | 10 `FLOW_KEYS`; slot `channel`, `name`, `source` | `src/bus/flow_leaves.rs:14`, `:26` |
| `Device/{name}/flow_summary` | publish | yes | one line of text | `src/bus/flow_leaves.rs:22` |
| `Device/{name}/meters` | publish | | levels, rate limited by `meter_interval_ms` | `src/bus/meter_gate.rs` |
| `Routing`, `Flows` | publish | | JSON | `src/bus/topics.rs:41`, `:46` |
| `Event` | publish | | JSON event | `src/bus/topics.rs:55` |
| `outgoing/command` | subscribe | a retained command is ignored | `model::Command` JSON with optional `id` | `src/bus/topics.rs` `house_command_topic` |
| `Command` | subscribe, deprecated 2026-10-30 | ignored if retained | the same | `src/bus/topics.rs:69` |
| `Command/result` | publish | | `{"ok", "detail", "command", "id"}` | `src/bus/command.rs` |

## Commands

`op` values (`src/model.rs:211`): `subscribe`, `unsubscribe`, `set_device_name`, `set_channel_name`, `set_sample_rate`, `set_encoding`, `set_latency` (microseconds), `set_aes67`, `set_preferred_leader`, `identify`, `refresh`. A payload that does not decode gets `ok: false`.

## Read-only veto

`control_enabled = false` installs the `ReadOnly` hook. It refuses every write before the wire, from both doors. `refresh` stays permitted (`src/bus/read_only.rs`, `config.ini`).

## Network protocols

| Protocol | Address | Use | Kept by |
|---|---|---|---|
| mDNS | `_netaudio-arc/-cmc/-dbc/-chan._udp`, `_dantevideo._udp` | discovery | `src/browser.rs:93` |
| ARC | UDP 4440, or the advertised port | read and write | `src/protocol/arc/` |
| CMC / settings | UDP 8800 and 8700 | conmon requests | `src/protocol/conmon/` |
| Heartbeat | 224.0.0.233:8708 | listen only | `src/protocol/heartbeat/` |
| Conmon notifications | 224.0.0.231:8702 | listen only | `src/protocol/conmon/notification.rs` |
| SAP (RFC 2974) | parser only | used by the SAP agent | `src/sap.rs` |

## Library and command line

The crate `apkaudio-dante` exports `ControllerHandle`, `DeviceHandle`, `ChannelHandle`, the `Hook` trait (`on_event`, `before_command`) and the `Hooks` registry (`src/hooks.rs`). `dante-ctl` options: `--json`, `--wait`, `--read-only`, `--sim` (`src/bin/dante-ctl.rs:30`).

## Configuration keys (`config.ini`, `[dante]`)

| Key | Default | Meaning |
|---|---|---|
| `raise` | `on-sighting` | how the engine raises the container |
| `control_enabled` | `false` | permit writes |
| `metering` | `false` | ask devices for level meters |
| `meter_interval_ms` | 1000 | shortest time between meter messages |
| `heartbeat`, `notifications` | `true` | join the passive multicast groups |
| `refresh_interval_s` | 0 | read every device again this often; 0 uses the controller default |
| `presence_protocols`, `presence_inactive_after_s` | `dante`, 0 | presence documents |

A value that cannot be read keeps the default, and each default does less (`config.ini`).

## Shared runner contracts

The binary is built on `apk-plugin-runner` (the `APK.plugin.SDK` repository). The runner keeps these contracts for this module. File paths are those of the monorepo engine tree.

| Contract | Value | Kept by |
|---|---|---|
| Broker | `MQTT_HOST`, `MQTT_PORT`, `APK_MQTT_USERNAME`, `APK_MQTT_PASSWORD` | `DISCOVERY.Engine/SRC/RUNNER/src/lib.rs:363` (usage text), `Docker/plugin-base.yml` |
| Config, retained | `APK.audio/System/Protocols/dante/config` (the compiled-in `config.ini` as JSON), `/status` = `online`, `/host` on a broker the bench owns | `DISCOVERY.Engine/SRC/RUNNER/src/wire.rs:181` |
| Last will, retained | `APK.audio/System/Protocols/dante/incoming/state` = `unavailable` | `DISCOVERY.Engine/SRC/RUNNER/src/wire.rs:36` |
| Tick | `APK.audio/System/Protocols/dante/incoming/telemetry`: `uptime_s`, `pid`, `last_tick_age_s`, `image_rev`, `counters` | `DISCOVERY.Engine/SRC/RUNNER/src/lib.rs:409` |
| API description | `APK.audio/System/Protocols/dante/incoming/api` (retained); asked again on `APK.audio/System/Protocols/dante/outgoing/api_get` | `DISCOVERY.Engine/SRC/RUNNER/src/api.rs:262`, `wire.rs:152` |
| Self test | `APK.audio/System/Protocols/dante/outgoing/selftest` and `/outgoing/selftest_run`; the result comes back in the `incoming/` family | `DISCOVERY.Engine/SRC/RUNNER/src/wire.rs:159`, `wire.rs:337` |
| Override | `APK_PLUGIN_CONFIG` = a `config.ini` file that replaces the compiled-in one | `DISCOVERY.Engine/SRC/RUNNER/src/group.rs:34` |
| Watchdog | `APK_PLUGIN_STALL_SECS` (default 120), `APK_PLUGIN_DRAIN_SECS` (default 8), `APK_POD` | `DISCOVERY.Engine/SRC/RUNNER/src/lib.rs:369` |
| Command line | no arguments runs; `--help`, `--version` print and exit; anything else exits 2 | `DISCOVERY.Engine/SRC/RUNNER/src/lib.rs:355` |
| Disable | `enabled = false` in the module section: the process idles and reports `stub`, "disabled in config" | `DISCOVERY.Engine/SRC/RUNNER/src/lib.rs:446` |
| Health check | `apk-plugin-health` reads the file the tick writes | `DISCOVERY.Engine/Docker/plugin-base.yml` |
| Loopback telemetry | `GET /status` and `GET /telemetry` on `127.0.0.1:8197`; `APK_TELEMETRY_PORT` moves it, `0` turns it off | `SRC` `agent.toml` `[telemetry]`, `DISCOVERY.Engine/SRC/RUNNER/src/loopback.rs:53` |
| Presence, retained | `APK.audio/Discovery/dante/{deviceId}`, plus a `presence_topic` leaf beside each device | `DISCOVERY.Engine/SRC/RUNNER/src/presence/mod.rs:4` |
| Device panels, retained | `APK.audio/System/Gui/Panels/<key>`, built from `gui/manifest.json` and its template | `DISCOVERY.Engine/SRC/RUNNER/src/panels.rs:92` |

## Additions: `dante-ctl` commands and host files

| Contract | Detail | Kept at |
|---|---|---|
| `dante-ctl` commands | `list`, `show`, `routes`, `flows`, `watch`, `identify`, `subscribe`, `unsubscribe`, `rename`, `set-rate`, `set-latency` | `SRC/src/bin/dante-ctl.rs:89-92`, `:240-282` |
| Host files read | `/proc/net/route`, `/proc/net/ipv6_route`, `/sys/class/net/{if}/address`: the MAC of the interface that reaches a device | `SRC/src/transport/local_mac.rs:21-32` |

## Names in the source that are not contracts

The source holds these names. Each one is not a contract, for the reason given.

| Name | File and line | Why |
|---|---|---|
| `APK.audio/System/Protocols/dante/Device/Metro16/Channel/Ch10` | `SRC/src/bus/channel_leaves.rs:68` | test value in unit test code: instance of pattern `APK.audio/System/Protocols/dante/Device/{name}/Channel/{channel}/{key}` |
| `APK.audio/System/Protocols/dante/Device/Stagebox/Flow/tx-1` | `SRC/src/bus/hook/flows.rs:80` | test value in unit test code: instance of pattern `APK.audio/System/Protocols/dante/Device/{name}/Flow/{key}` |

## Additions from the line-by-line audit

Paths follow the convention at the top of this page.

### Ports and sockets

| Contract | Detail | Kept at |
|---|---|---|
| UDP ports | ARC 4440, secondary 4455, lock 8002, settings 8700, notifications 8702, heartbeat 8708, control 8800, controller metering 8751, multicast metering 8752; groups 224.0.0.231 and 224.0.0.233 | `src/protocol/mod.rs:37-47` (these lines only were seen, by search) |
| Sockets | `SO_REUSEADDR`, `SO_REUSEPORT`; metering bound to `0.0.0.0:8751`; metering off when control is off | `src/transport/multicast.rs:109-119`, `src/lib.rs:165`, `:392` |
| Host files | `/proc/net/fib_trie` for the local address | `src/transport/local_ip.rs:29` |
| Environment | `APK_PLUGIN_CONFIG`; truthy words for flags | `src/lib.rs:116`, `:155` |

### Payload shapes

| Contract | Detail | Kept at |
|---|---|---|
| Device snapshot | the `Device` model; also `Subscription`, `Flow`, clock status, settings, endpoints | `src/model.rs:87-187` |
| `Routing`, `Flows` | retained arrays of `Subscription` and `FlowView` | `src/bus/hook/routing.rs:13-23`, `src/flowview.rs:38-56` |
| Subscription status | `none`, `connected_unicast`, `connected_multicast`, `self_loop`, `unresolved`, `in_progress`, `failed`, `unknown` | `src/model.rs:65` |
| `Event` | kinds `device_appeared`, `device_updated`, `device_left`, `device_renamed`, `channels_changed`, `subscription_changed`, `command_completed`, `control_error` | `src/bus/events.rs:12-54` |
| `Device/{name}/meters` | `{device, ts, levels:[{direction, channel, dbfs}]}`, QoS 0; other publications retained, QoS 1 | `src/bus/events.rs:58`, `src/bus/hook/mod.rs:146`, `src/bus/publication.rs:37-44` |
| `Command/result` | `detail` is `success`, `success (confirmed)`, `sent, unconfirmed`, or `vetoed by <hook>` | `src/lib.rs:185-200`, `src/controller/worker.rs:356-366` |
| Command fields | `subscribe{rx_device, rx_channel, tx_device, tx_channel}`, `unsubscribe{rx_device, rx_channel}`, `set_device_name{device, name}`, `set_channel_name{device, direction, channel, name?}`, `set_latency{latency_us}`, `set_aes67{enabled}`, `set_preferred_leader{enabled}` | `src/model.rs:209-228` |
| Leaf rules | unknown value is `-`; on leave only `status` = `offline` and `last_online`; a rename clears the old retained tree | `src/bus/hook/device.rs:60-66`, `:98-113` |
| TXT keys | `mf`, `router_info`, `model`, `arcp_vers`, `id`, `rate`, `enc`/`en`, `latency_ns`, `fpp`, `nchan`, `nred`; service tags `arc`, `cmc`, `dbc`, `chan`, `video` | `src/browser.rs:93-98`, `:234` |
| Presence | class `Audio Interface`, serial = MAC | `src/bus/device_leaves.rs:134-151` |
| Panels | `dante` and `dante_channels` (`device_path` `+/Channel/+`) | `gui/manifest.json` |

### Command line and library

| Contract | Detail | Kept at |
|---|---|---|
| `dante-ctl` | exit 0, 1, 2; `rx_ch` is a number or a name; `--wait` default 3 s (1 with `--sim`) | `src/bin/dante-ctl.rs:66-119`, `:500-519` |
| SAP parser | `sap` module | `src/sap.rs:48` |
| Library | `run_browse_agent`; `ControllerConfig` request timeout 1000 ms, 2 retries, refresh 60 s | `src/lib.rs:51-62`, `:420`, `src/controller.rs:75-84`, `:333-628` |
| Container | host network, profile `discovery`, binary `apk-dante` | `Docker/docker-compose.yml` |

## Audit coverage

**Read line by line** (43 files): `.gitignore`, `Docker/docker-compose.yml`, `SRC/Cargo.toml`, `SRC/agent.toml`, `SRC/config.ini`, `SRC/gui/manifest.json`, `SRC/src/bin/apk-dante.rs`, `SRC/src/bin/dante-ctl.rs`, `SRC/src/browser.rs`, `SRC/src/bus/channel_leaves.rs`, `SRC/src/bus/command.rs`, `SRC/src/bus/device_leaves.rs`, `SRC/src/bus/events.rs`, `SRC/src/bus/flow_leaves.rs`, `SRC/src/bus/format.rs`, `SRC/src/bus/hook/device.rs`, `SRC/src/bus/hook/flows.rs`, `SRC/src/bus/hook/mod.rs`, `SRC/src/bus/hook/routing.rs`, `SRC/src/bus/meter_gate.rs`, `SRC/src/bus/mod.rs`, `SRC/src/bus/publication.rs`, `SRC/src/bus/read_only.rs`, `SRC/src/bus/topics.rs`, `SRC/src/controller.rs`, `SRC/src/controller/io.rs`, `SRC/src/controller/registry.rs`, `SRC/src/controller/wire.rs`, `SRC/src/controller/worker.rs`, `SRC/src/flowview.rs`, `SRC/src/hooks.rs`, `SRC/src/lib.rs`, `SRC/src/model.rs`, `SRC/src/sap.rs`, `SRC/src/self_test.rs`, `SRC/src/transport/contract.rs`, `SRC/src/transport/local_ip.rs`, `SRC/src/transport/local_mac.rs`, `SRC/src/transport/mock.rs`, `SRC/src/transport/mod.rs`, `SRC/src/transport/multicast.rs`, `SRC/src/transport/packet.rs`, `SRC/src/transport/udp.rs`.

Limit of that reading: blank lines, comment-only `//` lines, lines that hold only a closing bracket, and inline `#[cfg(test)]` modules were left out. A line was cut at 300 characters.

**Scanned by script only** for widget types and topics: `SRC/gui/dante/dante.json`, `SRC/gui/dante_channels/dante_channels.json`.

**Not read:** `SRC/src/protocol/**` (the wire codecs), 79 files.

**Not read:** `SRC/src/sim/**` (the simulator), 18 files.

**Not read:** `SRC/tests/**`, 2 files.

**Not read:** `.github/workflows/ci.yml`, `SRC/src/bus/test_support.rs`, `SRC/src/controller/tests.rs`, `SRC/src/transport/test_support.rs`.

*Part of APK.audio. MIT Licence.*

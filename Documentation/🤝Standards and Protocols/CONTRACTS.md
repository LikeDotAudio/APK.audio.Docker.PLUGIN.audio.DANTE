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

*Part of APK.audio. MIT Licence.*

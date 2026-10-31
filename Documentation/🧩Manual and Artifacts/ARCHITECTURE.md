# Architecture — PLUGIN.DANTE

How to use it and how it works inside. The repo [README](../../README.md) carries the full topic contract, the command list and the hook/handle API; this page is the map. Paths are under `SRC/`.

← [Manual and Artifacts](INDEX.md) · [Wiki home](../README.md)

## Using it

1. Start it on a node with the `discovery` role (DockTor `K8.runner.py up`), or alone: `COMPOSE_PROFILES=discovery docker compose -f 'PODS/POD.THICK/PLUGINS/PLUGIN.DANTE/Docker/docker-compose.yml' up -d`.
2. Watch `APK.audio/System/Protocols/dante/#`: `Device/{name}/…` leaves, `Routing`, `Flows`, `Event`; consoles `dante` and `dante_channels` draw them (`gui/manifest.json`).
3. Control (only with `control_enabled = true`): publish a JSON command (`subscribe`, `unsubscribe`, `set_device_name`, `set_sample_rate`, …) on `…/dante/Command` or `…/dante/outgoing/command`; read `…/dante/Command/result`.
4. Without a network: `dante-ctl --sim flows` runs the controller against simulated devices.

## Entry points

- `src/bin/apk-dante.rs` — `apk_plugin_runner::main!(token = "dante", lib = apkaudio_dante, run = [run_controller_agent], panels = [dante, dante_channels])` — each device's `dante` panel is retained at `APK.audio/System/Gui/Panels/dante-<device>` (`device_depth: 1`) and each channel's `dante_channels` panel at `dante-<device>-Channel-<n>` (`device_path: "+/Channel/+"` in `gui/manifest.json`).
- `src/bin/dante-ctl.rs` — a CLI over the same library, `--sim` for the loopback simulator, `--json` for `FlowView`.
- `src/lib.rs:205` `run_controller_agent` — reads `Settings`, starts the `ControllerHandle` on a `UdpTransport`, adds `ReadOnly` (when control is off) and `BusHook`, feeds it mDNS, heartbeat and conmon, takes commands off MQTT, ticks the runner.

## Inside

| Module | Role |
|---|---|
| `browser` | mDNS browse of `_netaudio-arc/-cmc/-dbc/-chan._udp` and `_dantevideo._udp` → `model::Advertisement`. |
| `protocol/` | Sans-IO codecs: `arc` (device info, names, channels, settings, rename), `subscription`, `flows`, `conmon`, `heartbeat`, `metering`, shared `wire` helpers. |
| `transport/` | `UdpTransport` (request/reply by transaction id), `MulticastListener`, `MockTransport`, local IP/MAC. |
| `controller/` | Device registry, interrogation sequence, commands, re-reads on conmon invalidation and every `refresh_interval`; `ControllerHandle` / `DeviceHandle` / `ChannelHandle`. |
| `hooks.rs` | `Event`, `Hook` (`on_event`, `before_command`), `Hooks` registry. |
| `bus/` | Every topic and payload: `BusHook` (`hook/`), leaves (`device_leaves`, `channel_leaves`, `flow_leaves`), `events`, `command` decoding, `ReadOnly`, `meter_gate`, the publisher thread (`publication`). |
| `flowview.rs` | Flows with their channels, names resolved across devices, `inferred` flags. |
| `sap.rs` | RFC 2974 SAP parser, no socket. |
| `sim/` | Virtual Dante devices on loopback (legacy or modern flows), `sim::link` for a shared network. |

## Data flow

```
 mDNS ─▶ browser ─▶ Advertisement ─▶ ControllerHandle::feed ─▶ interrogate (ARC/CMC over UdpTransport)
 heartbeat 224.0.0.233:8708 / conmon 224.0.0.231:8702 ─▶ feed_* ─▶ re-read what changed
 ControllerHandle ─▶ hooks::Event ─▶ BusHook ─▶ publisher thread ─▶ MQTT (retained, deduplicated)
 MQTT Command / outgoing/command (not retained) ─▶ ReadOnly veto? ─▶ execute ─▶ Command/result
```

## Tests

`cd PODS/POD.THICK/DISCOVERY.Engine/SRC && cargo test -p apkaudio-dante` — checked 2026-10-30: 228 passed (2 ignored), `dante-ctl` 3, `controller_sim` 10, `sim_protocol` 8.

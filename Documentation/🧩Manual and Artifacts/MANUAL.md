# PLUGIN.DANTE operator manual

← [Manual and Artifacts](INDEX.md) · [Wiki home](../README.md) · [Repo README](../../README.md)

This manual is in ASD-STE100 Simplified Technical English.

## Purpose

This plugin finds Dante audio devices. It reads their channels, clock and routes. It shows them on the bus and on touch panels. It can also change them, but only when you permit it.

## Before you start

- The broker must run on the node.
- The node must be on the Dante network. mDNS and multicast do not cross a router.
- The node must have the `discovery` role, or you must use the `discovery` profile.
- Keep `control_enabled = false` until you own the network.

WARNING: Dante equipment on a show network is often live. A write can move audio in the room.

## Start the plugin

1. Open a terminal in the APK.audio monorepo.
2. Start the container:

```sh
COMPOSE_PROFILES=discovery docker compose -f 'PODS/POD.THICK/PLUGINS/PLUGIN.DANTE/Docker/docker-compose.yml' up -d
```

3. Look for `APK.audio/System/Protocols/dante/Device/` topics on the bus.

## Screen description

The plugin ships two panel templates. The `dante` panel shows one device. The `dante_channels` panel shows one channel.

![Device page of the shipped Dante panel template](../%F0%9F%93%B8Shots/panel-device.png)

![Channel page of the shipped Dante channel template](../%F0%9F%93%B8Shots/panel-channel.png)

The pictures show the shipped templates with no device. The Touch Panel Builder draws them. A dash is a value that no device filled.

## Operate

### Read the network

1. Watch `APK.audio/System/Protocols/dante/#`.
2. Read `Device/{name}/…` for one device.
3. Read `Routing` for the route matrix and `Flows` for the audio flows.

### Permit control

1. Set `control_enabled = true` in `config.ini`, or give the plugin a file with `APK_PLUGIN_CONFIG`.
2. Restart the container.

CAUTION: With control on, any client of the broker can change the Dante devices.

### Send a command

1. Publish one JSON object to `…/dante/outgoing/command`. Do not retain it.
2. Read the result on `…/dante/Command/result`.

```json
{"op":"subscribe","id":"q7","rx_device":"Desk","rx_channel":3,"tx_device":"Stagebox","tx_channel":"Ch1"}
```

### Use the terminal tool

1. Build `dante-ctl` from the workspace.
2. Run `dante-ctl --sim flows` to try it with two virtual devices. No packet leaves the computer.
3. Add `--read-only` on a real network. The tool then refuses each command before it reaches the wire.

```
dante-ctl [--json] [--wait SECS] [--read-only] [--sim] <COMMAND> [ARGS]
list | show <device> | routes | flows [device] | watch
subscribe <rx_dev> <rx_ch> <tx_ch>@<tx_dev> | unsubscribe <rx_dev> <rx_ch>
rename <device> <new-name> | set-rate <device> <hz> | set-latency <device> <us> | identify <device>
```

## Troubleshooting

| Problem | Cause | Action |
|---|---|---|
| The answer is `ok: false` with `read_only:` | Control is off | Permit control, or use `refresh` only |
| No device appears | The node is not on the Dante network | Connect the node to that network |
| A command has no answer | The command was retained | Publish it without the retain flag |
| No AES67 streams appear | AES67 streams use SAP, which another agent owns | Start PLUGIN.SAP |
| No meters appear | `metering` is off, or control is off | Set both `metering` and `control_enabled` |
| A panel shows a dash | The device did not answer that question | Send `refresh` |

## Limits

- The plugin does not read SAP announcements. PLUGIN.SAP owns UDP 9875.
- `vendor` comes from the IEEE OUI of the MAC. `manufacturer` is the claim of the device. They can differ.
- The plugin publishes at most one meter message per device in each `meter_interval_ms`.

*Part of APK.audio. MIT Licence.*

# Principles — PLUGIN.DANTE

The rules this controller keeps, each pointed at the code that keeps it. Ecosystem rules (identity is serial/MAC never IP, one socket one owner, plugins over the bus) live in the monorepo's root `Documentation/🏛Philosophy/` and are cited, not copied. The repo [README](../../README.md#philosophy) has the short list. Paths are under `SRC/`.

← [Philosophy](INDEX.md) · [Wiki home](../README.md)

## Kept

| Principle | Where the code keeps it |
|---|---|
| **Read-only until someone at the rig says otherwise.** `control_enabled = false` ships; an unreadable value keeps the default that does less; the veto stands in front of the wire for every door. Metering (a request that changes the device) is forced off with it. | `config.ini`; `src/lib.rs:128` (`Settings::from_ini`); `src/bus/read_only.rs:23` (`impl Hook for ReadOnly`, `before_command`) |
| **Sans-IO protocol, one owner of sockets.** `protocol::*` turns bytes into values and never opens a socket; `transport` is the only module that does. | `src/protocol/`; `src/transport/udp.rs`, `multicast.rs` |
| **Captured bytes are ground truth.** Codec tests run against fixtures captured from devices and from network-audio-controller, with fuzz sweeps. | `src/protocol/*/fixtures.rs`, `*/fuzz_tests.rs` |
| **Hooks are the seam; the controller does not know MQTT exists.** `BusHook` and `ReadOnly` are ordinary hooks; a panicking hook is contained. | `src/hooks.rs:83` (`catch_unwind`); `src/bus/hook/` |
| **One command door.** `…/dante/outgoing/command` (the house `baremetal_io` mailbox) is canonical; `…/dante/Command` is deprecated — still accepted, logged once per process, removed at crate 0.2.0 once nothing publishes to it. Both answer on `Command/result`. | `src/bus/topics.rs` (`command_topic`, `is_deprecated_command_topic`); `src/lib.rs` (`warned_old_door`) |
| **A command is an event, never state.** A retained command is ignored on both doors; every payload is answered, a non-command included. | `src/lib.rs:249` (`is_command_topic && !p.retain`); `src/bus/command.rs` |
| **A steady device puts nothing on the bus.** Retained leaves are deduplicated and published from one thread, so a slow broker never stalls the controller; a flow or renamed device that goes is cleared with a zero-length retained publish. | `src/bus/publication.rs:37` (`spawn_publisher`), `Publication::clear`; `src/bus/hook/` |
| **Ask in the generation the device claims, remember what answered.** Legacy (`0x2729`) and modern (`0x2809`/`0x280F`) flow commands are tried in the order the device advertised. | `src/protocol/flows/generation.rs` |
| **One socket, one owner.** No SAP listener here (`apkaudio-sap` owns 9875); heartbeat and conmon are joined with SO_REUSEPORT so the discovery engine's sniffers keep their copy. | `src/lib.rs` (SAP note); `src/transport/multicast.rs:114` |
| **Fill the gap, and say it was filled.** Channels learned from the other end of a flow are flagged `inferred`. | `src/flowview.rs` |
| **Identity is the MAC.** Presence retires the name-based id once the MAC is known. | `src/bus/hook/device.rs` |
| **Progress is proven, not assumed.** The controller loop calls `apk_plugin_runner::tick()`, so a wedged loop is a stall the runner exits on. | `src/lib.rs:358` |

## Kept by design (the 2026-10-30 audit)

- **The base service and the volumes come from DISCOVERY.Engine by relative path.** `Docker/docker-compose.yml` `extends: ../../../DISCOVERY.Engine/Docker/plugin-base.yml` and `include:`s `../../../DISCOVERY.Engine/Docker/plugin-volumes.yml`; the crate is an engine workspace member through `DISCOVERY.Engine/SRC/members/PLUGIN.DANTE` and its git deps are pointed back at local paths by the engine's `[patch]` tables. This is the house plugin pattern (`.apk.scripts/plugin_standalone.py` docstring): one plugin image built `--locked` from the monorepo, one place the capability floor, broker variables, healthcheck and shared volumes are said. Standalone, plugin-ci copies the SDK's published `docker/plugin-base.yml` (and `plugin-volumes.yml`, carried since `sdk-v0.7`) into the same relative spot, so the path is the version: it moves with the SDK tag pinned in `SRC/Cargo.toml` and `.github/workflows/ci.yml`.
- **Publishing stays this crate's own retained publisher.** The runner's `unkept` helpers are for QoS 0 unretained agents; this controller publishes a deduplicated RETAINED tree at QoS 1 (meters QoS 0) from one thread (`src/bus/publication.rs`), so it takes the runner's `Session` for the connection and keeps `spawn_publisher` for the policy.

## Where the code falls short

- **Turning control on is a rebuild or an override file.** `control_enabled` is read from the compiled-in `config.ini` (or `APK_PLUGIN_CONFIG`); there is no runtime switch — by design, but it means a rig that wants control edits config, not a button.
- **The device tree is retained and named by device name.** `Device/{name}/…` leaves are keyed on the Dante name, which a rename changes (the old tree is cleared on a rename this controller sees; one made while it was down is not). A departed device's `snapshot` stays retained with `"online": false`.
- **Half a flow is inferred.** A legacy unicast TX record lists no channels and a modern RX record names none; `flowview` fills them from the other end and flags them, but a flow whose other end is not on the network stays half-known.

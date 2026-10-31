# 🔍 Architecture audit — PLUGIN.DANTE (2026-10-30)

Audited against the APK.audio multi-repo architecture standard: coupling, boundaries, duplication, contracts.
← [Audits](INDEX.md) · Improvements: [🛣Roadmap/IMPROVEMENTS.md](../%F0%9F%9B%A3Roadmap/IMPROVEMENTS.md)

## Bounded context
Dante discovery and (opt-in) control: mDNS Audinate service tags, SAP, ARC/conmon/heartbeat/flows/subscription wire protocols, published as device/channel/flow leaves under `APK.audio/System/Protocols/dante`. Rust 2024, one crate, ~20 k lines in `SRC/src` (sampled: `lib.rs`, `bus/`, `transport/`, `protocol/` module heads, `controller/`, `sim/`, `tests/`, compose, CI).

## Context map
| Talks to | How (topic / endpoint / file / import) | Relationship |
|---|---|---|
| APK.plugin.SDK (`apk-plugin-runner`, `apkaudio-contracts`) | Cargo git dep, `tag = "sdk-v0.5"` ([SRC/Cargo.toml](../../SRC/Cargo.toml)) | Conformist to the SDK (Shared Kernel for topic grammar, self-test, presence, broker auth/backoff) |
| DISCOVERY.Engine | compose `extends: ../../../DISCOVERY.Engine/Docker/plugin-base.yml`; the engine's compose `include:`s this file (`x-apk-plugin: true`) | Customer–Supplier (engine supplies the base service) — by sibling file path, not via the SDK's published `docker/plugin-base.yml` |
| DATABASE.volume.Log-STORAGE | named volume `apk-audio-logs` bound to `Documentation/LOGS`, declared identically here | Shared mutable state (by design: one log volume per node) |
| NODE.BareMetal supervisor / `GET /plugins` | retained `…/incoming/api` written by the runner | Published Language |
| DockTor | container labels `audio.apk.purpose*`, `audio.apk.endpoint.*` | Published Language (labels read by `docker inspect`) |
| APK.plugin.protocol.MAC_LOOKUP (`apkaudio-maclookup`) | Cargo git dep pinned by `rev` | Customer–Supplier |
| APK.plugin.discovery.RAVENNA (`apkaudio-ravenna`) | Cargo git dep pinned by `rev`, for the SDP parser | Customer–Supplier (shared SDP grammar) |
| Shell / Gui panels | `SRC/gui/dante/dante.json`, `SRC/gui/dante_channels/dante_channels.json` via `panels = [dante, dante_channels]` | Published Language |
| Any bus client | `…/dante/outgoing/command` in (canonical; `…/dante/Command` deprecated, removed at 0.2.0), `…/dante/Command/result` out | Published Language |

## Scorecard
| Category | Score (0–3) | Finding |
|---|---|---|
| Coupling & Cohesion | 3 | No source import from siblings; compose `extends` plugin-base and `include:`s the shared plugin-volumes file (house pattern, kept by design — PRINCIPLES.md). |
| Boundary Integrity | 3 | Vendor protocols sit behind `protocol/` and a `Transport` trait with a mock; `mdns_sd` is used only in `browser.rs`; MQTT only in `lib.rs` and `bus/`. |
| Duplication Control | 3 | Topic names owned once in `bus/topics.rs`; the session is the runner's `Session` + `paced`; MACs are LIB.MAC_LOOKUP's `Mac`; volumes come from `plugin-volumes.yml`. |
| Testing & Contracts | 3 | 251 `#[test]`s, protocol fuzz tests, a simulated device network and leaf/topic tests; the presence document is checked against `contracts/schemas/DeviceRecord.schema.json`. |
| Change management | 2 | CI pinned to `plugin-ci.yml@sdk-v0.5`, one canonical command door with a removal plan for the other; the crate is `0.1.0` with no release tags (publishing tags needs the owner). |
Score key: 3 meets the standard · 2 minor gaps · 1 significant gaps · 0 absent / violated.

## Findings
1. GOOD — every topic string is built in one module: [SRC/src/bus/topics.rs](../../SRC/src/bus/topics.rs) (`ROOT`, `device_prefix`, `channel_prefix`, both command doors) using `apkaudio_contracts::topics::sanitize_segment`.
2. GOOD — anti-corruption layer for the wire: [SRC/src/transport/contract.rs](../../SRC/src/transport/contract.rs) defines the `Transport` trait the controller is written against, with [SRC/src/transport/mock.rs](../../SRC/src/transport/mock.rs) and a full virtual Dante network in [SRC/src/sim/](../../SRC/src/sim/mod.rs) driving [SRC/tests/controller_sim.rs](../../SRC/tests/controller_sim.rs).
3. GOOD — `mdns_sd` appears in exactly one file, [SRC/src/browser.rs](../../SRC/src/browser.rs); the SAP payload is parsed by the shared `apkaudio-ravenna` SDP parser rather than a second copy ([SRC/Cargo.toml](../../SRC/Cargo.toml)).
4. GOOD — writes are refused by default: `control_enabled = false` in [SRC/config.ini](../../SRC/config.ini) is enforced by the `bus::ReadOnly` veto hook ([SRC/src/bus/read_only.rs](../../SRC/src/bus/read_only.rs)) on both doors.
5. **Open — needs owner: release tags.** Package `version = "0.1.0"` and no git tags; CI is pinned to `plugin-ci.yml@sdk-v0.5` now, but tagging this crate's releases is a publish the owner does. Smoke: [SMOKE.md](../%F0%9F%A7%A9Manual%20and%20Artifacts/SMOKE.md) (pushed + container healthy) — deployment only; payload shape is unit-tested (DeviceRecord check in `bus/device_leaves.rs`).

Delivered items from this audit are recorded in [🌍Publishing/DELIVERY.md](../%F0%9F%8C%8DPublishing/DELIVERY.md#delivered-from-the-2026-10-30-audit).

- **Needs owner — `maclookup-v0.2.0`.** `apkaudio-maclookup` stays on `rev = "7ba39dd…"` until the owner pushes LIB.MAC_LOOKUP and publishes that tag; then repin (W03 handoff). Workspace builds get the new `Mac` API through the engine `[patch]` today.

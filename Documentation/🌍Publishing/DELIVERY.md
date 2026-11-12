# Delivery — PLUGIN.DANTE

How it is built, tested and shipped, and where it lands.

← [Publishing](INDEX.md) · [Wiki home](../README.md)

## Build

- **No Dockerfile of its own.** `apk-dante` and `dante-ctl` are built into the shared plugin image `apk-plugins:local` by `PODS/POD.THICK/DISCOVERY.Engine/Docker/Dockerfile` (`cargo build --release --locked --bins --keep-going` over the `DISCOVERY.Engine/SRC` workspace, of which `SRC/` is a member). A crate that fails to compile becomes a sleeping stub listed in `/usr/local/bin/FAILED`. `config.ini` and the `gui/` console templates are compiled in.

## Test

By hand, before a push — nothing runs it automatically:

```sh
cd PODS/POD.THICK/DISCOVERY.Engine/SRC
cargo test -p apkaudio-dante
cargo run -p apkaudio-dante --bin dante-ctl -- --sim flows
```

At run time: the runner's self test on `…/dante/outgoing/selftest_run` (no socket). `python3 .apk.scripts/smoke.py PODS/POD.THICK/PLUGINS/PLUGIN.DANTE` writes [SMOKE.md](../%F0%9F%A7%A9Manual%20and%20Artifacts/SMOKE.md).

## Ship

- **Where it lands:** container `Plugin-DANTE` in the compose project `apk-audio`, host networking (mDNS and multicast do not cross a bridge), started by DockTor when a node declares the `discovery` role; `DISCOVERY.Engine/Docker/docker-compose.yml` `include:`s `Docker/docker-compose.yml`.
- **No listening port, no volume** beyond the shared log and OUI-cache volumes; it talks UDP to devices (ARC 4440, CMC 8800, settings 8700) and joins the heartbeat and conmon groups.
- **Live URL:** none; it is reached through the bus and its consoles.
- **Source:** pushed with the monorepo's `.apk.scripts/deploy_all.py`.

## Not automated

- The monorepo CI builds and tests nothing here (`.github/workflows/ci.yml` only deploys the website).
- No registry: the image is built on each bench.
- Control against real Dante hardware, and turning `control_enabled` on for a rig, are manual.

## Delivered 2026-10-31: portable file names (no `:` `|` or case twins)

- The monorepo now checks out on Windows and macOS: no tracked name holds `<>:"|?*`, a trailing dot or space, a device name or a case-only twin. Colon folders became dot folders (the POD.x convention).
- References to the renamed folders updated (`K8.runner.py`). Docs/comments only, no behaviour change.

## Delivered from the 2026-10-30 audit
- **Release tag `dante-v0.1.0`** — pushed 2026-10-31 with the owner's go-ahead.

PLUGIN.DANTE is one container (`Plugin-DANTE`) in the shared plugin image `apk-plugins:local`, built from the DISCOVERY.Engine workspace.

- **CI pinned to the SDK tag** — `.github/workflows/ci.yml` calls `plugin-ci.yml@sdk-v0.5`, the same tag `SRC/Cargo.toml` takes the runner and contracts by. Release tags for this crate stay open (needs owner). Standalone CI of the adopted compose needs the next SDK tag to carry `plugin-volumes.yml`.
- **One canonical command door** — `…/dante/outgoing/command` (house `baremetal_io`) is canonical; `…/dante/Command` is marked deprecated in `src/bus/topics.rs`, `config.ini` and the README, still accepted and logged once per process (`src/lib.rs`), removal at crate 0.2.0 once a census finds no publisher (none in the monorepo on 2026-10-30). `Command/result` answers both. Verified by `bus::topics::tests::topics_follow_the_contract`.
- **MQTT session from the runner** — the hand-built `MqttOptions` + credentials + `broker_backoff::drain` block in `run_controller_agent` is `apk_plugin_runner::session::Session::new("dante", "controller")…connect()` read through `session::paced` (ConnAck re-subscribe unchanged); client id is now `apk-dante-controller-<node>-<pid>-<nonce>`. The retained publisher thread stays (its retained QoS 1 policy is not the runner's unkept one — PRINCIPLES.md). Standalone build needs the next SDK tag.
- **Shared MAC type** — `transport/local_mac.rs` `parse_mac` and the two lowercase `format_mac`s (`controller/registry.rs`, `protocol/conmon/identity.rs`, re-export dropped from `protocol::conmon`) are gone; `apkaudio_maclookup::Mac::parse_any` / `Mac::from_octets(m).lower()` instead (handoff from W03-libs). Standalone needs the repin after `maclookup-v0.2.0`.
- **DeviceRecord contract test** — `bus::device_leaves::tests::the_presence_document_is_a_contract_device_record` round-trips the presence document through the schema-generated `DeviceRecord` and, in the monorepo, checks it against `contracts/schemas/DeviceRecord.schema.json` (every required key, no undeclared key). Flow and channel leaves are not DeviceRecords; their shapes stay pinned by the `bus/` leaf tests.
- **Volumes from the shared fragment** — the copied `apk-audio-logs` / `mac-lookup-cache` block is replaced by `include: ../../../DISCOVERY.Engine/Docker/plugin-volumes.yml`; `COMPOSE_PROFILES=discovery docker compose -f PODS/POD.THICK/PLUGINS/PLUGIN.DANTE/Docker/docker-compose.yml config -q` passes.
- **Shared SDP reader re-pinned, readers only** (batch follow-up to PLUGIN.RAVENNA #1) — `apkaudio-ravenna` moved from `rev = "55ff760…"` (5 commits behind) to `2695d40…`, the commit that makes PLUGIN.RAVENNA the one home of the SDP / SAP / PTP readers, with `default-features = false` so DANTE no longer pulls RAVENNA's mDNS browse agent, rumqttc and runner through it. `cargo test -p apkaudio-dante` 250 passed after the repin. Standalone resolution of that rev needs the owner to push PLUGIN.RAVENNA.
- **Compose `extends` into DISCOVERY.Engine** — Kept by design: the house plugin pattern (engine `[patch]` + `members/` links, one `--locked` plugin image); reason written in PRINCIPLES.md.

Tested: `cd PODS/POD.THICK/DISCOVERY.Engine/SRC && cargo test -p apkaudio-dante` — 229 + 21 tests pass (2 ignored).
- **Shared crates by published tag** — `apkaudio-maclookup` repinned from `rev = "7ba39dd…"` to `tag = "maclookup-v0.2.0"` (published by W03) and `apkaudio-ravenna` to `tag = "ravenna-v0.2.0"`; a standalone `git archive HEAD` build runs `cargo test` green against the GitHub tags, and the workspace `cargo test -p` still passes.
- **SDK repinned to `sdk-v0.7`** (298b52a) — `SRC/Cargo.toml` takes the runner and contracts, and `.github/workflows/ci.yml` calls `plugin-ci.yml`, at the same tag; it ships `docker/plugin-volumes.yml`, so plugin CI's standalone compose check resolves. Verified 2026-10-31: `git archive HEAD` alone, `cargo test` against GitHub — 250 pass, 2 ignored; plugin-ci's compose step reproduced (`plugin-base.yml` + `plugin-volumes.yml` from `sdk-v0.7`, `docker compose config -q`) passes.
- **SDK `sdk-v0.9`** (PLAN-3432.01) — `SRC/Cargo.toml` takes the SDK at `tag = "sdk-v0.9"`; `.github/workflows/ci.yml` calls `plugin-ci.yml@sdk-v0.9`; LIB.MAC_LOOKUP at `maclookup-v0.3.0` (each released on `sdk-v0.9`). Verified 2026-10-31: the tree alone (`git archive`, no `.cargo` patch) against GitHub, `cargo test --workspace --locked` in `SRC` — 250 pass; one `apkaudio-contracts` in the lock.

## Delivered 2026-11-11 – 2026-11-12

From this repository's own commits (the commit message is the record):

- pin sdk-v2.4 and the providers re-released on it (ROAD-3731: contracts 2.4.0 published) (`672cde5`)
- ROAD-3731: error/warn prints go through apk_plugin_runner::elog! (12 lines) so they reach System/Log/<token>/<level> (`7fe1d36`)

## Releases
- **Released `2.0.0`, tag `v2.0.0`** (2026-11-01, ROAD-3452, the owner's V2) — on `sdk-v2.0` (contracts 2.0.0); every manifest says 2.0.0; GitHub release `v2.0.0`.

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

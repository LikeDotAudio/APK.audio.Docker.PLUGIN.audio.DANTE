# Development ideas in PLUGIN.DANTE

← [Notes and Ideas](INDEX.md) · [Wiki home](../README.md) · [Repo README](../../README.md)

These are directions that the code and its history show. This page holds no to-do list. Roadmap items live only in the monorepo `roadmap.htm`.

## Sans-IO protocol, one seam to the wire

All codecs are pure functions of bytes. The controller talks to the wire only through `DeviceIo` (`src/controller/io.rs`). This is why the state machine runs in tests against a fake network.

## One worker per device

Each device has its own queue (`src/controller/worker.rs`). A command and the read that follows it cannot be interleaved with another command to the same device.

## A library first, a container second

The same pieces serve the container and `dante-ctl`. Hooks let the bus, or any other consumer, listen and veto.

## Passive telemetry is free

Heartbeats arrive about once a second without a request. The code takes signal presence, flow latency, late packets and traffic from them, and trusts a record only when it is whole.

## The bus speaks in small leaves

A panel field binds one leaf to one string. That rule made `CONTROL_KEYS` and `flow_summary` exist beside the `snapshot` JSON.

*Part of APK.audio. MIT Licence.*

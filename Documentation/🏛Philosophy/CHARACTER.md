# The character of PLUGIN.DANTE

← [Philosophy](INDEX.md) · [Wiki home](../README.md) · [Repo README](../../README.md)

## What it cares about

It cares about not breaking a show. It cares about saying what it knows and what it only guesses.

## Its voice

The config file argues with the reader: "Turning control on is a deliberate act at the rig that owns the network" (`config.ini`).

It names a lost argument with its own past: "Two agents cannot both bind UDP 9875; the second silently gets nothing. ... Duplicated listeners fail this way." (`src/lib.rs:42`).

It refuses to lose a question: "silence would leave the sender unable to tell a typo from a dead plugin" (`src/bus/command.rs`).

## Odd choices, and the scars behind them

- **Read-only by default.** Writes are a veto hook, not a missing feature. `dante-ctl --read-only` uses the same seam.
- **Metering is a write.** A meter request goes to the device, so `control_enabled = false` also turns meters off.
- **A simulator with its own byte codec.** `src/sim/wire.rs` does not use the protocol modules. A witness must not share the primitives that it checks.
- **No panics on hostile bytes.** `src/protocol/bytes.rs` is the only place that indexes a slice. Every reader returns `Option`. Fuzz tests feed truncated captures to each parser.
- **Captured bytes are the fixtures.** The fixtures are real replies from a reference project, not invented frames (`src/protocol/arc/fixtures.rs`).
- **The vendor claim and the OUI sit side by side.** A device can say `PreSonus` while IEEE registered an OEM. The plugin shows both (`src/bus/device_leaves.rs:13`).
- **A deprecated door that logs itself.** `…/dante/Command` still works, logs one line when used, and ends at crate 0.2.0.

*Part of APK.audio. MIT Licence.*

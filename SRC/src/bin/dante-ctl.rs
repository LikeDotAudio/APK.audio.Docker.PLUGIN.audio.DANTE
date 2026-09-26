// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `dante-ctl` — the controller from a terminal: list, inspect, route, rename,
//! set, identify, watch. No MQTT, no container — `Browser` + `UdpTransport` +
//! `ControllerHandle`, exactly the pieces the container wires, driven by argv.
//!
//! WHY `--sim`. It swaps the network for two virtual devices on loopback
//! (`sim::VirtualDevice`), so every command can be demoed and scripted with no
//! hardware and no risk to a live system. WHY `--read-only`. It installs a
//! veto hook — the same seam the container's show-lock uses — so nothing that
//! changes a device can leave this process. Discovery and interrogation still
//! run (they are reads); commands are refused before they reach the wire.
//!
//! Argument parsing is std-only on purpose: the grammar is a handful of
//! positional words, not worth a dependency.

use apkaudio_dante::browser::Browser;
use apkaudio_dante::controller::{ControllerConfig, ControllerHandle};
use apkaudio_dante::flowview::{self, FlowView};
use apkaudio_dante::hooks::{listener, Event, FnHook, Hooks};
use apkaudio_dante::model::{Command, CommandOutcome, Device, Direction, Subscription};
use apkaudio_dante::sim::{self, PortMapTransport, VirtualDevice, VirtualDeviceConfig};
use apkaudio_dante::transport::{Transport, UdpTransport};
use serde_json::{json, Value};
use std::process::ExitCode;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const USAGE: &str = "\
dante-ctl — Dante controller CLI

USAGE: dante-ctl [--json] [--wait SECS] [--read-only] [--sim] <COMMAND> [ARGS]

COMMANDS
  list                                   devices found (name, model, address, channels)
  show <device>                          one device in full
  routes                                 the routing matrix
  flows [device]                         audio flows and the channels in each slot
  subscribe <rx_dev> <rx_ch> <tx_ch>@<tx_dev>
                                         route a TX channel into an RX channel
  unsubscribe <rx_dev> <rx_ch>           clear an RX channel's route
  rename <device> <new-name>             rename a device
  set-rate <device> <hz>                 sample rate (44100, 48000, 96000, …)
  set-latency <device> <us>              latency in microseconds
  identify <device>                      flash the identify LED
  watch                                  print every controller event until Ctrl-C

OPTIONS
  --json        machine-readable output
  --wait SECS   discovery window before acting (default 3; 1 with --sim)
  --read-only   refuse every command before it reaches the wire (veto hook)
  --sim         run against two virtual devices on loopback, not the network

<rx_ch> is a channel number or an RX channel name.";

struct Options {
    json: bool,
    wait: Option<f64>,
    read_only: bool,
    sim: bool,
    command: String,
    args: Vec<String>,
}

fn parse_args(argv: Vec<String>) -> Result<Options, String> {
    let mut o = Options { json: false, wait: None, read_only: false, sim: false, command: String::new(), args: Vec::new() };
    let mut it = argv.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--read-only" => o.read_only = true,
            "--sim" => o.sim = true,
            "--wait" => {
                let v = it.next().ok_or("--wait needs a number of seconds")?;
                o.wait = Some(v.parse::<f64>().ok().filter(|s| *s >= 0.0).ok_or(format!("bad --wait {v:?}"))?);
            }
            "-h" | "--help" => return Err(String::new()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ if o.command.is_empty() => o.command = a,
            _ => o.args.push(a),
        }
    }
    if o.command.is_empty() {
        return Err(String::new());
    }
    let want = match o.command.as_str() {
        "flows" if o.args.len() <= 1 => o.args.len(),
        "list" | "routes" | "watch" | "flows" => 0,
        "show" | "identify" => 1,
        "unsubscribe" | "rename" | "set-rate" | "set-latency" => 2,
        "subscribe" => 3,
        other => return Err(format!("unknown command {other:?}")),
    };
    if o.args.len() != want {
        return Err(format!("{} takes {want} argument(s), got {}", o.command, o.args.len()));
    }
    Ok(o)
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args().skip(1).collect()) {
        Ok(o) => o,
        Err(why) => {
            if !why.is_empty() {
                eprintln!("dante-ctl: {why}\n");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(why) => {
            eprintln!("dante-ctl: {why}");
            ExitCode::from(1)
        }
    }
}

/// Everything that must outlive the command: the sims or the browser.
enum Source {
    Sim(Vec<VirtualDevice>),
    Network(Browser),
}

fn run(opts: Options) -> Result<bool, String> {
    let hooks = Hooks::new();
    if opts.read_only {
        hooks.add(Arc::new(FnHook {
            name: "read-only".to_string(),
            on_event: |_: &Event| {},
            before_command: |c: &Command, _: Option<&Device>| match c {
                Command::Refresh { .. } => Ok(()),
                _ => Err("dante-ctl is running --read-only".to_string()),
            },
        }));
    }
    if opts.command == "watch" {
        if !opts.json {
            eprintln!("watching — Ctrl-C to stop");
        }
        let json = opts.json;
        hooks.add(listener("printer", move |e| print_event(e, json)));
    }

    // The controller retries timeouts itself (fresh transaction id each
    // time), so the transport sends each attempt once.
    let udp: Arc<dyn Transport> =
        Arc::new(UdpTransport::new().map_err(|e| format!("udp: {e}"))?.with_retries(0));
    let (ctl, source) = if opts.sim {
        let devices = start_sims()?;
        let map = PortMapTransport::new(udp);
        for d in &devices {
            map.add(d);
        }
        let config = ControllerConfig {
            request_timeout: Duration::from_millis(500),
            refresh_interval: Duration::ZERO,
            heartbeat: false,
            notifications: false,
            metering: false,
            host_mac: Some([0x02, 0x44, 0x43, 0x54, 0x4C, 0x01]),
            ..ControllerConfig::default()
        };
        let ctl = ControllerHandle::start(config, Arc::new(map), hooks);
        for d in &devices {
            // What the sim would multicast (how conmon writes are confirmed)
            // goes straight to this controller — never onto a real group.
            let c = ctl.clone();
            d.set_notification_sink(move |from, bytes| c.feed_notification(from, bytes));
            for adv in d.advertisements() {
                ctl.feed(adv);
            }
        }
        (ctl, Source::Sim(devices))
    } else {
        let ctl = ControllerHandle::start(ControllerConfig::default(), udp, hooks);
        let (tx, rx) = mpsc::channel();
        let browser = Browser::start(tx)?;
        let feeder = ctl.clone();
        std::thread::spawn(move || {
            for adv in rx {
                feeder.feed(adv);
            }
        });
        (ctl, Source::Network(browser))
    };

    let window = Duration::from_secs_f64(opts.wait.unwrap_or(if opts.sim { 1.0 } else { 3.0 }));
    settle(&ctl, window);
    let result = act(&ctl, &opts);
    ctl.shutdown();
    match source {
        Source::Network(b) => b.stop(),
        Source::Sim(devices) => devices.iter().for_each(|d| d.stop()),
    }
    result
}

/// Two devices that make a useful demo: a stagebox feeding a desk, one route
/// already patched. The stagebox speaks the MODERN flow commands, the desk
/// the legacy ones — so `flows` shows both generations. Linked, so a route
/// made on the desk sets up the stagebox's TX flow.
fn start_sims() -> Result<Vec<VirtualDevice>, String> {
    let stagebox = VirtualDeviceConfig::new("Stagebox", 8, 2)
        .with_tx_names(&["Kick", "Snare", "Hat", "Bass", "Gtr", "Keys", "Vox-1", "Vox-2"])
        .modern_flows()
        .leader();
    let desk = VirtualDeviceConfig::new("Desk", 2, 8)
        .with_tx_names(&["Mix-L", "Mix-R"])
        .with_subscription(1, "Kick", "Stagebox")
        .with_subscription(2, "Snare", "Stagebox");
    let devices = vec![
        VirtualDevice::start(stagebox).map_err(|e| format!("sim: {e}"))?,
        VirtualDevice::start(desk).map_err(|e| format!("sim: {e}"))?,
    ];
    sim::link(&devices.iter().collect::<Vec<_>>());
    Ok(devices)
}

/// Wait out the discovery window, then (briefly) for every device found to
/// finish its first interrogation, so `list` does not print half-read boxes.
fn settle(ctl: &ControllerHandle, window: Duration) {
    std::thread::sleep(window);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let devices = ctl.devices();
        if devices.iter().all(|d| d.last_interrogated > 0 || d.last_error.is_some()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn act(ctl: &ControllerHandle, opts: &Options) -> Result<bool, String> {
    let a = &opts.args;
    let command = match opts.command.as_str() {
        "list" => {
            print_list(&ctl.devices(), opts.json);
            return Ok(true);
        }
        "show" => {
            let d = ctl.device(&a[0]).and_then(|h| h.snapshot()).ok_or(format!("no device {:?}", a[0]))?;
            print_show(&d, opts.json);
            return Ok(true);
        }
        "routes" => {
            print_routes(&ctl.routing(), opts.json);
            return Ok(true);
        }
        "flows" => {
            let devices = ctl.devices();
            if let Some(name) = a.first().filter(|n| !devices.iter().any(|d| d.name == **n)) {
                return Err(format!("no device {name:?}"));
            }
            let views: Vec<FlowView> =
                flowview::resolve(&devices).into_iter().filter(|v| a.first().is_none_or(|n| *n == v.device)).collect();
            print_flows(&views, opts.json);
            return Ok(true);
        }
        "watch" => {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        "subscribe" => {
            let (tx_channel, tx_device) =
                a[2].rsplit_once('@').ok_or(format!("expected <tx_ch>@<tx_dev>, got {:?}", a[2]))?;
            Command::Subscribe {
                rx_device: a[0].clone(),
                rx_channel: rx_channel(ctl, &a[0], &a[1])?,
                tx_device: tx_device.to_string(),
                tx_channel: tx_channel.to_string(),
            }
        }
        "unsubscribe" => Command::Unsubscribe { rx_device: a[0].clone(), rx_channel: rx_channel(ctl, &a[0], &a[1])? },
        "rename" => Command::SetDeviceName { device: a[0].clone(), name: a[1].clone() },
        "set-rate" => Command::SetSampleRate { device: a[0].clone(), sample_rate: number(&a[1])? },
        "set-latency" => Command::SetLatency { device: a[0].clone(), latency_us: number(&a[1])? },
        "identify" => Command::Identify { device: a[0].clone() },
        other => return Err(format!("unknown command {other:?}")),
    };
    let outcome = ctl.execute(command);
    print_outcome(&outcome, opts.json);
    Ok(outcome.ok)
}

fn number<T: std::str::FromStr>(s: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("not a number: {s:?}"))
}

/// An RX channel by number, or by its name on the device.
fn rx_channel(ctl: &ControllerHandle, device: &str, arg: &str) -> Result<u16, String> {
    if let Ok(n) = arg.parse::<u16>() {
        return Ok(n);
    }
    let d = ctl.device(device).and_then(|h| h.snapshot()).ok_or(format!("no device {device:?}"))?;
    d.rx.values()
        .find(|c| c.name == arg)
        .map(|c| c.number)
        .ok_or(format!("{device} has no RX channel named {arg:?}"))
}

// ── Output ────────────────────────────────────────────────────────────────

fn print_json(v: &impl serde::Serialize) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("dante-ctl: json: {e}"),
    }
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("-")
}

fn print_list(devices: &[Device], json: bool) {
    if json {
        return print_json(&devices);
    }
    if devices.is_empty() {
        println!("no Dante devices found");
        return;
    }
    println!("{:<24} {:<16} {:<18} {:<16} {:>4} {:>4}  {}", "NAME", "MANUFACTURER", "MODEL", "ADDRESS", "TX", "RX", "RATE");
    for d in devices {
        let addr = d.primary_address().map(|a| a.to_string()).unwrap_or_else(|| "-".into());
        let rate = d.settings.sample_rate.map(|r| r.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "{:<24} {:<16} {:<18} {:<16} {:>4} {:>4}  {}{}",
            d.name,
            opt(&d.manufacturer),
            opt(&d.model),
            addr,
            d.tx_count,
            d.rx_count,
            rate,
            if d.online { "" } else { "  (offline)" }
        );
    }
}

fn print_show(d: &Device, json: bool) {
    if json {
        return print_json(d);
    }
    println!("{}", d.name);
    println!("  manufacturer  {}", opt(&d.manufacturer));
    println!("  model         {} ({})", opt(&d.model), opt(&d.model_id));
    println!("  software      {}", opt(&d.software_version));
    println!("  mac           {}", opt(&d.mac));
    let addrs: Vec<String> = d.endpoints.addresses.iter().map(|a| a.to_string()).collect();
    println!("  addresses     {}", addrs.join(", "));
    println!(
        "  sample rate   {}   encoding {}   latency {}",
        d.settings.sample_rate.map(|v| format!("{v} Hz")).unwrap_or("-".into()),
        d.settings.encoding.map(|v| format!("{v}-bit")).unwrap_or("-".into()),
        d.settings.latency_us.map(|v| format!("{v} µs")).unwrap_or("-".into()),
    );
    if !d.clock.role.is_empty() {
        println!("  clock         {}", d.clock.role);
    }
    if let Some(e) = &d.last_error {
        println!("  last error    {e}");
    }
    println!("  TX ({})", d.tx.len());
    for c in d.tx.values() {
        println!("    {:>3}  {}", c.number, c.name);
    }
    println!("  RX ({})", d.rx.len());
    for c in d.rx.values() {
        let route = d
            .subscriptions
            .iter()
            .find(|s| s.rx_channel == c.number)
            .map(|s| format!("<- {}@{}  [{}]", s.tx_channel_name, s.tx_device, status_word(s)))
            .unwrap_or_default();
        println!("    {:>3}  {:<20} {}", c.number, c.name, route);
    }
}

fn status_word(s: &Subscription) -> String {
    serde_json::to_value(s.status).ok().map(|v| match v {
        Value::String(s) => s,
        other => other.to_string(),
    })
    .unwrap_or_default()
}

fn print_routes(routes: &[Subscription], json: bool) {
    if json {
        return print_json(&routes);
    }
    if routes.is_empty() {
        println!("no routes");
        return;
    }
    for s in routes {
        println!(
            "{}:{} ({})  <-  {}@{}   [{}]",
            s.rx_device,
            s.rx_channel,
            s.rx_channel_name,
            s.tx_channel_name,
            s.tx_device,
            status_word(s)
        );
    }
}

/// One header line per flow, one line per slot:
/// `Desk rx-1  unicast 127.0.0.11:14337  48000 Hz 24-bit 1000 µs  <- Stagebox`
/// `    slot 1  ch 1   01            <- Kick@Stagebox`
fn print_flows(views: &[FlowView], json: bool) {
    if json {
        return print_json(&views);
    }
    if views.is_empty() {
        println!("no flows");
        return;
    }
    for v in views {
        let endpoint = match (v.address, v.port) {
            (Some(a), Some(p)) => format!("{a}:{p}"),
            (None, Some(p)) => format!("*:{p}"),
            _ => "-".into(),
        };
        let mut head = vec![
            format!("{} {}", v.device, v.key),
            if v.multicast { "multicast" } else { "unicast" }.to_string(),
            endpoint,
        ];
        head.extend(v.sample_rate.map(|r| format!("{r} Hz")));
        head.extend(v.encoding.map(|e| format!("{e}-bit")));
        head.extend(v.latency_us.map(|l| format!("{l} µs")));
        head.extend(v.peer.as_deref().map(|p| format!("{} {p}", if v.direction == Direction::Tx { "->" } else { "<-" })));
        if v.inferred {
            head.push("(channels inferred from the other end)".into());
        }
        println!("{}", head.join("  "));
        if v.slots.is_empty() {
            println!("    (channels not reported)");
        }
        for s in &v.slots {
            let channel = if s.channel == 0 { "-".to_string() } else { s.channel.to_string() };
            let source = s.source.as_deref().map(|x| format!("<- {x}")).unwrap_or_default();
            let line = format!("    slot {:<2}  ch {:<4} {:<14} {}", s.slot, channel, s.name.as_deref().unwrap_or("-"), source);
            println!("{}", line.trim_end());
        }
    }
}

fn print_outcome(o: &CommandOutcome, json: bool) {
    if json {
        return print_json(o);
    }
    println!("{} {}: {}", if o.ok { "ok" } else { "FAILED" }, o.command.target(), o.detail);
}

/// One line per event, or one JSON object per line with `--json`.
fn print_event(e: &Event, json: bool) {
    let v = event_json(e);
    if json {
        return emit_line(&v.to_string());
    }
    let text = match e {
        Event::DeviceAppeared(d) => format!("appeared   {}", d.name),
        Event::DeviceUpdated(d) => format!("updated    {}", d.name),
        Event::DeviceLeft(d) => format!("left       {}", d.name),
        Event::DeviceRenamed { old, device } => format!("renamed    {old} -> {}", device.name),
        Event::ChannelsChanged { device, direction } => {
            format!("channels   {device} {}", if *direction == Direction::Tx { "tx" } else { "rx" })
        }
        Event::SubscriptionChanged { rx_device, rx_channel, now, .. } => match now {
            Some(s) => format!("route      {rx_device}:{rx_channel} <- {}@{} [{}]", s.tx_channel_name, s.tx_device, status_word(s)),
            None => format!("route      {rx_device}:{rx_channel} cleared"),
        },
        Event::Metering { device, levels } => format!("meters     {device} ({} channels)", levels.len()),
        Event::CommandCompleted(o) => {
            format!("command    {} {}: {}", if o.ok { "ok" } else { "FAILED" }, o.command.target(), o.detail)
        }
        Event::ControlError { device, detail } => format!("error      {device}: {detail}"),
    };
    emit_line(&text);
}

/// One line to stdout from a hook thread. `watch | head` closes the pipe;
/// that is the reader saying "enough", so exit quietly instead of panicking
/// on every thread that prints next.
fn emit_line(line: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{line}").and_then(|_| out.flush()).is_err() {
        std::process::exit(0);
    }
}

fn event_json(e: &Event) -> Value {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut v = match e {
        Event::DeviceAppeared(d) => json!({"kind": "device_appeared", "device": d.name, "snapshot": d}),
        Event::DeviceUpdated(d) => json!({"kind": "device_updated", "device": d.name, "snapshot": d}),
        Event::DeviceLeft(d) => json!({"kind": "device_left", "device": d.name}),
        Event::DeviceRenamed { old, device } => json!({"kind": "device_renamed", "device": device.name, "old": old}),
        Event::ChannelsChanged { device, direction } => {
            json!({"kind": "channels_changed", "device": device, "direction": direction})
        }
        Event::SubscriptionChanged { before, now, rx_device, rx_channel } => json!({
            "kind": "subscription_changed", "device": rx_device, "rx_channel": rx_channel,
            "before": before, "now": now,
        }),
        Event::Metering { device, levels } => json!({"kind": "metering", "device": device, "levels": levels}),
        Event::CommandCompleted(o) => json!({"kind": "command_completed", "device": o.command.target(), "outcome": o}),
        Event::ControlError { device, detail } => json!({"kind": "control_error", "device": device, "detail": detail}),
    };
    v["ts"] = json!(ts);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn options_and_positionals_parse_in_any_order() {
        let o = parse_args(argv("subscribe --sim Desk 3 Kick@Stagebox --json --wait 0.5")).unwrap();
        assert!(o.sim && o.json);
        assert_eq!(o.wait, Some(0.5));
        assert_eq!(o.args, ["Desk", "3", "Kick@Stagebox"]);
    }

    #[test]
    fn flows_takes_an_optional_device() {
        assert!(parse_args(argv("flows")).unwrap().args.is_empty());
        assert_eq!(parse_args(argv("flows Desk --json")).unwrap().args, ["Desk"]);
        assert!(parse_args(argv("flows Desk Stagebox")).is_err());
    }

    #[test]
    fn wrong_arity_and_unknown_words_are_refused() {
        assert!(parse_args(argv("subscribe Desk 3")).is_err());
        assert!(parse_args(argv("frobnicate")).is_err());
        assert!(parse_args(argv("list --bogus")).is_err());
        assert!(parse_args(argv("")).is_err());
    }
}

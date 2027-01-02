//! `tailnetd` — the daemon binary.
//!
//! Loads persisted prefs, optionally auto-starts the node if the last intent was "up", then serves
//! the LocalAPI socket until SIGINT/SIGTERM, shutting the engine down cleanly on exit. A SIGHUP is
//! handled separately — as a *reload*, not a shutdown (see [`sighup_reload_loop`]).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tailscaled_rs::conffile;
use tailscaled_rs::hostreap;
use tailscaled_rs::ipn::{self, Backend};
use tailscaled_rs::prefs::Prefs;
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

/// Env var the underlying engine reads to confirm the operator opted into experimental software.
const EXPERIMENT_VAR: &str = "TS_RS_EXPERIMENT";
/// The exact value the engine requires; anything else (or unset) is a refusal.
const REQUIRED_EXPERIMENT_VALUE: &str = "this_is_unstable_software";

/// Multi-line `--version` block, mirroring the *shape* of Go `tailscaled`'s `version.String()`: the
/// semver on line 1, then two-space-indented detail lines. Go prints `tailscale commit: <sha>` and
/// `go version: <...>`; the faithful analogues here are `commit:` (our git SHA, `-dirty`-suffixed
/// when the tree was dirty at build time) and `rustc version:` (the toolchain that built us). Both
/// values are stamped at compile time by `build.rs`, each falling back to `unknown` when git/rustc
/// were unavailable. clap prints this for `--version`; `-V` still prints the bare semver.
const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n  commit: ",
    env!("TAILNETD_GIT_COMMIT"),
    "\n  rustc version: ",
    env!("TAILNETD_RUSTC_VERSION"),
);

/// `tailnetd` command-line flags (the analogue of Go `tailscaled`'s flag set).
///
/// The daemon was historically env-only (`TAILNETD_STATE_DIR` / `TAILNETD_SOCKET` / `TAILNETD_LOG`);
/// these flags are the Go-faithful CLI surface over the same knobs. **A flag, when given, OVERRIDES
/// the corresponding env var** (Go resolves flags first); when omitted, the existing env/default
/// resolution (`tailscaled_rs::state_dir` / `socket_path`) is unchanged, so existing env-driven
/// deployments behave exactly as before.
///
/// The data path is the one knob that is BOTH: `--tun` is a launch flag here as it is in Go, and it
/// is also a pref (`tnet up --tun`/`--tun-name`/`--tun-mtu`), because the pref is what reaches the
/// engine. The flag resolves onto that pref at startup — see the `--tun` field below and
/// [`tailscaled_rs::tunflag`] — so a Go-shaped command line and a `tnet up` end at the same place
/// instead of at two competing answers. `--port` (the WireGuard/disco UDP listen port) is a plain
/// startup flag (see below) — the engine gained a configurable listen port in v0.40.0.
#[derive(Parser, Debug)]
#[command(
    name = "tailnetd",
    about = "The tailscaled-rs daemon (experimental WireGuard mesh node)",
    version,
    long_version = LONG_VERSION
)]
struct Args {
    /// Directory for daemon state (node key, prefs). Overrides `TAILNETD_STATE_DIR`. When omitted,
    /// resolves as before: `TAILNETD_STATE_DIR`, else the system path when root, else an XDG/HOME
    /// path. Go `tailscaled --statedir`. NOTE: relocating the state dir also moves the default socket
    /// to `<DIR>/tailnetd.sock` (unless `TAILNETD_SOCKET`/`--socket` is set), so the `tnet` client
    /// must be pointed at it — `tnet --socket <DIR>/tailnetd.sock …` (or export `TAILNETD_SOCKET`) —
    /// since `tnet` has no `--statedir` of its own.
    #[arg(long, value_name = "DIR")]
    statedir: Option<PathBuf>,
    /// Encrypt the daemon's state file on disk (Go `tailscaled --encrypt-state`). **Accepted by the
    /// parser, then refused at startup when it is on** — see `can_encrypt_state`. Go seals the
    /// state file to the device's TPM (Linux and Windows only) by prefixing the state path with
    /// `tpm:`, and when the flag is *unset* enables that by itself wherever the platform supports it
    /// or the syspolicy key `EncryptState` asks for it.
    ///
    /// This fork has no state-store provider layer and no TPM/keystore integration: prefs and the
    /// node key are written as plain JSON under a `0700` state dir, which `docs/THREAT_MODEL.md`
    /// records as a trust boundary. At-rest encryption is therefore **out of scope for now**, and
    /// the flag says so rather than being an unknown argument or a silent no-op that would claim
    /// protection this build does not provide.
    ///
    /// Tri-state, like Go's `boolFlag` (`cmd/tailscaled/flag.go`), which tracks whether it was ever
    /// set: absent, `--encrypt-state` (= on), or `--encrypt-state=false` (explicitly off, and inert
    /// — Go validates only the "on" case). Go's `flag` package accepts a value for a bool flag only
    /// in the `=` form, hence `require_equals`; the value spellings are Go's `strconv.ParseBool`
    /// set, see `parse_go_bool`.
    #[arg(
        long,
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = parse_go_bool
    )]
    encrypt_state: Option<bool>,
    /// Path of the LocalAPI control socket. Overrides `TAILNETD_SOCKET`. When omitted, resolves to
    /// `TAILNETD_SOCKET` else `<statedir>/tailnetd.sock`. Go `tailscaled --socket`.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Path of the BIRD control socket, for a subnet router that hands its advertised routes to a
    /// BIRD BGP daemon (Go `tailscaled --bird-socket`). **Accepted by the parser, then refused at
    /// startup** — see `bird_socket_refusal`. Go passes the path to its engine
    /// (`wgengine.Config.BIRDSocket`, constructed via `wgengine.HookNewBird`), which enables BIRD's
    /// `tailscale` protocol while this node is a *primary* subnet router and disables it otherwise.
    /// That toggle lives inside the engine's reconfigure cycle, which this daemon does not own, and
    /// the `tailscale-rs` engine exposes no BIRD hook — so there is nothing here to hand the socket
    /// to. Declaring the flag anyway is the whole point: a Go-shaped command line gets a startup
    /// error that NAMES the missing integration instead of clap's generic "unexpected argument",
    /// and — unlike silently ignoring it — a subnet router is never left believing its BGP
    /// announcements are being driven when nothing is connected to BIRD. Declaring it
    /// unconditionally is also the closer of Go's two shapes: `buildfeatures.HasBird` is `true`
    /// unless the binary was built with `ts_omit_bird`, so Go's *default* build registers the flag
    /// and refuses it (`--bird-socket is not supported on %s`) when no hook is linked in. The shape
    /// that never declares it is the `ts_omit_bird` opt-out, and it produces exactly the "flag
    /// provided but not defined" that this refusal exists to replace.
    #[arg(long, value_name = "PATH")]
    bird_socket: Option<String>,
    /// Log verbosity: `0` (default, info), `1` (debug), `2+` (trace). Overrides the `TAILNETD_LOG`
    /// env filter when given. Go `tailscaled --verbose`.
    #[arg(long, short = 'v', value_name = "LEVEL")]
    verbose: Option<u8>,
    /// Tunnel interface name; use `userspace-networking` to not use TUN (Go `tailscaled --tun`).
    /// This is the single most-copied flag on a `tailscaled` command line — packaged systemd units,
    /// container entrypoints and cloud images all pass `--tun=userspace-networking` or
    /// `--tun=tailscale0` — so it is accepted in Go's full grammar: a device name (`tailscale0`),
    /// `userspace-networking`, `tap:TAPNAME[:BRIDGENAME]`, or a comma-separated fallback list of
    /// those tried left to right (Go's `createEngine` loop; `tailscale0,userspace-networking` is
    /// Go's own Synology default). [`tailscaled_rs::tunflag`] resolves the value and owns every
    /// refusal — a name this build cannot provide is a startup error that says which and why.
    ///
    /// **The resolved data path lands in the TUN prefs** (`tun_enabled`/`tun_name` — the same prefs
    /// `tnet up --tun`/`--tun-name` write), because in this fork the pref is what reaches the
    /// engine. Go instead threads `args.tunname` straight into `wgengine.Config`; it has no pref to
    /// collide with. Mapping the flag onto the pref keeps a single answer to "what data path is this
    /// node on" — see `Backend::apply_tun_flag`, which also explains why it persists.
    ///
    /// **Deliberate deviation: omitting the flag does not mean `tailscale0`.** Go's flag carries a
    /// per-platform device default, so a bare `tailscaled` runs in TUN mode; an absent `--tun` here
    /// leaves the persisted pref alone, and that pref defaults to the userspace netstack. A daemon
    /// that started capturing OS-wide traffic because a flag was left OFF would be a far worse
    /// surprise than a copied command line having to name the mode it wants.
    #[arg(long, value_name = "NAME")]
    tun: Option<String>,
    /// Fixed UDP port for WireGuard + disco (Go `tailscaled --port`). When omitted, falls back to the
    /// `PORT` env var (Go's `EnvironmentFile` convention; the explicit flag wins); an empty or
    /// malformed `PORT` is ignored and falls back to the platform default (`0` = OS-chosen ephemeral
    /// port on Unix, `41641` on Windows, matching Go `cmd/tailscaled/tailscaled.go:107-122`). Pin it
    /// (`--port 41641`) when behind a firewall that only forwards/pinholes a fixed UDP port, so the
    /// node's endpoint is stable across restarts. If the chosen port is already taken at startup the
    /// engine falls back to an ephemeral port rather than failing bring-up (a collision never takes
    /// the node down). `0` means "pick any".
    #[arg(long, value_name = "PORT")]
    port: Option<u16>,
    /// Declarative config SOURCE (Go `tailscaled --config`, the `ipn.ConfigVAlpha` JSON). Loaded at
    /// startup and merged over the persisted prefs — the headless/automated path for setting prefs
    /// without an interactive `tnet up`. An `AuthKey` (or `file:<path>`) in the config registers the
    /// node. Fails fast on a malformed/unsupported-version config.
    ///
    /// The value is a *source*, not merely a path (Go's flag doc: "path to config file, or
    /// 'vm:user-data' to use the VM's user-data (EC2); prefix with 'optional:' to boot unconfigured
    /// when the source is absent instead of failing"):
    ///
    /// * `<path>` — a JSON config file on disk;
    /// * `vm:user-data` — the VM's user-data from the instance metadata service of EC2;
    /// * `optional:<source>` — an ABSENT source is not fatal: the node boots unconfigured and can be
    ///   enrolled interactively instead of refusing to start. A source that is present but INVALID
    ///   still fails. This is what makes the `--config optional:vm:user-data` line in a cloud-init
    ///   template safe to paste onto a host that is not the cloud it was written for.
    ///
    /// (SIGHUP re-read is a follow-up: it shares the same blocker as the existing prefs reload —
    /// adopting changed config fields into a *running* engine needs an `ipn` `reload_prefs` primitive
    /// this crate does not yet own. The `reload-config` LocalAPI verb re-reads this same source.)
    #[arg(long, value_name = "SOURCE")]
    config: Option<String>,
    /// Bind this node's identity to a hardware-backed key (Go `tailscaled --hardware-attestation`).
    /// **Accepted by the parser, then refused at startup when it is on** — see
    /// `can_use_hardware_attestation`. Go uses TPM 2.0 on Linux and Windows, the Secure Enclave on
    /// macOS and iOS and Keystore on Android, then marks the node hardware-attested to its backend;
    /// when the flag is unset it defaults from the syspolicy key `HardwareAttestation`.
    ///
    /// There is no hardware key store anywhere in this fork — the node key is generated and held by
    /// the `tailscale-rs` engine and persisted as an ordinary file — so there is no attestation key
    /// to bind an identity to. **Out of scope for now**, and refused rather than ignored: a silently
    /// accepted flag would leave an operator believing the identity is sealed to this machine.
    ///
    /// Tri-state like `--encrypt-state` above; `--hardware-attestation=false` is accepted and inert.
    #[arg(
        long,
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = parse_go_bool
    )]
    hardware_attestation: Option<bool>,
    /// Run a SOCKS5 proxy on `[host:]port` that dials **over the tailnet** (Go `tailscaled
    /// --socks5-server`). A bare port (`1055`) binds `127.0.0.1:<port>`; pass an explicit address to
    /// bind elsewhere. The proxy has no password: everybody who can reach the port can reach the
    /// tailnet, and the internet through the exit node. It reaches names and IP addresses through the tailnet only: nodes,
    /// accepted subnet routes, and everything else through the exit node. So a netstack/no-TUN daemon
    /// can route an app's traffic through the tailnet without root or a TUN device. Off unless given.
    #[arg(long, value_name = "[HOST:]PORT")]
    socks5_server: Option<String>,
    /// Run an outbound HTTP proxy on `[host:]port` that dials **over the tailnet** (Go `tailscaled
    /// --outbound-http-proxy-listen`). The HTTP-proxy sibling of `--socks5-server` for clients that
    /// speak the HTTP-proxy protocol (`https_proxy=...`, `curl -x`). It serves the
    /// `CONNECT` method, which `https://` uses, and plain `http://` requests. A bare port binds
    /// `127.0.0.1`. The proxy has no password: everybody who can reach the port can reach the tailnet,
    /// and the internet through the exit node. Off unless given.
    #[arg(long, value_name = "[HOST:]PORT")]
    outbound_http_proxy_listen: Option<String>,
    /// Put the host back after a run that ended without doing so, for example after a crash, then exit
    /// (Go `tailscaled --cleanup`). Removes a *stale* LocalAPI socket (one with no live daemon
    /// listening). In a build with TUN and as root, it also removes the DNS settings that a killed
    /// daemon left, and on macOS its routes into a `utun` that is gone. It NEVER deletes the node key
    /// or prefs — that is `logout`/state reset, a different operation Go's `--cleanup` likewise never
    /// performs. Refuses (exit 1) if a daemon is currently listening on the socket. Leaves the network
    /// settings alone and exits 1 if Go's `tailscaled` answers on its default socket.
    #[arg(long)]
    cleanup: bool,
    /// Accept `--no-logs-no-support` for `tailscaled` CLI compatibility (Go disables log uploads and
    /// forgoes technical support). This fork never uploads logs or telemetry anywhere, so the flag is
    /// an honest no-op: it only prints a one-line notice at startup. There is no posture/status field
    /// to set — Go surfaces it only as a printed warning + an internal logpolicy switch, neither of
    /// which has anything to gate here.
    #[arg(long)]
    no_logs_no_support: bool,
    /// JSON file registered as a **device-scope system-policy source** (Go `tailscaled
    /// --syspolicy-file`, new in v1.102.3). This is the only way an admin on a non-Windows host can
    /// supply MDM-style policy at all — without it `tnet syspolicy list` reports an empty policy set
    /// on every platform, because Go's only other store is the Windows registry. The file is a JSON
    /// object mapping policy keys to values (`{"Hostname": "kiosk-3", "CheckUpdates": "always"}`);
    /// unknown keys and values of the wrong type are refused at startup rather than at first use.
    /// Defaults to `/etc/tailscale/syspolicy.json` (`%ProgramData%\Tailscale\syspolicy.json` on
    /// Windows) — an absent file is simply no policy, not an error — and **an empty value disables
    /// the source**. A file that fails to load is logged and the daemon carries on: a broken policy
    /// file must not keep the node off the tailnet. The settings are both reported (`tnet syspolicy
    /// list`/`reload`) and APPLIED to prefs, at profile load and on every prefs write (`up`, `set`,
    /// `--config`), so policy outranks anything an operator sets locally. A key this build cannot
    /// enforce is logged at WARN each time rather than silently reported as if it took effect.
    /// One key inverts that precedence, deliberately: `AuthKey` — the credential that enrols the
    /// node — is used only when no auth key was given on the command line, in `TS_AUTH_KEY` or in a
    /// `--config` file, and never on a node that is already enrolled. Its value is redacted out of
    /// `tnet syspolicy list`. See `ipn::syspolicy` for both rulings.
    #[arg(long, value_name = "PATH", default_value_t = default_syspolicy_file())]
    syspolicy_file: String,
    /// Run a debug HTTP server on `[host:]port` exposing `GET /debug/metrics` (Go `tailscaled
    /// --debug`). Serves the daemon's Prometheus metrics (the same text `tnet metrics` returns) over
    /// plain HTTP so a scraper can pull them without the unix LocalAPI socket. A bare port binds
    /// `127.0.0.1` (the endpoint is UNAUTHENTICATED — metrics can carry operational detail, so the
    /// bind address is the security boundary); pass a full address to bind elsewhere. Read-only.
    /// Go's `/debug/pprof/*` is Go-runtime-specific and not served (a request gets a clear 404). Off
    /// unless given.
    #[arg(long, value_name = "[HOST:]PORT")]
    debug: Option<String>,
    /// The daemon's subcommands. `None` is the ordinary case: run the daemon.
    #[command(subcommand)]
    command: Option<Command>,
}

/// `tailnetd`'s subcommands — the analogue of Go `tailscaled`'s `subCommands` map, which `main`
/// dispatches on `os.Args[1]` **before** parsing the daemon's own flag set, so a subcommand runs
/// standalone and never starts a daemon.
///
/// Go's map holds four entries; only `debug` is ported here. `install-system-daemon` /
/// `uninstall-system-daemon` are already reachable in this fork as `tnet install`/`uninstall`
/// (`ipn::install`), and `be-child` is Go's Windows subprocess plumbing, which has nothing to be
/// the child of here.
#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Daemon-less network diagnostics: dump the host network state, follow link changes, or fetch a
    /// URL — none of which need a running daemon or its socket (Go `tailscaled debug`).
    ///
    /// This is NOT the `--debug` flag above, which is the listen address of the metrics HTTP server.
    Debug(tailscaled_rs::debugmode::DebugArgs),
}

/// Print a line to stderr. `eprintln!` panics if nobody reads stderr, and the exit code is then wrong.
fn complain(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// The process entry point — and deliberately **not** the async one: the tokio runtime is built by
/// [`run`] below, so everything here runs before any second thread exists.
///
/// That is the whole reason this function is split out. Applying the operator env file
/// ([`tailscaled_rs::envknob::apply_disk_config`]) mutates *this* process's environment, and
/// `std::env::set_var` is unsound once another thread might be calling `getenv` — which, under a
/// multi-thread runtime, is true from the moment the runtime is constructed. Go's ordering is the
/// same and for a related reason: `envknob.ApplyDiskConfig()` is the first statement of
/// `tailscaled`'s `main`, ahead of flag registration, so every later environment read — including
/// the ones inside flag defaults — sees the file.
fn main() -> Result<()> {
    // SIGPIPE stays ignored, as the Rust runtime sets it before `main` and as Go's `tailscaled` does
    // (`startIPNServer`): the daemon writes to sockets and pipes whose other end can close at any time,
    // and that must be an error of one write, not the end of the process. Programs that it starts get
    // the default action back from `Command`. What prints to a pipe here must expect the error: clap
    // does, and so do [`complain`] and `tailscaled_rs::debugmode`.

    // The operator env file (Go `envknob.ApplyDiskConfig`): on macOS, `/etc/tailnetd/tailnetd-env.txt`
    // is where an operator sets the administrative envknobs this daemon reads — `TS_DISABLE_SSH_SERVER`,
    // `TS_DISABLE_PORTMAPPER`, `TAILNETD_LOG`, `PORT`, … — because the launchd plist's own
    // `EnvironmentVariables` dict is embedded in this binary and rewritten by `tnet install`, so an
    // addition to it does not survive. On Linux there is no such file, exactly as in Go: the packaged
    // unit's `EnvironmentFile=-/etc/default/tailnetd` is the seam there.
    //
    // A malformed file is NOT fatal, exactly as in Go: `envknob.ApplyDiskConfig()` is called for its
    // effect there and its error discarded, to be printed later from `run` while the daemon comes up
    // regardless. The lines above a bad one still apply and the rest of startup continues; whatever
    // did not apply rides out in `Applied::problems` and is reported below, once flags are parsed.
    // A daemon that refuses to start over a typo in an optional file strands the operator who would
    // fix it on the far side of the tailnet. Absent file, or a platform with none: nothing happens.
    // SAFETY: `main` is not async and has started no thread yet.
    let applied_env = unsafe { tailscaled_rs::envknob::apply_disk_config() };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    block_on_with_bounded_exit(runtime, run(applied_env), EXIT_BLOCKING_GRACE)
}

/// How long the daemon waits, once it has shut down, for blocking jobs still in flight (a key or
/// state save stalled in `fsync`) before the process exits. Dropping a Tokio runtime waits for every
/// started blocking job without limit, so a stalled disk would hold the exit forever although the
/// backend already gave up on the job. The saves replace their file by a rename, so a job cut off
/// at exit leaves the old file or the new one, never a mix. Logout and force-reauth do not pass
/// through here and keep waiting for their saves.
const EXIT_BLOCKING_GRACE: Duration = Duration::from_secs(5);

/// How long the daemon waits at its end for the teardown of an engine that ended by itself. It normally
/// takes 5 seconds at most.
const ENGINE_END_GRACE: Duration = Duration::from_secs(15);

/// How long the start at boot goes on after a signal to stop. A start that does not hang is done by then,
/// and the node is stopped as usual. Requests get the same time at the end (`server::DRAIN_TIMEOUT`).
const BOOT_START_GRACE: Duration = Duration::from_secs(2);

/// Run `fut` to completion on `runtime`, then shut the runtime down waiting at most `grace` for
/// blocking jobs that are still running (see [`EXIT_BLOCKING_GRACE`]).
fn block_on_with_bounded_exit<F: std::future::Future>(
    runtime: tokio::runtime::Runtime,
    fut: F,
    grace: Duration,
) -> F::Output {
    let out = runtime.block_on(fut);
    runtime.shutdown_timeout(grace);
    out
}

async fn run(applied_env: tailscaled_rs::envknob::Applied) -> Result<()> {
    // Parse flags FIRST: clap handles `--help`/`--version` (print + exit 0) and rejects unknown
    // flags before we touch the experiment gate or any state, matching how Go `tailscaled` parses its
    // flag set up front. The parsed values then override the env-derived defaults below.
    let args = Args::parse();

    // `tailnetd debug …` (Go `tailscaled debug`): a SUBCOMMAND, dispatched first — before the
    // `--bird-socket` refusal, before `--cleanup`, and before the experiment gate. All three of
    // those orderings are deliberate and all three are Go's: Go dispatches its `subCommands` map on
    // `os.Args[1]` at the top of `main`, ahead of its own flag parsing and every startup
    // precondition, because the subcommand never starts a daemon. Here the experiment gate is the
    // one that matters most — the gate exists because the ENGINE is unaudited, and `debug` never
    // constructs one: it enumerates interfaces and speaks plain HTTP. Making an operator opt into
    // experimental software before they may look at their own network state would defeat the point
    // of the tool, which is diagnosing a node that will not come up.
    //
    // Bare message + exit 1 on failure mirrors Go's `log.SetFlags(0)` + `log.Fatal(err)`.
    if let Some(Command::Debug(debug_args)) = &args.command {
        if let Err(e) = tailscaled_rs::debugmode::run(debug_args) {
            complain(format_args!("{e}"));
            std::process::exit(1);
        }
        return Ok(());
    }

    // `--bird-socket <path>` (Go `tailscaled --bird-socket`): parsed so a Go-shaped command line
    // reaches a refusal that names the missing integration, then refused HERE — before the
    // `--cleanup` handling below, which is where Go puts the same check (top of `main`, above its
    // own cleanup exit), so `--cleanup --bird-socket <path>` refuses instead of quietly cleaning up.
    // Bare message + exit 1 mirrors Go's `log.SetFlags(0)` + `log.Fatalf`. See `bird_socket_refusal`
    // for the reasoning and for the empty-path carve-out.
    if let Some(message) = bird_socket_refusal(args.bird_socket.as_deref()) {
        complain(format_args!("{message}"));
        std::process::exit(1);
    }

    // `--encrypt-state` / `--hardware-attestation` (Go `tailscaled --encrypt-state` /
    // `--hardware-attestation`): the explicit-flag half of Go's `handleTPMFlags`. Refused HERE, next
    // to the `--bird-socket` refusal and for the same reasons — an operator who asked for a feature
    // this build does not have should be told about the FLAG rather than about `--cleanup`'s result
    // or an unrelated environment variable, and Go likewise validates these flags before it reaches
    // its own cleanup path. Bare message + exit 1 mirrors Go's `log.SetFlags(0)` + `log.Fatal(err)`.
    // The policy-driven half runs further down, once the syspolicy file is loaded.
    if let Some(message) =
        explicit_tpm_flag_refusal(args.encrypt_state, args.hardware_attestation, goos())
    {
        complain(format_args!("{message}"));
        std::process::exit(1);
    }

    // `--tun <name>` (Go `tailscaled --tun`): resolve the requested data path from the command line.
    // Refused HERE — with the neighbouring flag refusals, before the experiment gate — for the same
    // reason they are: an operator who named an interface this build cannot provide should be told
    // about the FLAG, not about an unrelated environment variable. Bare message + exit 1 mirrors Go's
    // `log.SetFlags(0)` + `log.Fatal(err)`.
    //
    // Skipped entirely under `--cleanup`: Go validates `--tun` inside `createEngine`, which a cleanup
    // run never reaches, and the one check Go does make earlier (its macOS root refusal) carves
    // cleanup out by hand — so reclaiming a stale socket keeps working with whatever `--tun` the unit
    // file happens to carry. The resolved transport is applied to prefs further down, once the
    // backend has loaded them.
    //
    // Go's macOS root refusal goes out first and on its own: `log.SetFlags(0)` + `log.Fatalf` print
    // that one line with no `error:` prefix, so a script matching Go's stderr matches this one.
    let tun_value = args.tun.as_deref().filter(|_| !args.cleanup);
    if let Some(line) = tun_value.and_then(|value| {
        tailscaled_rs::tunflag::darwin_root_refusal(value, goos(), tailscaled_rs::tunflag::euid())
    }) {
        complain(format_args!("{line}"));
        std::process::exit(1);
    }
    let tun_transport = match tun_value {
        Some(value) => match tailscaled_rs::tunflag::resolve(value, goos()) {
            Ok(transport) => Some(transport),
            Err(e) => {
                complain(format_args!("error: {e}"));
                std::process::exit(1);
            }
        },
        None => None,
    };

    // Anything in the operator env file that did NOT apply, said once per problem. HERE, and not at
    // the `apply_disk_config` call in `main`, for two reasons that are both Go's: `log.Printf("Error
    // reading environment config: %v", err)` lives in Go's `run`, after its flag parse (so a
    // `--help`/`--version`/`debug` run is silent about it) and before its `--cleanup` branch (so a
    // cleanup run still says it) — and a message emitted from `main` would land before clap had a
    // chance to print help. stderr rather than `tracing`, because the log filter is not built until
    // after the experiment gate below and this must not be held back behind either.
    for problem in &applied_env.problems {
        complain(format_args!("error reading environment config: {problem}"));
    }

    // `--cleanup` (Go `tailscaled --cleanup`): reclaim OS-level network state from a previous run,
    // then exit — WITHOUT running the engine, so it deliberately runs BEFORE the experiment gate
    // below (Go likewise drops cleanup's normal prerequisites, e.g. the macOS root check). It
    // never touches the node key or prefs.
    if args.cleanup {
        let state_dir = args
            .statedir
            .clone()
            .unwrap_or_else(tailscaled_rs::state_dir);
        let socket_path = args
            .socket
            .clone()
            .unwrap_or_else(|| tailscaled_rs::socket_path_in(&state_dir));
        let go = Path::new(hostreap::GO_SOCKET);
        let skip = if cfg!(feature = "tun") {
            hostreap::skip_reason()
        } else {
            Some("this build never changes them")
        };
        let clean_host = || hostreap::reap_stale_host_state(false);
        std::process::exit(run_cleanup(&socket_path, skip, go, clean_host).await);
    }

    // Gate, before any logging is set up: the engine refuses to run unless
    // `TS_RS_EXPERIMENT=this_is_unstable_software` is set, so mirror that gate here and surface it
    // early with an actionable message instead of a deep engine error. We deliberately do NOT set
    // the var ourselves — auto-defeating the experimental gate would hide that this is unaudited
    // software. The packaged systemd/launchd units set it for the operator. On refusal we emit a
    // single stderr line and exit(1) (matching `tnet`'s error path) rather than logging + returning
    // an Err, which would otherwise print the same refusal across stdout and stderr.
    if !experiment_gate_ok(std::env::var(EXPERIMENT_VAR).ok().as_deref()) {
        complain(format_args!(
            "error: {EXPERIMENT_VAR} is not set to `{REQUIRED_EXPERIMENT_VALUE}`.\n\
             The underlying engine is experimental and unaudited; it refuses to run without an \
             explicit opt-in.\n\
             To run tailnetd, set `{EXPERIMENT_VAR}={REQUIRED_EXPERIMENT_VALUE}` in the environment \
             (the packaged systemd/launchd units already do this for you)."
        ));
        std::process::exit(1);
    }

    // Log filter: `--verbose <n>` (when given) wins and maps to a level (Go's numeric verbosity);
    // otherwise fall back to the `TAILNETD_LOG` env filter, else `info`. `--verbose` overriding the
    // env mirrors the flags-first resolution Go uses.
    tracing_subscriber::fmt()
        // It reports a failed write with `eprintln!`, which panics if nobody reads stderr either.
        .log_internal_errors(false)
        .with_env_filter(match args.verbose {
            Some(level) => EnvFilter::new(verbose_to_level(level)),
            None => {
                EnvFilter::try_from_env("TAILNETD_LOG").unwrap_or_else(|_| EnvFilter::new("info"))
            }
        })
        .init();

    // Say that the env file was read, now that there is somewhere to say it. Names only — a value in
    // that file can be a secret (`TS_AUTH_KEY`), and this is the same discipline the prefs logging
    // uses. Silent when there was no file, which is the normal case on nearly every host.
    if let Some(path) = &applied_env.path {
        tracing::info!(
            path = %path.display(),
            keys = %applied_env.keys.join(","),
            "applied operator environment file"
        );
    }

    // `--no-logs-no-support` (Go `tailscaled --no-logs-no-support`): Go flips an envknob that swaps
    // the logtail uploader for a no-op transport and prints a warning. This fork never uploads logs
    // or telemetry anywhere, so the flag is an honest no-op — emit the one-line notice (now that
    // logging is initialized) and carry on. There is nothing to disable and no posture field to set.
    if args.no_logs_no_support {
        tracing::info!(
            "--no-logs-no-support: tailnetd never uploads logs or telemetry; this flag is a no-op"
        );
    }

    // `--syspolicy-file <path>` (Go `tailscaled --syspolicy-file`): register the JSON policy file as
    // a device-scope system-policy source. Done HERE — right after logging is initialized, so a load
    // failure has somewhere to be reported, and before anything that could consult a policy setting
    // (Go calls its `loadSyspolicy` hook at the same point, after flag parsing and before the engine
    // exists). Never fatal: see `load_syspolicy_file`.
    load_syspolicy_file(&args.syspolicy_file);

    // The system-policy half of Go's `handleTPMFlags`, run at Go's own position: immediately after
    // the syspolicy file is registered, because these two arms are the only place the daemon reads a
    // policy key at startup. Neither feature can be turned on here, so all this produces is the
    // reporting Go does on the way past — see `tpm_policy_notices`.
    for notice in tpm_policy_notices(
        args.encrypt_state,
        args.hardware_attestation,
        |key| ipn::syspolicy::get_boolean(key, false),
        goos(),
    ) {
        tracing::warn!("{notice}");
    }

    // Best-effort OS-level hardening (no-coredump / no-ptrace / no-swap) for the secrets the engine
    // will hold in memory. Done here — after the experiment gate and logging init (so its outcome is
    // logged), but BEFORE `Backend::load` reads any key material — so the protection is in place
    // before the first secret lands in a page. Non-fatal by design: a denied step is a warning, not
    // a refusal to start (see `tailscaled_rs::hardening`). Skippable with `TAILNETD_NO_HARDEN=1`.
    let _ = tailscaled_rs::hardening::harden_process();

    // Before the engine starts, because it reads the limit once. A refusal is no reason to stop.
    #[cfg(unix)]
    match tailscaled_rs::fdlimit::raise() {
        Ok(None) => {}
        Ok(Some(raised)) => tracing::info!(
            from = raised.from.current,
            to = raised.to.current,
            "raised the limit of open files"
        ),
        Err(e) => tracing::warn!(error = %e, "cannot raise the limit of open files"),
    }

    // Install the SIGHUP handler NOW, before the (potentially multi-second) `Backend::load` +
    // `auto_start` handshake. `tokio::signal::unix::signal` overrides the OS default (terminate) the
    // moment it is created and queues any signal until `recv().await`, so a SIGHUP that arrives
    // during startup is reloaded later rather than killing the daemon mid-boot. (Creating it here vs.
    // inside `sighup_reload_loop` only changes *when the default is overridden* — the consuming loop
    // still starts in the `select!` below.)
    let sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(error = %e, "failed to install SIGHUP handler; reload disabled");
            None
        }
    };

    // Resolve the state dir + socket: a flag wins; otherwise the existing env/default resolution.
    // The socket default is derived from the *resolved* state dir (matching `socket_path()`'s own
    // `<state_dir>/tailnetd.sock` fallback), so `--statedir` alone also relocates the socket.
    let state_dir = args.statedir.unwrap_or_else(tailscaled_rs::state_dir);
    let socket_path = args
        .socket
        .unwrap_or_else(|| tailscaled_rs::socket_path_in(&state_dir));
    tracing::info!(state_dir = %state_dir.display(), "starting tailnetd");

    // The state dir holds unencrypted key material; lock it to 0700 before any key file is written.
    if let Err(e) = tailscaled_rs::ensure_state_dir_secure(&state_dir).await {
        tracing::error!(error = %e, state_dir = %state_dir.display(), "failed to secure state dir");
        return Err(e.into());
    }

    // Validate `--socks5-server` / `--outbound-http-proxy-listen` NOW (fail-fast, before any state
    // work) so a bad listen address is a clear startup error rather than a deep bind failure later.
    // `None` when the flag is absent.
    let socks5_listen = match &args.socks5_server {
        Some(addr) => Some(
            tailscaled_rs::socks5::normalize_listen_addr(addr)
                .context("invalid --socks5-server address")?,
        ),
        None => None,
    };
    let http_proxy_listen = match &args.outbound_http_proxy_listen {
        Some(addr) => Some(
            tailscaled_rs::httpproxy::normalize_listen_addr(addr)
                .context("invalid --outbound-http-proxy-listen address")?,
        ),
        None => None,
    };
    let debug_listen = match &args.debug {
        Some(addr) => Some(
            tailscaled_rs::debugserver::normalize_listen_addr(addr)
                .context("invalid --debug address")?,
        ),
        None => None,
    };

    // The prefs path the backend persists to / loads from; SIGHUP re-reads it to re-evaluate intent.
    let prefs_path = state_dir.join("prefs.json");

    let mut backend = Backend::load(&state_dir).await?;

    // `--port <PORT>` / `PORT=` (Go `cmd/tailscaled/tailscaled.go:107-122,217`): pin the
    // WireGuard/disco UDP listen port. Explicit `--port` wins; otherwise a valid base-10 `u16` in
    // `PORT` is used. Empty or malformed `PORT` is ignored like Go's `defaultPort()` and falls back
    // to the platform default (41641 on Windows, 0/ephemeral elsewhere) rather than failing startup.
    let env_port = std::env::var_os("PORT");
    let (listen_port, ignored_malformed_port) =
        resolve_listen_port(args.port, env_port.as_deref(), cfg!(target_os = "windows"));
    if ignored_malformed_port {
        tracing::warn!(
            port_env = ?env_port,
            fallback = listen_port.unwrap_or(0),
            "ignoring malformed PORT env value (falling back to default port, matching Go)"
        );
    }
    if let Some(port) = listen_port {
        backend.set_listen_port(port);
        tracing::info!(port, "pinning WireGuard/disco listen port (--port/PORT)");
    }

    // `--config <source>`: load the declarative config and merge it over the just-loaded prefs (Go
    // `tailscaled --config`). The merge is layered + persisted by `apply_config`, so the config
    // refines the stored prefs and the merged intent survives a later restart. A malformed or
    // unsupported-version config fails the daemon HARD (a misconfigured headless deploy must not start
    // half-configured) — propagate the error rather than logging + continuing. The config's auth key
    // (if any) is threaded into auto-start as a registration credential (never persisted into prefs).
    //
    // The flag's value is a config SOURCE (`ConfigFlag::parse`): a path, the `vm:user-data` sentinel,
    // or either behind `optional:`. `ConfigFlag::load` applies Go's optional contract — `Ok(None)`
    // means "the source is absent and that was declared acceptable", so the node boots unconfigured
    // and can be enrolled interactively, while a present-but-invalid config still fails even then.
    // An absent optional source deliberately leaves the backend's config source UNSET: there is
    // nothing to re-read, so `reload-config` says so plainly — `config mode not in use`, exit 1 (Go
    // leaves `sys.InitialConfig` nil the same way).
    let tun_override = tun_transport
        .as_ref()
        .map(|t| !matches!(t, tailscaled_rs::tunflag::TunTransport::Netstack));
    let config_authkey = match args.config.as_deref().and_then(conffile::ConfigFlag::parse) {
        Some(flag) => {
            let source = flag.source.clone();
            match tokio::task::spawn_blocking(move || flag.load())
                .await?
                .with_context(|| format!("loading --config {source}"))?
            {
                Some(config) => {
                    tracing::info!(%source, version = %config.version, "applying --config");
                    let authkey = backend.apply_config_with_tun(&config, tun_override).await?;
                    // Record the config source on the backend so the `reload-config` LocalAPI verb (Go
                    // `tailscaled`'s `reload-config`) can re-read this exact source and re-adopt its
                    // fields into the running node. Done only when a config actually loaded — a
                    // config-less daemon has nothing to reload, and `reload_config` then returns
                    // `Ok(None)` (Go's `(false, nil)`), which `tnet reload-config` reports as
                    // `config mode not in use` + exit 1. Not an error: nothing failed.
                    backend.set_config_source(source);
                    authkey
                }
                // `optional:` + absent: `ConfigFlag::load` already logged which source was missing.
                None => None,
            }
        }
        None => None,
    };

    // `--tun <name>`: map the resolved data path onto the TUN prefs — the only route to the engine
    // here, where Go has a `wgengine.Config` field. Applied AFTER `--config` so an explicit flag on
    // the command line outranks a config document, the way `--verbose` outranks `TAILNETD_LOG`.
    // `apply_tun_flag` persists ONLY when the value changes something, so the overwhelmingly common
    // `--tun=userspace-networking` in a unit file writes nothing at all; `persisted` in the log line
    // below says which happened, so the flag is never silent about having rewritten an intent.
    if let Some(transport) = &tun_transport {
        let persisted = backend.apply_tun_flag(transport).await;
        match transport {
            tailscaled_rs::tunflag::TunTransport::Netstack => tracing::info!(
                persisted,
                "--tun: userspace networking; no kernel TUN interface (the engine's netstack)"
            ),
            tailscaled_rs::tunflag::TunTransport::Tun { name } => tracing::info!(
                persisted,
                name = name.as_deref().unwrap_or("<platform default>"),
                "--tun: kernel TUN data path"
            ),
        }
    }

    // Describe the daemon's effective posture once at boot so an operator tailing the log knows which
    // control plane it talks to, which data path it uses, and the exact build — without having to run
    // `tnet status`/`version`. (`control_url = None` → the engine default, Tailscale SaaS; `transport`
    // is the kernel-TUN data path vs the userspace netstack.)
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        control_url = backend.prefs_control_url().unwrap_or("default"),
        transport = if backend.prefs_tun() {
            "tun"
        } else {
            "netstack"
        },
        ephemeral = backend.prefs_ephemeral(),
        ssh = backend.prefs_ssh(),
        "tailnetd posture"
    );

    // Reap host network state a previous, HARD-KILLED run left behind: a SIGKILL/abort skips
    // the engine's graceful route/DNS teardown, so stale `utun` routes (macOS) and stale DNS settings
    // can outlive the daemon and keep blackholing traffic and DNS. Done here — after the
    // posture log, and crucially BEFORE `auto_start` brings the engine up — so the cleanup can never
    // race the fresh TUN device or its routes. Best-effort and non-fatal (a failure is logged; it is
    // never a reason to refuse to bring the node up), a no-op when not root, and
    // skippable with `TAILNETD_NO_REAP=1`.
    //
    // From here on the daemon changes the host, so a signal to stop no longer ends the process at once.
    // Before this, nothing has to be put back.
    let stop = StopSignal::install();
    let clean_up = async {
        let go_runs = hostreap::answers(Path::new(hostreap::GO_SOCKET)).await;
        tokio::task::spawn_blocking(move || hostreap::reap_stale_host_state(go_runs)).await
    };
    tokio::select! {
        biased;
        () = stop.received() => return Ok(()),
        cleaned = clean_up => {
            if let Err(e) = cleaned {
                tracing::warn!(error = %e, "host-reap: the cleanup failed");
            }
        }
    }

    // Auto-start if the persisted intent was "up". A `--config` auth key (if supplied, already a
    // `SecretString`) is threaded in as the registration credential, taking precedence over
    // `TS_AUTH_KEY`.
    if stop
        .received_during(auto_start(&mut backend, config_authkey))
        .await
    {
        backend.shutdown().await;
        return Ok(());
    }

    let backend = Arc::new(Mutex::new(backend));

    // Captive-portal detection (Go `ipn/ipnlocal/captiveportal.go`): a daemon-lifetime task that
    // notices when this node is stuck behind an airport/hotel Wi-Fi login page and raises the
    // `captive-portal-detected` health warning `tnet status` prints. Its own gate makes it inert
    // outside `Running`, which is how it expresses the loop lifetime Go gets from starting the loop
    // on entry to `ipn.Running` and cancelling it on the way out: it probes only while the node is
    // up, wants to be up, and can reach no relay server. A healthy node, a node still coming up and
    // a deliberately-down node all make zero requests, so it costs nothing on a headless node.
    //
    // Detached rather than a `select!` arm: it must never be able to end `serve`, and it owns no
    // resource needing orderly teardown beyond its `Arc`. Its handle is aborted after `serve` returns
    // so the loop cannot outlive the backend it reports on.
    let captive_portal_task = tokio::spawn(ipn::captive_portal_loop(Arc::clone(&backend)));

    // Records in the prefs that the node has logged in, once the control server confirms it.
    // Detached for the same reasons.
    let enrolment_task = tokio::spawn(ipn::enrolment_loop(Arc::clone(&backend)));

    // Starts the node again if its engine ends by itself, or if a start of the daemon's own fails for a
    // reason that can go away. Detached for the same reasons.
    let restart_task = tokio::spawn(ipn::restart_loop(Arc::clone(&backend)));

    // The always-on reconnect timer (Go `ipn/ipnlocal/local.go`, `startReconnectTimerLocked`): a
    // daemon-lifetime task that closes the window a permitted always-on disconnect opened, after the
    // `ReconnectAfter` the administrator configured, and that revokes an outstanding exemption when
    // an always-on policy key changes. Parked and free until a disconnect arms it, so a node nobody
    // disconnects — and every node with no policy file — pays one idle task and nothing else.
    //
    // Detached for the same reasons as the captive-portal loop: it must never be able to end
    // `serve`, and it owns no resource needing orderly teardown beyond its `Arc`. Aborted after
    // `serve` returns so an armed timer cannot fire into a backend that is being shut down.
    let reconnect_task = tokio::spawn(ipn::reconnect_loop(Arc::clone(&backend)));

    // Serve the LocalAPI socket until SIGINT/SIGTERM, with SIGHUP handled *concurrently* as a reload
    // (never a shutdown). `serve`'s shutdown future is still SIGINT/SIGTERM only — the SIGHUP loop is
    // a SEPARATE `select!` branch that holds its own `Arc` clone and runs forever, so a SIGHUP can
    // reconcile the live backend without ending `serve`. The `select!` returns when `serve` returns
    // (i.e. on SIGINT/SIGTERM): at that point the still-pending `sighup_reload_loop` future is simply
    // dropped (cancelled) — it owns no resource that needs an orderly teardown beyond the `Arc`.
    let serve_result = {
        let server_backend = Arc::clone(&backend);
        let sighup_backend = Arc::clone(&backend);
        let sighup_prefs_path = prefs_path.clone();
        // Optional SOCKS5 proxy (Go `--socks5-server`): a process-level listener that dials over the
        // tailnet, sharing the same backend handle. Bound only when the flag is given; otherwise the
        // arm is an inert `pending()` future that never fires, so the `select!` shape is uniform. The
        // listen address was validated above (fail-fast), so this only fails on a real bind error —
        // which, like Go, ends the daemon (a requested proxy that can't bind is a startup failure).
        let socks5_backend = Arc::clone(&backend);
        let socks5_addr = socks5_listen.clone();
        let http_proxy_backend = Arc::clone(&backend);
        let http_proxy_addr = http_proxy_listen.clone();
        let debug_backend = Arc::clone(&backend);
        let debug_addr = debug_listen.clone();
        tokio::select! {
            // It tells systemd when the socket is open, so `systemctl start` returns when `tnet` works.
            r = tailscaled_rs::server::serve_with_ready(
                &socket_path,
                server_backend,
                stop.clone().wait(),
                sd_notify_ready,
            ) => r,
            // The SOCKS5 proxy arm: a bind/serve error ends the daemon (matches Go). When no
            // `--socks5-server` was given, `run_optional_socks5` is `pending()` and never wins.
            r = run_optional_socks5(socks5_addr, socks5_backend, stop.clone()) => r,
            // The HTTP-proxy arm: same model — bind/serve error ends the daemon; `pending()` when the
            // `--outbound-http-proxy-listen` flag is absent.
            r = run_optional_http_proxy(http_proxy_addr, http_proxy_backend, stop.clone()) => r,
            // The debug-HTTP arm (Go `--debug`): same model — a bind/serve error ends the daemon;
            // `pending()` when `--debug` is absent.
            r = run_optional_debug(debug_addr, debug_backend, stop.clone()) => r,
            // `sighup_reload_loop` never returns; this arm only wins if it somehow does (it logs and
            // exits the loop only if installing the SIGHUP handler fails), in which case we keep
            // serving — losing reload is not a reason to tear the daemon down.
            () = sighup_reload_loop(sighup, sighup_backend, sighup_prefs_path) => {
                tracing::warn!("SIGHUP reload loop ended; continuing to serve without reload support");
                // Re-await serve alone so the daemon still shuts down cleanly on SIGINT/SIGTERM.
                let server_backend = Arc::clone(&backend);
                tailscaled_rs::server::serve(&socket_path, server_backend, stop.clone().wait()).await
            }
        }
    };
    // The daemon is exiting: stop reporting on a backend that is about to be torn down, and stop any
    // armed reconnect from bringing it back up mid-shutdown. An outstanding reconnect is
    // in-memory and dies here with the process: on the next start, an `AlwaysOn.Enabled` node is
    // reconciled back up at profile load (earlier than the deadline, never later), and a node whose
    // administrator set only `ReconnectAfter` stays down until someone brings it up.
    captive_portal_task.abort();
    reconnect_task.abort();

    // Tear the backend down BEFORE the error (if any) propagates, and unconditionally. Go's
    // equivalent is a `defer`: `ipnserver.Server.Run` opens with `defer lb.Shutdown()`, so the
    // backend is down by the time the error it returns reaches `main`'s `log.Fatal`. Ending on an
    // error used to skip this, which was invisible while the only error here was a failed bind — but
    // `serve` now ends with `server::StoppedByLocalApi` on the LocalAPI `shutdown` verb, and that is
    // the *normal* stop: skipping teardown on it would leave the engine, the state file and any live
    // device to the process death, which is exactly what the verb exists to avoid.
    shut_down(&backend, enrolment_task, restart_task).await;

    // Then the exit status. `serve` returns `StoppedByLocalApi` when the LocalAPI `shutdown` verb
    // stopped the daemon, and `?` turns that into a non-zero exit — upstream's behaviour (its
    // `hs.Serve` error reaches `log.Fatal` because the context was never cancelled) and the reason
    // the key permitting the verb is named `AllowTailscaledRestart`: the shipped units restart on
    // failure, so the non-zero exit IS the restart. SIGINT/SIGTERM still returns `Ok(())` and still
    // exits 0, matching the one case Go maps to nil (`errors.Is(err, context.Canceled)`).
    serve_result?;
    Ok(())
}

/// Tear the backend down, and end the task that records a finished login. That task saves while it
/// holds the backend lock, so taking the lock first lets a save finish, and the task cannot start
/// another one before it is stopped. It holds the lock for the save only. A save that takes longer
/// than [`EXIT_BLOCKING_GRACE`] is given up, so a disk that hangs does not keep the engine up.
///
/// `restart_task` can hold the lock while it takes down an engine that ended by itself. That is this same
/// teardown and has its own limit, so it is not cut short before that. Nothing starts after this.
async fn shut_down(
    backend: &Mutex<Backend>,
    enrolment_task: tokio::task::JoinHandle<()>,
    restart_task: tokio::task::JoinHandle<()>,
) {
    let locked = tokio::time::timeout(EXIT_BLOCKING_GRACE, backend.lock()).await;
    enrolment_task.abort();
    let locked = match locked {
        Ok(backend) => Ok(backend),
        Err(_) => tokio::time::timeout(ENGINE_END_GRACE, backend.lock()).await,
    };
    restart_task.abort();
    let mut backend = match locked {
        Ok(backend) => backend,
        Err(_) => backend.lock().await,
    };
    backend.shutdown().await;
}

/// `--cleanup` body: put the host back after a run that ended without doing so, then return the
/// process exit code (`main` calls `std::process::exit` with it): 1 if something could not be removed or read,
/// or if a daemon still answers. A host half that is skipped gives 0, also while Go's `tailscaled` answers, so
/// 0 does not prove that the host is clean. Prints to stderr/stdout directly rather than via `tracing` — `--cleanup`
/// runs before logging is initialized (it precedes the experiment gate), and an operator runs it as a
/// one-shot command expecting plain output.
///
/// `clean_host` removes what a killed daemon left on the host. Not if there is a reason to `skip` it, and
/// not while Go's `tailscaled` answers on `go_socket`: see [`hostreap`].
///
/// The node key and `prefs.json` are NEVER touched (that is `logout`/state reset — a separate
/// operation; Go's `--cleanup` likewise never deletes identity). This is enforced structurally: the
/// function is handed only the sockets and never the key/prefs paths, so it *cannot* reach them. If a
/// daemon is currently listening on the socket, refuse (exit 1) and change nothing; a stale socket
/// (path exists but nothing accepts) is removed; an absent socket is a no-op success.
///
/// There is a benign probe→unlink TOCTOU: a daemon that races startup in the window between the
/// liveness probe and the `remove_file` could have its just-bound socket removed. This is acceptable
/// — `--cleanup`'s contract is "the daemon is stopped," racing it against a starting daemon is
/// operator error, and the running daemon keeps its open fd and existing connections; only *new*
/// LocalAPI clients fail to connect until the socket is re-created by a restart/SIGHUP. The engine
/// itself spares the settings of a node that runs. Go does not probe at all and operates
/// unconditionally, so this probe is a safety addition.
async fn run_cleanup(
    socket_path: &Path,
    skip: Option<&str>,
    go_socket: &Path,
    clean_host: impl FnOnce() -> hostreap::ReapReport + Send + 'static,
) -> i32 {
    if hostreap::answers(socket_path).await {
        let _ = writeln!(
            std::io::stderr(),
            "cleanup: a tailnetd appears to be running on {} — refusing to remove a live socket; \
             stop the daemon first",
            socket_path.display()
        );
        return 1;
    }

    // `writeln!`, because `println!` panics if nobody reads the output.
    let host = if let Some(why) = skip {
        let _ = writeln!(
            std::io::stdout(),
            "cleanup: not looking at the network settings of the host: {why}"
        );
        0
    } else {
        clean_up_host(go_socket, clean_host).await
    };
    host.max(remove_stale_socket(socket_path).await)
}

/// The host half of [`run_cleanup`].
async fn clean_up_host(
    go_socket: &Path,
    clean_host: impl FnOnce() -> hostreap::ReapReport + Send + 'static,
) -> i32 {
    if hostreap::answers(go_socket).await {
        let _ = writeln!(
            std::io::stderr(),
            "cleanup: a tailscaled answers on {}, and it can use the same network settings; leaving \
             the host as it is. To clean up, stop it and run this again",
            go_socket.display()
        );
        return 1;
    }
    let report = match tokio::task::spawn_blocking(clean_host).await {
        Ok(report) => report,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "cleanup: the host part failed: {e}");
            return 1;
        }
    };
    for route in &report.routes_reaped {
        let _ = writeln!(std::io::stdout(), "cleanup: removed the route {route}");
    }
    for route in &report.routes_failed {
        let _ = writeln!(
            std::io::stderr(),
            "cleanup: could not remove the route {route}"
        );
    }
    for why in &report.scans_failed {
        let _ = writeln!(
            std::io::stderr(),
            "cleanup: could not read the routes of the host: {why}"
        );
    }
    if let Some(why) = &report.dns_failed {
        let _ = writeln!(
            std::io::stderr(),
            "cleanup: could not remove the DNS settings of an earlier run: {why}"
        );
    }
    let clean = report.routes_failed.is_empty()
        && report.scans_failed.is_empty()
        && report.dns_failed.is_none();
    i32::from(!clean)
}

/// The socket half of [`run_cleanup`], after it found no daemon on it.
async fn remove_stale_socket(socket_path: &Path) -> i32 {
    // NB: this is the deliberately conservative sibling of `server::serve`'s socket removal, which
    // unlinks any pre-existing socket UNCONDITIONALLY (it is about to `bind`, so a leftover is
    // stale-to-it by definition). `--cleanup` must NOT yank a *different* live daemon's socket, hence
    // the liveness probe above gates this unlink. The asymmetry is intentional — do not "harmonize".
    match tokio::fs::remove_file(socket_path).await {
        Ok(()) => {
            let _ = writeln!(
                std::io::stdout(),
                "cleanup: removed stale socket {}",
                socket_path.display()
            );
            0
        }
        // A race where the socket vanished between the probe and the unlink is still success.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = writeln!(
                std::io::stdout(),
                "cleanup: nothing to do (no socket at {})",
                socket_path.display()
            );
            0
        }
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "cleanup: failed to remove stale socket {}: {e}",
                socket_path.display()
            );
            1
        }
    }
}

/// Run the SOCKS5 proxy if `--socks5-server` was given, else an inert future that never resolves.
///
/// Returning a uniform `Result` future lets `main`'s `select!` treat the proxy as a peer of `serve`:
/// when configured, a bind/serve error ends the daemon (Go does the same — a requested proxy that
/// can't bind is a startup failure); when not configured, this is `pending()` and the arm never wins.
/// The proxy shares the backend handle and shuts down with the daemon (on the same [`StopSignal`]).
async fn run_optional_socks5(
    listen: Option<String>,
    backend: Arc<Mutex<tailscaled_rs::ipn::Backend>>,
    stop: StopSignal,
) -> anyhow::Result<()> {
    match listen {
        Some(addr) => tailscaled_rs::socks5::serve(&addr, backend, stop.wait()).await,
        // No proxy requested: never resolve, so this `select!` arm stays dormant for the daemon's life.
        None => std::future::pending().await,
    }
}

/// Run the outbound HTTP proxy if `--outbound-http-proxy-listen` was given, else an inert future.
/// Same uniform-`select!`-arm pattern as [`run_optional_socks5`].
async fn run_optional_http_proxy(
    listen: Option<String>,
    backend: Arc<Mutex<tailscaled_rs::ipn::Backend>>,
    stop: StopSignal,
) -> anyhow::Result<()> {
    match listen {
        Some(addr) => tailscaled_rs::httpproxy::serve(&addr, backend, stop.wait()).await,
        None => std::future::pending().await,
    }
}

/// Run the debug HTTP server if `--debug` was given, else an inert future. Same uniform-`select!`-arm
/// pattern as [`run_optional_socks5`] — a bind/serve error ends the daemon (Go does the same); when
/// not configured, this is `pending()` and the arm never wins.
async fn run_optional_debug(
    listen: Option<String>,
    backend: Arc<Mutex<tailscaled_rs::ipn::Backend>>,
    stop: StopSignal,
) -> anyhow::Result<()> {
    match listen {
        Some(addr) => tailscaled_rs::debugserver::serve(&addr, backend, stop.wait()).await,
        None => std::future::pending().await,
    }
}

/// Tells that the process has received SIGINT or SIGTERM. **Deliberately not SIGHUP**: that is a reload,
/// handled by [`sighup_reload_loop`], and must never end `serve` (that would drop a healthy tunnel on a
/// config re-read).
#[derive(Clone)]
struct StopSignal(tokio::sync::watch::Receiver<bool>);

impl StopSignal {
    /// Take over both signals. From now on they do not end the process by themselves.
    fn install() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        // PROOF: `signal()` registration only fails on resource exhaustion (out of memory/fds) or for a
        // reserved signal already overridden by a non-default disposition; neither is reachable for
        // SIGINT/SIGTERM at daemon startup (first handler install, on a fresh process), so the expect is
        // safe — an early panic here is the correct response to an impossible-in-practice OS failure.
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let (sender, receiver) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::select! {
                _ = sigint.recv() => tracing::info!("SIGINT received, shutting down"),
                _ = sigterm.recv() => tracing::info!("SIGTERM received, shutting down"),
            }
            sender.send_replace(true);
        });
        Self(receiver)
    }

    /// Resolve when a signal has come, also if that was before this call.
    async fn received(&self) {
        // It fails only if the task above is gone without a signal, which is the end of the runtime.
        if self.0.clone().wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// [`received`](Self::received), for a future that has to own it.
    async fn wait(self) {
        self.received().await;
    }

    /// Run `start`, and say whether a signal came before it was done. It then gets [`BOOT_START_GRACE`] to
    /// end, so that it leaves a node that can be stopped. A start that still runs after that is dropped.
    async fn received_during(&self, start: impl Future<Output = ()>) -> bool {
        if *self.0.borrow() {
            return true;
        }
        tokio::pin!(start);
        tokio::select! {
            biased;
            () = self.received() => {}
            () = &mut start => return false,
        }
        if tokio::time::timeout(BOOT_START_GRACE, start).await.is_err() {
            tracing::warn!(
                "the start of the node did not end within {BOOT_START_GRACE:?}; dropping it"
            );
        }
        true
    }
}

/// Notify systemd that the daemon is up, the analogue of Go `tailscaled`'s `systemd.Ready()` (and what
/// lets the unit move to `Type=notify`). Sends the `READY=1` datagram to the socket named by
/// `$NOTIFY_SOCKET` (the sd_notify protocol), with no `libsystemd` dependency. A no-op (returns cleanly) when `$NOTIFY_SOCKET` is unset (foreground / non-systemd /
/// macOS) or on any send failure: readiness notification is best-effort telemetry, never a reason to
/// fail the daemon. Linux-only (the protocol is systemd-specific); a stub on other targets.
///
/// [`tailscaled_rs::server::serve_with_ready`] calls it once, when the LocalAPI socket is open. By then
/// the backend has loaded and auto-start has been attempted.
#[cfg(target_os = "linux")]
fn sd_notify_ready() {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return; // not run under systemd's notify protocol — nothing to do.
    };
    let Some(addr) = notify_socket_addr(socket.as_encoded_bytes()) else {
        tracing::debug!("NOTIFY_SOCKET set but unusable (empty or too long); skipping sd_notify");
        return;
    };
    notify_ready(addr);
}

/// Send the message from a thread of its own, because the send waits while the queue of systemd is
/// full. Go sends it before it serves, on the same goroutine (`ipn/ipnserver/server.go`, `Server.Run`),
/// so there a full queue holds back every client. Here it holds back neither the LocalAPI nor a stop,
/// and the message still arrives when systemd reads again. A write timeout would lose the message, and
/// systemd would then stop a daemon that works.
#[cfg(target_os = "linux")]
fn notify_ready(addr: std::os::unix::net::SocketAddr) {
    // Not a thread of the runtime: the runtime waits for those when the daemon stops.
    let sender = {
        let addr = addr.clone();
        std::thread::Builder::new()
            .name("sd-notify".into())
            .spawn(move || send_ready(&addr, true))
    };
    if let Err(e) = sender {
        tracing::warn!(error = %e,
            "sd_notify: cannot start a thread; trying once from this one, without waiting");
        send_ready(&addr, false);
    }
}

/// Without `wait`, a full queue loses the message. That is for the task of the server, which must not
/// stand still.
#[cfg(target_os = "linux")]
fn send_ready(addr: &std::os::unix::net::SocketAddr, wait: bool) {
    // std sets close-on-exec, so the socket never leaks into the SSH/proxy subprocesses.
    let sent = std::os::unix::net::UnixDatagram::unbound().and_then(|systemd| {
        systemd.set_nonblocking(!wait)?;
        systemd.send_to_addr(b"READY=1\n", addr)
    });
    match sent {
        Ok(_) => tracing::info!("notified systemd: READY=1"),
        Err(e) => {
            tracing::debug!(error = %e, "sd_notify: readiness not delivered (non-fatal)");
        }
    }
}

/// Non-Linux stub: the sd_notify protocol is systemd-specific, so there is nothing to do on
/// macOS/other (launchd has its own readiness model). Kept so the call site is unconditional.
#[cfg(not(target_os = "linux"))]
fn sd_notify_ready() {}

/// The address in a `$NOTIFY_SOCKET` value. `None` for an empty or too long one, which the caller
/// treats as "skip the notify".
///
/// Two address forms, per the sd_notify protocol: a value that starts with `@` (or, historically, a
/// NUL) names an **abstract socket**, whose name is the rest of the value. Any other value is a
/// **path**.
#[cfg(target_os = "linux")]
fn notify_socket_addr(value: &[u8]) -> Option<std::os::unix::net::SocketAddr> {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::{ffi::OsStrExt as _, net::SocketAddr};
    match value {
        [] => None,
        [b'@' | 0, name @ ..] => SocketAddr::from_abstract_name(name).ok(),
        path => SocketAddr::from_pathname(std::ffi::OsStr::from_bytes(path)).ok(),
    }
}

/// Handle `SIGHUP` as a **graceful reload** for as long as the daemon runs.
///
/// SIGHUP is the conventional "re-read your config" signal, and a reload must NOT tear down a
/// healthy engine: this loop never resolves under normal operation, so it can sit in a `tokio::select!`
/// arm beside `serve` without ever ending it (see `main`). On each SIGHUP it [`reconcile_on_reload`]s
/// the live backend against the persisted prefs on disk.
///
/// It returns (ending the loop) only if the SIGHUP handler cannot be installed — an unexpected,
/// process-fatal-ish condition we treat as "reload unsupported" rather than crashing the daemon; the
/// caller keeps serving.
async fn sighup_reload_loop(
    sighup: Option<tokio::signal::unix::Signal>,
    backend: Arc<Mutex<Backend>>,
    prefs_path: PathBuf,
) {
    // The handler was installed early in `main` (before the startup handshake) so SIGHUP can't kill
    // the daemon mid-boot. If installation failed there, reload is disabled — but we must still never
    // return (returning ends the `select!` arm); park forever so `serve` remains the only exit path.
    let Some(mut sighup) = sighup else {
        std::future::pending::<()>().await;
        unreachable!("pending() never resolves");
    };
    loop {
        if sighup.recv().await.is_none() {
            // The signal stream closed (shouldn't happen for SIGHUP) — stop reloading, keep serving.
            tracing::warn!("SIGHUP signal stream closed; reload disabled");
            return;
        }
        tracing::info!("SIGHUP: reloading");
        // Pass the shared `Arc<Mutex<Backend>>` (NOT a held guard): `reconcile_on_reload` must be
        // free to release the lock across the multi-second bring-up handshake, exactly like the
        // LocalAPI server, so a reload-triggered re-auth never head-of-line blocks concurrent
        // `status`/`down`. Holding the guard here (the previous design) reintroduced that stall.
        reconcile_on_reload(&backend, &prefs_path).await;
    }
}

/// Reconcile the live backend against the persisted prefs on disk after a SIGHUP.
///
/// This does not read the `--config` file. `tnet reload-config` does.
///
/// ## What this does (the honest, non-destructive slice)
///
/// 1. Re-reads `prefs.json` from disk (the operator may have hand-edited it — the classic SIGHUP
///    use case) and reports any drift from the backend's in-memory intent.
/// 2. Re-evaluates **auto-start for a currently-down node**: if the intent is `want_running` and no
///    device is up, it starts the node again with the auth key of the start that failed, or with none
///    if that one used none. A transient registration failure that left the node down can thus be
///    retried with `kill -HUP`.
/// 3. If a device is already up and the intent is still `want_running`, it is a **no-op** — a reload
///    must never churn a working tunnel.
///
/// ## Deliberate limitations (kept honest rather than half-built)
///
/// - **No teardown on SIGHUP.** If the persisted intent is *not* `want_running` while a device is
///   up, this does NOT bring the node down. Tearing a tunnel down is a destructive action that
///   belongs to an explicit `tnet down`, not a config re-read; doing it from SIGHUP would surprise
///   operators who HUP for an unrelated reason. (`bd` follow-up if a reload-driven down is ever
///   wanted.)
/// - **Out-of-band prefs edits are not pushed into the live engine config.** The engine's
///   construction config (hostname / control_url / ephemeral) is rebuilt from the backend's
///   *in-memory* [`Prefs`] inside the bring-up path → `build_config`. This crate does not own `ipn.rs`
///   and `Backend` exposes no primitive to replace its in-memory prefs from disk, so a SIGHUP cannot
///   adopt an out-of-band edit to those fields into a running engine. We DETECT the drift and warn;
///   fully applying it needs a minimal `Backend::reload_prefs(&mut self) -> Result<()>` added to
///   `ipn.rs` (which would re-`Prefs::load` into `self.prefs`). Filed as a follow-up there rather
///   than faking a partial reload across a file this crate doesn't own.
/// - **SIGHUP only retries a bring-up THIS process already attempted (`boot_attempted_up`).** It will
///   not *originate* a connection from a node that was never auto-started this run — so a stale or
///   hand-restored `prefs.json` flipped to `want_running=true` out-of-band does NOT cause a silent
///   rejoin on the next `kill -HUP`. The actionable case (a transient boot-time registration failure)
///   is retried; the surprising case (resurrecting a node the operator downed) is not.
///
/// Takes the shared `Arc<Mutex<Backend>>` rather than a held `&mut Backend` guard precisely so it can
/// **release the lock across the bring-up handshake** (via [`ipn::drive_up`]); holding the lock here
/// would block every concurrent `status`/`down` for the multi-second re-auth.
async fn reconcile_on_reload(backend: &Arc<Mutex<Backend>>, prefs_path: &std::path::Path) {
    // Re-read persisted prefs from disk. A read/parse error is non-fatal: log and keep the running
    // state untouched (a transient FS error must not knock a healthy node off).
    let disk = match Prefs::load(prefs_path).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, path = %prefs_path.display(),
                "SIGHUP reload: failed to re-read prefs; leaving running state unchanged");
            return;
        }
    };
    let disk_wants_running = disk.want_running && !disk.logged_out;

    // Snapshot the live view under a brief lock, then DROP it before any handshake.
    let (live_wants_running, device_up, boot_attempted_up, state) = {
        let be = backend.lock().await;
        let state = be.status().await.state;
        (
            be.wants_running(),
            matches!(state.as_str(), "Running" | "Starting"),
            be.boot_attempted_up(),
            state,
        )
    };

    // Surface drift between the on-disk intent and the backend's in-memory view. In normal operation
    // the daemon is the sole writer of prefs.json, so these agree; a disagreement means an
    // out-of-band edit, which we can detect+report but not fully adopt (see the doc note above).
    if disk_wants_running != live_wants_running {
        tracing::warn!(
            disk_want_running = disk_wants_running,
            live_want_running = live_wants_running,
            "SIGHUP reload: on-disk intent differs from the live backend (an out-of-band prefs \
             edit); config-field edits (hostname/control_url/ephemeral) cannot be adopted into a \
             running engine without an ipn.rs reload_prefs primitive, and a reload will NOT \
             originate a connection from an out-of-band intent flip — see reconcile_on_reload docs"
        );
    }

    if !live_wants_running {
        // Intent is down. We deliberately do not tear a device down from SIGHUP (see doc note).
        tracing::info!(state = %state,
            "SIGHUP reload: intent is not 'want_running'; nothing to start (no teardown on reload)");
        return;
    }
    if device_up {
        // Healthy tunnel + still-up intent → leave it. Do NOT churn on a reload.
        tracing::info!(state = %state, "SIGHUP reload: intent is up and a device is running; no-op");
        return;
    }
    if !boot_attempted_up {
        // Intent says up, nothing is running, and THIS process never attempted to bring it up — so
        // the "up" intent arrived out-of-band (stale/hand-edited prefs). Do not silently resurrect a
        // node the operator may have intentionally downed; require an explicit `tnet up`.
        tracing::warn!(state = %state,
            "SIGHUP reload: on-disk intent is up but this process never auto-started the node \
             (likely an out-of-band prefs edit); NOT auto-starting — run `tnet up` to bring it up");
        return;
    }
    // Intent is up, nothing is running, and we DID attempt bring-up at boot (it failed transiently,
    // e.g. control was unreachable) → retry the same resume/auth-key path, OFF-LOCK via drive_up.
    tracing::info!(state = %state,
        "SIGHUP reload: intent is up but no device is running; retrying auto-start (off-lock)");
    auto_start_arc(backend).await;
}

/// Bring the node up iff the persisted intent is "up", picking resume-vs-fresh-auth from the
/// available key material. Shared by the boot path and the SIGHUP reload so the resume logic lives
/// in exactly one place.
///
/// A real daemon should *resume* from its persisted node key on reboot, the way `tailscaled`
/// does: it re-`POST`s `/machine/register` with the node key it already holds and, for a node
/// control still recognizes as authorized, comes straight back up with NO auth key. The engine
/// does exactly this — `Device::new(cfg, None)` → `check_auth`/`register` send the persisted
/// `node_key` and simply omit the `auth` field when there is no key (see
/// `ts_control::tokio::register`). So an auth key must only be required when there is *no* usable
/// persisted key (first run, or the key was expired/GC'd by control), not on every boot.
///
/// Path selection (highest-priority match wins):
///
/// - persisted key present AND no `TS_AUTH_KEY` → RESUME (`up(None, ..)`).
/// - `TS_AUTH_KEY` set → FRESH AUTH (env key wins; covers first run and deliberate re-pair / key
///   rotation).
/// - no persisted key AND no `TS_AUTH_KEY` → nothing to resume from and no key to auth with; still
///   attempt `up(None, ..)` so the engine yields the authoritative needs-login state, not a guess.
///
/// A fourth source sits BEHIND all of these and is resolved inside [`ipn::Backend::up`] rather than
/// here: the administrator's `AuthKey` system policy (Go `Start`'s `pkey.AuthKey`). It is consulted
/// on the two arms that hand `up` no key — the resume and the nothing-to-go-on arms — and its own
/// gate then refuses it for any node that has already enrolled, so a managed host still resumes from
/// its persisted key on every reboot and only ever *registers* from policy while it is unenrolled.
/// That is the fleet-enrolment case the key exists for, and it is why the "cannot resume or
/// authenticate" warning below is not the end of the story on an MDM-managed host.
async fn auto_start(backend: &mut Backend, config_authkey: Option<secrecy::SecretString>) {
    // Auto-start uses the saved prefs as they are: TUN, hostname and control server all come from
    // there. No external lock is held at boot (this runs before `serve`).
    match backend.auto_start(config_authkey).await {
        Ok(false) => {}
        // Boot success was previously silent — log it so an operator tailing the log sees the node
        // came up at boot (the node then converges to Running once the netmap arrives).
        Ok(true) => tracing::info!("auto-start: node is up"),
        Err(e) => {
            // Non-fatal: come up in a needs-login/stopped state and let the CLI drive `up`. Append the
            // resulting state so the warn says *what* state we're awaiting `up` from (e.g. NeedsLogin).
            let state = backend.status().await.state;
            tracing::warn!(
                error = %format!("{e:#}"),
                state = %state,
                "auto-start failed; `tnet status` says whether the daemon tries again, or run `tnet up`"
            );
        }
    }
}

/// SIGHUP-path counterpart to [`auto_start`] that runs against the shared `Arc<Mutex<Backend>>` and
/// drives the bring-up **off-lock** via [`ipn::drive_auto_start`], so a reload-triggered re-auth never
/// head-of-line blocks concurrent `status`/`down`. The caller ([`reconcile_on_reload`]) has already
/// established that the intent is up, no device is running, and this process attempted bring-up at
/// boot (`boot_attempted_up`). [`ipn::drive_auto_start`] checks that again under the lock in which it
/// begins, because a `switch` or a `down` can come in between.
async fn auto_start_arc(backend: &Arc<Mutex<Backend>>) {
    if let Err(e) = ipn::drive_auto_start(backend).await {
        tracing::warn!(error = %format!("{e:#}"), "SIGHUP auto-start retry failed; `tnet status` says whether the daemon tries again, or run `tnet up`");
    }
}

/// The `--bird-socket` refusal decision and its message, pure so it can be unit-tested.
///
/// Ported from Go `cmd/tailscaled/tailscaled.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`,
/// which registers the flag and then fatals early when no BIRD hook is linked in:
///
/// ```text
/// if buildfeatures.HasBird && args.birdSocketPath != "" && !wgengine.HookNewBird.IsSet() {
///     log.SetFlags(0)
///     log.Fatalf("--bird-socket is not supported on %s", runtime.GOOS)
/// }
/// ```
///
/// **Why this refusal is unconditional, where Go's is guarded twice.** Go's two guards are not the
/// same kind of thing, and only one of them has an analogue here:
///
/// * `buildfeatures.HasBird` is a build tag: it is `true` unless the binary was built with
///   `ts_omit_bird` (`feature/buildfeatures/feature_bird_enabled.go`). So Go's *default* build does
///   declare `--bird-socket` and does reach this fatal; the shape that never declares it is the
///   opt-out build, whose command line then dies with "flag provided but not defined" — the failure
///   this whole refusal exists to replace. There is no build-feature system here and no BIRD code
///   to omit, so declaring the flag always is the faithful half of that pair. It is also what this
///   file already does for Go's other feature-gated flags (`--encrypt-state` and
///   `--hardware-attestation` are `buildfeatures.HasTPM`-gated upstream — see
///   [`explicit_tpm_flag_refusal`]).
/// * `!wgengine.HookNewBird.IsSet()` is the runtime hook. Upstream it is set by `feature/bird`'s
///   `init`, empty-imported from `feature/condregister/maybe_bird.go` under
///   `!ts_omit_bird && (linux || darwin || freebsd || openbsd)` — so in a default build the fatal is
///   reached exactly on an OS outside that set, which is why Go's `%s` names `runtime.GOOS`. This
///   fork has no hook on any platform, so the condition is permanently true and there is nothing to
///   test at runtime.
///
/// **The message keeps Go's sentence but not Go's `%s`.** [`can_use_bird`] holds the sentence on
/// its own, the way [`can_encrypt_state`] and [`can_use_hardware_attestation`] hold theirs, and this
/// function does the presenting — the same split [`explicit_tpm_flag_refusal`] makes. The `%s`
/// becomes "this platform or in this build of tailnetd" rather than a concrete GOOS, because naming
/// one would invite the false repair of moving to another OS. (Refusals with no Go string behind
/// them, like `debugmode`'s `--derp` and `--portmap`, use this fork's own "is not supported by
/// tailnetd" instead; this one has an upstream string to carry.)
///
/// **What an operator's `grep` actually matches, stated plainly**, because "keeps Go's wording" has
/// been read here as more than it is. Go's whole output is one bare line — `log.SetFlags(0)` drops
/// the date/time prefix `log` would otherwise write, and `log.Fatalf` writes the sentence and exits
/// 1:
///
/// ```text
/// --bird-socket is not supported on linux
/// ```
///
/// This fork's output differs from that in three deliberate ways:
///
/// 1. the `%s` slot carries fork text rather than a GOOS, as above;
/// 2. it is prefixed `error: ` and closed with a full stop, which is how **every** fatal refusal on
///    this binary's stderr reads (the experiment gate, both TPM refusals) — one flag opting out of
///    that would make `tailnetd`'s startup errors inconsistent to gain a prefix match that the `%s`
///    substitution has already cost;
/// 3. explanatory paragraphs follow on later lines, since a reader of this message cannot go and
///    read `feature/bird` to find out what was refused.
///
/// So a substring match on `--bird-socket is not supported on ` matches and is what the tests pin;
/// a match anchored to the start of the line, or one expecting Go's full line including its GOOS,
/// does not and cannot. What line 1 must *not* do is break Go's sentence up — nothing is
/// interpolated into the middle of it, and the rejected path is echoed further down rather than
/// inside it, so the sentence survives whole for the match that does work.
///
/// One Go edge case ports with it: the empty path is **not** a refusal. Go's guard is
/// `birdSocketPath != ""`, so `--bird-socket=""` means "no BIRD socket" exactly like omitting the
/// flag — hence `Some("")` maps to `None` here, and the daemon starts normally.
///
/// Returns `None` when there is nothing to refuse, else the operator-facing message.
fn bird_socket_refusal(path: Option<&str>) -> Option<String> {
    // Go: `args.birdSocketPath != ""` — an unset *or* explicitly empty path is "no BIRD socket".
    let path = path.filter(|p| !p.is_empty())?;
    // Go: `!wgengine.HookNewBird.IsSet()`. Never satisfied here, but routed through the same shape
    // as the neighbouring refusals so Go's sentence has one home.
    let reason = can_use_bird().err()?;
    Some(format!(
        "error: {reason}.\n\
         Go accepts this flag for a subnet router that hands its advertised routes to a BIRD BGP \
         daemon: it passes the socket path to its engine (`wgengine.Config.BIRDSocket`, built via \
         `wgengine.HookNewBird`), which enables BIRD's `tailscale` protocol while this node is a \
         primary subnet router and disables it otherwise.\n\
         That toggle belongs to the engine's reconfigure cycle, which this daemon does not own, and \
         the tailscale-rs engine exposes no BIRD hook — so there is nothing here to hand the socket \
         to. tailnetd therefore refuses at startup, the way Go refuses when its own BIRD hook is \
         not registered, instead of accepting the flag as a no-op: a silently ignored \
         --bird-socket would leave a \
         subnet router believing its BGP announcements track its primary-route status when nothing \
         was ever connected to BIRD.\n\
         Drop the flag (it was given {path:?}) to start tailnetd. Routes are still advertised to \
         the tailnet with `tnet up --advertise-routes=<prefix,...>`; driving BIRD from that state \
         needs a BIRD hook in the engine, and is out of scope here until it has one."
    ))
}

/// Whether a BIRD control socket could be wired up here — this fork's standing answer to Go's
/// `wgengine.HookNewBird.IsSet()` (`cmd/tailscaled/tailscaled.go`,
/// `feature/condregister/maybe_bird.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`).
///
/// Always `Err`, and the `Err` carries Go's `log.Fatalf` sentence with its `%s` slot filled — see
/// [`bird_socket_refusal`] for why that slot names the build rather than `runtime.GOOS`, and for
/// what is and is not added around this sentence before an operator sees it. Upstream the hook is
/// registered by `feature/bird` on `linux || darwin || freebsd || openbsd`; there is no BIRD code
/// in this fork and no hook in the `tailscale-rs` engine to register one against, so the answer
/// does not vary by platform and takes no arguments.
///
/// Separate from the message so Go's string is one testable value, the way
/// [`can_encrypt_state`] and [`can_use_hardware_attestation`] are.
fn can_use_bird() -> Result<(), String> {
    Err("--bird-socket is not supported on this platform or in this build of tailnetd".to_string())
}

/// Resolve the WireGuard/disco UDP listen port from `--port` and the `PORT` environment variable,
/// matching Go `cmd/tailscaled/tailscaled.go:107-122,217` (`defaultPort` + `--port`).
///
/// Precedence:
/// 1. Explicit `--port <PORT>` wins (`0` means kernel-chosen ephemeral port → `None`).
/// 2. Otherwise, if `PORT` is non-empty and parses as a base-10 `u16` (ASCII digits only, matching
///    Go's `strconv.ParseUint(s, 10, 16)`), use it (`0` → `None`).
/// 3. Empty or malformed `PORT` is ignored (never fails daemon startup) and falls back to the
///    platform default: `41641` on Windows, `0` (`None`, ephemeral) elsewhere.
///
/// Returns `(resolved_port, ignored_malformed_env)`.
fn resolve_listen_port(
    flag_port: Option<u16>,
    env_port: Option<&std::ffi::OsStr>,
    is_windows: bool,
) -> (Option<u16>, bool) {
    if let Some(p) = flag_port {
        return (if p == 0 { None } else { Some(p) }, false);
    }
    let mut ignored_malformed_env = false;
    if let Some(raw) = env_port
        && !raw.is_empty()
    {
        if let Some(s) = raw.to_str()
            && s.bytes().all(|b| b.is_ascii_digit())
            && let Ok(p) = s.parse::<u16>()
        {
            return (if p == 0 { None } else { Some(p) }, false);
        }
        ignored_malformed_env = true;
    }
    let default = if is_windows { Some(41641) } else { None };
    (default, ignored_malformed_env)
}

/// This host's OS in Go's `runtime.GOOS` spelling, so a message ported from Go names the platform
/// the way Go's `%s` of `runtime.GOOS` would. Rust spells macOS `"macos"`; every other target this
/// daemon builds for already agrees with Go.
fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go `strconv.ParseBool` — the parser behind `cmd/tailscaled`'s `boolFlag.Set`
/// (`cmd/tailscaled/flag.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`).
///
/// Accepts exactly Go's twelve spellings and nothing else, so `--encrypt-state=yes` is refused here
/// the way `tailscaled` refuses it instead of being accepted — or, worse, read as false — by a
/// looser parser. The message is Go's own `strconv` error, which is what `boolFlag.Set` returns and
/// Go's `flag` package prints back to the operator.
fn parse_go_bool(s: &str) -> Result<bool, String> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!("strconv.ParseBool: parsing {s:?}: invalid syntax")),
    }
}

/// Whether hardware attestation could be enabled here — Go `canUseHardwareAttestation`
/// (`cmd/tailscaled/tailscaled.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`).
///
/// Go's first test is `key.NewEmptyHardwareAttestationKey() == key.ErrUnsupported`: does this
/// platform *and this build* have a hardware-attestation key type at all. This fork is permanently
/// on that branch — neither the daemon nor the `tailscale-rs` engine has a hardware key store — so
/// the answer is always no, and the error is Go's sentence with this binary's name in it.
///
/// Go's second test has nothing to port to: it refuses the flag against a **portable** state store
/// (`kube:`, `arn:`) because a TPM-bound key cannot be migrated to another machine. `tailnetd` has
/// no `--state` flag and no state-store providers, so every state path it can have is the local file
/// store Go's `isPortableStore` reports as non-portable, and the refusal is unreachable. It lands
/// the day a provider-prefixed `--state` does.
///
/// `Err` carries the short Go-shaped sentence; the callers decide whether it becomes a fatal
/// refusal (an explicit flag) or a log line (a policy that asked for it).
fn can_use_hardware_attestation() -> Result<(), String> {
    Err(
        "--hardware-attestation is not supported on this platform or in this build of tailnetd"
            .to_string(),
    )
}

/// Whether state-at-rest encryption could be enabled here — Go `canEncryptState`
/// (`cmd/tailscaled/tailscaled.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`).
///
/// Go's three tests, in order:
///
/// 1. `runtime.GOOS` is neither `windows` nor `linux` → `--encrypt-state is not supported on %s`.
///    Ported verbatim: it is exactly as true of this fork as it is of Go, so an operator on macOS
///    gets Go's own sentence.
/// 2. `!feature.TPMAvailable()` → Go blames the device. Here the cause is the *build* — there is no
///    TPM code to be available — so the sentence keeps Go's shape and names the honest reason.
/// 3. `--state` carries a known provider prefix → `--encrypt-state can only be used with --state set
///    to a local file path`. Unreachable for the same reason as the portable-store refusal in
///    [`can_use_hardware_attestation`]: there is no `--state` flag and no provider prefixes.
///
/// `goos` is Go's `runtime.GOOS` spelling (pass [`goos()`]), taken as a parameter so the
/// platform-specific arm is testable on any host.
fn can_encrypt_state(goos: &str) -> Result<(), String> {
    // Go: TPM encryption is only configurable on Windows and Linux; other platforms either use
    // system APIs and are not configurable (Android/Apple) or support no encryption at all.
    if goos != "windows" && goos != "linux" {
        return Err(format!("--encrypt-state is not supported on {goos}"));
    }
    Err("--encrypt-state is not supported on this device or in this build of tailnetd".to_string())
}

/// The **explicit-flag** half of Go's `handleTPMFlags` — its two `case args.X.v:` arms, which fire
/// when a flag was set *and* set to true, validate it, and `log.SetFlags(0)` + `log.Fatal(err)` when
/// it cannot be honoured. Pure so it can be unit-tested; returns `None` when there is nothing to
/// refuse, else the operator-facing message the caller prints before `exit(1)`.
///
/// The tri-state matters and is Go's: `--hardware-attestation=false` matches **neither** arm of Go's
/// switch (the first needs `.v`, the second needs `!.set`), so an explicit "off" is inert and is not
/// even validated. Only `None` — the flag omitted — reaches the policy half,
/// [`tpm_policy_notices`].
///
/// Hardware attestation is checked before state encryption, which is Go's order: with both flags
/// explicitly on, the attestation refusal is the one the operator sees.
///
/// Go runs both halves from one `handleTPMFlags()` call. This fork splits them because their
/// preconditions differ: this half needs nothing but the command line, so it runs early — before
/// `--cleanup` and before the experiment gate, exactly where the `--bird-socket` refusal runs and
/// for the same reason (an operator who asked for a feature that does not exist should be told
/// that, not told about an unrelated environment variable, and `--cleanup` must not quietly swallow
/// the refusal — Go refuses ahead of its own cleanup too). The policy half needs the syspolicy file
/// loaded and the logger up, so it runs where those exist.
fn explicit_tpm_flag_refusal(
    encrypt_state: Option<bool>,
    hardware_attestation: Option<bool>,
    goos: &str,
) -> Option<String> {
    // Go: `case args.hardwareAttestation.v:` — set AND true.
    if hardware_attestation == Some(true)
        && let Err(e) = can_use_hardware_attestation()
    {
        return Some(format!(
            "error: {e}.\n\
                 Go uses this flag to bind the node identity to a hardware-backed key — TPM 2.0 on \
                 Linux and Windows, the Secure Enclave on macOS and iOS, Keystore on Android — and \
                 then marks the node hardware-attested to its backend.\n\
                 This fork has no hardware key store: the node key is generated and held by the \
                 tailscale-rs engine and persisted as an ordinary file under the 0700 state dir \
                 (docs/THREAT_MODEL.md records that as a trust boundary). With no attestation key \
                 there is nothing to bind an identity to and nothing to report as attested, so \
                 tailnetd refuses instead of accepting the flag as a no-op: a silently ignored \
                 --hardware-attestation would leave an operator believing this node's identity is \
                 sealed to this machine, when the key is a file that copies to any other machine.\n\
                 Drop the flag to start tailnetd. Hardware-bound node identity is out of scope \
                 until there is a platform key store to bind to — see docs/DESIGN.md."
        ));
    }
    // Go: `case args.encryptState.v:` — "explicitly enabled, validate".
    if encrypt_state == Some(true)
        && let Err(e) = can_encrypt_state(goos)
    {
        return Some(format!(
            "error: {e}.\n\
                 Go encrypts the state file at rest by sealing it to the device's TPM (Linux and \
                 Windows only), prefixing the state path with `tpm:` so the state store seals and \
                 unseals through the TPM, and enables that by itself when the flag is unset and the \
                 platform supports it.\n\
                 tailnetd has no state-store provider layer and no TPM or keystore integration: \
                 prefs and the node key are written as plain JSON under a 0700 state dir, protected \
                 by filesystem permissions and best-effort process hardening (mlockall + coredump \
                 suppression), not by a key. docs/THREAT_MODEL.md records that as a trust boundary, \
                 and refusing here is what keeps it honest — accepting --encrypt-state as a no-op \
                 would claim at-rest protection this build does not provide.\n\
                 Drop the flag to start tailnetd. State-at-rest encryption is out of scope until \
                 there is a platform key store to seal to — see docs/DESIGN.md."
        ));
    }
    None
}

/// The **system-policy** half of Go's `handleTPMFlags` — its two `case !args.X.set:` arms, which
/// fire when the flag was omitted, read the matching policy key, and default the flag from it *if*
/// the device can honour it.
///
/// In this fork neither [`can_use_hardware_attestation`] nor [`can_encrypt_state`] can succeed, so
/// Go's "default it on" branches are unreachable: both features stay off no matter what the policy
/// says, and nothing downstream consumes a resolved value. What is left is the reporting Go does on
/// the way past, which is the whole point of running this at all — an admin who wrote
/// `{"HardwareAttestation": true}` into `--syspolicy-file` must not be left thinking it took effect.
///
/// Returns the lines to log, in Go's order (hardware attestation first). Two of them:
///
/// * `[unexpected] policy requires hardware attestation, but device does not support it: …` — Go's,
///   verbatim, including its `[unexpected]` prefix.
/// * A **fork addition** for `EncryptState`. Go stays silent there: its `case !args.encryptState.set`
///   arm just leaves encryption off when `canEncryptState` fails, because on a Go build the operator
///   can usually fix the device. Here the gap is permanent, so silence would leave `EncryptState`
///   sitting in a policy file looking effective forever. The wording is deliberately not Go's, so
///   nobody mistakes an addition for a port.
///
/// `policy_boolean` reads a boolean policy key (pass a closure over
/// [`ipn::syspolicy::get_boolean`]); it is a parameter both so the branch stays testable without a
/// registered policy source and so the read stays *lazy*, as Go's is — a flag that was set never
/// consults the policy at all.
fn tpm_policy_notices(
    encrypt_state: Option<bool>,
    hardware_attestation: Option<bool>,
    policy_boolean: impl Fn(&str) -> bool,
    goos: &str,
) -> Vec<String> {
    let mut notices = Vec::new();
    // Go: `case !args.hardwareAttestation.set:`, whose `canUseHardwareAttestation` error branch then
    // sets `args.hardwareAttestation.v = false` — off, which is the only value this fork can reach,
    // and which nothing here consumes. The `&&` chain keeps the policy read lazy, as Go's is.
    if hardware_attestation.is_none()
        && let Err(e) = can_use_hardware_attestation()
        && policy_boolean(ipn::syspolicy::PKEY_HARDWARE_ATTESTATION)
    {
        notices.push(format!(
            "[unexpected] policy requires hardware attestation, but device does not support it: {e}"
        ));
    }
    // Go: `case !args.encryptState.set:` — where Go stays silent (see the doc comment above).
    if encrypt_state.is_none()
        && let Err(e) = can_encrypt_state(goos)
        && policy_boolean(ipn::syspolicy::PKEY_ENCRYPT_STATE)
    {
        notices.push(format!(
            "policy sets {}, but state-at-rest encryption is not available here, so the state file \
             stays unencrypted: {e}",
            ipn::syspolicy::PKEY_ENCRYPT_STATE
        ));
    }
    notices
}

/// The stock `--syspolicy-file` path for **this host** — Go `defaultSyspolicyFile`
/// (`cmd/tailscaled/syspolicy.go`). Thin wrapper over [`default_syspolicy_file_for`] so the decision
/// itself stays testable on any platform.
fn default_syspolicy_file() -> String {
    default_syspolicy_file_for(cfg!(windows), std::env::var("ProgramData").ok().as_deref())
}

/// Where `--syspolicy-file` points when the operator does not say — Go's `defaultSyspolicyFile`,
/// with the host facts passed in rather than read from the environment.
///
/// On Windows the file sits with the rest of Tailscale's machine state under
/// `%ProgramData%\Tailscale`; if `ProgramData` is somehow unset Go returns the **empty string**,
/// which disables the source rather than guessing a path — so that case ports too. Everywhere else
/// (Linux, the BSDs, illumos/Solaris, and a GUI-less macOS daemon) it is `/etc/tailscale`, the
/// conventional home for admin-provided configuration.
///
/// Note that the default naming a file that does not exist is the *normal* case: an absent policy
/// file is simply no policy (see `syspolicy::load_json_policy_file`), which is what makes it safe to
/// point at a path the operator has never created. Pure → unit-testable.
fn default_syspolicy_file_for(windows: bool, program_data: Option<&str>) -> String {
    if windows {
        return match program_data.filter(|pd| !pd.is_empty()) {
            Some(pd) => Path::new(pd)
                .join("Tailscale")
                .join("syspolicy.json")
                .to_string_lossy()
                .into_owned(),
            // Go returns "" here, and an empty value disables the source.
            None => String::new(),
        };
    }
    "/etc/tailscale/syspolicy.json".to_string()
}

/// Register `--syspolicy-file` as a device-scope policy source — the body of Go's `loadSyspolicy`
/// hook in `cmd/tailscaled/syspolicy.go`, which runs once after flag parsing and before anything
/// reads a policy setting.
///
/// Three behaviours port together, and each of them is the point:
/// - **empty path disables it.** Go's hook returns immediately on `syspolicyFile == ""`, so
///   `--syspolicy-file=""` is how an operator turns the file source off entirely (including on a
///   Windows host with no `ProgramData`, whose default is already empty).
/// - **an absent file is silent.** Not an error, no source registered — the shipped default path
///   exists on almost no host.
/// - **a load failure is logged and the daemon continues.** Go's hook is
///   `if err := ...; err != nil { log.Printf("%v", err) }` — deliberately not `log.Fatal`. A policy
///   file with a typo in it must not be able to keep a node off the tailnet, so the error is
///   reported and startup proceeds with the source unregistered (all of it, never half of it).
fn load_syspolicy_file(path: &str) {
    if path.is_empty() {
        tracing::debug!("--syspolicy-file is empty; the file policy source is disabled");
        return;
    }
    match ipn::syspolicy::load_json_policy_file(
        ipn::syspolicy::JSON_FILE_SOURCE_NAME,
        Path::new(path),
    ) {
        Ok(ipn::syspolicy::LoadOutcome::NoFile) => {
            tracing::debug!(
                path,
                "no system-policy file; the file policy source is inactive"
            );
        }
        Ok(ipn::syspolicy::LoadOutcome::Registered { settings }) => {
            tracing::info!(path, settings, "registered the system-policy file");
        }
        // Go: `log.Printf("%v", err)` — report it, keep going.
        Err(e) => tracing::error!("{e}"),
    }
}

/// The experimental-gate decision, pure so it can be unit-tested: the gate passes only when the
/// env var holds exactly the required opt-in value. `None` (unset) and any other value fail.
fn experiment_gate_ok(value: Option<&str>) -> bool {
    value == Some(REQUIRED_EXPERIMENT_VALUE)
}

/// Map a numeric `--verbose` level to a `tracing` env-filter directive (Go's numeric verbosity →
/// our level-based filter). `0` = `info` (the default), `1` = `debug`, `2` or higher = `trace` (the
/// most verbose level `tracing` has — Go's higher integers just mean "even more", which saturates
/// here). Pure → unit-testable.
fn verbose_to_level(level: u8) -> &'static str {
    match level {
        0 => "info",
        1 => "debug",
        _ => "trace",
    }
}

/// The command line that users and scripts type, held in `tests/golden/cli-tailnetd.txt`.
#[cfg(test)]
#[path = "../../tests/support/clap_tree.rs"]
mod clap_tree;

#[cfg(test)]
#[test]
fn golden_command_line() {
    clap_tree::check(<Args as clap::CommandFactory>::command());
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/support/full_notify_queue.rs"]
mod full_notify_queue;

#[cfg(test)]
mod tests {
    use super::*;

    /// The auto-start retry after a SIGHUP is the daemon's own, not an operator's `up`: a pair of
    /// saved prefs that an operator's `up` is refused for must not keep the node down.
    #[tokio::test]
    async fn the_reload_auto_start_is_not_judged_as_an_operator_up() {
        let dir = std::env::temp_dir().join(format!("tailnetd-hup-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A control server that accepts and never answers: the engine stays registering.
        let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        tailscaled_rs::prefs::Prefs {
            want_running: true,
            control_url: Some(format!("http://{}", control.local_addr().unwrap())),
            exit_node: Some("100.64.0.7".to_string()),
            advertise_exit_node: true,
            ..Default::default()
        }
        .save(&dir.join("prefs.json"))
        .await
        .unwrap();
        let mut backend = Backend::load(&dir).await.unwrap();
        // The start at boot fails, because it cannot read the node key.
        let key = dir.join("node.key.json");
        std::fs::write(&key, "not a key").unwrap();
        auto_start(&mut backend, None).await;
        assert!(backend.device_handle().is_none());
        std::fs::remove_file(key).unwrap();
        let backend = Arc::new(Mutex::new(backend));

        auto_start_arc(&backend).await;

        let mut be = backend.lock().await;
        assert!(
            be.device_handle().is_some(),
            "the retry must be let through"
        );
        be.shutdown().await;
        drop(be);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A signal during the start at boot: a start that is done soon goes on to its end, and one that
    /// hangs is dropped after a limit. One that came before the start does not begin it.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_the_start_at_boot_has_a_limit() {
        let (signal, receiver) = tokio::sync::watch::channel(false);
        let stop = StopSignal(receiver);
        assert!(!stop.received_during(async {}).await, "no signal");

        let begun = tokio::time::Instant::now();
        let mut done = false;
        let slow = async {
            signal.send_replace(true);
            tokio::time::sleep(BOOT_START_GRACE / 2).await;
            done = true;
        };
        assert!(stop.received_during(slow).await);
        assert!(done, "the start was cut off");
        assert_eq!(begun.elapsed(), BOOT_START_GRACE / 2);

        signal.send_replace(false);
        let begun = tokio::time::Instant::now();
        let hangs = async {
            signal.send_replace(true);
            std::future::pending().await
        };
        assert!(stop.received_during(hangs).await);
        assert_eq!(begun.elapsed(), BOOT_START_GRACE);

        assert!(stop.received_during(async { panic!("it began") }).await);
        // A later wait sees the signal too, also after the end of the sender.
        drop(signal);
        stop.wait().await;
    }

    fn idle() -> tokio::task::JoinHandle<()> {
        tokio::spawn(std::future::pending())
    }

    /// The daemon stops while its restart task takes down an engine that ended by itself. That teardown
    /// goes on to its end, and the task starts nothing after it.
    #[tokio::test(start_paused = true)]
    async fn shutdown_lets_the_end_of_an_engine_finish() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let dir = std::env::temp_dir().join(format!("tailnetd-ended-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (ending, started) = tokio::sync::oneshot::channel();
        let steps = Arc::new(AtomicU32::new(0));
        let (in_task, task_backend) = (Arc::clone(&steps), Arc::clone(&backend));
        let task = tokio::spawn(async move {
            let be = task_backend.lock().await;
            ending.send(()).unwrap();
            // Longer than the wait for a save.
            tokio::time::sleep(EXIT_BLOCKING_GRACE * 2).await;
            in_task.fetch_add(1, SeqCst);
            drop(be);
            tokio::time::sleep(Duration::from_secs(1)).await;
            in_task.fetch_add(1, SeqCst);
        });
        started.await.unwrap();
        shut_down(&backend, idle(), task).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(steps.load(SeqCst), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The login record that is being saved when the daemon stops is still written, and a task that
    /// waits for something else does not hold the daemon up.
    #[tokio::test]
    async fn shutdown_lets_the_login_record_be_saved() {
        let dir = std::env::temp_dir().join(format!("tailnetd-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (saving, started) = tokio::sync::oneshot::channel();
        let saved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let in_task = Arc::clone(&saved);
        let task_backend = Arc::clone(&backend);
        let task = tokio::spawn(async move {
            let be = task_backend.lock().await;
            saving.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            in_task.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(be);
            std::future::pending().await
        });
        started.await.unwrap();
        let stopped =
            tokio::time::timeout(Duration::from_secs(20), shut_down(&backend, task, idle()));
        stopped.await.expect("the task does not hold the daemon up");
        assert!(saved.load(std::sync::atomic::Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A save that never ends, as on a disk that hangs, does not keep the daemon from its teardown.
    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_login_record_that_cannot_be_saved() {
        let dir = std::env::temp_dir().join(format!("tailnetd-stalled-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (saving, started) = tokio::sync::oneshot::channel();
        let task_backend = Arc::clone(&backend);
        let task = tokio::spawn(async move {
            let _be = task_backend.lock().await;
            saving.send(()).unwrap();
            std::future::pending().await
        });
        started.await.unwrap();
        let stopped =
            tokio::time::timeout(Duration::from_secs(60), shut_down(&backend, task, idle()));
        stopped.await.expect("the save does not hold the daemon up");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A blocking job stuck at exit (a save stalled in `fsync`) must not hold the process: the
    /// runtime is shut down with a bounded wait instead of the unbounded wait of a plain drop.
    #[test]
    fn exit_does_not_wait_for_a_stuck_blocking_job() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let out = block_on_with_bounded_exit(
                runtime,
                async move {
                    // Started, then never finishes on its own: `stuck` waits for `release`.
                    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                    tokio::task::spawn_blocking(move || {
                        let _ = started_tx.send(());
                        let _ = stuck.recv();
                    });
                    started_rx.await.unwrap();
                    7
                },
                Duration::from_millis(50),
            );
            let _ = done_tx.send(out);
        });
        // With a plain runtime drop this never arrives while the job is stuck.
        let out = done_rx.recv_timeout(Duration::from_secs(30));
        drop(release);
        assert_eq!(out, Ok(7), "exit waited for the stuck blocking job");
    }

    #[test]
    fn syspolicy_file_defaults_to_the_unix_admin_config_path() {
        // Go's non-Windows branch is a literal, and it is the path an admin is told to create.
        assert_eq!(
            default_syspolicy_file_for(false, None),
            "/etc/tailscale/syspolicy.json"
        );
        // `ProgramData` is a Windows notion; it must not leak into the Unix default.
        assert_eq!(
            default_syspolicy_file_for(false, Some("C:\\ProgramData")),
            "/etc/tailscale/syspolicy.json"
        );
    }

    #[test]
    fn syspolicy_file_defaults_under_program_data_on_windows() {
        let resolved = default_syspolicy_file_for(true, Some("C:\\ProgramData"));
        // Asserted by parts rather than as one literal: the separator `Path::join` produces depends
        // on the host running the test, and only the placement is Go's contract.
        assert!(
            resolved.starts_with("C:\\ProgramData"),
            "the file belongs under %ProgramData%: {resolved}"
        );
        assert!(
            resolved.contains("Tailscale"),
            "the file sits in the Tailscale machine-state directory: {resolved}"
        );
        assert!(
            resolved.ends_with("syspolicy.json"),
            "the file is named syspolicy.json: {resolved}"
        );
    }

    #[test]
    fn syspolicy_file_default_is_empty_when_windows_has_no_program_data() {
        // Go returns "" rather than guessing a path, and an empty value disables the source — so a
        // Windows host with no ProgramData starts with no file policy instead of reading a wrong
        // file. An empty variable is the same case as an unset one.
        assert_eq!(default_syspolicy_file_for(true, None), "");
        assert_eq!(default_syspolicy_file_for(true, Some("")), "");
    }

    #[test]
    fn experiment_gate_rejects_unset() {
        assert!(!experiment_gate_ok(None));
    }

    #[test]
    fn experiment_gate_rejects_wrong_value() {
        assert!(!experiment_gate_ok(Some("")));
        assert!(!experiment_gate_ok(Some("yes")));
        assert!(!experiment_gate_ok(Some("this_is_unstable_software ")));
    }

    #[test]
    fn experiment_gate_accepts_exact_value() {
        assert!(experiment_gate_ok(Some(REQUIRED_EXPERIMENT_VALUE)));
        assert!(experiment_gate_ok(Some("this_is_unstable_software")));
    }

    #[cfg(target_os = "linux")]
    // `c_char` is `u8` on arm64 Linux and `i8` on x86-64, so clippy finds the casts useless on arm64.
    #[allow(clippy::unnecessary_cast)]
    #[test]
    fn notify_socket_addr_reads_both_forms() {
        use std::os::linux::net::SocketAddrExt as _;
        let path = notify_socket_addr(b"/run/systemd/notify").expect("a path");
        assert_eq!(path.as_pathname(), Some(Path::new("/run/systemd/notify")));
        // The marker is not part of the name.
        for value in [b"@abstractname", b"\0abstractname"] {
            let addr = notify_socket_addr(value).expect("an abstract name");
            assert_eq!(addr.as_abstract_name(), Some(&b"abstractname"[..]));
        }
        assert!(notify_socket_addr(b"").is_none());

        // `sun_path` has 108 bytes. A path needs one for its NUL, and an abstract name one for the
        // marker. A longer one is refused, not cut.
        for (first, longest) in [(b'/', 107), (b'@', 108)] {
            let mut value = vec![b'x'; longest];
            value[0] = first;
            assert!(notify_socket_addr(&value).is_some());
            value.push(b'x');
            assert!(notify_socket_addr(&value).is_none());
        }
    }

    /// With a full queue the daemon serves and stops only because the send has a thread of its own. The
    /// same send on the task of the server holds back both, which shows that these checks can fail.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_queue_holds_back_only_a_send_on_the_task_of_the_server() {
        use full_notify_queue::{FullQueue, localapi_answers};
        use std::os::unix::net::SocketAddr;
        type Ready = fn(SocketAddr);
        let cases: [(&str, Ready, bool); 2] = [
            ("thread", notify_ready, true),
            ("task", |addr| send_ready(&addr, true), false),
        ];
        for (name, ready, serves) in cases {
            let dir =
                std::env::temp_dir().join(format!("tailnetd-full-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (notify, localapi) = (dir.join("notify"), dir.join("s"));
            let systemd = FullQueue::new(&notify);
            let addr = SocketAddr::from_pathname(&notify).unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let (end, ended) = std::sync::mpsc::channel();
            let (state, socket) = (dir.clone(), localapi.clone());
            let server = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let result = runtime.block_on(async {
                    let backend = tailscaled_rs::ipn::Backend::load(&state).await.unwrap();
                    let backend = Arc::new(Mutex::new(backend));
                    let stopped = async { stopped.await.unwrap() };
                    tailscaled_rs::server::serve_with_ready(&socket, backend, stopped, || {
                        ready(addr)
                    })
                    .await
                });
                end.send(result.is_ok()).unwrap();
            });
            // An answer that has to come gets a long time, and one that must not come a short one.
            let wait = std::time::Duration::from_secs(if serves { 30 } else { 2 });
            assert_eq!(localapi_answers(&localapi, wait), serves, "{name}");
            stop.send(()).unwrap();
            assert_eq!(ended.recv_timeout(wait).is_ok(), serves, "{name}");
            // The message arrives in both cases, and then the server can stop in both.
            systemd.read_until_ready();
            server.join().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The send for a daemon that cannot start a thread: it arrives when there is room, and a full queue
    /// does not hold it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_send_without_waiting_does_not_wait_for_a_full_queue() {
        use full_notify_queue::{FullQueue, assert_ready};
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let dir = std::env::temp_dir().join(format!("tailnetd-nowait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (free, full) = (dir.join("free"), dir.join("full"));
        let systemd = UnixDatagram::bind(&free).unwrap();
        send_ready(&SocketAddr::from_pathname(&free).unwrap(), false);
        assert_ready(&systemd);

        let _full = FullQueue::new(&full);
        let addr = SocketAddr::from_pathname(&full).unwrap();
        let (end, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            send_ready(&addr, false);
            end.send(()).unwrap();
        });
        let ended = ended.recv_timeout(std::time::Duration::from_secs(30));
        assert!(ended.is_ok(), "the send waits for the full queue");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verbose_to_level_maps_go_verbosity() {
        // 0 = info (default), 1 = debug, 2+ saturates at trace (the most verbose tracing level).
        assert_eq!(verbose_to_level(0), "info");
        assert_eq!(verbose_to_level(1), "debug");
        assert_eq!(verbose_to_level(2), "trace");
        assert_eq!(verbose_to_level(9), "trace");
    }

    #[test]
    fn args_parse_flags_and_defaults() {
        use clap::Parser;
        // All flags omitted → every override is None (env/default resolution stands).
        let a = Args::parse_from(["tailnetd"]);
        assert!(a.statedir.is_none() && a.socket.is_none() && a.verbose.is_none());
        // Flags parse to their override values.
        let a = Args::parse_from([
            "tailnetd",
            "--statedir",
            "/var/lib/x",
            "--socket",
            "/run/x.sock",
            "--verbose",
            "2",
        ]);
        assert_eq!(
            a.statedir.as_deref(),
            Some(std::path::Path::new("/var/lib/x"))
        );
        assert_eq!(
            a.socket.as_deref(),
            Some(std::path::Path::new("/run/x.sock"))
        );
        assert_eq!(a.verbose, Some(2));
        // `-v` short form works too.
        assert_eq!(Args::parse_from(["tailnetd", "-v", "1"]).verbose, Some(1));
        // The lifecycle bool flags default off and parse on when given.
        let a = Args::parse_from(["tailnetd"]);
        assert!(!a.cleanup && !a.no_logs_no_support);
        let a = Args::parse_from(["tailnetd", "--cleanup", "--no-logs-no-support"]);
        assert!(a.cleanup && a.no_logs_no_support);
        // `--debug [host:]port` (Go `tailscaled --debug`): None by default, the value when given.
        assert!(Args::parse_from(["tailnetd"]).debug.is_none());
        assert_eq!(
            Args::parse_from(["tailnetd", "--debug", "9090"])
                .debug
                .as_deref(),
            Some("9090")
        );
    }

    // --- `--bird-socket` (Go `tailscaled --bird-socket`) ---------------------------------------
    //
    // Go registers the flag on any build without `ts_omit_bird` and then fatals when no BIRD hook
    // is linked in. This fork is permanently in that case, so the things worth pinning are: the
    // flag PARSES (a Go-shaped command line must reach the refusal, not clap's "unexpected
    // argument"), an omitted or empty path is NOT a refusal (Go's guard is `birdSocketPath != ""`),
    // a real path IS refused with a message that says why, and the refusal carries Go's own
    // sentence whole while deliberately declining Go's `%s`.

    #[test]
    fn bird_socket_flag_parses_rather_than_being_an_unknown_argument() {
        use clap::Parser;
        // Absent → None (nothing to refuse).
        assert!(Args::parse_from(["tailnetd"]).bird_socket.is_none());
        // Present → the path, in both `--flag value` and `--flag=value` spellings.
        assert_eq!(
            Args::parse_from(["tailnetd", "--bird-socket", "/run/bird.ctl"])
                .bird_socket
                .as_deref(),
            Some("/run/bird.ctl")
        );
        assert_eq!(
            Args::parse_from(["tailnetd", "--bird-socket=/run/bird.ctl"])
                .bird_socket
                .as_deref(),
            Some("/run/bird.ctl")
        );
        // The empty path parses too (Go's flag is a plain string) — `bird_socket_refusal` is what
        // decides that it means "no BIRD socket".
        assert_eq!(
            Args::parse_from(["tailnetd", "--bird-socket="])
                .bird_socket
                .as_deref(),
            Some("")
        );
    }

    #[test]
    fn bird_socket_absent_or_empty_is_not_a_refusal() {
        // Omitted: nothing to refuse.
        assert_eq!(bird_socket_refusal(None), None);
        // Explicitly empty: Go tests `args.birdSocketPath != ""`, so `--bird-socket=""` is "no BIRD
        // socket" and the daemon starts normally. Ported deliberately — do not "tidy" this into a
        // refusal.
        assert_eq!(bird_socket_refusal(Some("")), None);
    }

    #[test]
    fn bird_socket_path_is_refused_and_the_message_says_why() {
        let message =
            bird_socket_refusal(Some("/run/bird.ctl")).expect("a non-empty path must be refused");
        // Opens with Go's literal sentence, up to and including its `on`, so an operator or a
        // runbook that greps for `tailscaled`'s wording still matches. Go's is
        // `--bird-socket is not supported on %s`; anything that drops the `on` (an earlier
        // "not supported by tailnetd") has stopped carrying the upstream string.
        assert!(
            message.starts_with("error: --bird-socket is not supported on "),
            "keeps Go's refusal sentence, `on` and all; got {message:?}"
        );
        // Echoes the rejected path — on a later line, see
        // `bird_socket_refusal_keeps_gos_sentence_whole_on_the_first_line`.
        assert!(
            message.contains("/run/bird.ctl"),
            "names the path it was given; got {message:?}"
        );
        // Names the actual reason (no BIRD hook in the engine) rather than just "unsupported".
        assert!(
            message.contains("BIRD") && message.contains("engine exposes no BIRD hook"),
            "says WHY it is unsupported; got {message:?}"
        );
        // Tells the operator what to do instead.
        assert!(
            message.contains("--advertise-routes"),
            "points at the route-advertising path that does work; got {message:?}"
        );
    }

    /// Go's whole output here is one bare line: `log.SetFlags(0)` drops the date/time prefix and
    /// `log.Fatalf` writes `--bird-socket is not supported on linux`. This fork wraps that sentence
    /// — `error: ` in front and a full stop behind, which is how every fatal refusal on this
    /// binary's stderr reads — and follows it with explanation. What it must never do is break the
    /// sentence itself up: an earlier revision spliced `(given "/run/bird.ctl")` into the middle of
    /// line 1, between Go's words and their full stop, which left the ported string reading as a
    /// prefix rather than as Go's sentence. Pinned here so the wrapping stays exactly what the doc
    /// comment on [`bird_socket_refusal`] discloses, and the path an operator was given stays off
    /// Go's line.
    #[test]
    fn bird_socket_refusal_keeps_gos_sentence_whole_on_the_first_line() {
        let message =
            bird_socket_refusal(Some("/run/bird.ctl")).expect("a non-empty path must be refused");
        let first_line = message
            .lines()
            .next()
            .expect("the message has a first line");

        // Go's sentence, `%s` slot aside, with nothing but the file-wide `error: ` and a full stop
        // around it — and, crucially, nothing inside it.
        let go_sentence = can_use_bird().expect_err("this fork never has a BIRD hook");
        assert_eq!(
            first_line,
            format!("error: {go_sentence}."),
            "line 1 is Go's sentence and the disclosed wrapping, nothing else; got {first_line:?}"
        );

        // The path is still reported to the operator, just not from inside Go's sentence.
        assert!(
            !first_line.contains("/run/bird.ctl"),
            "the rejected path must not be spliced into Go's sentence; got {first_line:?}"
        );
        assert!(
            message.lines().skip(1).any(|l| l.contains("/run/bird.ctl")),
            "the rejected path must still be named further down; got {message:?}"
        );

        // The substring match the doc comment promises an operator or a runbook — this is the one
        // that works, and it works because the sentence is unbroken.
        assert!(
            message.contains("--bird-socket is not supported on "),
            "Go's wording must be greppable as one run of text; got {message:?}"
        );
    }

    /// Go fills its `%s` with `runtime.GOOS` because upstream the hook is registered per-OS
    /// (`feature/condregister/maybe_bird.go`: `linux || darwin || freebsd || openbsd`), so the
    /// fatal really is reached only on some platforms. Here there is no hook on any platform, so
    /// the refusal is unconditional and naming one GOOS would invite the false repair of moving to
    /// another OS. Pinned so a later "port Go's `%s` literally" has to argue with this: the message
    /// is identical whatever host it is produced on, and it names no concrete platform.
    #[test]
    fn bird_socket_refusal_is_unconditional_and_names_no_platform() {
        let message =
            bird_socket_refusal(Some("/run/bird.ctl")).expect("a non-empty path must be refused");
        // The first line is the ported sentence; it must not have a GOOS substituted into it.
        let first_line = message
            .lines()
            .next()
            .expect("the message has a first line");
        for goos in ["linux", "darwin", "windows", "freebsd", "openbsd", "macos"] {
            assert!(
                !first_line.contains(goos),
                "the refusal must not name a platform ({goos:?} found); got {first_line:?}"
            );
        }
        // It says instead that no build of tailnetd has this, which is the honest scope.
        assert!(
            first_line.contains("this platform or in this build of tailnetd"),
            "names the honest scope in place of Go's %s; got {first_line:?}"
        );
        // And the decision does not consult the host: the same input gives the same message, with
        // no argument through which a platform could enter.
        assert_eq!(
            bird_socket_refusal(Some("/run/bird.ctl")),
            Some(message),
            "the refusal is a pure function of the path"
        );
    }

    // --- `--encrypt-state` / `--hardware-attestation` (Go `tailscaled`'s TPM flags) -------------
    //
    // Go registers both only on a `buildfeatures.HasTPM` build and validates them in
    // `handleTPMFlags`. This fork declares them unconditionally and refuses the "on" case, so a
    // Go-shaped command line reaches a named refusal instead of clap's "unexpected argument". The
    // cases below pin the tri-state (absent / on / explicitly off), the refusal messages, and the
    // policy-driven reporting.

    #[test]
    fn parse_go_bool_accepts_exactly_gos_spellings() {
        for on in ["1", "t", "T", "TRUE", "true", "True"] {
            assert_eq!(parse_go_bool(on), Ok(true), "{on:?} is a Go true");
        }
        for off in ["0", "f", "F", "FALSE", "false", "False"] {
            assert_eq!(parse_go_bool(off), Ok(false), "{off:?} is a Go false");
        }
        // Go's `strconv.ParseBool` takes none of these, so neither do we: a mistyped value must be
        // a parse error, never a silent "false" that would look like the flag was honoured.
        for bad in ["yes", "no", "on", "off", "TrUe", "2", ""] {
            let err = parse_go_bool(bad).expect_err("{bad:?} is not a Go boolean");
            assert!(
                err.contains("strconv.ParseBool") && err.contains("invalid syntax"),
                "keeps Go's error text; got {err:?}"
            );
        }
    }

    #[test]
    fn the_tpm_flags_parse_as_a_tristate_rather_than_being_unknown_arguments() {
        // Omitted: neither flag was set, which is what sends them to the policy half.
        let none = Args::parse_from(["tailnetd"]);
        assert_eq!(none.encrypt_state, None);
        assert_eq!(none.hardware_attestation, None);
        // Bare: Go's `boolFlag` reports `IsBoolFlag`, so the flag alone means true.
        let bare = Args::parse_from(["tailnetd", "--encrypt-state", "--hardware-attestation"]);
        assert_eq!(bare.encrypt_state, Some(true));
        assert_eq!(bare.hardware_attestation, Some(true));
        // `=value`: the only form Go's flag package accepts for a bool, in Go's spellings.
        let explicit = Args::parse_from([
            "tailnetd",
            "--encrypt-state=false",
            "--hardware-attestation=T",
        ]);
        assert_eq!(explicit.encrypt_state, Some(false));
        assert_eq!(explicit.hardware_attestation, Some(true));
        // A non-boolean value is refused by the parser, not coerced.
        assert!(Args::try_parse_from(["tailnetd", "--encrypt-state=yes"]).is_err());
    }

    #[test]
    fn neither_tpm_feature_is_available_in_this_build() {
        // Hardware attestation: Go's build/platform arm, which this fork is permanently on.
        let e = can_use_hardware_attestation().expect_err("no hardware key store exists here");
        assert!(
            e.contains("--hardware-attestation is not supported on this platform or in this build"),
            "keeps Go's sentence; got {e:?}"
        );
        // State encryption on a platform Go does not support either: Go's `%s`-of-GOOS arm, ported
        // verbatim, so the operator sees the same sentence `tailscaled` would print.
        assert_eq!(
            can_encrypt_state("darwin"),
            Err("--encrypt-state is not supported on darwin".to_string())
        );
        assert_eq!(
            can_encrypt_state("freebsd"),
            Err("--encrypt-state is not supported on freebsd".to_string())
        );
        // On the two platforms Go CAN encrypt on, the refusal names the build rather than the OS,
        // because that is the honest reason here — there is no TPM code to be unavailable.
        for os in ["linux", "windows"] {
            let e = can_encrypt_state(os).expect_err("no TPM support is linked into this build");
            assert!(
                e.contains("--encrypt-state is not supported on this device or in this build"),
                "names the build, not the OS, on {os}; got {e:?}"
            );
            assert!(
                !e.contains(os),
                "must not blame the platform Go supports; got {e:?}"
            );
        }
    }

    #[test]
    fn an_omitted_or_explicitly_off_tpm_flag_is_not_a_refusal() {
        // Go's switch fires only on `args.X.v`, so both of these fall through untouched — an
        // operator can leave `--encrypt-state=false` in a unit file and the daemon still starts.
        assert_eq!(explicit_tpm_flag_refusal(None, None, "linux"), None);
        assert_eq!(
            explicit_tpm_flag_refusal(Some(false), Some(false), "linux"),
            None
        );
        assert_eq!(
            explicit_tpm_flag_refusal(Some(false), Some(false), "darwin"),
            None
        );
    }

    #[test]
    fn an_explicit_encrypt_state_is_refused_and_the_message_says_why() {
        let message = explicit_tpm_flag_refusal(Some(true), None, "linux")
            .expect("--encrypt-state must be refused");
        // Names the flag, so the operator can tell which argument stopped the daemon.
        assert!(
            message.contains("--encrypt-state is not supported"),
            "keeps Go's refusal wording; got {message:?}"
        );
        // Says what Go does with the flag, so the refusal is legible to someone porting a Go unit
        // file rather than reading as an arbitrary rejection.
        assert!(
            message.contains("TPM"),
            "says what Go's flag does; got {message:?}"
        );
        // Names the actual reason: no state-store provider / keystore here, and what DOES protect
        // the state dir instead.
        assert!(
            message.contains("no state-store provider layer") && message.contains("0700 state dir"),
            "says WHY it is unsupported and what protects the state today; got {message:?}"
        );
        // Records the parity decision where the operator hits it, and points at the write-up.
        assert!(
            message.contains("out of scope") && message.contains("docs/DESIGN.md"),
            "states the decision and where it is recorded; got {message:?}"
        );
        // Tells the operator what to do.
        assert!(
            message.contains("Drop the flag"),
            "says how to start the daemon; got {message:?}"
        );
    }

    #[test]
    fn an_explicit_hardware_attestation_is_refused_and_the_message_says_why() {
        let message = explicit_tpm_flag_refusal(None, Some(true), "linux")
            .expect("--hardware-attestation must be refused");
        assert!(
            message.contains("--hardware-attestation is not supported"),
            "keeps Go's refusal wording; got {message:?}"
        );
        assert!(
            message.contains("no hardware key store"),
            "says WHY it is unsupported; got {message:?}"
        );
        // The concrete consequence of ignoring it, which is why this is a refusal and not a no-op.
        assert!(
            message.contains("copies to any other machine"),
            "says what a silent no-op would let an operator believe; got {message:?}"
        );
        assert!(
            message.contains("out of scope") && message.contains("Drop the flag"),
            "states the decision and how to proceed; got {message:?}"
        );
    }

    #[test]
    fn hardware_attestation_is_refused_before_encrypt_state() {
        // Go validates the attestation flag in the first switch, so with both flags on that is the
        // error `log.Fatal` prints. Only one message ever reaches the operator, so which one it is
        // matters.
        let message = explicit_tpm_flag_refusal(Some(true), Some(true), "linux")
            .expect("both flags on must still refuse");
        assert!(
            message.contains("--hardware-attestation is not supported"),
            "Go's order puts hardware attestation first; got {message:?}"
        );
        assert!(
            !message.contains("--encrypt-state"),
            "only the first refusal is reported; got {message:?}"
        );
    }

    #[test]
    fn a_policy_that_asks_for_the_tpm_features_is_reported_not_silently_dropped() {
        let notices = tpm_policy_notices(None, None, |_| true, "linux");
        assert_eq!(notices.len(), 2, "one per key; got {notices:?}");
        // Go's line, verbatim including its `[unexpected]` prefix.
        assert!(
            notices[0].starts_with(
                "[unexpected] policy requires hardware attestation, but device does not support it:"
            ),
            "keeps Go's wording and order; got {:?}",
            notices[0]
        );
        // The fork addition: Go stays silent here, which would leave `EncryptState` looking
        // effective forever on a build that can never honour it.
        assert!(
            notices[1].contains("policy sets EncryptState")
                && notices[1].contains("stays unencrypted"),
            "says the policy did not take effect; got {:?}",
            notices[1]
        );
    }

    #[test]
    fn a_policy_that_asks_for_neither_feature_says_nothing() {
        // The default path on every host: no policy file, or one that sets other keys. Startup must
        // stay quiet, exactly as Go's does when `GetBoolean` returns its default.
        assert!(tpm_policy_notices(None, None, |_| false, "linux").is_empty());
        assert!(tpm_policy_notices(None, None, |_| false, "darwin").is_empty());
    }

    #[test]
    fn a_flag_that_was_set_never_consults_the_policy() {
        // Go reads the policy only in its `case !args.X.set:` arm, so a daemon started with
        // `--encrypt-state=false` must not be told about an `EncryptState` policy it already
        // overrode. The closure panics to prove the read is not merely ignored but never made.
        let notices = tpm_policy_notices(
            Some(false),
            Some(false),
            |key| panic!("the policy must not be read for a flag that was set (asked for {key:?})"),
            "linux",
        );
        assert!(notices.is_empty());
        // Only the omitted flag's key is read when just one flag was set.
        let notices = tpm_policy_notices(
            Some(false),
            None,
            |key| {
                assert_eq!(
                    key,
                    tailscaled_rs::ipn::syspolicy::PKEY_HARDWARE_ATTESTATION
                );
                true
            },
            "linux",
        );
        assert_eq!(notices.len(), 1);
    }

    // --- the `debug` subcommand (Go `tailscaled debug`) ----------------------------------------
    //
    // The decision and the refusals are `tailscaled_rs::debugmode`'s, and are tested there. What
    // belongs here is the daemon's own wiring: that `debug` is a subcommand at all, that its flag
    // set is separate from the daemon's, that a stray positional REACHES the refusal instead of
    // dying as clap's "unexpected argument", and that the unrelated `--debug` flag still works.

    #[test]
    fn debug_subcommand_parses_alongside_the_daemons_own_flags() {
        use clap::Parser;
        // No subcommand is the ordinary case: run the daemon.
        assert!(Args::parse_from(["tailnetd"]).command.is_none());

        let Some(Command::Debug(debug)) =
            Args::parse_from(["tailnetd", "debug", "--ifconfig"]).command
        else {
            panic!("`tailnetd debug --ifconfig` should parse as the debug subcommand");
        };
        assert!(debug.ifconfig && !debug.monitor && debug.rest.is_empty());

        // A stray positional is carried through rather than rejected by clap, so
        // `debugmode::select` can refuse it with Go's own message.
        let Some(Command::Debug(debug)) =
            Args::parse_from(["tailnetd", "debug", "monitor"]).command
        else {
            panic!("a stray argument should still parse into the debug subcommand");
        };
        assert_eq!(debug.rest, vec!["monitor".to_string()]);

        // A daemon-startup flag is NOT in the debug flag set (Go's is a separate `flag.FlagSet`).
        assert!(Args::try_parse_from(["tailnetd", "debug", "--statedir", "/var/lib/x"]).is_err());

        // …and the daemon's own `--debug <addr>` (the metrics server's listen address) is an
        // unrelated flag that still parses on its own, with no subcommand.
        let a = Args::parse_from(["tailnetd", "--debug", "9090"]);
        assert_eq!(a.debug.as_deref(), Some("9090"));
        assert!(a.command.is_none());
    }

    #[test]
    fn args_rejects_unknown_flag() {
        use clap::Parser;
        // An unknown flag is a parse error (clap), not silently ignored — matches Go's flag set.
        assert!(Args::try_parse_from(["tailnetd", "--nope"]).is_err());
    }

    #[test]
    fn long_version_has_go_shape() {
        // `--version` block: semver on line 1, then two-space-indented detail lines (the shape of
        // Go's `version.String()`). The build-stamped values may be `unknown` in some build
        // environments, so assert structure, not the literal SHA.
        let mut lines = LONG_VERSION.lines();
        assert_eq!(
            lines.next(),
            Some(env!("CARGO_PKG_VERSION")),
            "line 1 is the bare semver"
        );
        let commit = lines.next().unwrap();
        assert!(
            commit.starts_with("  commit: "),
            "line 2 is the two-space-indented commit line, got {commit:?}"
        );
        let rustc = lines.next().unwrap();
        assert!(
            rustc.starts_with("  rustc version: "),
            "line 3 is the two-space-indented rustc line, got {rustc:?}"
        );
    }

    #[tokio::test]
    async fn cleanup_removes_stale_socket() {
        // A socket file with no listener (the post-crash case) is stale → removed, exit 0.
        let dir =
            std::env::temp_dir().join(format!("tailnetd-cleanup-stale-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let sock = dir.join("tailnetd.sock");
        // A plain file at the socket path stands in for a stale socket: connect() fails (not a
        // socket / nothing accepting), so cleanup treats it as stale and unlinks it.
        tokio::fs::write(&sock, b"stale").await.unwrap();

        let rc = run_cleanup(&sock, None, &dir.join("go"), Default::default).await;
        assert_eq!(rc, 0, "stale socket cleanup must succeed");
        assert!(
            !tokio::fs::try_exists(&sock).await.unwrap(),
            "the stale socket must have been removed"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn cleanup_absent_socket_is_noop_success() {
        // No socket at all → nothing to do, exit 0 (not an error).
        let dir =
            std::env::temp_dir().join(format!("tailnetd-cleanup-absent-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let sock = dir.join("tailnetd.sock");
        assert_eq!(
            run_cleanup(&sock, None, &dir.join("go"), Default::default).await,
            0
        );
    }

    #[tokio::test]
    async fn cleanup_refuses_live_socket() {
        // A socket with a live listener (a running daemon) must NOT be removed — exit 1, file intact.
        let dir =
            std::env::temp_dir().join(format!("tailnetd-cleanup-live-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let sock = dir.join("tailnetd.sock");
        // Bind a real listener so connect() succeeds → cleanup sees it as live and refuses.
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let host = || panic!("the host of a live daemon");
        let rc = run_cleanup(&sock, None, &dir.join("go"), host).await;
        assert_eq!(rc, 1, "cleanup must refuse a live socket");
        assert!(
            tokio::fs::try_exists(&sock).await.unwrap(),
            "a live socket must NOT be removed"
        );
        drop(_listener);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// A new folder for one test, removed at its end, also if an assertion fails.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            // Left by a killed run that had the same process number.
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The host half runs with a stale socket and without one, and its failures give exit code 1. It does
    /// not run if there is a reason to skip it, or while Go's `tailscaled` runs. The socket goes each time.
    #[tokio::test]
    async fn cleanup_puts_the_host_back_unless_go_runs() {
        let dir = TestDir::new("tailnetd-cleanup-host");
        let (sock, go) = (dir.0.join("tailnetd.sock"), dir.0.join("go"));
        let left = |routes_failed: &[&str], dns_failed: Option<&str>| hostreap::ReapReport {
            routes_failed: routes_failed.iter().map(|r| r.to_string()).collect(),
            dns_failed: dns_failed.map(str::to_owned),
            ..Default::default()
        };
        let unread = hostreap::ReapReport {
            scans_failed: vec!["why".to_owned()],
            ..Default::default()
        };
        let mut go_runs = None;
        for (what, stale, skip, report, code, runs) in [
            ("clean", true, None, left(&[], None), 0, true),
            ("no socket", false, None, left(&[], None), 0, true),
            ("a route stays", true, None, left(&["r"], None), 1, true),
            ("routes not read", true, None, unread, 1, true),
            ("DNS stays", false, None, left(&[], Some("why")), 1, true),
            ("skipped", true, Some("why"), left(&["r"], None), 0, false),
            ("Go runs", true, None, left(&[], None), 1, false),
            (
                "Go runs, skipped",
                true,
                Some("why"),
                left(&[], None),
                0,
                false,
            ),
        ] {
            if what.starts_with("Go") && go_runs.is_none() {
                go_runs = Some(tokio::net::UnixListener::bind(&go).unwrap());
            }
            if stale {
                std::fs::write(&sock, "stale").unwrap();
            }
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let host = {
                let ran = ran.clone();
                move || {
                    ran.store(true, std::sync::atomic::Ordering::SeqCst);
                    report
                }
            };
            assert_eq!(run_cleanup(&sock, skip, &go, host).await, code, "{what}");
            let ran = ran.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!((ran, sock.exists()), (runs, false), "{what}");
        }
    }

    #[tokio::test]
    async fn cleanup_never_touches_key_or_prefs() {
        // The load-bearing safety invariant: `--cleanup` reclaims OS state (the socket) but NEVER the
        // node identity. Stand up a state dir with a key file + prefs.json alongside a stale socket,
        // run cleanup, and assert the socket is gone but the key and prefs survive untouched.
        let dir =
            std::env::temp_dir().join(format!("tailnetd-cleanup-keep-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let sock = dir.join("tailnetd.sock");
        let key = dir.join("tailnetd.key");
        let prefs = dir.join("prefs.json");
        tokio::fs::write(&sock, b"stale").await.unwrap();
        tokio::fs::write(&key, b"node-key-material").await.unwrap();
        tokio::fs::write(&prefs, b"{\"WantRunning\":true}")
            .await
            .unwrap();

        assert_eq!(
            run_cleanup(&sock, None, &dir.join("go"), Default::default).await,
            0
        );
        assert!(
            !tokio::fs::try_exists(&sock).await.unwrap(),
            "the stale socket must be removed"
        );
        assert_eq!(
            tokio::fs::read(&key).await.unwrap(),
            b"node-key-material",
            "cleanup must NEVER delete or alter the node key"
        );
        assert_eq!(
            tokio::fs::read(&prefs).await.unwrap(),
            b"{\"WantRunning\":true}",
            "cleanup must NEVER delete or alter prefs"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn resolve_listen_port_matches_go_default_port() {
        use std::ffi::OsStr;

        // Explicit --port always wins, including over malformed PORT and over Windows default.
        assert_eq!(
            resolve_listen_port(Some(41641), Some(OsStr::new("notaport")), false),
            (Some(41641), false)
        );
        assert_eq!(
            resolve_listen_port(Some(0), Some(OsStr::new("41641")), true),
            (None, false)
        );

        // Valid base-10 u16 PORT is accepted; PORT=0 explicitly selects ephemeral even on Windows
        // (Go `cmd/tailscaled/tailscaled.go:114-116` returns uint16(0) before the Windows branch).
        assert_eq!(
            resolve_listen_port(None, Some(OsStr::new("41641")), false),
            (Some(41641), false)
        );
        assert_eq!(
            resolve_listen_port(None, Some(OsStr::new("65535")), false),
            (Some(65535), false)
        );
        assert_eq!(
            resolve_listen_port(None, Some(OsStr::new("0")), true),
            (None, false)
        );

        // Unset or empty PORT falls back to 0 (None) on Unix and 41641 on Windows, not malformed.
        assert_eq!(resolve_listen_port(None, None, false), (None, false));
        assert_eq!(resolve_listen_port(None, None, true), (Some(41641), false));
        assert_eq!(
            resolve_listen_port(None, Some(OsStr::new("")), false),
            (None, false)
        );
        assert_eq!(
            resolve_listen_port(None, Some(OsStr::new("")), true),
            (Some(41641), false)
        );

        // Malformed PORT is ignored like Go `strconv.ParseUint(s, 10, 16)` and falls back to
        // platform default. Note `+41641` is accepted by Rust's `u16::from_str` but rejected by Go.
        for bad in ["abc", "65536", "-1", "+41641", " 41641", "41641 ", "0x10"] {
            assert_eq!(
                resolve_listen_port(None, Some(OsStr::new(bad)), false),
                (None, true),
                "unix fallback for malformed PORT={bad:?}"
            );
            assert_eq!(
                resolve_listen_port(None, Some(OsStr::new(bad)), true),
                (Some(41641), true),
                "windows fallback for malformed PORT={bad:?}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let non_utf8 = OsStr::from_bytes(&[0xff, b'4', b'2']);
            assert_eq!(
                resolve_listen_port(None, Some(non_utf8), false),
                (None, true)
            );
        }
    }
}

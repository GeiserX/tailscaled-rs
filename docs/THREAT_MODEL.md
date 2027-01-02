# Threat Model

This document states, honestly, what `tailscaled-rs` protects and what it does not. The house
style here is **honest gaps over fabricated guarantees**: every "mitigated" claim is tied to a
line of code, and every "not mitigated" item is named bluntly rather than hand-waved.

`tailscaled-rs` is the daemon layer (`tailnetd` + the `tnet` CLI) built on the **experimental,
unaudited** [`tailscale-rs`](https://github.com/GeiserX/tailscale-rs) engine. Where a risk lives in
the engine rather than this daemon, it is called out as such — the daemon cannot mitigate a flaw
below its own layer.

> [!WARNING]
> Experimental software on unaudited cryptography. Do not deploy this where a key compromise or
> traffic disclosure would matter. See [`../SECURITY.md`](../SECURITY.md).

---

## 1. Assets

What is worth protecting, roughly in descending order of damage if disclosed:

| Asset | Where it lives | Why it matters |
|---|---|---|
| **Node / machine / WireGuard private keys** | Held by the **engine**; persisted unencrypted under the state dir (`node.key.json`) | Disclosure lets an attacker impersonate this node on the tailnet and decrypt its traffic. |
| **Private keys of TLS certificates, and the ACME account key** | Made by the **engine**; unencrypted in `certs` in the state dir, each file `0600` | Disclosure lets an attacker pose as this node's HTTPS name until the certificate expires, and order or revoke certificates with the account. |
| **Pre-auth keys** (`tskey-auth-…`) | CLI → LocalAPI → engine registration call. The daemon keeps the key in memory (`SecretString`) until the login is done, and never on disk. | A leaked auth key lets an attacker enroll a rogue node into the tailnet. |
| **Reasons for a disconnect** (`down --reason`, `logout --reason`) | With an always-on policy that asks for them: in `ts-rs-audit-log.json` in the state dir (`0600`) until the control server has them. An unsent one is deleted by a logout, by a login with another account, and when the engine gives up after some failed tries, so the admin does not get every text. Never in the log. | A text that a user wrote for the admin, with the user's name on this machine. |
| **Tailnet membership / identity** | Defined by the keys above + the control plane's netmap | The node's place in the mesh: which peers it trusts, which routes it accepts. |
| **Traffic confidentiality** | The engine's WireGuard data plane (direct UDP or DERP relay) | The actual application data flowing over the overlay. |
| **The LocalAPI control surface** | `tailnetd`'s Unix domain socket (`tailnetd.sock`) | Anyone who can *write* to it can bring the node up/down and **repoint it at a control plane** of their choosing (see §5). |

The daemon's own job is the **last asset** — guarding the control surface — plus minimizing how
long the pre-auth key and engine-held keys are exposed in this process's memory. The first four
assets are ultimately the *engine's* to protect on the wire; the daemon's contribution is
on-disk and in-memory hygiene around them.

---

## 2. Trust boundaries

There are four boundaries. The daemon sits in the middle and treats each side differently.

```mermaid
flowchart TB
    subgraph host["Local host"]
        subgraph trusted["Trusted: root + daemon's own UID"]
            CLI["tnet (CLI)"]
            DAEMON["tailnetd<br/>(IPN state machine + engine)"]
        end
        OTHERUSER["Other unprivileged users<br/>(untrusted)"]
        DISK[("State dir 0700<br/>node.key.json · prefs.json · certs/<br/>unencrypted at rest")]
    end
    CONTROL["Control plane<br/>(Headscale / Tailscale)"]
    PEERS["Tailnet peers"]
    DERPSRV["DERP relays"]

    CLI ==>|"① LocalAPI<br/>Unix socket, peercred authz"| DAEMON
    OTHERUSER -. "blocked by 0700 dir;<br/>write denied by peercred" .-> DAEMON
    DAEMON ==>|"④ read/write keys"| DISK
    DAEMON <==>|"② Noise control protocol<br/>(engine — unaudited)"| CONTROL
    DAEMON <==>|"③ WireGuard / DERP<br/>(engine — unaudited)"| PEERS
    DAEMON <==> DERPSRV

    classDef trust fill:#1b3a1b,stroke:#4caf50,color:#fff;
    classDef untrust fill:#3a1b1b,stroke:#e53935,color:#fff;
    class trusted trust;
    class OTHERUSER,CONTROL untrust;
```

| # | Boundary | Transport | Who is trusted on the far side |
|---|---|---|---|
| ① | **LocalAPI socket** | Local IPC (Unix domain socket, newline-delimited JSON) | **Reads:** anyone who can reach the socket. **Writes:** only root or the daemon's own UID. Enforced by `SO_PEERCRED` (`src/auth.rs`) behind a `0700` directory (`src/lib.rs`, `src/server.rs`). |
| ② | **Control-plane connection** | Noise control protocol (engine) | The control plane is **operator-trusted but not blindly trusted**: the engine talks Noise to it, but Tailnet Lock is **optional** (§5), so a compromised control plane *can* inject peer keys. The control URL is operator-chosen (scheme-validated at `src/ipn/config.rs:110`, change-gated at `src/ipn/control_url.rs:64`). |
| ③ | **Data plane** | WireGuard over direct UDP or DERP relay (engine) | Peers are authenticated by WireGuard keys distributed via the netmap. Trust here is only as strong as the (unaudited) handshake and the (optional) Tailnet Lock. |
| ④ | **On-disk state dir** | Filesystem | Trusted to the owning UID only — enforced by `0700` (`src/lib.rs:60`). **Not** trusted against root or anyone who can read the raw disk; keys are stored **without at-rest encryption** — a recorded decision, see §5.8. |

The hard trust line is **boundary ①**: it is the only one this daemon fully owns and enforces in
its own code. Boundaries ② and ③ are the engine's; boundary ④ is a filesystem-permission gate, not
a cryptographic one.

---

## 3. Adversaries

| Adversary | Capability assumed | Covered in |
|---|---|---|
| **(a) Different unprivileged local user** | A separate UID on the same host, no root. | §4 — largely mitigated. |
| **(b) Root / privileged process on the same host** | UID 0, `ptrace`, `/proc/<pid>/mem`, raw disk read. | §5 — **not** mitigated. |
| **(c) Network attacker on the wire** | Can observe / modify packets between the node and the control plane / peers / DERP. | Engine's domain; relies on (unaudited) Noise + WireGuard. |
| **(d) Malicious / compromised control plane** | The control server the node registers with is hostile, or is taken over. | §5 — mitigated for peer keys only, and only with Tailnet Lock on. |
| **(e) Memory capture: swap / hibernation / coredump / cold-boot** | Can read process memory after the fact, from disk or RAM. | §4.7 — **best-effort mitigated** (`mlockall` + coredump suppression when `harden_process()` succeeds); cold-boot still uncovered. |

The design point: this daemon meaningfully raises the bar against **(a)**, and applies
defense-in-depth against **(e)** — zeroize and minimal exposure *narrow the window*, and a
best-effort OS-level pass (`mlockall` + coredump suppression, §4.7) closes the swap/coredump
routes outright on hosts that grant the privileges. It offers **no defense** against **(b)** or
**(d)** — a root attacker who owns the kernel reads live memory regardless — and traffic-level
defense against **(c)** is entirely inherited from the unaudited engine.

---

## 4. What IS mitigated

Each item maps to code. These are the protections the daemon actually ships today.

### 4.1 Peer-credential authorization denies cross-user writes — adversary (a)

Every LocalAPI connection has its peer process credentials (`SO_PEERCRED` on Linux,
`LOCAL_PEERCRED`/`getpeereid` on macOS) read once at accept time (`auth::peer_uid`, `src/auth.rs`),
and each write request is authorized against the live policy (`ConnAuth::resolve`, `src/server.rs`),
matching Go v1.106.0 (`ipn/ipnauth/ipnauth.go:166-225`, `ipn/ipnserver/server.go:218-219,336-401`,
`ipn/localapi/cert.go:48-52`):

- **Read verbs** (`status`, `whois`, `watch`, `ip`, `ping`, `version`, `get`, `lock status`,
  `dns status`, `netcheck`, `routecheck`, `debug derp-map`, the user-profile and
  certificate-status lookups, etc.) are permitted to any caller that can reach the socket.
- **Write verbs** (`up`, `down`, `set`, `logout`, `serve`, `shutdown`, and privacy-sensitive reads
  that Go gates on write: `switch --list`, `file list`, `dns query`, `debug netmap`,
  `debug control-knobs`) are granted only to the callers below. `netcheck --bind-address`/`--bind-port` is a write too, which is stricter than
  Go: here the daemon opens the socket, where Go's CLI opens it as the calling user.
  1. `root` (uid 0),
  2. the daemon's own non-root effective UID,
  3. the user named by the active profile's `--operator` pref (`Prefs.operator_user`, looked up
     by username only, as Go's `OperatorUserID` does, so `--operator=1000` names a user called
     `1000`, not uid 1000; re-read per request so setting/clearing `--operator` or switching
     profiles takes effect immediately even on an open connection. A stream that is already
     running, `nc` or `debug capture`, keeps the permission it started with, as in Go; a
     `down` or a profile switch ends it), or
  4. on macOS (`darwin`), members of the local `admin` group.
- **Cert-only access (`Access::ReadAndCert`):** the user named or numbered by
  `TS_PERMIT_CERT_UID` (re-read per request) may call `cert` (and read verbs) without gaining
  general write access — intended for non-root web servers (`caddy`, `nginx`, `www-data`).
- The classification is an exhaustive `match` over `Request`, so a new command **forces** an
  explicit authorization decision and refusal text at compile time (`write_gate`, `src/auth.rs`).
- The deny decision is enforced *before* mutating lifecycle state (`dispatch`, `src/server.rs`).
- **Path-taking verbs stay restricted to root and the daemon owner:** `FileCp`, `FileGet`,
  `FileGetDir` (for host paths; `/dev/null` only wipes the Taildrop inbox), and `DebugCapture`
  open caller-supplied host paths inside the daemon process. `ipn::check_path_caller`
  (`src/ipn/diag.rs`, enforced in `src/server.rs`) refuses these verbs unless `peer_uid` is root (`0`)
  or the daemon's own effective UID, so a non-root `--operator` or macOS `admin` user cannot use
  them to make a root daemon read or write arbitrary host files. The refusal is not worded as
  "access denied", so `tnet` does not suggest `--operator`, which would not help.
- **`tnet up --tun/--tun-name/--tun-mtu` follow the same rule** (`ipn::check_host_setting_caller`).
  In Go the data path is a `tailscaled --tun` launch flag that no LocalAPI caller can change; here
  it reaches the daemon as a request, so write access alone must not let a caller make a root
  daemon create a kernel interface it names.
- **Serving a path or a `unix:` socket needs root (uid 0)**, exactly as in Go
  (`authorizeServeConfigForGOOSAndUserContext`, `ipn/localapi/serve.go:80-108`;
  `connIsLocalAdmin`, `ipn/ipnserver/actor.go:238-248`). Neither the operator nor the daemon's own
  non-root user qualifies (`ipn::serve::serve_config_root_refusal`). The engine refuses both
  handler kinds today; the gate is there for the day it serves them.

A different unprivileged user who is neither an authorized operator nor a macOS `admin` therefore
cannot bring the node up/down, repoint its control plane, or read private profile/Taildrop/DNS
data even when they can reach the socket.

### 4.2 Socket and state-directory permissions — adversary (a)

The state directory and the LocalAPI socket directory have distinct roles, matching Go
`safesocket/unixsocket.go:45-91` and `safesocket/safesocket.go:146-160`:

- The **state dir** (which holds unencrypted node/machine keys) is created and `chmod`ed to `0700`
  on startup; a pre-existing group/world-accessible state dir is **tightened and logged**, not
  trusted (`ensure_state_dir_secure`, `src/lib.rs`).
- The **socket's parent dir** is prepared by `prepare_socket_dir` (`src/server.rs`). A missing
  directory is created `0755` (Go `os.MkdirAll(sockDir, 0755)`), never `0777 & ~umask`, so a
  permissive umask cannot leave a directory in which another user could replace the socket:
  - A pre-existing directory's mode is **left untouched** — so when the socket lives inside the
    `0700` state dir (`<state_dir>/tailnetd.sock`), the state dir is never loosened, and when
    `--socket` / `TAILNETD_SOCKET` points to a pre-created `0755` run dir (such as
    `/run/tailnetd`), it is never tightened back to `0700`.
  - When `serve` creates a missing socket directory for a `0666` peer-cred socket under a
    restrictive umask (`mode & 0077 == 0`), it `chmod`s the newly created directory to `0755` so
    non-root callers can traverse to the socket.
- The **socket inode** is `chmod`ed after `bind` to `0666` on platforms with kernel peer
  credentials (`linux`, `macos`, `freebsd`, `solaris`, `illumos`) and `0600` otherwise
  (`socket_permissions`, `src/server.rs`). `chmod` follows symlinks, so `chmod_socket_inode` first
  checks with `lstat` that the path is still a socket owned by the daemon's uid; a symlink swapped
  in after `bind` is refused, not followed.
- With the default socket path (`<state_dir>/tailnetd.sock`) the `0700` state directory still keeps
  every other user away from the `0666` socket, so nothing about reach changes until a deployment
  moves the socket.
- Deployments that want non-root local users (`tnet status`, `--operator`, `TS_PERMIT_CERT_UID`)
  to reach the socket should place it in a separate `0755` run directory (via `--socket` or
  `TAILNETD_SOCKET`) while keeping the state directory `0700`.
- The daemon enforces `0700` only on the state *directory*; the node **key file itself**
  (`node.key.json`, written by the engine) inherits the process umask, so the `0700` dir is the
  only at-rest gate on it. Deployments should therefore run with a restrictive umask
  (`UMask=0077`, set in the systemd unit) so the key file is not group/world-readable even if the
  directory gate is ever loosened.
- Note this `UMask` plus the systemd unit's process sandboxing (`NoNewPrivileges`, `ProtectSystem`,
  the `SystemCallFilter`) is **Linux/systemd-only**: the macOS (launchd) deployment gets none of it
  and relies on running as root behind the `0700` state directory.

### 4.3 `SecretString` reduces accidental key leakage — defense-in-depth for (e)

Pre-auth keys are carried as `secrecy::SecretString` (depends on `zeroize`; `Cargo.toml:46`),
which means **no `Debug`/`Display` rendering, no `serde` serialization, and zeroize-on-drop**:

- In the CLI, the key is resolved into a `SecretString` and exposed exactly once — at the moment
  the wire `Request` is serialized (`resolve_authkey`, `src/bin/tnet.rs:3074`; expose at
  `src/bin/tnet.rs:1250`). Neither `Cli` nor `Command` derives `Debug`, specifically to keep the key
  off any accidental `{:?}` path (note at `src/bin/tnet.rs:30`).
- In the daemon, the plaintext key from the wire is re-wrapped into a `SecretString` immediately at
  the dispatch boundary, confining it to the smallest scope (`src/server.rs:776`).
- While a login is open, the `Backend` keeps its key as a `SecretString`, in memory only
  (`OpenLogin`, `src/ipn/auto_start.rs`). A start of the node for the same control server can then send the
  key again. This is so for a key from `tnet up`, `TS_AUTH_KEY`, the system policy or the config file.
- The `Backend` drops this copy when the control server registers the node, and at a logout, a change of
  the profile or a start for another server. After a refusal the copy stays, but no later start sends it. It
  goes with the next login that replaces it.
- The daemon hands the key to the engine **still wrapped** and makes no plaintext `String` for that call. The
  only plaintext window is the single `.expose_secret()` *inside* the engine's own `new_with_secret` (engine
  ask #2, shipped in engine v0.8.0).

This does not make secrets *safe* in RAM (see §5/§6). It eliminates the **accidental-copy and
accidental-log** bug classes. It does not make the time in memory short: with a control server that is away,
the key stays until the login is done.

### 4.4 Fail-closed authorization — adversary (a)

If the peer-credential lookup fails for any reason, the caller is treated as `ReadOnly` with no UID
— an **unidentifiable caller never gets write** (`auth::peer_uid`, and `ConnAuth::resolve` and
`resolve_under_profile_hold` in `src/server.rs`). The deny path is unit-tested directly so it cannot
be silently deleted or inverted (`read_only_caller_is_denied_writes` in `src/auth.rs`,
`a_caller_without_a_uid_is_read_only` in `src/server.rs`).

### 4.5 Request line-length cap — adversary (a), DoS

A single newline-less connection cannot grow the read buffer without bound (OOM the daemon): lines
are capped at 64 KiB and a too-long line is refused and its connection closed (`MAX_LINE_BYTES`,
`src/server.rs:31`; the bounded reader `read_capped_line`, `src/server.rs:227`). A concurrent
connection flood is separately bounded by a 128-permit semaphore (`MAX_CONNECTIONS`,
`src/server.rs:36`, `src/server.rs:71`).

### 4.6 Bounded shutdown — availability

In-flight LocalAPI handlers are drained on a `JoinSet`, but only for a bounded 2 s; a wedged handler
is then aborted so it cannot keep the daemon from exiting (`DRAIN_TIMEOUT`, `src/server.rs:40`,
drain logic `src/server.rs:110`). The engine teardown is likewise bounded (5 s) so a wedged engine
can't hang the daemon (`stop_device`, `src/ipn/mod.rs:2611`).

### 4.7 Best-effort swap / coredump hardening — adversary (e)

A startup pass (`harden_process`, `src/hardening.rs:58`, called early in `main` before any key
material lands in memory) raises the cost of recovering secrets from a swap image or a coredump.
Each step is **best-effort and non-fatal** — a denial downgrades to a logged `warn` rather than
refusing to start, because losing a defense-in-depth layer is not a reason to take the node offline:

- **No swap.** `mlockall(MCL_CURRENT | MCL_FUTURE)` pins current and future pages resident so secret
  pages are never paged out to swap (`lock_all_memory` in `src/hardening.rs`). It needs
  `CAP_IPC_LOCK` or an unlimited `RLIMIT_MEMLOCK`. Without them the step is skipped, because under a
  finite limit a later allocation would abort the daemon. That leaves secrets swappable — the warning
  says so plainly. macOS always refuses the call, whatever the limit is, so nothing is locked there.
- **No coredump (Linux).** `prctl(PR_SET_DUMPABLE, 0)` clears the dumpable bit, which both suppresses
  coredumps and blocks `ptrace` attach by a **non-root** peer (`set_undumpable`, `src/hardening.rs:99`).
- **No coredump (portable).** `setrlimit(RLIMIT_CORE, 0)` caps the core size at zero as
  belt-and-suspenders, so no core file is written even if something re-enables the dumpable bit
  (`zero_core_limit`, `src/hardening.rs:121`). On macOS/BSD there is **no `prctl`**, so coredump
  suppression there is **rlimit-only** (`set_undumpable` returns `false`, `src/hardening.rs:114`).

Honest caveats, all reflected in the residual column of §7:

- The `mlockall` step is **only taken with** `CAP_IPC_LOCK` or an unlimited `RLIMIT_MEMLOCK`;
  otherwise the swap route stays open (logged, non-fatal). Root is not enough by itself: a container
  or a systemd bounding set can take the capability away, and in a user namespace it does not count.
- On macOS the swap route is **always open**: the system does not offer `mlockall`.
- macOS coredump suppression is **rlimit-only** (no dumpable-bit clear, no non-root-ptrace block).
- The whole pass can be **disabled** with `TAILNETD_NO_HARDEN=1` (debugging / noisy containers),
  in which case none of the above applies (`NO_HARDEN_VAR`, `src/hardening.rs:18`).
- This does **not** defend against adversary **(b)**: a **root** attacker can re-enable dumpable,
  `mlock` does not stop `/proc/<pid>/mem` reads, and `PR_SET_DUMPABLE=0` only blocks *non-root*
  ptrace. The root/live-memory gap remains exactly as stated in §5.1.

So the §3 row for **(e)** is now "best-effort mitigated when `harden_process()` succeeds" rather
than "not mitigated" — with the residual that a skipped or denied `mlockall`, a macOS host, an opt-out, or a
cold-boot capture all leave a window open (see §5.2).

### 4.8 Terminal-output sanitization of semi-trusted text — adversaries (d), (peer)

Several `tnet` subcommands print text that originates **off-box** — from the control plane or a
sending peer — and so is only semi-trusted (boundaries ② and ③): this node's own and its peers'
computed names (`status`, `exit-node list`), the active exit node's name, Taildrop file names, the DNS
resolvers / split-route suffixes / search domains / cert domains pushed in the netmap, the
Tailnet-Lock authority hash, the registration-failure reason, and the `whois` node name / user / tags
/ capability grants. Printed verbatim, that text could carry two kinds of payload:

- **Terminal-escape injection.** Embedded ANSI/OSC control sequences (cursor moves, color,
  clear-screen, even hyperlink/clipboard OSC) let a hostile server rewrite what the operator sees in
  their terminal, or hide output.
- **Delimiter / column / row injection.** The human-readable renderers are *structured*:
  `tnet file cp --targets` prints TAB-separated columns (`<ip>\t<name>\t<status>`) and `status` /
  `exit-node list` / `whois` / `file list` / `dns status` / `lock status` print one record per
  fixed-width or single line. A name containing a literal `\t` could forge an extra column (a spoofed
  IP or a fake `offline` status) or break the column alignment; an embedded newline could forge an
  entire fake row — or, in `status`, a fake top-level line such as `registration failed:`.

Two sanitizers in `src/bin/tnet.rs` defuse both, applied at every off-box print site:

- **`sanitize_for_terminal`** — the safe default for **single-line / columnar cells**. It neutralizes
  **every** C0/C1 control character, *including* the structural whitespace `\t`/`\n`/`\r`, to a
  visible `U+FFFD`. The affected fields (IPs, DNS names, hostnames, hashes) never legitimately contain
  those bytes, so this is lossless for real data and a control-supplied value can never introduce a
  delimiter — only the renderer itself emits `\t`/`\n`.
- **`sanitize_multiline`** — used **only** for the free-form registration `reason`, which is a
  message (not parsed into columns/rows), so it preserves `\t`/`\n`/`\r` to keep a multi-line server
  message legible while still stripping ESC/BEL and the other escapes.

This is **display hardening only** — the wire value is unchanged, and it does not address the
underlying trust gap (a compromised control plane is still §5.4/adversary (d)); it only stops that
text from corrupting the operator's terminal or spoofing a structured listing. Note this is a place
where the fork is **deliberately stricter than Go**: upstream `tailscale` prints `ComputedName` and
the DNS fields raw and *is* susceptible to escape/column injection in these listings.

### 4.9 Daemon-written paths are resolved and refuse a non-regular target — adversary (a)

Three LocalAPI verbs make the daemon — often root — **create or overwrite a file at a path the
caller names**: `file get <name> <dest>` (Taildrop fetch), `file get <dir>` (inbox drain) and
`debug capture <path>` (pcap; `debug capture -o` streams to the client, which opens the file as the
caller). All three are write-gated by §4.1, so the caller is already root or
the daemon's own UID; the hardening below is defense-in-depth on top of that, aimed at the case where
something *else* on the host has planted a link or a special file in the way.

- **The directory is resolved before anything is opened.** `file get`'s `dest` is split into
  `<parent>/<name>` and the parent is `canonicalize`d; the drain's `<dir>` is `canonicalize`d whole
  (`taildrop_dest_resolved` / `taildrop_dir_resolved`, `src/ipn/diag.rs`). A parent that is missing
  or is not a directory is refused **there**, naming it, rather than surfacing as a bare `ENOENT` /
  `ENOTDIR` out of the create. The resolved path is what the open then uses, so the stat and the
  create are provably talking about the same file and every component *above* the leaf is already
  symlink-free at open time.
- **An existing non-regular target is refused, never followed.** The final component is
  `symlink_metadata`'d — which does not traverse it — and anything that exists but is not a regular
  file (a symlink, device, FIFO, socket, or directory) fails the call. Absent is the normal case and
  is allowed; an existing regular file is overwritten.
- **The open itself is `O_NOFOLLOW`.** That closes the stat→create TOCTOU window on the leaf: a
  symlink swapped in after the check fails the open with `ELOOP` instead of being followed. The
  drain additionally creates `O_EXCL` (and, under `overwrite`, unlinks first rather than
  open-truncating), so it never writes *through* a name it did not create. The capture file is opened
  `O_NONBLOCK` and checked again once open, so a FIFO swapped in is refused as well. A new capture
  file has mode `0600`, because it holds plaintext traffic; an existing one keeps its mode.

What this does **not** claim: it is not a sandbox, and it does not restrict *which* directory a
write-authed caller may target. See §5.7.

---

## 5. What is NOT mitigated (blunt)

These are real, current gaps. They are listed because pretending otherwise would be the worst kind
of security documentation.

### 5.1 Root / `ptrace` / `/proc/<pid>/mem` reads live keys — adversary (b)

A privileged local attacker (root, or any process with `CAP_SYS_PTRACE` / debug rights over the
daemon) can read the engine's live private keys straight out of `tailnetd`'s address space. **Rust
cannot stop this** — memory safety is a property *within* the process, not a defense against an
attacker who owns the kernel or can attach a debugger. The `SecretString` zeroize in §4.3 reduces
*accidental* exposure; it is no obstacle to a deliberate privileged reader.

### 5.2 Swap / hibernation / coredumps — adversary (e), best-effort, residual gaps remain

The swap and coredump routes are now addressed **best-effort** by the §4.7 hardening pass
(`mlockall` + `prctl(PR_SET_DUMPABLE, 0)` + `setrlimit(RLIMIT_CORE, 0)`), so this is no longer an
unmitigated gap — but the mitigation is conditional, and the conditions are real:

- **`mlockall` can be skipped or denied.** Without `CAP_IPC_LOCK` (or an unlimited `RLIMIT_MEMLOCK`)
  the memory is not locked and secret pages **can** still be paged to swap or captured in a hibernation image. This
  is logged at `warn`, non-fatal — so a node running unprivileged in a stock container is
  swap-exposed unless you grant the capability.
- **macOS coredump suppression is rlimit-only.** There is no `prctl` on macOS, so the dumpable bit
  is never cleared there; coredump suppression rests solely on `RLIMIT_CORE = 0`, and there is no
  non-root-`ptrace` block from this pass.
- **The pass can be opted out.** `TAILNETD_NO_HARDEN=1` disables all of it, restoring the original
  exposure (intended for debugging / noisy sandboxes).
- **Cold-boot is still uncovered.** `mlock` keeps pages out of *swap*; it does nothing about RAM
  remanence after power-off — a cold-boot attacker reading physical memory is unaffected.
- **A root attacker is unaffected** (see §5.1): root can re-enable dumpable and read
  `/proc/<pid>/mem` directly; the pass only raises the bar against non-root capture-after-the-fact.

Bottom line: on a Linux host that grants `CAP_IPC_LOCK`, swap and coredump capture by a non-root
party are closed; on a host that denies it, on macOS, or with the opt-out set, encrypting swap and
disabling coredumps yourself remains prudent defense-in-depth.

### 5.3 The engine's crypto is UNAUDITED — adversary (c)

The data-plane and control-plane confidentiality of every asset in §1 rests on the `tailscale-rs`
engine's **hand-rolled, unaudited** WireGuard `Noise_IKpsk2` and Tailscale control Noise handshakes.
The engine refuses to run without `TS_RS_EXPERIMENT=this_is_unstable_software` precisely as an
acknowledgement of this (see [`../SECURITY.md`](../SECURITY.md)). A flaw in those handshakes is
outside this daemon's reach to mitigate.

### 5.4 Tailnet Lock is optional — adversary (d)

The engine enforces Tailnet Lock once it holds a verified copy of the lock: a peer that no trusted key
signed is not admitted, and only a valid disablement secret turns the lock off. Control is trusted to
turn it **on**. On a tailnet without the lock, or on a node that has not synced it yet, a malicious or
compromised control plane can **inject peer node-keys** into this node's netmap — i.e. add an
attacker-controlled "peer" the node will trust and route to. `tnet lock local-disable` puts a node in
the same position. The control URL is operator-chosen and validated only for scheme (`http`/`https`) before being handed to the
engine (`src/ipn/config.rs:110-114`); there is no cryptographic attestation that the control plane is the
expected one beyond the Noise handshake itself.

### 5.5 The `String`-typed LocalAPI wire field forces an un-zeroized authkey copy on the CLI side — narrow residual

The daemon no longer makes a plaintext copy of the auth key. The engine's registration boundary now
accepts a zeroizing secret type — `tailscale::Device::new_with_secret` takes an
`Option<SecretString>` (engine ask #2, shipped in engine **v0.8.0**) — so `up()` hands the key to the
engine **still wrapped**, with no daemon-side `expose_secret().to_string()` (`build_device` →
`Device::new_with_secret`, `src/ipn/mod.rs:310`). The only plaintext exposure on the engine path is
the single `.expose_secret()` *inside* the engine's own `new_with_secret`, below this daemon's layer.

The one forced un-zeroized copy that remains is **CLI-side**, not daemon-side: the LocalAPI wire
`Request::Up { authkey, .. }` field is typed `Option<String>` (because `SecretString` does not
serialize), so the CLI must expose its `SecretString` into a plain `String` at the moment it
serializes the request (`authkey.map(|k| k.expose_secret().to_owned())`, `src/bin/tnet.rs:1250`).
The daemon symmetrically re-wraps that wire `String` back into a `SecretString` the instant it
dispatches the request (`authkey.map(secrecy::SecretString::from)`, `src/server.rs:776`), confining
the daemon-side plaintext to the wire-deserialization buffer rather than `up()`. The daemon's own
auto-start env path carries **no** such bare `String`: `env_authkey()` wraps `$TS_AUTH_KEY` into a
`SecretString` at the point of read and threads it through `resume_decision` as a `SecretString`
end-to-end (`src/bin/tailnetd.rs:366`).

That CLI-side wire `String` is **not** zeroized on drop — only the `SecretString` wrappers on either
side of it are. Closing this fully requires a zeroizing type on the LocalAPI wire contract itself;
until then a narrow residual plaintext copy of the auth key exists transiently in the CLI process
(and, for the deserialization instant, in the daemon's read buffer) — which §5.1/§5.2 already say is
readable by a privileged attacker. Note this residual is now the **CLI**'s, scoped to wire
serialization; the daemon's `up()` last-inch plaintext copy described by earlier revisions of this
section no longer exists.

### 5.6 A write-authed caller can repoint the control plane — operator-trusted, authz-gated

A caller that *is* authorized to write (root or the daemon's UID) can pass `--control-url` to point
the node at an arbitrary control plane on the next `up` (`src/bin/tnet.rs:55`, applied at
`src/ipn/config.rs:118`). This is **by design** — it is how you target a self-hosted Headscale — and it is
gated behind the same write authorization as `up`/`down` (§4.1); switching the control server on an
already-running node additionally requires `--force-reauth` (`Backend::up_control_url_guard`,
`src/ipn/mod.rs`). It is listed here only to be explicit: the control plane is
**operator-trusted input**, so anyone you grant write to can move the node's root of trust. The only
validation is that the scheme is `http`/`https`; a malformed URL fails loudly rather than silently
falling back (`src/ipn/config.rs:110-117`).

Everybody who may run `tnet up` (root, the daemon's own UID, the `--operator` user and, on macOS, members of the `admin`
group) can also send the auth keys of the daemon to a server of their choice: `TS_AUTH_KEY` of `tailnetd` and the
`AuthKey` of the system policy. On a host where that matters, use a one-time key with tags, or remove the variable after
the login.

### 5.7 A write-authed caller chooses where the daemon writes — same-UID-trusted, authz-gated

`file get` writes to a path the **caller** supplies, and the daemon (commonly root) performs that
write. §4.9 hardens *how* the write happens; it deliberately does not constrain *where*. Two residual
consequences, both bounded by the §4.1 peer-credential gate:

- **A symlinked ancestor is followed, not refused.** `~/dl/out.bin` where `dl` is a symlink resolves
  through the link and the file lands at its real target. This is a deliberate choice, not an
  oversight: every caller with write access (root, the daemon's own UID, the `--operator` user and, on
  macOS, members of the `admin` group) gets the daemon's file-writing authority with it, also where its
  own permissions would not let it write. Refusing the link would take nothing from such a caller, and it
  would break the ordinary case — a home directory or a download folder reached through a symlinked mount
  point. Only the *leaf* is refused-if-symlinked
  (§4.9), because that is the component an inbound file name could collide with.
- **The target directory is otherwise unrestricted.** A write-authed caller can drop a received file
  anywhere the daemon's UID can write. That is the same authority §5.6 describes for `--control-url`:
  granting LocalAPI write is granting the daemon's file-writing authority, and the boundary that
  holds is the UID gate, not a path allowlist.

**This is Go's position too, not a fork weakness.** Upstream `tailscale file get` validates its
target with `os.Stat(dir)` + `IsDir()` (`cmd/tailscale/cli/file.go`, v1.100.0) — `os.Stat` *follows*
symlinks, and there is no `filepath.EvalSymlinks` and no ancestor check anywhere in that path. The
fork is in fact stricter: upstream does this validation **client-side, as the invoking user**, while
this fork does the write in the daemon and therefore adds the leaf `symlink_metadata` refusal,
`O_NOFOLLOW`/`O_EXCL` and the parent resolution that upstream has no need for.

The practical guidance is the same as for §5.6: **grant LocalAPI write only to principals you would
grant the daemon's own file-writing authority.** If that is ever too broad, the fix is a path policy
on the daemon side (an allowlist rooted at the configured Taildrop directory), not a symlink
refusal — a symlink refusal would cost the ordinary case and buy nothing the UID gate does not
already hold.

### 5.8 State at rest is UNENCRYPTED — a recorded decision, adversaries (b) and raw-disk access

The node key, the WireGuard key material the engine persists, `prefs.json`, and the keys of TLS certificates in
`certs` are written as
**plain files** under a `0700` state dir (§2, boundary ④). Filesystem permissions and the §4.7
process hardening are the whole of the protection: nothing on disk is sealed to a key. Anyone who
can read the raw disk — root, an offline attacker with the drive, a backup, a snapshotted VM image,
a container layer pushed to a registry — reads the node's identity and can impersonate it on the
tailnet until the key is revoked.

The node tells the control server that its state is not encrypted (`Hostinfo.StateEncrypted`), as Go does.

Nothing deletes the files in `certs`: not a logout, not the end of a profile, and not a new name of the node. Go
keeps them too. [usage.md](usage.md#certificates-for-tnet-cert-and-tnet-serve---https) says how to delete an old key.

Go `tailscaled` has two flags for exactly this, and **this fork implements neither**:

| Go flag | What Go does | Here |
|---|---|---|
| `--encrypt-state` | Seals the state file to the device's TPM (Linux and Windows only) by prefixing the state path with `tpm:`; when unset it turns itself on where the platform supports it, or where the syspolicy key `EncryptState` asks for it. | **Out of scope for now.** No state-store provider layer, no TPM/keystore integration. |
| `--hardware-attestation` | Binds the node identity to a hardware-backed key (TPM 2.0 on Linux/Windows, Secure Enclave on macOS/iOS, Keystore on Android) and marks the node hardware-attested to its backend; defaults from the syspolicy key `HardwareAttestation`. | **Out of scope for now.** No hardware key store anywhere in the daemon or the engine, so there is no attestation key to bind to. |

Both flags are nevertheless **declared** by `tailnetd` and **refused at startup** when switched on
(`explicit_tpm_flag_refusal`, `src/bin/tailnetd.rs`), and a `--syspolicy-file` that sets either key
is reported at startup rather than silently ignored (`tpm_policy_notices`). That is the security
point of declaring them at all: accepting either as a no-op would let an operator carry a Go unit
file across and believe the state is sealed, or the identity machine-bound, when neither is true.
A loud refusal keeps this section's claim and the daemon's behaviour in agreement.

Until there is a platform key store to seal to, the mitigations available to an operator are
outside this daemon: full-disk or filesystem encryption on the host, and treating the state dir as
key material when backing up or imaging.

---

### 5.9 The control server can read this node's settings, network map and health — adversary (d)

As in Go, the control server can send a request to a node that is up, and the node answers it over the
control connection (c2n). Nobody on the host is asked, and there is no setting that turns it off. These
requests read the state of the node:

- `/debug/prefs`: the settings the node runs with. Among them are the control server, the hostname, the
  advertised routes, tags and services, the exit node, the firewall settings, and the `--operator` user,
  which is an account name on the host.
- `/debug/netmap`: the network map the node uses, with its peers, and the addresses the node was seen at.
- `/debug/health`: the health messages.
- `/debug/metrics`: counters, such as packets and bytes.
- `/debug/component-logging` asks for more logging. The node refuses it, so the control server cannot
  change what is logged.

Most of this comes from the control server, or the node reports it anyway. New for it are the local
settings, such as the `--operator` user, and the health messages. The answers leave out the private keys
of the node and its Tailnet Lock key. An auth key is not part of the settings. The full list of paths is in
`docs/ENGINE_ASKS.md`, ask 43, and a test compares it with what the engine answers.

## 6. The Rust memory-safety thesis — honest version

It is tempting to claim "it's in Rust, so the secrets are safe." That claim is **false** as stated.
Here is the honest split.

**What Rust + `secrecy` actually buys:**

- **Deterministic zeroize.** `SecretString` wrappers are zeroed on drop (via `zeroize`), so secret
  bytes don't linger in freed heap for the lifetime of the process (§4.3) — unlike a GC'd language
  where the runtime decides if and when to reclaim, and copies freely during compaction.
- **No use-after-free / double-free key disclosure.** The borrow checker eliminates the bug class
  where a freed key buffer is read back through a dangling pointer, or a key is freed twice — a
  whole category of CVEs that simply cannot occur in safe Rust here.
- **Less accidental copying than a GC'd language.** Move semantics + the no-`Debug`/no-`serde`
  `SecretString` discipline mean the plaintext key isn't silently cloned into a log formatter, a
  string interner, or a heap-relocating collector. The one forced copy is named honestly in §5.5.

**What it does NOT buy:**

- **Nothing against a privileged local attacker.** Root / `ptrace` / `/proc/<pid>/mem` read live
  memory regardless of language (§5.1). Rust's guarantees end at the process boundary.
- **Nothing against swap / hibernation / coredumps** *by itself*. `zeroize` runs on *drop*; it does
  nothing for a page the kernel paged out to swap, or a coredump taken mid-run, before the drop.
  That needs OS-level help — `mlockall` + `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0`, which the daemon
  now applies best-effort at startup (§4.7). That OS pass, **not** the Rust/`secrecy` layer, is what
  closes these routes — and only when its privileges are granted (§5.2).
- **Nothing about the crypto being correct.** Memory safety is orthogonal to whether the
  (unaudited) handshake is sound (§5.3).

The right framing: Rust + `secrecy` here is **defense-in-depth and bug-class elimination**, not a
guarantee that secrets are safe in RAM. It removes the accidental and the use-after-free leaks; the
swap and coredump leaks are closed separately and best-effort by the OS-level pass (§4.7), not by
the language; and the privileged-attacker and cold-boot leaks remain unaddressed.

---

## 7. Residual risk summary

| Threat | Adversary | Mitigated? | Residual risk | Tracked where |
|---|---|---|---|---|
| Cross-user LocalAPI write (up/down, repoint control) | (a) | **Yes** — peercred + `0700` dir, fail-closed | Misconfigured (non-`0700`) parent dir created *outside* the daemon's path before startup; daemon re-tightens what it can reach | `src/auth.rs`, `src/server.rs`, `src/lib.rs` |
| Cross-user socket reach | (a) | **Yes** — `0700` dir gate | Reads (`status`) intentionally open to anyone who *does* reach the socket | `src/server.rs:132`, `src/lib.rs:60` |
| LocalAPI DoS (buffer OOM / conn flood) | (a) | **Yes** — line cap + conn semaphore | Bounded resource use only; not an availability *guarantee* | `src/server.rs:31`, `src/server.rs:36` |
| Accidental key leak (logs / `Debug` / serialize) | (e) | **Yes** — `SecretString`, no-`Debug`, expose-once | One forced un-zeroized `String` copy at the CLI's LocalAPI wire boundary (engine path stays wrapped) | §5.5; `src/bin/tnet.rs:1250` |
| Live key read by root / ptrace / `/proc/mem` | (b) | **No** | Full key disclosure to a privileged local attacker | Out of scope — OS-level threat |
| Keys in swap / hibernation / coredump | (e) | **Best-effort** — `mlockall` + `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0` when `harden_process()` succeeds | Swap still exposed if `mlockall` is skipped or denied (no `CAP_IPC_LOCK` and a finite `RLIMIT_MEMLOCK`); macOS coredump is rlimit-only; opt-out via `TAILNETD_NO_HARDEN=1`; cold-boot RAM remanence uncovered; root unaffected | §4.7, §5.2; `src/hardening.rs` |
| Broken handshake / traffic disclosure | (c) | **No** — engine is unaudited | Confidentiality unproven until audited | Engine; `SECURITY.md` |
| Rogue peer-key injection | (d) | **Only with Tailnet Lock on** | Compromised control plane can add trusted peers | Engine; §5.4, `SECURITY.md` |
| Control server reads settings, network map and health | (d) | **No** — as in Go | It learns local settings such as the `--operator` user; private keys are left out | Engine; §5.9 |
| Operator repoints control plane | (b)/operator | **N/A** — by design | A write-authed caller can move the root of trust (authz-gated) | §5.6; `src/ipn/config.rs:118` |
| Root daemon writes to a caller-named path (`file get`, `debug capture`) | (a)/operator | **Partial** — parent directory resolved + validated, leaf must be absent-or-regular, `O_NOFOLLOW`/`O_EXCL` opens | A write-authed caller still picks the directory, and a symlinked ancestor is followed (its own namespace) — Go's residual too; bounded by the peercred write gate | §4.9, §5.7; `src/ipn/diag.rs` `taildrop_dest_resolved`/`taildrop_dir_resolved` |
| Keys on disk readable from the raw disk / a backup / an image | (b) | **No** — `0700` dir only, no at-rest encryption | Go's `--encrypt-state` (TPM) and `--hardware-attestation` are declared and refused, not implemented; host-level disk encryption is the operator's to supply | §5.8; `src/bin/tailnetd.rs` `explicit_tpm_flag_refusal` |
| Auth-key in argv / shell history | (a)/(b) | **Partial** — `--authkey-file` / `$TS_AUTH_KEY` offered | `--authkey` flag still exposes the key in argv if used | `src/bin/tnet.rs:37-42` |
| Terminal escape / column-row injection via off-box text | (d)/peer | **Yes** — all control/peer-supplied text sanitized at every print site (columnar cells strip `\t`/`\n`/`\r` too) | Display hardening only; the underlying control-plane trust gap is unchanged (§5.4); does not cover output piped through a *different* tool that re-interprets `U+FFFD` | §4.8; `src/bin/tnet.rs` `sanitize_for_terminal`/`sanitize_multiline` |

---

*This project is **experimental and unaudited** — see [`../SECURITY.md`](../SECURITY.md); do not
rely on it where a key compromise or traffic disclosure would matter.*

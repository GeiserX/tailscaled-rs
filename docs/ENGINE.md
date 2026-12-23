# The engine: pinning, bumping, and capability-version discipline

`tailscaled-rs` is the **daemon**; the cryptography and data plane live in a separate
**engine**, [`tailscale-rs`](https://github.com/GeiserX/tailscale-rs) (imported as the crate
`tailscale`). The daemon links the engine at a **single pinned revision** so every build —
CI, a fresh clone, a release — produces the exact same engine.

This document covers three related maintainer responsibilities:

1. **[Bumping the engine rev + `Cargo.lock`](#1-bumping-the-engine-rev)** — the deliberate process for
   moving the daemon to a newer engine commit.
2. **[Capability-version tracking discipline](#2-capability-version-tracking-discipline)** — why the
   advertised control-protocol `CapabilityVersion` matters, and how to treat it at bump time.
3. **[The engine on crates.io](#3-the-engine-on-cratesio)** — why a version-less `rev` pin blocks
   publishing the daemon, and what it takes to trade it for a registry version.

> The engine carries **unaudited cryptography** and offers **no stability guarantees**. Treat
> every engine bump as a tested change, never a blind `cargo update`.

---

## 1. Bumping the engine rev

### Where the pin lives

The pin is the same `rev` on six lines in [`Cargo.toml`](../Cargo.toml): the facade, the four
engine crates the daemon names directly, and one that only the tests use. The facade line is:

```toml
tailscale = { package = "geiserx_tailscale", git = "https://github.com/GeiserX/tailscale-rs", rev = "b9f843c41f80a5d893362471fdab0211fda4f96b" }
```

and `ts_control`, `ts_capabilityversion`, `ts_tka` and `ts_netcheck` follow it with the same `rev`, as does
`ts_control_noise` under `[dev-dependencies]`. Three things to note:

- The crate is imported as `tailscale` but its published package name is `geiserx_tailscale` (each
  engine crate is published as `geiserx_<name>`). That package name is what `cargo update -p …` and
  `Cargo.lock` key on — **not** `tailscale`.
- `rev` is a **full commit SHA**, not a branch or tag. A branch would let the engine drift between
  builds; a SHA freezes it.
- [`Cargo.lock`](../Cargo.lock) **is committed** (this is a daemon/binary crate, not a library).
  The lockfile records the same `rev` as a `git+https://…?rev=<sha>#<sha>` source, so CI and every
  clone resolve the identical engine tree. Reproducibility comes from the lockfile, not just the
  manifest.

### What "current" is, right now

| Field                              | Value                                                                 |
| ---------------------------------- | --------------------------------------------------------------------- |
| Pinned engine `rev`                | `b9f843c41f80a5d893362471fdab0211fda4f96b`                            |
| Engine version at that rev         | `0.68.0` in its manifests; an unreleased commit after tag `v0.68.0`   |
| Engine `CapabilityVersion::CURRENT`| `152` (see [§2](#2-capability-version-tracking-discipline))           |

### Step-by-step

Do these in order. Do not commit until the gate suite passes.

1. **Pick the new upstream rev.** Choose a specific commit SHA from
   [`GeiserX/tailscale-rs`](https://github.com/GeiserX/tailscale-rs) — typically a release tag's
   commit or a reviewed `main` commit. Read what changed since the current pin; pay attention to
   anything touching `ts_control`, `ts_capabilityversion`, the Noise/control handshake, or
   `ts_runtime`'s config boundary.

2. **Update `rev=` in `Cargo.toml`.** Replace the SHA on all six engine lines (`tailscale`,
   `ts_control`, `ts_capabilityversion`, `ts_tka`, `ts_netcheck`, and `ts_control_noise` under
   `[dev-dependencies]`) with the new one. They must always match. Change nothing else on those
   lines.

3. **Update the lockfile:**

   ```bash
   cargo update -p geiserx_tailscale
   ```

   This re-resolves the engine crates (and any of their transitive deps that moved) to match the new
   `rev`, and rewrites `Cargo.lock`. Confirm the new SHA now appears in the lockfile's
   `source = "git+…?rev=<sha>#<sha>"` lines and the old one appears nowhere.

4. **Run the full gate suite.** The engine requires an explicit acknowledgement that it is
   experimental, so export it first:

   ```bash
   export TS_RS_EXPERIMENT=this_is_unstable_software

   cargo fmt --all --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   cargo build --release --bins
   ```

   These are exactly the four gates CI enforces (see [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)),
   which also sets `TS_RS_EXPERIMENT`. Running them locally first means a format/lint slip never
   burns a CI cycle.

5. **Run the smoke test: the Headscale e2e.** Unit tests do not exercise a real control plane, and
   an engine bump can change wire behavior (see [§2](#2-capability-version-tracking-discipline)).
   The smoke test is [`tests/headscale_e2e.rs`](../tests/headscale_e2e.rs): it joins a self-hosted
   Headscale, polls until the node is `Running` with a tailnet address and a netmap, and takes it
   down again. It needs no Tailscale account and no `tskey-auth-` key.

   CI runs it on every pull request, in the `headscale e2e` job of
   [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), which starts the pinned Headscale,
   mints a pre-auth key inside the job and fails the build if the test fails or skips. A bump
   whose pull request has that job green has passed the smoke test. To run it before you push, use
   the loop in [`test-support/headscale/README.md`](../test-support/headscale/README.md):

   ```bash
   export TS_RS_EXPERIMENT=this_is_unstable_software
   docker compose -f test-support/headscale/docker-compose.yml up -d --wait
   # mint a user, a reusable pre-auth key and an API key as the README shows, then:
   export TAILNETD_HS_URL=http://localhost:8080 TAILNETD_HS_AUTHKEY=<hskey-auth-…>
   export TAILNETD_HS_APIKEY=<hskey-api-…>
   cargo test --test headscale_e2e -- --ignored --nocapture
   docker compose -f test-support/headscale/docker-compose.yml down -v
   ```

   If the node stalls before `Running` or the control handshake errors after a bump, treat it as a
   capability-version / control-protocol regression and investigate before committing (again, see
   [§2](#2-capability-version-tracking-discipline)). Headscale lags the real control plane, so a
   run against production Tailscale with a real `tskey-auth-` key is still worth doing when you
   have one; it is optional, not a gate ([Tier C](development.md#tier-c--live-e2e-against-real-tailscale-optional)).

6. **Update this document.** Put the new SHA in the `Cargo.toml` example and the current-pin table
   above, and the short SHA and engine version in [§2](#2-capability-version-tracking-discipline).
   If `CURRENT` moved, also update each §2 value that states the effective capver, and the capver
   in the table. Update the highest defined constant in §2 too; leave the descriptions of individual
   upstream versions alone unless their facts change.
   Keep the version note in `Cargo.toml`, the capver line in [`development.md`](development.md)
   and the current-pin header of [`ENGINE_ASKS.md`](ENGINE_ASKS.md) in step.

7. **Only now, commit.** Commit `Cargo.toml`, `Cargo.lock` and this document **together** in one
   change — the manifest, lockfile and docs must never disagree about the engine rev. Note the
   engine version and the capver in the commit message if either moved.

### Checklist

A maintainer can follow this on every bump:

- [ ] New upstream `rev` chosen (a specific commit SHA), and its changelog/diff since the current pin reviewed.
- [ ] `rev=` updated on all six engine lines in `Cargo.toml`.
- [ ] `cargo update -p geiserx_tailscale` run; new SHA confirmed in `Cargo.lock`, old SHA gone.
- [ ] `export TS_RS_EXPERIMENT=this_is_unstable_software`.
- [ ] `cargo fmt --all --check` clean.
- [ ] `cargo clippy --all-targets -- -D warnings` clean.
- [ ] `cargo test --all-targets` green.
- [ ] `cargo build --release --bins` succeeds.
- [ ] Smoke test: the `headscale e2e` CI job is green on the pull request (or `cargo test --test headscale_e2e -- --ignored` passed locally against the test-support Headscale). A real-key run against production Tailscale is optional.
- [ ] Engine `CapabilityVersion::CURRENT` re-checked; any move understood (see [§2](#2-capability-version-tracking-discipline)).
- [ ] `docs/ENGINE.md` (example, current-pin table, §2), the `Cargo.toml` version note, `docs/development.md` and the `docs/ENGINE_ASKS.md` header show the new rev and engine version, each effective capver value matches the new `CURRENT`, and §2 names the highest defined constant.
- [ ] `Cargo.toml` + `Cargo.lock` + docs committed **together**.

### Local iteration (co-developing the engine)

When you are editing the engine and the daemon at the same time, you do **not** keep bumping the
`rev`. Point Cargo at a local checkout with a **gitignored** `.cargo/config.toml` source override —
this is documented in [**"Developing against a local engine"**](development.md#developing-against-a-local-engine). In short:

```toml
# .cargo/config.toml  (gitignored — never committed)
paths = ["/path/to/your/tailscale-rs"]
```

Cargo transparently substitutes the local source when its version matches the pinned one, so you
can edit the engine and rebuild the daemon with no manifest change. `.cargo/config.toml` is listed
in [`.gitignore`](../.gitignore), so this override can never leak into a commit. The deliberate
`rev` bump above is the *opposite* workflow: it is how you promote a finished engine change into a
reproducible, committed pin.

---

## 2. Capability-version tracking discipline

### What a capability version is

The Tailscale control protocol is a **moving target**: it is defined by the upstream Go
`tailcfg` source (`tailcfg/tailcfg.go`), where each behavioral change to the client⇄control
contract bumps a single, monotonically increasing integer — the `CapabilityVersion`. It is, in
effect, the client's protocol version number: not the `x.y.z` release version, but "which set of
control-plane semantics this node understands."

The engine mirrors that constant in
[`ts_capabilityversion/src/lib.rs`](https://github.com/GeiserX/tailscale-rs/blob/main/ts_capabilityversion/src/lib.rs).
Its own doc comment states the rule plainly:

> *"This must be kept in-sync with the CapabilityVersion constants in the Golang codebase
> (`tailcfg/tailcfg.go`)."*

When the engine registers and polls the map, it advertises this number to the control plane, which
in turn decides which response semantics to use.

### The current value

As of the pinned engine rev (`b9f843c4`, after engine `0.68.0`), the engine advertises:

```rust
/// The capability version this node declares to control.
pub const CURRENT: Self = Self::V152;
```

So the daemon's effective capability version is **152**, dated `2026-11-17` in the engine's table
(*"Client supports hybrid post-quantum handshakes"*). It is also the version Tailscale `v1.106.0`
declares.

Until v0.68.0 the engine held `CURRENT` at **125**, because it did not implement seamless key renewal
(126) and the versions after it. It now does, and the doc comment on `CURRENT` lists what is still
missing: apps behind connectors in magicip mode (150) cannot be reached, and rejected connections are
not collected (146). Go builds without those features answer control the same way. Defining a constant
is not the same as claiming it: the engine only asserts the capabilities it has actually implemented.
The exact upstream Go `CurrentCapabilityVersion` is not vendored into this repo, so compare against the
[upstream `tailcfg` source](https://github.com/tailscale/tailscale/blob/main/tailcfg/tailcfg.go)
directly when you need the live upstream number.

### The version flow

```mermaid
flowchart LR
    GO["Upstream Go <code>tailcfg.go</code><br/>CurrentCapabilityVersion<br/><i>(the moving target)</i>"]
      -->|"hand-ported,<br/>kept in sync"| ENG_SRC["Engine <code>ts_capabilityversion</code><br/>CapabilityVersion::CURRENT = V152"]
    ENG_SRC -->|"compiled into"| REV["Pinned engine rev<br/><code>b9f843c4</code> (after v0.68.0)"]
    REV -->|"linked via Cargo.toml + Cargo.lock"| DAEMON["tailscaled-rs daemon<br/><i>inherits capver 152</i>"]
    DAEMON -->|"advertises 152 in<br/>register / map poll"| CTRL["Control server<br/><i>selects response semantics</i>"]
```

The arrow that matters: the daemon **inherits** whatever capver the pinned engine advertises. The
daemon contains no capver of its own — it does not set, override, or re-declare it. Bumping the
engine `rev` is therefore the *only* way the daemon's capver changes.

### The discipline

Because the value is inherited, capver discipline is concentrated almost entirely at
**engine-bump time** (the process in [§1](#1-bumping-the-engine-rev)):

- **Pin deliberately.** The daemon advertises exactly the engine's `CURRENT`. Know what that number
  is for the rev you pin.
- **Check whether it moved on every bump.** When you change the `rev`, diff
  `ts_capabilityversion/src/lib.rs` between the old and new pin. If `CURRENT` changed, read the
  doc-comment(s) for the new version(s) to understand what control-plane behavior the bump opts into.
- **Treat each bump as a tested change.** A capver move can change wire semantics with the control
  plane, which is exactly why the smoke test in [§1](#1-bumping-the-engine-rev) (join → status →
  down, against Headscale) is part of the gate. Compile-time success does not prove control-plane negotiation still
  works.
- **Don't chase upstream blindly.** A higher number is not automatically better. Advertise a capver
  only when the engine actually implements its semantics.

### The risk

The capver is a **promise** to the control plane: "I understand the semantics of every version up
to and including this one." Over-claiming — advertising a capver whose behavior the client does not
fully implement — invites **silent control-plane mis-negotiation**: the control server tailors its
`MapResponse` (packet filters, DNS config, peer-change patches, and similar) to a contract the
client does not actually honor, and the failure mode is quiet wrong behavior rather than a clean
error. This is why the engine held `CURRENT` at **125** until it implemented the versions up to
**152**: it refuses to claim more than it implements.

Crucially, this correctness boundary is **fundamentally an engine concern that the daemon
consumes**. The daemon's job is not to manage capver — it is to (a) inherit it from a deliberately
chosen engine rev, and (b) re-verify, at each bump, that the inherited value and its behavior are
intentional and tested. That is the whole of the daemon-side discipline: **track it at
engine-bump time.**

---

## 3. The engine on crates.io

### Why this matters

`cargo publish` refuses a dependency that specifies **no version requirement** — not a `git`
dependency as such. The daemon's six engine deps are `git` + `rev` with no version (see
[`Cargo.toml`](../Cargo.toml)), which is exactly that case, so **`tailscaled-rs` cannot be
published as the manifest stands.** The remedy is a version requirement on those deps, and that
is not necessarily a source swap: Cargo accepts a `version` *alongside* `git` + `rev` (see
[below](#trading-the-rev-for-a-version)). Either route needs the engine on crates.io first — every
`geiserx_*` crate the daemon's graph actually resolves, transitive and feature-gated ones
included.

### Where the engine stands

The engine workspace publishes under the **`geiserx_*`** namespace: the facade
`geiserx_tailscale` plus a `geiserx_ts_*` crate for each published workspace member. The importable
lib names are unchanged, which is why `use tailscale::…` and the `package = "geiserx_…"` renames in
`Cargo.toml` coexist.

Every `geiserx_*` crate in the daemon's resolved graph is published — including the ones only an
optional feature (`tun`, `ssh`, `acme`, `identity-federation`) pulls in. The engine's other
workspace members are either published but unused here (its FFI / Python / netmon crates) or marked
`publish = false` upstream (dev and test tooling). The daemon links none of them, so neither group
gates anything.

Do not take that on trust — it is a property of whatever the pin currently resolves to, and every
bump re-opens it. Check it against the lockfile:

```bash
scripts/check-engine-on-crates-io.sh
```

The script reads `Cargo.lock` (so it sees the full resolved graph, not just the engine deps named
in `Cargo.toml`), asks the crates.io sparse index whether each engine crate is published and
unyanked at exactly the locked version, and exits non-zero if any is not.

### The trap: a rev's version number is not its release

Engine releases are cut by release-please, which bumps every workspace `version` in a **release
commit**. So at any commit *between* releases, the version in the engine's manifests is the one
that was **already published from an earlier commit**. Reading `0.43.0` out of the pinned tree and
depending on `version = "0.43.0"` therefore does not get you the pinned tree — it gets you
whatever was released as `0.43.0`, potentially a month and several fixes earlier.

The reliable direction is the other way round: a crate published from a git checkout records the
commit it was cut from, in `.cargo_vcs_info.json`. Cargo writes that file only when it packages
from inside a repository, so confirm it is present rather than assuming every release has one.

```bash
curl -sL https://crates.io/api/v1/crates/geiserx_tailscale/<version>/download | tar -xz -C /tmp
cat /tmp/geiserx_tailscale-<version>/.cargo_vcs_info.json
```

Match that `sha1` against the pinned `rev` to know whether a given release really is the tree the
daemon is built and tested against. Read the flag next to it too: a `"dirty": true` means the
tarball was cut from a modified working tree at that commit, so the sha1 is a starting point for
the comparison rather than proof the contents are identical.

Only one version can possibly match, so that comparison is a script rather than a hunt:

```bash
scripts/check-engine-rev-released.sh
```

It reads the pinned `rev` from `Cargo.toml` and the version that pin resolves to from `Cargo.lock`,
then fetches exactly that release and compares its stamped `sha1`. Checking the single version is
complete, not a shortcut: a release carries whatever version the manifests held at the commit it
was cut from, so a release cut from the pinned commit necessarily carries the pinned tree’s own
version. If that one was cut elsewhere, no other release matches the pin either. Like the
publication check, the answer decays on every engine bump, which is why it is a command and not a
sentence here.

### Trading the `rev` for a version

Because of the above, replacing `git` + `rev` with `version = "…"` is **an engine-version change,
not a source swap**, even when the numbers look adjacent. Run it through the full bump discipline
in [§1](#1-bumping-the-engine-rev) — including the smoke test and the capver re-check in
[§2](#2-capability-version-tracking-discipline) — and pick the release whose `.cargo_vcs_info.json`
sha1 you have actually reviewed.

Cargo also allows a `version` *alongside* `git` + `rev`, and says so when it refuses to package:

```
all dependencies must have a version requirement specified when packaging.
dependency `geiserx_tailscale` does not specify a version
Note: The packaged dependency will use the version from crates.io,
the `git` specification will be removed from the dependency declaration.
```

That unblocks `cargo publish` without changing what this repo builds, because the `git` source
still wins locally and in CI. It is a real option, but it is not free: everyone who consumes the
*published* daemon then builds against the crates.io release while our own gate ran against the
pinned commit. Only take it when `scripts/check-engine-rev-released.sh` reports `MATCH`, which
means both halves of that release's `.cargo_vcs_info.json`: the sha1 equals the pin *and* `dirty`
is false. A matching sha1 on its own is not enough — a release packaged from a modified working
tree records the pinned commit without carrying the pinned contents, and the script calls that
`INCONCLUSIVE`, not `MATCH`. Every other outcome — `MISMATCH`, `INCONCLUSIVE`, or a version that
was never published at all — leaves the shortcut unavailable and the pin is what blocks publishing
the daemon. On `MATCH`, take it and keep the pin and the version in lockstep from then on.

### Everything else about publishing is ready

The rest of the crate is publishable today: `cargo package` succeeds with a `version` added, so the
engine pin is the *only* thing `cargo publish` objects to. `Cargo.toml` carries the registry
metadata (`readme`, `keywords`, `categories`) and an `exclude` list that keeps repository machinery
— CI config, release tooling, the local issue tracker under `.beads/` — out of the tarball. When
the pin question above is resolved, publishing should need no other manifest work.

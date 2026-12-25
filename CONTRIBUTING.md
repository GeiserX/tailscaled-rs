# Contributing

Thanks for your interest! `tailscaled-rs` is an independent, experimental project and contributions
are welcome.

## Ground rules

- **License:** by contributing, you agree your work is licensed under [BSD-3-Clause](LICENSE).
- **Conventional commits:** `feat:`, `fix:`, `docs:`, `chore:`, etc.
- **Keep the trademark hygiene intact:** don't use the Tailscale or WireGuard logos, and don't
  imply official affiliation. Nominative "compatible with the Tailscale protocol" phrasing is fine.

## Local setup

```bash
cargo build
export TS_RS_EXPERIMENT=this_is_unstable_software   # required by the engine
cargo test
```

To co-develop against a local `tailscale-rs` checkout, add a **gitignored** `.cargo/config.toml`:

```toml
paths = ["/path/to/your/tailscale-rs"]
```

## Before opening a PR

The CI gates are, in order:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release --bins
```

Run them locally first — a failing format or clippy step gates the whole pipeline. Keep changes
surgical and add focused tests for new logic where practical.

## Golden files

The files in `tests/golden/` hold the names that users, scripts and other versions depend on: the keys of
`prefs.json`, the messages on the LocalAPI socket, the command lines of both programs and the environment
variables. A test fails when the code no longer matches them. If you mean the change:

```bash
UPDATE_GOLDEN=1 cargo test --no-fail-fast golden
git diff tests/golden
cargo test golden
```

The first command fails for each file that it updates. The last one must pass.

Read the diff before you commit it. Each `-` line is something that stops working for somebody who uses it
today, so say in the pull request why that is right, or keep the old name working.

## Scope

See [`docs/DESIGN.md`](docs/DESIGN.md) for the architecture and the phased plan. The daemon layer
(state machine, LocalAPI, CLI, OS integration) lives here; the cryptographic/networking engine
lives in [`tailscale-rs`](https://github.com/GeiserX/tailscale-rs) — engine-level changes belong
there.

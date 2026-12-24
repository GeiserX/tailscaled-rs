# Upgrading

What to do before or after an upgrade, newest version first. Every change is in
[CHANGELOG.md](CHANGELOG.md).

## 0.73.0

### Linux nodes in TUN mode manage the firewall

The node now writes the firewall rules that Go's `tailscaled` writes, in chains whose names start with
`ts-`. Before, it never touched the firewall. Nodes in netstack mode and nodes on other systems do not
change.

- Install `iptables` or `nft` on the host. Without them the node still starts, and `tnet status` shows
  a health message.
- If you wrote your own rules for a subnet router or an exit node, remove them, or keep them and run
  `tnet set --netfilter-mode=off`. With `--netfilter-mode=nodivert` the node keeps its chains up to
  date and you call them from your own rules.
- A subnet router now replaces the source address of forwarded traffic with its own. If your routers
  already have a route back to the tailnet and you want to see the real source, run
  `tnet set --snat-subnet-routes=false`.
- If you use a systemd unit of your own, copy the capabilities and the `ExecStartPre` lines from
  `packaging/systemd/tailnetd-tun.service`.
- Do not run this daemon and Go's `tailscaled` on one host at the same time. Both use the same chains.

### Memory is locked only when it is safe

The daemon locks its memory at start, so that keys never reach swap. It now does that only with
`CAP_IPC_LOCK` or an unlimited `RLIMIT_MEMLOCK`. With a finite limit the lock could succeed at start,
and a later allocation above the limit then aborted the daemon.

A host with a finite limit where the lock worked before now runs with unlocked memory. The log has a
warning at start, and keys can reach swap. To lock the memory again, do one of these:

- In a systemd unit, set `LimitMEMLOCK=infinity`.
- In a container, set the `memlock` limit to unlimited, or add the `IPC_LOCK` capability. In a rootless
  container the capability has no effect, so the limit must be unlimited.

### `tnet lock init` needs the trusted keys

`tnet lock init` trusted the key of the node it ran on. It now needs every key to trust as an argument,
the key of this node included, as `tailscale lock init` does. `tnet lock` prints the key of this node.
Change every script that runs `tnet lock init` without keys.

### `tnet netcheck` prints Go's report

- The JSON of `tnet netcheck` has the fields of Go's report. `PreferredDERP` and `RegionLatency` stay,
  and the others are new.
- The text output is Go's too. A script that reads the old text must change. Read the JSON instead.
- `--bind-address` and `--bind-port` need write access to the daemon.

### LocalAPI

Upgrade `tailnetd` and `tnet` together. If a program of your own talks to the socket, check these:

- `Netcheck` answers with Go's report. `PreferredDERP` replaces `preferred_derp`, and `RegionLatency`
  replaces `region_latencies`.
- `Ping` answers with a report of the answer, or with the reason why there was none. The old probe
  names are gone.
- `LockInit` takes `trusted_keys` and `disablement_values` in place of `secret_hex`. `support_disablement`
  is optional.
- The status of Tailnet Lock comes from the copy that the node holds. After `tnet lock local-disable`
  it says that the lock is off, although control still announces it.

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

- The status of Tailnet Lock comes from the copy that the node holds. After `tnet lock local-disable`
  it says that the lock is off, although control still announces it.
- A client must accept fields that it does not know, in the status, the netcheck report and the
  notifications.

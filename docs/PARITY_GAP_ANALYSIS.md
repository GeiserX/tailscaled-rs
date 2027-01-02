# What this daemon does not do that Go's `tailscaled` does

This page lists the differences between this project (`tailnetd` and `tnet`) and Go's `tailscaled` and
`tailscale`.

| Compared | Version |
| --- | --- |
| Go | v1.106.8, commit `0b1472be1ee128b85c6214f3076941d7ac5f877e` |
| This daemon | 0.83.0 |
| The engine | v0.76.2, see [the current pin](ENGINE.md#what-current-is-right-now) |
| Date | 2027-01-01 |

Three other pages hold the details:

- [`usage.md`](usage.md) says how each feature behaves and how it differs from Go's.
- [`ENGINE_ASKS.md`](ENGINE_ASKS.md) lists what the daemon needs from the engine. An "ask" below is a
  section there.
- [`CONFIGURE_SCOPE.md`](CONFIGURE_SCOPE.md) and [`FILE_CP_PARITY.md`](FILE_CP_PARITY.md) compare
  `configure` and `file cp` in detail.

A missing feature is marked with what it waits for:

- **daemon**: the engine has what is needed, and the work is in this repository.
- **engine**: the engine has to change first.
- **both**: work is needed on both sides.

Go paths are at the version above. A flag that would change nothing here is normally refused, with the reason.
The flags that are only stored are [listed below](#commands-and-flags).

## The gaps that matter most

| Gap | What happens today | Go | Waits for |
| --- | --- | --- | --- |
| Exit node for others | A node can advertise itself as an exit node, but it forwards no traffic. It also answers no DNS questions of its clients. | `ipn/ipnlocal/peerapi.go:419` | both |
| `scp`, `sftp` and forwarding over Tailscale SSH | The SSH server runs shells and commands. It has no `sftp` subsystem, which a current `scp` needs too, and no port, socket or agent forwarding. | `ssh/tailssh/tailssh.go:647-660`, `ssh/tailssh/process_unix.go:160` | engine |
| Most targets of `tnet serve` | A node serves an HTTPS proxy at `/`, a fixed redirect and a plain TCP forward. The rest is refused, see [Serve and Funnel](#serve-and-funnel). | `ipn/serve.go` | both |
| Windows | There is no Windows build. | `cmd/tailscaled/tailscaled_windows.go` | both (ask #18) |
| IPv6 in userspace mode | The node has no IPv6 address of its own in this mode. In TUN mode it has one. | | daemon |
| State outside a folder | The state is always in `--statedir`. There is no `--state`, so no `mem:`, `kube:` or `arn:` store. A Go command line with `--state` ends with an error. | `cmd/tailscaled/tailscaled.go:218`, `ipn/store/stores.go:35` | daemon |
| Moving from Go | The daemon does not read Go's `tailscaled.state`, so the node joins as a new machine. | | daemon |
| `tnet metrics` | It prints the engine's own counters. Of the 15 `tailscaled_*` metrics that Go documents for users, only `tailscaled_outbound_dropped_packets_total` is there. Go lets every local user read them; here the command needs write access. | `ipn/localapi/localapi.go:134` | both |
| Taildrive | Absent, with `tailscale drive` and its parts of the LocalAPI. | `cmd/tailscaled/tailscaled_drive.go:19` | both |
| App connector | `--advertise-connector` is refused. The engine has one, but the daemon does not use it yet. | `appc/appconnector.go` | daemon |
| Peer relay server | `--relay-server-port=<port>` and `--relay-server-static-endpoints` are refused. The engine has one, but the daemon does not use it yet. | `feature/relayserver/relayserver.go` | daemon (ask #34) |
| Management web page | `tnet web` shows the state and a login link, and changes nothing. The page that Go serves on the node's Tailscale address is absent. | `ipn/ipnlocal/web_client.go:59` | daemon (ask #29) |

## Commands and flags

`drive` is the only everyday command of `tailscale` that `tnet` does not have. `systray` and the Synology command
`configure-host` are out of scope (see below).

| Command | Missing or different | Go (`cmd/tailscale/cli/`) | Waits for |
| --- | --- | --- | --- |
| `up`, `login`, `set` | `--unattended`, which exists only on Windows | `up.go:135` | Windows |
| `up`, `set` | no warning when the host does not forward the routes it advertises. `tnet status` shows such a warning. | `up.go:1299` | daemon |
| `up`, `set` | no `mac-app-connector` risk, as the app connector itself is refused | `risks.go:18` | app connector |
| `set` | `--sync=false` is refused | `up.go:975` | engine (ask #34) |
| `switch --list` | the columns for the tailnet and the account are empty | `switch.go` | daemon (ask #42) |
| `ping` | `--size` is refused | `ping.go` | engine (ask #38) |
| `file cp` | does not ask the system's DNS for a target that is no peer | `file.go` | daemon |
| `debug` | has 19 of Go's verbs. Absent are mainly those that look into or disturb a running daemon, such as `component-logs`, `daemon-goroutines`, `daemon-logs`, `derp`, `localapi`, `peer-endpoint-changes`, `rotate-disco-key` and `ts2021`. | `debug.go` | daemon |
| `--json-docs` | absent; a hidden flag | `cli.go:273` | daemon |

These flags are stored and shown by `tnet get`, but change nothing yet: `--report-posture` and `--webclient`.

`tailnetd` has Go's flags except `--state` and `--syslog`. `--bird-socket`, `--encrypt-state` and
`--hardware-attestation` are known and refused; [`THREAT_MODEL.md`](THREAT_MODEL.md) says what that means for
the keys on disk.

## Serve and Funnel

What `tnet serve` can serve, on the node's own name and for a service (`--service`):

| Target | On the node | For a service |
| --- | --- | --- |
| a plain TCP forward | yes | yes |
| an HTTPS proxy at `/` | yes | yes |
| a proxy at another path (`--set-path`) | no | yes |
| a proxy to an `https://` address, or to an address with a path | no | yes |
| plain HTTP (`--http`) | no | yes |
| a text | no | yes |
| TCP with TLS ended by the node (`--tls-terminated-tcp`) | no | yes |
| a fixed redirect | yes | only from a file, see below |
| a redirect with `${HOST}` or `${REQUEST_URI}` | no | only from a file, see below |
| files and folders, or a `unix:` socket | no | no |
| `--proxy-protocol` (`ipn/serve.go:165`), `--accept-app-caps` (`ipn/serve.go:177`), `--tun` | no | no |

Go serves all of them. Here the rest is refused when you run the command.

A redirect for a service comes from a file for `tnet serve set-config`, in the older format with `Services`. The newer
format with `endpoints` has no redirects, in Go neither.

Funnel publishes only a port with one HTTPS proxy at `/`. `tnet funnel` and `tnet funnel status` say why another port
is not public.

## Network

| Missing or different | Go | Waits for |
| --- | --- | --- |
| The proxies and `tnet nc` connect only through the tailnet: to Tailscale addresses, to accepted routes, and to public addresses with an exit node. This is a choice. | | |
| `UDP ASSOCIATE` in the SOCKS5 proxy | `net/socks5/socks5.go:217` | daemon |
| `StaticEndpoints` in the config file is read and not used; the daemon warns | `ipn/conf.go:56` | engine |
| The daemon looks for a changed network every 5 seconds, where Go is told by the system | `net/netmon/netmon.go` | daemon |
| The firewall rules and addresses of a crashed node on Linux stay until the next start in TUN mode, also after `--cleanup` | `cmd/tailscaled/tailscaled.go:565` | engine |
| Peers can use the peerAPI for Taildrop, Funnel and DNS. Wake-on-LAN, `doctor` and the debug pages are absent | `ipn/ipnlocal/peerapi.go:426-444`, `feature/wakeonlan/wakeonlan.go:32` | engine |
| Control can ask the node for less: not for its settings, its health, the device posture, an update, Wake-on-LAN, the SSH user names, the log of Tailnet Lock or another netfilter mode | `feature/posture/posture.go:31`, `ipn/ipnlocal/c2n.go` | both (ask #43) |

## LocalAPI

The daemon speaks its own protocol, one JSON object on each line, where Go's is HTTP. A program written for
Go's LocalAPI does not work with it.

Of the 93 paths that Go registers, 43 have no counterpart:

- **Useful to users or to other programs**: `peer-by-id`, `reset-auth`, `set-expiry-sooner`,
  `set-use-exit-node-enabled`, `query-feature` (it lets `serve` print the link that turns HTTPS or Funnel on),
  `usermetrics`, `appc-route-info`, `check-so-mark-in-use`, `tka/verify-deeplink`, `tka/wrap-preauth-key`,
  `update/check`, `update/install`, `update/progress`, `debug-rejects` and `pins`.
- **For containers and tuning**: `check-udp-gro-forwarding`, `set-udp-gro-forwarding`, `disconnect-control`,
  `upload-client-metrics`.
- **Taildrive**: `drive/fileserver-address`, `drive/shares`.
- **Debugging**: `component-debug-logging`, `debug-bus-events`, `debug-bus-graph`, `debug-bus-queues`,
  `debug-derp-region`, `debug-dial-types`, `debug-log`, `debug-packet-filter-matches`,
  `debug-packet-filter-rules`, `debug-peer-endpoint-changes`, `debug-peer-relay-sessions`,
  `debug-rotate-disco-key`, `dev-set-state-store`.
- **For the graphical and mobile clients, and for the Go runtime (out of scope)**: `alpha-set-device-attrs`,
  `conn25/state`, `goroutines`, `handle-push-message`, `logtap`, `pprof`, `prefs/service-clients`,
  `set-gui-visible`, `set-push-device-token`.

`tnet debug watch-ipn` does not carry `LoginFinished`, `UserProfiles`, `FilesWaiting`, `IncomingFiles` and
`DriveShares` of Go's `Notify` (`ipn/backend.go:359,464`).

## Running as a service

| Missing | Go | Waits for |
| --- | --- | --- |
| An openrc script, `tailscale-wait-online.service` and `tailscale-online.target` | `cmd/tailscaled/` | daemon |
| `STATUS=` lines for `systemctl status` | `ipn/ipnlocal/local.go:7306` | daemon |
| `.deb` and `.rpm` packages | | daemon |
| A signature on releases. `tnet update` checks the SHA-256 of a download and not who made it | `clientupdate/distsign/` | daemon |

Some policy keys of an administrator are read and not enforced. The daemon logs a warning for each of them. The
list is `UNENFORCED_POLICIES` in `src/ipn/syspolicy.rs`.

## Different on purpose

- **Userspace mode is the default on Linux.** Go uses a TUN interface. Here it is `tnet up --tun` or
  `tailnetd --tun=<name>`.
- **No logs are uploaded.** `--no-logs-no-support` is accepted and changes nothing.
- **Control cannot change the settings of a node**: `--remote-config` is refused
  ([`THREAT_MODEL.md`](THREAT_MODEL.md)).
- **No `/debug/pprof`**, because it shows the insides of a Go program.
- **`status --json` lists peers under their stable node ID**, and Go under the node key. `--json=<version>` names
  its own schema, `tailscaled-rs.1`.
- **`tnet switch --new <id>` creates a profile.** Go creates one only with a login.
- **The service is installed with `tnet install`**, and with `tailscaled install-system-daemon` in Go.
- **`tnet funnel <port> off` ends the Funnel on that port.** Go reads the port as the target and ends the one on
  443.
- **Open connections to a service end at once with `tnet serve clear` and `tnet down`**, also a WebSocket. In Go they stay
  open without an answer.
- **`--cleanup` leaves the network settings of the host alone while Go's `tailscaled` runs there**, because both use
  the same names for their interfaces and rules. It then ends with an error, as it does if something could not be removed.
- **`tnet nc` still prints an answer that comes after the end of its input.** Go ends at once there. Both end when the
  other side closes.
- **`exitNode` in the config file also takes a MagicDNS name.**
- **The reason of `tnet down` and `tnet logout` goes to the admin on every system**, if the policy of the machine asks
  for one. `tailscaled` sends it on Windows, and writes it to its log elsewhere. Here it is never in the log.
- **`tnet down` needs no reason on an always-on node that is logged out**, because there is no connection to end.

## Out of scope

- The graphical and mobile clients, and `systray`.
- `configure` for Synology, JetKVM, Proxmox and the flash appliance ([`CONFIGURE_SCOPE.md`](CONFIGURE_SCOPE.md)).
- HTTP for the LocalAPI, and with it Go's checks of the browser headers.

## To be checked

- `debug-rejects` and `pins` are new in Go since v1.102.4. It is not decided if they are in scope.

## How to keep this page right

Remove a row in the pull request that closes it. For a new version of Go, compare the flags, the LocalAPI paths and
the fields of `ipn.Prefs` and `ipn.Notify` by name, and then change the versions at the top.

The earlier, longer edition has the history of each gap. It is in the Git history of this file, up to the release
v0.82.1.

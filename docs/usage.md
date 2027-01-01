# Usage

How to build and run `tailnetd` and drive it with `tnet`, and what each `tnet` flag does and does not do. Installing it as a system service is in [Getting started](getting-started.md).

## Build and run

```bash
# Build (lean default: userspace networking, no TLS-cert/SSH-server/TUN).
cargo build --release
# …or build a FULL-featured daemon (what the released binaries ship) — adds kernel-TUN mode,
# the Tailscale SSH server, and ACME cert issuance for `cert`/`serve --https`/`funnel`. Each still
# gates at runtime (TUN/SSH need root; cert/funnel need a SaaS tailnet):
#   cargo build --release --features tun,ssh,acme
# (Prebuilt release downloads are already built with all three.)

# The engine requires an explicit acknowledgement that it is experimental:
export TS_RS_EXPERIMENT=this_is_unstable_software

# Run the daemon (foreground)
./target/release/tailnetd

# tailnetd accepts flags (Go `tailscaled`-style) that override the TAILNETD_* env vars:
#   --statedir <dir>   state directory      (overrides TAILNETD_STATE_DIR)
#   --socket <path>    LocalAPI socket path (overrides TAILNETD_SOCKET)
#   --verbose <0|1|2>  log verbosity        (overrides TAILNETD_LOG; 0=info,1=debug,2=trace)
#   --config <source>  declarative config source (Go --config / ipn.ConfigVAlpha) — set prefs up
#                      front without an interactive `tnet up` (headless/k8s). e.g.:
#                        {"version":"alpha0","Enabled":true,"Hostname":"node-a",
#                         "AuthKey":"file:/run/secrets/ts-authkey","acceptRoutes":true}
#                      AuthKey may be a literal or "file:<path>". Merged over persisted prefs.
#                      While a config is in use, `tnet up/down/login/logout/set/serve` are refused,
#                      as in Go. Add "Locked":false to the config to allow them.
#                      <source> is a path, or "vm:user-data" (the user data of an EC2 instance,
#                      from its metadata service). Prefix either with
#                      "optional:" to boot without the config when the source is absent or
#                      cannot be read, instead of failing to start. The node then keeps its saved
#                      settings and is not locked. An invalid config still fails.
#   --version          print version and exit;  --help  full usage
# e.g.  ./target/release/tailnetd --statedir /var/lib/tailnetd --verbose 1
#
# tailnetd also takes a `debug` SUBCOMMAND (Go `tailscaled debug`) — daemon-less diagnostics for
# when the node will not come up at all, which is exactly when `tnet` (which talks to a running
# daemon over its socket) cannot help. It needs no daemon, no socket and no TS_RS_EXPERIMENT:
#   tailnetd debug --ifconfig            dump the host's network state once, as JSON (on stderr)
#   tailnetd debug --monitor             …and re-dump it on every link change, until interrupted
#   tailnetd debug --get-url <url>       fetch a URL with a connection trace ("login" = the
#                                        default control plane's login URL)
# (Go's --derp and --portmap are declared and refused BY NAME: a DERP round-trip test needs a
# standalone DERP client this daemon does not own. Go moved its port-mapping probe to
# `tailscale debug portmap`, and here the same probe is `tnet debug portmap`, run against a daemon.)
#
# NOTE: --statedir also moves the default socket to <dir>/tailnetd.sock. Since `tnet` has no
# --statedir, point the client at it explicitly:  tnet --socket /var/lib/tailnetd/tailnetd.sock status
# (or export TAILNETD_SOCKET). The packaged service uses the default /var/lib/tailnetd, so this only
# matters when you relocate state on a manual/non-root run.

# In another shell: join a tailnet with a pre-auth key, then check status
./target/release/tnet up --authkey tskey-auth-XXXX --hostname my-node
./target/release/tnet status
./target/release/tnet down

# Log in again, keeping your settings (the node stays connected until you finish):
./target/release/tnet up --force-reauth

# Bring up and wait (up to 30s) for the node to reach Running — handy in scripts:
./target/release/tnet up --authkey tskey-auth-XXXX --timeout 30s && echo connected

# Serve a live HTML status page (default http://127.0.0.1:8384; opens a browser):
./target/release/tnet status --web            # add --no-browser / --listen ADDR to customize

# Adjust policy prefs on a running node — applied live, no reconnect:
./target/release/tnet set --hostname my-node --accept-routes
```

An auth key is kept in memory until the login is done, so a control server that is away for a while is no problem: each
start of the engine for the same server gets the key, also after `tnet set`, `tnet down` or a lost engine. A second
`tnet up` without a key goes on with that login. This differs from Go, which drops the key there if the node never logged
in. If the server refuses the key, later starts do without it, and `tnet status` says which key it was. A plain `tnet up`
then gives a login link.

If there is more than one key, the first of these is used:

| What happens | Order |
|---|---|
| `tailnetd` starts | the `AuthKey` of the config file, `TS_AUTH_KEY` of `tailnetd`, the login that the node has, the `AuthKey` of the system policy |
| `tnet up` while a login with a key is open | the key of the command, the key of the open login |
| `tnet up`, and the node has a login | the key of the command, the login |
| `tnet up`, and the server has ended the login | the key of the command, the `AuthKey` of the system policy, a login link |
| `tnet up`, and the node has no login | the key of the command, `TS_AUTH_KEY` of `tailnetd`, the `AuthKey` of the system policy, a login link |

The key of the command is `--authkey-file`, `--auth-key` or `TS_AUTH_KEY` in the environment of `tnet`, in this order. That
is not the same as `TS_AUTH_KEY` in the environment of `tailnetd`. The `AuthKey` of the system policy is not used if
`tailnetd` runs with a config file, and `tailnetd` reads the policy only when it starts. After the server has refused a key,
a plain `tnet up` does not take `TS_AUTH_KEY` of `tailnetd` in its place. It does take the `AuthKey` of the system policy, if
there is one and the server has not refused that one.

`tnet up --force-reauth` without a key of its own drops the key of the open login. Then it takes `TS_AUTH_KEY` of
`tailnetd`, or the `AuthKey` of the system policy, also one that the server refused before. Without such a key it gives a
login link.

By itself, `tailnetd` begins a login with a key only in these cases:

- **When `tailnetd` starts.** If that start fails, the next tries and a SIGHUP use the same key. While the
  node is up or is starting, that ends if a `tnet reload-config` names another control server or takes the key of that login
  out of the config file.
- **When the system policy connects the node again after a `tnet down`** (`ReconnectAfter`). Then it can use the `AuthKey` of
  the policy, if the node never logged in. It does not use `TS_AUTH_KEY`.

A `tnet reload-config` that starts a node that is down counts as a command. It can use the `AuthKey` of the config file or
`TS_AUTH_KEY`. On a node that is up, a reload does not begin a login with `TS_AUTH_KEY`.

In all other cases, a start after a lost engine or a SIGHUP sends only the key of a login that is still open. That can be
`TS_AUTH_KEY` or the `AuthKey` of the system policy too. If the server has ended the login of the node, no key is sent.

The key of a login goes only to the control server that it was given for. The `AuthKey` of the system policy and
`TS_AUTH_KEY` of `tailnetd` also go to another server that you name with `tnet up --login-server` or `tnet login`.

Credentials for workload identity (`--client-id`, `--client-secret`, `--id-token`) count as a key of the command, but they
are not kept after that command. If the engine is lost before the login is done, the next start uses no other key instead.
Run `tnet up` with the credentials again: a plain `tnet up` can use `TS_AUTH_KEY` of `tailnetd` or the `AuthKey` of the
system policy.

`tnet up --timeout <DURATION>` (Go `tailscale up --timeout`) waits for the node to reach the Running
state after bringing it up, exiting non-zero on timeout — useful to gate a follow-up step on
connectivity. The value is a Go duration such as `30s` or `1m30s`; a bare number other than `0` is
refused, as in Go. Omit it to return as soon as the daemon accepts the up; `0` or a negative
duration waits forever. Without an auth key, `tnet up` and `tnet login` first wait up to 20 seconds for
the login link. If no link comes and the node is not connected, they say so and exit non-zero, and the
daemon keeps trying. With `--timeout` they go on waiting until that time is over. A node that only
waits for the approval of an admin is no error without `--timeout`: they say so and exit with 0.

`tnet up --force-reauth` (Go `tailscale up --force-reauth`) prints a new login URL and gives this node
a new key once you have visited it — handy to re-authenticate without changing any settings. Until
then the node stays connected with the key it has, so nothing happens if nobody visits the URL. If the
control server refuses the login, `tnet status` shows `login failed:` with the reason, and the node
keeps its key. Add `--timeout` to wait until the login is finished; a refused login then exits non-zero.

The connection restarts for a moment when the command also changes a setting, or when the node was
brought up with an auth key. So still avoid running it over a remote SSH/RDP session you could lock
yourself out of.

With an auth key, from the command or from `TS_AUTH_KEY`, there is no URL. The node goes offline, logs in
with a new node key, and stays the same node with the same address. If the server refuses the auth key, run
`tnet up`: the node still has its old login. If `tailnetd` stops in the moment after the server has accepted
the new key and before the key is saved, the node needs one more login, and a one-time auth key is used up
by then. When you change the control server, or when the node has no login, the key file is discarded first
and the node registers as a new one.

On a tailnet with Tailnet Lock the command is refused, because the new key would need a new signature. An
auth key that is signed for the lock (`tnet lock sign`) works.

`tnet up` also answers to the spellings Go's `tailscale up` uses, so a command line copied from Go
runs unedited: `--auth-key` is an alias of `--authkey` (and, like Go, a value of `file:<path>` under
either spelling reads the key from that file), and `--login-server` is an alias of `--control-url`.
Go's hidden `--host-routes` is accepted and does nothing — it has had to be `true` since Tailscale
1.67, and this build's userspace netstack installs no host routes at all — while `--host-routes=false`
is refused with Go's own "only 'true' is allowed". `up --nickname` is refused by name, pointing at
`tnet set --nickname`: no `up` names a login profile, in this fork or in Go, which registers
`--nickname` on `set` and `login` only. Both refusals exit **2**, the status Go's flag package gives
a parse failure: upstream decides both inside `flag.Parse`, so neither ever reaches `runUp`. The
`--host-routes=false` sentence is Go's own, byte for byte, down to the one-dash `-host-routes` Go's
flag package prints whichever spelling was typed. The `--nickname`
sentence is this fork's, and it is longer than Go's on purpose — where Go stops at "flag provided but
not defined", this one names the commands that do take a profile name. Neither refusal prints the
usage block Go's parser appends to both, for the same reason no other refusal here prints one: the
message already says what to run.

`tnet set` (Go `tailscale set`) adjusts policy prefs on an already-running node. Changing
`--exit-node`, `--hostname`, `--accept-routes`, `--advertise-routes`, `--advertise-exit-node`,
`--exit-node-allow-lan-access`, `--snat-subnet-routes`, `--stateful-filtering` or
`--netfilter-mode` applies **live** — in place, with no reconnect (matching Go's `set`).
In preparation for a future Windows build (there is no Windows build of the daemon yet),
`--exit-node` and `--accept-routes` are refused in Windows kernel-TUN mode before anything is
stored, with guidance to clear them (`tnet set --exit-node=`, `tnet set --accept-routes=false`, or
`tailnetd --tun=userspace-networking` under system policy). For the same reason, `--accept-routes`
defaults to `false` on Windows as well (unlike Go's Windows default) so an untouched Windows TUN
node starts cleanly; netstack mode is unaffected. There is one exception: `tailnetd --tun` stores TUN
mode even if one of these settings is already saved. The start is then refused, but the daemon keeps
serving, so `tnet set` can clear the setting.
`--shields-up`, `--ssh`, `--advertise-tags`, `--advertise-connector` and `--auto-update` briefly
rebuild the connection (they have no in-place engine setter, and the last two are re-advertised to
control on every map request).
`--auto-update` is additionally **refused** on an installation that could never apply an update — one
a package manager owns (`brew upgrade` is the update path there), or a platform with no published
release artifact — because the pref is advertised to control as `Hostinfo.AllowsUpdate`, so accepting
it would tell the tailnet admin that a remote update trigger will be honoured by a node that cannot
honour one. Declining (`--no-auto-update`) is accepted everywhere. As in Go, the rule is asked of the
prefs a write would LEAVE BEHIND rather than of the flags it names, so an opt-in already stored keeps
failing later `set`s until `--no-auto-update` withdraws it. The same refusal is applied to the
declarative path — a config file's `"AutoUpdate": {"Apply": true}` fails the load on such an
installation, because the claim reaching control is the same one whether a command or a file made it.
That last part is a deliberate divergence, not a port: upstream's config loader does not run this
check (see `Config::apply_to_prefs`), but a `--config` node is exactly the deployment with nobody
reading command output, so the claim would otherwise be made silently and forever.
`--report-posture` and `--webclient` are **carried prefs**: they are persisted and reported (`tnet get`),
but nothing in this build acts on them yet — each flag's `--help` says exactly what it does and does
not do. `--nickname` does more: like Go, it also renames the current login profile,
so the name you pick is what `tnet switch --list` shows and what `tnet switch <name>` resolves
against. `--update-check` decides whether a program that watches the daemon hears of a newer version
when the control server names one, as in Go. The daemon does not look for updates by itself. `set` never
re-authenticates and never changes whether the node is up or down.

### Certificates for `tnet cert` and `tnet serve --https`

The node gets these certificates from Let's Encrypt and keeps them in the folder `certs` of its state directory, so a
restart orders no new one. All profiles share this folder. The files that `tnet cert` writes for you are copies.

- `<name>.pem` has the private key and the certificate of a name.
- `acme-account.key.pem` is the key of the account at Let's Encrypt. If you move from Go's `tailscaled`, you can copy its
  file of this name there. Its `.crt` and `.key` files are not read, so the node orders new certificates.

The files are private to the user of `tailnetd`, and they are not encrypted. Nothing deletes them, as in Go: not
`tnet logout`, not the end of a profile, and not a new name of the node. To delete an old key, stop `tailnetd` and remove
its file. If you remove the file of a name that you still use, the node orders a new certificate.

**The state directory must be writable for this.** If the node cannot read the folder or make its first file there, it
still connects, but it orders no certificate. `tnet cert` then names the path, and HTTPS ports of `tnet serve` are not
served. The log says why in a line with `no certificate`. Repair the folder and restart `tailnetd`.

If the folder has the account key but can no longer be written, for example on a full disk, the node does order. It uses
the certificate until it stops, the log says `cannot store the new TLS certificate`, and each restart orders one more.
Repair the folder before the next restart.

Let's Encrypt gives [at most 5 certificates in 7 days for the same names](https://letsencrypt.org/docs/rate-limits/).
After that, the node can get no new one for up to 34 hours.

### The SOCKS5 and HTTP proxies, and `tnet nc`

`tailnetd --socks5-server 1055` and `tailnetd --outbound-http-proxy-listen 1056` let a program use the tailnet without
root and without a TUN interface. `tnet nc <host> <port>` does the same for one connection. All three take a name or an
IP address, and connect only through the tailnet:

| Target | What happens |
| --- | --- |
| a node of the tailnet | connects |
| an address in an accepted subnet route (`--accept-routes`) | connects through the subnet router, also when the host is in the same network |
| anything else, with an exit node set | connects through the exit node, which also looks up the names |
| anything else, with an exit node set that is gone | fails |
| anything else, with no exit node | fails |
| `localhost` and other loopback addresses | fails |

Another address of the host counts as any other address.

With an exit node set, the proxies reach anything else only through it, and fail if it is gone. They never connect from the
host's own network. Names are asked through the exit node too, with one exception: with `--exit-node-allow-lan-access`, a
DNS server in the local network of the host can be asked directly, also when the exit node is gone.

Without an exit node, a name goes to the DNS servers of the tailnet. A server that is reached over HTTPS, such as
`1.1.1.1`, is asked from the host's own network. On Linux in TUN mode, if the node can reach none of them, the name can
go to the DNS servers of the host, as every other name on that host does. The connection is still refused if the address
is not in the tailnet.

The HTTP proxy takes `CONNECT`, which programs use for `https://`, and plain `http://` requests. It adds the address of
the client to `X-Forwarded-For`, as Go's does.

`tnet nc` prints the reason of a failure. The HTTP proxy sends it in the header `Tailscale-Connect-Error` for a `CONNECT`,
and in the body of a `502` for a plain request. SOCKS5 can only send a number: 2 is a loopback address, 3 is no route or no
exit node, 4 is no address for the name or no answer. The log of `tailnetd` has the reason, without the address, at most
once a minute. It has none for a loopback address. At the level `debug`, the log also names the target of each failed SOCKS5
request.

The proxies have no password. Everybody who can reach the port can use them, so leave them on `127.0.0.1`, which is what a
port alone means. On another address, `tailnetd` writes a warning at the start.

### The Linux firewall

On Linux in TUN mode the node manages firewall rules, as Go does. They let tailnet traffic in, drop
packets from other interfaces that claim a tailnet address, and cover the traffic that the kernel
forwards for the tailnet. `up`, `login` and `set` take three flags for them. On other platforms
the flags are refused, and in netstack mode they change nothing.

| Flag | Default | What it does |
| --- | --- | --- |
| `--snat-subnet-routes` | `true` | Tailnet traffic that the kernel forwards gets this node's address as its source. |
| `--stateful-filtering` | `false` | The kernel forwards only replies to connections that the tailnet opened. |
| `--netfilter-mode` | `on` | `on` keeps the `ts-*` chains and calls them. `nodivert` keeps the chains, and you add the calls. `off` leaves the firewall alone. On a Synology it is always `off`. |

The first two flags do not change the traffic to your advertised routes. The node makes those connections
itself, so the machines there always see an address of this node, also with `--snat-subnet-routes=false`.

`tnet set` changes the rules of a running node at once, and shutdown removes them. If the firewall
cannot be changed, `tnet status` shows the error. A host needs `iptables` or `nft` for every mode but
`off`. In a config file the keys are Go's: `DisableSNAT`, `NoStatefulFiltering` and `NetfilterMode`.

**When you upgrade:** earlier versions never touched the firewall. A TUN node now starts with
`--netfilter-mode=on`. To keep the old behaviour, run `tnet set --netfilter-mode=off` after
the restart.

### Tailnet Lock

`tnet lock` (Go `tailscale lock`) manages Tailnet Lock: with the lock on, a node can connect only
after a trusted key has signed it. Without a subcommand it prints the status, with this node's lock
key and, for a node that is locked out, the command that signs it.

```sh
# Turn the lock on, trusting this node and one more. Without --confirm this only shows what it would do.
# Keep the disablement secret that it prints: nothing else turns the lock off again.
tnet lock init --confirm tlpub:<this-node> tlpub:<other-node>

tnet lock sign nodekey:<node> tlpub:<its-lock-key>   # let a new node in
tnet lock sign tskey-auth-XXXX                       # print an auth key whose nodes are signed already
tnet lock add tlpub:<key>                            # trust another signing key
tnet lock remove tlpub:<key>                         # sign its nodes again, then stop trusting it
tnet lock disable disablement-secret:<secret>        # turn the lock off for the whole tailnet
tnet lock local-disable                              # stop enforcing it on this node only
```

`tnet lock remove --re-sign=false` skips the signing, which locks out every node that the key signed,
so at a terminal it asks first. When a key was stolen, use `tnet lock revoke-keys tlpub:<key>`: it
also takes back what the key changed. It prints the command to run on the next signing node; once
more nodes have co-signed than keys are revoked, run it with `--finish`.

If `tnet lock init` fails after the request went out, it still prints the secrets: the control server
can have turned the lock on although its answer was lost.

`--exit-node` is **resolved before it is stored**, on `up`, `set` and `check-prefs` alike, the way Go
resolves the argument in its CLI (`exitNodeIPOfArg`). This machine's own tailnet address is refused
("cannot use … as an exit node as it is a local IP address to this machine; did you mean
`--advertise-exit-node`?"), and once the node is `Running`, so are an IP no peer holds ("no node found
in netmap with IP …") and a peer that never advertised a default route ("node … is not advertising an
exit node"). A name is matched against every peer's base name and FQDN, case-insensitively, and is
refused when no peer answers to it ("invalid value … must be IP or peer hostname") or when more than
one does ("ambiguous exit node name …"); before the first netmap a name is refused outright ("cannot
resolve exit node by hostname while Tailscale is starting up; please use its Tailscale IP address
instead"), because there is no peer list to resolve it against — pass the exit node's tailnet IP
there. Without this the engine's selector parse accepts *every* string, so a typo, this node's own
address, or a peer that offers no exit was stored as a working pref and then routed nothing, with no
command saying why.

A node forwards TCP, UDP and ping to the routes it advertises, once the tailnet admin approves them. This
needs no root and no IP forwarding in the kernel, because the node makes the connections itself.

With `--advertise-exit-node` the node offers itself as an exit node. Once an admin approves it, the peers that the rules of
the tailnet allow reach the internet through it, with the public address of this host. `tnet status` shows
`advertising:  exit-node` and whether it is approved.

- It carries TCP, UDP and DNS. A ping to an internet address is not answered.
- DNS questions of these peers go to the DNS servers of the host, or to those of the tailnet if the host has none.
- Private networks, the networks that the host is in, and its loopback addresses cannot be reached through it. To share a
  local network, advertise it with `--advertise-routes`.
- **Services on the public address of the host can be reached.** The peers come from the inside, so a firewall in front of the
  host does not stop them. Protect such a service on the host itself, or with the rules of the tailnet.
- `tnet set --advertise-exit-node=false` stops it at once, also for open connections.

`--advertise-routes` is validated as a **set**, together with `--advertise-exit-node`, the way Go's
`netutil.CalcAdvertiseRoutes` validates the two (on `up`, `set`, `check-prefs` and a `--config` file
alike). Besides the long-standing masking rule ("route … has non-address bits set; expected …"), a
**default route must be advertised in both families or in neither**: `--advertise-routes 0.0.0.0/0`
on its own is refused with "0.0.0.0/0 advertised without its IPv6 counterpart, please also advertise
::/0", and `::/0` on its own with the mirror of that. A node advertising only the v4 default is a
*half* exit node — it takes its clients' IPv4 traffic while their IPv6 traffic leaves straight out
their own link, a leak neither end can see. `--advertise-exit-node` **is** those two default routes,
so it satisfies the rule by itself and satisfies it for a route list that names one default; turning
it off while the routes still name one is refused for the same reason. A 4via6 prefix is also checked
as one (Go `ValidateViaPrefix`): it must sit in `fd7a:115c:a1e0:b1a::/64`, be at least a `/96`, and
embed a site id of `0xffff` or less — otherwise it would be advertised as an ordinary IPv6 route that
decodes to no IPv4 CIDR at all. Use `tnet debug via <site-id> <ipv4-cidr>` to produce a well-formed
one.

`tnet switch <target>` only ever *selects* a profile that exists: a target matching no profile by id
or nickname is refused, exactly as Go's `tailscale switch` refuses it (`No profile named ...`), so a
typo can no longer disconnect the node into an empty profile. Creating one is its own request —
`tnet switch --new <id>`, a flag with no upstream counterpart. The new profile starts empty and
logged out; run `tnet up` to register it. `tnet login` is the Go-shaped way to do both at once: like
Go's `tailscale login`, it switches to a new empty profile and then logs in. After a switch, the node connects
with the profile that you switched to, unless that profile was stopped with `tnet down` or is logged
out. The always-on policy starts a stopped profile too.

Four of Go's `set` flags are **parsed but not modelled**, so a command line ported from Go reaches a
refusal that names the gap instead of dying at the parser. For each, the value asking for the state
this daemon is currently in is accepted, and the other is refused: `--relay-server-port=` and
`--relay-server-static-endpoints=` (disable / advertise none) are fine, but a port or an endpoint
list is refused — the engine can run a peer relay server, but this daemon does not start one yet;
`--sync` is fine and `--no-sync` (Go `--sync=false`) is refused — the engine has no way to stop the
map poll while staying up (`docs/ENGINE_ASKS.md` §34). The fourth, `--remote-config`, is refused **by choice and
permanently**: it hands the tailnet admin full remote control of this node's prefs and LocalAPI,
bypassing the per-feature double opt-in, which this daemon's local authorization model
(`docs/THREAT_MODEL.md` §4.1) does not grant to the control plane. `--no-remote-config`, Go's
default, is what this build always does.

**App connector: refused.** The engine can run an app connector, but this daemon does not use that
yet: it never receives the connector domain list, never watches DNS lookups to learn a domain's
addresses, and so never appends a learned route to `--advertise-routes`. A node that told control it
is a connector would serve no traffic, so `tnet up/set --advertise-connector` is refused before
anything changes, as is a config file's `"AppConnector": {"Advertise": true}`. A profile that an
older version saved with the flag on is refused at `up` with the way out: `tnet set
--advertise-connector=false`. `tnet appc-routes` (Go `tailscale appc-routes`) reports `not a
connector`, `-n`'s count of the routes you advertise, and refuses `--map`, `--all` and the default
per-domain summary with that reason, rather than printing an empty map that would read as "learned
nothing yet".

State (node keys + prefs) lives in `$XDG_STATE_HOME/tailnetd` (override with `TAILNETD_STATE_DIR`);
the control socket is `<state-dir>/tailnetd.sock` (override with `TAILNETD_SOCKET`).

**IPv6 in kernel-TUN mode.** The interface has the node's IPv6 tailnet address as well as its IPv4 one. A
listener on `[::]`, such as `--socks5-server=[::]:1080`, `--outbound-http-proxy-listen`, `--debug` or
`tnet web --listen`, is then also reachable from the tailnet over IPv6, under the same access rules as
over IPv4. Bind `127.0.0.1` or `[::1]` to keep it on this host. In netstack mode IPv6 is off.

**Crash cleanup.** In kernel-TUN mode the daemon changes the host, and puts it back on a clean shutdown. A
`SIGKILL` or a panic skips that. On macOS, DNS then points at a MagicDNS server that is no longer listening,
and routes lead into a `utun` that no longer exists. `tailnetd` removes that at every start as root, before
it brings the node up and also when the node stays down. A build with TUN also does it with
`sudo tailnetd --cleanup`, which does not start a node.

- It removes the DNS settings of its nodes that no longer run, and any static route whose `utun` device is
  gone. DNS settings without its mark stay, and so do those of another `tailnetd` that still runs.
- On Linux, firewall rules, policy rules and `throw` routes can stay after a crash. `--cleanup` does not
  remove them. The next start in TUN mode replaces them.
- If the next start fails on a TUN interface that you made yourself, the routes of the crashed node stay. If it used
  an exit node, the host is off the network until a start works. To go online without the exit node, stop `tailnetd`
  and run `ip link set dev <interface> down`.
- On a Linux kernel without policy routing, routes in the table `main` can stay if the TUN interface is one that
  you made yourself. The next start takes them over. It cannot do that for routes of version 0.79.0 or older. The
  log names those, with a command to remove them where that is safe.
- If Go's `tailscaled` runs on the same host, the DNS settings stay as they are, and `--cleanup` leaves the
  whole host alone and ends with exit code 1. Go does not make this check. A `tailscaled` that uses another
  socket than its default one is not seen.
- `--cleanup` also ends with 1 if something could not be removed, if the routes could not be read on macOS, or
  if a `tailnetd` still answers on its socket. It never touches the node key or the settings of the node.
- Set `TAILNETD_NO_REAP=1` to leave the host alone in both cases.
- Without root, in a build without TUN or with `TAILNETD_NO_REAP=1`, `--cleanup` does not look at the network
  settings. It says so and ends with 0, unless a `tailnetd` still answers on its socket or the old socket cannot be
  removed.

# Upgrading

What to do before or after an upgrade, newest version first. Every change is in
[CHANGELOG.md](CHANGELOG.md).

## 0.85.0

### An exit node now carries the traffic of its peers

This is for a node with `--advertise-exit-node`. Before, it offered itself as an exit node but refused all internet traffic.
Now it forwards this traffic if an admin approved it, and **the traffic of other people leaves with the public address of this
host**. These peers can also reach services on that address from the inside, past a firewall in front of the host.

- To see whether this is for you, run `tnet status`. It shows `advertising:  exit-node`.
- To stay as before, run `tnet set --advertise-exit-node=false` before the upgrade, or take the approval away in the admin
  console.
- `docs/usage.md` says what peers can reach through it.

### Connections through a route end when you turn it off

If you remove a route from `--advertise-routes`, or turn off `--advertise-exit-node`, the open connections through it now end
at once. Before, they went on until one side closed them.

### `tailnetd --tun` holds for every profile

This is only for a node that runs `tailnetd` with `--tun` and has more than one profile. Before, the flag changed only the
profile that was active at the start. After `tnet switch`, or a `tnet login` that made a new profile, the node could run
without the system tunnel, and the traffic of the host then went neither to the tailnet nor to its exit node. Now the flag
holds for each profile that becomes active, as in Go.

- With `--tun=<name>`, a profile that ran without the system tunnel gets it with the next switch to it. If you want to
  keep such a profile, start `tailnetd` without `--tun`, and set the tunnel for each profile with `tnet up --tun` or
  `tnet up --no-tun`.
- With `--tun=userspace-networking`, a profile that had the system tunnel loses it with the next switch to it.
- The flag is saved in each of these profiles. It stays there if you start `tailnetd` without `--tun` later.

## 0.84.0

### The reason of a disconnect goes to the admin

This is only for a node whose system policy sets both `AlwaysOn.Enabled` and `AlwaysOn.OverrideWithReason`. There,
`tnet down` and `tnet logout` need a `--reason`. Before, the text stayed in the log of `tailnetd`. Now the admin of the
tailnet gets it, together with the name of the profile and the name of the user on this machine. The text is no longer in
the log.

- If the text cannot be saved for the admin, the command is refused and the node stays connected.
- If the node is not connected, the admin gets the text when it connects again. `tnet logout` deletes what was not
  sent, and so does a login with another account. The node also gives up after some failed tries, so the admin does
  not get every text. If the control server gives its nodes no stable ID, a new node key counts as another account.

### An app behind Serve or Funnel is told that its connection closes

The app behind a service or a Funnel port now sees `Connection: close` on every request that does not switch to another
protocol, such as WebSocket. `tailnetd` has always opened a new connection for each request, so there is nothing to do.

### The app behind a service learns who the user is

The app behind a web port of a service (`tnet serve --service`) now gets the login, the name and the picture of the tailnet
user with each request, in the headers `Tailscale-User-Login`, `Tailscale-User-Name` and `Tailscale-User-Profile-Pic`, as in
Go. If the app writes request headers to its log, these are now in there too. A tagged node has no user, so its requests come
without them.

## 0.83.0

### `--operator` gives write access, and the help text said that it does not

`tnet up --operator=<user>` and `tnet set --operator=<user>` let that user change the node without `sudo`: connect and
disconnect it, and change its settings. That is so since 0.71.0, as in Go. But the help text and `docs/usage.md` still said
that the setting is only stored and gives the user nothing. Only these texts change now.

If you set an operator before 0.71.0, when it had no effect, that user got the access with the upgrade. To see who it is,
run `tnet get operator`. To remove it, run `tnet set --operator=`. Each profile has its own operator, and both commands
are for the current one.

### The proxies reach more than before

This is for a node that runs `tailnetd` with `--socks5-server` or `--outbound-http-proxy-listen`. Before, these proxies
connected only to the name of a node, and the HTTP proxy only with `CONNECT`. Now they also reach IP addresses, accepted
subnet routes and, through the exit node, the internet. The HTTP proxy also takes plain `http://` requests.

The proxies have no password. If one of them listens on another address than `127.0.0.1`, everybody who can reach its port
can now use all of this. To limit it, give the flag a port alone, such as `--socks5-server 1055`, or close the port in your
firewall. `tailnetd` now writes a warning at the start for such a proxy.

## 0.82.1

### Linux: a start that fails after a crash keeps the host off the network

This is only for a node in TUN mode on an interface that you made yourself and that stays when `tailnetd` ends. If
`tailnetd` crashed there while the node used an exit node, and the next start failed, the traffic of the host left
directly, without the exit node. Now it does not: the routes of the crashed node stay, and the host is off the network
until a start works. This is on purpose. Traffic that did not go to the exit node before the crash still leaves the host
directly.

- `tnet status` says that the node is down. The log of `tailnetd` names the reason, and says that the host stays off the
  network on purpose. Remove the reason, then run `tnet up`. If `tnet status` shows a time for the next start, `tailnetd`
  also tries again by itself at that time.
- To go online without the exit node, stop `tailnetd` and run `ip link set dev <interface> down` with the name of your
  TUN interface. The next start can use the interface again.
- After such a failed start, `tnet down` and `tailnetd --cleanup` do not remove these routes.
- The `docs/caveats.md` that the log can name is the one of the engine:
  [A start that fails after a crash](https://github.com/GeiserX/tailscale-rs/blob/v0.75.1/docs/caveats.md#a-start-that-fails-after-a-crash).
- **On a kernel without policy routing, a node with an exit node no longer starts if `ip route show table main` fails.**
  Before, it started and wrote a warning to the log.

### An exit node and a DNS server on the local network

This is for a node that uses an exit node with `--exit-node-allow-lan-access`. It now asks the system which interface the
route to a DNS server on the local network uses, and asks the server only there. A host with a routed bridge, a
point-to-point link or two cards in one network can get no answer from that server where it got one before. Names that
only this server knows then do not resolve on the node.

- That is so if the route leads through an interface with no address, with the address of another one, or outside the
  subnet of the server.
- The log names the server, the interface and the reason. For a server over HTTPS it does so only at the level `debug`.
- To get answers again, let the route lead through the interface that has an address in the subnet of the server, and let
  it use an address of that interface.

## 0.82.0

### A node stays logged out after `tnet logout`

If the system policy has a `ReconnectAfter`, the node connects again some time after a `tnet down`. That also happened
after a `tnet logout`. If `tailnetd` had an auth key, from `TS_AUTH_KEY` or from the `AuthKey` of the policy, the node
then logged in again by itself. Now a logout ends the reconnect, also the one of a `tnet down` before it, as in Go.

- If you used `ReconnectAfter` to bring back nodes that a user had logged out, log these nodes in yourself now, for
  example with `tnet up`. It still uses the key that `tailnetd` has.
- After a `tnet down`, the node still connects again as before.
- If `tnet logout` fails and the node is still logged in, the reconnect of a `tnet down` before it stays.

### When `tailnetd` uses an auth key of its own

By itself, `tailnetd` now begins a login with `TS_AUTH_KEY` only when it starts. If that start fails, the next tries and a
SIGHUP still use that key. A login that is open still keeps its key too.

- **A SIGHUP no longer logs in a node whose login the server has ended.** It sends neither `TS_AUTH_KEY` nor the `AuthKey`
  of the system policy. To log the node in, run `tnet up --auth-key` with a key, or restart `tailnetd` if it has
  `TS_AUTH_KEY`.
- **`TS_AUTH_KEY` now comes before the `AuthKey` of the system policy at `tnet up` too**, as at a start of `tailnetd`. Before,
  `tnet up` took the key of the policy. If a managed node has both keys, it can get other tags or another owner now.
  Remove the variable if you want the key of the policy.
- **After `tnet up` with `--client-id`, `--client-secret` or `--id-token`, a lost engine or a SIGHUP uses no other key.**
  Before, it could log the node in with `TS_AUTH_KEY`. Run `tnet up` with the credentials again. A plain `tnet up` can still
  use `TS_AUTH_KEY` or the `AuthKey` of the system policy.
- **The reconnect after a `tnet down` (`ReconnectAfter`) does not begin a login with `TS_AUTH_KEY`** on a node that never
  logged in. It can still use the `AuthKey` of the system policy there.
- **After a `tnet reload-config` on a node that is up, a lost engine or a SIGHUP no longer logs the node in with
  `TS_AUTH_KEY`**, also if the config file names a new server. A `tnet reload-config` that starts a node that is down can
  still use that key.

## 0.81.0

### An auth key is kept until the login is done

If the control server was away when a node logged in with an auth key, a `tnet set`, a second `tnet up`, a
`tnet reload-config` or a lost engine used to start the node again without that key, or with the one in `TS_AUTH_KEY`.
The node then asked for a login in the browser, or logged in with the wrong key. Since 0.79.0 the `AuthKey` of the
config file stays. Now that is so for each auth key: from `tnet up`, from `TS_AUTH_KEY` and from the system policy too.
Each start for the same server gets the key until the server takes it or refuses it. The key stays in memory only.

- **Any login that is done drops the key**, also one at the login link.
- **If there are two keys, the one of the open login stays.** Only a new `tnet up --auth-key`, or a new `AuthKey` in the
  config file after `tnet reload-config`, takes its place. When `tailnetd` starts, the order is as before: the config
  file, `TS_AUTH_KEY`, the saved login, the system policy. The order for `tnet up` has not changed either. Both are in
  [docs/usage.md](docs/usage.md).
- **A second `tnet up` without a key goes on with the login that is open.** On a node that never logged in, Go drops the
  key there and shows a login link. `tnet logout` and a switch to another profile drop the key.
- **Another control server does not get the key**, and it is dropped. There are two exceptions: the `AuthKey` of the
  system policy and `TS_AUTH_KEY` of `tailnetd`. If you name the other server yourself, with `tnet up --login-server` or
  `tnet login`, it gets such a key, as before.
- **After a refusal, no later start gets the key**, and `tnet status` says which key the server refused. Give the node
  another key, or run `tnet up` for a login link. To try the same key once more, name it again with
  `tnet up --auth-key`. `tailnetd` tries the keys that it has itself again when it starts. It reads the file of the system
  policy only then, so a new `AuthKey` there needs a restart of `tailnetd`.
- **`tnet up --force-reauth` without a key drops the key of the open login, but it does not always give a login link.** If
  the system policy has an `AuthKey`, or `tailnetd` has `TS_AUTH_KEY`, that one is sent, also if the server refused it
  before. That has not changed. After a refusal, a plain `tnet up` gives the link.
- `tnet up --force-reauth` with an auth key is still for one start, if the node has a login.
- **The credentials of `tnet up --client-id`, `--client-secret` or `--id-token` now win** over the `AuthKey` of the system
  policy and over `TS_AUTH_KEY` of `tailnetd`. Before, one of these keys could log the node in instead.

## 0.80.0

### The CA says when a certificate is renewed

The node now asks Let's Encrypt when to renew a certificate, and renews it at a random time in the window that the
answer names. That can be earlier than before, for example if a certificate must be revoked. Without an answer, it
renews after two thirds of the lifetime, as before.

### An exit node and a DNS server on the local network

This is for a node that uses an exit node with `--exit-node-allow-lan-access`. It now asks a DNS server on the local
network only through the interface, and from the address, that the host uses for that network. If the routes of the
host lead to the server through another interface, the node does not ask it. Names that only this server knows then
do not resolve on the node.

### Linux without policy routing: old routes after a crash

This is only for a node in TUN mode, on a kernel without policy routing, and on an interface that you made yourself.
The next start after a crash now takes over the routes that the node left in the table `main`. It cannot do that for
routes of an older version.

- If an older version crashed there, look at the log of the first start. A warning names each old route and, where it
  is safe, a command that removes only that route.
- If the crashed node used an exit node, the host can be without a network until you remove its routes. The log then has
  an error that names them.
- Use such a command only while `tailnetd` is stopped. Later it can remove a route of the running node.
- The `ip` program of BusyBox does not show who made a route. Remove old routes by hand there.

## 0.79.0

### `tnet switch`, `tnet login` and `tnet switch remove` save first, and then change the node

On a full disk or in a read-only state directory, a failed `tnet switch` or `tnet login` used to stop the node, and a
failed `tnet switch remove` could delete the key of the profile. Now the files are saved first. If that fails, the
command ends with 1 as before, but the node stays connected on its profile, and the profile that you wanted to remove
keeps its login.

- **`tnet switch` and `tnet login` can refuse where they worked before.** If `tnet set` or `tnet up` could not save the
  settings of the current profile, a switch to another profile lost them without a word. Now the switch saves them first,
  and is refused if that fails again. Repair the disk or the permissions and run the command again. To give those
  settings up, restart `tailnetd` first.
- **`tnet switch remove` and a `tnet login` on a profile that never logged in need a little free space.** On a full disk
  they used to work, because they delete files first. Now they end with 1. Free some space and run them again.
- **One case can still stop the node:** a `tnet login` on a profile that never logged in, if the new files are written but
  cannot replace the old ones. The command ends with 1, the node is down, and the key of its unfinished login is deleted.
  Its settings stay, and `tnet up` starts a new login with them.
- The errors have more text now. A script should look at the exit code. The output of a command that works is the same.

### The `AuthKey` of the config file is kept until the control server answers it

If the control server was away when `tailnetd` started with an `AuthKey` in its config file, a `tnet set`, a
`tnet up` or a lost connection used to start the node again without the key, and the node then asked for a login in the
browser. Now each start for the same server gets the key until the server takes it or refuses it. The key stays in
memory only.

- **A refused key is not sent with each start.** `tnet set`, `tnet down` and `tnet up`, and the daemon's own starts do
  without it. `tnet status` shows a warning, without the key. Put a new `AuthKey` in the file and run
  `tnet reload-config`. If the node has no login, `tnet reload-config` and a restart of `tailnetd` try the same key once
  more.
- **A login of your own wins.** `tnet up` with a key or with `--force-reauth`, `tnet logout` and `tnet switch` end the
  use of the key in the file until the next reload or restart.

### A new login does not start with the Tailnet Lock of the old one

A node that left its tailnet could keep the Tailnet Lock of the old one, which then locked it out of the new one. Now the
next start deletes the saved network map and Tailnet Lock state of the old login in two more cases:

- **The node goes to another control server**, with `tnet up --login-server`, the config file or a policy. This also
  counts if you go back before the new login is done: the node then takes the lock from the first server again.
  If the settings of the profile were lost, the node does not know the old server and deletes nothing.
- **The node key is gone**, for example because `tnet switch remove` stopped halfway or because somebody deleted the
  file. A key file that cannot be read is not lost, and nothing is deleted.

If these files cannot be deleted, `tnet up` ends with 1 and the node does not start. A node that moves to another tailnet
on the same control server keeps the old lock. `tnet status` now names the ways out: `tnet lock local-disable`, or
`tnet logout` and `tnet up`.

## 0.78.0

### Certificates are kept on disk

The node now keeps the TLS certificates for `tnet cert` and `tnet serve --https`, and its account key for Let's Encrypt,
in the folder `certs` of its state directory. Before, they were only in memory, and each restart ordered new ones.

- **The first use after the upgrade orders one more certificate,** because the old one was only in memory. Let's Encrypt
  gives 5 in 7 days for the same names. So do not upgrade a node with HTTPS right after many restarts: at the limit, its
  HTTPS ports do not work for up to 34 hours. The files that `tnet cert` wrote stay valid.
- **The state directory must be writable now.** Before, certificates also worked without that. If the node cannot use
  the folder, it still connects but gets no certificate, and the log names the path. If only the writing fails later, for
  example on a full disk, each restart orders one more certificate, and the log has a warning. The service files of this
  project need no change.
- **Private keys stay on disk after `tnet logout` and after the end of a profile,** as in Go. A backup of the state
  directory has them too. [usage.md](docs/usage.md#certificates-for-tnet-cert-and-tnet-serve---https) says how to delete
  them.

### The node tells the control server more

Go's client sends the same facts. An admin of the tailnet can see them:

- whether the node refuses incoming connections (`--shields-up`), and which exit node it uses
- that its state is not encrypted
- on Linux, whether the host runs a desktop, and the model of the device
- the variant of the processor that `tailnetd` was built for
- more exact names and versions of systems such as Synology, QNAP, TrueNAS, Unraid and OpenWrt
- whether the host refuses the routes or addresses of the node, and whether an upgrade of the distribution turned off the
  apt source of Tailscale

The node no longer says that it is a program with Go's `tsnet` library inside. In TUN mode it no longer says that it runs
without a network device.

On Linux, a login or logout now runs `loginctl` for at most 100 ms. If the firmware looks like a virtual machine of Azure
or an old one of Google, it also asks `169.254.169.254`, for at most 2 seconds.

### In TUN mode on Linux, the firewall lets `100.64.0.0/10` reach the UDP port

The firewall rules of the node dropped packets from `100.64.0.0/10` that did not come through the tunnel. Now they let
them reach the UDP port of the node, as Go does, because some providers give their customers such addresses. All other
ports stay closed for them. With `--netfilter-mode=off` nothing changes.

## 0.77.0

### In TUN mode on Linux, the node also sets DNS without systemd-resolved

On a Linux host without systemd-resolved, a node in TUN mode now uses the DNS settings of the tailnet, as Go does.
Before, it left the DNS of such a host as it was. The daemon now writes `/etc/resolv.conf` there, or gives its settings
to `resolvconf` or NetworkManager if one of them manages that file. When the node stops, the host gets its own settings
back.

- **If you use the systemd unit for TUN mode, install it again.** The old unit does not let `tailnetd` write to `/etc`.
  The node still connects and works with it, but the host does not get the DNS settings, and `tnet status` says so. There
  are two ways:
  - Install the new unit: run `sudo tnet install`. If you copied the file yourself, run
    `sudo cp packaging/systemd/tailnetd-tun.service /etc/systemd/system/tailnetd.service`,
    `sudo systemctl daemon-reload` and `sudo systemctl restart tailnetd`.
  - Or keep your unit and open the folders for it. Run `sudo systemctl edit tailnetd`, add this, and restart the service:

    ```ini
    [Service]
    ReadWritePaths=/etc
    ReadWritePaths=-/run/resolvconf
    ```
- **With Homebrew, do not run `sudo tnet install`:** it starts a second `tailnetd` beside the one of Homebrew. The service
  file that Homebrew makes on Linux does not close `/etc`, so upgrade with `brew` as before.
- **What this costs:** a `tailnetd` that somebody takes over can then change the files in `/etc`, and so take over the
  host. The unit for a node without TUN mode stays closed. If your host uses systemd-resolved, `tailnetd` does not write
  to `/etc`, and you can close it again: a comment in the new unit says how.
- **After a crash of `tailnetd`, names do not resolve on such a host** until the old settings are back. The systemd unit
  sees to that by itself. Without the unit, start `tailnetd` again as root, or run `sudo tailnetd --cleanup`.
- To keep the DNS settings of the host as they are, run `sudo tnet set --accept-dns=false`.
- In a container with a read-only `/etc`, the node also works without the DNS settings, and `tnet status` says so.

### `tailnetd --cleanup` puts more back, and can end with 1

In a build with TUN and as root, `tailnetd --cleanup` now removes the DNS settings that a killed `tailnetd` left on
the host, and on macOS also its routes into a `utun` that is gone. Before, it removed only the socket.

If Go's `tailscaled` runs on the same host, `--cleanup` leaves the network settings alone and ends with 1. It also ends
with 1 if something could not be removed, or if the routes could not be read on macOS. A script that checks the exit
code has to expect that. The systemd units ignore this exit code. With an older unit, the service can show as failed
after a clean stop, so install the unit again as above. The service of Homebrew does not run `--cleanup`.

## 0.76.2

### In TUN mode, a stop can take longer if a program of the host hangs

When `tailnetd` ends, it now waits up to 45 seconds until its routes, firewall rules and DNS settings are off the
host. Before, it ended after about 10 seconds and could leave some of them there. Normally a stop still takes a few
seconds. In the rare case that a program such as `ip` hangs, a stop or a restart of the service can take up to
90 seconds.

- **Install the service file again when you upgrade.** An installed file keeps its old time limit, and the service
  manager can then kill `tailnetd` before it is done. What to do depends on how you installed the service:
  - With `tnet install`: run `sudo tnet install` again.
  - On Linux, with a file that you copied yourself, in TUN mode: run
    `sudo cp packaging/systemd/tailnetd-tun.service /etc/systemd/system/tailnetd.service` and
    `sudo systemctl daemon-reload`. Do not copy `tailnetd.service`, because TUN mode does not work with it. Without TUN
    mode, there is nothing to do: that file is the same as before.
  - On macOS, with a file that you copied yourself: stop the service with
    `sudo launchctl bootout system/cloud.tailscaled-rs.tailnetd`. Then install the new program and the new file, and
    load the file, as [packaging/README.md](packaging/README.md) says.
  - With Homebrew: **do not run `sudo tnet install`.** It starts a second `tailnetd` beside the one of Homebrew. Run
    `brew upgrade tailscaled-rs` and `sudo brew services restart tailscaled-rs`. The service file of Homebrew does not
    have the new time limit, so macOS still kills a `tailnetd` that needs more than 20 seconds to stop.
- On macOS without Homebrew, do not replace only the program and restart the service. The new `tailnetd` then runs with
  the old service file, and its next stop, also the one in `sudo tnet install`, still has the old limit of 20 seconds.
- `tnet down` still ends after about 5 seconds. A start after it waits until the old node is done, and `tnet up` and
  `tnet status` say so. `tnet up --timeout` counts that wait.
- A node that is still starting when `tailnetd` ends can still leave settings on the host, as before. The next start
  takes them over or removes them.
- In a container, give the stop enough time too, for example `docker stop -t 90`. Without that, Docker ends a container
  on Linux after 10 seconds.

## 0.76.1

### The `AuthKey` of the config file logs a node in again in two more cases

- **After `tnet logout`, a restart of `tailnetd` logs the node in again** if the config file has an `AuthKey`, as in
  Go. Before, the node stayed logged out. With a config file in use, `tnet logout` now says so. To keep a node logged
  out, remove the `AuthKey` from the file. `"Enabled": false` there works too, but not if the system policy sets
  `AlwaysOn.Enabled`.
- **A new `AuthKey` in the file logs in a node whose login has ended on its control server**, after
  `tnet reload-config`. Before, that needed a restart. Go does not do this. With the same `AuthKey` as before, the
  node stays logged out, as in Go, and the command now says so and what to do. A node that still has its login keeps
  it. After `tnet down`, the first `tnet reload-config` can only start the node, because `tailnetd` does not know yet
  that the login has ended. If `tnet status` then shows `NeedsLogin`, run `tnet reload-config` once more.

### `tnet up` exits with 1 if the node gets no login link

`tnet up` and `tnet login` without an auth key now exit with 1 if no login link comes within 20 seconds and the
node is not connected. Before, they exited with 0, as if the node had come up. The daemon keeps trying after that.
For a node that waits for the approval of an admin, they still exit with 0 and now say so.

A script on a slow network can use `--timeout`, for example `tnet up --timeout 2m`. The command then waits until
the node is connected or the time is over.

## 0.76.0

### A node whose login expires stays logged out

If the login of a node ends on the control server, the node now goes to `NeedsLogin` and stays there until
somebody logs it in, as in Go. This is so if an admin expires the node, and if the login reaches its expiry date.
Before, a node that had joined with an auth key logged in again by itself.

**A server that joined with an auth key and has key expiry on is off the tailnet from its expiry date.** Before
you upgrade, check the date of each such server:

- To see the date, run `tnet whois <tailnet address of the node>` and look at `key-expiry`. Without that line,
  the login has no end.
- To turn the expiry off, use "Disable key expiry" for the node in the Tailscale admin console. On Headscale, set
  a later date with `headscale nodes expire --identifier <id> --expiry <date>`.
- To log a node in again, run `tnet up` and open the link that it prints, or run `tnet up --auth-key <new key>`. It
  stays the same node and keeps its address. Before, `tnet up` gave no link for an expired node and said
  `node key expired`.
- If Tailnet Lock is on, the new login needs an auth key that is signed for it (`tnet lock sign`). If the tailnet no
  longer uses the lock but the node still does, run `tnet lock local-disable`. The login then goes on by itself.
- A restart of `tailnetd` still sends the auth key if `TS_AUTH_KEY` is set or the config file has an `AuthKey`.
  If the server takes that key, the node is logged in again. For the config file it is the same in Go.

**To keep a node out for good, revoke its auth key and also delete the node on the control server.** To expire the
node is not enough if its host still has the key and `tailnetd` restarts. On Headscale 0.28.0, one of the two steps
alone is not enough either, also with Go: a deleted node joins again with a reusable key, and an expired node that is
still in the list is let in again with its revoked key. Tailscale's own server can differ: we did not measure it.

### `tnet up --force-reauth` with an auth key keeps the node

With an auth key, from the command or from `TS_AUTH_KEY`, `tnet up --force-reauth` now keeps the node and its
address, as in Go. Only the node key is new. Before, the control server got a second node with a new address, and
the old one stayed in its list.

- If the server refuses the auth key, run `tnet up`. The node still has its old login.
- To get a new node on purpose, run `tnet logout` and then `tnet up`.

### `TS_AUTH_KEY` is no longer used for a node that has its login

If `TS_AUTH_KEY` is set and the node has a login on its control server, `tnet set`, `tnet reload-config` and
`tnet down` followed by `tnet up` now keep that login. Before, they registered the node again with the key. That
used up a one-time key, and the key of another user added a second node on the server. With a malformed key, the
node went to `NeedsLogin`.

- To log in again with a key, run `tnet up --auth-key <key>`, or `tnet up --force-reauth` for the key in
  `TS_AUTH_KEY`.
- A node without a login still uses `TS_AUTH_KEY`, also if its first start failed. A start of `tailnetd` uses it
  as before, also for a node with a login.
- These commands no longer use `TS_CLIENT_ID`, `TS_CLIENT_SECRET`, `TS_ID_TOKEN` and `TS_AUDIENCE` for such a
  node either.

### Linux: a TUN interface of your own after a crash

This is only for a node in TUN mode on an interface that you made yourself and that stays when `tailnetd` ends. After
a crash, `tailnetd` refused to start until somebody removed its old routes from route table 52. Now the next start
takes them over.

- After a crash of an older version, remove those routes once by hand. The error names the route and gives the
  command.

## 0.75.0

### `tnet reload-config` starts a node that is down

After `tnet reload-config`, a node that is down now starts if the config file does not say `"Enabled": false`.
Before, it stayed down until `tailnetd` restarted. A locked node with a wrong setting in the file can now be
repaired without a restart.

- **A node that was stopped with `tnet down` connects again after a reload**, as in Go. To keep it down, set
  `"Enabled": false` in the config file.
- A node that was logged out stays logged out.
- The `AuthKey` in the file is now used after a reload, if the node has no login on its control server. A node
  that is down and has one there starts with that login and uses no auth key, also not `TS_AUTH_KEY`. So a
  reload does not use up a one-time key of a node that has its login. A restart does, as in Go.
- A login counts only for the server that confirmed it. If the file names another `ServerURL`, the new server
  gets the `AuthKey`, also if the node is running.
- If the system policy sets `LoginURL`, that server gets the `AuthKey` of the config file, also on a reload. The
  policy outranks the `ServerURL` of the file.
- If the settings of the node were lost, it starts only after the file names a `ServerURL`. It then uses the
  `AuthKey`.
- The command still prints `config reloaded` and does not wait for the start. `tnet status` shows whether the
  start worked, and why it failed.
- A SIGHUP to `tailnetd` still tries a failed start again with the settings that the daemon has, and does not
  read the config file. It now uses the auth key of the start that failed, or none if that start used none. While
  the node is starting, it does nothing.

### `tailnetd` starts a node again that went down by itself

The engine of a node can stop long after a start that worked, for example because `ip` could not set the first
routes. Before, `tnet status` still said `Running`, a SIGHUP did nothing, and the node stayed down until
`tailnetd` restarted. Now `tailnetd` starts the node again: after 5 seconds, then after 10, 20 and so on, up to
5 minutes. A node that ran for 5 minutes begins at 5 seconds again. The same goes for a start of the daemon's
own, at boot, after a reload or after a switch, if it failed for a reason that can go away.

- While the node waits, `tnet status` ends with exit code 1. It says that the node is down, why, and when the next
  start comes. A script that takes `NeedsLogin` for "a person must log in" must look at the `Health` list too.
- **The routes, the DNS settings and the firewall rules of the node are not in place during the wait. With an
  exit node, the traffic of the host then goes out directly.** It is the same in Go while `tailscaled` restarts. If
  that must not happen, block it with a firewall rule of your own.
- `kill -HUP` starts the node at once. `tnet down`, `tnet logout`, `tnet switch` and `tnet up` end the wait.
  A `tnet up` that is refused before it changes a setting leaves the next start as planned.
- A wrong setting, a damaged key file or a `tnet up` that fails is not tried again. A refused auth key is not a
  failed start: the node stays up and says why in `tnet status`.

### `tnet switch` connects the profile that you switch to

After `tnet switch <profile>`, the node now connects with that profile, as in Go. Before, it stayed down until
`tnet up`, and on a locked node until `tailnetd` restarted.

- A profile that was stopped with `tnet down` or is logged out stays down. To keep a profile down, run
  `tnet down` in it before you switch away. The always-on policy (`AlwaysOn.Enabled`) starts a stopped profile
  all the same, but not one that is logged out.
- The switch looks at the saved settings of the profile, not at the config file. So the node also connects if the
  file says `"Enabled": false`, as in Go. `tnet reload-config` then stops it.
- The start uses no auth key: not `TS_AUTH_KEY`, and not the `AuthKey` of the config file or the system policy.
  If the profile has no login on its server yet, `tnet reload-config` then uses the `AuthKey` of the config file.
- The command does not wait for the connection. `tnet status` shows it. If the start fails, the switch still
  counts, and the reason is in the answer of the command or in `tnet status`.
- `tnet switch --new` and `tnet login` work as before.

### Eight root certificates are no longer trusted

The list of root certificates that is built into `tailnetd` follows the one of Mozilla for websites. These are no
longer in it: DigiCert Trusted Root G4, QuoVadis Root CA 1 G3 and 3 G3, Buypass Class 2 and Class 3 Root CA,
Certigna Root CA, emSign Root CA C1 and emSign ECC Root CA C3.

For your own control server and DERP relays, `tailnetd` now also trusts the root certificates of the operating
system, as Go does. So such a server with a certificate from one of these authorities still works if the system
trusts that authority. The HTTPS backend of a Tailscale Service is checked against the built-in list only, and is
now refused. Before you upgrade, do one of these:

- Get a certificate from another authority for that server.
- For a control server or a DERP relay, you can also add the root certificate to those of the system. Or put it in
  a PEM file and set `TS_RS_EXTRA_CA_PEM=<path of the file>` in the environment of `tailnetd`. Both also work for a
  private authority. Where to set it: [packaging/README.md](packaging/README.md), section 2c. Then restart
  `tailnetd`.

### Funnel and web Services close some connections

Funnel and Tailscale Services for HTTP or HTTPS answer a request with both `Content-Length` and
`Transfer-Encoding` as before, and then close the connection, as RFC 9112 requires. A client that sends such
requests opens a new connection for the next one. Most clients never send both. A Service for TCP passes the bytes
on, so there the backend decides when the connection closes.

### The Linux firewall lets WireGuard in

In TUN mode with `--netfilter-mode=on`, which is the default, the node now opens its UDP port in the firewall of the
host, as Go does. Its rule comes before the other rules of the `INPUT` chain, so a rule of your own there can no
longer drop these packets. Peers then connect directly more often.

- If that port may be open, you have nothing to do.
- If your own rules must decide, run `tnet set --netfilter-mode=nodivert`. The node then keeps its chains up to date,
  and you add the calls to `ts-input`, `ts-forward` and `ts-postrouting` in the order that you want.
- If you drop incoming packets in an nftables chain of your own, open the port there too.

### A host program that hangs is stopped

In TUN mode the node runs programs such as `ip` and `iptables`. If one of them hangs, the node now stops it after a
time limit. Before, the node waited for it without end.

- If the first routes cannot go in, the node goes down after about 10 seconds and starts again by itself, as above.
  `tnet status` shows it.
- The node takes these programs only from absolute directories in `PATH`. If you wrote your own service file, check
  its `PATH`. Replace a relative directory, `.` or an empty entry with the full path.

### SSH: a rule for all users but root no longer allows root

A rule of the SSH policy with `autogroup:nonroot` let a client log in as root, and as a user that the host does not
have. Now the next rule is tried, as in Go.

- If people log in as root on purpose, add `root` to the `users` of a rule for them before you upgrade. Otherwise you
  have nothing to do.

### SSH: a login shell can outlive its client

When an SSH client leaves or loses its connection, its shell now gets a hangup, as in Go. Before, it was killed. So
`nohup` works, and a shell that ignores the hangup runs on.

- To limit how long such a shell can run, set a session duration (`sessionDuration`) in the SSH policy.
- To stop it at once, end its processes on the host. Taking the access away in the policy stops it only while the
  connection is still open.
- These variables of Go now work in the environment of `tailnetd`: `TS_SSH_LOGIN_GRACE_TIME`,
  `TS_SSH_DISABLE_PTY`, `TS_SSH_IO_DRAIN_TIMEOUT` and `TS_SSH_HUP_ESCALATION`. If one is set there already, check that
  you want what it does. With `TS_SSH_DISABLE_PTY=true`, no SSH session starts.

### New certificates take longer

- `tnet cert` and the first HTTPS connection to a served port take about 30 seconds longer when they need a new
  certificate, because the node waits until the DNS records have spread, as Go does. Check the time limits of your
  scripts.
- If the certificate authority limits how much it issues, `tnet cert` says how long to wait. The node asks nothing
  before that time, so try again after it.
- The node refuses HTTPS connections for a name that the control server has taken away from it.

### DNS: TLS 1.3 for your own nameserver, and search domains

- A custom `https://` nameserver needs TLS 1.3 now, as in Go. If yours has only TLS 1.2, turn on TLS 1.3 before you
  upgrade, or set another nameserver in the DNS settings of the tailnet. Otherwise names that only this server knows
  do not resolve. The public providers need no change.
- Names under a custom search domain now go to the nameservers of the tailnet. Before, the node said that they do not
  exist. If you worked around that, for example with entries in `/etc/hosts`, you can remove them.

### Subnet routers share their capacity between peers

One peer can no longer take all of what a subnet router forwards. The limits per port are gone. All flows
together have room for 3072 TCP connections, and one peer gets at most two thirds of it.

- These connections can take up to 1.5 GiB of memory. On a busy router, keep that much free. `tailnetd` has no setting
  for it.
- Forwarded flows use at most three quarters of the files that `tailnetd` may open. It raises its soft limit by
  itself, so look only at the hard limit: all 3072 connections need 4096 files or more.
- A forwarded UDP flow now keeps the source port of the client if that port is free. If a firewall behind the router
  allows only some source ports, check its rules.

### Taildrop

- An upload that has started now completes, also if the sender loses the permission meanwhile. It ends if no data
  arrives for 5 minutes. To stop one at once, run `tnet down`.
- If the same file is sent again while the first one still waits, it is no longer kept as a second, numbered copy. If
  a script counts the files, change it.

### Servers of your own: login links, DERP certificates and access rules

- The node no longer shows a login link with `http://` if it reaches the control server over `https://`, and the
  login fails. If you run your own control server, make sure that its links start with `https://`. For Headscale, that
  is `server_url`.
- A DERP certificate that is pinned with `sha256-raw:` must be valid today and must name the host in its SAN. If yours
  is not, make a new one before you upgrade, and put its new hash in the DERP map.
- If the access rules from the control server have a rule that the node cannot apply, the node now lets nothing in, as
  in Go. If peers cannot reach a node after the upgrade, look for the rule with `SrcBits` or `Bits` in what your control
  server sends.

## 0.74.0

### The system policy can require an exit node by its ID

`ExitNodeID` in the policy file is now in force. The node sends its traffic through the exit node with that
stable node ID, and `auto:any` picks the best one that `AllowedSuggestedExitNodes` permits. While that exit
node is unknown or gone, the node drops the traffic that belongs to it, as Go does.

- If a policy file already has `ExitNodeID`, check that the exit node exists and is approved before you
  upgrade. Without it the node has no internet access through the tunnel.
- `tnet up` and `tnet set` now refuse `--exit-node` when the policy has `ExitNodeID` or `ExitNodeIP` with any
  value. Set `ExitNode.AllowOverride` to let users choose another exit node.
- `exitNode` in the config file now also takes a stable node ID. Names and addresses work as before. If no node
  has that ID, the exit node with that text as its name is used. If it must be exactly the node with that ID, use
  `ExitNodeID` in the policy file.
- If you go back to 0.73.0 or older while the policy has `ExitNodeID`, the traffic of the node leaves directly,
  without the exit node. An older release does not use that key, and does not know the ID that this one saved.
  Before you go back:
  1. In the policy, replace `ExitNodeID` with `ExitNodeIP`, the tailnet address of the exit node. Do not keep
     both: an older release then uses neither.
  2. Restart `tailnetd` and check that `tnet status` shows this exit node.
  3. Install the older release, and check the exit node again.
- In the library, `Prefs` has a new field `exit_node_id`. Use `Prefs::exit_node_choice` and
  `Prefs::set_exit_node_choice` instead of the single fields.

### A config file locks the node

While `tailnetd` runs with `--config`, users can no longer change the node with `tnet up`, `down`, `login`,
`logout`, `set`, `serve` or `funnel`. The command fails with "can't reconfigure tailscaled when using a config
file; config file is locked", as in Go. Before, the change was accepted and the next start undid it.

- To keep the old behaviour, add `"Locked": false` to the config file.
- To change a locked node, edit the config file and run `tnet reload-config`. That does not start a node that
  is down. To start it, restart `tailnetd`.
- After `tnet switch` on a locked node, the node stays down until you restart `tailnetd`. The restart uses the
  profile that you switched to and the settings of the config file. With `"Enabled": false` in that file, the node
  stays down.
- With `--config optional:<source>`, a source that cannot be read when the daemon starts counts as absent, as in
  Go. The node then runs with its saved settings and is not locked. If the node must not run without the config,
  leave out `optional:`.
- If a locked node lost its settings, it can ask for its control server, as "A profile that lost its settings
  asks for its control server" below describes. It refuses `tnet up --login-server`. Put the server in
  `ServerURL` in the config file and restart `tailnetd`.
- If the key of the node is gone too, the node must also log in. Put an auth key in `AuthKey` in the config file
  before the restart. Or set `"Locked": false` there, restart `tailnetd` and run `tnet up`.
- The node does not ask if the settings file, the key and the file `current-profile` are all missing. It then
  looks like a new installation and connects to Tailscale's default server when the daemon starts. If you use
  another server, always have `ServerURL` in the config file.

### Policy keys without effect are reported

The daemon now logs a warning for each key in the policy file that Go acts on and this daemon does not, such as
`Tailnet`, `PostureChecking` and `LogTarget`. The policy itself works as before.

- Look for `system policy` warnings in the log of `tailnetd` after the upgrade. Do not rely on a key that is
  named there.

### A node in TUN mode has a PeerAPI

A node in TUN mode now serves and advertises its PeerAPI, as in netstack mode. Peers can reach it with
`tnet ping --peerapi`. If the node has a Taildrop directory, peers can also send it files.

- It answers on one TCP port of the tailnet address, between 32768 and 65535. Peers do not reach a program of
  the host that listens on that port of the tailnet address.

### A subnet router forwards traffic

A node with `--advertise-routes` now forwards TCP and UDP to those routes, on every port. Before, it advertised
the routes and dropped the traffic.

- Look at the routes that your nodes advertise (`tnet get advertise-routes`). Peers can now reach these networks
  if the routes are approved and the access rules of the tailnet allow it.
- The node makes these connections itself. The machines there see an address of the node as the source, also
  with `--snat-subnet-routes=false`.
- An exit node still forwards no internet traffic for its peers.

### Settings that cannot be saved are used until the restart

If `tailnetd` cannot save its settings, for example because the disk is full, it now uses them all the same, as
Go does. In 0.73.0 such a command failed halfway: `tnet get` showed the new exit node, but the traffic did not go
through it, and `tnet up` left the node down. A node that was up also did not start with the daemon.

- `tnet up`, `set` and `reload-config` still end with an error and a non-zero exit code. Go exits with 0 there.
  The error matters, because a restart of `tailnetd` brings the old settings back, and that can remove the exit
  node.
- `tnet status` shows a health warning until a save works. After `down` or `logout`, only `tnet status --json`
  shows it. To save again, run the command again. On a node whose config file is locked, run
  `tnet reload-config`. That interrupts the connection of a running node for a moment, also if the file has not
  changed.
- After a `tnet down` that could not be saved, the node is stopped, but it can connect again when `tailnetd`
  restarts. Run `tnet down` again until it reports no error.
- After a `tnet logout` that could not be saved, the key is gone. The node can still log in again at a restart if
  an auth key is in the environment or in the config file. Run `tnet logout` again until it reports no error.
- Two changes are refused if they cannot be saved: a first login, and a move to another control server. Nothing is
  sent then, and a running node keeps its connection. A move to a server that the config file or the system policy
  names needs no save, because the next start finds the server there.
- With `--config`, `tailnetd` still does not start if it cannot save the settings from the config file, as in Go.
  A changed `--tun` is used also if it cannot be saved.

## 0.73.0

### `tnet install` installs the daemon

`tnet install` now installs the `tailnetd` that lies in the same directory as `tnet`. Before, it copied
`tnet` itself to `/usr/local/bin/tailnetd`, and the service could not run.

- If you used `tnet install` before, run it again from a directory that holds both programs.
- It now restarts a service that already runs, so a node loses its connections for a moment.
- The `tailnetd` beside `tnet` must belong to root or to the owner of `tnet`, and other users must not be
  able to change it or its directory. If a group can, the install stops and prints the `chmod g-w` command
  that repairs it. Root's group, the group `admin` on macOS and the private group of the owner are allowed.
  If another user could replace the installed program later, for example the owner of a Homebrew directory,
  the install prints a warning.
- On Linux it needs `systemctl` in `/usr/bin` or `/bin`. On NixOS, declare the service in the configuration
  of the system.
- `tnet uninstall` now also removes `/usr/local/bin/tailnetd`, as Go does on macOS. It leaves a link in
  place. If that file is your only copy of the daemon, save it first.

### `--ssh` is refused where the daemon cannot change the user

The SSH server starts each session as the user that logs in. If the daemon cannot do that, `tnet up` and
`tnet set` now refuse `--ssh` and say why. Before, a daemon under the shipped systemd units accepted
`--ssh`, and then no session started.

- If you want the SSH server with a shipped systemd unit, change the unit as "Tailscale SSH" in
  [packaging/README.md](packaging/README.md) describes.
- A node with a saved `--ssh` still connects, without the SSH server, and `tnet status` says why. On such
  a node `tnet up` and `tnet set` refuse every change until you change the unit or run
  `tnet set --no-ssh`.

### `tnet serve` switches Funnel off

`tnet serve` on a port that has Funnel on now makes the port tailnet-only again, as in Go, and prints
`Removing Funnel for <name>:<port>`. Before, the port stayed public. This applies to every form of
`tnet serve` for a port of the node.

- Run `tnet serve status` and look for ports that are public and should not be. `tnet funnel --https=<port> off`
  makes a port tailnet-only.
- If a script runs `tnet serve` to change the target of a public port, use `tnet funnel` there. If it runs
  `tnet funnel <port> on` before `tnet serve`, change the order.

### Funnel requests are marked as public

For a public Funnel port, the backend now gets the same headers as with Go. Each request carries
`Tailscale-Funnel-Request: ?1` and `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`. The
`Tailscale-*` headers and these `X-Forwarded-*` headers of a public client no longer reach the backend, so
the identity headers of Serve name a tailnet user only.

- Upgrade and restart the daemon if a backend on a Funnel port uses the `Tailscale-User-*` headers to
  decide who a user is.
- A web port that has Funnel on now carries HTTP/1.1 and WebSocket only. Before, any protocol inside TLS
  reached the backend.
- If the daemon cannot reach the backend, a public client gets `502 Bad Gateway`. Before, the connection
  closed.
- The backend of a Service now also gets other `X-Forwarded-*` headers that the client sends, such as
  `X-Forwarded-Port`. Do not trust them.

### Connections and SSH sessions stay open while they are allowed

Serve, Funnel and Services no longer end a connection that is 10 minutes old, and a quiet Tailscale SSH
session no longer ends after 10 minutes.

Turning Funnel off for a port now closes the open public connections of that port. Before, they stayed
open. The same happens to the open connections of a Funnel port, a plain TCP port or a Service port when
you remove it or change its target or handlers. The connections of all other ports stay open, and
`tnet serve drain` still lets the connections of a Service finish. Open tailnet connections to a web port
or a TLS-terminated port of the node also run on after a change, as before. `tnet down` ends them.

- To end quiet SSH sessions, set `TS_SSH_IDLE_TIMEOUT` for the daemon, for example to `30m`. A number
  without a unit means seconds.
- Change a port when a break is acceptable, because its clients must connect again.
- An HTTP connection of Funnel or a Service that waits a minute for its next request ends. Before, it was
  10 minutes. A request that is in progress and an open WebSocket have no limit.
- A connection that one side has closed ends when the other side does not use it for 10 minutes.
- The connections of a Funnel, plain TCP or Service port are now shared fairly between its clients. For
  Funnel, all clients behind one public IPv4 address or in one IPv6 /64 network count as one client. If
  many of your users share an address, some of their connections can be refused at busy times.

### A damaged profile file is reported and kept

Before, the daemon read a damaged `profiles.json` in the state directory as an empty list, and the next
change wrote that list to the disk, so all other profiles were gone from `tnet switch --list`. Now the
file stays as it is. `tnet switch`, `tnet login` and `tnet set --nickname` fail and name the file, and the
node stays connected. `tnet set --nickname` still saves the nickname and the other settings of the same
command. Only the name in the list stays the old one, so run `tnet set --nickname=<name>` again after
the repair.

- To go on, repair the file. If you cannot, move it away and list the profiles again. The prefs and the
  keys are still there. First run `tnet switch --new <id>` with the id in the file `current-profile`,
  unless it is `default`. The answer is `already on profile`, and the active profile is in the list again.
  Then run the same command for each other directory `profiles/<id>` in the state directory.
- If the answer is that a profile already exists, compare its id with the one that you typed. If they are
  exactly the same, the profile is in the list, and you can go on with the next one.
- If the answer names another id, read what it says about upper and lower case. If it says nothing
  about that, the other profile has the id as its nickname: switch to it, run `tnet set --nickname=`, and
  run `tnet switch --new <id>` again. If it says that the two ids are the same profile, the directory
  needs another name. Never rename a directory that the daemon uses:
  1. If that profile is the active one, run `tnet switch default`.
  2. Stop the daemon.
  3. Rename the directory, for example `profiles/DEFAULT` to `profiles/old-default`.
  4. Start the daemon and run `tnet switch --new old-default`.
- The other profiles are in the list without their nicknames. To set one again, switch to the profile
  and run `tnet set --nickname=<name>`.
- Each other `tnet switch --new <id>` disconnects the node and makes that profile the active one. At the
  end, run `tnet switch <id>` for the profile that you want, and then `tnet up`.
- If the daemon cannot read `current-profile`, it no longer starts. Before, it started as the default
  profile, which can be another node. Make the file readable, or write `default` into it to start as the
  default profile.
- If `current-profile` is missing or empty and there is another profile than the default one, or if the
  file holds something that is not a profile id, the daemon starts a new, empty profile, as Go does. The
  node is then not connected. All other profiles are still there: run `tnet switch --list`, then
  `tnet switch <id>` as root, and then `tnet up`. A node that has only the default profile still starts
  without the file.
- To log in on that new profile instead, name the control server: run
  `tnet up --login-server <URL>` with your own server, or with `https://controlplane.tailscale.com` if
  you use Tailscale's. Until the first login, the daemon refuses to connect the new profile without a
  named server, also with an auth key from `TS_AUTH_KEY`, the `--config` file or the system policy. The
  name can also come from `ServerURL` in the `--config` file, `LoginURL` in the policy or
  `TS_CONTROL_URL`.
- The daemon also asks for a named server if the active profile has no login key and its settings
  (`prefs.json`) are missing or damaged, for example after a power failure. Nothing then says which
  server the profile belongs to. A new installation is not affected: its first login works with only an
  auth key, as before.
- An older release did not save the settings of a new profile until you used it. So the daemon can ask
  once for a profile that you made with an older release and never used. Run
  `tnet up --login-server <URL>` as above. Nothing is lost.
- When the daemon starts or tries again by itself, it no longer uses the `AuthKey` of the system policy for
  a profile without a login if another profile has logged in, as Go does at a start. `tnet up` on that
  profile still uses the key.
- An older release does not know that a profile needs a named server, and can send its public key and an
  auth key to Tailscale's. If you use your own server, do this before you go back to one:
  1. Name your server for the daemon: in `LoginURL` in the policy, in `ServerURL` in the `--config` file or
     in `TS_CONTROL_URL`. The policy is used before the config file, and both before a saved server.
     `TS_CONTROL_URL` is used only if no other server is named or saved. It must be a full URL, for example
     `https://hs.example.com`. An older release ignores any other value and uses Tailscale's server.
     The older release must also read the place that you use:
     - `ServerURL`: since 0.41.0.
     - `LoginURL`: since 0.59.0. A release before that can show the policy, but does not use it.
     - `TS_CONTROL_URL` in `/etc/tailnetd/tailnetd-env.txt` (macOS): since 0.57.0.
     - `TS_CONTROL_URL` in `/etc/default/tailnetd` (Linux with systemd): since 0.51.0.
  2. Run `tnet switch <id>` to a profile that has logged in, if there is one. Do not rely on this step
     alone, because a power failure can undo the switch.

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
- The config file of `--config` now applies `NetfilterMode`, `DisableSNAT` and `NoStatefulFiltering`.
  Before, the node logged a warning and ignored them. A `NetfilterMode` other than `on`, `nodivert`,
  `off` or an empty value now stops the config from loading, so check the file before you upgrade.
- If you use a systemd unit of your own, copy the capabilities, the `ExecStartPre` lines and
  `ReadWritePaths=-/run/xtables.lock` from `packaging/systemd/tailnetd-tun.service`. Without the lock file,
  the legacy variant of `iptables` can fail and the node then has no firewall rules. `tnet status` shows
  that as a health message.
- Remove `ProcSubset=pid` from your own TUN unit, as the shipped unit does now. With it, the node has no
  IPv6 address and no IPv6 routes.
- The shipped unit sets `net.ipv4.conf.all.src_valid_mark=1` and does not change it back when the service
  stops, because another VPN on the host can need it. To undo it, set it to 0 or restart the host.
- Do not run this daemon and Go's `tailscaled` on one host at the same time. Both use the same chains.
- With `--netfilter-mode=off` the node removes only the chains that it knows to be its own. If a node in
  `nodivert` mode crashed, its chains can stay. Start the node once with `--netfilter-mode=on`, or remove
  them by hand.

### A profile that lost its settings asks for its control server

A profile has two files: `prefs.json` with its settings, and `node.key.json` with its key. If `prefs.json`
is missing or damaged and the key is still there, the daemon does not know which control server the key
belongs to. Before, the next connection went to Tailscale's server, unless the command, `--config`,
`TS_CONTROL_URL` or the `LoginURL` policy named another one. If you use another server, Tailscale's then got
the public key of the node, and also an auth key from `--config` or `TS_AUTH_KEY`. Now the node stays down,
and `tnet up` asks for the server.

- Run `tnet up --login-server <URL>` with your own server. If you used Tailscale's, name it once:
  `tnet up --login-server https://controlplane.tailscale.com`.
- A node that starts with `--config` can have the server in that file (`ServerURL`). `TS_CONTROL_URL` and the
  `LoginURL` policy are answers too. The daemon does not save `TS_CONTROL_URL`, so it asks again if a later
  start does not have it.
- The daemon cannot see the loss if the settings file, the key and the file `current-profile` are all missing.
  The node then looks like a new installation and connects to Tailscale's default server, unless you name
  another one. It does that at `tnet up`. If it has a `--config` file or the `AlwaysOn.Enabled` policy, it
  does it when the daemon starts. That server gets the new public key, and an auth key if there is one. To
  prevent this, set `TS_CONTROL_URL`, or name your server in the `--config` file or the policy.
- A damaged or cut settings file is still noticed. A node that logged in before 0.73.0 and never used another
  profile has no `current-profile`, and the upgrade does not add it. For such a node it is enough that the
  other two files are missing.
- The daemon asks for as long as the node has this key and no server is named. `tnet up --reset` drops the
  saved server, so give it `--login-server` too. A new key ends this, for example after `tnet logout`.
- The other settings are also gone. `tnet get` shows what the node uses now, so set yours again. It does
  not show all of them: `--tun-name` and `--tun-mtu` are missing there.
- If an older version already saved new settings over the damage, the daemon cannot see the loss. Before
  you connect such a node, look at `control_url` in its `prefs.json`: `null` means that no server is saved.
  The node then uses the `LoginURL` policy or `TS_CONTROL_URL`, and Tailscale's server if neither is set.

### IPv6 subnet routes are advertised

`--advertise-routes` now advertises IPv6 and 4via6 prefixes. Before, the node accepted them, logged a
warning and left them out. Look at the list that `tnet get` shows, and remove the prefixes that you do
not want. In TUN mode the host must also forward IPv6 (`net.ipv6.conf.all.forwarding=1`).

### Moving a running node to another control server

`tnet up` compares the control server that the node uses now with the one that it would use after the
command. It takes `TS_CONTROL_URL` into account, which counts when no server is saved. If the two differ,
a running node refuses the command without `--force-reauth`. That is new in two cases:

- `tnet up --reset` on a node with a saved `--login-server`. Name the server again to keep it.
- `tnet up --login-server=https://controlplane.tailscale.com` on a node whose server comes from
  `TS_CONTROL_URL`.

### The control server can read more from a node

As with Go's client, the control server can now ask a running node for its settings, its network map and
its health messages. The answers hold no private keys. They do hold local settings, such as the
`--operator` user. There is no setting that turns this off, so use a control server that you trust.
`docs/THREAT_MODEL.md` §5.9 has the list.

### Exit nodes

- `--exit-node=auto:any` and `tnet exit-node suggest` pick a node only if it offers both `0.0.0.0/0` and
  `::/0`. You can still select a node that offers only `0.0.0.0/0` by its name or address.
- In TUN mode, `tnet set --exit-node` waits until the host has the routes, for at most 10 seconds. If the
  host refuses them, the command fails and the node keeps the exit node that it used before. The new one
  stays saved.

### Loopback addresses of peers

The node drops packets that a peer sends from a loopback address. If you advertise a route for such an
address, for example `127.0.0.1/32`, to reach a service on that host, this stops working. Let the service
listen on another address of its host, and advertise a route for that address.

### `tnet whois` and programs that use it

- An expired peer is no longer named if the tailnet has an exit node, or a subnet router whose routes
  cover the address of the peer.
- With a port, `whois` also looks at the connections that Serve forwards to this host. If your own program
  accepted the connection at a tailnet address, leave the port out, in `tnet whois` and in the LocalAPI.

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

### `tnet ping` prints Go's lines

`tnet ping` prints the lines of Go's client. The sequence numbers and the summary with the packet loss are
gone. A failure that is not a timeout now stops the run. Change every script that reads the old text.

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

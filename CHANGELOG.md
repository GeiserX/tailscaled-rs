# Changelog

All notable changes to **tailscaled-rs** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Pre-1.0, experimental.** This is a from-scratch Rust system daemon — `tailnetd`
> (the daemon) plus `tnet` (a thin CLI) — built on the `tailscale-rs` engine, adding
> the layer the embeddable engine omits: an IPN-style state machine, persisted
> preferences, and a LocalAPI over a Unix domain socket. The engine refuses to run
> unless `TS_RS_EXPERIMENT=this_is_unstable_software` is set, and so does this daemon.
> Interfaces (LocalAPI, prefs schema, CLI flags) are unstable and may change without
> notice while we are below 1.0. Not affiliated with, endorsed by, or sponsored by
> Tailscale Inc.; "Tailscale" and "WireGuard" are used nominatively only.

## Versioning policy

Releases are driven by [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` → **minor** bump.
- `fix:` → **patch** bump.
- `chore:` / `docs:` / `style:` / `refactor:` / `test:` → no release on their own.
- `build(deps):` → no release on its own either. An engine pin bump that carries engine fixes
  goes in as `fix(deps):`, so the daemon binaries that ship those fixes get a release.
- Because the project is **pre-1.0**, breaking changes may land in a **minor** bump
  (and are called out under **Changed**) rather than forcing a major bump. The major
  version stays at `0` until the LocalAPI, prefs schema, and CLI are declared stable.

## [0.84.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.84.0...v0.84.1) (2027-01-02)


### Bug Fixes

* **tun:** keep the system tunnel when you switch profiles ([#917](https://github.com/GeiserX/tailscaled-rs/issues/917)) ([8b013c9](https://github.com/GeiserX/tailscaled-rs/commit/8b013c941dc1cdc9ac7ceb10742184bdf08622c8))

## [0.84.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.83.0...v0.84.0) (2027-01-02)


### Features

* a service of tnet serve carries WebSocket and redirects, and names the user of the client ([#915](https://github.com/GeiserX/tailscaled-rs/issues/915)) ([007f40b](https://github.com/GeiserX/tailscaled-rs/commit/007f40bfe348b2dc58d49470cdee672837e883fd))
* send the reason of a disconnect to the admin, if the policy asks for one ([#916](https://github.com/GeiserX/tailscaled-rs/issues/916)) ([8c59501](https://github.com/GeiserX/tailscaled-rs/commit/8c595012353b8d895004ce4a11901b768923d0bd))


### Bug Fixes

* **cli:** end nc with the connection, and refuse what Go refuses ([#912](https://github.com/GeiserX/tailscaled-rs/issues/912)) ([e64a1e1](https://github.com/GeiserX/tailscaled-rs/commit/e64a1e18ae2c117e76d91341cbc2c54f89f42aee))
* Funnel and the HTTP proxy switch protocols only when the request allows it ([#913](https://github.com/GeiserX/tailscaled-rs/issues/913)) ([0fbbbdc](https://github.com/GeiserX/tailscaled-rs/commit/0fbbbdcf427564381002904ac3ac73c8dd76d8ec))

## [0.83.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.82.1...v0.83.0) (2027-01-01)


### Features

* **proxy:** let the proxies and nc reach IP addresses, accepted routes and the exit node ([#908](https://github.com/GeiserX/tailscaled-rs/issues/908)) ([c3335f2](https://github.com/GeiserX/tailscaled-rs/commit/c3335f2f2e2588103ed6498223dd03272b2a8fb7))

## [0.82.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.82.0...v0.82.1) (2027-01-01)


### Bug Fixes

* **deps:** keep the exit node closed when a start fails after a crash, with engine 0.75.1 ([#906](https://github.com/GeiserX/tailscaled-rs/issues/906)) ([59b3fc2](https://github.com/GeiserX/tailscaled-rs/commit/59b3fc25073d8909e0b9dd5e5e8d875f92c5dbfd))

## [0.82.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.81.0...v0.82.0) (2027-01-01)


### Bug Fixes

* **logout:** do not reconnect a node by the policy after a logout ([#903](https://github.com/GeiserX/tailscaled-rs/issues/903)) ([bdfee4d](https://github.com/GeiserX/tailscaled-rs/commit/bdfee4d28137821b7e4cec790f8c2f0bf6f4478c))
* **up:** begin a login with TS_AUTH_KEY only at the start of tailnetd or for a tnet up ([#905](https://github.com/GeiserX/tailscaled-rs/issues/905)) ([a5489de](https://github.com/GeiserX/tailscaled-rs/commit/a5489de6c5d21a99514d5a977ce14f1ef1dcc249))

## [0.81.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.80.0...v0.81.0) (2027-01-01)


### Bug Fixes

* **up:** keep the auth key of each login until the control server answers ([#900](https://github.com/GeiserX/tailscaled-rs/issues/900)) ([c84c771](https://github.com/GeiserX/tailscaled-rs/commit/c84c771dfa4d4af05ae5adf6b4dfd39ef86106a6))

## [0.80.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.79.0...v0.80.0) (2026-12-31)


### Features

* **deps:** renew certificates when the CA says so, with engine 0.75.0 ([#899](https://github.com/GeiserX/tailscaled-rs/issues/899)) ([73b0711](https://github.com/GeiserX/tailscaled-rs/commit/73b07115317725f6a3a2aa9d768547cc153695ff))
* **status:** show the WireGuard protocol of a peer in status --json ([#892](https://github.com/GeiserX/tailscaled-rs/issues/892)) ([2555ece](https://github.com/GeiserX/tailscaled-rs/commit/2555ecead2bca1dedf3e6021c1a58a07b4a1ee83))


### Bug Fixes

* **daemon:** keep settings and node key in order on the disk ([#898](https://github.com/GeiserX/tailscaled-rs/issues/898)) ([ae13a44](https://github.com/GeiserX/tailscaled-rs/commit/ae13a4430a53c69c38615332cf851c2ae147d622))

## [0.79.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.78.0...v0.79.0) (2026-12-31)


### Bug Fixes

* **config:** keep the AuthKey of the config file until the control server answers ([#895](https://github.com/GeiserX/tailscaled-rs/issues/895)) ([2cf8b03](https://github.com/GeiserX/tailscaled-rs/commit/2cf8b03e103b015506f817d84f108136f5fe616f))
* **profiles:** do not disconnect the node when a switch or login cannot save ([#893](https://github.com/GeiserX/tailscaled-rs/issues/893)) ([0d35c32](https://github.com/GeiserX/tailscaled-rs/commit/0d35c321330a2ea3034d029af44a8c07b05210d2))
* **up:** do not lock a node out of its new tailnet with the lock of the old one ([#896](https://github.com/GeiserX/tailscaled-rs/issues/896)) ([f24b0be](https://github.com/GeiserX/tailscaled-rs/commit/f24b0be8853d5b0371f7190aa61cd74d61533bda))

## [0.78.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.77.0...v0.78.0) (2026-12-31)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md) says what to do.

- **[The first use after the upgrade orders one more certificate](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#certificates-are-kept-on-disk).** The node now keeps its TLS certificates for `tnet cert` and `tnet serve --https` on disk, but the old one was only in memory. Let's Encrypt gives 5 in 7 days for the same names. So do not upgrade a node with HTTPS right after many restarts: at the limit, its HTTPS ports do not work for up to 34 hours. The files that `tnet cert` wrote stay valid.
- **[The state directory must be writable for certificates](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#certificates-are-kept-on-disk).** If the node cannot use the folder `certs` in it, the node still connects but gets no certificate, and the log names the path. The service files of this project need no change.
- **[On a full disk, a new certificate is only in memory](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#certificates-are-kept-on-disk).** HTTPS works until the node stops, and the log has a warning. Each restart then orders one more certificate, so free the disk before you restart the node.
- **[Private keys stay on disk](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#certificates-are-kept-on-disk)** after `tnet logout` and after the end of a profile, as in Go. A backup of the state directory has them too.
- **[The node tells the control server more](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#the-node-tells-the-control-server-more).** Go's client sends the same facts, and an admin of the tailnet can see them. Examples are the exit node in use, `--shields-up`, that the state is not encrypted, and the model of the device.
- **[In TUN mode on Linux, the firewall lets `100.64.0.0/10` reach the UDP port of the node](https://github.com/GeiserX/tailscaled-rs/blob/v0.78.0/UPGRADING.md#in-tun-mode-on-linux-the-firewall-lets-100640010-reach-the-udp-port),** as Go does, because some providers give their customers such addresses. All other ports stay closed for them. With `--netfilter-mode=off` nothing changes.

### Features

* **deps:** keep certificates across restarts with engine 0.74.0 ([#889](https://github.com/GeiserX/tailscaled-rs/issues/889)) ([d7a31e3](https://github.com/GeiserX/tailscaled-rs/commit/d7a31e34437988e78acaaec64ffc673542c8e15e))

## [0.77.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.76.2...v0.77.0) (2026-12-31)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.77.0/UPGRADING.md) says what to do.

- **[In TUN mode on Linux, install the service file again](https://github.com/GeiserX/tailscaled-rs/blob/v0.77.0/UPGRADING.md#in-tun-mode-on-linux-the-node-also-sets-dns-without-systemd-resolved).** On a host without systemd-resolved, the node now uses the DNS settings of the tailnet, as Go does. The systemd unit that you installed before does not allow that: the node still works with it, but the host does not get the DNS settings. Run `sudo tnet install`, or copy the new unit. To keep your unit, open the folders for it with `sudo systemctl edit tailnetd`, as UPGRADING.md shows. **With Homebrew, do not run `sudo tnet install`:** it starts a second `tailnetd`. Upgrade with `brew` as before. To keep the DNS settings of the host as they are, run `sudo tnet set --accept-dns=false`. If `tailnetd` crashes on such a host, names do not resolve until the old settings are back. The systemd unit sees to that by itself. Without the unit, start `tailnetd` again as root or run `sudo tailnetd --cleanup`.
- **[The new unit opens `/etc`](https://github.com/GeiserX/tailscaled-rs/blob/v0.77.0/UPGRADING.md#in-tun-mode-on-linux-the-node-also-sets-dns-without-systemd-resolved).** This has a cost: a `tailnetd` that somebody takes over can change the files in `/etc`, and so take over the host. If your host uses systemd-resolved, you can close `/etc` again: a comment in the unit says how. The unit for a node without TUN mode stays closed.
- **[`tailnetd --cleanup` can end with 1](https://github.com/GeiserX/tailscaled-rs/blob/v0.77.0/UPGRADING.md#tailnetd---cleanup-puts-more-back-and-can-end-with-1).** In a build with TUN and as root, it now also removes the DNS settings that a killed `tailnetd` left on the host, and on macOS its routes into a `utun` that is gone. It ends with 1 if it could not remove something, if it could not read the routes on macOS, or if Go's `tailscaled` runs on the same host. A script that checks the exit code has to expect that. With an older unit, the service can show as failed after a clean stop, so install the unit again.

### Features

* **tun:** set the DNS of Linux hosts without systemd-resolved ([#887](https://github.com/GeiserX/tailscaled-rs/issues/887)) ([78e9b03](https://github.com/GeiserX/tailscaled-rs/commit/78e9b036d290d6ee3cbf236d9ac6c516d35bfa41))


### Bug Fixes

* **daemon:** end in order on a stop signal during the start at boot ([#885](https://github.com/GeiserX/tailscaled-rs/issues/885)) ([3dc292a](https://github.com/GeiserX/tailscaled-rs/commit/3dc292a0252eb86aba6c9158016eb6a8b28ceda5))

## [0.76.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.76.1...v0.76.2) (2026-12-30)


### Before you upgrade

This change can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.2/UPGRADING.md) says what to do.

- **[In TUN mode, install the service file again](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.2/UPGRADING.md#in-tun-mode-a-stop-can-take-longer-if-a-program-of-the-host-hangs).** `tailnetd` now waits up to 45 seconds at its end until its network settings are off the host. The service file that you installed before can end it sooner. If you installed the TUN unit for systemd or the launchd file, install it again: run `sudo tnet install`, or copy the new file. **With Homebrew, do not run `sudo tnet install`:** it starts a second `tailnetd`. Upgrade with `brew` as before.

### Bug Fixes

* **daemon:** wait until the network settings are off the host at the end ([#884](https://github.com/GeiserX/tailscaled-rs/issues/884)) ([7c29535](https://github.com/GeiserX/tailscaled-rs/commit/7c295356f7b1719a6bef889978a72eed57d31062))
* do not connect a node that its user has just left down ([#882](https://github.com/GeiserX/tailscaled-rs/issues/882)) ([0133f8f](https://github.com/GeiserX/tailscaled-rs/commit/0133f8f26a1d2be90126cd401ea8b2dcd67f8e5f))

## [0.76.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.76.0...v0.76.1) (2026-12-30)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.1/UPGRADING.md) says what to do for each one.

- **[A node that you logged out can log in again](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.1/UPGRADING.md#the-authkey-of-the-config-file-logs-a-node-in-again-in-two-more-cases).** If the config file has an `AuthKey`, a restart of `tailnetd` after `tnet logout` now logs the node in, as in Go. To keep it logged out, remove the `AuthKey` from the file.
- **[A new `AuthKey` works after a reload](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.1/UPGRADING.md#the-authkey-of-the-config-file-logs-a-node-in-again-in-two-more-cases).** If the control server has ended the login of a node, `tnet reload-config` with a new `AuthKey` in the file now logs it in. Before, that needed a restart.
- **[`tnet up` can now fail in a script](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.1/UPGRADING.md#tnet-up-exits-with-1-if-the-node-gets-no-login-link).** Without an auth key, `tnet up` and `tnet login` now exit with 1 if no login link comes within 20 seconds and the node is not connected. Before, they exited with 0. On a slow network, use `--timeout`.

### Bug Fixes

* **daemon:** use the AuthKey of the config file after a logout or an expiry ([#878](https://github.com/GeiserX/tailscaled-rs/issues/878)) ([518c778](https://github.com/GeiserX/tailscaled-rs/commit/518c7784716ef1caadb869f9d558d041242f5361))
* do not report success before the node is connected ([#881](https://github.com/GeiserX/tailscaled-rs/issues/881)) ([6aa4051](https://github.com/GeiserX/tailscaled-rs/commit/6aa405198ea68cf4c812bf7a542ee86a75a01df0))

## [0.76.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.75.0...v0.76.0) (2026-12-30)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.0/UPGRADING.md) says what to do for each one.

- **[A node whose login expires stays offline](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.0/UPGRADING.md#a-node-whose-login-expires-stays-logged-out).** Before, a node that had joined with an auth key logged in again by itself. Now it is off the tailnet from its expiry date, or when an admin expires it, until somebody logs it in. A restart of `tailnetd` that has an auth key can log it in too. Check the expiry date of your servers before you upgrade. The new login keeps the node and its address.
- **[`tnet up --force-reauth` with an auth key keeps the node](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.0/UPGRADING.md#tnet-up---force-reauth-with-an-auth-key-keeps-the-node).** Before, it made a second node with a new address. To get a new node on purpose, run `tnet logout` and then `tnet up`.
- **[`TS_AUTH_KEY` no longer replaces a login](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.0/UPGRADING.md#ts_auth_key-is-no-longer-used-for-a-node-that-has-its-login).** `tnet set`, `tnet reload-config` and `tnet down` followed by `tnet up` keep the login of the node. To log in again with a key, run `tnet up --auth-key <key>`.
- **[Linux: old routes after a crash](https://github.com/GeiserX/tailscaled-rs/blob/v0.76.0/UPGRADING.md#linux-a-tun-interface-of-your-own-after-a-crash).** On a TUN interface that you made yourself, the next start now takes over the routes that a crash left. After a crash of an older version, remove them once by hand.

### Features

* **daemon:** log an expired node in again as the same node ([79b2612](https://github.com/GeiserX/tailscaled-rs/commit/79b2612ef2078d0a597f7c1ca48977eda50be4a2))
* **engine:** move to the engine's 0.72.0 ([90f94c7](https://github.com/GeiserX/tailscaled-rs/commit/90f94c708f59a68483bd7ed5fa1c35e0b3e5051d))


### Bug Fixes

* **daemon:** keep a node logged out when its login expires ([4209a9b](https://github.com/GeiserX/tailscaled-rs/commit/4209a9b893f1f8896c3b3586a2c006412f875480))
* **daemon:** keep the login of a node when it gets a new device ([7e2d179](https://github.com/GeiserX/tailscaled-rs/commit/7e2d17925e8ee0d926f1f927bbd81cda25303d8a))
* **daemon:** keep the node on `up --force-reauth` with an auth key ([32ec1d9](https://github.com/GeiserX/tailscaled-rs/commit/32ec1d9c2dbb23d7e86c187a4e9fb718a61ca062))

## [0.75.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.74.0...v0.75.0) (2026-12-29)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md) says what to do for each one, and lists some smaller ones.

- **[A reload connects a stopped node](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#tnet-reload-config-starts-a-node-that-is-down).** After `tnet down`, a `tnet reload-config` now connects the node again. To keep it down, set `"Enabled": false` in the config file.
- **[A switch connects the profile](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#tnet-switch-connects-the-profile-that-you-switch-to).** To keep a profile down, run `tnet down` in it before you switch away.
- **[SSH as root needs a rule that names root](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#ssh-a-rule-for-all-users-but-root-no-longer-allows-root).** A rule with `autogroup:nonroot` let a client log in as root. It no longer does. If people log in as root on purpose, add `root` to a rule for them.
- **[The node opens its UDP port](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#the-linux-firewall-lets-wireguard-in).** In TUN mode on Linux, its rule comes before your own `INPUT` rules. If yours must decide, use `--netfilter-mode=nodivert`.
- **[Eight root certificates are gone](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#eight-root-certificates-are-no-longer-trusted).** Check this if a control server, a DERP relay or the HTTPS backend of a Service has a certificate from one of these authorities.
- **[Your own `https://` nameserver needs TLS 1.3](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#dns-tls-13-for-your-own-nameserver-and-search-domains).** With only TLS 1.2, names that only this server knows no longer resolve.
- **[Checks of your own servers are stricter](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#servers-of-your-own-login-links-derp-certificates-and-access-rules).** A login link with `http://` is refused if the server is reached over `https://`. A pinned DERP certificate must be valid and name its host. If the node cannot apply an access rule, it lets nothing in.
- **[A node that went down starts again](https://github.com/GeiserX/tailscaled-rs/blob/v0.75.0/UPGRADING.md#tailnetd-starts-a-node-again-that-went-down-by-itself).** During the wait, the routes and firewall rules of the node are gone, and the traffic for an exit node goes out directly.

### Features

* **engine:** move to the engine's 0.71.0 ([5c614eb](https://github.com/GeiserX/tailscaled-rs/commit/5c614eb695ef05100fee2a7a0acef242e0c1c3aa))


### Bug Fixes

* **daemon:** keep the auth key of a failed start for its retry ([509ab4b](https://github.com/GeiserX/tailscaled-rs/commit/509ab4bab0cdee15fc76ea02ec5b00fe4eeaf644))
* **daemon:** leave a node alone that is starting when a SIGHUP comes ([03b44cb](https://github.com/GeiserX/tailscaled-rs/commit/03b44cb649e8dc3318a29c93aa70426b3d00f698))
* **daemon:** start a node again whose engine ended by itself ([e54fc61](https://github.com/GeiserX/tailscaled-rs/commit/e54fc6179633c06ea7bad7a2dae110b04cbe37d7))
* **reload-config:** count a login only for its own server ([f41cbb1](https://github.com/GeiserX/tailscaled-rs/commit/f41cbb12ba002025645471f791b01b3d52d109d9))
* **reload-config:** send the key to a new server at once ([4a0b056](https://github.com/GeiserX/tailscaled-rs/commit/4a0b056ce481d53f4aea5dc3e9ca44ac8cec301f))
* **reload-config:** start a node that is down ([4511bc6](https://github.com/GeiserX/tailscaled-rs/commit/4511bc6daac7c843935ab5408a9848e59a868a94))
* **status:** show the state and the addresses of the exit node in the JSON status ([cd5ee8b](https://github.com/GeiserX/tailscaled-rs/commit/cd5ee8b769e8a4f66a59ea96ea3aab44c8976c47))
* **switch:** connect the profile that the node switches to ([#869](https://github.com/GeiserX/tailscaled-rs/issues/869)) ([54f2bce](https://github.com/GeiserX/tailscaled-rs/commit/54f2bce7d62ce2e4914bcc866c4b878a35f26241))

## [0.74.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.73.0...v0.74.0) (2026-12-28)


### Before you upgrade

These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md) says what to do for each one.

- **[The system policy can require an exit node](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md#the-system-policy-can-require-an-exit-node-by-its-id).** `ExitNodeID` in the policy file is now in force. If that exit node does not exist or is not approved, the node has no internet access through the tunnel. Users can no longer choose an exit node if the policy names one, unless it has `ExitNode.AllowOverride`. Before you go back to 0.73.0 or older, follow the steps in UPGRADING.md. Otherwise the traffic leaves without the exit node.
- **[A config file locks the node](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md#a-config-file-locks-the-node).** While `tailnetd` runs with `--config`, commands such as `tnet up`, `down`, `set` and `logout` are refused. Add `"Locked": false` to the config file to keep the old behaviour.
- **[A subnet router forwards traffic](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md#a-subnet-router-forwards-traffic).** A node with `--advertise-routes` now forwards TCP and UDP to those networks. Before, it dropped that traffic. Check which routes your nodes advertise.
- **[A node in TUN mode has a PeerAPI](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md#a-node-in-tun-mode-has-a-peerapi).** It answers on one TCP port of the tailnet address. If the node has a Taildrop directory, peers can now send it files.

### Settings that cannot be saved

0.73.0 is affected. If `tailnetd` could not save its settings, for example because the disk was full, a command stopped halfway:

- `tnet get` showed a new exit node, but the traffic did not go through it.
- `tnet up` left the node down, and a node that was up did not start with the daemon.

The daemon now uses the new settings all the same, as Go does. The command still ends with an error, because a restart brings the old settings back. A health warning stays until a save works.

After a `tnet down` or `tnet logout` that reports this error, run the command again until it reports none. Until then, a restart can connect the node again. [UPGRADING.md](https://github.com/GeiserX/tailscaled-rs/blob/v0.74.0/UPGRADING.md#settings-that-cannot-be-saved-are-used-until-the-restart) has the details and the exceptions.

### ⚠ BREAKING CHANGES

* **policy:** the library type `Prefs` has a new field, `exit_node_id`. Code that builds `Prefs` with all its fields must add it. `Prefs::exit_node_choice` and `Prefs::set_exit_node_choice` read and change the exit node.

### Features

* **config:** read the config from the user data of an EC2 instance ([9ca26c9](https://github.com/GeiserX/tailscaled-rs/commit/9ca26c9326690092f0b85437dc232b656860c8f7))
* **config:** refuse changes by users while a config file is in use, as Go does by default ([a637730](https://github.com/GeiserX/tailscaled-rs/commit/a6377305cb855c85d06f5b729fd193b8669a020e))
* **policy:** use the exit node that the system policy or the config names by ID ([cc596c1](https://github.com/GeiserX/tailscaled-rs/commit/cc596c189fc5ba9db3fd1c5ef0b1b8945eb5207c))
* **policy:** warn about each policy key that has no effect on this daemon ([9feb3c0](https://github.com/GeiserX/tailscaled-rs/commit/9feb3c07283115fb53a45c45d6e61b7a0ab85e1e))
* **tun:** serve the PeerAPI in TUN mode, so that peers can use it as in netstack mode ([447fcde](https://github.com/GeiserX/tailscaled-rs/commit/447fcdee0ab800607574a31b6a653529c4c77652))


### Bug Fixes

* **prefs:** use new settings also when they cannot be saved ([111388f](https://github.com/GeiserX/tailscaled-rs/commit/111388f4a2bdfefde45da235c0d37f31fc3950fa))
* **routes:** forward the traffic for the subnet routes that the node advertises ([d9ed7f9](https://github.com/GeiserX/tailscaled-rs/commit/d9ed7f972670fd60c92dc991ac79a5fbd67be9b1))
* start with --tun if the settings cannot be saved ([cf91d76](https://github.com/GeiserX/tailscaled-rs/commit/cf91d768156876c98d9c34a451b89c2fd1996ede))

## [0.73.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.72.0...v0.73.0) (2026-12-27)


### A node that lost its settings now asks for its control server

This matters if you use your own control server.

A profile has a settings file and a key file. Before this release, if the settings were missing or damaged, for example after a power failure, the daemon connected to Tailscale's default server. That server then got the public key of the node. It also got the auth key, if one came from `--config`, `TS_AUTHKEY` or `TS_AUTH_KEY`. Private keys were not sent.

#### Fixed in 0.73.0

- If the settings of a profile are missing or damaged, the node stays down until you name its control server. There is one exception: see "a node that lost everything" below.
- The same applies if the daemon no longer knows which profile was active and starts a new one.
- After a power failure while the daemon starts or makes such a profile, or during the first connection of a new profile, the daemon now asks in more cases.

To connect again, run `tnet up --login-server <URL>`. `UPGRADING.md` has the details.

An older release does not have this protection. Before you go back to one, name your control server for the daemon, as `UPGRADING.md` describes.

#### Not fixed in 0.73.0

The settings and the key are still two files. The power can fail just after you change the control server of a profile. The disk can then keep the new version of one file and the old version of the other. Both files are valid, so the daemon cannot see the problem. Earlier releases have the same limit. These four cases are known:

1. You log out or log in again, and connect to another server with a new key. If only the settings go back to the old version, the new public key can go to the earlier server. So can an auth key from `--config` or the environment. The earlier server can be Tailscale's default one.
2. The same change, but only the key goes back to the old version. The public key of the old node can then go to the new server.
3. An older release logged the profile out from Tailscale's default server, and after the upgrade you connect it to your own server for the first time. If only the settings go back, the new public key and an auth key can go to the default server, as in case 1.
4. The configuration file names one server, and your first `tnet up` names another one. If only the settings go back, the new public key and an auth key can go to the server in the configuration file.

The private key of the node is not sent in any of these cases. The sensitive part is the auth key, because it is a secret. In cases 1, 3 and 4, an auth key from `--config` or the environment can go to the wrong server. In cases 1 and 3, that server can be Tailscale's default one. In case 2, only the public key of the old node goes to a server that it was not made for.

**A node that lost everything.** If a node only ever had one profile, and both its settings and its key are gone, it looks like a new installation. It then connects to Tailscale's default server, unless you name another one. That server gets the new public key, and an auth key if there is one. Set `TS_CONTROL_URL`, or name your server in the `--config` file or the policy, to prevent this.

If you use your own server, you can set `TS_CONTROL_URL` to its URL in the environment of `tailnetd`. It must be a valid URL, because the daemon ignores another value. The daemon uses this server when the profile has no saved one and no `LoginURL` policy is set. If the old settings name no server, nothing then goes to the default server. A saved server is used before `TS_CONTROL_URL`, so this does not help if the old settings name another server.

After a power failure during such a change, look at `control_url` in the `prefs.json` of the profile. `null` means that no server is saved. If the value is wrong, run `tnet up --force-reauth --login-server <URL>`. The node then gets a new key and uses the named server. If the profile has other settings, `tnet` first prints the full command to use. The node can connect by itself when the daemon starts, so this check can come too late.

### ⚠ BREAKING CHANGES

* **router:** a Linux node in TUN mode now manages the ts-* firewall chains. `tnet set --netfilter-mode=off` keeps the old behaviour. A TUN host needs iptables or nft for every other mode.
* **lock:** `tnet lock init` needs the keys to trust, this node's included, as `tailscale lock init` does.

### Features

* **captive:** ask the relays whether a login page is in the way ([cf016fc](https://github.com/GeiserX/tailscaled-rs/commit/cf016fccb1a32c9415b2afe807a87fd3725d5b56))
* **debug:** print the control knobs ([2584505](https://github.com/GeiserX/tailscaled-rs/commit/2584505b3ece8170f31e99e2b7e660b35e6bbf04))
* **deps:** follow the engine to capability version 152 and keep nodes up through control outages ([7dbd310](https://github.com/GeiserX/tailscaled-rs/commit/7dbd31036a375434da2c7b0cf4f2b79e98ce8c78))
* **exit-node:** list exit nodes by country and city ([1f6a096](https://github.com/GeiserX/tailscaled-rs/commit/1f6a096b273fb02036edf4469a0d2987549be7d4))
* **ipn:** keep the node connected during up --force-reauth ([cc1df90](https://github.com/GeiserX/tailscaled-rs/commit/cc1df901fa11a172a91205f88016a9279e37810d))
* **localapi:** answer derpmap, user-profile, cert-status and the netmap ([ef93657](https://github.com/GeiserX/tailscaled-rs/commit/ef936576580d33e1f9530650f6feb0125a507933))
* **lock:** add the commands that change Tailnet Lock ([947c5aa](https://github.com/GeiserX/tailscaled-rs/commit/947c5aa56dfd14e4c2baf93d7002b9bcde7a8365))
* **netcheck:** report UDP, addresses and port mapping, from a chosen address ([bb9b827](https://github.com/GeiserX/tailscaled-rs/commit/bb9b8272c4a7d00af2105ff63465459b02628cac))
* **ping:** send TSMP and PeerAPI pings and print Go's lines ([2ba74dd](https://github.com/GeiserX/tailscaled-rs/commit/2ba74dd916f664d28f2711dad70e8b4c4ce7d8fa))
* **routecheck:** show which routers of a shared route answer ([593cf8b](https://github.com/GeiserX/tailscaled-rs/commit/593cf8b01367ec31f8af9ddffe2e772abd0a83ba))
* **router:** manage the Linux firewall as Go does ([e20ad49](https://github.com/GeiserX/tailscaled-rs/commit/e20ad49c751c8c4e60d1e9c1975f04423a2c72d4))
* **up:** retry the exchange of OAuth and identity tokens ([cd04da6](https://github.com/GeiserX/tailscaled-rs/commit/cd04da6d5af74be84f8178e59734e0c41f1a3553))
* **watch:** send engine counters, client versions and WireGuard session states ([452d9dd](https://github.com/GeiserX/tailscaled-rs/commit/452d9dd99a9ef10230c5eca3a406f175d67e3bf1))


### Bug Fixes

* **auth:** read all groups of a user for the macOS admin check ([2ee30f2](https://github.com/GeiserX/tailscaled-rs/commit/2ee30f21c88aa1370a176100a1807677cd177338))
* **captive:** drop a portal result when the device was replaced ([9a1d6a2](https://github.com/GeiserX/tailscaled-rs/commit/9a1d6a244404d6795fdbc4bb492613a05d379c8d))
* clean up finished connections and wait after a failed accept ([de6c53b](https://github.com/GeiserX/tailscaled-rs/commit/de6c53b035fb504f2a837419f0eca1602cdcf888))
* **cli:** accept the lowest 64-bit number where Go does ([e913c5e](https://github.com/GeiserX/tailscaled-rs/commit/e913c5ec9aac5ef0e50d278c56edc86ea3af2837))
* **cli:** read --auth-exchange-attempts as Go does ([b4f124f](https://github.com/GeiserX/tailscaled-rs/commit/b4f124f48f80a74c9708e83dbc91e7d6ef3c1f90))
* **cli:** show the lock secrets unless the daemon refused the caller ([8456c59](https://github.com/GeiserX/tailscaled-rs/commit/8456c5938c434e543843ed17e0dbc6b88486ccce))
* **cli:** warn about an exit node without source NAT when routes change ([4a60881](https://github.com/GeiserX/tailscaled-rs/commit/4a60881464cb771c8d253fd6d0685521ff63d4b5))
* **config:** stop saying that TUN mode has no exit node ([7524e0c](https://github.com/GeiserX/tailscaled-rs/commit/7524e0c5e17d98d62aa87df01dcbd4d38b0c89ee))
* **daemon:** do not report a raise of the file limit that did not happen ([74fc868](https://github.com/GeiserX/tailscaled-rs/commit/74fc868b75e2d3531473f4c0f1e85000b220c94c))
* **daemon:** do not stop in the middle of saving a finished login ([7a567ea](https://github.com/GeiserX/tailscaled-rs/commit/7a567eab7771bee68f9c914647807fb0bddba8b5))
* **daemon:** do not wait for systemd when no thread can start ([10317cd](https://github.com/GeiserX/tailscaled-rs/commit/10317cd4b1abf1e400505219001e9a1e4540961c))
* **daemon:** go on when a thread cannot start ([fdfe78b](https://github.com/GeiserX/tailscaled-rs/commit/fdfe78b435ee051eb4517decd366e9ed9c6f63b7))
* **daemon:** keep running when a peer closes its connection ([32590b9](https://github.com/GeiserX/tailscaled-rs/commit/32590b9bf998f24c5fe936c5463dc03d408c9907))
* **daemon:** keep running when nobody reads its log and its errors ([8183332](https://github.com/GeiserX/tailscaled-rs/commit/8183332d3fe120204266c6b21d5bba688665fb6e))
* **daemon:** keep serving while the ready message waits for systemd ([9d2ce7a](https://github.com/GeiserX/tailscaled-rs/commit/9d2ce7a8bb5829019b11ef0b50a17e17fca551f3))
* **daemon:** raise the limit of open files at the start, as Go does ([6a4c972](https://github.com/GeiserX/tailscaled-rs/commit/6a4c97205100ff77632d0f2d7551fff99d605329))
* **daemon:** stop even if a login record cannot be saved ([469abd5](https://github.com/GeiserX/tailscaled-rs/commit/469abd500a57478e511f0f7534feeb62395a5fc1))
* **daemon:** tell systemd that the daemon is up when its socket is open ([79a239d](https://github.com/GeiserX/tailscaled-rs/commit/79a239d1aa716002a636abafddc6603407e7f431))
* **debug:** print Go's empty DERP map before the first network map ([73a496c](https://github.com/GeiserX/tailscaled-rs/commit/73a496c31c2d5e55308cef2c523885a72651aaf4))
* **deps:** take the engine's safe firewall takeover on Linux ([1795651](https://github.com/GeiserX/tailscaled-rs/commit/179565148031dc766d203a1fa55503181437ac0c))
* **exit-node:** apply the rest of a set and retry when the host refuses the exit node ([0996d71](https://github.com/GeiserX/tailscaled-rs/commit/0996d719b6a8207e74f934a9781a4587ba4513c1))
* **exit-node:** bound and report a change that the host routes refuse ([aa1dea2](https://github.com/GeiserX/tailscaled-rs/commit/aa1dea21b4641e0889b4a73f03eeb45aca744fe7))
* **exit-node:** do not keep a refresh after automatic selection is turned off ([cfd57bc](https://github.com/GeiserX/tailscaled-rs/commit/cfd57bc81d98c20869df118f99edec1816bbbb94))
* **exit-node:** do not wait for the suggestion loop's change under the backend lock ([cbbfac9](https://github.com/GeiserX/tailscaled-rs/commit/cbbfac985d4fc71125ac20a1f00044c5e0f0f992))
* **exit-node:** keep a finished change and its trigger when the loop gives way ([22f7bb8](https://github.com/GeiserX/tailscaled-rs/commit/22f7bb82a43d09b0e0e4d19d4bb89a1d70bcc602))
* **exit-node:** repeat a suggestion that gave way to the backend ([3f5333c](https://github.com/GeiserX/tailscaled-rs/commit/3f5333c57336e58e55dcec20aba872bc2b88366b))
* **exit-node:** show Go's pick for a country with equal exit nodes ([0ee769d](https://github.com/GeiserX/tailscaled-rs/commit/0ee769dda201dc6e6000ff07d00785de503261f6))
* **file:** let one rule decide who can receive a file ([c688bff](https://github.com/GeiserX/tailscaled-rs/commit/c688bff8b497d2af3edd7d6431d3106478fa7e7d))
* **file:** send to a peer that takes files over IPv6 only ([7117648](https://github.com/GeiserX/tailscaled-rs/commit/711764863126641843220a7689ac947cc738a083))
* **funnel:** give identity headers to tailnet clients only, as in Go ([e656a06](https://github.com/GeiserX/tailscaled-rs/commit/e656a0631e89bf494fedece090a3cc0d6c299cee))
* **funnel:** keep every Funnel port public, each with its own backend ([48b464a](https://github.com/GeiserX/tailscaled-rs/commit/48b464a86f44c0657bf72197d7e73deaaa34cb1b))
* **hardening:** do not lock memory where a limit can abort the daemon ([1742af7](https://github.com/GeiserX/tailscaled-rs/commit/1742af730c61d8c0bcd186ecdf167a36f6fa48a0))
* **homebrew:** ignore build metadata when the formula check compares versions ([44dfbe8](https://github.com/GeiserX/tailscaled-rs/commit/44dfbe82b1b2acf0105a83089c281fca4e3e9078))
* **homebrew:** install the current release, and notice when it is old ([0ec16e5](https://github.com/GeiserX/tailscaled-rs/commit/0ec16e5045c623eeb48c69cf3bb0e1ec0eb611b2))
* **homebrew:** put prereleases in the order of SemVer ([9a4a954](https://github.com/GeiserX/tailscaled-rs/commit/9a4a9546313255a46f13847ee75c7d1006864346))
* **install:** install the daemon, and keep the old version if a step fails ([dd18718](https://github.com/GeiserX/tailscaled-rs/commit/dd18718c7a473aa152d456214c17bf258cb9cfe3))
* **install:** name each failed step, and keep the program while its unit stays ([98713a8](https://github.com/GeiserX/tailscaled-rs/commit/98713a8d325d9a3d2e65e784b2d73fd2b53b05f1))
* **install:** refuse a daemon that a group of users can change ([9c533a4](https://github.com/GeiserX/tailscaled-rs/commit/9c533a471f0741ae1dcd3da67380c76d9c3b9db9))
* **install:** say so if a failed install leaves the new version behind ([8f00aec](https://github.com/GeiserX/tailscaled-rs/commit/8f00aec96c66232c5e5739629c6049ccc904a25c))
* **ipn:** refuse exit nodes and accept-routes in Windows TUN mode ([399b1b6](https://github.com/GeiserX/tailscaled-rs/commit/399b1b605e61a27b723428a8f8e301de980954dc))
* **ipn:** stop the engine on down even while a file transfer runs ([ab70c2a](https://github.com/GeiserX/tailscaled-rs/commit/ab70c2a20d821ebd21a197fb275251278e4f8377))
* **localapi:** answer at once while the engine retries a failed registration ([a820907](https://github.com/GeiserX/tailscaled-rs/commit/a8209076dc65bb9bc5852098cc5123bc8cb1c00d))
* **localapi:** keep requests within the stack of a debug build ([d8b7e0c](https://github.com/GeiserX/tailscaled-rs/commit/d8b7e0c84bdd992cda40ef1e6c4fc3f7d2fbe9d6))
* **localapi:** use the engine's connection lookup in whois and its reasons in ping ([ab4287c](https://github.com/GeiserX/tailscaled-rs/commit/ab4287c0528fc3d88075bdbc95dccb1719b82383))
* **lock:** report the lock this node enforces, with its keys ([3e1ed29](https://github.com/GeiserX/tailscaled-rs/commit/3e1ed2940cb33fc38b10a0bd6cfe5601e31e0d29))
* **login:** check a drawn id against the nickname in the prefs too ([d09367c](https://github.com/GeiserX/tailscaled-rs/commit/d09367c7525ca6e126cb92ad73b44c5b25d2f915))
* **login:** check a new id against the nickname in the prefs ([f7e6811](https://github.com/GeiserX/tailscaled-rs/commit/f7e681105f5e9b900b1e6d29b863733a0f3d2a97))
* **login:** do not count a key as saved when its save was given up ([fba2c6d](https://github.com/GeiserX/tailscaled-rs/commit/fba2c6de2313ff424d733008b676eb71e4a96561))
* **login:** mask auth keys and URL passwords in the reason of a failed login ([0eaeafb](https://github.com/GeiserX/tailscaled-rs/commit/0eaeafb9a52f1427ad4f3d569ed9451533591228))
* **login:** keep the nickname of an unlisted profile free ([d19c0ab](https://github.com/GeiserX/tailscaled-rs/commit/d19c0ab14835acdec0513776b0f0a77456b89bbc))
* **login:** list a profile before the node leaves it ([0cea613](https://github.com/GeiserX/tailscaled-rs/commit/0cea613620da11276b462d4a5cab6450364f2ff9))
* **login:** do not reuse a profile whose prefs were lost for a new login ([ae2e00d](https://github.com/GeiserX/tailscaled-rs/commit/ae2e00d5d35d24419f7f33dd966e7863b6470dab))
* **login:** record a login only when the control server confirms it ([0504192](https://github.com/GeiserX/tailscaled-rs/commit/0504192848fdc3cf97dec7a6a9d7dcaaa4b426b4))
* **login:** wait up to five seconds for the new key to be on disk before a login is reported ([451aacf](https://github.com/GeiserX/tailscaled-rs/commit/451aacf726dfb7f74e3ff156a26560600a4ebed5))
* **login:** wait for the key of this login, not of one before it ([d532ca6](https://github.com/GeiserX/tailscaled-rs/commit/d532ca6d20763520a4f468ef3b616226d10198fa))
* **macos:** clean up DNS settings of a crashed node at every start ([a759df3](https://github.com/GeiserX/tailscaled-rs/commit/a759df3461f22e70adbcfeb038cbf1d2dc32fa9e))
* **macos:** do not read IPv6 routes with the width of the IPv4 table ([4386e35](https://github.com/GeiserX/tailscaled-rs/commit/4386e35e1d75513518f61c5b83d34fb92c623ec1))
* **macos:** do not take a cut-off IPv6 route for one of the node's own ([1ddad27](https://github.com/GeiserX/tailscaled-rs/commit/1ddad274e09cec3773dee079f24a453c120f4ef7))
* **netcheck:** leave the node's own report alone ([3d89d35](https://github.com/GeiserX/tailscaled-rs/commit/3d89d35839d658e43544a5edc38b6fe97f542f5f))
* **netcheck:** print the time in UTC in JSON ([48d6d5e](https://github.com/GeiserX/tailscaled-rs/commit/48d6d5e033aa16578f276c56d4b33f9aedd432eb))
* **netcheck:** refuse an IPv6 bind address on a node without IPv6 ([9af1479](https://github.com/GeiserX/tailscaled-rs/commit/9af1479909c2fda53f61f07f46a6ebbd5637555c))
* **netcheck:** send no UDP from a node limited to TCP on port 443 ([626c45c](https://github.com/GeiserX/tailscaled-rs/commit/626c45c7cfc173e1525cb5380fb20e00cf710b71))
* **ping:** print Go's lines for --tsmp --peerapi and for a peer without a path ([2a82f03](https://github.com/GeiserX/tailscaled-rs/commit/2a82f0336f9bb20f42927dcb91e2077aeff744b6))
* **prefs:** see an exit node in any spelling of the default routes ([a8c439b](https://github.com/GeiserX/tailscaled-rs/commit/a8c439bba4606a32b0d2bddab2a86149cf8a773e))
* **profile:** start a new profile if current-profile is lost and there are other profiles ([854f536](https://github.com/GeiserX/tailscaled-rs/commit/854f536921daa14d53bd02f44effc40d22ffbf4d))
* **profile:** keep the login and the policy key right after a loss ([4b5bbff](https://github.com/GeiserX/tailscaled-rs/commit/4b5bbff927e2474ff0ebeff0cc374ed7ad123c52))
* **profile:** ask for the control server after current-profile is lost ([9b8c95b](https://github.com/GeiserX/tailscaled-rs/commit/9b8c95b4216b218a3d4d3c28d1a1b8963aa1b0f8))
* **profiles:** ask for the control server of a new profile in more cases after a power failure ([75f18de](https://github.com/GeiserX/tailscaled-rs/commit/75f18de42a68bfe6301da5bc8847fb3a33016642))
* **profiles:** keep asking for the control server in more cases after a power failure ([f8565e0](https://github.com/GeiserX/tailscaled-rs/commit/f8565e002fac7a5f354ef0fab4744288d1e2dead))
* **profiles:** do not give a new login an id that already has a directory ([af4cc56](https://github.com/GeiserX/tailscaled-rs/commit/af4cc56ba5481088673c3f743b28df3652bcb8e6))
* **profiles:** remove the settings and the key of a profile even if a temporary file stays ([3361ec8](https://github.com/GeiserX/tailscaled-rs/commit/3361ec8ff133206430e355f16d3356071925ff2a))
* **profiles:** remove the key of a profile before its prefs ([884887b](https://github.com/GeiserX/tailscaled-rs/commit/884887b07e9a7a25f622e467560bf6c8dd27b4a9))
* **serve:** count the quiet time of a forwarded connection from its last byte ([de99d28](https://github.com/GeiserX/tailscaled-rs/commit/de99d289655933b4e8dfdccbd131923b34d648c8))
* **serve:** keep connections open while they last and are allowed ([87e1482](https://github.com/GeiserX/tailscaled-rs/commit/87e1482e70b71f2aaf2076e1707898ce224db96a))
* **serve:** make a Funnel port tailnet-only again, as in Go ([3b7bdde](https://github.com/GeiserX/tailscaled-rs/commit/3b7bdde8357d6f01620ff938f89e7989b6182918))
* **serve:** start serve, Funnel and SSH when the node comes up late ([739ce90](https://github.com/GeiserX/tailscaled-rs/commit/739ce90640bdf5dcc0c071d4282d1fd87b4aa65a))
* **ssh:** check the host, the paths and the program that tnet ssh uses ([ebf714c](https://github.com/GeiserX/tailscaled-rs/commit/ebf714c2fd21aa3f956b00672ab58b5ee48305c5))
* **ssh:** refuse --ssh where the daemon cannot change the user ([b8588c0](https://github.com/GeiserX/tailscaled-rs/commit/b8588c04b95be7e241e2b83d7f2db2bff63e0882))
* **state:** sync the prefs, the profile list and the Serve config to the disk, and leave a damaged list alone ([81c6065](https://github.com/GeiserX/tailscaled-rs/commit/81c6065bb63100000bcf52bf8abed3a10659315f))
* **status:** leave out update warnings that are not about this daemon ([b47725d](https://github.com/GeiserX/tailscaled-rs/commit/b47725dcd6285479f2eaade00f774cf29cc64fd6))
* **status:** warn about unaccepted routes only for the router that serves them ([3f61f89](https://github.com/GeiserX/tailscaled-rs/commit/3f61f8971bf6b481639e54a25b39924407382602))
* stop a warning on macOS that nobody can act on ([7fc8276](https://github.com/GeiserX/tailscaled-rs/commit/7fc8276023453fd2fd9489a63eba45e9da750235))
* **systemd:** let the TUN unit set its firewall rules and use IPv6 ([f7d139e](https://github.com/GeiserX/tailscaled-rs/commit/f7d139e38d8e29c7d785e34bbff591b90c628bd8))
* **up:** ask again for a control server that only the environment named ([3a2c226](https://github.com/GeiserX/tailscaled-rs/commit/3a2c2266b863246d4015d8ec19e91241833d3115))
* **up:** judge a kept node key by the server that the policy sets ([8e4a75e](https://github.com/GeiserX/tailscaled-rs/commit/8e4a75edc7d273ec6b85ebc7d2e92470e0584d45))
* **up:** ask for --force-reauth in more cases when the control server changes ([49dd356](https://github.com/GeiserX/tailscaled-rs/commit/49dd35698b3ced110054c8e54703150681418293))
* **up:** remember that the settings of a profile were lost until its old key is gone ([01ba345](https://github.com/GeiserX/tailscaled-rs/commit/01ba3454170de1ca6ed2e2d1cd84a4b4e81765ce))
* **up:** ask for the control server if the settings of a profile are lost but its key is not ([09c6338](https://github.com/GeiserX/tailscaled-rs/commit/09c6338bb745e48f5068d04efa1e0655162027ab))
* **watch:** keep the client version when the node goes down ([3ab5618](https://github.com/GeiserX/tailscaled-rs/commit/3ab5618868e2af9d2ba437d19027f4bac0678a22))
* **watch:** leave Tailscale's update offers out of health frames ([9eb55c2](https://github.com/GeiserX/tailscaled-rs/commit/9eb55c21dd30279c3d89b1f9e8506473ef2bcc4c))
* **watch:** send all that a watch asked for in its first frame ([e34c2b5](https://github.com/GeiserX/tailscaled-rs/commit/e34c2b5aa32b320f5f0a4362804d80255c1e8e18))
* **watch:** send each client version once, and none of them lost ([a97301b](https://github.com/GeiserX/tailscaled-rs/commit/a97301b2be4d58063e596cb16d816576418d4df3))
* **watch:** tell a resumed watch which peer states are over ([434fc03](https://github.com/GeiserX/tailscaled-rs/commit/434fc03086aa812c1124e876aaee3f770320ba72))
* **watch:** tell of a client version when its node has stopped ([71506d2](https://github.com/GeiserX/tailscaled-rs/commit/71506d203d7e9df1c7938a7e85a6dc99f618ea40))

## [0.72.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.71.0...v0.72.0) (2026-12-22)


### Security

**Funnel could send public traffic to a different backend than Serve uses for the same port.** A service that was meant for the tailnet only, or one that was replaced long ago, could be reachable from the internet. Upgrade, then **restart the daemon**. Until the restart the old rules apply, and the old daemon can still publish a port that the new `tnet` calls not published.

**Who should check.** Nodes on v0.41.0 to v0.71.0 that have Funnel on for a port, where the stored serve config also has one of these forms:

1. **v0.41.0 to v0.71.0:** the port has a backend in the older per-port form (`TCPForward` on an HTTPS port) and a web entry that points to another backend. Tailnet clients got the web entry. Public clients got the older backend.
2. **v0.46.0 to v0.71.0:** the port has a single web entry that Serve does not use. The entry is under a name that the node had before, the port is now a plain TCP forward, or Serve refuses the port. Funnel could still publish that entry.

You can have such a config without editing it by hand. `tnet` up to v0.45.0 left the web entry in place when a web port became a TCP forward, and later versions keep what is stored. A rename of the node leaves entries under the old name. Configs from another client can have these forms too.

**How to check.** Run `tnet serve status --json`. Compare each port under `AllowFunnel` with its entries under `TCP` and `Web`. Compare by port number, because the name in front of it can be an old one. An entry of this kind does not prove that anyone could connect.

**What to do until you upgrade.** If a port has one of the two forms, or if you are not sure:

1. Run `tnet funnel <port> off`.
2. Run `tnet serve status --json` again. The port must be gone from `AllowFunnel`. In v0.41.0 to v0.47.1 this command leaves an entry under an old name in place, and Funnel stays on.
3. If the port is still there, run `tnet serve reset`. This removes the whole serve config, so note first what you need to set up again.

Connections that are already open can last up to ten minutes from the moment when Funnel reached the backend, so one that still waits for its backend can last longer.

### ⚠ BREAKING CHANGES

* **funnel:** restart the daemon after the upgrade. Until then the old Funnel rules apply, whatever the new `tnet` says.
* **funnel:** a port with more than one mount is no longer published through Funnel. Funnel cannot follow a second path, so before this release it sent every path to the backend of `/`. Use a separate port for Funnel.
* **funnel:** an `AllowFunnel` entry under a name that the node had before no longer publishes anything. Run `tnet serve --https=<port> off`, then set the port up again. `tnet serve status` and `tnet funnel status` say when a port is not published, and why.
* **funnel (Rust API):** `ipn::serve::web_proxy_backend(&cfg, port)` is gone. Use `ipn::serve::planned_funnel_routes(&effective(&cfg), name)`, which returns the public routes of a node with that name. `ipn::serve::funnel_nonloopback_backends` takes the node's name as its second argument.
* **capture (Rust API):** `Backend::debug_capture` takes the engine handle by value and a future that ends the capture. It returns `None` when that future ends it.

### Changes that can affect a script

* `--advertise-routes` and `--advertise-tags` can be given only once in `up`, `login` and `set`. Put several values in one flag, separated by commas. Before, `tnet` joined the values of repeated flags.
* A true or false value needs `=`. `tnet status --browser false` is now `--browser=false`. In `tnet debug check-prefs` this applies to `--ssh`, `--advertise-exit-node` and `--auto-update`.
* An invalid `--hostname` is refused before anything is saved.
* A `--login-server` that contains the text `<credentials>` is refused. `tnet` prints that text in place of a user name and password when it suggests a command. A URL with a real user name and password still works.
* `tnet status` on a node that is stopped or logged out prints that state in place of the node table and exits with code 1. `tnet status --json` works as before.
* An auth key or URL password that is part of the reason for a failed registration is hidden in `tnet status`, the status web page, `tnet debug watch-ipn` and `tnet bugreport --diagnose`.
* `tnet debug capture PATH`:
  * It ends when its client leaves or the node stops.
  * A new file has mode `0600`. A file that was there before keeps its mode.
  * A capture to a file that another capture still writes is refused.
  * If the disk is too slow, packets are missing from the file, and the reply says how many.
  * It counts against the limit of 32 long-lived connections.
* `tnet file cp -`, which sends stdin, is new. When root runs it, it refuses a daemon socket in a directory where another user or a group can write, such as `/tmp`, or that has an ACL. On macOS this includes `/var/run` and every home directory. Sending a named file is not affected.

### Features

* **cli:** accept Go flag spellings without leaking secrets ([b9b85b9](https://github.com/GeiserX/tailscaled-rs/commit/b9b85b9852b075b3458f72f5c18628436d887a5f))
* **cli:** add remaining debug watch-ipn mask flags ([#806](https://github.com/GeiserX/tailscaled-rs/issues/806)) ([100b58f](https://github.com/GeiserX/tailscaled-rs/commit/100b58f82831aaae3b9ec77fd3a3ae3c00daed03))
* **cli:** match Go up revert guidance without leaking or wiping credentials ([efeceea](https://github.com/GeiserX/tailscaled-rs/commit/efeceeacd90f1adc199dcfddebc7c3e737831331))
* **cli:** share one Go flag set on up and login so commands stay in lockstep ([85bf1bb](https://github.com/GeiserX/tailscaled-rs/commit/85bf1bb97c39c94fd35cebc7f894391c80061054))
* **cli:** show login URLs as QR codes, so a phone can finish the login ([#825](https://github.com/GeiserX/tailscaled-rs/issues/825)) ([994f2eb](https://github.com/GeiserX/tailscaled-rs/commit/994f2eb00856e31a92875a76da2e64b781e05d41)), refs [#723](https://github.com/GeiserX/tailscaled-rs/issues/723)
* **cli:** stream debug captures to the caller with `debug capture -o` ([#826](https://github.com/GeiserX/tailscaled-rs/issues/826)) ([08f38d0](https://github.com/GeiserX/tailscaled-rs/commit/08f38d0953f253c92de6ed8890ea82c35fe17e48)), refs [#723](https://github.com/GeiserX/tailscaled-rs/issues/723)
* **file:** send stdin with Go's progress line, warnings and refusals ([#812](https://github.com/GeiserX/tailscaled-rs/issues/812)) ([369394c](https://github.com/GeiserX/tailscaled-rs/commit/369394ca3d971c2d4180dc023d260948ecb20e77))
* **localapi:** emit structured health.State on IPN watch frames ([#809](https://github.com/GeiserX/tailscaled-rs/issues/809)) ([24ab871](https://github.com/GeiserX/tailscaled-rs/commit/24ab871db0fb129746f29f1d3fe372514500fef2))
* **localapi:** pass peer deltas and self changes through the IPN watch bus ([#803](https://github.com/GeiserX/tailscaled-rs/issues/803)) ([2856ec8](https://github.com/GeiserX/tailscaled-rs/commit/2856ec8c36db67ba9cadef87952f4a2958128548))
* **localapi:** show the host's own DNS settings, as Go's dns-osconfig does ([#805](https://github.com/GeiserX/tailscaled-rs/issues/805)) ([5eada0e](https://github.com/GeiserX/tailscaled-rs/commit/5eada0e9a4d58f188428638082fbab14b580d4f1))
* **lock:** let a node stop enforcing Tailnet Lock on its own ([#802](https://github.com/GeiserX/tailscaled-rs/issues/802)) ([da29437](https://github.com/GeiserX/tailscaled-rs/commit/da2943798aff230e6224b2027c49c557147dc205))
* **serve:** let tagged nodes host and drain VIP services ([#807](https://github.com/GeiserX/tailscaled-rs/issues/807)) ([dff7184](https://github.com/GeiserX/tailscaled-rs/commit/dff71846a4abad1ba667c074df1cace52a0d5f41))
* tell IPN bus watchers about outgoing Taildrop files ([aae61d6](https://github.com/GeiserX/tailscaled-rs/commit/aae61d6bd95061a8367816bfa34365369b0b6659))


### Bug Fixes

* **cli:** hide the whole credentials of a URL in the output, and end the capture of a client that sent more input and left ([e5ae8b4](https://github.com/GeiserX/tailscaled-rs/commit/e5ae8b4d7eb99f53d3eb63e8fd5df2c55001aa98)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* **capture:** keep other users out of the Wireshark script, and drop a client that stops reading ([1700e90](https://github.com/GeiserX/tailscaled-rs/commit/1700e90791daa9db234eaeb1b669b98cfe5e3c7b))
* **capture:** let a node stop during `debug capture PATH`, and end it with its client ([426761e](https://github.com/GeiserX/tailscaled-rs/commit/426761eba2813bc4c926f481bb53923fd8793a4b)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* **cli:** fix Go quoting, completion filtering, status alignment, ICMP ping labels, and stack headroom ([#808](https://github.com/GeiserX/tailscaled-rs/issues/808)) ([8d7c555](https://github.com/GeiserX/tailscaled-rs/commit/8d7c555470346b834be4da9377f667f0767769a8))
* **cli:** say a stopped node is stopped, and show the system DNS configuration ([#824](https://github.com/GeiserX/tailscaled-rs/issues/824)) ([d030427](https://github.com/GeiserX/tailscaled-rs/commit/d030427a65186685cf9baf4381369d27b400f022)), refs [#723](https://github.com/GeiserX/tailscaled-rs/issues/723)
* **config:** a failed --config reload no longer leaves the prefs half-changed ([#813](https://github.com/GeiserX/tailscaled-rs/issues/813)) ([7f27dfa](https://github.com/GeiserX/tailscaled-rs/commit/7f27dfa270ff1dc8e9ea56df8c6d9595756a5e20))
* **file cp:** find the stdin spool's directory when --socket is a symlink ([f767ae8](https://github.com/GeiserX/tailscaled-rs/commit/f767ae8c81c34f748784d63d5e2579d8baac29bd))
* **file cp:** make stdin sends work under the shipped systemd units ([a9088cd](https://github.com/GeiserX/tailscaled-rs/commit/a9088cdc158e1fcf61bfbc89dac373b20954a918))
* **funnel:** say that a daemon from before an upgrade can still publish a port ([c73fde8](https://github.com/GeiserX/tailscaled-rs/commit/c73fde8aed4a3fe6d0b75f83474fec9ff5f2d914)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* **funnel:** send public traffic only where Serve sends it ([852882a](https://github.com/GeiserX/tailscaled-rs/commit/852882a1ff6606408db6e9bf8940b1d6ec0afb40))
* **ipn:** keep a second network change pending while auto exit node re-selects ([#815](https://github.com/GeiserX/tailscaled-rs/issues/815)) ([d736b2d](https://github.com/GeiserX/tailscaled-rs/commit/d736b2d612b90c04ef68b41ed1fb4d25b8658062))
* **ipn:** keep two profiles that differ only in case apart on Linux, and settle a rebuild that cannot start ([d473b81](https://github.com/GeiserX/tailscaled-rs/commit/d473b817febd0a513da3a6d96d2ba6758550f9ad))
* **ipn:** let a down end running ping probes so the engine always shuts down ([#822](https://github.com/GeiserX/tailscaled-rs/issues/822)) ([593dbb4](https://github.com/GeiserX/tailscaled-rs/commit/593dbb4892d672fa5a9559fd4ab0e386cbb6e76a))
* **ipn:** let a key on a read-only mount pass the rebuild preflight, as the engine loads it ([#820](https://github.com/GeiserX/tailscaled-rs/issues/820)) ([b48a875](https://github.com/GeiserX/tailscaled-rs/commit/b48a875295e0b43834f945204d0114b0c682be3f))
* **ipn:** match engine key-file parser and chmod repair in preflight ([#800](https://github.com/GeiserX/tailscaled-rs/issues/800)) ([2a9678e](https://github.com/GeiserX/tailscaled-rs/commit/2a9678e26d7a5cde9e8a42bef82fcfb8c905cf48))
* **ipn:** parse a repairable key file in preflight before allowing teardown ([e94500d](https://github.com/GeiserX/tailscaled-rs/commit/e94500d795389530cfbe1e327fb5a052d26cec62))
* **ipn:** refuse an up or set that both uses and advertises an exit node, as Go does ([#814](https://github.com/GeiserX/tailscaled-rs/issues/814)) ([b0decc5](https://github.com/GeiserX/tailscaled-rs/commit/b0decc51915ac24f300082441d47cba2a49f1778))
* **ipn:** settings changed while up is still starting now reach the node ([#816](https://github.com/GeiserX/tailscaled-rs/issues/816)) ([dc52321](https://github.com/GeiserX/tailscaled-rs/commit/dc523219cd42ab6ea6d643023af79234f89c34f7))
* limit running ping probes, and let root send stdin to another user's daemon ([b274d0b](https://github.com/GeiserX/tailscaled-rs/commit/b274d0bc2a3a0688845fe1e886eeaca781a3e8d7))
* **localapi:** let a down stop the engine while a watcher stalls, and refuse feeds we cannot send ([12fb051](https://github.com/GeiserX/tailscaled-rs/commit/12fb051d06035bf6bf84ee97ec37951027420aee))
* **login:** pin login's set and up requests to the empty profile it switched to ([c5a225b](https://github.com/GeiserX/tailscaled-rs/commit/c5a225ba600609cf307dc094e4cca1be8d320a58)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* **serve:** keep an older client from deleting saved services, and cancel a file send nobody waits for ([32e090b](https://github.com/GeiserX/tailscaled-rs/commit/32e090bb48d3b28c8bc8b28e846a326b42a67dd2))
* **server:** cancel file cp without progress when its client hangs up ([8c9cd85](https://github.com/GeiserX/tailscaled-rs/commit/8c9cd857dd988d2c3eaca89da7f82b4aecb7f2e1)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* skip live diagnostics when the node never converged, and keep the DNS report docs apart ([145a83f](https://github.com/GeiserX/tailscaled-rs/commit/145a83fd09ec938bc87bcba9e929cc6ecd91b3bf))
* **status:** hide an auth key in the registration failure of the daemon ([79b02eb](https://github.com/GeiserX/tailscaled-rs/commit/79b02eb6c02a5d884b492b2a9dfec956f7ed4222)), refs [#773](https://github.com/GeiserX/tailscaled-rs/issues/773)
* **status:** show every engine health warning, so a dropped filter or lost control link is visible ([#804](https://github.com/GeiserX/tailscaled-rs/issues/804)) ([792bac5](https://github.com/GeiserX/tailscaled-rs/commit/792bac5830141f7767d7f4413df85b97f7585ab2))
* trust no group beside root's stdin file, and keep a retry from undoing a `down` ([b4ba36f](https://github.com/GeiserX/tailscaled-rs/commit/b4ba36f96d299219cfde2a0cb571cfa2a4968326))

## [0.71.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.70.0...v0.71.0) (2026-12-16)


### Features

* **auth:** honor --operator, macOS admin group, and TS_PERMIT_CERT_UID like Go ([#738](https://github.com/GeiserX/tailscaled-rs/issues/738)) ([acd280c](https://github.com/GeiserX/tailscaled-rs/commit/acd280c3e585acb3ddbfc71a04353ab8dd9d3b91))
* **cli:** add tnet completion scripts for bash, zsh, fish, and powershell ([#746](https://github.com/GeiserX/tailscaled-rs/issues/746)) ([eb9dbcc](https://github.com/GeiserX/tailscaled-rs/commit/eb9dbcc48c6ee79af871bcac63205e65d7bbd917))
* **cli:** close Go parity gaps across tnet debug subcommands ([#745](https://github.com/GeiserX/tailscaled-rs/issues/745)) ([6524d4e](https://github.com/GeiserX/tailscaled-rs/commit/6524d4ec0db4b56a9b5f4ff7ac612d8fd0d02f86))
* **cli:** print Go's sudo/operator hint on access denied and update threat model ([#742](https://github.com/GeiserX/tailscaled-rs/issues/742)) ([6444e83](https://github.com/GeiserX/tailscaled-rs/commit/6444e83ffac6fc59a2b138d7d5080ac1ae635578))
* **cli:** support Go status --header and versioned lock status --json flags ([#743](https://github.com/GeiserX/tailscaled-rs/issues/743)) ([3ce87bd](https://github.com/GeiserX/tailscaled-rs/commit/3ce87bd611c34e3f1b813884d3dbcb264ea0a3c1))
* **exit-node:** support --exit-node=auto:any with automatic re-selection ([#750](https://github.com/GeiserX/tailscaled-rs/issues/750)) ([5698870](https://github.com/GeiserX/tailscaled-rs/commit/56988703e7359b02ff7a7de042f2f2560631ab87))
* **ipn:** keep each profile's netmap cache and Tailnet-Lock chain across restarts, cleared on logout ([#753](https://github.com/GeiserX/tailscaled-rs/issues/753)) ([008342b](https://github.com/GeiserX/tailscaled-rs/commit/008342bd164e46a7faa4e71da47dffbb320641a5))
* **localapi:** rebase watch mask on v1.106 and support suspend/resume ([#759](https://github.com/GeiserX/tailscaled-rs/issues/759)) ([7d111de](https://github.com/GeiserX/tailscaled-rs/commit/7d111de6f8e8209e8cb0cec254924060beaacbaa))
* **localapi:** validate ping type and size and probe direct peers with ping_disco ([#740](https://github.com/GeiserX/tailscaled-rs/issues/740)) ([4f50ac6](https://github.com/GeiserX/tailscaled-rs/commit/4f50ac6088a633dc8667e2d78661512f762fe1a0))


### Bug Fixes

* **auth:** stop TS_PERMIT_CERT_UID=0998 from granting cert access to uid 998 ([6fadf7f](https://github.com/GeiserX/tailscaled-rs/commit/6fadf7f680e418029d3facf97394f1fbf3e2005e))
* **beads:** stop hung bd at the hook timeout with v1.4.0 shims ([45e4945](https://github.com/GeiserX/tailscaled-rs/commit/45e4945e0431f1d4c11defc49fc49871a7e5f436))
* clarify new-customer eligibility on Hostinger VPS note in README ([883f290](https://github.com/GeiserX/tailscaled-rs/commit/883f29092be11a776153e532a9dc9f3f5d20f32e))
* **cli:** accept IPv6-only nodes in tnet wait and up --timeout readiness checks ([dc76a3f](https://github.com/GeiserX/tailscaled-rs/commit/dc76a3f6b698de5e289fcbdbe5f1004ff8e36143))
* **cli:** print the operator hint on every denial exit, for the same daemon ([e33f012](https://github.com/GeiserX/tailscaled-rs/commit/e33f01228a4b143d5b9e34148a4fe680f98f4d58))
* **daemon:** ignore empty or malformed PORT env values like Go ([#752](https://github.com/GeiserX/tailscaled-rs/issues/752)) ([7fbb194](https://github.com/GeiserX/tailscaled-rs/commit/7fbb1942ffe611cffdea81667714277fbbcd30b0))
* **daemon:** keep host TUN settings when an operator's login resets a profile ([ceeb3b9](https://github.com/GeiserX/tailscaled-rs/commit/ceeb3b92292145936f45b501f54a64c1c543b585))
* **daemon:** persist carried operator across empty-profile switches ([15e0d3c](https://github.com/GeiserX/tailscaled-rs/commit/15e0d3ca11783b9c1f803561722bb8302ae603fd))
* **daemon:** persist kept host TUN settings across an operator's profile reset ([a4a5875](https://github.com/GeiserX/tailscaled-rs/commit/a4a587576cdee1df1e087f32160232b32a9b4038))
* **daemon:** refuse an operator's up when root changed the TUN settings meanwhile ([0d605e3](https://github.com/GeiserX/tailscaled-rs/commit/0d605e398d1adc3fc88a12c070c4202d349d294b))
* **daemon:** save carried operator prefs before activating empty profile ([c15af28](https://github.com/GeiserX/tailscaled-rs/commit/c15af287748966dc88510b48b9f0cce12630be2f))
* **daemon:** stop a profile switch from handing nc and file waits to the old operator ([edf6af8](https://github.com/GeiserX/tailscaled-rs/commit/edf6af822487e7aca874b2bef8e340fe3ce0bce3))
* **deps:** keep ring as the only TLS provider after ureq 3.6 switched to aws-lc-rs ([#783](https://github.com/GeiserX/tailscaled-rs/issues/783)) ([775531a](https://github.com/GeiserX/tailscaled-rs/commit/775531a4bc3c84f8b87d585e0e19f738976d6984))
* **deps:** move to engine v0.68.0 and allow exit nodes in TUN mode ([#784](https://github.com/GeiserX/tailscaled-rs/issues/784)) ([df7d75e](https://github.com/GeiserX/tailscaled-rs/commit/df7d75e996267a52efb3f2ce81c67ed4f7fa1245))
* **exit-node:** drop a front-loaded suggestion that a policy reload superseded ([1aa4986](https://github.com/GeiserX/tailscaled-rs/commit/1aa4986ca4434361d4dbbbb4c659015f441de343))
* **exit-node:** suggest the best permitted exit node via the engine's policy-first picker ([#744](https://github.com/GeiserX/tailscaled-rs/issues/744)) ([d30f519](https://github.com/GeiserX/tailscaled-rs/commit/d30f51973f54ca72092d8725aeef5f12e4c114c0))
* **ipn:** address daemon-twelve review findings for cache cleanup, auto exit-node, and watch resume ([c33f9d8](https://github.com/GeiserX/tailscaled-rs/commit/c33f9d822c4f8be0bba8e548dcbd00080139987e))
* **ipn:** check key writer state before unsaved_keys in preflight ([078045b](https://github.com/GeiserX/tailscaled-rs/commit/078045b59f5cabc429ac173dc70e82812e5d8461))
* **ipn:** determine key-writer timeout blocker from live feed state ([40baac3](https://github.com/GeiserX/tailscaled-rs/commit/40baac398e0b367b9c31c08166a2dd70b0ba64ff))
* **ipn:** drop the Linux-only dead CAP_FOWNER wrapper that fails clippy ([13fdf71](https://github.com/GeiserX/tailscaled-rs/commit/13fdf71a6333eb1087d54d4cbe4b5a31e201e0ce))
* **ipn:** keep a pre-logout orphan from wiping the next login's netmap cache ([b5df589](https://github.com/GeiserX/tailscaled-rs/commit/b5df589a951a139a36072753787770d7a0329521))
* **ipn:** keep foreground serves when logout fails before wiping the key ([0c4bb55](https://github.com/GeiserX/tailscaled-rs/commit/0c4bb55e82929e469480d28188cdbeee50a16459))
* **ipn:** let profile removal stop waiting once its own key save lands ([6a80d17](https://github.com/GeiserX/tailscaled-rs/commit/6a80d172aef39ea2f70ca305cc99d0cf178f2f1f))
* **ipn:** re-mark netmap cache dirty when post-wipe clear fails ([f2b4e44](https://github.com/GeiserX/tailscaled-rs/commit/f2b4e442e9b6f1c4d48ddffcebb6bdf71a9a3a87))
* **ipn:** refuse a dangling symlink in the key's parent chain before teardown ([d124319](https://github.com/GeiserX/tailscaled-rs/commit/d124319c76197fcdd65d32d3e4389bcea73c24fc))
* **ipn:** refuse an exit node in TUN mode so it cannot take the node offline or leak traffic ([#758](https://github.com/GeiserX/tailscaled-rs/issues/758)) ([312b13a](https://github.com/GeiserX/tailscaled-rs/commit/312b13a7f737909b19535bb1a866672c66f1e22a))
* **ipn:** refuse to start the engine when the old netmap cache cannot be cleared ([27c7d05](https://github.com/GeiserX/tailscaled-rs/commit/27c7d05ed2097c9bc8f80daa234e777385819d60))
* **ipn:** reject missing key file in uncreatable dir during rebuild preflight ([03b9e2d](https://github.com/GeiserX/tailscaled-rs/commit/03b9e2dadda70536ce3e6ee486831f4db343cb6c))
* **ipn:** reject unreadable key file in rebuild preflight before teardown ([2e3c241](https://github.com/GeiserX/tailscaled-rs/commit/2e3c241d4d5e03b26813639ac236fb67c1c219e5))
* **ipn:** retry failed node-key saves, guard up/remove, and fix TUN exit-node policy, watch, and guidance ([e37a700](https://github.com/GeiserX/tailscaled-rs/commit/e37a7008b088be9fc660d311bd2f7ebe668b0ff1))
* **ipn:** save an accepted key the writer gave up on before plain up uses the file ([dcbc6e0](https://github.com/GeiserX/tailscaled-rs/commit/dcbc6e075fd2bb544cdfd0b60636cc673ac96248))
* **ipn:** save the node key control accepts after a re-auth ([#751](https://github.com/GeiserX/tailscaled-rs/issues/751)) ([5630cb5](https://github.com/GeiserX/tailscaled-rs/commit/5630cb55afc0a4fec5a979a4f313664c2238ae8a))
* **ipn:** see a final unread key on a closed feed and pin the handoff order in a test ([943d84a](https://github.com/GeiserX/tailscaled-rs/commit/943d84aebc604a7e6fb73e62d2211319ac1115e7))
* **ipn:** serialize netmap-cache wipe decisions against post-logout builds ([5510a3f](https://github.com/GeiserX/tailscaled-rs/commit/5510a3f98c3053886ee11ba221d826221a4b51f5))
* **ipn:** stop a panicked node-key save from poisoning later profiles ([#767](https://github.com/GeiserX/tailscaled-rs/issues/767)) ([daa0130](https://github.com/GeiserX/tailscaled-rs/commit/daa013096917951feee3aa760930fdc5406604c8))
* **ipn:** stop a waiting key writer from spinning on a closed feed ([3a371a3](https://github.com/GeiserX/tailscaled-rs/commit/3a371a34af90a4d15acbf9bb61af3feaf07df63d))
* **ipn:** stop profile removal, rebuilds and refused ups from acting on a stale node key ([#765](https://github.com/GeiserX/tailscaled-rs/issues/765)) ([516c313](https://github.com/GeiserX/tailscaled-rs/commit/516c313fe7f86f64814f2b853063d82d94fd5292))
* **ipn:** treat CAP_FOWNER, not uid 0, as authority to repair the state dir ([8fc9819](https://github.com/GeiserX/tailscaled-rs/commit/8fc98195733000ebda583fd3cca01215b6e22ec8))
* **ipn:** treat unread key-feed updates as pending without yield_now ([b73e34b](https://github.com/GeiserX/tailscaled-rs/commit/b73e34b316cc6ddf8d60b62bb7cc0d66eb960865))
* **ipn:** verify post-chmod state dir access in key preflight ([8bb283b](https://github.com/GeiserX/tailscaled-rs/commit/8bb283bad29cc20a4bba9cde3e06e2d0c2cbf999))
* **ipn:** wait for pending key save before teardown in rebuild preflight ([8d92119](https://github.com/GeiserX/tailscaled-rs/commit/8d92119fbfedc5c9ac92efc26c82ab38cefe84f2))
* **localapi:** return serve-config ETag from GetServeConfig and forward it from tnet ([#755](https://github.com/GeiserX/tailscaled-rs/issues/755)) ([0f2c59c](https://github.com/GeiserX/tailscaled-rs/commit/0f2c59c0ac86e20e0507fe34233e557148245a82))
* **security:** block cross-uid callers from daemon-side path IO in FileCp, FileGet, FileGetDir, and DebugCapture ([#741](https://github.com/GeiserX/tailscaled-rs/issues/741)) ([270227b](https://github.com/GeiserX/tailscaled-rs/commit/270227b6f535da63ef66fe19765ca84c705164db))
* **server:** do not hold the profile gate during account lookups ([3cc63f2](https://github.com/GeiserX/tailscaled-rs/commit/3cc63f298ce09de1fe7120795c63c638c738a19c))
* **serve:** refuse unservable unix: TCP-forward targets on write and in CLI ([#760](https://github.com/GeiserX/tailscaled-rs/issues/760)) ([e1a0375](https://github.com/GeiserX/tailscaled-rs/commit/e1a037575811e7fbc8732317382dfa603c114f62))
* **serve:** remove serve-config.json on profile delete and refuse LocalAPI socket targets ([#756](https://github.com/GeiserX/tailscaled-rs/issues/756)) ([13625a2](https://github.com/GeiserX/tailscaled-rs/commit/13625a28aade8759355250efec30521bd118fddf))
* **server:** keep an operator's write on the profile that granted it ([9aeef19](https://github.com/GeiserX/tailscaled-rs/commit/9aeef1993b2ed03df8e0c3381d3e4748a13d526b))
* **server:** keep an owner's own operator grant on up --reset ([1b62caa](https://github.com/GeiserX/tailscaled-rs/commit/1b62caab022f5d3a00bac402889c3ee0a07b4289))
* **server:** keep operator account lookups off the async request workers ([f3dc326](https://github.com/GeiserX/tailscaled-rs/commit/f3dc3269db6552a5d80b4bc141dbb22987c74c97))
* **server:** keep stream permits for root and the daemon owner ([a542421](https://github.com/GeiserX/tailscaled-rs/commit/a542421b1aab988b3539d2116df76edec83d1a6a))
* **server:** read the shutdown policy only for a caller that may write ([3ed39fa](https://github.com/GeiserX/tailscaled-rs/commit/3ed39fa175533e781828d2f1c6084ab32c0cfe4a))
* **server:** reuse initial operator lookup on up --reset ([feb8ee5](https://github.com/GeiserX/tailscaled-rs/commit/feb8ee545769144d1fc4ad49924840c03b3e56b8))
* **server:** run blocking account lookups off Tokio's blocking pool ([9880230](https://github.com/GeiserX/tailscaled-rs/commit/9880230272c22ba67cdb9041d9ba171facbebffb))
* **server:** set LocalAPI socket and directory permissions like Go ([#735](https://github.com/GeiserX/tailscaled-rs/issues/735)) ([b3129dc](https://github.com/GeiserX/tailscaled-rs/commit/b3129dc3be0e5777930e22756b2f36907a68309b))
* **server:** set the socket mode without read permission on the socket dir ([4091d9c](https://github.com/GeiserX/tailscaled-rs/commit/4091d9c5afe2bf482031bb1415ee4582114470b2))
* **server:** stop keeping a task entry for every LocalAPI connection ever served ([9aa8b43](https://github.com/GeiserX/tailscaled-rs/commit/9aa8b43ca6da1afa4945a5cb581783e37eb2d470))
* **server:** unlink a half-set-up socket only where the entry cannot be swapped ([fa3651e](https://github.com/GeiserX/tailscaled-rs/commit/fa3651e74f0209233159c4bddf07f9f722203769))
* **server:** widen only the socket dir the daemon created, never a symlink target ([148f0b0](https://github.com/GeiserX/tailscaled-rs/commit/148f0b0a33a3f615e3ba47f3411cee5a1f5cc9b6))
* **serve:** shut down serve child loops so Funnel teardown drops its receiver ([#748](https://github.com/GeiserX/tailscaled-rs/issues/748)) ([15b6a6c](https://github.com/GeiserX/tailscaled-rs/commit/15b6a6c81a7198ac60315e43829d6ef2c6348a4f))
* stop file get, set-dns and daemon exit from writing in the wrong place or hanging ([#766](https://github.com/GeiserX/tailscaled-rs/issues/766)) ([69a82df](https://github.com/GeiserX/tailscaled-rs/commit/69a82dff0c04f31e0cef31d0749b16c4b8a3d4b5))
* **tnet:** point the sudo hint at the daemon that refused, and never panic on it ([a304279](https://github.com/GeiserX/tailscaled-rs/commit/a304279251f21f844d885e11b2a966e76b65fef5))
* **tnet:** show the sudo hint when file get --wait is refused ([4434206](https://github.com/GeiserX/tailscaled-rs/commit/44342062d1776e5c215c880b8f0af8cb4e717dae))
* **up:** refuse an exit node that a kept TUN mode could not use ([6de6705](https://github.com/GeiserX/tailscaled-rs/commit/6de6705a1f03a9cb34ad526439147485e2b48e5d))
* **whois:** handle IPv6-only self lookup and omit user line for tagged nodes ([#749](https://github.com/GeiserX/tailscaled-rs/issues/749)) ([4d7cf41](https://github.com/GeiserX/tailscaled-rs/commit/4d7cf416bd104c699590b8498dce609425010968))

## [0.70.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.69.0...v0.70.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **cli:** parse up, wait, and ping --timeout with Go duration grammar ([#731](https://github.com/GeiserX/tailscaled-rs/issues/731))

### Features

* **cli:** decode RFC 1035 answer records in tnet dns query ([#739](https://github.com/GeiserX/tailscaled-rs/issues/739)) ([872809d](https://github.com/GeiserX/tailscaled-rs/commit/872809d413775ae1d22e5ce9d351355b6d91254f))
* **file:** support tnet file get --wait/--loop and LocalAPI wait_sec ([#732](https://github.com/GeiserX/tailscaled-rs/issues/732)) ([c54c053](https://github.com/GeiserX/tailscaled-rs/commit/c54c05363b16226b2d0c6f16d2ea4f9004158bc7))
* **ipn:** run PeerAPI in netstack mode so Go clients keep DNS through a tailscaled-rs exit node ([#734](https://github.com/GeiserX/tailscaled-rs/issues/734)) ([8b0d1ac](https://github.com/GeiserX/tailscaled-rs/commit/8b0d1ac0a5779397a1fe3699419f9fb54096317f))
* **localapi:** support peers-free status, set-dns, cert-domains, optional features and full check-prefs ([#737](https://github.com/GeiserX/tailscaled-rs/issues/737)) ([26b7aef](https://github.com/GeiserX/tailscaled-rs/commit/26b7aef7327435f40932fab53ef6eae0d3cccd25))


### Bug Fixes

* **cli:** parse up, wait, and ping --timeout with Go duration grammar ([#731](https://github.com/GeiserX/tailscaled-rs/issues/731)) ([89ee7b6](https://github.com/GeiserX/tailscaled-rs/commit/89ee7b663ff094a74798cc730329b803578ea853))
* **deps:** move to engine v0.67.0 ([#754](https://github.com/GeiserX/tailscaled-rs/issues/754)) ([9408361](https://github.com/GeiserX/tailscaled-rs/commit/9408361ca40851e73253d30dc50d0a0be0621b92))
* **file:** drain tnet file get into the directory the caller named, not one under the daemon's cwd ([bbb7f73](https://github.com/GeiserX/tailscaled-rs/commit/bbb7f735161155f4383fbd0cbeb44ee4c5f22ad1))
* **file:** keep tnet file get --wait waiting after a raced drain, and report a drain Ctrl-C interrupted ([839670d](https://github.com/GeiserX/tailscaled-rs/commit/839670d22bb729a450eb315cea071f90a34e42c0))
* **localapi:** answer cert-domains and set-dns while the node waits for login instead of hanging ([3ecf610](https://github.com/GeiserX/tailscaled-rs/commit/3ecf6106b8cc1f069317282bf5b32edb3b9c36e1))
* **localapi:** end a slow IPN watch before it can silently miss updates ([#728](https://github.com/GeiserX/tailscaled-rs/issues/728)) ([8b3c1f4](https://github.com/GeiserX/tailscaled-rs/commit/8b3c1f4535af86673f8535fbd840e67859a7865e))
* **localapi:** keep requests sent behind a file_list wait, and abort a wait the client left before it started ([e4f6de1](https://github.com/GeiserX/tailscaled-rs/commit/e4f6de1a71fdf5922b6e193ed8ff1481a82c8145))
* **profile:** compare profile ids ignoring ASCII case to prevent directory collisions ([#727](https://github.com/GeiserX/tailscaled-rs/issues/727)) ([a54f49d](https://github.com/GeiserX/tailscaled-rs/commit/a54f49dda553d4f4a0a4248b56351dd07c6b4a4d))
* **serve:** accept an empty serve ETag and report shields-up or a missing netmap before a stale one ([#730](https://github.com/GeiserX/tailscaled-rs/issues/730)) ([f53e67f](https://github.com/GeiserX/tailscaled-rs/commit/f53e67f47e09b01f993328903b35ae4d81a12f54))
* **serve:** end foreground serves on profile switch and logout so they never re-arm on another login ([#729](https://github.com/GeiserX/tailscaled-rs/issues/729)) ([d3f4acf](https://github.com/GeiserX/tailscaled-rs/commit/d3f4acf6034f1e302c6c32099b87327d1a3b406a))
* **serve:** keep a foreground serve through a failed profile switch and say when a watch fell behind ([bf785fa](https://github.com/GeiserX/tailscaled-rs/commit/bf785fae8b40f9df540b7914c13ab368fdd0d518))

## [0.69.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.9...v0.69.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **auth:** stop read-only callers listing profiles, the Taildrop inbox and DNS answers ([#721](https://github.com/GeiserX/tailscaled-rs/issues/721))
* **serve:** `ServeConfig` has a new public field, `foreground`. Rust code that builds it with every field must add `foreground: Default::default()` or `..Default::default()`, and exhaustive patterns need `foreground` or `..`. The JSON field is optional.

### Bug Fixes

* **auth:** stop read-only callers listing profiles, the Taildrop inbox and DNS answers ([#721](https://github.com/GeiserX/tailscaled-rs/issues/721)) ([cadd141](https://github.com/GeiserX/tailscaled-rs/commit/cadd141eb36d9bac3f2a185ec47b5f045ccd3088))
* **captive:** skip portal probes when no network is usable ([#704](https://github.com/GeiserX/tailscaled-rs/issues/704)) ([33c864d](https://github.com/GeiserX/tailscaled-rs/commit/33c864de885e4c500faf0d6da3bb4a02ccd9b9d1))
* **cli:** accept Go status flags for hiding self and peers ([#699](https://github.com/GeiserX/tailscaled-rs/issues/699)) ([8c3a6fa](https://github.com/GeiserX/tailscaled-rs/commit/8c3a6faa6ca4dd2ed8a6412d14f4599a46e9307c))
* **cli:** keep named get output scoped and reusable by set ([#714](https://github.com/GeiserX/tailscaled-rs/issues/714)) ([3363fe1](https://github.com/GeiserX/tailscaled-rs/commit/3363fe1c59fca185d8dfd5af95217127e7baecc5))
* **cli:** let scripts capture an initial IPN status and exit ([a4db8c5](https://github.com/GeiserX/tailscaled-rs/commit/a4db8c5b44fe3d8af10206186041a9cf7e1154c7))
* **cli:** match Go duration errors for Unicode and control bytes ([#702](https://github.com/GeiserX/tailscaled-rs/issues/702)) ([53160fb](https://github.com/GeiserX/tailscaled-rs/commit/53160fb8dcb2e7dd512b57056dd18aa27b78f580))
* **cli:** prevent tnet wait and up from hanging past their timeout ([#716](https://github.com/GeiserX/tailscaled-rs/issues/716)) ([a51e303](https://github.com/GeiserX/tailscaled-rs/commit/a51e303f85017fbbd375873ebcd695b32254bb3e))
* **cli:** stop netcheck after one report when --every is zero ([#713](https://github.com/GeiserX/tailscaled-rs/issues/713)) ([742f35c](https://github.com/GeiserX/tailscaled-rs/commit/742f35c4f8f38a51e25f1851d8c9d1de3a795d55))
* **config:** accept the version field written by Go ([#700](https://github.com/GeiserX/tailscaled-rs/issues/700)) ([ee9b4cf](https://github.com/GeiserX/tailscaled-rs/commit/ee9b4cf9556e967d9febbe658fb6f50abd960def))
* **config:** respect repeated Version keys during the body pass ([73be6af](https://github.com/GeiserX/tailscaled-rs/commit/73be6af8e92544456bab4cfeb3d68a2fbdb764b6))
* **deps:** take tailscale-rs 0.65.0 so a node removed by control asks to log in again ([#719](https://github.com/GeiserX/tailscaled-rs/issues/719)) ([0679e1f](https://github.com/GeiserX/tailscaled-rs/commit/0679e1fbd7c738d2c343a2c7476de2c2cad781b0))
* **deps:** take tailscale-rs 0.66.0 so link changes, Funnel close and SSH checks behave like Go ([#724](https://github.com/GeiserX/tailscaled-rs/issues/724)) ([bb708ba](https://github.com/GeiserX/tailscaled-rs/commit/bb708ba8a678297387828e489b837874d457169c))
* **ipn:** keep exit-node suggestions updating after the engine bus drops a slow watcher ([f2af823](https://github.com/GeiserX/tailscaled-rs/commit/f2af82328859b38ff65b8a0463d4d83e072578d4))
* **linkmon:** rebind when an address moves between interfaces ([#705](https://github.com/GeiserX/tailscaled-rs/issues/705)) ([87b5906](https://github.com/GeiserX/tailscaled-rs/commit/87b5906abaa4d38767d1be765c46d00edb49764e))
* **linkmon:** retry a failed rebind while the path still differs ([ef94f40](https://github.com/GeiserX/tailscaled-rs/commit/ef94f407f9522f5075186377c2cea316682bd67e))
* **localapi:** release idle watch permits when clients disconnect ([0d69980](https://github.com/GeiserX/tailscaled-rs/commit/0d6998096016074a5884e1a247b77869aea2f438))
* **policy:** accept shared policy files containing GUI preferences ([#706](https://github.com/GeiserX/tailscaled-rs/issues/706)) ([10232d7](https://github.com/GeiserX/tailscaled-rs/commit/10232d730a9f0718ad91fe526c56fce1a3e4920f))
* **prefs:** preserve saved settings when advertised lists are null ([#701](https://github.com/GeiserX/tailscaled-rs/issues/701)) ([3916661](https://github.com/GeiserX/tailscaled-rs/commit/3916661df015cc1430c4cc8191e52aca4e82b9a7))
* **profiles:** choose the first listed profile for a shared nickname ([#708](https://github.com/GeiserX/tailscaled-rs/issues/708)) ([ea70298](https://github.com/GeiserX/tailscaled-rs/commit/ea702985102901843509e0ecf0ae162798b14c3f))
* **serve:** prevent Funnel from choosing the wrong HTTPS backend ([#703](https://github.com/GeiserX/tailscaled-rs/issues/703)) ([a77bf95](https://github.com/GeiserX/tailscaled-rs/commit/a77bf956117765f97b770a819e523951d4ed8118))
* **serve:** refuse stale serve writes and say when a foreground serve holds the port ([c783f58](https://github.com/GeiserX/tailscaled-rs/commit/c783f582c087bfb22dfe70c9e5636b83fd1f976e))
* **serve:** remove foreground Serve and Funnel entries when their clients disconnect ([#720](https://github.com/GeiserX/tailscaled-rs/issues/720)) ([1af4e90](https://github.com/GeiserX/tailscaled-rs/commit/1af4e90d00869293f2fc5062a40ffcd3a5361b90))
* **status:** read health warnings once with the device state ([c090eb8](https://github.com/GeiserX/tailscaled-rs/commit/c090eb8570584c756e38bdf8c25071ac0b41637f))
* **status:** warn when peers advertise routes that --accept-routes=false ignores ([#718](https://github.com/GeiserX/tailscaled-rs/issues/718)) ([cbbb97f](https://github.com/GeiserX/tailscaled-rs/commit/cbbb97fb15bceec71c42acba4feed7b0963cca8a))

## [0.68.9](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.8...v0.68.9) (2026-11-24)


### Bug Fixes

* **deps:** take etherparse 0.19.1 for the RUSTSEC-2026-0596 out-of-bounds read ([#674](https://github.com/GeiserX/tailscaled-rs/issues/674)) ([74f56cf](https://github.com/GeiserX/tailscaled-rs/commit/74f56cfc2db1744a448b2c3376f9a7d51041119a))

## [0.68.8](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.7...v0.68.8) (2026-11-01)


### Bug Fixes

* **deps:** pin engine v0.58.5 so release binaries ship patched russh and crypto-bigint ([#665](https://github.com/GeiserX/tailscaled-rs/issues/665)) ([ad14919](https://github.com/GeiserX/tailscaled-rs/commit/ad149190225af2598a45ce8053e4ed44643ab00e))

## [0.68.7](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.6...v0.68.7) (2026-10-30)


### Bug Fixes

* **deps:** keep advertised endpoints after a control reconnect with engine 0.58.4 ([#662](https://github.com/GeiserX/tailscaled-rs/issues/662)) ([d0b2e02](https://github.com/GeiserX/tailscaled-rs/commit/d0b2e02b7b44ba290e5d8d89437862d0890ca573))

## [0.68.6](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.5...v0.68.6) (2026-10-21)


### Bug Fixes

* **deps:** close the russh SSH server advisories with engine 0.58.2 ([#657](https://github.com/GeiserX/tailscaled-rs/issues/657)) ([1a86cda](https://github.com/GeiserX/tailscaled-rs/commit/1a86cda12ee7eee88d1c777e5f05589513f65835))

## [0.68.5](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.4...v0.68.5) (2026-10-20)


### Bug Fixes

* **deps:** stop trusting certificates minted with the leaked eMudhra keys ([#655](https://github.com/GeiserX/tailscaled-rs/issues/655)) ([54eae07](https://github.com/GeiserX/tailscaled-rs/commit/54eae07f80c9525597c217fdcd916e6846bb1d9c))

## [0.68.4](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.3...v0.68.4) (2026-10-19)


### Bug Fixes

* **deps:** reach peers behind hard NATs directly with engine 0.58.0 port mapping ([#651](https://github.com/GeiserX/tailscaled-rs/issues/651)) ([ac65e07](https://github.com/GeiserX/tailscaled-rs/commit/ac65e07f9f0109fecf760ecf29b64ae95225a776))

## [0.68.3](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.2...v0.68.3) (2026-10-17)


### Bug Fixes

* **deps:** reconnect a stalled map poll and keep UDP receive alive on tailscale-rs 0.57.8 ([#649](https://github.com/GeiserX/tailscaled-rs/issues/649)) ([0f7de6e](https://github.com/GeiserX/tailscaled-rs/commit/0f7de6e4f85caaccf81d450d359fe8d8207a63b7))

## [0.68.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.1...v0.68.2) (2026-10-15)


### Bug Fixes

* **deps:** release the daemon on the tailscale-rs 0.57.7 pin ([#647](https://github.com/GeiserX/tailscaled-rs/issues/647)) ([0fc70d9](https://github.com/GeiserX/tailscaled-rs/commit/0fc70d994a5c057699d759f3791ca93aff667b0a))

## [0.68.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.68.0...v0.68.1) (2026-10-14)


### Bug Fixes

* **serve:** status shows refused entries as refused, and CI runs the Headscale smoke test ([#644](https://github.com/GeiserX/tailscaled-rs/issues/644)) ([bec8b82](https://github.com/GeiserX/tailscaled-rs/commit/bec8b82cb60e33a5de6a93c18232f1f4097cb4cc))

## [0.68.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.67.4...v0.68.0) (2026-10-14)


### Features

* **serve:** follow the engine to Go's ServeConfig shape on the v0.57.5 pin ([#641](https://github.com/GeiserX/tailscaled-rs/issues/641)) ([7fc2a2a](https://github.com/GeiserX/tailscaled-rs/commit/7fc2a2a9ad47442e4e1003e162cefa842e7f3c85))

## [0.67.4](https://github.com/GeiserX/tailscaled-rs/compare/v0.67.3...v0.67.4) (2026-10-13)


### Bug Fixes

* **ipn:** announce a raced exit-node suggestion once, never swallow one ([#631](https://github.com/GeiserX/tailscaled-rs/issues/631)) ([f95330a](https://github.com/GeiserX/tailscaled-rs/commit/f95330a6a9b18489b4311d08640d20a60096a6ff))

## [0.67.3](https://github.com/GeiserX/tailscaled-rs/compare/v0.67.2...v0.67.3) (2026-10-07)


### Bug Fixes

* **exit-node:** tell the operator where a withheld node's id is logged ([f03d958](https://github.com/GeiserX/tailscaled-rs/commit/f03d95828713f472392e942e809cc66ad860ad4d))
* **exit-node:** tell the operator where a withheld node's id is logged ([#624](https://github.com/GeiserX/tailscaled-rs/issues/624)) ([f03d958](https://github.com/GeiserX/tailscaled-rs/commit/f03d95828713f472392e942e809cc66ad860ad4d))

## [0.67.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.67.1...v0.67.2) (2026-10-06)


### Bug Fixes

* **deps:** follow the engine to russh 0.63.2 to close four advisories ([#611](https://github.com/GeiserX/tailscaled-rs/issues/611)) ([54866a4](https://github.com/GeiserX/tailscaled-rs/commit/54866a45f6a23e9f388765d301a667ccb038a904))

## [0.67.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.67.0...v0.67.1) (2026-10-06)


### Bug Fixes

* **exit-node:** don't report a policy refusal as an empty tailnet ([#603](https://github.com/GeiserX/tailscaled-rs/issues/603)) ([e1cd13e](https://github.com/GeiserX/tailscaled-rs/commit/e1cd13ef0e0a17e0eee3048d5a26abb07d3e20c6))
* **watch:** stop holding an unregistered node's first frame for 500 ms ([#606](https://github.com/GeiserX/tailscaled-rs/issues/606)) ([4f0ed20](https://github.com/GeiserX/tailscaled-rs/commit/4f0ed20c5ddb95edc3dc172c703ff6e54ff5ca4b))

## [0.67.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.66.1...v0.67.0) (2026-09-30)


### Features

* **localapi:** land the notify identity fields on top of main's version ([#569](https://github.com/GeiserX/tailscaled-rs/issues/569)) ([ba180be](https://github.com/GeiserX/tailscaled-rs/commit/ba180bec12753b9d2438a47f7a655c077efffbe2))
* **watch:** let a watcher get its status snapshot on the same stream ([#580](https://github.com/GeiserX/tailscaled-rs/issues/580)) ([8048737](https://github.com/GeiserX/tailscaled-rs/commit/8048737462474569276588108a6aa98ca19f7474))

## [0.66.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.66.0...v0.66.1) (2026-09-29)


### Bug Fixes

* **configure:** report kubeconfig write errors bare and merge UTF-16 files as Go does ([#541](https://github.com/GeiserX/tailscaled-rs/issues/541)) ([daf30a0](https://github.com/GeiserX/tailscaled-rs/commit/daf30a0f383c6f34b836e453c417d2b73bac5361))

## [0.66.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.65.1...v0.66.0) (2026-09-29)


### Features

* **watch:** tell watchers the exit-node suggestion instead of making them poll ([#546](https://github.com/GeiserX/tailscaled-rs/issues/546)) ([7a49eb0](https://github.com/GeiserX/tailscaled-rs/commit/7a49eb0f2c0a82413f9ae21295902910bd263dd1))


### Bug Fixes

* **cli:** print Go's --host-routes refusal as Go does, one dash included ([#543](https://github.com/GeiserX/tailscaled-rs/issues/543)) ([d52fa09](https://github.com/GeiserX/tailscaled-rs/commit/d52fa092a3d949ec4b61e1133327106d30a623c0))
* **conffile:** stop attributing our route refusals to upstream's parser ([#551](https://github.com/GeiserX/tailscaled-rs/issues/551)) ([ff89050](https://github.com/GeiserX/tailscaled-rs/commit/ff89050963e7492fb0faf6c3453ca0cec5b24c6b))
* **configure:** report kubeconfig io failures in Go's words, not Rust's ([#539](https://github.com/GeiserX/tailscaled-rs/issues/539)) ([c9c2f14](https://github.com/GeiserX/tailscaled-rs/commit/c9c2f147a89aa4e9518641804fb4dc7e5eb031c1))
* **ip:** report an addressless node's state instead of "node is not up" ([#552](https://github.com/GeiserX/tailscaled-rs/issues/552)) ([469d45e](https://github.com/GeiserX/tailscaled-rs/commit/469d45e38b700ee137ff6a8cf852aafede141436))
* **localapi:** keep the watch ruling true now initial_status is in Go's set ([#562](https://github.com/GeiserX/tailscaled-rs/issues/562)) ([d790bd5](https://github.com/GeiserX/tailscaled-rs/commit/d790bd51b050a34fb06beb264b19f2b4e9f267b7))
* **serve:** drop anyhow's `Error: ` from the refusals Go prints bare ([#544](https://github.com/GeiserX/tailscaled-rs/issues/544)) ([a8b5fbf](https://github.com/GeiserX/tailscaled-rs/commit/a8b5fbfdd66203c5d210d377f9f53d37bc2b65ee))
* **syspolicy:** only push a policy frame when the policy changed ([#531](https://github.com/GeiserX/tailscaled-rs/issues/531)) ([3977ad9](https://github.com/GeiserX/tailscaled-rs/commit/3977ad9aefbb7dbcb019f4ca570b7525dbb95f42))
* **web:** end an interrupted web run at exit 0, not 130 ([#547](https://github.com/GeiserX/tailscaled-rs/issues/547)) ([c872cca](https://github.com/GeiserX/tailscaled-rs/commit/c872ccaa0b9b19fc565737c32986568e3d100e31))

## [0.65.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.65.0...v0.65.1) (2026-09-28)


### Bug Fixes

* **ipn:** refuse a bad --advertise-tags in Go's words, not our own ([#538](https://github.com/GeiserX/tailscaled-rs/issues/538)) ([a38687b](https://github.com/GeiserX/tailscaled-rs/commit/a38687b3ec6938d0bbef5638aea6312d5666dcd6))
* **login:** drop an unfinished login's prefs, list a profile once it logs in ([#540](https://github.com/GeiserX/tailscaled-rs/issues/540)) ([2e53d95](https://github.com/GeiserX/tailscaled-rs/commit/2e53d95c899e250adfecde7beb98e9458fb97363))

## [0.65.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.64.0...v0.65.0) (2026-09-28)


### Features

* **watch:** let a watcher get its status snapshot on the same stream ([#494](https://github.com/GeiserX/tailscaled-rs/issues/494)) ([0564a18](https://github.com/GeiserX/tailscaled-rs/commit/0564a18197a0c5414112be13df33f30d6040483f))


### Bug Fixes

* **prefs:** refuse a dishonest auto-update claim on every ingress ([#530](https://github.com/GeiserX/tailscaled-rs/issues/530)) ([a787db8](https://github.com/GeiserX/tailscaled-rs/commit/a787db875dd190f70a988be9536f43ac9a2ecaf6))
* **tailnetd:** carry Go's --bird-socket sentence unbroken on line 1 ([#484](https://github.com/GeiserX/tailscaled-rs/issues/484)) ([84f399d](https://github.com/GeiserX/tailscaled-rs/commit/84f399db6b7b618067cdb9335607c3c22f58d3fb))
* **watch:** tell a notify watcher about its own node, not only its peers ([#497](https://github.com/GeiserX/tailscaled-rs/issues/497)) ([4dce9c2](https://github.com/GeiserX/tailscaled-rs/commit/4dce9c2759adc781b9f646c19d4a966f35ff9d8a))

## [0.64.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.63.2...v0.64.0) (2026-09-27)


### Features

* **watch:** put the exit-node suggestion on the notify bus ([#503](https://github.com/GeiserX/tailscaled-rs/issues/503)) ([b405f41](https://github.com/GeiserX/tailscaled-rs/commit/b405f41e3510a9408a8e03a9d8b427bea72e68c1))

## [0.63.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.63.1...v0.63.2) (2026-09-22)


### Bug Fixes

* a typo in the operator env file must not stop the daemon ([#521](https://github.com/GeiserX/tailscaled-rs/issues/521)) ([e34b40b](https://github.com/GeiserX/tailscaled-rs/commit/e34b40b93d0d983dcabdd09d8a0be14a64e94112))
* **configure:** stop wrapping kubeconfig read and merge errors Go returns bare ([#516](https://github.com/GeiserX/tailscaled-rs/issues/516)) ([16e5aae](https://github.com/GeiserX/tailscaled-rs/commit/16e5aae1724dd777a22e1f3ecfcd8aae514da4b5))
* **ipn:** gate SSH on the prefs an edit leaves behind, not on its mask ([#523](https://github.com/GeiserX/tailscaled-rs/issues/523)) ([413fe1b](https://github.com/GeiserX/tailscaled-rs/commit/413fe1b2b8c03eb66093a87369e0d5bfd9045c06))
* **login:** stop `login --nickname` renaming the logged-in profile ([#514](https://github.com/GeiserX/tailscaled-rs/issues/514)) ([c5e0c08](https://github.com/GeiserX/tailscaled-rs/commit/c5e0c0887d0e77e619c5bc5040f3668631a7e2c9))
* **prefs:** refuse what Go refuses for --exit-node, in Go's words ([#522](https://github.com/GeiserX/tailscaled-rs/issues/522)) ([052b53d](https://github.com/GeiserX/tailscaled-rs/commit/052b53d8381ffb6bee96694cecbd6c7d90cf19c1))

## [0.63.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.63.0...v0.63.1) (2026-09-22)


### Bug Fixes

* **captive:** trigger portal detection on ip-forwarding-off like Go ([#513](https://github.com/GeiserX/tailscaled-rs/issues/513)) ([e759491](https://github.com/GeiserX/tailscaled-rs/commit/e7594910b0467d0cde8366e74e0d9fe93e91336d))
* **down:** ask Go's Continue? at a terminal and print its abort bare ([#511](https://github.com/GeiserX/tailscaled-rs/issues/511)) ([232da7c](https://github.com/GeiserX/tailscaled-rs/commit/232da7ca7f4a63b5bb3e128c2df1f4ba5dbd230b))

## [0.63.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.62.2...v0.63.0) (2026-09-22)


### Features

* **watch:** send the session id foreground serve needs, and the version ([#495](https://github.com/GeiserX/tailscaled-rs/issues/495)) ([a01efaf](https://github.com/GeiserX/tailscaled-rs/commit/a01efaf6050b82a01a8125c6a91dcf4d3897422d))


### Bug Fixes

* **cli:** give Go's flag-parse refusals Go's exit status, not 1 ([#486](https://github.com/GeiserX/tailscaled-rs/issues/486)) ([c324a67](https://github.com/GeiserX/tailscaled-rs/commit/c324a67b9db5e22f58db34d3e893bc78ccb61c75))
* **lock:** make `lock log --json=1` emit Go's schema-1 Messages document ([#506](https://github.com/GeiserX/tailscaled-rs/issues/506)) ([d2cd140](https://github.com/GeiserX/tailscaled-rs/commit/d2cd1405e87f281834c42508028a1ac233291b26))
* **tun:** let the device open judge non-root TUN off macOS at bring-up ([#507](https://github.com/GeiserX/tailscaled-rs/issues/507)) ([b2d9484](https://github.com/GeiserX/tailscaled-rs/commit/b2d9484eb82c59b9a40e317dc85855926cb3b584))

## [0.62.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.62.1...v0.62.2) (2026-09-13)


### Bug Fixes

* **conffile:** let an explicit empty AdvertiseRoutes withdraw the routes ([#469](https://github.com/GeiserX/tailscaled-rs/issues/469)) ([07014b1](https://github.com/GeiserX/tailscaled-rs/commit/07014b168464458b4c056eb7a37fbb00d6bfcc8e))
* **configure:** word kubeconfig write failures the way Go words them ([#479](https://github.com/GeiserX/tailscaled-rs/issues/479)) ([8b73c68](https://github.com/GeiserX/tailscaled-rs/commit/8b73c685c4a3935b1a131cb8903b0cb5837ec890))
* **ip:** fail on an addressless target the way tailscale ip does ([#466](https://github.com/GeiserX/tailscaled-rs/issues/466)) ([154955d](https://github.com/GeiserX/tailscaled-rs/commit/154955db594d47ce220e256b13174a40f795db24))
* **ip:** resolve `tnet ip <name>` the way `tailscale ip` resolves it ([#468](https://github.com/GeiserX/tailscaled-rs/issues/468)) ([ec78e84](https://github.com/GeiserX/tailscaled-rs/commit/ec78e847b50cefe5bd3cbc953cf24b275bf56770))
* **serve:** make a refused serve command line answer the way Go's does ([#476](https://github.com/GeiserX/tailscaled-rs/issues/476)) ([66b8f8c](https://github.com/GeiserX/tailscaled-rs/commit/66b8f8c2508ad6128340da1460c7054e21908e85))
* **switch:** refuse an unknown target with Go's bare No profile named ([#471](https://github.com/GeiserX/tailscaled-rs/issues/471)) ([16207c1](https://github.com/GeiserX/tailscaled-rs/commit/16207c1205576a10e81ccab4e89c139dc0b7378f))
* **web:** start the tailscaled web client before serving, as Go does ([#472](https://github.com/GeiserX/tailscaled-rs/issues/472)) ([965f73f](https://github.com/GeiserX/tailscaled-rs/commit/965f73fbf4591c84529466ec844c728f037be476))
* **web:** take --origin unvalidated and keep it out of the printed URL ([#475](https://github.com/GeiserX/tailscaled-rs/issues/475)) ([9340f88](https://github.com/GeiserX/tailscaled-rs/commit/9340f884ce16af5e8fb84e029fda2d8246c40421))

## [0.62.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.62.0...v0.62.1) (2026-09-13)


### Bug Fixes

* **tests:** free the parity ledger contract from one edition's PR number ([#463](https://github.com/GeiserX/tailscaled-rs/issues/463)) ([5d3ead6](https://github.com/GeiserX/tailscaled-rs/commit/5d3ead6ba71bdff512c7295562a8ba6c6fe59e65))

## [0.62.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.61.0...v0.62.0) (2026-09-12)


### Features

* **ipn:** enrol a node from the AuthKey its policy file carries ([#459](https://github.com/GeiserX/tailscaled-rs/issues/459)) ([7346530](https://github.com/GeiserX/tailscaled-rs/commit/73465305176161097a84905b48cb3125c56429aa))

## [0.61.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.60.0...v0.61.0) (2026-09-12)


### Features

* **ipn:** bound a permitted always-on disconnect by ReconnectAfter ([#454](https://github.com/GeiserX/tailscaled-rs/issues/454)) ([093e570](https://github.com/GeiserX/tailscaled-rs/commit/093e57053c5619a4da4a7709fd5c349992fb9996))
* **ipn:** refuse a policy-pinned exit node instead of overwriting it ([#457](https://github.com/GeiserX/tailscaled-rs/issues/457)) ([fed5cd4](https://github.com/GeiserX/tailscaled-rs/commit/fed5cd429787b3ea3264c01039525518f03be8f0))
* **localapi:** give AllowTailscaledRestart an operation to permit ([#455](https://github.com/GeiserX/tailscaled-rs/issues/455)) ([7fbd94c](https://github.com/GeiserX/tailscaled-rs/commit/7fbd94c1e1f2fdd1c5a9b7eb83bc263e24c801d7))


### Bug Fixes

* **ipn:** stop exit-node suggest recommending nodes policy excludes ([#451](https://github.com/GeiserX/tailscaled-rs/issues/451)) ([561e2cb](https://github.com/GeiserX/tailscaled-rs/commit/561e2cb94547f45b2b266669fa68bdd9ad79450d))

## [0.60.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.59.0...v0.60.0) (2026-09-12)


### Features

* **watch:** let a watcher see the effective policy, not just poll for it ([#448](https://github.com/GeiserX/tailscaled-rs/issues/448)) ([358b0bf](https://github.com/GeiserX/tailscaled-rs/commit/358b0bf5ebf6aa4623b10e26283cc5b92e914d90))

## [0.59.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.58.0...v0.59.0) (2026-09-12)


### Features

* **syspolicy:** apply the MDM policy file instead of just reporting it ([#445](https://github.com/GeiserX/tailscaled-rs/issues/445)) ([eb52bd6](https://github.com/GeiserX/tailscaled-rs/commit/eb52bd61f3ea0632f3687c09a8c10dd75044d4b8))

## [0.58.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.57.0...v0.58.0) (2026-09-12)


### Features

* **ipn:** enforce always-on mode so a disconnect can be refused ([#442](https://github.com/GeiserX/tailscaled-rs/issues/442)) ([38f962b](https://github.com/GeiserX/tailscaled-rs/commit/38f962b352a0d1dda9c9f4b4588fda80ae8f474a))


### Bug Fixes

* **up,set:** accept --advertise-tags values without the tag: prefix ([#441](https://github.com/GeiserX/tailscaled-rs/issues/441)) ([2b5ff4e](https://github.com/GeiserX/tailscaled-rs/commit/2b5ff4e11c37c066a28a3eab9e4d06175f27ad81))

## [0.57.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.56.2...v0.57.0) (2026-09-12)


### Features

* **envknob:** give macOS a place to set the envknobs tailnetd obeys ([#437](https://github.com/GeiserX/tailscaled-rs/issues/437)) ([e5856e2](https://github.com/GeiserX/tailscaled-rs/commit/e5856e2e647bb36d5120abb4502d67485b67cff0))


### Bug Fixes

* **prefs:** refuse a default route advertised in one family only ([#439](https://github.com/GeiserX/tailscaled-rs/issues/439)) ([b4e229e](https://github.com/GeiserX/tailscaled-rs/commit/b4e229e5cee0f324d99a97d5ee3fabaf5e2ceb7c))

## [0.56.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.56.1...v0.56.2) (2026-09-12)


### Bug Fixes

* **prefs:** refuse an exit node that could never route traffic ([#435](https://github.com/GeiserX/tailscaled-rs/issues/435)) ([c998fd3](https://github.com/GeiserX/tailscaled-rs/commit/c998fd335fbec583e967fe6ea92851f3d5996ad9))
* **serve:** refuse Funnel while shields-up blocks all inbound ([#433](https://github.com/GeiserX/tailscaled-rs/issues/433)) ([635d210](https://github.com/GeiserX/tailscaled-rs/commit/635d2104cbefb95bb4c8adf16d74ec444e380f44))

## [0.56.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.56.0...v0.56.1) (2026-09-12)


### Bug Fixes

* **prefs:** refuse an auto-update opt-in a node could never honour ([#430](https://github.com/GeiserX/tailscaled-rs/issues/430)) ([750c156](https://github.com/GeiserX/tailscaled-rs/commit/750c156a4bf9869f267cfab82da6e2861f2e72a2))

## [0.56.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.13...v0.56.0) (2026-09-11)


### Features

* **ssh:** refuse --ssh when the operator has disabled the SSH server ([#426](https://github.com/GeiserX/tailscaled-rs/issues/426)) ([c40d488](https://github.com/GeiserX/tailscaled-rs/commit/c40d488456970825d0e6b50632a762ee8073fca9))

## [0.55.13](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.12...v0.55.13) (2026-09-10)


### Bug Fixes

* **down:** a refused lose-ssh `down` must end in Go's abort error ([#416](https://github.com/GeiserX/tailscaled-rs/issues/416)) ([733b905](https://github.com/GeiserX/tailscaled-rs/commit/733b9056e84976e2ef3993e9033bc8cacfc69952))

## [0.55.12](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.11...v0.55.12) (2026-09-10)


### Bug Fixes

* **captive:** a down link's leftover address is not a live network ([#414](https://github.com/GeiserX/tailscaled-rs/issues/414)) ([3508d32](https://github.com/GeiserX/tailscaled-rs/commit/3508d327c1693cf9e1ebe148bb909edc65250ce8))
* **captive:** probe the node whose host network died, not only its relay ([#411](https://github.com/GeiserX/tailscaled-rs/issues/411)) ([3b13091](https://github.com/GeiserX/tailscaled-rs/commit/3b13091fc2de711c929d95f935cf91890f3d4ab3))

## [0.55.11](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.10...v0.55.11) (2026-09-10)


### Bug Fixes

* **cert:** restore Go's cert usage hint wording and line placement ([#406](https://github.com/GeiserX/tailscaled-rs/issues/406)) ([1f4f61e](https://github.com/GeiserX/tailscaled-rs/commit/1f4f61ec66f8c245590ad3a9865f696ae5851ace))

## [0.55.10](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.9...v0.55.10) (2026-09-09)


### Bug Fixes

* **ping:** diagnose a stopped or logged-out local node instead of the peer ([#405](https://github.com/GeiserX/tailscaled-rs/issues/405)) ([b26c3e5](https://github.com/GeiserX/tailscaled-rs/commit/b26c3e59ade523be3f2ba69cd412138439ae415d))
* **tnet:** stop `lock log --json` stamping Go's schema 1 on fork output ([#403](https://github.com/GeiserX/tailscaled-rs/issues/403)) ([cd5f1f3](https://github.com/GeiserX/tailscaled-rs/commit/cd5f1f32af5566415417e4dcbeace106d44269ab))

## [0.55.9](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.8...v0.55.9) (2026-09-09)


### Bug Fixes

* **tun:** stop refusing `--tun` to a CAP_NET_ADMIN daemon off macOS ([#401](https://github.com/GeiserX/tailscaled-rs/issues/401)) ([c2d55d1](https://github.com/GeiserX/tailscaled-rs/commit/c2d55d106b731b95f6c3ae63d1ff6b7f8b3be959))

## [0.55.8](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.7...v0.55.8) (2026-09-07)


### Bug Fixes

* **login:** take the flags Go's shared up/login flag set gives login ([#397](https://github.com/GeiserX/tailscaled-rs/issues/397)) ([9ac7ec8](https://github.com/GeiserX/tailscaled-rs/commit/9ac7ec82ec6cacb41a11290c17970e55c8e88932))
* **set:** take Go's `--sync=false` spelling instead of dying at the parser ([#399](https://github.com/GeiserX/tailscaled-rs/issues/399)) ([4c10557](https://github.com/GeiserX/tailscaled-rs/commit/4c10557527542809180f65d3235865ba28db6924))

## [0.55.7](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.6...v0.55.7) (2026-09-07)


### Bug Fixes

* **ip:** fail `tnet ip -6` on a node with no IPv6 instead of exiting 0 ([#394](https://github.com/GeiserX/tailscaled-rs/issues/394)) ([ec4a7cb](https://github.com/GeiserX/tailscaled-rs/commit/ec4a7cbc6c697b1fcad93706e64a8b46fa7b2ff8))

## [0.55.6](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.5...v0.55.6) (2026-09-07)


### Bug Fixes

* **config:** refuse advertised routes with host bits set, like Go ([#391](https://github.com/GeiserX/tailscaled-rs/issues/391)) ([310db72](https://github.com/GeiserX/tailscaled-rs/commit/310db727aed67cd66754a3bf99b951eed0883805))
* **ip:** resolve a node by any of its addresses, not just its IPv4 ([#392](https://github.com/GeiserX/tailscaled-rs/issues/392)) ([b8e7996](https://github.com/GeiserX/tailscaled-rs/commit/b8e7996d496f7287834239af5becaf43f2960cdc))
* **web:** take Go's --origin host, and stop refusing --listen under --cgi ([#389](https://github.com/GeiserX/tailscaled-rs/issues/389)) ([d1922fd](https://github.com/GeiserX/tailscaled-rs/commit/d1922fd260413899d25108ad0d22faadc7d83ae6))

## [0.55.5](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.4...v0.55.5) (2026-09-06)


### Bug Fixes

* **serve:** keep Go's refusals for a too-high port and a non-letter app cap ([#387](https://github.com/GeiserX/tailscaled-rs/issues/387)) ([02ae9df](https://github.com/GeiserX/tailscaled-rs/commit/02ae9df37e666fe54e5eb7a0b9192ea6fc7c8af0))

## [0.55.4](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.3...v0.55.4) (2026-09-06)


### Bug Fixes

* **configure kubeconfig:** refuse unwritable targets, create nested ones ([#385](https://github.com/GeiserX/tailscaled-rs/issues/385)) ([e273fa5](https://github.com/GeiserX/tailscaled-rs/commit/e273fa5e054949fa83a2aa0c0ef25b4c2934f543))
* **debug resolve:** report an empty hostname as "no such host", not as an empty address family ([#382](https://github.com/GeiserX/tailscaled-rs/issues/382)) ([268e12d](https://github.com/GeiserX/tailscaled-rs/commit/268e12dc7782fbff736dc4d0625e817ad7156ac0))
* **tailnetd:** keep Go's own sentence in the --bird-socket refusal ([#383](https://github.com/GeiserX/tailscaled-rs/issues/383)) ([a998541](https://github.com/GeiserX/tailscaled-rs/commit/a998541ab20bdd2fff51bbb95ab132857b0e7982))

## [0.55.3](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.2...v0.55.3) (2026-09-06)


### Bug Fixes

* **localapi:** stop an older daemon reading `switch --new` as a plain switch ([#379](https://github.com/GeiserX/tailscaled-rs/issues/379)) ([8ca8cba](https://github.com/GeiserX/tailscaled-rs/commit/8ca8cba2c9ae208d9ef8c79c5997a80ad3370635))

## [0.55.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.1...v0.55.2) (2026-09-06)


### Bug Fixes

* **switch:** refuse a switch target that names no profile instead of creating it ([#376](https://github.com/GeiserX/tailscaled-rs/issues/376)) ([11b7f93](https://github.com/GeiserX/tailscaled-rs/commit/11b7f935a35f9b8c2e38256d0bf091cd565b2c6f))

## [0.55.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.55.0...v0.55.1) (2026-09-05)


### Bug Fixes

* **portmap:** release a PCP mapping the gateway still recognises ([#373](https://github.com/GeiserX/tailscaled-rs/issues/373)) ([5131774](https://github.com/GeiserX/tailscaled-rs/commit/5131774b534642253a896066d7ede7e4b1a41a90))

## [0.55.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.54.3...v0.55.0) (2026-09-05)


### Features

* **portmap:** ask the router for a port when STUN cannot punch through ([#372](https://github.com/GeiserX/tailscaled-rs/issues/372)) ([45d85c3](https://github.com/GeiserX/tailscaled-rs/commit/45d85c3089c2496a6616610826aec60224e42449))


### Bug Fixes

* **portmap:** stop a closed client from leaving a mapping on the router ([#370](https://github.com/GeiserX/tailscaled-rs/issues/370)) ([86c4055](https://github.com/GeiserX/tailscaled-rs/commit/86c40558718ac9cb075fb5b9858dc42f699e7bb9))

## [0.54.3](https://github.com/GeiserX/tailscaled-rs/compare/v0.54.2...v0.54.3) (2026-09-05)


### Bug Fixes

* **portmap:** stop an abandoned debug run and defuse its log lines ([#368](https://github.com/GeiserX/tailscaled-rs/issues/368)) ([566984a](https://github.com/GeiserX/tailscaled-rs/commit/566984ae1dabc2e0a62592b4cfda396abb9dd09e))

## [0.54.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.54.1...v0.54.2) (2026-09-05)


### Bug Fixes

* **audit:** restate the totals the re-derived parity audit dropped ([#364](https://github.com/GeiserX/tailscaled-rs/issues/364)) ([1cda69d](https://github.com/GeiserX/tailscaled-rs/commit/1cda69dcde2ca5bf5fc4bdcebddc15f8c13b6f8b))

## [0.54.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.54.0...v0.54.1) (2026-09-03)


### Bug Fixes

* **cli:** print Go's own reload-config lines so scripts still match ([#354](https://github.com/GeiserX/tailscaled-rs/issues/354)) ([bd471fa](https://github.com/GeiserX/tailscaled-rs/commit/bd471faa9fa91a979ddb0c981d60155a75b24d14))

## [0.54.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.53.0...v0.54.0) (2026-09-03)


### Features

* **appc-routes:** tell the operator the app connector advertises but never learns a route ([#341](https://github.com/GeiserX/tailscaled-rs/issues/341)) ([3d274d4](https://github.com/GeiserX/tailscaled-rs/commit/3d274d43cc4751ef695fe5e4d9e56592d8fbdcb6))
* **configure:** adopt Go's macOS `sysext`/`mac-vpn`, rule the host-integration set out of scope ([#303](https://github.com/GeiserX/tailscaled-rs/issues/303)) ([73859c8](https://github.com/GeiserX/tailscaled-rs/commit/73859c867d520225267fc466c8f52e3c5aa131ef))
* **debug:** port `debug resolve`, the one lookup that needs no daemon ([#304](https://github.com/GeiserX/tailscaled-rs/issues/304)) ([fe65d46](https://github.com/GeiserX/tailscaled-rs/commit/fe65d46efb343c0b9fdedf3b515015f931760d87))
* **service:** let this build see the Tailscale Services (VIPs) a node can reach ([#309](https://github.com/GeiserX/tailscaled-rs/issues/309)) ([7dec267](https://github.com/GeiserX/tailscaled-rs/commit/7dec267124636249220453da7d742affd700dd81))
* **set:** carry Go's last four `set` pref flags so a ported command line says what is missing ([#310](https://github.com/GeiserX/tailscaled-rs/issues/310)) ([1973cf9](https://github.com/GeiserX/tailscaled-rs/commit/1973cf95b8f6718570964e326ec29c9837fc0e12))
* **syspolicy:** let an admin supply policy with `tailnetd --syspolicy-file` ([#308](https://github.com/GeiserX/tailscaled-rs/issues/308)) ([a6c3cef](https://github.com/GeiserX/tailscaled-rs/commit/a6c3cefc8bdf3392dab08d3ee46e4ca4b4db9796))
* **tailnetd:** diagnose a node that never comes up, without a running daemon ([#324](https://github.com/GeiserX/tailscaled-rs/issues/324)) ([a515d4a](https://github.com/GeiserX/tailscaled-rs/commit/a515d4ac18604fe83bad8662e72acfe9617a23ca))
* **tailnetd:** refuse Go's two TPM flags by name, and record the state-at-rest decision ([#325](https://github.com/GeiserX/tailscaled-rs/issues/325)) ([054224c](https://github.com/GeiserX/tailscaled-rs/commit/054224c908f8cbef983b38c6f61cce0cb12d412e))
* **tailnetd:** take Go's `--tun`, the flag every unit file passes ([#344](https://github.com/GeiserX/tailscaled-rs/issues/344)) ([9f6c2cb](https://github.com/GeiserX/tailscaled-rs/commit/9f6c2cb79193c0e38be84ff5889c820774950a35))
* **tnet:** give `down` Go's `--reason` and its lose-SSH refusal ([#336](https://github.com/GeiserX/tailscaled-rs/issues/336)) ([02d4d93](https://github.com/GeiserX/tailscaled-rs/commit/02d4d9331aabf6b2a1d2a985752b25ee34d29538))
* **tnet:** give `exit-node list` Go's columns, `--filter` and refusals ([#331](https://github.com/GeiserX/tailscaled-rs/issues/331)) ([e3da1da](https://github.com/GeiserX/tailscaled-rs/commit/e3da1dac5abce5e2742d784fb574bf4814a67f5a))
* **tnet:** let `ping` take the peer name you already know it by ([#337](https://github.com/GeiserX/tailscaled-rs/issues/337)) ([8dd1ca5](https://github.com/GeiserX/tailscaled-rs/commit/8dd1ca50de2b0ff1f24fd7390a32326b7e87ebfe))
* **tnet:** make `bugreport` carry evidence, not just a bare marker ([#330](https://github.com/GeiserX/tailscaled-rs/issues/330)) ([2d333c2](https://github.com/GeiserX/tailscaled-rs/commit/2d333c2e9ba8e32c357734f5606af72b696219b9))
* **tnet:** take `dns status --all`, and stop printing it by default ([#333](https://github.com/GeiserX/tailscaled-rs/issues/333)) ([95a3c81](https://github.com/GeiserX/tailscaled-rs/commit/95a3c81d7862ab1aeacf07e998cfc5c1008a891a))
* **tnet:** take Go's whois flow arguments, so `whois --proto=tcp ip:port` runs ([#327](https://github.com/GeiserX/tailscaled-rs/issues/327)) ([1329596](https://github.com/GeiserX/tailscaled-rs/commit/1329596f889119f61fc98cf75a06fc88c94a8f43))
* **up:** take Go's own `up` flag spellings so a ported command line runs ([#313](https://github.com/GeiserX/tailscaled-rs/issues/313)) ([09627e5](https://github.com/GeiserX/tailscaled-rs/commit/09627e5c404039c3dee8e13a207785b5f6b77bf4))
* **web:** let a reverse-proxied or CGI-served web UI state the URL it is really reached at ([#326](https://github.com/GeiserX/tailscaled-rs/issues/326)) ([12f170a](https://github.com/GeiserX/tailscaled-rs/commit/12f170a8a062c7a8f94ff9c7d16e647717016a87))


### Bug Fixes

* bound demo cert fetches and name the API `down --reason` needs ([#349](https://github.com/GeiserX/tailscaled-rs/issues/349)) ([593192b](https://github.com/GeiserX/tailscaled-rs/commit/593192bc6b0298a9de416f74ec39780379bcadb3))
* **captive:** probe the running node, not the one still coming up ([#340](https://github.com/GeiserX/tailscaled-rs/issues/340)) ([842a5db](https://github.com/GeiserX/tailscaled-rs/commit/842a5dbcb17b633fbba2e309dc4310d415f887d6))
* **cert:** take Go's --serve-demo command line, which carries no domain ([#345](https://github.com/GeiserX/tailscaled-rs/issues/345)) ([075b24b](https://github.com/GeiserX/tailscaled-rs/commit/075b24b753757f073214828016530be03c608b21))
* **config:** stop `--config` silently dropping prefs this daemon already has ([#323](https://github.com/GeiserX/tailscaled-rs/issues/323)) ([771f55d](https://github.com/GeiserX/tailscaled-rs/commit/771f55d610c48c07d93d8b8308462dd8268ef141))
* **debug:** ask the daemon for its state dir instead of guessing from the CLI's environment ([#338](https://github.com/GeiserX/tailscaled-rs/issues/338)) ([b64d2cc](https://github.com/GeiserX/tailscaled-rs/commit/b64d2ccd254b71d7a68fe9fd7f9c6043dabe2df9))
* **file:** report the stuck-inbox `moved 0/N files` failure without `--verbose` ([#300](https://github.com/GeiserX/tailscaled-rs/issues/300)) ([370b9fa](https://github.com/GeiserX/tailscaled-rs/commit/370b9fab05bd80441b642b63a26ca829f8585880))
* **ip:** refuse the `-1`/`-4`/`-6` combinations Go refuses, instead of answering them with an empty set ([#319](https://github.com/GeiserX/tailscaled-rs/issues/319)) ([72d0519](https://github.com/GeiserX/tailscaled-rs/commit/72d051959f5a405c84c05a9345ceef431a844a86))
* **set:** a failed `--nickname` rename no longer skips the engine reconcile ([#297](https://github.com/GeiserX/tailscaled-rs/issues/297)) ([f3ca6e6](https://github.com/GeiserX/tailscaled-rs/commit/f3ca6e6ef2e7356eca9ff27c9b43253b6f1c547a))
* **ssh:** let ssh_config decide the login user when the target omits `user@` ([#305](https://github.com/GeiserX/tailscaled-rs/issues/305)) ([ede83c3](https://github.com/GeiserX/tailscaled-rs/commit/ede83c3182849df06f5dc44f5ba0dc355d67f193))
* **switch:** match Go's `switch remove` on the current profile, and its first-hit name matching ([#301](https://github.com/GeiserX/tailscaled-rs/issues/301)) ([172435b](https://github.com/GeiserX/tailscaled-rs/commit/172435bee4759281978a889d29619617df99365d))
* **tailnetd:** `--config` takes a source, so `optional:vm:user-data` boots instead of dying ([#306](https://github.com/GeiserX/tailscaled-rs/issues/306)) ([d57cc6a](https://github.com/GeiserX/tailscaled-rs/commit/d57cc6a9fca13210b676d5f39da7e3d09bf8a9a9))
* **tailnetd:** refuse `--bird-socket` by name instead of dying on an unknown argument ([#302](https://github.com/GeiserX/tailscaled-rs/issues/302)) ([2038aeb](https://github.com/GeiserX/tailscaled-rs/commit/2038aebb53a41fde148ef2a5e356394164d8b8be))
* **tailnetd:** stop `debug --get-url` faking a DNS failure for an IPv6 literal ([#335](https://github.com/GeiserX/tailscaled-rs/issues/335)) ([6aa85d3](https://github.com/GeiserX/tailscaled-rs/commit/6aa85d3b4f7053298a539c4919abd4ce1f4c723c))
* **tnet:** stop `lock init` treating a public key as the lock's secret ([#329](https://github.com/GeiserX/tailscaled-rs/issues/329)) ([aba3502](https://github.com/GeiserX/tailscaled-rs/commit/aba3502ebc197139d1591bc9658555fce8f717da))
* **tnet:** stop `lock log` succeeding on a lock-disabled node ([#339](https://github.com/GeiserX/tailscaled-rs/issues/339)) ([a68f1df](https://github.com/GeiserX/tailscaled-rs/commit/a68f1df756eb88807f5d7aa31624dbe52b04bf04))
* **tnet:** stop a mistyped tailnet-lock key aborting the process ([#346](https://github.com/GeiserX/tailscaled-rs/issues/346)) ([250955f](https://github.com/GeiserX/tailscaled-rs/commit/250955fc7d1dbbd47c943cfd6ec886cf0bba16a7))

## [0.53.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.52.2...v0.53.0) (2026-08-30)


### Features

* **cli:** accept the six Go flags a ported command line still died on ([#289](https://github.com/GeiserX/tailscaled-rs/issues/289)) ([a92d513](https://github.com/GeiserX/tailscaled-rs/commit/a92d5139113ae59037f3c3065aa332b3e3efa4e4))
* **configure:** emit the kubeconfig kubectl accepts, over http or https ([#288](https://github.com/GeiserX/tailscaled-rs/issues/288)) ([32719b6](https://github.com/GeiserX/tailscaled-rs/commit/32719b60f5e8baa549fc60a7fdcc7e6876571053))
* **health:** say when a captive portal is what's blocking the node ([#290](https://github.com/GeiserX/tailscaled-rs/issues/290)) ([ea567a3](https://github.com/GeiserX/tailscaled-rs/commit/ea567a3b6e9746ee5888b04650884332c50714f7))
* **packaging:** install tailnetd + tnet with Homebrew, and keep the formula honest ([#292](https://github.com/GeiserX/tailscaled-rs/issues/292)) ([12c941c](https://github.com/GeiserX/tailscaled-rs/commit/12c941cfd45ad4e40c88ff3a6d211dcf048ac7dd))
* **reload-config:** report whether the reload is live or waits for the next up ([#285](https://github.com/GeiserX/tailscaled-rs/issues/285)) ([d5eee15](https://github.com/GeiserX/tailscaled-rs/commit/d5eee155ffc64724c300dadcbada7a6fa890c56b))
* **serve:** take Go's serve/funnel flag grammar so ported commands run unedited ([#274](https://github.com/GeiserX/tailscaled-rs/issues/274)) ([358ab21](https://github.com/GeiserX/tailscaled-rs/commit/358ab219bd84ba1f583d6a54d765a5d9239cbe29))
* **tailnetd:** clean up macOS routes and DNS a hard-killed daemon left behind ([#278](https://github.com/GeiserX/tailscaled-rs/issues/278)) ([3d393c8](https://github.com/GeiserX/tailscaled-rs/commit/3d393c83dcc9c3fb5dfc131236023562cd20d65f))
* **tnet:** accept the Go up/set pref flags the engine can now carry ([#269](https://github.com/GeiserX/tailscaled-rs/issues/269)) ([9a49710](https://github.com/GeiserX/tailscaled-rs/commit/9a49710c1cec23b1d730631c2461b0c57153dc3f))
* **tnet:** add file get --verbose for Go-style Taildrop drain progress ([#276](https://github.com/GeiserX/tailscaled-rs/issues/276)) ([67456e5](https://github.com/GeiserX/tailscaled-rs/commit/67456e58d71efd7b5630ef925d500261317c3bad))
* **tnet:** make tnet report which state dir it picked, and which build it is ([#273](https://github.com/GeiserX/tailscaled-rs/issues/273)) ([1b8c977](https://github.com/GeiserX/tailscaled-rs/commit/1b8c9771bfde7a79dba500afd915452e85c35b84))
* **tnet:** point kubectl at a cluster fronted by a Tailscale auth proxy ([#262](https://github.com/GeiserX/tailscaled-rs/issues/262)) ([578d652](https://github.com/GeiserX/tailscaled-rs/commit/578d6522c649b1fa693b7ad9edc8f0c1f7c7c673))
* **tnet:** read the tailnet-lock update chain with `tnet lock log` ([#275](https://github.com/GeiserX/tailscaled-rs/issues/275)) ([ab19f18](https://github.com/GeiserX/tailscaled-rs/commit/ab19f183457354bf7aa11e2bf055317120d418cb))


### Bug Fixes

* **cli:** refuse `up --exit-node-allow-lan-access` with no exit node, and let `--nickname` rename the profile ([#294](https://github.com/GeiserX/tailscaled-rs/issues/294)) ([ca7c528](https://github.com/GeiserX/tailscaled-rs/commit/ca7c52836c4051f88df07ea607cf9fac6cec38d0))
* **configure:** merge into the user's kubeconfig instead of emitting one ([#296](https://github.com/GeiserX/tailscaled-rs/issues/296)) ([14a2b26](https://github.com/GeiserX/tailscaled-rs/commit/14a2b26f1df322e1d4cc37fb8118d94936e1930e))
* **serve:** give a ported serve command line Go's refusal, not "unsupported" ([#293](https://github.com/GeiserX/tailscaled-rs/issues/293)) ([a1ad4f5](https://github.com/GeiserX/tailscaled-rs/commit/a1ad4f54eb2e15cea5afa5dd7baa024924be0da3))
* **serve:** redirect targets are sent verbatim, not variable-expanded ([#287](https://github.com/GeiserX/tailscaled-rs/issues/287)) ([6d3d7a3](https://github.com/GeiserX/tailscaled-rs/commit/6d3d7a3060a55fcba25cb98450eaaff55745c6bc))
* **switch:** don't report a switch or a removal that never happened ([#279](https://github.com/GeiserX/tailscaled-rs/issues/279)) ([fa38b33](https://github.com/GeiserX/tailscaled-rs/commit/fa38b33e4a2b0ed745b80a792d94ebdc8f6d65d5))
* **taildrop:** resolve and vet the directory `file get` writes into, not just the leaf ([#286](https://github.com/GeiserX/tailscaled-rs/issues/286)) ([17f326e](https://github.com/GeiserX/tailscaled-rs/commit/17f326e6a443a87ca518b5f98bb07fa10fa24886))

## [0.52.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.52.1...v0.52.2) (2026-08-12)


### Bug Fixes

* **deps:** bump engine rev to pull russh 0.62.6 (4 security advisories) ([#256](https://github.com/GeiserX/tailscaled-rs/issues/256)) ([602bfc7](https://github.com/GeiserX/tailscaled-rs/commit/602bfc7c652d8cee05f0f43533a7b9c68e911d76))

## [0.52.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.52.0...v0.52.1) (2026-07-20)


### Bug Fixes

* **clippy:** drop redundant `advertise_tags: _` wildcard before `..` ([#249](https://github.com/GeiserX/tailscaled-rs/issues/249)) ([33c3285](https://github.com/GeiserX/tailscaled-rs/commit/33c3285f63bef0e16ce3561fe2258ac16532cbeb))

## [0.52.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.51.0...v0.52.0) (2026-06-15)


### Features

* **tailnetd:** emit sd_notify(READY=1) + flip systemd units to Type=notify ([#233](https://github.com/GeiserX/tailscaled-rs/issues/233)) ([2dd488d](https://github.com/GeiserX/tailscaled-rs/commit/2dd488d51f627faf30c013f49a551eb90fa8abb7))
* **tnet:** add switch --list --json (Go tailscale switch --list --json) ([#235](https://github.com/GeiserX/tailscaled-rs/issues/235)) ([069d9eb](https://github.com/GeiserX/tailscaled-rs/commit/069d9ebbfd78c5c88826b98e74057c6807d5494a))
* **tnet:** exit-node suggest + bump engine v0.40.0 → v0.41.0 (ask [#24](https://github.com/GeiserX/tailscaled-rs/issues/24)) ([#239](https://github.com/GeiserX/tailscaled-rs/issues/239)) ([024d85b](https://github.com/GeiserX/tailscaled-rs/commit/024d85bb05464537ff6bbfc2d7021ed82b898b7b))
* **tnet:** is_ssh_over_tailscale reads /proc session-leader environ under sudo ([#238](https://github.com/GeiserX/tailscaled-rs/issues/238)) ([cd1f0da](https://github.com/GeiserX/tailscaled-rs/commit/cd1f0da7e354fb6c3be67b5c9431e45839017a51))


### Bug Fixes

* **tnet:** reject `file get <name> -` clearly instead of writing a file named "-" ([#236](https://github.com/GeiserX/tailscaled-rs/issues/236)) ([3bd97dc](https://github.com/GeiserX/tailscaled-rs/commit/3bd97dc05d44e15b154b5bde7104a06c67b50c77))

## [0.51.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.50.0...v0.51.0) (2026-06-15)


### Features

* **install:** wire systemd ExecStopPost=--cleanup and operator EnvironmentFile ([#225](https://github.com/GeiserX/tailscaled-rs/issues/225)) ([8a1bf4c](https://github.com/GeiserX/tailscaled-rs/commit/8a1bf4cc2ed0a5553a73f1cd6cd1ef4bf1ea22db))
* **tailnetd:** add --port / PORT — consume Config.wireguard_listen_port ([#231](https://github.com/GeiserX/tailscaled-rs/issues/231)) ([62ea1c9](https://github.com/GeiserX/tailscaled-rs/commit/62ea1c9ed2511431fb50d0bcdb5fc97dd3b243df))
* **tnet:** add debug local-creds + debug stat (Go tailscale debug parity) ([#227](https://github.com/GeiserX/tailscaled-rs/issues/227)) ([2e09b7f](https://github.com/GeiserX/tailscaled-rs/commit/2e09b7f00e8b1017010b677ac923934843b7ae77))
* **tnet:** add debug restun (Go tailscale debug restun) — consume Device::re_stun ([#230](https://github.com/GeiserX/tailscaled-rs/issues/230)) ([b423e3a](https://github.com/GeiserX/tailscaled-rs/commit/b423e3a7797931056b66eebfc0e1119c00741099))
* **tnet:** add ssh — host-key-pinned ssh over the tailnet (v0.40.0) ([#232](https://github.com/GeiserX/tailscaled-rs/issues/232)) ([97e411a](https://github.com/GeiserX/tailscaled-rs/commit/97e411a206471e764d4400502a103d922d77a2e3))
* **tnet:** web UI login affordance — surface the auth URL ([#223](https://github.com/GeiserX/tailscaled-rs/issues/223)) ([f07fbc3](https://github.com/GeiserX/tailscaled-rs/commit/f07fbc3c4d2e6ab80f9adda221f06538542aeeea))

## [0.50.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.49.0...v0.50.0) (2026-06-15)


### Features

* **daemon:** add --debug HTTP server exposing GET /debug/metrics (tsd-iqq.9) ([#215](https://github.com/GeiserX/tailscaled-rs/issues/215)) ([11ec005](https://github.com/GeiserX/tailscaled-rs/commit/11ec00569c89e81cb68c4b3991113998ffd2bc71))
* **localapi:** WatchNotifications phase 1 — masked Notify stream (tsd-iqq.11) ([#220](https://github.com/GeiserX/tailscaled-rs/issues/220)) ([16679dc](https://github.com/GeiserX/tailscaled-rs/commit/16679dc815a6b195e2c239c7a8606d27a0c31967))
* **localapi:** WatchNotifications phase 2 — prefs-change broadcast ([#221](https://github.com/GeiserX/tailscaled-rs/issues/221)) ([aba1a44](https://github.com/GeiserX/tailscaled-rs/commit/aba1a448a1e1f020a299dcc26738df77285ab44b))
* **tnet:** add up --json (Go tailscale up --json) ([#219](https://github.com/GeiserX/tailscaled-rs/issues/219)) ([539a99a](https://github.com/GeiserX/tailscaled-rs/commit/539a99aece22c7ff71696955420025b39e5c74c4))
* **tnet:** netcheck --format json|json-line + --every (tsd-iqq.13) ([#218](https://github.com/GeiserX/tailscaled-rs/issues/218)) ([6f31097](https://github.com/GeiserX/tailscaled-rs/commit/6f31097d3c6a085797612bfc0df9acb311c23061))


### Bug Fixes

* **tnet:** ping &lt;own-ip&gt; prints "is local Tailscale IP" + exit 0 (tsd-rqa) ([#222](https://github.com/GeiserX/tailscaled-rs/issues/222)) ([2843d65](https://github.com/GeiserX/tailscaled-rs/commit/2843d6523ce5ccb42a9f7c91b6295320a7cbe80c))

## [0.49.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.48.0...v0.49.0) (2026-06-15)


### Features

* **localapi:** add check-ip-forwarding + check-prefs verbs (tsd-iqq.8) ([#208](https://github.com/GeiserX/tailscaled-rs/issues/208)) ([68c48b3](https://github.com/GeiserX/tailscaled-rs/commit/68c48b31faad668ea6ae8c915ef625b4378f0018))
* **tnet:** add ip --assert and whois --json (CLI-flag parity, tsd-iqq.13) ([#209](https://github.com/GeiserX/tailscaled-rs/issues/209)) ([5ce4f65](https://github.com/GeiserX/tailscaled-rs/commit/5ce4f6570e2bf29b098097f1ab93c8cff8c22604))
* **tnet:** add reload-config LocalAPI verb + running-config adoption (tsd-iqq.7) ([#214](https://github.com/GeiserX/tailscaled-rs/issues/214)) ([16b1fe5](https://github.com/GeiserX/tailscaled-rs/commit/16b1fe512def4871013f306325b37661193082ab))


### Bug Fixes

* **cli:** neutralize U+2028/U+2029 + bidi overrides in terminal sanitizers (tsd-ct5) ([#212](https://github.com/GeiserX/tailscaled-rs/issues/212)) ([a9783c8](https://github.com/GeiserX/tailscaled-rs/commit/a9783c8ae59b68556f8ae90d71a716452d25640c))
* **funnel:** warn on non-loopback backend; correct stale CI runner comment ([#211](https://github.com/GeiserX/tailscaled-rs/issues/211)) ([1bec62a](https://github.com/GeiserX/tailscaled-rs/commit/1bec62a7f23ccd8a6ea9c43275927127a56b159b))

## [0.48.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.47.1...v0.48.0) (2026-06-15)


### Features

* **daemon:** add --cleanup, --no-logs-no-support, and rich --version ([#201](https://github.com/GeiserX/tailscaled-rs/issues/201)) ([9140508](https://github.com/GeiserX/tailscaled-rs/commit/91405081fc43ef02ad1848f7ec527a4a51767548))
* **tnet:** add `debug rebind` (force engine UDP socket rebind) ([#203](https://github.com/GeiserX/tailscaled-rs/issues/203)) ([f102544](https://github.com/GeiserX/tailscaled-rs/commit/f1025442566fcd94ba0156c1192687b17cdcf64d))
* **tnet:** add `debug via` for 4via6 route encode/decode ([#202](https://github.com/GeiserX/tailscaled-rs/issues/202)) ([badfd03](https://github.com/GeiserX/tailscaled-rs/commit/badfd0357ddf38378b0ce5dd0a3febf443746df9))


### Bug Fixes

* **conffile:** match Go ConfigVAlpha wire keys; drop non-Go AdvertiseTags ([#205](https://github.com/GeiserX/tailscaled-rs/issues/205)) ([1379087](https://github.com/GeiserX/tailscaled-rs/commit/1379087a48ca8d09dadd86665f8cc02a2b517967))
* **httpproxy:** bound and harden the Tailscale-Connect-Error header ([#204](https://github.com/GeiserX/tailscaled-rs/issues/204)) ([afb707f](https://github.com/GeiserX/tailscaled-rs/commit/afb707f6f9327470cbd042fe7f44c4c171d43967))
* **serve:** atomic config save + funnel-off clears stale-host key ([#207](https://github.com/GeiserX/tailscaled-rs/issues/207)) ([8ae6ea5](https://github.com/GeiserX/tailscaled-rs/commit/8ae6ea59807ae42a682e0eb683e603dabdef2bc9))
* **status:** Go-faithful exit-node ID, --watch json/filters, peer IPv6 ([#206](https://github.com/GeiserX/tailscaled-rs/issues/206)) ([0d3eb90](https://github.com/GeiserX/tailscaled-rs/commit/0d3eb90a614eeee533994b2314222e2d6a39592c))
* **up:** wipe key before --reset mutates in-memory prefs ([#199](https://github.com/GeiserX/tailscaled-rs/issues/199)) ([497fd19](https://github.com/GeiserX/tailscaled-rs/commit/497fd19c1f32532b818d31e3a4e2bf6afa06012d))

## [0.47.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.47.0...v0.47.1) (2026-06-14)


### Bug Fixes

* **cert:** write the private key atomically (temp+fsync+rename), guard the filename ([#195](https://github.com/GeiserX/tailscaled-rs/issues/195)) ([fa0a045](https://github.com/GeiserX/tailscaled-rs/commit/fa0a045c5cb5d0d57c7c4e274225c8861812fdb6))
* **conffile:** validate --config fields before persisting; warn on Locked ([#198](https://github.com/GeiserX/tailscaled-rs/issues/198)) ([08a72da](https://github.com/GeiserX/tailscaled-rs/commit/08a72daedd62fbb6db2491467911e8054591128d))
* **localapi:** separate cap + timeouts for long-lived Watch/Nc streams (DoS) ([#197](https://github.com/GeiserX/tailscaled-rs/issues/197)) ([cad049c](https://github.com/GeiserX/tailscaled-rs/commit/cad049c2157f1233976838629ecdf41464c3929e))

## [0.47.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.46.0...v0.47.0) (2026-06-14)


### Features

* **daemon:** outbound HTTP proxy over the tailnet (--outbound-http-proxy-listen) ([#191](https://github.com/GeiserX/tailscaled-rs/issues/191)) ([848c1ca](https://github.com/GeiserX/tailscaled-rs/commit/848c1ca6f51f083dd2064710f9925f805fbaf496))
* **daemon:** SOCKS5 proxy that dials over the tailnet (--socks5-server) ([#189](https://github.com/GeiserX/tailscaled-rs/issues/189)) ([3fa605b](https://github.com/GeiserX/tailscaled-rs/commit/3fa605baf9c463f99d279083e4b2f6aad6ecda21))
* **debug:** add `tnet debug env` and `tnet debug metrics` (Go parity) ([#192](https://github.com/GeiserX/tailscaled-rs/issues/192)) ([e341b99](https://github.com/GeiserX/tailscaled-rs/commit/e341b99924379cb626fdbca87a23ec834ec3651f))


### Bug Fixes

* **proxy:** bound the SOCKS5/HTTP handshake + dial with a timeout (slowloris) ([#193](https://github.com/GeiserX/tailscaled-rs/issues/193)) ([c64402e](https://github.com/GeiserX/tailscaled-rs/commit/c64402eb7c4b831beb3169f6bf062a2251140e32))

## [0.46.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.45.0...v0.46.0) (2026-06-14)


### Features

* **switch:** resolve `tnet switch <target>` by profile name, not just id ([#184](https://github.com/GeiserX/tailscaled-rs/issues/184)) ([e9fb0cd](https://github.com/GeiserX/tailscaled-rs/commit/e9fb0cd7ada42edf5b58ad2fa6338c3b2131bc1d))


### Bug Fixes

* **funnel:** resolve the splice backend from the Web map, not just tcp_forward ([#181](https://github.com/GeiserX/tailscaled-rs/issues/181)) ([b5881d7](https://github.com/GeiserX/tailscaled-rs/commit/b5881d78ee02bda32470ce1dbe522389f44d334b))
* **revert-guard:** correct ephemeral exemption docs + enforce UpOptions↔guard lockstep ([#185](https://github.com/GeiserX/tailscaled-rs/issues/185)) ([c82e43a](https://github.com/GeiserX/tailscaled-rs/commit/c82e43a41f73854b280135c471886010cb7bbce0))
* **taildrop:** set the quarantine attribute BEFORE copying received bytes ([#183](https://github.com/GeiserX/tailscaled-rs/issues/183)) ([53f84a3](https://github.com/GeiserX/tailscaled-rs/commit/53f84a3c33fc8df547250096779ff3652d56002c))

## [0.45.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.44.1...v0.45.0) (2026-06-13)


### Features

* **cli:** add tnet syspolicy list / reload ([#175](https://github.com/GeiserX/tailscaled-rs/issues/175)) ([b390892](https://github.com/GeiserX/tailscaled-rs/commit/b390892e45d0eb44abb24b233a3f183b4ca28c76))


### Bug Fixes

* **control:** allow plaintext /key bootstrap for http:// control servers ([#178](https://github.com/GeiserX/tailscaled-rs/issues/178)) ([4fe80c8](https://github.com/GeiserX/tailscaled-rs/commit/4fe80c8c40b88f95b2e86d34daf2a2605f479046))

## [0.44.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.44.0...v0.44.1) (2026-06-13)


### Bug Fixes

* **update:** harden the self-replace path (decompression-bomb cap, O_EXCL temp, explicit oversize) ([#172](https://github.com/GeiserX/tailscaled-rs/issues/172)) ([6442a15](https://github.com/GeiserX/tailscaled-rs/commit/6442a15c94b0bde8a3dc8648735ee8c076874f59))

## [0.44.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.43.0...v0.44.0) (2026-06-13)


### Features

* **cli:** add `tnet update` (Go `tailscale update`) — version-check + verified self-install ([#169](https://github.com/GeiserX/tailscaled-rs/issues/169)) ([b7adb4d](https://github.com/GeiserX/tailscaled-rs/commit/b7adb4dd7a547961f2c9e868a704941ca7082e75))
* **cli:** add `tnet web` (Go `tailscale web`) — read-only status web UI ([#171](https://github.com/GeiserX/tailscaled-rs/issues/171)) ([e6132ca](https://github.com/GeiserX/tailscaled-rs/commit/e6132cada71e6e8cb8dd5264e5333bc644ef471d))

## [0.43.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.42.0...v0.43.0) (2026-06-13)


### Features

* **cli:** add `tnet login` + reframe DESIGN scope to full Go parity (no "non-goals") ([#165](https://github.com/GeiserX/tailscaled-rs/issues/165)) ([7914e8b](https://github.com/GeiserX/tailscaled-rs/commit/7914e8b899df46b6e044bd8ed38b5cc9fc6aea7a))
* **cli:** bump engine v0.32.0 → v0.33.0 + add `tnet lock init` (complete the lock surface) ([#168](https://github.com/GeiserX/tailscaled-rs/issues/168)) ([bf0e58e](https://github.com/GeiserX/tailscaled-rs/commit/bf0e58ef356502bec5454fb32598c92734eb1b84))

## [0.42.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.41.0...v0.42.0) (2026-06-13)


### Features

* **cli:** add `tnet lock sign` / `tnet lock disable` (Tailnet Lock write-ops) ([#163](https://github.com/GeiserX/tailscaled-rs/issues/163)) ([fd9040a](https://github.com/GeiserX/tailscaled-rs/commit/fd9040a0c83400ebce80b196b05c74198413d6db))

## [0.41.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.40.1...v0.41.0) (2026-06-13)


### Features

* **cli:** add `tnet cert` (Go tailscale cert), consuming engine [#16](https://github.com/GeiserX/tailscaled-rs/issues/16) ([#127](https://github.com/GeiserX/tailscaled-rs/issues/127)) ([2dbb124](https://github.com/GeiserX/tailscaled-rs/commit/2dbb124637e2cc7785a22180d7fce982f2bd305d))
* **cli:** add `tnet debug prefs` (Go `tailscale debug prefs`) ([#143](https://github.com/GeiserX/tailscaled-rs/issues/143)) ([367d0c5](https://github.com/GeiserX/tailscaled-rs/commit/367d0c5dd29e9388050a0cef11afba887f83eb10))
* **cli:** add `tnet dns query` (Go `tailscale dns query`) ([#158](https://github.com/GeiserX/tailscaled-rs/issues/158)) ([4735a8a](https://github.com/GeiserX/tailscaled-rs/commit/4735a8af2240f83214474ea4a8dc5225d32a0286))
* **cli:** add `tnet licenses` (Go `tailscale licenses`) ([#142](https://github.com/GeiserX/tailscaled-rs/issues/142)) ([87f2dfb](https://github.com/GeiserX/tailscaled-rs/commit/87f2dfb8b51b6949ae02ce37d4ab19bd9ac27222))
* **cli:** add `tnet metrics print` subcommand (Go `tailscale metrics print`) ([#144](https://github.com/GeiserX/tailscaled-rs/issues/144)) ([3be6310](https://github.com/GeiserX/tailscaled-rs/commit/3be6310b3e523a1dd0931760e84c718a3ee28d86))
* **cli:** add workload-identity-federation up flags (--client-id/--client-secret/--id-token/--audience) ([#154](https://github.com/GeiserX/tailscaled-rs/issues/154)) ([3df6101](https://github.com/GeiserX/tailscaled-rs/commit/3df61016e4879d6000e8468f3baf46962feca2b9))
* **cli:** tnet wait/up --timeout confirms the kernel TUN interface carries the IP ([#155](https://github.com/GeiserX/tailscaled-rs/issues/155)) ([388df12](https://github.com/GeiserX/tailscaled-rs/commit/388df1264b6e255a21e69f1bd8df584298bac500))
* **cli:** wire accept-dns (Go --accept-dns / CorpDNS), consuming engine [#14](https://github.com/GeiserX/tailscaled-rs/issues/14) ([#126](https://github.com/GeiserX/tailscaled-rs/issues/126)) ([06640b8](https://github.com/GeiserX/tailscaled-rs/commit/06640b8b71a1f6b72692046290c8e8a68c23ccbd))
* **file:** Go cp colon-target syntax + variadic files + --targets (closes tsd-x4i) ([#137](https://github.com/GeiserX/tailscaled-rs/issues/137)) ([1807be3](https://github.com/GeiserX/tailscaled-rs/commit/1807be3b7390b6cfaafd28d104101800a6871ecb))
* **file:** Go-faithful `file get <dir>` inbox drain + --conflict (fixes silent-overwrite data loss) ([#136](https://github.com/GeiserX/tailscaled-rs/issues/136)) ([77c037e](https://github.com/GeiserX/tailscaled-rs/commit/77c037ecf404a96c6e8b9da50aa25588fc61f1c4))
* **get:** add `get --set-flags` (Go `tailscale get --set-flags`) ([#149](https://github.com/GeiserX/tailscaled-rs/issues/149)) ([6cbaa58](https://github.com/GeiserX/tailscaled-rs/commit/6cbaa5804ed79c4335c00954e79ecc7a96b11565))
* **get:** surface hostname in `tnet get` (Go parity) + fix flaky conffile test temp path ([#148](https://github.com/GeiserX/tailscaled-rs/issues/148)) ([1180b43](https://github.com/GeiserX/tailscaled-rs/commit/1180b43c296d5558bfa962c5590d0f0223df64d9))
* **install:** TUN-relaxed systemd unit for tun-feature builds (tsd-9qm) ([#138](https://github.com/GeiserX/tailscaled-rs/issues/138)) ([eb8e522](https://github.com/GeiserX/tailscaled-rs/commit/eb8e5229700d496af6fe7b15468ce99b65b168af))
* **ping:** --until-direct + Go-faithful -c default + direct/DERP path reporting ([#135](https://github.com/GeiserX/tailscaled-rs/issues/135)) ([9c83b56](https://github.com/GeiserX/tailscaled-rs/commit/9c83b56db138c4c2f276d6c9d8e57264c0e8fa12))
* **serve:** model Go's top-level ServeConfig.Web map (tsd-6p4 stage A) ([#129](https://github.com/GeiserX/tailscaled-rs/issues/129)) ([30d7522](https://github.com/GeiserX/tailscaled-rs/commit/30d7522fe5de6623cef2184641a4970c8621cd4d))
* **serve:** serve + render the Go ServeConfig.Web map (tsd-6p4 stage B, read side) ([#130](https://github.com/GeiserX/tailscaled-rs/issues/130)) ([0f1c7ca](https://github.com/GeiserX/tailscaled-rs/commit/0f1c7ca468fa00cb04a1b9a607e53bb3b737a942))
* **serve:** serve TLS-terminated raw-TCP forwards (Go --tls-terminated-tcp) ([#128](https://github.com/GeiserX/tailscaled-rs/issues/128)) ([6787ad8](https://github.com/GeiserX/tailscaled-rs/commit/6787ad8dc3d891cd5c33faa1ed657b515f15df0f))
* **serve:** tnet serve authors the Go Web map (tsd-6p4 stage B2, write side) ([#131](https://github.com/GeiserX/tailscaled-rs/issues/131)) ([33ad18a](https://github.com/GeiserX/tailscaled-rs/commit/33ad18ae70ecd329875ade61b7a842eb1a757570))
* **tailnetd:** --config declarative config file (Go ipn.ConfigVAlpha, closes tsd-bin) ([#140](https://github.com/GeiserX/tailscaled-rs/issues/140)) ([8e72b0c](https://github.com/GeiserX/tailscaled-rs/commit/8e72b0cd897a5f66b9f87647adef27a864e3e9aa))
* **tailnetd:** Go-style CLI flags (--statedir/--socket/--verbose/--version) ([#139](https://github.com/GeiserX/tailscaled-rs/issues/139)) ([f7c5d3c](https://github.com/GeiserX/tailscaled-rs/commit/f7c5d3cce28cdea362f11ea5826c3a3d2e4ea0d4))


### Bug Fixes

* **cli:** align netcheck/serve/get diagnostic output with Go v1.100.0 ([#122](https://github.com/GeiserX/tailscaled-rs/issues/122)) ([f0788e3](https://github.com/GeiserX/tailscaled-rs/commit/f0788e39deae438aeaa36d83389426e247ca4f5c))
* **cli:** byte-match Go's lock-status wording + correct file-command doc miscites ([#123](https://github.com/GeiserX/tailscaled-rs/issues/123)) ([1a65ea5](https://github.com/GeiserX/tailscaled-rs/commit/1a65ea5ce4c016e6551b594d475ab395e3822d56))
* **cli:** neutralize column/row injection from control-supplied names in terminal output ([#152](https://github.com/GeiserX/tailscaled-rs/issues/152)) ([51b5d30](https://github.com/GeiserX/tailscaled-rs/commit/51b5d30e605c70344df3d7e30dc1d5e1c44862dc))
* **cli:** reset SIGPIPE to default so broken output pipes exit cleanly (not a panic) ([#151](https://github.com/GeiserX/tailscaled-rs/issues/151)) ([2fb9130](https://github.com/GeiserX/tailscaled-rs/commit/2fb9130f74a76fe71771c448c111b9e25c6553ee))
* **cli:** sanitize control-supplied diagnostic output + correct netcheck JSON claims ([#124](https://github.com/GeiserX/tailscaled-rs/issues/124)) ([19a4273](https://github.com/GeiserX/tailscaled-rs/commit/19a4273c848fcd5195c5f975d285a44ea4e7a39c))
* **exit-node:** reject `auto:` selector instead of silently breaking exit routing ([#119](https://github.com/GeiserX/tailscaled-rs/issues/119)) ([27cd239](https://github.com/GeiserX/tailscaled-rs/commit/27cd23931547947d01717821e869c8b9d32e6dc6))
* **file:** wire `cp --name` to the actual transfer (was silently a no-op) ([#141](https://github.com/GeiserX/tailscaled-rs/issues/141)) ([2b178ba](https://github.com/GeiserX/tailscaled-rs/commit/2b178baf7419d00d19870bfd348742caadc19ad2))
* **ipn:** gate Stopped on a persisted node key (Go hasNodeKeyLocked) + honest dns-status --json doc ([#121](https://github.com/GeiserX/tailscaled-rs/issues/121)) ([8556063](https://github.com/GeiserX/tailscaled-rs/commit/85560635e1021538e6c80f4cc63dc63748a1e9e4))
* **ipn:** persist has_logged_in on set-rebuild + clear it on logout (review follow-ups) ([#161](https://github.com/GeiserX/tailscaled-rs/issues/161)) ([c29128d](https://github.com/GeiserX/tailscaled-rs/commit/c29128d8338b771a233e497069d3edad1d25d582))
* **ipn:** revert-guard fresh-node exemption keys on has-logged-in, not prefs-file existence ([#156](https://github.com/GeiserX/tailscaled-rs/issues/156)) ([14dbde7](https://github.com/GeiserX/tailscaled-rs/commit/14dbde7ee12015b47a6b99c7b79a78b49cb69296))
* **release:** ship a full-featured daemon (tun,ssh,acme) — released binaries were feature-less ([#133](https://github.com/GeiserX/tailscaled-rs/issues/133)) ([b09fa10](https://github.com/GeiserX/tailscaled-rs/commit/b09fa1028a5889bc808771a6538b19321019cf8f))
* **status:** emit RFC3339 timestamps (Go-ipnstate-compatible), not chrono Display ([#147](https://github.com/GeiserX/tailscaled-rs/issues/147)) ([6476b1b](https://github.com/GeiserX/tailscaled-rs/commit/6476b1ba28b07ced17d3c017cd63d20b6bc3e017))
* **up:** default to a persistent node + add --ephemeral/--no-ephemeral (Go parity, tsd-4qt) ([#134](https://github.com/GeiserX/tailscaled-rs/issues/134)) ([d46bbee](https://github.com/GeiserX/tailscaled-rs/commit/d46bbee68b86bc85fda1a8e11dec67e68b76c42f))

## [0.40.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.40.0...v0.40.1) (2026-06-12)


### Bug Fixes

* **taildrop:** O_NOFOLLOW on file_cp/file_get opens + file engine asks [#16](https://github.com/GeiserX/tailscaled-rs/issues/16)/[#17](https://github.com/GeiserX/tailscaled-rs/issues/17) ([#112](https://github.com/GeiserX/tailscaled-rs/issues/112)) ([86e86c8](https://github.com/GeiserX/tailscaled-rs/commit/86e86c80525655686b8950cbe63df2c57dc485f5))

## [0.40.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.39.0...v0.40.0) (2026-06-12)


### Features

* **set:** apply hostname/accept-routes/advertise-* live (no reconnect) ([#110](https://github.com/GeiserX/tailscaled-rs/issues/110)) ([9290e0c](https://github.com/GeiserX/tailscaled-rs/commit/9290e0cac4858c14f5844cffbeff83d604d20813))

## [0.39.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.38.0...v0.39.0) (2026-06-12)


### Features

* **whois:** surface flow-scoped cap-grants (WhoIsResponse.CapMap) ([#108](https://github.com/GeiserX/tailscaled-rs/issues/108)) ([f5d7e11](https://github.com/GeiserX/tailscaled-rs/commit/f5d7e11ad26b90ff30918a2f41797dcf93cd3121))

## [0.38.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.37.0...v0.38.0) (2026-06-12)


### Features

* **status:** add --web (embedded HTML status server) ([#105](https://github.com/GeiserX/tailscaled-rs/issues/105)) ([047a025](https://github.com/GeiserX/tailscaled-rs/commit/047a025f9a4b72200c90901208b6c6939435110e))

## [0.37.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.36.0...v0.37.0) (2026-06-12)


### Features

* **status:** surface Version + TUN (+HaveNodeKey) in status --json ([#103](https://github.com/GeiserX/tailscaled-rs/issues/103)) ([0e4edb7](https://github.com/GeiserX/tailscaled-rs/commit/0e4edb7dadb56bb8b69fd95fa02cd85f2d08ee00))

## [0.36.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.35.0...v0.36.0) (2026-06-12)


### Features

* **risk:** enforce lose-ssh on an SSH-server toggle over Tailscale SSH (completes the risk) ([#101](https://github.com/GeiserX/tailscaled-rs/issues/101)) ([e9db2b8](https://github.com/GeiserX/tailscaled-rs/commit/e9db2b8f3bb1c083052946ba84131232c56e7369))

## [0.35.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.34.1...v0.35.0) (2026-06-12)


### Features

* **up:** --accept-risk + enforce lose-ssh on force-reauth over Tailscale SSH ([#99](https://github.com/GeiserX/tailscaled-rs/issues/99)) ([c30c1d8](https://github.com/GeiserX/tailscaled-rs/commit/c30c1d821289d8b37348d3db27d7a3c886fe3047))

## [0.34.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.34.0...v0.34.1) (2026-06-12)


### Bug Fixes

* **auth:** gate `metrics` as a write (Go PermitWrite), not a read ([#97](https://github.com/GeiserX/tailscaled-rs/issues/97)) ([2dcd3e3](https://github.com/GeiserX/tailscaled-rs/commit/2dcd3e3bb5d317a402296b3e38996dcb199f27ff))

## [0.34.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.33.0...v0.34.0) (2026-06-12)


### Features

* **id-token:** tnet id-token &lt;audience&gt; — fetch an OIDC id-token for the node ([#95](https://github.com/GeiserX/tailscaled-rs/issues/95)) ([2103a6f](https://github.com/GeiserX/tailscaled-rs/commit/2103a6f0e0229a2ca25b7456819f1d6638ae1f53))

## [0.33.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.32.0...v0.33.0) (2026-06-11)


### Features

* **version:** version.Meta JSON shape (incl. cap) + bugreport [note] + version --upstream stub ([#93](https://github.com/GeiserX/tailscaled-rs/issues/93)) ([56b2236](https://github.com/GeiserX/tailscaled-rs/commit/56b223633929aca2ad2bb1f9e2ab42012e1f3f46))

## [0.32.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.31.0...v0.32.0) (2026-06-11)


### Features

* **up:** refuse a control-server change on a running node without --force-reauth ([#91](https://github.com/GeiserX/tailscaled-rs/issues/91)) ([8035ba4](https://github.com/GeiserX/tailscaled-rs/commit/8035ba4129f2075082b863d99237fdf4c451e29a))

## [0.31.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.30.0...v0.31.0) (2026-06-11)


### Features

* **wait:** fail fast on a terminal registration error ([#89](https://github.com/GeiserX/tailscaled-rs/issues/89)) ([e818397](https://github.com/GeiserX/tailscaled-rs/commit/e8183978d36d4bb38e5da6ceae3902d17d55af92))

## [0.30.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.29.0...v0.30.0) (2026-06-11)


### Features

* **whois:** surface online state and last-seen time ([#87](https://github.com/GeiserX/tailscaled-rs/issues/87)) ([8a4156d](https://github.com/GeiserX/tailscaled-rs/commit/8a4156d64b3abf9af61cd5073a8e112ef674d3fc))

## [0.29.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.28.0...v0.29.0) (2026-06-11)


### Features

* **whois:** surface ACL tags and node-key expiry ([#85](https://github.com/GeiserX/tailscaled-rs/issues/85)) ([a9a1426](https://github.com/GeiserX/tailscaled-rs/commit/a9a1426ffe5c8b826b9fa8aaa099d3b51bff5b3b))

## [0.28.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.27.0...v0.28.0) (2026-06-11)


### Features

* **up:** add --timeout to wait for the node to reach Running ([#83](https://github.com/GeiserX/tailscaled-rs/issues/83)) ([e3c542f](https://github.com/GeiserX/tailscaled-rs/commit/e3c542fcc0c6225ed38eb8ecb1e1dfbd86fb4fad))

## [0.27.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.26.0...v0.27.0) (2026-06-11)


### Features

* **up:** add --force-reauth to force a fresh re-registration ([#81](https://github.com/GeiserX/tailscaled-rs/issues/81)) ([17e081c](https://github.com/GeiserX/tailscaled-rs/commit/17e081c7efcfac316c79d1934c17570cc2452d2e))

## [0.26.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.25.0...v0.26.0) (2026-06-11)


### Features

* **install:** tnet install / uninstall — system-daemon bootstrap ([#79](https://github.com/GeiserX/tailscaled-rs/issues/79)) ([9743f2c](https://github.com/GeiserX/tailscaled-rs/commit/9743f2c1cc0fe81a73928e94d06caaee9acaba25))

## [0.25.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.24.0...v0.25.0) (2026-06-11)


### Features

* **daemon:** link-change monitor → Device::rebind() (laptop-grade re-homing) ([#77](https://github.com/GeiserX/tailscaled-rs/issues/77)) ([ee8f82f](https://github.com/GeiserX/tailscaled-rs/commit/ee8f82f84be3b55e8f14e019f74af8795e0b555a))

## [0.24.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.23.0...v0.24.0) (2026-06-11)


### Features

* **prefs:** --shields-up — block inbound peer connections (up + set) ([#75](https://github.com/GeiserX/tailscaled-rs/issues/75)) ([a616e0b](https://github.com/GeiserX/tailscaled-rs/commit/a616e0b2e7f3d207311d044dd37810ca4d022700))

## [0.23.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.22.0...v0.23.0) (2026-06-11)


### Features

* **netcheck:** tnet netcheck — DERP-latency net report ([#73](https://github.com/GeiserX/tailscaled-rs/issues/73)) ([15396ba](https://github.com/GeiserX/tailscaled-rs/commit/15396ba1f45fb8372dbc04ac873f48db4589bc23))

## [0.22.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.21.0...v0.22.0) (2026-06-11)


### Features

* **dns:** tnet dns status — render the control-pushed MagicDNS config ([#71](https://github.com/GeiserX/tailscaled-rs/issues/71)) ([280ff2b](https://github.com/GeiserX/tailscaled-rs/commit/280ff2bf4f0eb149ec985e7bf0200a5bec399f29))

## [0.21.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.20.0...v0.21.0) (2026-06-11)


### Features

* **status:** engine bump v0.21.2 + enrich tnet status (relay/direct, last-seen, allowed-routes, active-exit) ([#69](https://github.com/GeiserX/tailscaled-rs/issues/69)) ([eb6c187](https://github.com/GeiserX/tailscaled-rs/commit/eb6c1877258b82b870da670da14989e3c147fa21))

## [0.20.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.19.0...v0.20.0) (2026-06-11)


### Features

* **debug:** tnet debug capture — packet capture to a pcap file ([#67](https://github.com/GeiserX/tailscaled-rs/issues/67)) ([e30ee03](https://github.com/GeiserX/tailscaled-rs/commit/e30ee0386853e9eb9b27e010166abe49f704f8d4))

## [0.19.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.18.0...v0.19.0) (2026-06-11)


### Features

* **funnel:** tnet funnel &lt;port&gt; {on|off} via engine listen_funnel ([#65](https://github.com/GeiserX/tailscaled-rs/issues/65)) ([54803b2](https://github.com/GeiserX/tailscaled-rs/commit/54803b20b88c617cfd43bdcc2396f0fba7bf205e))

## [0.18.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.17.0...v0.18.0) (2026-06-11)


### Features

* **serve:** rich web handlers — text, --set-path mounts, redirect ([#63](https://github.com/GeiserX/tailscaled-rs/issues/63)) ([2f5f86c](https://github.com/GeiserX/tailscaled-rs/commit/2f5f86ca5c5629f34fac4e1e86e8eeeebdb79aea))

## [0.17.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.16.0...v0.17.0) (2026-06-11)


### Features

* **serve:** HTTPS/HTTP web serve via engine delegation ([#61](https://github.com/GeiserX/tailscaled-rs/issues/61)) ([7b458e6](https://github.com/GeiserX/tailscaled-rs/commit/7b458e6003c3bebaefdbb8053f2361e560fb9a66))

## [0.16.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.15.0...v0.16.0) (2026-06-11)


### Features

* **serve:** ServeConfig model + persistence + tnet serve tcp/status/reset ([#58](https://github.com/GeiserX/tailscaled-rs/issues/58)) ([63d8aa5](https://github.com/GeiserX/tailscaled-rs/commit/63d8aa5ccbf51aefe5cc63f7eceb370ab17c6985))
* **serve:** TCP-forward accept loops (serve --tcp now serves traffic) ([#60](https://github.com/GeiserX/tailscaled-rs/issues/60)) ([0e65d1d](https://github.com/GeiserX/tailscaled-rs/commit/0e65d1d779c5ddca7d381ea7f1aac208958ba548))

## [0.15.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.14.0...v0.15.0) (2026-06-10)


### Features

* **nc:** tnet nc &lt;host&gt; &lt;port&gt; — overlay netcat (Go parity) ([#56](https://github.com/GeiserX/tailscaled-rs/issues/56)) ([3c5bc9e](https://github.com/GeiserX/tailscaled-rs/commit/3c5bc9e9f365b14b1638f2d7c98381435ac144e0))

## [0.14.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.13.0...v0.14.0) (2026-06-10)


### Features

* **ping:** tnet ping -c &lt;count&gt; (Go parity) ([#53](https://github.com/GeiserX/tailscaled-rs/issues/53)) ([92cfdd6](https://github.com/GeiserX/tailscaled-rs/commit/92cfdd6cc824867ecbc6c001408be050e616a991))


### Bug Fixes

* **tags,ping:** tighten tag validation to Go CheckTag + pace ping -c ([#55](https://github.com/GeiserX/tailscaled-rs/issues/55)) ([61d3068](https://github.com/GeiserX/tailscaled-rs/commit/61d3068f7f3b6c13ac2959a53265ea6201165d78))

## [0.13.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.12.0...v0.13.0) (2026-06-10)


### Features

* **bugreport:** tnet bugreport — local diagnostic marker (Go parity, honest) ([#52](https://github.com/GeiserX/tailscaled-rs/issues/52)) ([7348a16](https://github.com/GeiserX/tailscaled-rs/commit/7348a168262ca8e6d805dab86d77854a8460da3b))
* **up,set:** advertise-tags pref (Go --advertise-tags parity) ([#50](https://github.com/GeiserX/tailscaled-rs/issues/50)) ([7b04fe7](https://github.com/GeiserX/tailscaled-rs/commit/7b04fe72d8b85fbe1f80fb33e13ecdef0445ac90))

## [0.12.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.11.0...v0.12.0) (2026-06-10)


### Features

* **cli:** tnet metrics, lock status, exit-node list (Go parity) ([#48](https://github.com/GeiserX/tailscaled-rs/issues/48)) ([56d0ff9](https://github.com/GeiserX/tailscaled-rs/commit/56d0ff9a8c7c8be039834ce3e8c94850ea585e2c))

## [0.11.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.10.0...v0.11.0) (2026-06-10)


### Features

* **ip:** tnet ip -4/-6/-1 and [peer] (Go parity) ([#45](https://github.com/GeiserX/tailscaled-rs/issues/45)) ([1868ac7](https://github.com/GeiserX/tailscaled-rs/commit/1868ac74cf45ce0d1ff9e8591d25708d7b1b9a99))
* **profiles:** multi-profile state + tnet switch (Go parity) ([#46](https://github.com/GeiserX/tailscaled-rs/issues/46)) ([fc5aa7e](https://github.com/GeiserX/tailscaled-rs/commit/fc5aa7e5b6d24875f2a7f5d26a8393518eec9b5e))
* **status:** --active / --no-peers / --no-self filters (Go parity) ([#44](https://github.com/GeiserX/tailscaled-rs/issues/44)) ([9fc2826](https://github.com/GeiserX/tailscaled-rs/commit/9fc28261d553da133c320ab32160305ca285c1dd))
* **status:** tnet status --json (Go ipnstate.Status-shaped subset) ([#42](https://github.com/GeiserX/tailscaled-rs/issues/42)) ([46447e3](https://github.com/GeiserX/tailscaled-rs/commit/46447e30e2ab4fdbbec3ba65e8962f579e477c6c))


### Bug Fixes

* **profiles:** commit in-memory switch only after persisted writes succeed ([#47](https://github.com/GeiserX/tailscaled-rs/issues/47)) ([12069a4](https://github.com/GeiserX/tailscaled-rs/commit/12069a46cba0c703a85f44f2739f5b20f74d362f))

## [0.10.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.9.0...v0.10.0) (2026-06-10)


### Features

* **get:** tnet get — show current prefs (Go parity) ([#39](https://github.com/GeiserX/tailscaled-rs/issues/39)) ([1b64d6b](https://github.com/GeiserX/tailscaled-rs/commit/1b64d6b35b09a1fc8b05942cca73cddf4928208e))
* **version:** tnet version (+ --daemon, --json) — Go parity ([#38](https://github.com/GeiserX/tailscaled-rs/issues/38)) ([8f3b711](https://github.com/GeiserX/tailscaled-rs/commit/8f3b711bc0af8b52067b97130d96f80cc9988cac))
* **wait,whoami:** tnet wait + whoami (Go parity) ([#40](https://github.com/GeiserX/tailscaled-rs/issues/40)) ([407993c](https://github.com/GeiserX/tailscaled-rs/commit/407993ce86b056349761f95a79ba18dfb77931e3))


### Bug Fixes

* **up,logout:** drift-proof the revert guard + crash-safe logout key wipe ([#36](https://github.com/GeiserX/tailscaled-rs/issues/36)) ([78c50a3](https://github.com/GeiserX/tailscaled-rs/commit/78c50a32bbf1f31890b47a70efe44964bfd36189))

## [0.9.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.8.0...v0.9.0) (2026-06-10)


### Features

* **logout:** tnet logout — deregister + discard key (Go parity) ([#33](https://github.com/GeiserX/tailscaled-rs/issues/33)) ([0d5170d](https://github.com/GeiserX/tailscaled-rs/commit/0d5170d1df9e0575af17c7a4e524a11869907fa4))

## [0.8.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.7.0...v0.8.0) (2026-06-10)


### Features

* **up:** Go-faithful REPLACE semantics via accidental-revert guard + --reset ([#32](https://github.com/GeiserX/tailscaled-rs/issues/32)) ([aa2b3b4](https://github.com/GeiserX/tailscaled-rs/commit/aa2b3b46b103a6600b01d1fbff111d3adbc4e93a))


### Bug Fixes

* **localapi:** run read/file engine calls off-lock + harden Taildrop paths ([#28](https://github.com/GeiserX/tailscaled-rs/issues/28)) ([10432e8](https://github.com/GeiserX/tailscaled-rs/commit/10432e81f9121f84af45ef80b3889e78ada8c1aa))
* **nits:** consistent clear-flag naming, tun resolver helper, comment cleanup ([#31](https://github.com/GeiserX/tailscaled-rs/issues/31)) ([63fa6c7](https://github.com/GeiserX/tailscaled-rs/commit/63fa6c7edc2470db68fd333f004c3564b0da1f71))

## [0.7.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.6.0...v0.7.0) (2026-06-10)


### Features

* **security:** use engine Device::new_with_secret + bump to v0.8.0 (tsd-tnv) ([#26](https://github.com/GeiserX/tailscaled-rs/issues/26)) ([9a8a703](https://github.com/GeiserX/tailscaled-rs/commit/9a8a703b592ed5ca1bcbc311b69855deeef7243a))

## [0.6.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.5.0...v0.6.0) (2026-06-10)


### Features

* **diag:** tnet ip / whois / ping diagnostics (tsd-iqq.2 part 1) ([#23](https://github.com/GeiserX/tailscaled-rs/issues/23)) ([9903696](https://github.com/GeiserX/tailscaled-rs/commit/9903696be97de6f7ef623530c38620b6952728e5))
* **file:** Taildrop send/receive (tsd-qw8) ([#24](https://github.com/GeiserX/tailscaled-rs/issues/24)) ([016e072](https://github.com/GeiserX/tailscaled-rs/commit/016e0728cb800a2610d735f99316c3d45404c2ec))
* **status:** surface configured posture in status (tsd-iqq.4 part 1) ([#21](https://github.com/GeiserX/tailscaled-rs/issues/21)) ([34ca3a5](https://github.com/GeiserX/tailscaled-rs/commit/34ca3a55cc238d011aa6efc6b4997d73a2520a6b))

## [0.5.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.4.0...v0.5.0) (2026-06-09)


### Features

* **exit:** leak-safety guard + documented invariant (tsd-iqq.3) ([#19](https://github.com/GeiserX/tailscaled-rs/issues/19)) ([53bbd22](https://github.com/GeiserX/tailscaled-rs/commit/53bbd220aee2a837381b1748f9b9b3eda7d90e9b))
* **set:** tnet set — live pref mutation without up/down (tsd-iqq.1) ([#15](https://github.com/GeiserX/tailscaled-rs/issues/15)) ([c918cc1](https://github.com/GeiserX/tailscaled-rs/commit/c918cc15fd4baf820d7df79c08e1e7d8bd9801ad))
* **ssh:** Tailscale SSH server (tsd-46c) ([#17](https://github.com/GeiserX/tailscaled-rs/issues/17)) ([3b17972](https://github.com/GeiserX/tailscaled-rs/commit/3b1797280afa651199dfa3e5fa536030a18f58de))


### Bug Fixes

* **set:** preflight rebuilt config before tearing down the live device ([#18](https://github.com/GeiserX/tailscaled-rs/issues/18)) ([ee1f6b0](https://github.com/GeiserX/tailscaled-rs/commit/ee1f6b01f882d7e32031302253a342d2bc152f28))

## [0.4.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.3.1...v0.4.0) (2026-06-09)


### Features

* **routing:** exit-node + advertise-exit-node + advertise-routes (tsd-hob, tsd-cmi) ([#13](https://github.com/GeiserX/tailscaled-rs/issues/13)) ([ceb8ec3](https://github.com/GeiserX/tailscaled-rs/commit/ceb8ec3c5bfe0b311a52b56dd8b71774d58afbfc))

## [0.3.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.3.0...v0.3.1) (2026-06-09)


### Miscellaneous Chores

* release 0.3.1 ([#11](https://github.com/GeiserX/tailscaled-rs/issues/11)) ([295360f](https://github.com/GeiserX/tailscaled-rs/commit/295360f335cac2534124fef711cc46ea1c50c13c))

## [0.3.0](https://github.com/GeiserX/tailscaled-rs/compare/v0.2.2...v0.3.0) (2026-06-09)


### Features

* **status:** surface terminal registration failure distinctly (tsd-bml) ([#7](https://github.com/GeiserX/tailscaled-rs/issues/7)) ([46fe77d](https://github.com/GeiserX/tailscaled-rs/commit/46fe77d15da76f0aafd4aad6118b145ae098f204))


### Bug Fixes

* gate terminal-failure on is_permanent + harden installer symlinks ([#9](https://github.com/GeiserX/tailscaled-rs/issues/9)) ([8cef416](https://github.com/GeiserX/tailscaled-rs/commit/8cef4165bbe83eeb3d7cfa9bbd21552e36261af9))

## [0.2.2](https://github.com/GeiserX/tailscaled-rs/compare/v0.2.1...v0.2.2) (2026-06-09)


### Bug Fixes

* **release:** auto-dispatch the binary build when a release is cut ([#5](https://github.com/GeiserX/tailscaled-rs/issues/5)) ([b3b1cb5](https://github.com/GeiserX/tailscaled-rs/commit/b3b1cb50285bd0767694a42686f4ce9765520833))

## [0.2.1](https://github.com/GeiserX/tailscaled-rs/compare/v0.2.0...v0.2.1) (2026-06-09)


### Bug Fixes

* **release:** emit clean v* tags so the binary build fires ([#3](https://github.com/GeiserX/tailscaled-rs/issues/3)) ([03f0cd9](https://github.com/GeiserX/tailscaled-rs/commit/03f0cd97697976edc2edef8c503868a360649c14))

## [0.2.0](https://github.com/GeiserX/tailscaled-rs/compare/tailscaled-rs-v0.1.0...tailscaled-rs-v0.2.0) (2026-06-09)


### Features

* **login:** interactive/browser login — surface the control auth URL (tsd-8j2) ([862a708](https://github.com/GeiserX/tailscaled-rs/commit/862a708824e19f5eb10610128a8c52588fdcb9ca))
* **status:** 'tnet status --watch' streaming over LocalAPI (tsd-c3p) ([c93e492](https://github.com/GeiserX/tailscaled-rs/commit/c93e49266bfaa840f1613556e55206ae4d4faaed))
* **tun:** Phase-3 TUN-mode plumbing (daemon-ready; blocked on one engine export) ([9275693](https://github.com/GeiserX/tailscaled-rs/commit/92756939d211d5032ff6832a607be911feff282c))
* **tun:** wire kernel-TUN transport on engine v0.6.7 (tsd-tth) ([a86fb3b](https://github.com/GeiserX/tailscaled-rs/commit/a86fb3b5e189c3275738e2d6aba86761c54ad7cb))


### Bug Fixes

* bump engine to v0.6.9 + correct macOS-TUN engine ask [#6](https://github.com/GeiserX/tailscaled-rs/issues/6) ([3f9675c](https://github.com/GeiserX/tailscaled-rs/commit/3f9675cbce0261fcb49d052be8ff306d8525d163))
* **ci:** gate the utun-name test to macOS so Linux+tun compiles ([eb6fee3](https://github.com/GeiserX/tailscaled-rs/commit/eb6fee3fddbbdd8b464d42b8c83596549a392db7))
* **review:** bound status() netmap query + drop vestigial param ([a85c324](https://github.com/GeiserX/tailscaled-rs/commit/a85c324a1fa07916281f32ccdea9a7ef18ec892a))
* **review:** off-lock SIGHUP reload, --no-tun, boot-attempt guard, hardening ([814ccef](https://github.com/GeiserX/tailscaled-rs/commit/814ccefb02c70757f581aede9e34f14ecbcb3547))
* **tun:** default macOS TUN name to utun (engine default tailscale0 is rejected) ([7b4c41d](https://github.com/GeiserX/tailscaled-rs/commit/7b4c41dd23cb7d11afb6fbde800b744db84ed6c1))

## [Unreleased]

_Nothing yet._

## [0.1.0] - 2026-06-08

The initial MVP of the standalone daemon, hardened and reviewed.

### Added

- **MVP daemon (`tailnetd`) + CLI (`tnet`).** A from-scratch, BSD-3-Clause Rust
  system daemon built on the `tailscale-rs` engine, supplying the daemon layer the
  embeddable engine omits: an IPN-style state machine, persisted preferences, and a
  LocalAPI over a Unix domain socket. In MVP (Phase 1, userspace networking) it joins
  a tailnet with a pre-auth key, reaches `Running`, and answers `status`/`up`/`down`.
  Verified end-to-end against a live tailnet.
- **Pre-auth-key handling that keeps keys out of argv/history.** `tnet` gains
  `--authkey-file` and `$TS_AUTH_KEY` (precedence: file > flag > env).
- **SO_PEERCRED authorization on the LocalAPI socket.** Reads are open; writes
  (`up`/`down`) require root or the daemon's owner, and authorization fails closed if
  the peer-credential lookup errors. Computed per-connection before the stream split.
- **Control-plane URL override.** A `control_url` from prefs/CLI is parsed and applied
  to the engine config on `up()`; a malformed URL fails loudly instead of silently
  falling back to the default control plane.
- **Extended IPN state parity.** `NeedsMachineAuth` / `InUseOtherUser` added to the
  state model with honest LIMITATION docs (the engine surfaces no machine-auth signal —
  documented, not fabricated); `derive_state` extracted as a pure, unit-tested helper.
- **Secure state directory.** `ensure_state_dir_secure` enforces `0700` on the state
  directory before any key file is written.
- **Tests.** LocalAPI integration tests over a real UDS plus a state-machine matrix;
  39 tests pass, `clippy -D warnings` clean.

### Changed

- **Crate renamed to `tailscaled-rs`** (imported as `tailscaled_rs`); the installed
  binaries deliberately stay `tailnetd` + `tnet` so they never collide on `PATH` with a
  real Tailscale install. Added repository metadata. No behavior change.
  > Publishing to crates.io remains blocked until the `tailscale-rs` engine is
  > published there (`cargo publish` rejects the git dependency).
- **`control_url` precedence made explicit.** The engine config is now built from
  `Config::default_from_env()` so `TS_CONTROL_URL` is honored, with `prefs.control_url`
  overriding last (precedence: **prefs > env > default**). HTTP/HTTPS scheme validation
  added; a `control_url.rs` test pins the parse + scheme contract.
- **Authorization model simplified.** Collapsed `Permissions{read,write}` (a dead field)
  into a 2-variant `Access` enum; introduced an `AuthPolicy` built once at startup (the
  operator-GID seam) instead of a per-call euid lookup; made `current_euid` private. A
  pure `authorize(&Request, Access) -> Result<(), Denied>` was extracted so the
  security-critical deny path is unit-tested directly.
- **Prefs are forward/backward compatible** via a container-level `#[serde(default)]` on
  `prefs.json`.
- **LICENSE made canonically detectable.** `LICENSE` is now the verbatim BSD-3-Clause
  template (GitHub auto-detect); the upstream-derivation explanation and trademark
  notices moved to `NOTICE`, with both copyright holders in the copyright line and
  Tailscale Inc. attribution retained per clause 1.

### Fixed

- **`ever_configured` survives restart.** It now derives from prefs-file existence, so
  the `NoState` vs `Stopped` distinction holds across a restart (previously an
  up→down→restart wrongly reported `NoState`; now reports `Stopped`).
- **Engine status errors are logged, not swallowed.** `status()` errors are logged
  instead of silently downgrading `Running` → `Starting`.
- **Empty pre-auth keys are ignored consistently.** An empty `TS_AUTH_KEY` is filtered in
  the daemon auto-start path, matching the CLI.

### Security

- **Peercred-gated writes (fail-closed).** `up`/`down` require root or the daemon owner
  via `SO_PEERCRED`; a credential-lookup error denies the request.
- **Secrets handled as `secrecy::SecretString` end-to-end** (CLI, daemon, auto-start),
  exposed only at serialization and the engine call, never logged; a Debug-redaction
  test pins this.
- **`0700` enforced on the socket's parent directory** inside `serve()` rather than
  trusting the caller.
- **LocalAPI server hardening:** request line length capped at 64 KiB (anti-OOM);
  in-flight connections drained via a `JoinSet` with a 2 s bound on shutdown; concurrent
  connections capped with a `Semaphore`.

[Unreleased]: https://github.com/GeiserX/tailscaled-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/GeiserX/tailscaled-rs/releases/tag/v0.1.0

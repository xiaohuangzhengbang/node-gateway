# Node Gateway

Node Gateway creates one Shadowsocks endpoint per fixed SOCKS5 or HTTP CONNECT
upstream. Each endpoint has its own port, password, URI, and QR code. An explicit
direct node is also supported. Nodes with no expected exit IP or that are
quarantined do not get routes; an unavailable upstream does not fall back to the
VPS public IP.

The server-side manager is `/usr/local/sbin/nodegw`. State and upstream secrets
are stored in `/etc/node-gateway/nodes.json` with mode `0600`. QR PNGs are stored
under `/var/lib/node-gateway/qrcodes` with mode `0600`.

The deployment follows stable sing-box 1.13 patch releases. A package preference
prevents an unattended major upgrade to 1.14 until its configuration changes have
been reviewed.

## Installation and settings

Use a Linux host with Python 3.10+, sing-box 1.13, systemd and `qrencode`. Node
port management uses UFW when it is installed and active. Install `nodegw.py`
as root-owned executable `/usr/local/sbin/nodegw`, and provision
`/etc/node-gateway/settings.json` from the example in this directory
(root-owned, mode `0600`). Set
`public_host` to your own DNS name. Start a fresh installation with
`nodes.empty.json` as `/etc/node-gateway/nodes.json` (root-owned, mode `0600`) and
`config.empty.json` as the initial sing-box config. Do not overwrite an
existing registry or running server configuration with these samples.

For a deployment that already has a local TCP pacing relay on
`127.0.0.1:15001`, `paced_socks_hosts` can explicitly list the lowercase SOCKS5
upstream names to relay on port `5001`. Exit checks and speed tests use that
same relay and do not bypass it if it fails. Leave the list unset for normal
routing. The relay itself is not set up by this repository.

The [panel setup](../node-panel/README.md) describes the shared Trojan/TLS
WebSocket entry on TCP 443. Keep node state, certificate files, private
WebSocket paths, and generated links outside this repository.

Add a node (the upstream password is prompted and is not placed in shell history):

```bash
nodegw add uk-01 \
  --upstream-host 203.0.113.10 \
  --upstream-port 1080 \
  --upstream-username proxy-user \
  --expected-exit-ip 203.0.113.10
```

Only add `--udp` when the upstream provider explicitly supports SOCKS5 UDP.

## Optional Hysteria2 and exit speed test

This adds a separate UDP listener and keeps the existing Shadowsocks and
Trojan paths. Hysteria2 uses the same per-node fixed outbound, without an
automatic fallback. Use it on a server where the intended UDP port is
available and allowed by the firewall.

1. Obtain a certificate for `public_host` under
   `/etc/letsencrypt/live/<public_host>/`. Install `hy2_cert_sync.py` as
   `/usr/local/libexec/nodegw-hy2-cert-sync` and run it as root to prepare the
   private certificate cache. It needs OpenSSL and the `sing-box` group.
2. Install `nodegw-hysteria2.service` in `/etc/systemd/system/`, ensure the
   `sing-box` service account exists, and reload systemd's unit definitions.
   Install the optional renewal hook as an executable Certbot deploy hook.
3. Install `nodegw_speed.py` at `/usr/local/libexec/nodegw_speed.py`.
   Set `hysteria2_enabled` to `true` and choose `hysteria2_port` in the
   gateway settings. Create or update a node through `nodegw` to render and
   validate the new listener, then enable the Hysteria2 unit for startup.

To retire the UDP listener, first run
`systemctl disable --now nodegw-hysteria2.service` and confirm the UDP port is no
longer listening, then set `hysteria2_enabled` to `false`. The setting alone
does not stop a running unit or close its firewall rule.

`nodegw speed uk-01` measures the server's path through that node's fixed
egress, not the client-to-server last mile. It verifies the expected exit
before and after a bounded download (up to 5 MB).

Common commands:

```bash
nodegw list
nodegw health uk-01
nodegw show uk-01
nodegw check
nodegw remove uk-01
journalctl -u sing-box --output cat -e
```

`nodegw update` changes the upstream while preserving the existing Shadowsocks
port and password. Create a new node with `nodegw add` when a new upstream should
have its own QR code.

## Tests

Run from the repository root, with Python and Node.js installed:

```sh
python3 -m unittest discover -s node-gateway -p 'test_*.py'
python3 -m unittest discover -s node-panel -p 'test_*.py'
```

The automated tests use synthetic node and certificate data, and do not
contact a production gateway. Actual systemd, firewall and transport
acceptance should be done on a separate Linux deployment.

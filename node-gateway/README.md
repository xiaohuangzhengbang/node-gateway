# Node Gateway

This deployment creates one standard Shadowsocks endpoint per authorized SOCKS5
upstream. Each endpoint has its own port, password, `ss://` URI, and QR code.
Routing is fixed by inbound tag and ends in a reject/block rule, so an unavailable
upstream cannot fall back to the VPS public IP.

The server-side manager is `/usr/local/sbin/nodegw`. State and upstream secrets
are stored in `/etc/node-gateway/nodes.json` with mode `0600`. QR PNGs are stored
under `/var/lib/node-gateway/qrcodes` with mode `0600`.

The deployment follows stable sing-box 1.13 patch releases. A package preference
prevents an unattended major upgrade to 1.14 until its configuration changes have
been reviewed.

Add a node (the upstream password is prompted and is not placed in shell history):

```bash
nodegw add uk-01 \
  --upstream-host 203.0.113.10 \
  --upstream-port 1080 \
  --upstream-username proxy-user \
  --expected-exit-ip 203.0.113.10
```

Only add `--udp` when the upstream provider explicitly supports SOCKS5 UDP.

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

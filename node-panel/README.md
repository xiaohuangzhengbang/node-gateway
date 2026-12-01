# Node Gateway web panel

The panel is a Python service bound to `127.0.0.1:17890` and reverse-proxied
by Nginx. This is the standalone gateway edition: no second server or remote
SSH control key is required.

Security boundaries:

- The web process runs as the unprivileged `nodepanel` account.
- Root operations go through one allow-listed helper controlled by sudoers.
- Upstream passwords are accepted only in POST bodies and never displayed.
- Sessions are HMAC-signed, `HttpOnly`, `Secure`, and `SameSite=Strict`.
- Every authenticated mutation requires a per-session CSRF token.
- First-run password setup is unavailable through the public Nginx endpoint.
- Nginx rate-limits login requests and Fail2ban watches failed logins.

Node management:

- Each stable ASCII node ID can have an optional Chinese display remark.
- Remarks can be changed without changing the Shadowsocks port, password, or QR code.
- The dashboard paginates the node list at 10 nodes per page.
- The node list can be filtered by a case-insensitive node ID prefix.
- The QR page offers the shared Trojan/TLS entry and the original Shadowsocks
  entry. If enabled, Hysteria2 is a separate, manually selected entry and
  subscription. All use the same fixed exit for that node.
- Per-node speed tests are bounded server-side measurements; they do not
  measure the user's local connection. Enable the optional Hysteria2 setup
  in the [gateway guide](../node-gateway/README.md) to use them.

## Deployment

1. Set up the [gateway and its settings](../node-gateway/README.md). Create
   the dedicated unprivileged `nodepanel` user and group. Install
   `nodepanel.py` and `nodepanel_hy2.py` in `/opt/node-panel/`, and install
   the root-owned executable `nodepanel_helper.py` as
   `/usr/local/libexec/nodepanel-helper`. Install and validate the supplied
   sudoers fragment with `visudo`.
2. Use `node-panel.service` as the systemd unit. Set
   `NODEPANEL_PUBLIC_ORIGIN` to `https://<public_host>` (no trailing slash).
   If UFW is used, provision its root-owned lock file at `/run/ufw.lock` before
   the sandboxed service starts, including after reboot.
3. Replace `nodes.example.com` in the Nginx examples with your own host.
   Use the HTTP-only example while issuing the certificate, then replace it
   with the HTTPS example. For panel QR and Clash exports, set a private
   `stable_ws_path` in gateway settings and enable the matching exact
   WebSocket location in the HTTPS example. Keep subscription and WebSocket
   access logging off. Validate the Nginx configuration before reloading it.

First-time setup uses an SSH tunnel:

```powershell
ssh -L 17890:127.0.0.1:17890 YOUR_SSH_USER@YOUR_SERVER_IP
```

Then open `http://127.0.0.1:17890/setup`, create the admin password, and use
your configured HTTPS origin for normal access. Use your actual SSH port if
it is not the default.

Public HTTPS uses TCP 443 so Nginx and Fail2ban can retain the real client IP.
The admin state, subscription URLs, and generated QR images are private.

# Node Gateway web panel

The panel is a dependency-free Python service bound to `127.0.0.1:17890` and
reverse-proxied by Nginx at `https://nodes.huang-ai.com`.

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

First-time setup uses an SSH tunnel:

```powershell
ssh -i ~/.ssh/id_ed25519 `
  -p 8444 -L 17890:127.0.0.1:17890 root@YOUR_SERVER_IP
```

Then open `http://127.0.0.1:17890/setup`, create the admin password, and use
`https://nodes.huang-ai.com` for normal access.

Public HTTPS owns TCP 443 directly so Nginx and Fail2ban retain the real client
IP. SSH management uses TCP 8444 and accepts public-key authentication only.

# Security requirements

- Per-device credentials; revocation; protected private material; no sharing private keys in chat or Git.
- Authenticate every client. No public SOCKS, HTTP proxy, DNS resolver, SSH, or router administration.
- Prevent VPN clients from reaching home LANs, router management, other VPN clients, and unrelated private services. Verify both IPv4 and IPv6; fail closed if isolation is not established.
- Egress and DNS must be tested. Avoid collecting communication content. Use minimal, bounded diagnostics and sanitized logs.
- Before changing routers, record current state, obtain protected backups, prepare rollback and test management access. Do not overwrite existing WireGuard profiles or configuration.
- Prefer official stable firmware and upstream packages. Do not apply bulk OpenWrt package upgrades to vendor firmware.
- Keep public endpoints and runtime configurations outside Git, even in a private repository.
- No promise of censorship resistance or uptime. External testing is required; distinct transports on one WAN do not provide independent WAN redundancy.

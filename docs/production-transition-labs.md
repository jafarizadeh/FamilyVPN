# Stable service transition: local engineering evidence

## Observed engineering tests — 2026-11-27

Both router pilot forwards were confirmed inactive and the external pilot was stopped. The existing private stage and its firewall/guard/SSH remained active. No public forwarding or production service was enabled.

### Certificate rotation

The non-root loopback Xray lab generated an ephemeral private CA, original leaf and fresh replacement leaf with a different key. It validated the trust chain, hostname, certificate lifetime and public-key match before accepting a candidate. Wrong hostname, unrelated issuer and mismatched private key were rejected during prevalidation. One running client using the same profile/CA/identifier connected to the original and renewed server; an unrelated-CA replacement was rejected, and restoring the valid leaf restored connectivity. The test deliberately restarted the temporary server and proves reconnect, not uninterrupted voice/video sessions. No public CA issuance, ACME renewal or live certificate installation took place. All temporary CA/key material stayed inside the lab.

### Source-independent authentication

The first controlled local-canary variant failed to reach its canary and was not counted as success. The revised loopback experiment retained private-destination blocking and used ordinary HTTPS positive controls. It observed actual established socket peer addresses for two distinct synthetic loopback sources. The same authorized UUID worked from both; independent invalid UUIDs were rejected from both, followed by successful positive controls. This proves local protocol-level source independence, not real external admission or production isolation.

### DNS-hostname mobile candidate

scripts/production_client_profile.py renders synthetic, hostname-based Android/iOS configurations with the intended endpoint name also used for TLS server-name verification, system certificate trust, a single authenticated proxy outbound, explicit IPv4 endpoint bootstrap via encrypted DNS, and application DNS through the tunnel. It has no export or deployment command. The direct bootstrap resolver is an explicit pre-tunnel dependency; reachability and DNS privacy on actual mobile carriers must be tested. The renderer does not guarantee OS-level kill-switch, leak prevention or secure DNS answers.

Six new offline renderer tests passed. The pinned upstream sing-box 1.14.5 ARM64 core accepted both generated configurations using only a synthetic hostname and identifier. This was a configuration check, not a DNS lookup, a certificate issuance, a phone TUN test or an external connection. No real production profile was generated or distributed.

## Selected design direction and blockers

Use a DNS name controlled by the owner and DDNS to follow a changing home IPv4. UniFi documents Dynamic DNS under its Internet settings and requires an account with a supported provider. No operational DDNS provider/hostname was established during inspection. A real production hostname requires owner-controlled DNS; do not fabricate one. A publicly trusted certificate for that hostname with automated renewal is preferred. DNS-01 is the preferred initial ACME option if the DNS provider offers a securely scoped API, because it does not need an additional challenge listener. HTTP-01 is a separate alternative requiring a reviewed port-80 validation path. Public issuance and real renewal/recovery must be tested. Avoid copying DNS API credentials into the service or Git.

The production service must have independent egress containment for both home private ranges and home public NAT/hairpin paths across WAN changes, with reviewed failure handling, startup policy and rollback; neither temporary source allowlists nor periodic checks alone prove continuous containment. Do not remove the temporary source restriction or resume the pilot as a permanent public service on the strength of the local source-independence test. Verify real external authorized/unauthorized sessions and both phone platforms before broader use. Repeat measured voice/video and performance tests; poor mobile upload/loaded latency was observed in the earlier pilot, not attributed causally to the VPN.

References:
- https://help.ui.com/hc/en-us/articles/9203184738583-UniFi-Gateway-Dynamic-DNS
- https://letsencrypt.org/docs/challenge-types/
- https://sing-box.sagernet.org/configuration/shared/dial/
- https://sing-box.sagernet.org/configuration/dns/
- https://sing-box.sagernet.org/configuration/shared/tls/

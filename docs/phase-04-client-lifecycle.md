# Phase 04 — Client lifecycle and security findings (2026-11-27)

## Observed private-stage results

- The existing VLESS/TLS owner-test client worked before and after the drill.
- A temporary second independent client was added to the private stage. Both clients made successful HTTPS requests in parallel. The second client was then removed and rejected on a new connection, while the original continued to authenticate.
- The exact original config was restored. SSH and the dedicated firewall table were still present. The revised drill passed with Python optimization enabled, using explicit checks instead of assertions.
- This procedure restarts the service and may interrupt existing calls. It is not a production account-management API, a proof of seamless revocation, or mobile/WAN acceptance.
- The initial validation failure was caused by the temporary configuration file lacking a JSON suffix; it was corrected.

Reproduction: scripts/stage_revocation_lab.py is a root-only maintenance-window drill for the dedicated Pi's marked, one-client private stage. It uses temporary identifiers; it must not be run against a production service. Review the source before execution. Do not print or commit any real configuration or credentials.

## REALITY experiment

The loopback-only REALITY experiment reached a controlled TLS 1.3 target, but an authenticated HTTPS request through the temporary proxy timed out. A second experiment using the standard example.com test target also failed. The installed Xray binary and the private TLS stage are still operational. The failed tests do not establish that REALITY is generally incompatible with the device; the precise failure remains undiagnosed. No REALITY service was deployed. Do not treat scripts/reality_loopback_lab.py as a deployment recipe; it is a reproducible experimental test with a known failed outcome.

## Gateway and public-release gate

Read-only inspection of the current UCG IPv4 VPN chains showed default ACCEPT actions in VPN-to-LAN, VPN-to-local, and VPN-to-VPN paths. Do not distribute existing gateway profiles for the family until a dedicated policy and real isolation tests establish the intended boundary. Preserve the other existing VPN users' behavior. A fresh supported UniFi system backup remains outstanding; the vendor's documented UI path is Settings > Control Plane > Backups. Do not edit the controller database or generated gateway rules.

The currently active Xray stage still listens only on private Ethernet; its firewall unit and nftables table are present and the observed WAN address matched the deny list at inspection. This does not establish safe behavior after a firewall flush or WAN address change. The code review has identified these lifecycle issues as public-release blockers. Mobile clients have not been tested. No new public port forwarding was created and no credentials were distributed.

References: https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi and https://docs.amnezia.org/documentation/alternative-clients/ (candidate client compatibility only; real phone testing required).

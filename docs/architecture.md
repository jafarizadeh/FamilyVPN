# Architecture

Three candidate connection paths; no chained VPNs:
1. Existing gateway WireGuard server as a baseline.
2. Flint 2 AmneziaWG server behind the gateway.
3. An alternative authenticated connection on the dedicated Pi behind Flint.

Only the chosen service endpoint should be reachable from outside; management traffic remains local. These are logical roles, not deployed configurations. Internet access depends on the carrier, reachable public endpoint, and home internet availability. The shared WAN is a single point of failure.

The dedicated Pi has Ethernet for the default internet route and a separate Wi-Fi management path. Preserve management access while testing. The separate home-control Pi is not part of this project.

# Portal reachability with active mobile VPN — TUN review, 2026-12-04

Status: endpoint-only routing activated 17:18 CET after explicit operator approval. The owner reported
that the portal remains inaccessible on iOS with VPN enabled. The installed
phone profile revision is not yet established. Management-side HTTPS 200
and authorization boundaries passed, current IPv4 DNS matched the protected
settings, and the active account had remaining allowance. No ECH, HTTPS,
SVCB or AAAA records were observed in the management DNS check. These
observations do not establish the phone's precise failure cause.

Real pinned Sing-Box 1.14.7 was exercised in two fresh network namespaces
using an actual Linux TUN, a synthetic VLESS/TLS peer and local test HTTPS
endpoints. The peer had no default route to the internet. Only the test
transport, trust material, Linux interface discovery and interface name
were adapted. Source addresses distinguished direct and tunneled flows.
The prior production renderer's rule passed ordinary visible-SNI portal
HTTPS, tunneled unrelated HTTPS, rejected no-SNI TLS to the portal and
rejected a routed private destination. The first lab's private-address
control used a directly connected subnet and was therefore outside the
engine's routing policy; the final lab placed that target on a routed
private subnet and verified rejection in both versions. This does not
prove every directly connected OS network is denied.

The proposed rule matches exactly configured public IPv4/32, TCP and port
443, pins the destination and uses the existing direct outbound. No TLS
sniff or application-domain match is needed for routing. The direct DNS
exception still matches only the exact configured portal hostname. Both
normal and no-SNI synthetic HTTPS at that endpoint worked, ordinary HTTPS
and same hostname at a different IP used the tunnel, home TCP/4443,
home UDP/443 and routed private HTTPS were blocked. With the synthetic
VPN unavailable, only the portal endpoint remained directly accessible;
ordinary HTTPS remained blocked. The synthetic TLS peer is not Caddy,
and this is not an iOS device test or a DNS-on-wire test.

Security trade-off: the new route admits TCP/443 at the one dedicated public
gateway address regardless of the visible TLS name; it does not grant
access to arbitrary direct destinations. Gateway Host/SNI, TLS certificate,
route and authorization controls remain unchanged. The configured public
IPv4 must remain current. Physical phone acceptance remains required. During candidate validation no
operational services, real profiles, identifiers, credentials, accounting
data, firewall or router rules were changed.

## Activation — 2026-12-04 17:18 CET

Owner explicitly approved the endpoint-only exception. Only the domain
profile renderer changed in each immutable delivery release:
- 20261204-admin3-portalroute1-sharedqr1-formats1-endpoint1 (private API).
- 20261204-platform2-portalroute1-sharedqr1-formats1-endpoint1 (public API).

Full regression: 807 tests run, 798 passed, 9 skipped, zero failures or
ResourceWarning. Forty synthetic tests passed on Pi (20 per release).
Both CLI dry-runs and systemd unit verification passed. Exact prior
source manifests and new release digests were verified. Fresh root-private
backup and scratch restore passed. Both API services and the public gateway
were restarted; the protected runtime, ingress, firewall and legacy VPN
invocation records were unchanged. One nonrevoked account and one open
epoch were preserved, recorded usage remained monotonic, and fault counts
were unchanged. HTTPS health, public authorization boundaries and full
portal asset responses passed from the management LAN. No external
mobile-client acceptance was implied.

Rollback receipt: /var/backups/bynet-endpoint1-activation-20261204-ntPRsvxU/.
To roll back, inspect/remove only the two new
99-formats2-endpoint1-release.conf drop-ins, reload systemd, restart the
API services and start the public gateway. Do not restore stale usage
data or stop runtime/ingress. Existing phone profiles need an explicit
refresh using the same subscription URL with the tunnel disabled, or
replacement with a newly downloaded JSON from the same account. Existing
subscription tokens and transport identity remain unchanged. No firewall,
router or runtime configuration was modified. No real profile contents or
credentials were transferred to the development environment. No commit/push.

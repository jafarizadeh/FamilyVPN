# ByNet infrastructure and connectivity reference

**Snapshot date:** 6 December 2026. All human-readable times below use Europe/Paris (CET). This is a dated observation, not a continuously updated status page.

[Persian companion](bynet-infrastructure-fa.md) · [Evidence bundle and reading guide](evidence/infrastructure-20261206/README.md)

**Later follow-up:** the [same-day hardening handoff](bynet-infrastructure-hardening-20261206.md) records new DHCP, restore and monitor evidence. This document retains its original observation window.

## 1. Purpose, evidence and publication boundary

ByNet provides authenticated Internet access through the operator's French connection for authorized users outside France. The current delivery client is sing-box on Android and iOS. The desired product properties are easy connection, useful sustained performance, recovery after interruption and a consistent French public exit address. Access to private laboratory or home resources is not the current requirement; private-network isolation remains intentional.

**A static public exit is desired but not established.** The owner-supplied inventory identifies the French WAN address as dynamic. A literal endpoint in a client profile pins a connection destination; it neither reserves the ISP allocation nor proves which public source address every server-side route uses. Domain and direct-IP delivery can share the same exit. Dynamic DNS can update endpoint discovery without making that exit static.

Evidence labels used here:

| Label | Meaning |
|---|---|
| **LIVE** (`VERIFIED_LIVE`) | Read-only device metadata collected during this audit; no deployment or fault injection |
| **INVENTORY** (`OWNER_SUPPLIED_INVENTORY`) | Owner-supplied equipment record dated 00:10 CET |
| **REPORTED** (`USER_REPORTED`) | Owner's test result; independently repeating the test was not possible |
| **SOURCE** (`CODE_EXPECTED`) | Behavior established from selected source, not a live operational test |
| **HISTORICAL** (`HISTORICAL_CHECKPOINT`) | A previous dated development or operations record |
| **INFERENCE** (`INFERRED`) | Consequence of the observed topology; not a new packet-path measurement |
| **OPEN** (`NOT_VERIFIED`) | Evidence was unavailable or the behavior has not been accepted |

The restricted input is `ByNet_Device_Inventory_FA_2026-12-06.txt`, SHA-256 `1a144e48b0e496d1c603503cb1986554f921bf27ca1e31873c31faff40f5e389`. Its real addresses are deliberately not reproduced here. Public and private addresses, endpoint domains, MAC addresses, login identities, keys, credentials and client profiles remain outside Git. Role parameters below preserve the relationships needed to understand and reproduce the design; an authorized operator obtains their actual values from the restricted inventory.

The accompanying [Pi observation](evidence/infrastructure-20261206/pi-observation-20261206.json) records observations from 00:15:53 through 00:22:06 CET. [Router observations](evidence/infrastructure-20261206/router-observation-20261206.json) span 00:20–00:30 CET; [workstation metadata](evidence/infrastructure-20261206/workstation-observation-20261206.json) was collected at 00:20:09 CET. This is not an atomic snapshot of all devices. Service state, a listener and a forwarding rule each establish different facts. None alone proves successful external authentication, safe mobile routing or sustained throughput.

## 2. Device roles and physical topology

| Role | Equipment and observed software | Network role / evidence |
|---|---|---|
| `MAIN_GATEWAY` | UniFi Cloud Gateway Fiber; firmware 6.0.19, `unifi-core` 6.0.132 | Internet boundary, main LAN, NAT/firewall/DHCP. LIVE WAN `eth4`: 10,000 Mbit/s, full duplex, MTU 1500. Network application version was not captured. |
| `VPN_ROUTER` | GL.iNet Flint 2 / GL-MT6000; vendor firmware 4.11.2, OpenWrt 21.02-SNAPSHOT, kernel 5.4.238 | WAN `eth1` on main LAN; LAN `br-lan` provides separate VPN subnet. LIVE WAN link: 2,500 Mbit/s, full duplex, MTU 1500. |
| `VPN_HOST` | Raspberry Pi 5 Model B Rev 1.1; Debian 13, ARM64; kernel 6.18.60+rpt-rpi-2712 | Dedicated ByNet/Xray host. Ethernet is data; Wi-Fi is management. LIVE Python 3.13.5, systemd 257.13, Xray 26.11.9. |
| `MAIN_AP` | Ubiquiti U7 Pro | Main-LAN Wi-Fi, including Pi management connectivity. INVENTORY role; its current address, firmware and physical uplink were not independently verified. |
| `DEVELOPMENT_WORKSTATION` | Ubuntu 26.04.1 LTS | Source development and administration, not the VPN exit. LIVE wired `enp4s0`: 2,500 Mbit/s/full; Wi-Fi `wlp5s0`; both MTU 1500 on main LAN. |
| `HOME_CONTROL_HOST` | Separate Raspberry Pi 5, Debian 13 | Independent home automation/control. INVENTORY only; not a ByNet worker, failover host or audit target. |
| `MOBILE_CLIENTS` | Android and iOS, sing-box Core 1.14.7 | REPORTED successful direct-IP profiles. Phones were unavailable during this infrastructure audit; device models, OS releases, carriers and measured test duration remain OPEN. |

The logical attachment diagram omits uninspected switches, cable categories, VLAN configuration and radio details:

```mermaid
flowchart TD
  I["Internet / French ISP"] --> G["MAIN_GATEWAY"]
  G --> M["MAIN_LAN /24"]
  M --> F["VPN_ROUTER: WAN eth1"]
  F --> V["VPN_LAN /24: br-lan"]
  V -->|"Ethernet eth0: data"| P["VPN_HOST"]
  M --> A["MAIN_AP"]
  A -->|"Wi-Fi wlan0: management"| P
  M --> W["DEVELOPMENT_WORKSTATION"]
  M --> H["HOME_CONTROL_HOST"]
```

There are two routed IPv4 LANs. Flint's WAN is on the main LAN; the VPN host's Ethernet is behind Flint. This is a downstream-router/double-NAT arrangement, not a chain of two VPN tunnels. The Pi's Wi-Fi connects directly to the main LAN and therefore forms a second host path around the downstream router.

## 3. Routing, management and the HTTPS return path

LIVE Pi routing prefers `eth0` through `VPN_LAN_GATEWAY` with default metric **100**. `wlan0` has a second default through `MAIN_LAN_GATEWAY`, metric **600**. Both route records report DHCP. Both interfaces are UP, MTU 1500, with link-local IPv6 only; no global IPv6 default was observed. Ethernet negotiated **1,000 Mbit/s/full duplex**. Interface error and drop counters were zero at the snapshot.

The workstation likewise has DHCP default metrics 100 wired and 600 wireless. Flint's WAN default has metric 10. UCG's WAN default is in policy table **`201.eth4`**, protocol DHCP, metric 200; inspecting only its main routing table would miss this path. DHCP in a route record does not establish whether the address is reserved. DHCP reservations and public static-address allocation were not revalidated.

**The Pi's second default route is not ByNet failover.** Effective project UID chains permit the runtime's Internet output only through `eth0`, with explicit rejection on other interfaces, including `wlan0`. Ingress is likewise limited to authorized loopback workers and Ethernet replies. Cable loss was not induced, but the inspected policy does not promise transparent VPN continuation over management Wi-Fi. Both paths would still share the same upstream gateway and ISP.

LIVE IPv4 forwarding and IPv6 forwarding are disabled on the Pi. This is consistent with the userspace Xray proxy path; enabling kernel forwarding merely because the application is called a VPN would change the design. Reverse-path filtering was `all=0`, `default=2`, `eth0=2`, `wlan0=2`; these values were observed without modification.

### Selective public-HTTPS return routing

The dedicated Caddy gateway listens on the Pi's **data address, TCP 8443**. A policy rule with priority **18443**, looking up table **18443**, matches:

- source `VPN_HOST_DATA_IP`;
- destination `MAIN_LAN_CIDR`;
- TCP source port **8443**.

That table routes through `VPN_LAN_GATEWAY` on `eth0`. Synthetic FIB lookups, which send no network packets, confirmed this selection. A main-LAN reply without the source-port match, and normal replies from the management address, select `wlan0` instead.

The purpose is to keep HTTPS replies that need the Flint stateful path on that path while preserving ordinary management routing. Without the selective rule, a directly connected main-LAN route can take precedence over a default route. **18443 is a policy priority/table identifier, not the public HTTPS port.** The tracked template is `scripts/bynet_public_lan_route.sh.example`; real rendered operational values remain private.

## 4. Data plane, control plane and observed listeners

The managed client path is: sing-box TUN → authenticated VLESS/TLS connection → published router forwarding → Pi ingress → assigned loopback Xray worker → permitted French Internet egress. Ingress is a relay and admission boundary; it is not itself proof that the client completed transport authentication. Return traffic depends on both routers' state and the host's route selection.

The browser portal is a separate HTTPS application. Public Caddy reaches the customer API on loopback; the private administrator API stays on a different loopback listener. A browser subscription or successful portal request does not establish a phone's VPN tunnel.

| Role | Pi bind scope | Protocol / port | Interpretation |
|---|---|---|---|
| Public ByNet Caddy gateway | `VPN_HOST_DATA_IP` | TCP 8443 | Customer web/API boundary |
| Private administrator API | Loopback | TCP 8788 | Private administration |
| Customer API | Loopback | TCP 8789 | Upstream for the public gateway |
| Managed ingress | `VPN_HOST_DATA_IP` | TCP 21440–21459 | 20 listeners / managed slots |
| Managed Xray workers | Loopback | TCP 21440–21452 observed | 13 transport listeners at snapshot |
| Managed Xray statistics | Loopback | TCP 31440–31452 observed | 13 stats listeners; restricted identity access |
| Existing legacy pilot | `VPN_HOST_DATA_IP` | TCP 18444 | Separate earlier trial |
| Independent Shadowsocks trial | `VPN_HOST_DATA_IP` | TCP and UDP 21580 | Separate test service |
| Independent trial statistics | Loopback | TCP 21581 | Not a public client endpoint |
| Baseline Xray service | Wildcard | TCP 443 | Separate from Caddy on 8443 |
| SSH management | All IPv4 and IPv6 host addresses | TCP 22 | Listener scope does not establish public forwarding |

LIVE forwarding was found at both routers:

| Purpose | Public endpoint on UCG | Target on Flint WAN | Target on Pi data interface |
|---|---|---|---|
| Public HTTPS portal | TCP 443 | TCP 8443 | TCP 8443 |
| Legacy pilot | TCP 18444 | TCP 18444 | TCP 18444 |
| Managed slots | TCP 21440–21459 | TCP 21440–21459 | TCP 21440–21459 |
| Independent trial | TCP 21580 | TCP 21580 | TCP 21580 |
| Independent trial | UDP 21580 | UDP 21580 | UDP 21580 |

Consequently, the public HTTPS path must not be documented as UCG → Pi wildcard TCP 443. UCG DNAT/accept/return entries and Flint's vendor `/proc/port_forward_rules` were observed; ordinary filtered Flint iptables output did not contain the corresponding literal-target rules. Empty iptables output must not be interpreted as forwarding disabled. MASQUERADE rules were present on both routers, but no new packet-level translation or external reachability test was performed.

Worker counts, ports and service activity are not counts of physical phones, authenticated people or simultaneous useful sessions. Shared subscription credentials can be used by multiple authorized devices. The present user report establishes successful direct-IP use on both mobile platforms, not a measured 20-device capacity result.

## 5. Effective isolation and availability boundaries

LIVE inspection was limited to known project-owned nftables tables, returning sanitized summaries rather than unrestricted rulesets. The managed boundary admits data on `eth0`, blocks runtime IPv6, blocks private/special/current-or-recorded home-WAN destinations and restricts statistics/control access by service identity. Its base chains allow unrelated host traffic while dedicated UID subchains constrain the project; this is not a claim that the entire host has a global default-deny policy.

The admission guard limits new worker-loopback access to the ingress identity. The public gateway has a separate identity boundary, customer API access restriction and Ethernet-only replies. The independent Shadowsocks trial has its own identity, TCP/UDP gate and expiring readiness.

WAN permission is also temporary in the kernel. At one snapshot the managed gate had one ready element with roughly 161 seconds remaining; the trial's readiness lease had roughly two seconds remaining. These are point-in-time permissions, not uptime evidence. SOURCE deployment policy uses approximately 60-second refresh and a maximum 180-second managed readiness lease. Missing, stale or inconsistent WAN/DNS proof can intentionally suspend access. Actual WAN changes were not induced.

The client profile's narrow direct TCP-443 portal exception and bootstrap DNS are intentional control-plane exceptions. Ordinary traffic defaults to the VPN, but client/OS handling of disconnects, per-app exclusions and IPv6 leakage requires separate mobile acceptance. The unavailable phones prevent repeating those checks here.

### Upstream protection: live configuration confirmed, packet acceptance still open

A targeted follow-up resolved the initial uncertainty in the UCG policy reader. UCG uses `iptables v1.8.7 (legacy)`: the relevant IPv4 `hash:net` sets are leaves inside `list:set` parents. Rules reference the parents, so searching only for the leaf names would miss the policies.

| UCG chain | Observed predicate | Ordered actions |
|---|---|---|
| `UBIOS_LAN_LAN_USER` | Conntrack NEW; source and destination both `VPN_ROUTER_WAN` | Rule 1 NFLOG; rule 2 DROP |
| `UBIOS_LAN_LOCAL_USER` | Conntrack NEW; source `VPN_ROUTER_WAN`; destination outside the special-address exception set | Rule 1 NFLOG; rule 2 DROP |

The parent-set memberships, chain ordering and the relevant `br0` FORWARD/INPUT hook paths were traced. The router evidence classifies these specific findings as **`VERIFIED_LIVE_CONFIG`**, a LIVE configuration observation. The gateway-local exceptions cover RFC1918, link-local, multicast, limited broadcast and shared CGNAT address classes; an exception to this predicate is not a general allow rule or a replacement for Pi private-network restrictions.

No new packet-level enforcement, existing-session/conntrack behavior or WAN-change test was performed. Full Flint data-LAN/main-LAN isolation and complete router IPv6 policy remain OPEN. The documented finding is therefore precise installed protection, not complete end-to-end router-isolation acceptance. DHCP reservations were not checked and must not be reported absent.

## 6. Service state and release provenance

LIVE main API, public API, Caddy, runtime, ingress, SSH, baseline Xray, legacy pilot and legacy guard were active. The old private stage was inactive. No failed project service was reported. Runtime `NRestarts=1` is an observed cumulative counter, not evidence of a newly occurring outage. Successful periodic oneshots normally show inactive/dead between executions.

Main ByNet processes use `Restart=on-failure`, a five-second restart delay, `NoNewPrivileges`, private temporary directories, home protection, strict filesystem protection and an empty capability bounding set. Runtime requires its firewall/admission/WAN initialization units; ingress binds to runtime/firewall. These dependencies help fail safely but do not replace end-to-end acceptance.

Different components use different release directories:

| Component | Observed release identifier |
|---|---|
| Runtime and ingress | `20261204-recovery2b` |
| Private API | `20261204-admin3-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1` |
| Public API | `20261204-platform2-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1` |
| Public gateway | `20261203-public1` |

These identifiers came from systemd working-directory metadata. Mixed releases may be intentional and are not inherently a defect. The independent trial release was not established from the selected safe metadata.

At **00:22:06 CET**, hashes of ten explicitly selected installed source files were compared with the development worktree. Runtime/ingress `admission.py`, `runtime.py`, `ingress.py` and `guard.py` matched. Private API `profile.py`, `http.py` and `state.py` matched. Public API `profile.py` matched, while its `http.py` and `state.py` differed. The evidence JSON contains the hashes. This proves neither complete release identity nor loaded in-memory bytecode/configuration equality.

The previously reproduced admission accept-error liveness defect is therefore relevant to the selected installed source: an unexpected acceptance error can end the admission thread without making controller readiness unhealthy. No such failure was induced or observed on the live service. Correct health propagation and a regression test remain a targeted follow-up. Public/private API differences require a scoped review before development tests are generalized to every deployed component.

## 7. Capacity and performance: measurements versus expectations

The Pi reported approximately **2,010 MiB RAM**, about **1,248 MiB available**, and approximately **2,010 MiB zram swap**, unused at observation. The root filesystem is ext4 on MMC storage, **56.76 GiB total / 49.85 GiB available**. Temperature was about **59°C**, throttling flags `0x0`, and load averages approximately **0.07 / 0.26 / 0.61**. These are light-load health observations, not thermal or endurance tests.

The main ByNet slice used approximately **429 MiB**, with observed peak **480 MiB**, under a **768 MiB** cap; task count was 152 of 512, with no CPU quota. The separate Shadowsocks trial used approximately **29 MiB** under its own **256 MiB** cap in `system.slice`. Legacy and trial services are not all covered by the main ByNet cap.

The Pi data link is 1 Gbit/s even though the observed Flint uplink and UCG WAN link negotiate higher rates. Link negotiation does not measure ISP service speed. Usable client throughput also depends on the French uplink, foreign access network, transit loss/latency, transport behavior, processor and concurrent workload. User download traffic must be uploaded from the French site. Earlier small loopback/20-worker functional exercises cannot establish real WAN or physical-phone capacity.

## 8. Backup, monitoring and recovery

LIVE `bynet-backup.timer` was enabled and active. It triggered at **00:00:00 CET on 6 December**; the service finished at 00:00:01 with exit status 0. The next recorded trigger was 7 December at midnight. This narrowly supersedes older records that had not observed an automatic run. Backup generation contents, integrity and restore were not inspected during this metadata audit.

SOURCE backup scope is the state database, history database and manifest. The privileged local backup service has private networking and constrained resource/filesystem access. Credential roots, operational configuration and certificate material require a separate protected recovery procedure. Seven retained generations are not intrinsically seven days; database snapshots are sequential rather than one transaction spanning both databases.

Earlier records had off-device encrypted enrollment/transfer/restore and daily scheduling pending. This audit found no new evidence completing those acceptance steps. Interrupted off-device publication can deliberately require operator reconciliation. A local backup on the Pi's MMC device is not independent protection against loss of that device.

Activity history, domain monitoring, certificate renewal and WAN timers were active. The domain monitor's next recorded interval was 15 minutes. A successful renewal-unit exit does not prove a new certificate was issued or that VPN workers loaded it. Public HTTPS/auth-boundary probing does not authenticate a VPN tunnel; independently hosted monitoring and delivered owner alerts remain separate acceptance items.

The independent Shadowsocks trial was active with `Restart=no` and `RuntimeMaxSec=2592000`. Its source/checkpoint uses one-use arming and reconciliation after unexpected exit; do not describe thirty-day validity as thirty-day uninterrupted service or automatic recovery after reboot.

## 9. Git state and reproducibility

At the publication-preparation check, live remote `main` and local `main` were `6d71b9758c8a035aa5e8750bc67e3e14ffa7463d`. Development was `0f9ba285c02838a999075a22b0252db918d4a705`, one unpublished commit ahead, with **30 modified tracked files and 28 untracked paths**. The original worktree also had unrelated changes and three unignored private-profile paths. This documentation change does not publish or certify those unrelated files.

Many referenced later source files, including `backend/bynet/*` and `scripts/bynet_*`, are absent from the older main tree. They are cited as provenance text rather than broken relative links. The earlier offline suite reported `Ran 830 tests ... OK (skipped=9)` on the development worktree; real Xray opt-ins and Caddy-dependent coverage were omitted. Those tests are neither a fresh hardware benchmark nor a certificate of complete deployed-source equality.

### Safe deployment parameter dictionary

| Parameter | Relationship to preserve |
|---|---|
| `MAIN_LAN_CIDR`, `MAIN_LAN_GATEWAY` | Main /24 and UCG LAN endpoint |
| `VPN_ROUTER_WAN_IP` | Flint address inside main LAN; UCG DNAT target |
| `VPN_LAN_CIDR`, `VPN_LAN_GATEWAY` | Distinct downstream /24 and Flint LAN endpoint |
| `VPN_HOST_DATA_IP` | Pi Ethernet; ingress/Caddy/trial binds and return-policy source |
| `VPN_HOST_MAIN_LAN_IP` | Pi Wi-Fi management endpoint |
| `PUBLIC_WAN_IPV4`, `PORTAL_TLS_NAME` | Current ingress address and certificate identity; neither proves static egress |
| `EXPECTED_EXIT_IPV4` | Independently observed public source used for acceptance |
| `CLIENT_POLICY`, `RELEASE_ID` | Authorized account constraints and exact component release; no credentials in Git |

Evidence-label aliases describe the same roles: `EDGE_GATEWAY` = `MAIN_GATEWAY`; `VPN_EDGE_ROUTER` = `VPN_ROUTER`; `DEV_WORKSTATION` = `DEVELOPMENT_WORKSTATION`; `VPN_HOST_MGMT` = `VPN_HOST_MAIN_LAN_IP`; `VPN_HOST_DATA` = `VPN_HOST_DATA_IP`; `VPN_ROUTER_WAN` = `VPN_ROUTER_WAN_IP`; `EDGE_LAN` = `MAIN_LAN_GATEWAY`; `VPN_ROUTER_LAN` = `VPN_LAN_GATEWAY`; `PUBLIC_WAN` = `PUBLIC_WAN_IPV4`. These are naming differences between collectors, not additional interfaces or devices.

### Updating this reference

1. Record time, role, access path and evidence category before inspecting a device. Use existing authenticated management access and bounded read-only queries.
2. Compare interfaces, route policy, selected owned firewall summaries, forwarding at both routers, listener scopes, service dependencies and release identifiers. Do not equate an empty iptables view with absent vendor forwarding.
3. Keep address/identity mappings in the restricted inventory. Emit only sanitized evidence and non-sensitive source hashes; never attach unrestricted configuration, environment, journal, profile, database or router exports.
4. Record failed, unavailable and unperformed checks explicitly. Reconcile DHCP reservations, static-exit allocation, certificate loading, off-device restore, independent alerts and actual mobile behavior through their own acceptance records.
5. Review the exact documentation diff, links and sensitive-value scan; stage named documentation files only. Preserve unrelated worktrees and existing trials. Any maintenance that interrupts connectivity needs its own concrete rollback and acceptance plan.

No device was rebooted, service restarted, port changed, firewall/routing setting modified or mobile test claimed by this infrastructure audit.

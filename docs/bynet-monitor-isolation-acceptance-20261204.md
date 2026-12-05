# Monitor isolation acceptance — 2026-12-04
Status: local monitor deployed and tested. WAN transport migration not activated.

The owner installed two persistent UCG policies. Read-only inspection verified
a new-connection Flint-to-Flint block in Internal-to-Internal, and a
Flint-to-Gateway block for addresses outside the seven local/network prefixes.
The policy counters increased on the respective controlled probes. Ordinary
internet from Pi, Ubuntu HTTPS and the private admin tunnel still worked.
Current router inventory: three DNAT rules, all targeting Flint; no established
Flint-to-current-public-address conntrack flows observed after installation.
The actual WAN-address change and persistence across router reboot are untested.

The previous Pi monitor intentionally failed after the isolation because it
used the now-blocked hairpin path. The new monitor supports an explicit local
gateway endpoint, retains hostname/SNI and operating-system certificate
validation, checks DNSSEC separately, and reports WAN HTTPS as not tested.
Twenty-five offline tests passed. A synthetic Pi network namespace validated
the narrow UID-only loopback access before deployment. Four new rules, tagged
bynet-monitor-local-v2-*, were added to the existing public firewall table.
Only the dedicated monitor UID may initiate the local HTTPS request; other
local UIDs were denied. No new public listener or router exception was added.

The original public firewall file and previous monitor source were preserved.
A separate version and two systemd drop-ins implement the change; the
firewall drop-in reinstates these exact additions on service startup.
The firewall and gateway were not restarted. The backup directory is
/var/backups/bynet-monitor-isolation-20261204 (root private). A full reboot
has not been performed. Rollback must remove only the four tagged rules by
verified handles and the two 50-monitor-local.conf drop-ins, reload units,
and restore the previous monitor selection; never delete the public table
or relax the router isolation. The old monitor would again report hairpin
failure, which is not evidence of an external outage.

Actual local TLS and DNSSEC checks passed. The monitor recorded health=ok,
severity=warning, wan_https=not_tested. Isolated state acceptance using a
bad hostname then the correct hostname demonstrated failure and recovery.
Ubuntu portal and admin returned HTTP 200. Existing service PIDs/invocations
remained unchanged. The two unused test profiles remain unchanged, and the
domain runtime candidate still agrees with two HTTPS reflectors and two
DNSSEC validating resolvers. No production dynamic-WAN guard or domain
runtime cutover has been performed.

Before migration, integrate a trusted durable WAN coordinator and validate
its expiry/recovery and boot ordering, or establish a separately reviewed
safe alternative. Do not equate four-source consensus with applied rules.
The owner's previously approved replacement of two unused test profiles
remains pending; no accounting reset or legacy profile replacement.

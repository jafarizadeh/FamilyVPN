# Independent public HTTPS monitor candidate — 2026-12-04

The standalone Python probe checks five exact public GET routes using the
system CA store, normal DNS, TLS hostname verification, no proxy, no redirect,
no credentials, no curl configuration and no response-body logging. It returns
only a redacted status report. It does not test VPN transport, DNSSEC, all
authorization paths, certificate renewal, or establish that a host is external.
It always reports external_vantage_verified=false: physical network independence
must be established and recorded by the operator.

Six deterministic tests passed. A live run from the owner desktop on the home
LAN at 12:52 CET passed: portal 200, anonymous status/profile 401, admin/health
404, TLS verification successful. This is not independent WAN evidence.

## External host acceptance

Choose an owner-controlled Linux host whose Internet path does not traverse the
home router or the ByNet VPN. No third-party provider, account or expenditure is
implicitly selected. Check its time synchronization, system trust, Python and
curl. The probe requires no ByNet private network or SSH access.

Copy only scripts/bynet_external_probe.py and the two candidate unit files to
the approved host. Review the unit sandbox for its distribution. The operator
installs the Python file under /opt/bynet-external-probe (root-owned,
non-writable by the service), and creates a root-controlled environment file
/etc/bynet-external-probe.conf with BYNET_HOST set to the approved public
hostname. No tokens or private configuration belong in the file. The units are
not deployed or enabled by this checkpoint.

Before enabling the timer, run the exact probe from that external host and
verify the five statuses and TLS. Test a synthetic unreachable hostname in a
separate manual invocation; never induce a real outage. Then enable the timer,
observe a successful scheduled run, and review journal status. This monitor's
output is independent of home host failure. Journal output is not an owner
notification channel: separately choose and validate alert delivery.

To roll back, disable/stop only the external timer and service and remove their
reviewed files from the external host. No home VPN, router, DNS or TLS changes
are needed.

Six synthetic tests also passed on the target Pi. Candidate systemd unit/timer static verification succeeded on Ubuntu; an unrelated AnyDesk PIDFile warning was not changed. The external host is not yet selected.

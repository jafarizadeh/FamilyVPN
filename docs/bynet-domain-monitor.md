# ByNet domain/HTTPS monitor

This is an operator-installed, read-only health monitor. Development validation uses
only synthetic `monitor.example.test` data and mocked processes/sockets. No DNS,
HTTPS, systemd inspection, hardware inspection, installation, or deployment was
performed during development. Normal deployed execution **does** make DNS and
HTTPS requests. It never repairs, renews, reloads, restarts, or changes network rules.

## Checks and boundaries

- Run bounded `/usr/bin/dig` queries for IPv4 A records through both `1.1.1.1`
  and `8.8.8.8`. Both must return `NOERROR`, `qr` and `ad`, without `cd` or
  truncation, and identical, nonempty A record sets. Ordering/duplicates do not
  matter. Direct A records are required; CNAME chains are rejected. `-r` disables
  per-user dig configuration. This trusts the resolvers' AD assertion over ordinary
  DNS; it is not an independent local DNSSEC cryptographic validator or an
  authenticated transport to those resolvers. Resolver interception remains a
  limitation. Unsigned zones fail the check.
- Connect to one deterministic address from that agreed set, using Python's default
  CA trust, mandatory TLS verification, and the configured hostname for SNI and
  hostname verification. GET exactly `/app/` on port 443; only HTTP 200 passes.
  No redirects, proxies, credentials, query tokens, or response-body reads. This
  avoids a second, potentially inconsistent system DNS lookup. It does not check
  every address, IPv6, application content, or VPN transport connectivity.
- Optional `--local-gateway IPv4:port` replaces only the HTTPS destination with an
  explicit numeric RFC1918 address (`10.0.0.0/8`, `172.16.0.0/12` or
  `192.168.0.0/16`) and decimal integer port 1024–65535. URLs, DNS names, IPv6,
  loopback, other address ranges and paths are rejected. Both resolver checks
  retain the DNSSEC requirements above, independently of local HTTPS. A DNS
  failure or disagreement remains critical but does not skip the local probe.
  There is no public-address fallback, including when local TLS/HTTP fails.
  The local connection verifies the actual served leaf certificate with system
  CA trust and the original public hostname for hostname verification and SNI.
  Its `Host` header is that hostname without a port, and it requests exactly
  `/app/`, accepting only HTTP 200. No certificate files substitute for this probe.
  This supports a Pi whose public-address path is intentionally blocked by router
  hairpin isolation; it tests only the configured local gateway path.
- Report the verified peer certificate's remaining lifetime separately from
  critical health. Warning bands are inclusive at 30, 14, 7 and 1 days, using
  seconds for comparisons; displayed days are rounded down. An expired or
  otherwise untrusted certificate fails TLS health. If TLS verification fails,
  expiry is unknown: the monitor does not retry without verification. HTTP errors
  may also leave expiry unknown. A near-expiry certificate alone leaves `health`
  at `ok` while overall `severity` is `warning`.
- Read `LoadState` and `ActiveState` using fixed, read-only `systemctl show`
  commands for `bynet-api.service`, `bynet-runtime.service`,
  `bynet-ingress.service`, `bynet-public-gateway.service`,
  `bynet-firewall.service`, `bynet-acme-renew.timer` and `bynet-backup.timer`. All must be loaded and
  active. This template assumes the complete ByNet stack, including the public
  gateway, is installed; missing components are critical. Active state does not
  prove that the underlying application, firewall, or timer schedule is correct.
- Read the renewal service's `Result`, `ExecMainStatus`, active/load states and
  `ExecMainStartTimestampMonotonic`. Default success/zero values with no start
  timestamp produce `renewal_never_run` (warning). A running job produces a
  warning, and failed results are critical. `renewal_command_succeeded` means
  only that systemd retained a successful command result. Certbot may have had
  nothing to renew; this is **not proof of an actual renewal or deployment**.
  Systemd history can reset across boots or unit unloading. No freshness claim
  or renewal-history audit is made. Use served certificate expiry independently.

- Check the last completion of the daily SQLite backup through read-only systemd
  service properties. A loaded, inactive oneshot with a successful result, zero
  exit status and a recorded exit in the last 36 hours reports
  `backup_command_succeeded_recently`. The 36-hour window allows 12 hours
  beyond the nominal daily interval. An older success reports
  `backup_completion_stale` (critical). A failed command is critical, even if its
  exit was recent. While a job is activating or deactivating, the check reports
  `backup_running` (warning) until systemd retains the result.
- Exit timestamps and elapsed ages use the current boot's monotonic clock, which
  excludes suspension. A zero exit timestamp reports
  `backup_no_recorded_completion`. It can arise before the first run, following
  reboot or after systemd discards service history. This is a warning through the
  first 36 hours of boot uptime and critical thereafter. Missing units, unreadable
  properties, invalid or future timestamps, and unexpected unit states are
  critical. The backup timer has its own check. Independently stopping the timer
  is critical even when the previous command succeeded.
- The check opens no database, manifest, backup payload or key. Its result
  describes the retained command outcome. A manual service run also updates
  that outcome. Off-device delivery and restore require separate verification.

Each subprocess has a four-second deadline, 16 KiB stdout cap, discarded stderr,
and kill/reap cleanup. Dig also has a two-second, single-attempt limit. TCP connect
and TLS handshake each have a four-second timeout; HTTP has an additional
four-second wall-clock watchdog to bound slow headers. The service has a
90-second overall startup limit. The monitor never opens certificate files or
private keys; it reads the peer's public certificate through verified TLS.

## Output, state and alerts

Each normal invocation emits one JSON line, capped at 4096 characters, with a UTC
timestamp, fixed check codes, `health`, `expiry`, overall severity and numeric
`severity_code`: 0 = ok, 1 = warning, 2 = critical. Exit status matches that code.
The unit treats exit 1 as successful execution so an expiry warning does not mark
the monitor service failed. Critical checks still exit 2. Output excludes the
configured hostname, resolved addresses, response headers/bodies, exception
strings and arbitrary external command output.

Local mode keeps the `https` check key but uses `local_https_ok`,
`local_https_status_failed`, `local_https_failed`, `local_tls_untrusted` or
`local_tls_expired` codes. It also reports
`"wan_https":{"code":"not_tested","severity":"warning"}`. Thus all local
checks can pass with `health: ok`, while overall severity and exit status remain
warning/1. This is **not external acceptance**. The private endpoint is also
excluded from output/state. Default mode retains its existing check codes and
public-address probe behavior. The state schema is unchanged and existing state
remains readable across modes; transitions do not record a change of probe scope.

`--host` and an absolute `--state-dir` are required. Hosts must be ASCII DNS names,
not URLs, IP literals, shell fragments or paths. Use a dedicated existing directory
owned by the monitor user with mode 0700. The monitor locks that directory to
reject overlapping runs. It atomically replaces a mode-0600 `status.json` snapshot
of health, severity and expiry band, using an exclusive temporary file, fsync and
rename within the directory. Existing state must be a regular, single-link,
owner-only file; symlinks are not read. No hostname or address is stored. One
directory is for one host; archive/reset its state if changing the configured host.

JSON transitions show `initial`, `failure`, `recovery` or `unchanged` critical
health, plus previous overall severity and whether the expiry band changed.
The first run is a baseline, not a recovery. Corrupt state produces a critical
`state_read_failed` result and is replaced by a fresh snapshot. A failed atomic
replacement preserves the old snapshot and reports `state_write_failed`.
Unavailable state or contention returns `monitor_state_unavailable` without
probing. A failure to persist cannot itself be remembered for a later recovery;
inspect the journal for such failures. A crash may leave an unused temporary file.
Storage or journal failures and systemd timeouts can prevent a complete record.

The journal is the local alert record. **Journal entries are not delivery to the
owner.** There is no email, push service, webhook, external alert endpoint, remote
configuration, web listener or privileged repair action. Someone must review the
journal or separately arrange an authorized delivery mechanism.

## Offline validation

From the repository root:

```sh
python3 -B -m unittest discover -s tests -p test_bynet_domain_monitor.py -v
```

Tests mock all DNS, HTTPS and systemd probes, including timeout/overflow handling,
untrusted TLS, exact DNS sets, expiry boundaries, service failures, renewal history,
state failure/recovery, atomic replacement failure and output redaction. Tests do
not establish deployed systemd sandbox compatibility or actual network health.

For argument validation only (no probes or state reads/writes; returns warning 1
and `health: unknown`):

```sh
python3 -I -B scripts/bynet_domain_monitor.py --host monitor.example.test \
  --state-dir /var/lib/bynet-domain-monitor --dry-run
```

To validate local-mode arguments offline, add `--local-gateway 192.168.50.10:8443`
to that dry-run command (synthetic endpoint only). Tests cover strict endpoint
validation, local probes during DNS failure, no fallback, numeric socket target,
system trust, SNI, exact path/Host, local result codes and state compatibility.

## Operator installation — separate from development

These are proposed operator actions, not actions taken by the development agent.
Use the operator's reviewed release directory. Before deployment, inspect the
target and back up any pre-existing monitor files, configuration, state and unit
enablement. Confirm the fixed ByNet unit names, direct signed A records, Python 3,
OS CA trust and `/usr/bin/dig` availability. Dependency installation is outside
this task. No other ByNet service needs modification or a restart.

1. Copy `scripts/bynet_domain_monitor.py` to
   `/opt/bynet-domain-monitor/bynet_domain_monitor.py`, root-owned mode 0644, in
   a root-owned mode-0755 directory. Copy the two monitor unit files to
   `/etc/systemd/system/`, root-owned mode 0644.
2. Create root-owned mode-0600 `/etc/bynet-domain-monitor.env` using the operator's
   approved hostname. Synthetic syntax example only:

   ```ini
   BYNET_MONITOR_HOST=monitor.example.test
   ```

   This fixed EnvironmentFile is consumed by systemd, not by the Python script.
   Do not add credentials or tokens. The unit passes the value as one argument;
   the code validates it. Do not copy real values back into this repository.
3. Validate the installed unit files with `systemd-analyze verify` on the target.
   Confirm the target systemd supports every hardening directive. `DynamicUser`
   and `StateDirectory` provide a private persistent directory at
   `/var/lib/bynet-domain-monitor` (systemd may back it under `/var/lib/private`).
   The filesystem is read-only except that state directory; temporary directories
   and known TLS/key storage paths are inaccessible. No capabilities are granted.
   Listen/accept syscalls are denied; outbound sockets remain available for DNS,
   TLS and local read-only systemd communication. Seccomp/cgroup support and
   access to systemd properties must be verified on the target.
4. After authorization, run `systemctl daemon-reload`, then
   `systemctl start bynet-domain-monitor.service`. Review
   `journalctl -u bynet-domain-monitor.service -o cat` and confirm the single
   redacted JSON, correct certificate lifetime and state-file ownership. A
   critical result makes this start command report failure; investigate it.
5. Enable only `bynet-domain-monitor.timer` with
   `systemctl enable --now bynet-domain-monitor.timer`. Inspect its next trigger.
   It runs on quarter-hour boundaries with 30-second accuracy and catches a
   missed trigger after downtime. Systemd does not overlap this oneshot service.
   Verify later state transitions using an operator-approved controlled test.

The service needs outbound DNS access to both fixed resolvers and outbound HTTPS
to the configured domain by default, or to the explicit private endpoint in local
mode. Local mode requires the owner to separately install a reviewed monitor unit
override passing `--local-gateway`; the provided unit is unchanged. The owner must
separately authorize and install any necessary narrow firewall permission from
the monitor source to only the approved gateway IPv4 and TCP port, with an
inspected backup, rollback plan and post-change verification. Preserve hairpin
isolation, management access and existing home services; do not broaden access to
administrative interfaces. Neither the script nor this development change
installs that authorization or changes any firewall/service configuration.

A monitor inside the home LAN checks that vantage point, possibly including
router hairpin/NAT behavior. Hairpin limitations can cause local failures while
external access works. Local success does not prove external reachability. An
independent external-network test remains necessary for public DNS/HTTPS, mobile
access and VPN behavior. No connectivity through every restriction is promised.

## Operator rollback — separate from installation

Disable and stop only `bynet-domain-monitor.timer`, then stop only
`bynet-domain-monitor.service`. Preserve the redacted journal/state for review.
If this was a new installation, remove only the two installed monitor unit files,
its environment file and its dedicated script directory, then run
`systemctl daemon-reload`. Remove monitor state only after explicitly deciding
its transition history is no longer needed. For an update, restore the inspected
monitor backup and its previous enablement instead. Confirm no monitor trigger
remains (or the restored timer works) and that existing ByNet service active states
are unchanged. Do not stop or change VPN, renewal, gateway, firewall or management
services as part of monitor rollback.

Remaining real-world validation belongs to the operator: deployed sandbox and
tool compatibility, state ownership/persistence, resolver AD behavior, certificate
chain/hostname trust and clock correctness, `/app/` status, retained renewal
results, timer execution, journal review, and independent external reachability.
For local mode, additionally verify the owner-installed narrow firewall permission
and actual local gateway TLS/HTTP behavior. Test WAN HTTPS separately from an
external network; local success cannot establish public ingress or mobile/VPN access.

### Debian 13 DynamicUser state directory

The service uses the actual systemd-managed private directory at /var/lib/private/bynet-domain-monitor. The ordinary /var/lib/bynet-domain-monitor path is a systemd-created symlink; the monitor deliberately refuses final-component symlinks. The private directory was verified accessible inside a DynamicUser mount namespace. No general symlink exception is allowed.

### Target-host deployment correction

On the tested Debian 13 host, DynamicUser could not query the system bus, while an unprivileged static account could. The final unit uses a dedicated non-login bynet-monitor system account with no supplementary groups, a separate systemd-managed state directory, and the same capability and filesystem restrictions. Historical DynamicUser installation examples above are not the current deployment instructions. Do not grant the monitor sudo or administrative access.

# Publishing ByNet production certificates

The issuance bundle can operate on its own. Enable this separate integration after the production `bynet` lineage has been issued, the target service has been reviewed and the operator has selected a maintenance window. The helper accepts only the production lineage at `/var/lib/bynet-acme/config/production/live/bynet`. It validates the exact versioned archive link targets, a matching generation number, bounded regular-file contents, OS trust, server-auth purpose, effective dates, hostname and key match before publication.

| Consumer | Allowed account | New dedicated directory | Target unit |
| --- | --- | --- | --- |
| ByNet runtime | `bynet` | `/var/lib/bynet-public-tls` | `bynet-runtime.service` |
| Public gateway, after installation | `bynet-public` | `/var/lib/bynet-gateway-tls` | `bynet-public-gateway.service` |

Both destinations contain real directories named `current` and, following rotation, `standby`. Both files in each directory are regular, single-link, consumer-owned, mode 0400. The containing directories are root-owned, mode 0711. Only this helper should manage the two destinations. Existing ByNet trial material stays at its original paths. Runtime renewal only publishes the files. A controller restart closes worker accounting epochs as uncertain, can reserve the remaining quota of quota-bearing devices, and can fault unused first-use timed devices. The helper therefore never restarts the ByNet runtime. Gateway renewal can briefly interrupt gateway connections when its dedicated unit restarts. The helper does not operate on device state, the firewall or the legacy FamilyVPN service.

## First publication

Run these commands as the operator on the target host. Set `RELEASE` to an inspected, absolute, root-owned release containing this script, its imports and the supplied systemd template. Set `TLS_NAME` to the approved production hostname. Record the existing service states, an active worker's public leaf fingerprint when available and the last working runtime/gateway configurations in root-private storage. Check directory ancestry and existing contents before creating either destination. Use the actual service identity, including its numeric UID. The helper rejects mismatched account, path and unit combinations.

```sh
: "${RELEASE:?Set the reviewed ByNet release path}"
: "${TLS_NAME:?Set the approved production server name}"
test "$(id -u)" -eq 0
HELPER="$RELEASE/scripts/bynet_certificate_deploy.py"
RUNTIME_UID=$(id -u bynet)
runtime_certificate() {
    /usr/bin/python3 -I -B "$HELPER" --destination /var/lib/bynet-public-tls \
        --server-name "$TLS_NAME" --runtime-uid "$RUNTIME_UID" "$@"
}
install -d -o root -g root -m 0711 /var/lib/bynet-public-tls
runtime_certificate --dry-run
runtime_certificate --install
```

Record the reported public leaf SHA-256. Dry-run validates using temporary private files and leaves the destination unchanged. Install publishes the first pair and leaves service control to the migration operator. An identical install is repeatable. A different existing pair requires renewal mode.

Configure the new ByNet runtime and API to use the same reviewed runtime configuration. Set `certificate_file` to `/var/lib/bynet-public-tls/current/fullchain.pem` and `key_file` to `/var/lib/bynet-public-tls/current/privkey.pem`. Set `tls_trust` to `system`, remove `ca_file`, and set `server_name` to the approved hostname. Set `connect_endpoint` to that hostname when selecting DNS as the client endpoint. Keep the inspected numeric home IPv4 in `server` for the outbound /32 deny rule. Application migration, private-CA client transition and firewall/ingress changes are separate from certificate publication. Before a planned first runtime migration, inventory affected device policies and epochs, record the accounting impact, and arrange the change with the operator. Apply the reviewed migration before enabling the renewal hook.

For the optional gateway, provision its dedicated account and confirm the gateway configuration specifies the matching certificate paths first. Publish this separate copy before starting its TLS listener.

```sh
GATEWAY_UID=$(id -u bynet-public)
gateway_certificate() {
    /usr/bin/python3 -I -B "$HELPER" --destination /var/lib/bynet-gateway-tls \
        --server-name "$TLS_NAME" --runtime-uid "$GATEWAY_UID" \
        --service bynet-public-gateway.service "$@"
}
install -d -o root -g root -m 0711 /var/lib/bynet-gateway-tls
gateway_certificate --dry-run
gateway_certificate --install
```

After the migration, check the ByNet runtime, ingress, API and independently operated legacy trial. Connect with system trust and SNI to a known active ByNet listener and compare its leaf fingerprint with the one from install. When the gateway is enabled, repeat on its TLS listener. Perform probes from an already permitted client or operator verification context. The ByNet firewall restricts connections to worker loopback ports by UID. A probe that times out or sees a closed port cannot establish that no active worker needs verification. For example, set `TLS_PROBE` to an inspected address:port, and use Bash pipefail so any authentication or handshake failure fails the check. This check is local when the endpoint is local. An external client test measures a different network path.

```bash
: "${TLS_PROBE:?Set one active TLS listener address and port}"
set -o pipefail
timeout 10 openssl s_client -connect "$TLS_PROBE" -servername "$TLS_NAME" \
    -verify_hostname "$TLS_NAME" -verify_return_error -showcerts </dev/null 2>/dev/null |
    openssl x509 -noout -fingerprint -sha256
```

## Production renewal

Install the single template and root-owned configuration for each enabled consumer. Use root-controlled paths free of whitespace or systemd environment quoting characters in the release path.

```sh
install -o root -g root -m 0644 "$RELEASE/infrastructure/bynet-acme-promote@.service" \
    /etc/systemd/system/bynet-acme-promote@.service
umask 077
printf '%s\n' "BYNET_HELPER=$HELPER" "BYNET_SERVER_NAME=$TLS_NAME" \
    "BYNET_UID=$RUNTIME_UID" 'BYNET_UNIT=bynet-runtime.service' \
    > /etc/bynet-acme-promote-public.env
```

After the gateway is live and validated, also create its own environment file. The `public` instance denotes the runtime public certificate copy. The `gateway` instance denotes the gateway copy.

```sh
printf '%s\n' "BYNET_HELPER=$HELPER" "BYNET_SERVER_NAME=$TLS_NAME" \
    "BYNET_UID=$GATEWAY_UID" 'BYNET_UNIT=bynet-public-gateway.service' \
    > /etc/bynet-acme-promote-gateway.env
```

For the pinned Certbot 5.10.0 installation, add the following drop-in to the reviewed isolated `bynet-acme-renew.service` at `/etc/systemd/system/bynet-acme-renew.service.d/20-publish.conf`. Use the one-consumer version until the gateway is ready. Directory hooks remain disabled. The explicit deploy hook runs on renewal. The post-command also reconciles on a successful no-op renewal, so a failed hook can be retried on the next timer run.

```ini
[Service]
ExecStart=
ExecStart=/opt/bynet-acme/releases/5.10.0/venv/bin/certbot renew --config /var/lib/bynet-acme/config/production/cli.ini --cert-name bynet --non-interactive --no-directory-hooks --deploy-hook "/usr/bin/systemctl start bynet-acme-promote@public.service"
ExecStartPost=/usr/bin/systemctl start bynet-acme-promote@public.service
```

For both consumers, replace that drop-in with the following. The hook and post-command each request both independent systemd jobs together. A failed runtime promotion can therefore be reported while the gateway still receives its renewal. Each instance has its own lock, certificate files and restart marker.

```ini
[Service]
ExecStart=
ExecStart=/opt/bynet-acme/releases/5.10.0/venv/bin/certbot renew --config /var/lib/bynet-acme/config/production/cli.ini --cert-name bynet --non-interactive --no-directory-hooks --deploy-hook "/usr/bin/systemctl start bynet-acme-promote@public.service bynet-acme-promote@gateway.service"
ExecStartPost=/usr/bin/systemctl start bynet-acme-promote@public.service bynet-acme-promote@gateway.service
```

Verify the unit files, reload systemd, then run each enabled instance by itself against the current production lineage. A validated, unchanged pair produces `unchanged` and no restart. Enable the isolated renewal timer after this check. Inspect the timer's next trigger. Run Certbot staging or dry-run rehearsal separately without deploy hooks. Monitor renewal **and** promotion unit failures and the externally served expiration date.

```sh
systemd-analyze verify /etc/systemd/system/bynet-acme-promote@.service
systemctl daemon-reload
systemctl start bynet-acme-promote@public.service
# Run only for a configured, active gateway:
# systemctl start bynet-acme-promote@gateway.service
systemctl enable --now bynet-acme-renew.timer
systemctl list-timers bynet-acme-renew.timer
```

On rotation both instances retain the preceding publication in standby, record the intended fullchain digest in the root-owned `activation-pending` marker, and atomically publish a verified pair. A reader opening the two files separately across an exchange can observe different generations. Verify actual consumer behavior after publication.

**Runtime.** A changed production certificate produces `runtime-verification-pending` and exit 3. This intentionally leaves the promotion unit failed for monitoring. Existing workers continue running. New workers can open the new files. The helper makes no inference about hot reload, active-worker inventory, or the certificate served by any existing worker. Subsequent unattended runs preserve the pending marker and standby. A newer issuance cannot displace standby until the pending publication is resolved.

Inspect ByNet's active-worker inventory and enforcement state using the authorized operational interface. From a permitted network/identity, verify the expected leaf, hostname and trust for every relevant active worker and correlate the probes to the recorded devices/slots. If there are no active workers, keep activation unconfirmed until a representative worker can be observed. A single gateway handshake only establishes the gateway's certificate. If an intermediate chain changed while the leaf stayed the same, also compare the served intermediates with the approved chain. After collecting the complete evidence, pass the independently **observed** leaf fingerprint, 64 lowercase hex characters with separators removed, to the runtime helper. It checks the observed value against the installed and intended material, then clears the marker. It trusts the operator's attestation and performs no network probes itself.

```sh
: "${OBSERVED_LEAF_SHA256:?Set the verified served leaf digest}"
runtime_certificate --confirm-served "$OBSERVED_LEAF_SHA256"
systemctl start bynet-acme-promote@public.service
```

If any active worker keeps serving the previous certificate, leave the promotion pending. Plan an operator-specific maintenance window before expiry, with device-policy/accounting impact reviewed. No unconditional runtime restart is part of renewal or recovery.

**Gateway.** On a changed pair the helper first checks that the gateway is active. It uses `try-restart` on exactly `bynet-public-gateway.service` and checks systemd's active state. A failed operation retains the marker so an identical lineage retries the restart. Check the actual served certificate separately. After a later issuance conflicts with a pending publication, recover the saved generation or investigate the existing pending deployment before accepting new material.

A machine crash can leave a root-owned `.prepare-*` scratch directory. Inspect it offline under the destination before removing it during maintenance.

## Recovery

For a failed first migration, restore the reviewed previous configuration and original certificate paths. For the runtime, review active worker and policy effects before deciding whether a controlled maintenance restart is acceptable. Preserve the running database and accumulated counters.

For a later certificate rotation, pause the isolated renewal timer and wait until any renewal and promotion jobs finish. Inspect the saved previous certificate fingerprint (use `openssl x509 -in /var/lib/bynet-public-tls/standby/fullchain.pem -noout -fingerprint -sha256` for the runtime). Match it against the pre-change record. Supply that fingerprint as 64 lowercase hex characters with separators removed. The helper revalidates the standby files against the OS trust store and configured hostname, then publishes fresh copies directly to current. Standby retains the recovery source until the next rotation.

```sh
: "${EXPECTED_PREVIOUS_SHA256:?Set the verified previous public leaf digest}"
runtime_certificate --rollback "$EXPECTED_PREVIOUS_SHA256"
```

Runtime rollback restores files and leaves activation pending with exit 3. Reconcile what existing workers actually serve and use the same explicit confirmation before deciding on maintenance. If only the gateway failed, run `gateway_certificate --rollback "$EXPECTED_PREVIOUS_SHA256"` and restart only `bynet-public-gateway.service`. Check the expected certificate over TLS, service health, client connectivity and the independent legacy trial. Rollback restores the consumer copy only. Resolve the production lineage or deployment problem before re-enabling automatic promotion; otherwise reconciliation will select the newer lineage again. If the previous certificate is expired, restore a different reviewed configuration with valid material.

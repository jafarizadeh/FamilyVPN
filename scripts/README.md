# Scripts

`validate_evidence.py` validates sanitized Phase 01 status-only JSON offline. Schema v2 separates iOS/Android observations, candidate readiness and final all-three acceptance; v1 requires an intentional migration. See [Phase 01](../docs/phase-01.md) for usage, exit codes, migration and the operator checklist. It makes no configuration changes or network requests.

`xray_loopback_lab.py` is an optional temporary smoke test on the dedicated Pi, with the installed Xray binary. It uses generated ephemeral credentials and loopback-only listeners to test authentication, one blocked local IPv4 canary, and an HTTPS request to example.com. It does not edit the installed server config or start the permanent service. It is not a production encrypted-tunnel or isolation certification. Run only on the authorized dedicated Pi; requires Python 3, Xray, curl, and outbound internet access.

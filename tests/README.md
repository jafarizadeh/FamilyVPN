# Offline tests

From the repository root, run `python3 -m unittest discover -s tests -v`. Tests use synthetic status-only evidence and temporary local files; they do not contact devices or networks. See [Phase 01](../docs/phase-01.md) for evidence semantics and validator exit codes.

Coverage includes candidate versus all-three gates, independent iOS/Android observations, mixed outcomes, v1 rejection, exact schemas, malformed/duplicate JSON, encoding and size limits, deep nesting, and sanitized errors/output. Test PASS results are synthetic and establish no operational readiness.

`test_private_stage.py` covers RFC1918 subnet/host/interface validation and sanitized input errors, refusal of dangling stage paths, cleanup marker refusal, loopback/TLS client rendering, and verifier failure handling and temporary-process cleanup with mocks. Phase 04 tests guard against unmocked subprocess, socket, account-lookup, ownership and umask operations; they use only synthetic profiles and temporary files inside this repository. They never read an installed stage profile or run a deployment.

Also run `python3 -O -m unittest discover -s tests -v` to verify that safety checks remain active under optimized Python. These tests do not validate Xray configuration semantics, actual nftables/systemd behavior, complete rollback, WAN freshness, phone DNS/IPv6 isolation, trust distribution or revocation. See the [Phase 04 review](../docs/phase-04-private-stage.md) for those remaining gates.

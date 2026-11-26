# Offline tests

From the repository root, run `python3 -m unittest discover -s tests -v`. Tests use synthetic status-only evidence and temporary local files; they do not contact devices or networks. See [Phase 01](../docs/phase-01.md) for evidence semantics and validator exit codes.

Coverage includes candidate versus all-three gates, independent iOS/Android observations, mixed outcomes, v1 rejection, exact schemas, malformed/duplicate JSON, encoding and size limits, deep nesting, and sanitized errors/output. Test PASS results are synthetic and establish no operational readiness.

# Offline tests

From the repository root, run `python3 -m unittest discover -s tests -v`. Tests use synthetic status-only evidence and temporary local files; they do not contact devices or networks. See [Phase 01](../docs/phase-01.md) for evidence semantics and validator exit codes.

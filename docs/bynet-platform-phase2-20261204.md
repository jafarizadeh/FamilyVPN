# ByNet platform phase 2 — administrator account dashboard

Owner requested the complete account directory and graphical account details
on row selection. Implemented in the development worktree without modifying
production services, profiles or the home network.

## Completed

- Complete directory with search/status filter and row-level detail entry.
- Graphical overview of measured total, upload, download, available quota,
  held allowance, policy, activity and calendar validity.
- Private per-account history chart and bounded interval table. Missing data
  and stale observations are explicit; no invented zero or phone session state.
- Explicit one-time subscription QR reveal and PNG save using the existing
  local ZXing library; no remote QR service.
- Existing enrollment, renewal, disable, enable, revoke, rotation, profile JSON
  download and bandwidth controls preserved.
- Synthetic actual-browser workflows passed at desktop and narrow viewport
  sizes, including successful QR encode/decode and late-response isolation.

The admin backend and its new history option from phase 1 require a reviewed
release installation before the new interface can show operational history.
The next increment is the user portal, then controlled installation and real
Android/iOS enrollment/import/traffic/expiry/revocation acceptance. A standard
sing-box profile does not report local tunnel on/off telemetry. Independent
monitoring and encrypted off-Pi backup remain separate infrastructure gates.

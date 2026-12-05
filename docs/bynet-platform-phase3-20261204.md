# ByNet platform phase 3 — user portal and account transfer

Development only. Owner requests monitoring and sharing one subscription
among trusted devices with a common allowance. Keep sing-box as temporary
native connection client; reuse a maintained engine in the final ByNet app
rather than rewriting transport or embedding it in the web portal.

Implemented: directional usage and calendar validity graphics, service and
observed traffic status, server timestamp and bounded visible-page polling;
link/token, QR, native JSON and portable ByNet subscription file import;
explicit private sharing of the same existing subscription by link, QR/PNG,
portable file and optional OS share. Administrator issuance exports the
portable file too. No new identity, backend schema, policy or production
service change. Real simultaneous multi-device accounting and cross-platform
compatibility remain acceptance gates. A future parent subscription/child
identity model is recommended for independent device revocation under one
quota. No promise of exact phone connected state from stock sing-box.

See bynet-user-web.md for operational boundaries and remaining native work.

Validation: full offline suite 793 tests, 784 passed, 9 skipped, zero
failures and zero ResourceWarning. Final profile label and SVG visibility
adjustment passed the focused portal suite again. Updated local preview assets
confirmed at loopback port 8787; no production profile was created.

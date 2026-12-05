# Run ByNet on this computer

From the development checkout, run the launcher in a terminal.

```sh
python3 scripts/bynet_local.py
```

Leave this terminal open while using the web app. By default the launcher binds IPv4 loopback on port 8787. After it verifies both pages, their assets, and the protected API routes, it prints the administrator dashboard at `http://127.0.0.1:8787/` and the device portal at `http://127.0.0.1:8787/app/`. A domain and an internet connection are unnecessary for local use.

## First sign-in

Start the local web launcher once to initialize its private state. In a separate
interactive terminal in the development checkout, set a personal administrator
password (12–128 characters, entered twice without echo):

```sh
python3 scripts/bynet_admin.py --state .local/bynet-web password
```

The password is salted and hashed using scrypt, not saved in plaintext. Do not
pass it on the command line, paste it into chat, or commit private state.
The browser signs in with that password and receives a random, one-hour,
server-side session credential held only in page memory. Explicit sign-out
revokes the session when the request reaches the server; a refresh or page
close clears the local copy. Server restart and password change invalidate
all browser sessions. Five sign-in attempts per minute are allowed per private
listener; only one costly password verification can run at once. The existing
admin.token file remains private for technical API use and recovery; it is no
longer required for browser sign-in. Device credentials are unchanged.

Stop the web service with Ctrl+C in the launcher terminal. Start it again with
the same command to reuse the private state. Repeat the password command to
change a password. No default administrator password is provided.

## Status and alternate port

In another terminal, check the web interface without opening its private state.

```sh
python3 scripts/bynet_local.py status
```

If port 8787 is occupied, the launcher exits before initializing state. Choose a free loopback port and use it for subsequent checks.

```sh
python3 scripts/bynet_local.py start --port 8790
python3 scripts/bynet_local.py status --port 8790
```

To select a separate development state directory, pass `--state PATH` on startup. A new directory receives its own independent administrator key and registrations.

## What readiness covers

A successful startup verifies the dashboard, device portal, local scripts and styles, manifest, icons, service worker, and authentication required by both status APIs. If a route or asset is missing, the launcher identifies it and exits. The status command returns a nonzero exit code when its checks fail.

The launcher starts the web interface and administration API only. The dashboard reports enforcement per device. Profile downloads depend on a separately configured, available transport runtime. With no public HTTPS base, issued subscription and status URLs are empty. Loopback addresses refer to the current computer, so opening the same address on a phone does not reach this desktop.

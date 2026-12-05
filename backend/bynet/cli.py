"""Private local administration. Issued credentials go only to new private files."""
import argparse
import json
from pathlib import Path
import signal
import sys
import threading

from . import private, profile
from .errors import Error
from .http import Server
from .runtime import Controller
from .state import Store, validate_create, validate_policy


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default includes user input and filesystem paths.
        self.exit(2, "Invalid command arguments. Use --help.\n")


def parser():
    result = Parser(description=__doc__)
    result.add_argument("--state", required=True, type=Path, help="Explicit owner-only state directory (0700).")
    result.add_argument("--dry-run", action="store_true", help="Validate inputs; do not write state, bind listeners or launch workers.")
    subs = result.add_subparsers(dest="command", required=True, parser_class=Parser)
    subs.add_parser("init", help="Create SQLite state and admin.token (0600); never print the secret.")
    create = subs.add_parser("create", help="Register one device and save its one-time token envelope privately.")
    create.add_argument("--input", type=Path, required=True, help="Private JSON create request.")
    create.add_argument("--output", type=Path, required=True, help="New private JSON token envelope; never stdout.")
    create.add_argument("--config", type=Path, help="Optional private runtime settings for HTTPS subscription URLs.")
    subs.add_parser("list", help="Print statuses only, without credentials or connection settings.")
    subs.add_parser("password", help="Set/change the administrator password in an interactive private terminal.")
    device = subs.add_parser("device", help="Update policy or rotate a token; revocation is terminal.")
    device.add_argument("action", choices=("disable", "enable", "revoke", "renew", "rotate-token"))
    device.add_argument("--id", required=True)
    device.add_argument("--input", type=Path, help="Private renew request; no input for other actions.")
    device.add_argument("--output", type=Path, help="Required new private envelope destination for rotate-token.")
    device.add_argument("--config", type=Path)
    serve = subs.add_parser("serve", help="Serve authenticated API and installed static UI on IPv4 loopback.")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--config", type=Path, help="Private Xray/TLS settings. Missing settings keep enforcement unavailable.")
    serve.add_argument("--bandwidth-socket", help="Optional local relay control socket; requires relay UID.")
    serve.add_argument("--bandwidth-relay-uid", type=int, help="Expected Linux relay peer UID.")
    serve.add_argument("--history-db", type=Path, help="Optional private read-only history.sqlite3 path.")
    serve.add_argument("--runtime", action="store_true", help="Explicitly opt in to isolated local Xray workers.")
    public = subs.add_parser("serve-public", help="Serve customer-only routes on loopback behind the reviewed HTTPS gateway.")
    public.add_argument("--port", type=int, default=8789)
    public.add_argument("--config", type=Path, help="Private settings shared with the separate runtime controller.")
    runtime = subs.add_parser("runtime", help="Run only the isolated local worker controller; no production changes.")
    runtime.add_argument("--config", type=Path, required=True)
    for command in (serve, runtime):
        command.add_argument("--admission-socket", help="Opt in only after operator enforcement of the ingress-only worker path.")
        command.add_argument("--admission-ingress-uid", type=int, help="Expected separate Linux ingress UID.")
        command.add_argument("--admission-gid", type=int, help="Group of the root-provisioned 0750 socket directory.")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    store = controller = server = thread = None
    try:
        settings = profile.Settings.load(args.config) if getattr(args, "config", None) else None
        data = private.decode(private.read(args.input)) if getattr(args, "input", None) else {}
        if args.command == "create":
            validate_create(data)
        if args.command == "device":
            from .errors import require
            import re
            require(re.fullmatch(r"[a-f0-9]{32}", args.id) is not None)
            require((args.action == "renew") == bool(args.input))
            require(args.action != "rotate-token" or args.output is not None)
            if args.action == "renew":
                require(set(data) <= {"quota_bytes", "validity_seconds", "expires_at", "reset_usage"})
                validate_policy(data)
        if args.command in ("serve", "serve-public"):
            from .errors import require
            require(1024 <= args.port <= 65535 and (not getattr(args, "runtime", False) or settings is not None))
        bandwidth = None
        history_reader = None
        admission = {}
        if args.command in ("serve", "runtime"):
            from .admission import configuration
            from .errors import require
            options = (args.admission_socket, args.admission_ingress_uid, args.admission_gid)
            require(all(v is None for v in options) or all(v is not None for v in options))
            if args.admission_socket is not None:
                require(args.command == "runtime" or args.runtime)
                configuration(*options)
                admission = dict(admission_socket=options[0], admission_ingress_uid=options[1], admission_gid=options[2])
        if args.command == "serve":
            from .bandwidth import Client
            from .errors import require
            require((args.bandwidth_socket is None) == (args.bandwidth_relay_uid is None))
            if args.bandwidth_socket is not None:
                bandwidth = Client(args.bandwidth_socket, args.bandwidth_relay_uid)
        if args.command == "serve" and args.history_db is not None:
            from .activity import Reader
            history_reader = Reader(args.history_db, state_root=args.state)
        if args.dry_run:
            print(json.dumps({"dry_run": True, "action": args.command, "runtime_started": False}, sort_keys=True))
            return 0
        if args.command == "init":
            store = Store.initialize(args.state)
            print("Private state initialized; administrator secret saved privately.")
            return 0
        store = Store(args.state)
        if args.command in ("create", "device"):
            # Validate output availability before issuing/rotating a credential.
            output = getattr(args, "output", None)
            if output:
                from .errors import require
                private.directory(output.absolute().parent)
                require(not output.exists() and not output.is_symlink(), "private_state", "Use a new private destination.")
            # A failed exclusive output write rolls back credential issuance.
            with store.transaction():
                if args.command == "create":
                    status, token = store.create(data)
                else:
                    status, token = store.mutate(args.id, args.action, data)
                if token:
                    private.write_new(output, json.dumps(profile.envelope(status, token, settings)) + "\n")
            if token:
                print("One-time credential envelope saved privately.")
            else:
                print(json.dumps(status))
        elif args.command == "password":
            from .admin_auth import prompt_password
            prompt_password(store)
            print("Administrator password saved. Existing browser sessions are invalidated.")
        elif args.command == "list":
            print(json.dumps({"devices": store.listing()}))
        else:
            if threading.current_thread() is threading.main_thread():
                def terminate(*_):
                    raise KeyboardInterrupt
                signal.signal(signal.SIGTERM, terminate)
            if args.command == "runtime":
                controller = Controller(store, settings, **admission)
                controller.run()
            else:
                server_options = dict(public_only=args.command == "serve-public", bandwidth=bandwidth)
                if history_reader is not None:
                    server_options["history_reader"] = history_reader
                server = Server(("127.0.0.1", args.port), store, settings, **server_options)
                if getattr(args, "runtime", False):
                    controller = Controller(store, settings, **admission)
                    def run():
                        try:
                            controller.run()
                        except Exception:
                            print("Runtime unavailable; new admission remains closed.", file=sys.stderr)
                    thread = threading.Thread(target=run, daemon=True)
                    thread.start()
                print("ByNet customer-only API started; runtime admission is independently reported."
                      if args.command == "serve-public" else
                      "ByNet local API started; runtime admission is independently reported.", flush=True)
                server.serve_forever(poll_interval=.2)
        return 0
    except KeyboardInterrupt:
        return 0
    except Error as exc:
        print(json.dumps({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
        return 2
    except Exception:
        print('{"error":{"code":"unavailable","message":"Operation unavailable; no sensitive details logged."}}', file=sys.stderr)
        return 2
    finally:
        if server:
            server.server_close()
        if controller:
            controller.stop_event.set()
            if thread:
                thread.join(timeout=20)
            else:
                controller.close()
        if store and (thread is None or not thread.is_alive()):
            store.close()

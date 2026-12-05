#!/usr/bin/env python3
"""Check or start the independent ByNet TCP ingress."""
import argparse
import asyncio
import os
from pathlib import Path
import signal
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.bynet.errors import Error
from backend.bynet.ingress import Relay, Settings


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid ingress arguments. Use --help.\n")


async def serve(settings):
    loop = asyncio.get_running_loop()
    stopping = asyncio.Event()
    relay = Relay(settings)
    previous_handler = loop.get_exception_handler()
    # The default asyncio diagnostic can include a transport or peer repr.
    loop.set_exception_handler(lambda _loop, _context: print("Ingress runtime error.", file=sys.stderr))
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)
    try:
        await relay.start()
        print("ByNet ingress ready.", flush=True)
        await stopping.wait()
    finally:
        await relay.close()
        loop.set_exception_handler(previous_handler)
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Service-owned relay JSON, mode 0600.")
    parser.add_argument("command", nargs="?", choices=("start", "check"), default="start",
                        help="Check reads the configuration without binding any port.")
    args = parser.parse_args(argv)
    try:
        settings = Settings.load(args.config)
        if settings.expected_upstream_uid == os.geteuid():
            print("Ingress and worker must use distinct service accounts.", file=sys.stderr)
            return 2
        if args.command == "check":
            print("ByNet ingress configuration valid.")
            return 0
        if os.geteuid() == 0:
            print("Run ingress under its unprivileged service account.", file=sys.stderr)
            return 2
        asyncio.run(serve(settings))
        return 0
    except Error as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, RuntimeError):
        print("ByNet ingress unavailable. Check the configuration and port allocation.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

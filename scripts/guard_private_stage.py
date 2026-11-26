#!/usr/bin/env python3
"""Private-stage startup check and periodic stop-only safety guard.

The guard never repairs or removes firewall rules and never starts the stage.
A periodic check is not continuous isolation and cannot justify public access.
"""
import argparse
import os
import sys

if __package__:
    from . import check_private_stage as policy
    from . import private_stage as stage
else:
    import check_private_stage as policy
    import private_stage as stage


def preflight(addr, lan):
    """Run inside ExecStartPre, after the firewall unit is active."""
    try:
        policy.audit(addr, lan, require_stage_active=False)
    except Exception:
        print("STARTUP_POLICY_CHECK: FAIL", file=sys.stderr)
        return 1
    print("STARTUP_POLICY_CHECK: PASS")
    return 0


def monitor(addr, lan):
    """One bounded check. On uncertainty, attempt a confirmed stage-only stop."""
    try:
        current = stage.service_state(stage.SERVICE)
        if current["ActiveState"] in ("inactive", "failed"):
            stage.confirm_stopped(stage.SERVICE, current)
            print("PRIVATE_STAGE_GUARD: SKIPPED (stage stopped)")
            return 0
        if current["ActiveState"] in ("activating", "deactivating"):
            # Startup has its own preflight. Do not fight a normal stop.
            print("PRIVATE_STAGE_GUARD: SKIPPED (transition in progress)")
            return 0
        if current["LoadState"] != "loaded" or current["ActiveState"] != "active":
            raise RuntimeError("unexpected unit state")
        policy.audit(addr, lan)
    except Exception:
        print("PRIVATE_STAGE_GUARD: POLICY_CHECK_FAILED", file=sys.stderr, flush=True)
        try:
            stage.stop_confirmed(stage.SERVICE)
        except Exception:
            print("PRIVATE_STAGE_GUARD: STOP_NOT_CONFIRMED", file=sys.stderr)
            return 2
        print("PRIVATE_STAGE_GUARD: STAGE_STOPPED", file=sys.stderr)
        return 1
    print("PRIVATE_STAGE_GUARD: PASS")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("preflight", "monitor"))
    ap.add_argument("--listen", required=True)
    ap.add_argument("--lan", required=True)
    try:
        args = ap.parse_args(argv)
        if os.geteuid() != 0:
            raise RuntimeError("root required")
        addr, lan = stage.validate_network(args.listen, args.lan, "eth0")
    except Exception:
        print("PRIVATE_STAGE_GUARD: INVALID_INPUT", file=sys.stderr)
        return 2
    return preflight(addr, lan) if args.mode == "preflight" else monitor(addr, lan)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Build a self-contained ByNet sing-box profile from an existing connection.

No server registration, router changes, admission or VPN start is performed.
Connection settings and generated profiles contain credentials: keep them
outside tracked source files. Use --interactive for a guided first run.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings

if __package__:
    from . import external_client_profile as renderer
else:
    import external_client_profile as renderer


class ProfileError(Exception):
    """A controlled message containing no operational parameter values."""


def need(condition, message):
    if not condition:
        raise ProfileError(message)


def private_read(path, *, label, secret=True, limit=65536):
    """Read one bounded regular file; never follow a final-component symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            need(stat.S_ISREG(info.st_mode), label + " must be a regular file.")
            if secret:
                need(info.st_uid == os.geteuid()
                     and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
                     and info.st_nlink == 1,
                     label + " must belong to this user and have mode 0600 or 0400.")
            else:
                need(info.st_uid in (0, os.geteuid())
                     and not stat.S_IMODE(info.st_mode) & 0o022,
                     label + " must be owned by this user/root and not writable by others.")
            data = handle.read(limit + 1)
        need(len(data) <= limit, label + " is too large.")
        return data.decode("utf-8")
    except (OSError, UnicodeError):
        raise ProfileError("Cannot safely read " + label + ".") from None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "Connection settings contain a duplicate field.")
        result[key] = value
    return result


def no_constant(value):
    raise ProfileError("Connection settings contain an invalid JSON number.")


def validate_settings(value, base):
    need(isinstance(value, dict), "Connection settings must be a JSON object.")
    common = {"security", "server", "server_port", "server_name"}
    need(common <= value.keys(), "Missing security, server, server_port or server_name.")
    security = value["security"]
    need(security in ("tls", "reality"), "Security must be tls or reality.")
    branch = {"ca_file"} if security == "tls" else {"public_key", "short_id"}
    need(branch <= value.keys(), "Missing fields for the selected security type.")
    need(value.keys() <= common | branch | {"uuid", "uuid_file"},
         "Unknown or mixed-security connection field; private keys are not accepted.")
    need(not ("uuid" in value and "uuid_file" in value),
         "Use uuid or uuid_file in the settings, not both.")
    result = dict(value)
    for name in ("ca_file", "uuid_file"):
        if name in result:
            need(isinstance(result[name], str) and result[name].strip(),
                 name + " must be a file path.")
            path = Path(result[name]).expanduser()
            result[name] = str(path if path.is_absolute() else base / path)
    return result


def load_server_config(path):
    path = Path(path).expanduser().absolute()
    raw = private_read(path, label="connection settings")
    try:
        value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=no_constant)
    except (ValueError, TypeError):
        raise ProfileError("Connection settings are not valid JSON.") from None
    return validate_settings(value, path.parent)


_VERSION = re.compile(
    r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\Z"
)


def core_version(value):
    need(isinstance(value, str), "A target sing-box Core version is required.")
    value = value.strip()
    match = _VERSION.fullmatch(value)
    need(match is not None, "Use a Core version such as 1.12.0.")
    numeric = tuple(int(match.group(n)) for n in (1, 2, 3))
    need(numeric >= (1, 12, 0), "This profile schema requires sing-box Core 1.12.0 or newer.")
    need(not (numeric == (1, 12, 0) and match.group(4)),
         "Use the stable 1.12.0 release or a newer Core.")
    # Build metadata does not change a release's schema; prerelease names do.
    return value.removeprefix("v").split("+", 1)[0]


def run_checked(command, *, label, timeout=30):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise ProfileError(label + " could not complete; no profile was published.") from None
    need(result.returncode == 0, label + " failed; no profile was published.")
    return result.stdout


def validate_ca(ca_pem, work):
    executable = shutil.which("openssl")
    need(executable is not None, "OpenSSL is required to validate the TLS CA.")
    path = work / "trust-anchor.pem"
    path.write_text(ca_pem, encoding="utf-8")
    path.chmod(0o600)
    run_checked([executable, "x509", "-in", str(path), "-checkend", "0", "-noout"],
                label="TLS CA expiry check", timeout=15)
    run_checked([executable, "verify", "-check_ss_sig", "-CAfile", str(path), str(path)],
                label="TLS CA validity check", timeout=15)


def check_core(candidate, *, target, policy, executable=None):
    if policy == "skip":
        return {"status": "NOT_RUN", "reason": "explicit skip", "target": target}
    binary = shutil.which(executable) if executable else shutil.which("sing-box")
    if binary is None:
        if policy == "required" or executable:
            raise ProfileError(
                "sing-box was not found. Supply --sing-box or explicitly choose --check auto/skip.")
        return {"status": "NOT_RUN", "reason": "sing-box unavailable", "target": target}
    version_output = run_checked([binary, "version"], label="sing-box version check")
    match = re.search(r"(?m)^sing-box version ([^\s]+)\s*$", version_output)
    need(match is not None, "Cannot identify the installed sing-box Core version.")
    local = core_version(match.group(1))
    same = local == target
    need(policy != "required" or same,
         "Checker and target Core versions differ. Use a matching binary with --sing-box, "
         "or explicitly choose --check auto for a local-version check.")
    run_checked([binary, "check", "-c", str(candidate)], label="sing-box configuration check")
    return {"status": "PASS", "local": local, "target": target, "version_match": same}


def prepare_destination(value):
    path = Path(value).expanduser().absolute()
    need(not path.exists() and not path.is_symlink(),
         "A destination already exists; choose a new output/settings filename.")
    parent = path.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
             and info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o022,
             "Destination folder must belong to this user and not be writable by others.")
    except OSError:
        raise ProfileError("Cannot prepare the destination folder.") from None
    return path


def publish_new_files(outputs):
    """Stage private files, then use exclusive hard links; never replace a file."""
    staged = []
    published = []
    try:
        for destination, content in outputs:
            fd, temporary = tempfile.mkstemp(prefix=".bynet-", dir=destination.parent)
            temporary = Path(temporary)
            staged.append(temporary)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            temporary.chmod(0o600)
            os.link(temporary, destination, follow_symlinks=False)
            published.append((destination, temporary.stat()))
        for parent in {path.parent for path, _ in outputs}:
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except BaseException:
        # Roll back only links that still refer to the exact file we created.
        for destination, original in reversed(published):
            try:
                now = destination.lstat()
                if (now.st_dev, now.st_ino) == (original.st_dev, original.st_ino):
                    destination.unlink()
            except OSError:
                pass
        raise
    finally:
        for path in staged:
            try:
                path.unlink()
            except OSError:
                pass


def menu(prompt, choices):
    while True:
        answer = input(prompt).strip().lower()
        if answer in choices:
            return choices[answer]
        print("Please select one of the listed choices.")


def secret_prompt(prompt):
    # getpass must not silently fall back to visible terminal input.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt).strip()
        except getpass.GetPassWarning:
            raise ProfileError(
                "Hidden input is unavailable. Use private connection settings or --uuid-file.") from None


def guided_settings():
    print("Use the connection parameters already configured for this user on the server.")
    security = menu("Security [1 TLS / 2 REALITY + Vision]: ",
                    {"1": "tls", "tls": "tls", "2": "reality", "reality": "reality"})
    values = {
        "security": security,
        "server": input("Home server public IPv4: ").strip(),
        "server_name": input("TLS/REALITY server_name (SNI): ").strip(),
    }
    try:
        values["server_port"] = int(input("External server port: ").strip())
    except ValueError:
        raise ProfileError("The external server port must be an integer.") from None
    if security == "tls":
        values["ca_file"] = input("Trusted public CA certificate file: ").strip()
    else:
        values["public_key"] = secret_prompt("REALITY public key: ")
        values["short_id"] = secret_prompt("REALITY short ID: ")
    return validate_settings(values, Path.cwd())


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--server-config", type=Path,
                        help="Private JSON connection settings; this is not an Xray server config.")
    result.add_argument("--platform", "--os", dest="platform", choices=("android", "ios", "lab"))
    result.add_argument("--core-version", help="Target phone's sing-box Core version, e.g. 1.12.0.")
    result.add_argument("--uuid-file", type=Path,
                        help="Private file containing an existing server-authorized UUID.")
    result.add_argument("--output", type=Path, help="New self-contained JSON profile, created mode 0600.")
    result.add_argument("--interactive", "-i", action="store_true", help="Prompt for missing inputs.")
    result.add_argument("--save-config", type=Path,
                        help="Also save these connection settings privately for reuse (includes UUID).")
    result.add_argument("--sing-box", help="Installed sing-box executable; nothing is downloaded.")
    result.add_argument("--check", choices=("required", "auto", "skip"), default="required",
                        help="required (default): exact target Core check; auto: check local Core if present.")
    return result


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    args = parser().parse_args(argv)
    interactive = args.interactive or (not argv and sys.stdin.isatty())
    old_umask = os.umask(0o077)
    try:
        need(not interactive or sys.stdin.isatty(),
             "Interactive mode needs a terminal. For automation, use flags and private input files.")
        if interactive and not args.server_config:
            entered = input("Saved connection settings JSON (Enter for guided setup): ").strip()
            if entered:
                args.server_config = Path(entered)
        if args.server_config:
            settings = load_server_config(args.server_config)
        else:
            need(interactive, "--server-config is required for non-interactive use.")
            settings = guided_settings()
        if not args.platform and interactive:
            args.platform = menu("Target [1 Android / 2 iOS / 3 local lab]: ",
                                 {"1": "android", "android": "android", "2": "ios",
                                  "ios": "ios", "3": "lab", "lab": "lab"})
        need(args.platform is not None, "--platform (or --os) is required.")
        if not args.core_version and interactive:
            args.core_version = input("Target sing-box Core version (example 1.12.0): ").strip()
        target = core_version(args.core_version)
        credential_path = args.uuid_file or settings.get("uuid_file")
        if credential_path:
            identifier = private_read(Path(credential_path).expanduser(),
                                      label="UUID file", limit=256).strip()
        elif "uuid" in settings:
            identifier = settings["uuid"]
        else:
            need(interactive, "Supply --uuid-file, uuid or uuid_file in the private settings.")
            identifier = secret_prompt("Existing server-authorized UUID: ")
        if not args.output and interactive:
            default = Path.home() / ".local/share/bynet/profiles" / (
                "bynet-" + args.platform + "-" + settings["security"] + ".json")
            entered = input("Output profile path [" + str(default) + "]: ").strip()
            args.output = Path(entered) if entered else default
        need(args.output is not None, "--output is required for non-interactive use.")
        if interactive and not args.save_config:
            entered = input("Save reusable connection settings to a NEW private JSON (Enter to skip): ").strip()
            if entered:
                args.save_config = Path(entered)

        # No render-specific CLI edits: use exactly the shared canonical renderer.
        if settings["security"] == "tls":
            ca = private_read(settings["ca_file"], label="public CA certificate",
                              secret=False, limit=16384)
            profile = renderer.render_tls(settings["server"], settings["server_port"],
                                          identifier, ca, server_name=settings["server_name"],
                                          mode=args.platform)
        else:
            profile = renderer.render_reality(settings["server"], settings["server_port"],
                                              identifier, server_name=settings["server_name"],
                                              public_key=settings["public_key"],
                                              short_id=settings["short_id"], mode=args.platform)
        output = prepare_destination(args.output)
        config_output = prepare_destination(args.save_config) if args.save_config else None
        need(config_output is None or config_output != output,
             "Profile and saved settings need different filenames.")
        with tempfile.TemporaryDirectory(prefix="bynet-profile-") as directory:
            work = Path(directory)
            if settings["security"] == "tls":
                validate_ca(profile["outbounds"][0]["tls"]["certificate"], work)
            content = json.dumps(profile, indent=2, ensure_ascii=False) + "\n"
            candidate = work / "candidate.json"
            candidate.write_text(content, encoding="utf-8")
            candidate.chmod(0o600)
            checked = check_core(candidate, target=target, policy=args.check, executable=args.sing_box)
            outputs = [(output, content)]
            if config_output:
                saved = dict(settings)
                saved.pop("uuid_file", None)
                saved["uuid"] = identifier
                outputs.append((config_output, json.dumps(saved, indent=2, ensure_ascii=False) + "\n"))
            publish_new_files(outputs)
        security_label = "TLS" if settings["security"] == "tls" else "REALITY + Vision"
        print("Created " + args.platform + " profile: VLESS + " + security_label)
        print("File: " + str(output))
        print("File access: owner only (0600)")
        if checked["status"] == "PASS":
            print("Core check: PASS with sing-box " + checked["local"])
            if not checked["version_match"]:
                print("Target Core " + target + ": NOT VERIFIED (local version differs)")
        else:
            print("Core check: NOT_RUN (" + checked["reason"] + "); target " + target + " is unverified")
        if config_output:
            print("Reusable private settings: " + str(config_output))
        print("Server credentials/access and real phone connectivity were not tested by this generator.")
        return 0
    except ProfileError as error:
        print("Error: " + str(error), file=sys.stderr)
        return 2
    except (ValueError, TypeError, KeyError):
        print("Error: Invalid connection parameters; check the selected TLS/REALITY fields and UUID.",
              file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError):
        print("Error: A local file or validation operation failed; no private data is printed.",
              file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("Profile generation cancelled.", file=sys.stderr)
        return 130
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    raise SystemExit(main())

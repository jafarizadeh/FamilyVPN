"""Synthetic-only encrypted phone handoff tests; never use operational files."""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import tempfile
import time
import unittest
from unittest import mock

from scripts import bynet_phone_credentials as handoff

ROOT = Path(__file__).resolve().parents[1]
VALUES = {
    "application_key": "SYNTHETICAPPKEY01",
    "application_secret": "SYNTHETICSECRET01SYNTHETICSECRET01",
    "consumer_key": "C" * 128,
}


def write_private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


class PhoneHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("OpenSSL unavailable; no installation attempted")
        cls.fixture = tempfile.TemporaryDirectory(prefix="phone-synthetic-fixture-", dir=ROOT)
        cls.addClassCleanup(cls.fixture.cleanup)
        cls.fixture_root = Path(cls.fixture.name)
        cls.master_key = cls.fixture_root / "privatekey.pem"
        result = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096",
             "-out", str(cls.master_key)], capture_output=True, timeout=60,
        )
        if result.returncode:
            raise AssertionError("Synthetic RSA generation failed")
        cls.master_key.chmod(0o600)
        public = subprocess.run(
            ["openssl", "pkey", "-in", str(cls.master_key), "-pubout", "-outform", "DER"],
            capture_output=True, timeout=15,
        )
        if public.returncode:
            raise AssertionError("Synthetic public-key export failed")
        cls.der = public.stdout
        cls.public_path = cls.fixture_root / "public.der"
        write_private(cls.public_path, cls.der)
        cls.manifest = {
            "version": 1, "request_id": "a" * 32, "expires_unix": int(time.time()) + 3600,
            "public_key_spki": base64.b64encode(cls.der).decode(),
            "fingerprint_sha256": hashlib.sha256(cls.der).hexdigest(),
        }
        cls.envelope = {key: cls.manifest[key] for key in ("version", "request_id", "expires_unix")}
        for field in handoff.FIELDS:
            cls.envelope[field] = cls.encrypt(VALUES[field].encode(), handoff.label(cls.manifest["request_id"], field))

    @classmethod
    def encrypt(cls, value, label):
        result = subprocess.run(
            ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(cls.public_path),
             "-keyform", "DER", "-pkeyopt", "rsa_padding_mode:oaep",
             "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
             "-pkeyopt", "rsa_oaep_label:" + label.hex()],
            input=value, capture_output=True, timeout=15,
        )
        if result.returncode:
            raise AssertionError("Synthetic RSA encryption failed")
        return base64.b64encode(result.stdout).decode()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="phone-synthetic-case-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.request = self.root / "request"
        self.request.mkdir(mode=0o700)
        shutil.copyfile(self.master_key, self.request / "privatekey.pem")
        (self.request / "privatekey.pem").chmod(0o600)
        write_private(self.request / "manifest.json", json.dumps(self.manifest).encode())
        self.incoming = self.root / "encrypted.json"
        write_private(self.incoming, json.dumps(self.envelope).encode())
        self.output = self.root / "ovh.ini"

    def update_envelope(self, changes):
        value = dict(self.envelope, **changes)
        write_private(self.incoming, json.dumps(value).encode())
        return value

    def assert_no_publication(self):
        self.assertFalse(self.output.exists())
        self.assertFalse((self.request / "receiving").exists())
        self.assertFalse((self.request / "consumed").exists())
        self.assertTrue((self.request / "privatekey.pem").exists())

    def test_roundtrip_publishes_private_file_consumes_and_removes_one_off_key(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertIsNone(handoff.receive(self.request, self.incoming, self.output))
        saved = self.output.read_text()
        self.assertEqual(saved, "dns_ovh_endpoint = ovh-eu\n" + "".join(
            "dns_ovh_" + field + " = " + VALUES[field] + "\n" for field in handoff.FIELDS))
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertTrue((self.request / "consumed").exists())
        self.assertFalse((self.request / "receiving").exists())
        self.assertFalse((self.request / "privatekey.pem").exists())
        self.assertEqual(output.getvalue(), "")
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.root / "another.ini")
        self.assertFalse((self.root / "another.ini").exists())

    def test_envelope_exact_schema_context_types_and_ciphertext_lengths(self):
        bad = [
            {"version": True}, {"version": 2}, {"request_id": "b" * 32},
            {"expires_unix": self.manifest["expires_unix"] + 1}, {"expires_unix": True},
            {"output": "/synthetic/injection.ini"},
            {"application_key": base64.b64encode(b"x" * 511).decode()},
            {"application_key": base64.b64encode(b"x" * 513).decode()},
            {"application_key": self.envelope["application_key"] + "="},
            {"application_key": " " + self.envelope["application_key"]},
        ]
        for change in bad:
            with self.subTest(change=list(change)):
                self.update_envelope(change)
                with self.assertRaises(handoff.HandoffError):
                    handoff.receive(self.request, self.incoming, self.output)
                self.assert_no_publication()
        missing = dict(self.envelope)
        del missing["consumer_key"]
        with self.assertRaises(handoff.HandoffError):
            handoff.validate_envelope(missing, self.manifest)

    def test_duplicate_json_unicode_constants_depth_and_size_rejected(self):
        for raw in (b'{"version":1,"version":1}', b'{"a":{"x":1,"x":2}}',
                    b'{"a":NaN}', b'{"a":Infinity}', b"\xff", b"[]",
                    b" " * (handoff.MAX_JSON + 1), b"[" * 2000 + b"]" * 2000):
            with self.subTest(size=len(raw)), self.assertRaises(handoff.HandoffError):
                handoff.decode_json(raw)

    def test_public_manifest_fingerprint_rsa_der_and_expiry_validation(self):
        for changes in ({"version": True}, {"request_id": "A" * 32},
                        {"expires_unix": 0}, {"expires_unix": True},
                        {"expires_unix": int(time.time()) - 1},
                        {"fingerprint_sha256": "0" * 64}, {"extra": "denied"},
                        {"public_key_spki": self.manifest["public_key_spki"] + "="}):
            with self.subTest(changes=list(changes)), self.assertRaises(handoff.HandoffError):
                handoff.validate_manifest(dict(self.manifest, **changes))
        for bad in (self.der[:-1], self.der + b"x", b"\x00" * len(self.der)):
            with self.assertRaises(handoff.HandoffError):
                handoff.validate_public_der(bad)

    def test_expired_trusted_request_fails_before_decryption(self):
        expired = dict(self.manifest, expires_unix=int(time.time()) - 1)
        write_private(self.request / "manifest.json", json.dumps(expired).encode())
        self.update_envelope({"expires_unix": expired["expires_unix"]})
        with mock.patch.object(handoff, "_openssl", side_effect=AssertionError("unexpected decrypt")):
            with self.assertRaises(handoff.HandoffError):
                handoff.receive(self.request, self.incoming, self.output)
        self.assert_no_publication()

    def test_field_swapping_and_wrong_oaep_label_fail_without_partial_output(self):
        cases = [
            {"application_key": self.envelope["application_secret"], "application_secret": self.envelope["application_key"]},
            {"consumer_key": self.encrypt(VALUES["consumer_key"].encode(), b"wrong-purpose")},
        ]
        for changes in cases:
            self.update_envelope(changes)
            with self.assertRaises(handoff.HandoffError):
                handoff.receive(self.request, self.incoming, self.output)
            self.assert_no_publication()

    def test_request_id_is_bound_inside_oaep_not_just_envelope_metadata(self):
        changed = dict(self.manifest, request_id="b" * 32)
        write_private(self.request / "manifest.json", json.dumps(changed).encode())
        self.update_envelope({"request_id": changed["request_id"]})
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.output)
        self.assert_no_publication()

    def test_private_key_must_match_trusted_public_manifest(self):
        different = bytearray(self.der)
        different[-20] ^= 1  # Same strict RSA4096 DER shape, different modulus.
        changed = dict(self.manifest, public_key_spki=base64.b64encode(different).decode(),
                       fingerprint_sha256=hashlib.sha256(different).hexdigest())
        write_private(self.request / "manifest.json", json.dumps(changed).encode())
        with self.assertRaisesRegex(handoff.HandoffError, "does not match"):
            handoff.receive(self.request, self.incoming, self.output)
        self.assert_no_publication()

    def test_decrypted_invalid_credentials_never_publish_or_echo(self):
        for value in (b"x" * 15, b"x" * 129, b"synthetic\ninjection", b"\xff" * 32):
            self.update_envelope({"consumer_key": self.encrypt(value, handoff.label(self.manifest["request_id"], "consumer_key"))})
            with self.assertRaises(handoff.HandoffError) as caught:
                handoff.receive(self.request, self.incoming, self.output)
            self.assertNotIn("injection", str(caught.exception))
            self.assert_no_publication()

    def test_no_overwrite_and_interrupted_commit_cannot_replay_to_another_output(self):
        write_private(self.output, b"existing synthetic credentials\n")
        with self.assertRaises(FileExistsError):
            handoff.receive(self.request, self.incoming, self.output)
        self.assertEqual(self.output.read_bytes(), b"existing synthetic credentials\n")
        self.assertTrue((self.request / "receiving").exists())
        self.assertFalse((self.request / "consumed").exists())
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.root / "elsewhere.ini")
        self.assertFalse((self.root / "elsewhere.ini").exists())

    def test_crash_after_publication_leaves_durable_replay_block(self):
        original = handoff._marker
        def fail_consumed(directory, name):
            if name == "consumed":
                raise OSError("synthetic commit failure")
            original(directory, name)
        with mock.patch.object(handoff, "_marker", side_effect=fail_consumed):
            with self.assertRaisesRegex(handoff.HandoffError, "Credentials were saved"):
                handoff.receive(self.request, self.incoming, self.output)
        self.assertTrue(self.output.exists())
        self.assertTrue((self.request / "receiving").exists())
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.root / "elsewhere.ini")

    def test_shared_modes_symlinks_hardlinks_and_existing_markers_fail_closed(self):
        key = self.request / "privatekey.pem"
        key.chmod(0o644)
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.output)
        key.chmod(0o600)
        key.unlink()
        key.symlink_to(self.master_key)
        with self.assertRaises(OSError):
            handoff.receive(self.request, self.incoming, self.output)
        key.unlink()
        os.link(self.master_key, key)
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.output)
        key.unlink()
        shutil.copyfile(self.master_key, key)
        key.chmod(0o600)
        self.request.chmod(0o755)
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.output)
        self.request.chmod(0o700)
        (self.request / "consumed").touch(mode=0o600)
        with self.assertRaises(handoff.HandoffError):
            handoff.receive(self.request, self.incoming, self.output)
        self.assertFalse(self.output.exists())


    def test_fifo_inputs_are_rejected_without_blocking(self):
        program = """
import sys
from scripts import bynet_phone_credentials as handoff
try:
    handoff.receive(*sys.argv[1:])
except handoff.HandoffError:
    raise SystemExit(0)
raise SystemExit(3)
"""
        for target in (self.incoming, self.request / "privatekey.pem"):
            original = target.read_bytes()
            target.unlink()
            os.mkfifo(target, 0o600)
            result = subprocess.run(
                [sys.executable, "-c", program, str(self.request), str(self.incoming), str(self.output)],
                cwd=ROOT, capture_output=True, timeout=3,
            )
            self.assertEqual(result.returncode, 0, "Special-file input was not rejected promptly")
            self.assert_no_publication()
            target.unlink()
            write_private(target, original)

    def test_expiry_is_checked_after_the_durable_reservation(self):
        clock = [time.time()]
        original = handoff._marker
        def delayed(directory, name):
            original(directory, name)
            if name == "receiving":
                clock[0] = self.manifest["expires_unix"]
        with mock.patch.object(handoff.time, "time", side_effect=lambda: clock[0]), \
                mock.patch.object(handoff, "_marker", side_effect=delayed):
            with self.assertRaisesRegex(handoff.HandoffError, "expired"):
                handoff.receive(self.request, self.incoming, self.output)
        self.assertFalse(self.output.exists())
        self.assertTrue((self.request / "receiving").exists())
        self.assertFalse((self.request / "consumed").exists())

    def test_flock_serializes_parallel_receivers_to_one_publication(self):
        entered, release = threading.Event(), threading.Event()
        results, publications = [], []
        original = handoff.save_credentials
        def save(path, values):
            publications.append(True)
            entered.set()
            if not release.wait(5):
                raise AssertionError("Synthetic synchronization failed")
            original(path, values)
        def run(path):
            try:
                handoff.receive(self.request, self.incoming, path)
                results.append("saved")
            except handoff.HandoffError:
                results.append("denied")
        first = threading.Thread(target=run, args=(self.output,), daemon=True)
        other = self.root / "other.ini"
        second = threading.Thread(target=run, args=(other,), daemon=True)
        with mock.patch.object(handoff, "save_credentials", side_effect=save):
            try:
                first.start()
                self.assertTrue(entered.wait(5))
                second.start()
                time.sleep(.03)
                self.assertEqual(len(publications), 1)
            finally:
                release.set()
                first.join(5)
                if second.ident is not None:
                    second.join(5)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertCountEqual(results, ["saved", "denied"])
        self.assertEqual(len(publications), 1)
        self.assertFalse(other.exists())

    def test_cli_root_boundary_is_checked_before_files_or_decryption(self):
        output = io.StringIO()
        with mock.patch.object(handoff.os, "geteuid", return_value=1000), \
                mock.patch.object(handoff, "receive") as receiver, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = handoff.main(["receive", "--request-dir", "/synthetic/request",
                                 "--envelope", "/synthetic/input", "--output", "/synthetic/output"])
        self.assertEqual(code, 2)
        receiver.assert_not_called()
        self.assertNotIn("/synthetic", output.getvalue())

    def test_cli_and_crypto_failures_never_print_credentials_or_subprocess_output(self):
        output = io.StringIO()
        with mock.patch.object(handoff.os, "geteuid", return_value=0), \
                mock.patch.object(handoff, "receive", side_effect=OSError(VALUES["consumer_key"])), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = handoff.main(["receive", "--request-dir", "/synthetic/request",
                                 "--envelope", "/synthetic/input", "--output", "/synthetic/output"])
        self.assertEqual(code, 2)
        for value in VALUES.values():
            self.assertNotIn(value, output.getvalue())
        failed = subprocess.CompletedProcess(["openssl"], 1, VALUES["application_secret"].encode(), VALUES["consumer_key"].encode())
        with mock.patch.object(handoff.subprocess, "run", return_value=failed):
            with self.assertRaises(handoff.HandoffError) as caught:
                handoff._openssl(["pkey"], key_fd=1)
        self.assertNotIn(VALUES["application_secret"], str(caught.exception))
        self.assertNotIn(VALUES["consumer_key"], str(caught.exception))

    def test_html_hashes_csp_disabled_inputs_expiry_and_no_external_assets(self):
        html = handoff.render_html(self.manifest)
        script = re.search(r"<script>(.*?)</script>", html, re.S)[1]
        style = re.search(r"<style>(.*?)</style>", html, re.S)[1]
        for content in (script, style):
            digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", html)
        for text in ("connect-src 'none'", "form-action 'none'", "base-uri 'none'",
                     'name="referrer" content="no-referrer"', 'lang="fa" dir="rtl"',
                     "pagehide", "pageshow", "isSecureContext", 'type="password"'):
            self.assertIn(text, html)
        for field in handoff.FIELDS:
            self.assertRegex(html, '<input id="' + field + r'"[^>]*disabled>')
        for forbidden in ("fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "console.",
                          "<script src=", "<link ", "sendBeacon", "document.cookie"):
            self.assertNotIn(forbidden, html)
        for value in VALUES.values():
            self.assertNotIn(value, html)

    def test_render_creates_new_file_only_and_does_not_read_private_key(self):
        destination = self.root / "phone.html"
        handoff.write_html(self.request / "manifest.json", destination)
        self.assertTrue(destination.read_text().startswith("<!doctype html>"))
        with self.assertRaises(FileExistsError):
            handoff.write_html(self.request / "manifest.json", destination)
        with mock.patch.object(handoff, "_openssl", side_effect=AssertionError("private operation")):
            handoff.render_html(self.manifest)

    def run_node(self, script, values, *, ui=False, secure=True, share_tap=False):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node WebCrypto unavailable; no installation attempted")
        harness = r"""
const fs=require("node:fs"),vm=require("node:vm"),{webcrypto}=require("node:crypto");
const data=JSON.parse(fs.readFileSync(0,"utf8"));
(async()=>{
    const calls={share:0},elements={};
    const context={crypto:webcrypto,TextEncoder,Uint8Array,Date,JSON,
        atob:v=>Buffer.from(v,"base64").toString("binary"),
        btoa:v=>Buffer.from(v,"binary").toString("base64"),INPUT:data.values};
    if(data.ui){
        for(const name of ["encrypt","status","download","share","handoff","application_key","application_secret","consumer_key"]){
            elements[name]={disabled:true,hidden:true,value:"",listeners:{},textContent:"",
                addEventListener:function(e,f){this.listeners[e]=f;},
                removeAttribute:function(k){delete this[k];}};
        }
        context.document={getElementById:name=>elements[name]};
        context.window={isSecureContext:data.secure,addEventListener:()=>{}};
        context.URL={createObjectURL:()=>"blob:synthetic",revokeObjectURL:()=>{}};
        context.Blob=Blob;
        context.File=class extends Blob{constructor(parts,name,options){super(parts,options);this.name=name;}};
        context.navigator={canShare:()=>true,share:async payload=>{
            if(payload.files.length!==1){throw new Error("invalid file count");}
            const text=await payload.files[0].text(),parsed=JSON.parse(text);
            if(Object.keys(parsed).sort().join(",")!=="application_key,application_secret,consumer_key,expires_unix,request_id,version"){
                throw new Error("unexpected shared metadata");
            }
            if(Object.values(data.values).some(value=>text.includes(value))){throw new Error("plaintext in shared file");}
            calls.share++;
        }};
    }
    vm.createContext(context);
    await vm.runInContext(data.script,context,{timeout:2000});
    if(data.ui){
        if(!data.secure){
            process.stdout.write(JSON.stringify({disabled:elements.encrypt.disabled,
                fields:["application_key","application_secret","consumer_key"].every(f=>elements[f].disabled),shares:calls.share}));
            return;
        }
        for(const field of ["application_key","application_secret","consumer_key"]){elements[field].value=data.values[field];}
        await elements.encrypt.listeners.click();
        if(data.share_tap){await elements.share.listeners.click();}
        process.stdout.write(JSON.stringify({cleared:["application_key","application_secret","consumer_key"].every(f=>elements[f].value===""),
            download:!elements.download.hidden,share:!elements.share.hidden,shares:calls.share}));
        return;
    }
    const result=await vm.runInContext("createEnvelope(INPUT,crypto)",context);
    process.stdout.write(JSON.stringify(result));
})().catch(()=>{process.stderr.write("Synthetic browser operation failed.\n");process.exitCode=2;});
"""
        result = subprocess.run([node, "-e", harness], input=json.dumps({
            "script": script, "values": values, "ui": ui, "secure": secure, "share_tap": share_tap,
        }).encode(), capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, "Synthetic Node WebCrypto operation failed")
        for value in VALUES.values():
            self.assertNotIn(value.encode(), result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_actual_html_webcrypto_node_to_openssl_roundtrip(self):
        script = re.search(r"<script>(.*?)</script>", handoff.render_html(self.manifest), re.S)[1]
        envelope = self.run_node(script, VALUES)
        self.assertEqual(set(envelope), handoff.ENVELOPE_KEYS)
        write_private(self.incoming, json.dumps(envelope).encode())
        handoff.receive(self.request, self.incoming, self.output)
        saved = self.output.read_text()
        for value in VALUES.values():
            self.assertIn(value, saved)

    def test_synthetic_browser_ui_clears_inputs_and_never_automatically_shares(self):
        script = re.search(r"<script>(.*?)</script>", handoff.render_html(self.manifest), re.S)[1]
        result = self.run_node(script, VALUES, ui=True)
        self.assertEqual(result, {"cleared": True, "download": True, "share": True, "shares": 0})
        shared = self.run_node(script, VALUES, ui=True, share_tap=True)
        self.assertEqual(shared, {"cleared": True, "download": True, "share": True, "shares": 1})
        unavailable = self.run_node(script, VALUES, ui=True, secure=False)
        self.assertEqual(unavailable, {"disabled": True, "fields": True, "shares": 0})


if __name__ == "__main__":
    unittest.main()

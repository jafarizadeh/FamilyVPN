#!/usr/bin/env python3
"""One-off encrypted phone handoff; no listener, hosting, or network requests.

Render uses only a trusted public manifest. Deliver the HTML and its public-key
fingerprint through an authenticated operator channel. RSA encryption does not
authenticate the sender; the operator must also trust the source of the returned
encrypted file. A file preview/browser may prohibit scripts, WebCrypto or blob
downloads. Physical-phone behavior is not claimed to have been tested.

The receive CLI requires effective uid 0. Request files are manifest.json and
privatekey.pem in an owner-only directory. A durable receiving marker reserves
the request before publishing credentials; consumed is recorded only after the
credential file has been fsynced. Either marker blocks every further attempt,
including a different output path. Interrupted imports require operator review
and a fresh request, never marker removal or automatic replay. Success removes
the one-off private key. Plaintext is saved only by save_credentials to the
operator-selected private output; this is not a general secret-transfer service.
"""
import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

if __package__:
    from .bynet_certificate_credentials import FIELDS, KEY, save_credentials
else:
    from bynet_certificate_credentials import FIELDS, KEY, save_credentials

PURPOSE = "bynet-ovh-v1"
MANIFEST_KEYS = frozenset(("version", "request_id", "expires_unix", "public_key_spki", "fingerprint_sha256"))
ENVELOPE_KEYS = frozenset(("version", "request_id", "expires_unix", *FIELDS))
MAX_JSON = 8192
MAX_PRIVATE_KEY = 16384
RSA_BYTES = 512
RSA_ALGORITHM = bytes.fromhex("06092a864886f70d0101010500")


class HandoffError(ValueError):
    """Only fixed diagnostics; never include caller data, paths or crypto output."""


def require(condition, message="Invalid encrypted handoff."):
    if not condition:
        raise HandoffError(message)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Invalid JSON document.")
        result[key] = value
    return result


def _constant(_value):
    raise HandoffError("Invalid JSON document.")


def decode_json(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_JSON, "Invalid JSON document.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise HandoffError("Invalid JSON document.") from None
    require(type(value) is dict, "Invalid JSON document.")
    return value


def _base64(value, *, size=None):
    require(type(value) is str and 0 < len(value) <= 2048)
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError):
        raise HandoffError("Invalid encrypted handoff.") from None
    require(base64.b64encode(decoded).decode("ascii") == value)
    require(size is None or len(decoded) == size)
    return decoded


def _der_item(data, tag):
    require(len(data) >= 2 and data[0] == tag, "Invalid RSA public key.")
    first, offset = data[1], 2
    if first < 128:
        length = first
    else:
        count = first & 127
        require(1 <= count <= 4 and len(data) >= 2 + count and data[2] != 0, "Invalid RSA public key.")
        length = int.from_bytes(data[2:2 + count], "big")
        require(length >= 128, "Invalid RSA public key.")
        offset += count
    require(offset + length <= len(data), "Invalid RSA public key.")
    return data[offset:offset + length], data[offset + length:]


def _der_integer(data):
    value, rest = _der_item(data, 2)
    require(value and not value[0] & 128, "Invalid RSA public key.")
    require(len(value) == 1 or value[0] != 0 or value[1] & 128, "Invalid RSA public key.")
    return int.from_bytes(value, "big"), rest


def validate_public_der(der):
    """Strict DER SubjectPublicKeyInfo, rsaEncryption + NULL, 4096-bit modulus."""
    require(isinstance(der, bytes) and 512 <= len(der) <= 1024, "Invalid RSA public key.")
    outer, tail = _der_item(der, 48)
    require(not tail, "Invalid RSA public key.")
    algorithm, rest = _der_item(outer, 48)
    require(algorithm == RSA_ALGORITHM, "Invalid RSA public key.")
    bits, tail = _der_item(rest, 3)
    require(not tail and bits and bits[0] == 0, "Invalid RSA public key.")
    sequence, tail = _der_item(bits[1:], 48)
    require(not tail, "Invalid RSA public key.")
    modulus, rest = _der_integer(sequence)
    exponent, tail = _der_integer(rest)
    require(not tail and modulus.bit_length() == 4096 and modulus % 2 == 1
            and 3 <= exponent <= 2**32 - 1 and exponent % 2 == 1, "Invalid RSA public key.")
    return der


def validate_manifest(value, *, now=None):
    require(type(value) is dict and set(value) == MANIFEST_KEYS, "Invalid public manifest.")
    require(type(value["version"]) is int and value["version"] == 1, "Invalid public manifest.")
    require(type(value["request_id"]) is str and re.fullmatch(r"[a-f0-9]{32}", value["request_id"]), "Invalid public manifest.")
    expiry = value["expires_unix"]
    require(type(expiry) is int and 0 < expiry <= 253402300799, "Invalid public manifest.")
    require(expiry > (time.time() if now is None else now), "This handoff request has expired.")
    require(type(value["fingerprint_sha256"]) is str
            and re.fullmatch(r"[a-f0-9]{64}", value["fingerprint_sha256"]), "Invalid public manifest.")
    der = validate_public_der(_base64(value["public_key_spki"]))
    require(hmac.compare_digest(hashlib.sha256(der).hexdigest(), value["fingerprint_sha256"]),
            "Public-key fingerprint does not match.")
    return dict(value)


def validate_envelope(value, manifest, *, now=None):
    trusted = validate_manifest(manifest, now=now)
    require(type(value) is dict and set(value) == ENVELOPE_KEYS)
    require(type(value["version"]) is int and value["version"] == trusted["version"])
    require(type(value["request_id"]) is str and value["request_id"] == trusted["request_id"])
    require(type(value["expires_unix"]) is int and value["expires_unix"] == trusted["expires_unix"])
    return {field: _base64(value[field], size=RSA_BYTES) for field in FIELDS}


def label(request_id, field):
    require(re.fullmatch(r"[a-f0-9]{32}", request_id) is not None and field in FIELDS)
    return (PURPOSE + ":" + request_id + ":" + field).encode("ascii")


def _safe_info(fd, *, private=False, maximum=None):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Unsafe handoff file.")
    if private:
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600, "Unsafe handoff file.")
    if maximum is not None:
        require(0 < info.st_size <= maximum, "Invalid handoff file size.")
    return info


def _read_fd(fd, maximum=MAX_JSON):
    raw = bytearray()
    while len(raw) <= maximum:
        chunk = os.read(fd, min(4096, maximum + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    require(0 < len(raw) <= maximum, "Invalid handoff file size.")
    return bytes(raw)


def read_public(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        _safe_info(fd, maximum=MAX_JSON)
        return decode_json(_read_fd(fd))
    finally:
        os.close(fd)


def _private_fd(directory, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        _safe_info(fd, private=True, maximum=maximum)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _openssl(arguments, data=b"", *, key_fd):
    try:
        result = subprocess.run(
            ["openssl", *arguments], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=(key_fd,), timeout=15, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise HandoffError("Decryption is unavailable.") from None
    require(result.returncode == 0 and len(result.stdout) <= MAX_PRIVATE_KEY, "Could not decrypt this handoff.")
    return result.stdout


def decrypt_fields(envelope, manifest, key_fd, *, now=None):
    ciphertexts = validate_envelope(envelope, manifest, now=now)
    key_path = "/proc/self/fd/" + str(key_fd)
    derived = _openssl(["pkey", "-in", key_path, "-passin", "pass:", "-pubout", "-outform", "DER"], key_fd=key_fd)
    require(hmac.compare_digest(derived, _base64(manifest["public_key_spki"])), "Request key does not match its public manifest.")
    values = {}
    try:
        for field in FIELDS:
            raw = _openssl([
                "pkeyutl", "-decrypt", "-inkey", key_path, "-passin", "pass:",
                "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                "-pkeyopt", "rsa_mgf1_md:sha256",
                "-pkeyopt", "rsa_oaep_label:" + label(manifest["request_id"], field).hex(),
            ], ciphertexts[field], key_fd=key_fd)
            try:
                value = raw.decode("ascii")
            except UnicodeError:
                raise HandoffError("Invalid credential format.") from None
            require(KEY.fullmatch(value) is not None, "Invalid credential format.")
            values[field] = value
        validate_manifest(manifest, now=now)  # Do not publish after an expiry during decryption.
        return values
    except BaseException:
        values.clear()
        raise


def _marker_exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _marker(directory, name):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory)


def receive(request_dir, envelope_path, output_path):
    """Operator helper; the CLI adds root enforcement. No values are returned."""
    directory = os.open(request_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lock_fd = key_fd = None
    values = {}
    published = False
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "Request directory must be private and owned by the operator.")
        lock_fd = os.open("request.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        _safe_info(lock_fd, private=True)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        require(not any(_marker_exists(directory, name) for name in ("receiving", "consumed")),
                "This request was already used or interrupted. Create a fresh request.")
        manifest_fd = _private_fd(directory, "manifest.json", MAX_JSON)
        try:
            manifest = validate_manifest(decode_json(_read_fd(manifest_fd)))
        finally:
            os.close(manifest_fd)
        envelope = read_public(envelope_path)
        validate_envelope(envelope, manifest)
        key_fd = _private_fd(directory, "privatekey.pem", MAX_PRIVATE_KEY)
        values = decrypt_fields(envelope, manifest, key_fd)
        # Reserve before publication: a crash can never enable reuse at another output.
        _marker(directory, "receiving")
        validate_manifest(manifest)  # Marker fsync may have crossed the trusted expiry.
        save_credentials(output_path, values)
        published = True
        _marker(directory, "consumed")
        os.unlink("privatekey.pem", dir_fd=directory)
        os.unlink("receiving", dir_fd=directory)
        os.fsync(directory)
    except BaseException:
        if published:
            raise HandoffError("Credentials were saved; request cleanup needs operator review. Do not retry.") from None
        raise
    finally:
        values.clear()
        if key_fd is not None:
            os.close(key_fd)
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(directory)


STYLE = """
:root{color-scheme:light;font-family:Tahoma,Arial,sans-serif;background:#f3f5fa;color:#17233a}
*{box-sizing:border-box}body{margin:0;padding:24px 14px;min-height:100vh;font-size:16px}
main{max-width:620px;margin:0 auto;background:white;border:1px solid #e0e5ef;border-radius:22px;padding:26px;box-shadow:0 12px 40px #17335a0c}
.brand{font-size:13px;font-weight:bold;letter-spacing:2px;color:#4660b1;direction:ltr;text-align:right}
h1{font-size:26px;margin:12px 0 16px;line-height:1.55}p{line-height:1.9;margin:12px 0;font-size:16px}
.note{background:#edf5f5;border:1px solid #cee4e1;border-radius:12px;padding:12px 14px}
.meta{font-size:14px;color:#526078}.mono{font-family:monospace;direction:ltr;unicode-bidi:isolate;overflow-wrap:anywhere;display:block;font-size:14px;margin:4px 0 12px}
label{display:block;font-size:14px;font-weight:bold;margin:20px 0 7px}
label span{font-size:12px;font-weight:normal;color:#526078;margin-right:6px}
input{display:block;width:100%;padding:14px;border:1px solid #aeb8cd;border-radius:10px;font:18px monospace;direction:ltr}
input:focus{outline:3px solid #d5e0ff;border-color:#4660b1}input:disabled{background:#f2f4f8}
button,a.download{display:block;width:100%;border:0;border-radius:11px;background:#304e9a;color:white;font:700 16px Tahoma,Arial,sans-serif;padding:15px;text-align:center;text-decoration:none;cursor:pointer;margin-top:22px}
button:disabled{background:#a5aec1;cursor:not-allowed}a.download{background:#096b62}
[hidden]{display:none!important}.status{min-height:52px;font-weight:bold;color:#24534e}
.small{font-size:14px;color:#526078;border-top:1px solid #e0e5ef;padding-top:14px}
@media(max-width:420px){body{padding:10px}main{padding:20px 16px;border-radius:16px}h1{font-size:22px}}
"""

SCRIPT = r"""
"use strict";
const MANIFEST = __MANIFEST__;
const FIELD_NAMES = Object.freeze(["application_key","application_secret","consumer_key"]);
const PURPOSE = "bynet-ovh-v1";
function isExpired(){return Math.floor(Date.now()/1000)>=MANIFEST.expires_unix;}
function decode64(value){return Uint8Array.from(atob(value),function(c){return c.charCodeAt(0);});}
function encode64(value){let text="";for(const byte of new Uint8Array(value)){text+=String.fromCharCode(byte);}return btoa(text);}
async function publicKey(provider){
    if(isExpired()||!provider||!provider.subtle){throw new Error("unavailable");}
    const der=decode64(MANIFEST.public_key_spki);
    const digest=new Uint8Array(await provider.subtle.digest("SHA-256",der));
    const fingerprint=Array.from(digest,function(v){return v.toString(16).padStart(2,"0");}).join("");
    if(fingerprint!==MANIFEST.fingerprint_sha256){throw new Error("unavailable");}
    const key=await provider.subtle.importKey("spki",der,{name:"RSA-OAEP",hash:"SHA-256"},false,["encrypt"]);
    if(key.algorithm.modulusLength!==4096){throw new Error("unavailable");}
    return key;
}
async function createEnvelope(values,provider){
    if(!values||Object.keys(values).length!==3||!FIELD_NAMES.every(function(f){return typeof values[f]==="string"&&/^[A-Za-z0-9]{16,128}$/.test(values[f]);})){
        throw new Error("invalid");
    }
    const key=await publicKey(provider);
    const output={version:1,request_id:MANIFEST.request_id,expires_unix:MANIFEST.expires_unix};
    const encoder=new TextEncoder();
    for(const field of FIELD_NAMES){
        const bytes=encoder.encode(values[field]);
        try{
            const label=encoder.encode(PURPOSE+":"+MANIFEST.request_id+":"+field);
            output[field]=encode64(await provider.subtle.encrypt({name:"RSA-OAEP",label:label},key,bytes));
        }finally{bytes.fill(0);}
    }
    if(isExpired()){throw new Error("expired");}
    return output;
}
(async function(){
    if(typeof document==="undefined"){return;}
    const button=document.getElementById("encrypt");
    const status=document.getElementById("status");
    const download=document.getElementById("download");
    const share=document.getElementById("share");
    const inputs=FIELD_NAMES.map(function(f){return document.getElementById(f);});
    let blobUrl=null;
    let encryptedFile=null;
    let ready=false;
    function clear(){inputs.forEach(function(input){input.value="";});}
    function discardDownload(){
        download.hidden=true;download.removeAttribute("href");share.hidden=true;encryptedFile=null;
        if(blobUrl!==null){URL.revokeObjectURL(blobUrl);blobUrl=null;}
    }
    document.getElementById("handoff").addEventListener("submit",function(event){event.preventDefault();});
    window.addEventListener("pagehide",function(){clear();discardDownload();});
    window.addEventListener("pageshow",function(){
        clear();discardDownload();
        if(isExpired()){
            inputs.forEach(function(input){input.disabled=true;});button.disabled=true;
            status.textContent="این درخواست منقضی شده است. یک فایل تازه از اپراتور بگیرید.";
        }else if(ready){
            status.textContent="آماده است. سه مقدار OVH را وارد کنید؛ رمز حساب یا رمز DynHost را وارد نکنید.";
        }
    });
    share.addEventListener("click",async function(){
        if(encryptedFile===null){return;}
        try{await navigator.share({files:[encryptedFile]});}
        catch(_){status.textContent="اشتراک‌گذاری انجام نشد. می‌توانید دوباره دکمه را بزنید یا فایل رمزگذاری‌شده را دریافت کنید.";}
    });
    if(!window.isSecureContext||!globalThis.crypto||!globalThis.crypto.subtle||typeof TextEncoder==="undefined"||typeof URL.createObjectURL!=="function"){
        status.textContent="رمزگذاری امن در این مرورگر در دسترس نیست. هیچ کلیدی وارد نکنید؛ فایل را در مرورگر اصلی گوشی باز کنید.";
        return;
    }
    try{await publicKey(globalThis.crypto);}
    catch(_){status.textContent="درخواست منقضی شده یا کلید عمومی قابل تأیید نیست. هیچ مقداری ارسال نشده است؛ یک فایل تازه از اپراتور بگیرید.";return;}
    inputs.forEach(function(input){input.disabled=false;});button.disabled=false;ready=true;
    status.textContent="آماده است. سه مقدار OVH را وارد کنید؛ رمز حساب یا رمز DynHost را وارد نکنید.";
    button.addEventListener("click",async function(){
        button.disabled=true;discardDownload();
        const values={};
        try{
            FIELD_NAMES.forEach(function(field,index){values[field]=inputs[index].value.trim();});
            const envelope=await createEnvelope(values,globalThis.crypto);
            const blob=new Blob([JSON.stringify(envelope)+"\n"],{type:"application/json"});
            blobUrl=URL.createObjectURL(blob);
            download.href=blobUrl;
            download.download="bynet-encrypted-"+MANIFEST.request_id+".json";
            download.hidden=false;
            try{
                if(typeof File==="function"&&typeof navigator!=="undefined"&&typeof navigator.canShare==="function"&&typeof navigator.share==="function"){
                    const file=new File([blob],download.download,{type:"application/json"});
                    if(navigator.canShare({files:[file]})){encryptedFile=file;share.hidden=false;}
                }
            }catch(_){share.hidden=true;}
            status.textContent="فایل رمزگذاری‌شده آماده است و کادرها پاک شدند. فایل را دریافت کنید و فقط همان فایل را به اپراتور برسانید.";
        }catch(_){
            status.textContent="فایل ساخته نشد. هر مقدار باید ۱۶ تا ۱۲۸ حرف یا رقم انگلیسی باشد و درخواست منقضی نشده باشد. هیچ چیزی ارسال نشد؛ کادرها پاک شدند.";
        }finally{
            clear();FIELD_NAMES.forEach(function(field){values[field]="";});
            button.disabled=isExpired();
            if(isExpired()){inputs.forEach(function(input){input.disabled=true;});}
        }
    });
})();
"""


def render_html(manifest, *, now=None):
    trusted = validate_manifest(manifest, now=now)
    serialized = json.dumps(trusted, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    script = SCRIPT.replace("__MANIFEST__", serialized)
    script_hash = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    style_hash = base64.b64encode(hashlib.sha256(STYLE.encode("utf-8")).digest()).decode("ascii")
    csp = ("default-src 'none'; script-src 'sha256-" + script_hash + "'; style-src 'sha256-" + style_hash
           + "'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; worker-src 'none'")
    expiry = datetime.fromtimestamp(trusted["expires_unix"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    controls = "\n".join(
        '<label for="' + field + '">' + title + '<span dir="ltr">' + field + '</span></label>'
        '<input id="' + field + '" type="password" minlength="16" maxlength="128" autocomplete="off" '
        'autocapitalize="off" autocorrect="off" spellcheck="false" disabled>'
        for field, title in zip(FIELDS, ("کلید برنامه", "راز برنامه", "کلید مصرف‌کننده"))
    )
    return """<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content=\"""" + csp + """\">
<title>انتقال امن کلیدهای OVH — ByNet</title><style>""" + STYLE + """</style></head>
<body><main><div class="brand">BYNET · OVH</div>
<h1>کلیدها را روی گوشی رمزگذاری کنید</h1>
<p class="note">مقادیر واردشده به این سایت فرستاده نمی‌شوند؛ رمزگذاری در مرورگر شما انجام می‌شود. خروجی فقط یک فایل رمزگذاری‌شده است. متن کلیدها یا تصویر آن‌ها را در گفتگو نفرستید.</p>
<p class="meta">اعتبار این درخواست تا:<span class="mono">""" + expiry + """</span>
</p><details class="meta"><summary>جزئیات درخواست و کلید عمومی</summary>
شناسهٔ درخواست:<span class="mono">""" + trusted["request_id"] + """</span>
اثر انگشت کلید عمومی SHA-256:<span class="mono">""" + trusted["fingerprint_sha256"] + """</span></details>
<p class="meta">فقط از صفحه‌ای استفاده کنید که برای همین درخواست در گفتگوی مورد اعتماد دریافت کرده‌اید. فایل خروجی فقط برای همین درخواست قابل استفاده است.</p>
<form id="handoff" autocomplete="off">""" + controls + """
<button id="encrypt" type="button" disabled>ساخت فایل رمزگذاری‌شده</button></form>
<p id="status" class="status" role="status" aria-live="polite">در حال بررسی قابلیت رمزگذاری امن… تا فعال شدن کادرها هیچ کلیدی وارد نکنید. اگر کادرها فعال نشدند، این پیش‌نمایش فایل مناسب نیست؛ فایل را در مرورگر اصلی گوشی باز کنید.</p>
<a id="download" class="download" hidden>دریافت فایل رمزگذاری‌شده</a>
<button id="share" type="button" hidden>اشتراک‌گذاری فایل رمزگذاری‌شده</button>
<p class="small">باز شدن فایل HTML و دریافت خروجی به مرورگر گوشی بستگی دارد. این صفحه روی گوشی فیزیکی شما آزمایش نشده است. اگر مرورگر امکان رمزگذاری یا دریافت فایل را نداد، متوقف شوید و از اپراتور راهنمایی بگیرید؛ متن کلیدها را ارسال نکنید.</p>
</main><script>""" + script + """</script></body></html>
"""


def write_html(manifest_path, output_path):
    content = render_html(read_public(manifest_path)).encode("utf-8")
    path = Path(output_path).absolute()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = False
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        created = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(directory)
    except BaseException:
        if created:
            os.unlink(path.name, dir_fd=directory)
        raise
    finally:
        os.close(directory)


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid handoff arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True, parser_class=Parser)
    render = commands.add_parser("render", help="Create a new self-contained HTML from a trusted public manifest.")
    render.add_argument("--manifest", type=Path, required=True)
    render.add_argument("--output", type=Path, required=True)
    receiver = commands.add_parser("receive", help="Root operator only: import one encrypted handoff into a new private credential file.")
    receiver.add_argument("--request-dir", type=Path, required=True)
    receiver.add_argument("--envelope", type=Path, required=True)
    receiver.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "render":
            write_html(args.manifest, args.output)
            print("Phone handoff HTML created. Deliver it through the trusted operator channel.")
        else:
            require(os.geteuid() == 0, "Only the root operator may receive a handoff.")
            receive(args.request_dir, args.envelope, args.output)
            print("Credentials saved privately. The one-off request is consumed.")
        return 0
    except HandoffError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("Handoff cancelled.", file=sys.stderr)
        return 130
    except Exception:
        print("Handoff unavailable. No credential values are displayed; existing files are not overwritten.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

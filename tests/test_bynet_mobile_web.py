"""Browser regression checks for the ByNet user portal with synthetic loopback data."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

CLIENT = Path(__file__).resolve().parents[1] / "backend" / "static" / "client"
CHROME = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
TOKEN = "F" * 43
PROFILE = {"inbounds": [{"type": "tun"}], "outbounds": [{"type": "vless"}]}
MIME = {".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".png": "image/png",
        ".webmanifest": "application/manifest+json", ".txt": "text/plain", ".woff2": "font/woff2"}

# Test code is served only by the temporary synthetic server.
WORKFLOW = """
window.addEventListener('DOMContentLoaded',async()=>{
  const id=s=>document.getElementById(s);
  function check(v,label){if(!v)throw Error(label);}
  const wait=async(f)=>{for(let i=0;i<200;i++){if(f())return;await new Promise(r=>setTimeout(r,10));}throw Error('timeout');};
  const input=(key,files)=>{const dt=new DataTransfer();files.forEach(f=>dt.items.add(f));id(key).files=dt.files;id(key).dispatchEvent(new Event('change'));};
  const submit=v=>{id('secret').value=v;id('importForm').requestSubmit();};
  let result='pass';
  try {
    check(document.documentElement.dir==='rtl','initial-language');
    for(const weight of [400,600,700]) {
        const faces=await document.fonts.load(weight+' 16px Vazirmatn','پروفایل ۱۲۳');
        check(faces.length===1&&faces[0].status==='loaded','self-hosted-persian-font');
    }
    check(getComputedStyle(document.documentElement).fontFamily.includes('Vazirmatn'),'persian-font-family');
    id('language').click();
    check(document.documentElement.dir==='ltr','english');
    const t='F'.repeat(43);submit(t);await wait(()=>id('policy').textContent==='Active');
    check(id('used').textContent==='500 MB'&&id('remaining').textContent==='1.5 GB','byte-units');
    check(id('used').querySelector('bdi').dir==='ltr'&&id('remaining').querySelector('bdi').dir==='ltr','number-unit-bidi');
    check(!id('exactUsage').hidden&&id('exactUsed').textContent.includes('500,000,000'),'exact-byte-details');
    check(id('accountingNote').hidden && id('meter').value===25,'complete-accounting');
    check(id('upload').textContent.includes('100') && id('downloadUsage').textContent.includes('400') && id('splitNote').hidden && id('usagePercent').textContent.includes('25%'),'directional-and-percent');
    id('refresh').click();await wait(()=>!id('accountingNote').hidden);
    check(id('usageTitle').textContent==='Total measured (minimum)' && id('used').textContent.includes('500 MB'),'recorded-lower-bound');
    check(id('used').querySelector('.minimum-marker').textContent==='At least'&&id('exactUsed').textContent.includes('500,000,000'),'compact-minimum-exact-preserved');
    check(id('accountingNote').textContent.includes('Actual usage may be higher') && id('accountingNote').textContent.includes('last session ended at expiry'),'uncertain-english');
    check(id('balanceTitle').textContent.includes('reported by server') && id('remaining').textContent.includes('100') && id('meter').value===95,'server-reported-allowance');
    check(id('upload').textContent.includes('At least') && id('downloadUsage').textContent.includes('At least') && !id('heldNote').hidden && id('usagePercent').textContent.includes('25%'),'uncertain-directional-separate-from-held');
    id('language').click();check(id('accountingNote').textContent.includes('مصرف واقعی ممکن است بیشتر باشد') && id('usageTitle').textContent==='کل مصرف اندازه‌گیری‌شده (حداقل)','uncertain-persian');
    check(id('used').querySelector('bdi').textContent.endsWith(' MB'),'persian-unit-order');
    check(id('used').getBoundingClientRect().width<=id('used').parentElement.clientWidth&&id('used').scrollWidth<=id('used').clientWidth,'usage-no-clipping');
    id('language').click();id('refresh').click();await wait(()=>id('meter').hidden);
    check(id('remaining').textContent==='Unlimited' && !id('accountingNote').hidden && !id('accountingNote').textContent.includes('fixture-reason'),'uncertain-unlimited');
    check(id('usagePercent').hidden && id('splitNote').hidden,'unlimited-with-split');
    check(id('used').querySelector('bdi').textContent==='1.05 GB','lower-bound-rounded-down');
    check(id('exactUsed').textContent.includes('1,059,999,999'),'minimum-exact-large-counter');
    id('refresh').click();await wait(()=>id('accountingNote').hidden);check(id('usageTitle').textContent==='Total measured' && id('meter').value===25,'uncertainty-cleared');
    check(!id('timeNote').hidden && id('timeNote').textContent.includes('administrator') && id('expires').textContent==='—','time-review-independent');
    check(id('upload').textContent==='Unknown' && id('downloadUsage').textContent==='Unknown' && !id('splitNote').hidden,'legacy-split-fallback');
    id('language').click();check(id('timeNote').textContent.includes('مدیر باید مدت اعتبار') && id('accountingNote').hidden,'time-review-persian');
    id('language').click();id('refresh').click();await wait(()=>id('timeNote').hidden);
    check(!id('timeNote').textContent && id('expires').textContent==='From first use','time-review-cleared');
    check(!id('secret').value&&!document.documentElement.outerHTML.includes(t),'secret-display');
    check(id('elapsedTime').textContent.includes('0') && id('remainingTime').textContent.includes('1 day'),'server-validity');
    check(!id('timeMeter').hidden && id('timeMeter').max===86400 && id('timeMeter').value===0,'validity-meter');
    check(id('activityState').textContent==='Recent traffic' && id('enforcementState').textContent==='Ready','activity-separate');
    check(!id('directionChart').hasAttribute('hidden') && getComputedStyle(id('directionChart')).display!=='none' && Number(id('directionUp').getAttribute('width'))===60,'directional-chart');
    check(id('profileLabel').textContent==='Fixture subscription · Android','profile-identity');
    const shareURL=location.origin+'/s/'+t+'/profile.json';
    id('shareOpen').click();
    check(id('shareDialog').open && id('shareActions').hidden && !id('shareLink').value,'sharing-concealed');
    check(!id('localShareNote').hidden && !id('nativeShare'),'loopback-sharing-warning');
    id('shareConfirm').click();check(!id('shareActions').hidden && id('shareLink').type==='password' && id('shareLink').value===shareURL,'share-consent');
    id('revealShare').click();check(id('shareLink').type==='text','reveal-link');
    id('showShareQR').click();await wait(()=>!id('shareCanvas').hidden);
    const canvas=id('shareCanvas'), pixels=canvas.getContext('2d').getImageData(0,0,canvas.width,canvas.height).data;
    const gray=new Uint8ClampedArray(canvas.width*canvas.height);
    for(let i=0;i<gray.length;i++)gray[i]=pixels[i*4];
    const z=window.ZXing, decoded=new z.QRCodeReader().decode(new z.BinaryBitmap(new z.HybridBinarizer(new z.RGBLuminanceSource(gray,canvas.width,canvas.height)))).getText();
    const nativeLink='sing-box://import-remote-profile?url='+encodeURIComponent(shareURL)+'#ByNet';
    check(decoded===nativeLink&&new URL(decoded).searchParams.get('url')===shareURL,'qr-roundtrip');
    const qrPNG=await new Promise(r=>canvas.toBlob(r,'image/png'));
    let transfer, filename;
    const originalCreate=URL.createObjectURL;
    URL.createObjectURL=function(blob){transfer=blob;return originalCreate.call(URL,blob);};
    HTMLAnchorElement.prototype.click=function(){filename=this.download;};
    id('saveShareFile').click();
    await wait(()=>filename==='bynet-profile.json');
    const transferText=await transfer.text();
    const exported=JSON.parse(transferText);
    check(JSON.stringify(exported)===JSON.stringify({inbounds:[{type:'tun'}],outbounds:[{type:'vless'}]}),'native-profile-download');
    check(id('shareFeedback').textContent.includes('Use the same profile URL or QR'),'file-account-distinction');
    id('closeShare').click();check(!id('shareDialog').open&&!id('shareLink').value&&id('shareCanvas').hidden,'sharing-cleared');
    URL.createObjectURL=originalCreate;
    id('clear').click();
    id('scan').click();input('image',[new File([qrPNG],'bynet-subscription.png',{type:'image/png'})]);
    await wait(()=>!id('qrDialog').open&&id('policy').textContent==='Active');
    check(!id('shareOpen').disabled&&!document.documentElement.outerHTML.includes(t),'native-qr-image-import');
    id('clear').click();
    // Legacy HTTPS QR and native URI paste use the same validated import path.
    check(window.ByNetQR.load(shareURL),'legacy-qr-import');
    await wait(()=>id('policy').textContent==='Active');
    id('clear').click();submit(nativeLink);await wait(()=>id('policy').textContent==='Active');
    id('clear').click();
    input('file',[new File([JSON.stringify({format:'bynet-subscription-v1',subscription_url:shareURL})],'bynet-subscription.json')]);
    await wait(()=>id('policy').textContent==='Active');
    check(id('used').textContent.includes('500') && !id('shareOpen').disabled,'portable-account-restored');
    id('shareOpen').click();id('shareConfirm').click();id('clear').click();
    check(!id('shareDialog').open&&!id('shareLink').value&&id('shareActions').hidden,'clear-closes-share');
    submit(t);await wait(()=>id('policy').textContent==='Active');
    let destination, download;
    HTMLAnchorElement.prototype.click=function(){if(this.protocol==='sing-box:') destination=this.href;else download=this.download;};
    id('handoff').click();check(destination==='sing-box://import-remote-profile?url='+encodeURIComponent(location.origin+'/s/'+t+'/profile.json')+'#ByNet','native-handoff');
    id('download').click();await wait(()=>download==='bynet-profile.json');
    id('clear').click();submit('http://nonlocal.invalid/s/'+t+'/profile.json');
    check(id('feedback').textContent.includes('valid ByNet'),'http-rejection');
    submit('https://other.invalid/s/'+t+'/profile.json');check(id('feedback').textContent.includes('different server')&&id('download').disabled,'origin-scope');
    id('clear').click();
    for(const bad of [
        'sing-box://import-remote-profile?url=%ZZ#ByNet',
        nativeLink.replace('#ByNet','&url='+encodeURIComponent(shareURL)+'#ByNet'),
        'sing-box://import-remote-profile?url='+encodeURIComponent(nativeLink)+'#ByNet',
        'sing-box://import-remote-profile?url='+encodeURIComponent('javascript:alert(1)')+'#ByNet',
        'sing-box://import-remote-profile?url='+encodeURIComponent(shareURL+'?x=1')+'#ByNet',
        'sing-box://other?url='+encodeURIComponent(shareURL)+'#ByNet',
        'sing-box://import-remote-profile?url='+encodeURIComponent(t)+'#ByNet',
        'sing-box://import-remote-profile?url='+encodeURIComponent(shareURL+'#x')+'#ByNet',
    ])check(!window.ByNetQR.load(bad),'native-invalid-rejected');
    submit('sing-box://import-remote-profile?url='+encodeURIComponent('https://other.invalid/s/'+t+'/profile.json')+'#ByNet');
    check(id('feedback').textContent.includes('different server')&&id('download').disabled,'native-origin-scope');
    input('file',[new File([transferText],'bynet-profile.json')]);
    await wait(()=>id('policy').textContent==='Local file');check(id('handoff').disabled&&!id('download').disabled&&id('used').textContent==='—','local-without-account');
    check(id('shareOpen').disabled,'raw-file-not-account');
    input('file',[new File([new Uint8Array(262145)],'large.json')]);await wait(()=>id('feedback').textContent.includes('256 KiB'));
    id('clear').click();submit('X'.repeat(43));await wait(()=>id('feedback').textContent.includes('rejected'));check(id('used').textContent==='—','unauthorized');
    check(id('shareOpen').disabled,'unauthorized-no-sharing');
    id('clear').click();check(!localStorage.length&&!sessionStorage.length&&id('clear').hidden,'end-session');
    check(document.documentElement.scrollWidth<=innerWidth,'mobile-overflow');
  }catch(e){result=e.message;}
  await fetch('/fixture/result/'+(/^[a-z-]{1,60}$/.test(result)?result:'failed'),{cache:'no-store'});
});
"""

TYPOGRAPHY_WORKFLOW = """
window.addEventListener('DOMContentLoaded',async()=>{
    const id=s=>document.getElementById(s);
    function check(v,label){if(!v)throw Error(label);}
    const wait=async(f)=>{for(let i=0;i<200;i++){if(f())return;await new Promise(r=>setTimeout(r,10));}throw Error('timeout');};
    let result='pass';
    try{
        check(innerWidth===Number(frameElement.getAttribute('width')),'actual-viewport-width');
        for(const weight of [400,600,700]) {
            const faces=await document.fonts.load(weight+' 16px Vazirmatn','پروفایل ۱۲۳');
            check(faces.length===1&&faces[0].status==='loaded','self-hosted-font');
        }
        id('secret').value='F'.repeat(43);id('importForm').requestSubmit();
        await wait(()=>!id('exactUsage').hidden);
        id('refresh').click();await wait(()=>!id('accountingNote').hidden);
        id('refresh').click();await wait(()=>id('meter').hidden);
        check(id('used').querySelector('bdi').textContent.endsWith(' GB'),'compact-gigabytes');
        const noClip=()=>{
            check(document.documentElement.scrollWidth<=innerWidth,'viewport-overflow');
            for(const name of ['used','upload','downloadUsage','remaining','exactUsed','exactUpload','exactDownload']){
                const el=id(name);if(el.offsetWidth)check(el.scrollWidth<=el.clientWidth+1,'value-overflow');
            }
            const card=document.querySelector('.account');
            check(card.scrollWidth<=card.clientWidth+1,'card-overflow');
        };
        noClip();id('exactUsage').open=true;noClip();
        id('language').click();check(id('used').querySelector('bdi').textContent==='1.05 GB','lower-bound-rounded-down');
        noClip();
        id('clear').click();check(id('exactUsage').hidden&&!id('exactUsage').open,'exact-details-cleared');
    }catch(e){result=e.message;}
    await fetch('/fixture/result/'+(/^[a-z-]{1,60}$/.test(result)?result:'failed'),{cache:'no-store'});
});
"""

POLL_WORKFLOW = """
window.addEventListener('DOMContentLoaded',async()=>{
  const id=s=>document.getElementById(s);
  function check(v,label){if(!v)throw Error(label);}
  const delay=ms=>new Promise(r=>setTimeout(r,ms));
  const wait=async(f)=>{for(let i=0;i<250;i++){if(f())return;await delay(10);}throw Error('timeout');};
  const calls=[];
  const nativeFetch=window.fetch;
  window.fetch=(url,options)=>{
    if(url==='/v1/client/status')calls.push(options.headers.Authorization);
    return nativeFetch(url,options);
  };
  // Speed up only the explicit production poll interval, not request timeouts.
  const realTimeout=window.setTimeout.bind(window);
  window.setTimeout=(fn,ms,...args)=>realTimeout(fn,ms===30000?70:ms,...args);
  let result='pass';
  try {
    id('language').click();
    id('secret').value='F'.repeat(43);id('importForm').requestSubmit();
    await wait(()=>id('policy').textContent==='Active');
    await wait(()=>calls.length>=2);
    check(calls.every(v=>v==='Bearer '+'F'.repeat(43)),'same-account-poll');
    id('clear').click(); const count=calls.length;await delay(250);
    check(calls.length===count,'poll-stopped-on-clear');
    id('secret').value='X'.repeat(43);id('importForm').requestSubmit();
    await wait(()=>id('feedback').textContent.includes('rejected'));
    const rejected=calls.length;await delay(250);
    check(calls.length===rejected,'poll-stopped-on-auth-error');
    id('clear').click();
    id('secret').value='F'.repeat(43);id('importForm').requestSubmit();
    await wait(()=>id('policy').textContent==='Active');
    Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
    document.dispatchEvent(new Event('visibilitychange'));const hidden=calls.length;await delay(250);
    check(calls.length===hidden,'poll-stopped-when-hidden');
    Object.defineProperty(document,'hidden',{configurable:true,get:()=>false});
    document.dispatchEvent(new Event('visibilitychange'));await wait(()=>calls.length>hidden);
    id('clear').click();
  } catch(e) {result=e.message;}
  await fetch('/fixture/result/'+(/^[a-z-]{1,60}$/.test(result)?result:'failed'),{cache:'no-store'});
});
"""

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, code, data, kind):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        viewport = re.fullmatch(r"/fixture/viewport/(320|390|1280)", self.path)
        if viewport:
            width = viewport.group(1)
            html = ('<!doctype html><meta charset="utf-8"><style>body{margin:0}iframe{display:block;border:0}</style>'
                    '<iframe src="/app/" width="' + width + '" height="844"></iframe>')
            return self.send(200, html.encode(), "text/html")
        if self.path == "/fixture/wait.png":
            # Keep the document's load event pending until the browser has
            # exercised the actual API and reported the result on wall time.
            self.server.done.wait(20)
            return self.send(200, (CLIENT / "icon-192.png").read_bytes(), "image/png")
        outcome = re.fullmatch(r"/fixture/result/([a-z-]{1,60})", self.path)
        if outcome:
            self.send(200, b"{}", "application/json")
            self.server.outcome = outcome.group(1)
            self.server.done.set()
            return
        if self.path == "/fixture.js":
            return self.send(200, self.server.workflow.encode(), "text/javascript")
        if self.path in {"/v1/client/status", "/v1/client/profile"}:
            self.server.calls.append(self.path)
            if self.headers.get("Authorization") != "Bearer " + TOKEN:
                return self.send(401, b"{}", "application/json")
            data = PROFILE if self.path.endswith("/profile") else {
                "status": "active", "used_bytes": 500_000_000, "quota_bytes": 2_000_000_000,
                "remaining_bytes": 1_500_000_000, "expires_at": None, "validity_seconds": 86400,
                "activated_at": None, "upload_bytes": 100_000_000, "download_bytes": 400_000_000}
            if self.path.endswith("/status"):
                data.update(label="Fixture subscription",platform="android",validity_state="awaiting_first_use",validity_elapsed_seconds=0,
                            validity_remaining_seconds=86400,observed_at="2026-12-04T13:00:00Z",
                            activity_state="recent_traffic",enforcement="available",tunnel_state="unknown")
                self.server.status_reads += 1
                if self.server.status_reads == 2:
                    # Server has reserved capacity. Measured traffic alone would show 25%, not 95%.
                    data.update(accounting_uncertain=True, last_stop_reason="expired", remaining_bytes=100_000_000, reserved_bytes=1_400_000_000)
                elif self.server.status_reads == 3:
                    data.update(accounting_uncertain=True, last_stop_reason="fixture-reason", quota_bytes=None, remaining_bytes=None, used_bytes=1_059_999_999, upload_bytes=12_345_678, download_bytes=1_047_654_321)
                elif self.server.status_reads == 4:
                    data.update(time_uncertain=True, accounting_uncertain=False)
                    data.pop("upload_bytes"); data.pop("download_bytes")
                elif self.server.status_reads == 5:
                    data.update(time_uncertain=False)
            return self.send(200, json.dumps(data).encode(), "application/json")
        if self.path.startswith("/app/"):
            name = self.path[5:] or "index.html"
            target = CLIENT / name
            if re.fullmatch(r"[a-z0-9.-]+", name) and target.is_file():
                data = target.read_bytes()
                if name == "index.html":
                    data = data.replace(b"</body>", b'<img hidden alt="" src="/fixture/wait.png"><script src="/fixture.js"></script></body>')
                return self.send(200, data, MIME[target.suffix])
        if TOKEN in self.path:
            self.server.leaked = True
        self.send(404, b"{}", "application/json")


class UserPortal(unittest.TestCase):
    def test_asset_boundary(self):
        worker = (CLIENT / "sw.js").read_text()
        paths = re.findall(r"'(/app/[^']*)'", worker)
        self.assertEqual(len(paths), 12)
        for p in paths:
            self.assertTrue((CLIENT / (p[5:] or "index.html")).is_file())
        self.assertNotRegex(worker, r"/(?:v1|s)/")
        self.assertIn("req.headers.has('Authorization')", worker)
        self.assertIn("url.search", worker)
        js = (CLIENT / "portal.js").read_text()
        self.assertNotRegex(js, r"\b(?:localStorage|sessionStorage|indexedDB|console|innerHTML)\b")
        self.assertEqual(json.loads((CLIENT / "manifest.webmanifest").read_text())["scope"], "/app/")

    @unittest.skipUnless(CHROME, "headless Chrome or Chromium unavailable")
    def test_browser_workflow(self):
        self.browser_workflow(WORKFLOW, expect_profile=True)

    @unittest.skipUnless(CHROME, "headless Chrome or Chromium unavailable")
    def test_automatic_polling_workflow(self):
        self.browser_workflow(POLL_WORKFLOW, expect_profile=False)

    @unittest.skipUnless(CHROME, "headless Chrome or Chromium unavailable")
    def test_typography_at_actual_mobile_and_desktop_widths(self):
        for width in (320, 390, 1280):
            with self.subTest(width=width):
                self.browser_workflow(TYPOGRAPHY_WORKFLOW, expect_profile=False, viewport=width)

    def browser_workflow(self, workflow, expect_profile, viewport=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        server.calls, server.leaked, server.status_reads = [], False, 0
        server.workflow = workflow
        server.done, server.outcome = threading.Event(), None
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as browser:
            path = "/fixture/viewport/" + str(viewport) if viewport else "/app/"
            args = [CHROME, "--headless=new", "--disable-background-networking", "--disable-sync",
                    "--disable-extensions", "--disable-component-update", "--no-first-run",
                    "--no-default-browser-check", "--disable-default-apps", "--window-size=1360,960" if viewport else "--window-size=390,844",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--user-data-dir=" + browser,
                    "--dump-dom", f"http://127.0.0.1:{server.server_port}{path}"]
            result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(server.done.is_set(), "Browser did not finish the synthetic portal workflow")
        self.assertEqual(server.outcome, "pass")
        self.assertFalse(server.leaked)
        if expect_profile:
            self.assertIn("/v1/client/profile", server.calls)
        else:
            self.assertNotIn("/v1/client/profile", server.calls)

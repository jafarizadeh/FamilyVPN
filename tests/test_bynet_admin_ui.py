"""Offline browser checks for the private ByNet dashboard (no HTTP listener)."""
from html.parser import HTMLParser
import base64
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


STATIC = Path(__file__).resolve().parents[1] / "backend" / "static"
BROWSER = (shutil.which("google-chrome") or shutil.which("chromium")
           or shutil.which("chromium-browser"))


class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.attrs = []

    def handle_starttag(self, tag, attrs):
        self.attrs.append((tag, dict(attrs)))


class AdminInterface(unittest.TestCase):
    def test_assets_and_localization(self):
        dom = Markup()
        dom.feed((STATIC / "index.html").read_text())
        scripts = [a["src"] for tag, a in dom.attrs if tag == "script"]
        styles = [a["href"] for tag, a in dom.attrs if tag == "link"]
        self.assertEqual(scripts, ["/app/zxing.min.js", "/static/bynet.js"])
        self.assertEqual(styles, ["/static/bynet.css"])
        markup_ids = [a["id"] for _, a in dom.attrs if "id" in a]
        self.assertEqual(len(markup_ids), len(set(markup_ids)))
        js = (STATIC / "bynet.js").read_text()
        self.assertLessEqual(set(re.findall(r'\$\("([A-Za-z]+)"\)', js)), set(markup_ids))
        for _, attrs in dom.attrs:
            for name in ("data-i", "data-ph", "data-aria"):
                if name in attrs:
                    self.assertRegex(js, rf'\b{re.escape(attrs[name])}:\["[^"]+",\s*"[^"]+"\]')
        self.assertNotRegex(js, r'\b(?:localStorage|sessionStorage|indexedDB|console|innerHTML|outerHTML)\b')
        self.assertNotIn("document.cookie", js)

    @unittest.skipUnless(BROWSER, "Headless Chrome or Chromium unavailable")
    def test_offline_browser_workflow(self):
        self.browser_workflow("1280,900")

    @unittest.skipUnless(BROWSER, "Headless Chrome or Chromium unavailable")
    def test_narrow_browser_workflow(self):
        self.browser_workflow("390,844")

    def browser_workflow(self, viewport):
        # The real dashboard runs in an isolated file document with a synthetic
        # fetch boundary. All assertions use the same DOM actions as an operator.
        template = (STATIC / "index.html").read_text()
        js = (STATIC / "bynet.js").read_text()
        css = (STATIC / "bynet.css").read_text()
        # The offline file harness has no /app/ listener. Embed the very
        # same reviewed webfont bytes solely in the test document.
        for font in (STATIC / "client").glob("vazirmatn-*.woff2"):
            css = css.replace("/app/" + font.name,
                              "data:font/woff2;base64," + base64.b64encode(font.read_bytes()).decode())
        template = template.replace('<link rel="stylesheet" href="/static/bynet.css">',
                                    '<style>' + css + '</style>')
        template = template.replace('<script defer src="/app/zxing.min.js"></script>', '')
        template = template.replace('<script defer src="/static/bynet.js"></script>', '')
        qr = (STATIC / "client" / "zxing.min.js").read_text()
        template = template.replace('</body>', '<script>' + FIXTURE + '</script><script>'
                                    + qr + '</script><script>' + js + '</script><script>' + WORKFLOW + '</script></body>')
        with tempfile.TemporaryDirectory(dir=STATIC.parents[1], prefix=".bynet-ui-test-") as temp:
            path = Path(temp) / "offline.html"
            path.write_text(template)
            command = [BROWSER, "--headless=new", "--disable-background-networking",
                       "--disable-sync", "--disable-extensions", "--disable-component-update",
                       "--no-first-run", "--no-default-browser-check", "--disable-default-apps",
                       "--host-resolver-rules=MAP * ~NOTFOUND",
                       "--user-data-dir=" + str(Path(temp) / "browser"),
                       "--window-size=" + viewport, "--virtual-time-budget=2500", "--dump-dom", path.as_uri()]
            result = subprocess.run(command, capture_output=True, timeout=30, check=False)
            # Never include the page dump or a browser profile in test logs.
            match = re.search(rb'<output id="outcome">([^<]+)</output>', result.stdout)
            self.assertEqual(result.returncode, 0, "Headless browser failed to run")
            self.assertIsNotNone(match, "Missing browser smoke-test result")
            self.assertEqual(match.group(1).decode(), "pass")


FIXTURE = r"""
const keys = {admin:"S".repeat(43), password:"Fixture personal password", device:"D".repeat(43), next:"N".repeat(43)};
const base = "/v1/admin/devices", calls = [], payloads = [], observations = {};
const profileJSON=JSON.stringify({inbounds:[{type:"tun"}],outbounds:[{type:"vless",tag:"fixture"}]});
const profileURL=token=>"https://example.invalid/s/"+token+"/profile.json";
let bandwidthFixture = null, bandwidthLost = false, bandwidthWrites = 0;
let list = [], failList = false, loseMutation = false, unauthorized = false, recoverable=true, issuedToken=keys.device;
let historyFail = false, historyInvalid = false, historyDelayed = false, historyRelease = null;
const intervalBase=1800000000;
const historyFixture={state:"sampled",observed_at_unix:intervalBase+180,source_available:true,device_observation_available:true,history_incomplete:true,truncated:false,
  intervals:[
    {start_unix:intervalBase+120,end_unix:intervalBase+180,upload_bytes:7,download_bytes:13,evidence:"activity_observed",reasons:[]},
    {start_unix:intervalBase+60,end_unix:intervalBase+120,upload_bytes:null,download_bytes:null,evidence:"unknown",reasons:["sample_gap"]},
    {start_unix:intervalBase,end_unix:intervalBase+60,upload_bytes:0,download_bytes:0,evidence:"no_observed_traffic",reasons:[]}]};
function check(condition, message) { if (!condition) throw new Error(message); }
const response = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{"Content-Type":"application/json"}});
window.fetch = async (path, opts) => {
  if (path === "/v1/admin/login") {
    check(opts.method==="POST" && !opts.headers.Authorization && opts.cache==="no-store" && opts.redirect==="error","password login boundary");
    return JSON.parse(opts.body).password===keys.password ? response({session_token:keys.admin,expires_in:3600}) : response({},401);
  }
  if (path === "/v1/admin/logout") {
    check(opts.method==="POST" && opts.headers.Authorization==="Bearer "+keys.admin,"session logout");
    observations.signedOut=true;return response({signed_out:true});
  }
  if (path === "/v1/admin/bandwidth") {
    if (unauthorized || opts.headers.Authorization !== "Bearer " + keys.admin) return response({},401);
    if (opts.method === "POST") {
      bandwidthWrites++;
      if (bandwidthLost) throw new TypeError("fixture lost bandwidth reply");
      const data = JSON.parse(opts.body);
      bandwidthFixture = data.mode === "unlimited" ? {mode:"unlimited",mbps:null,remaining_seconds:null} :
        {mode:"capped",mbps:data.mbps,remaining_seconds:data.minutes * 60};
    }
    return bandwidthFixture ? response(bandwidthFixture) : response({},404);
  }
  check(path.startsWith(base), "unexpected path");
  check(!Object.values(keys).some(k => path.includes(k)), "secret in URL");
  check(opts.cache === "no-store" && opts.redirect === "error" && opts.credentials === "omit", "request policy");
  const method = opts.method;
  calls.push([method,path]);
  if (unauthorized || opts.headers.Authorization !== "Bearer " + keys.admin) return response({},401);
  if (method === "GET" && path === base) {
    if (failList) throw new TypeError("fixture offline");
    return response({devices:list});
  }
  const data = opts.body ? JSON.parse(opts.body) : null;
  if (method === "POST") { payloads.push(data); observations.lastWrite = opts.body; }
  if (method === "POST" && path === base) {
    list = [{...data,id:"fixture-id",status:"active",used_bytes:20,remaining_bytes:80,
      online:false,enforcement:"pending",activated_at:null,last_seen_at:null,created_at:"2026-01-01T10:00:00Z"}];
    issuedToken=keys.device;recoverable=true;
    return response({device:list[0],client_token:issuedToken,subscription_url:"https://example.invalid/s/"+issuedToken+"/profile.json",status_url:null},201);
  }
  if(method==="GET" && path===base+"/fixture-id/history") {
    if(historyDelayed) await new Promise(resolve=>{historyRelease=resolve;});
    if(historyFail) return response({},503);
    if(historyInvalid) return response({...historyFixture,intervals:[{...historyFixture.intervals[0],upload_bytes:-1}]});
    return response(historyFixture);
  }
  if(method==="GET" && path===base+"/fixture-other/history") return response({state:"no_observations",observed_at_unix:null,source_available:null,device_observation_available:null,history_incomplete:null,truncated:false,intervals:[]});
  const action = path.slice((base+"/fixture-id/").length);
  check(path === base+"/fixture-id/"+action,"device route");
  if (method === "GET" && action === "subscription") {
    return recoverable ? response({device:list[0],client_token:issuedToken,subscription_url:"https://example.invalid/s/"+issuedToken+"/profile.json",status_url:null}) :
      response({error:{code:"subscription_legacy"}},409);
  }
  if (method === "GET" && action === "profile") return new Response(profileJSON, {headers:{"Content-Disposition":"attachment; filename=profile.json"}});
  if (method !== "POST") throw new Error("unexpected method");
  if (action === "disable") list[0].status = "disabled";
  else if (action === "enable") list[0].status = "active";
  else if (action === "endpoint-mode") { Object.assign(list[0],data); }
  else if (action === "renew") { Object.assign(list[0],data); if (data.reset_usage) list[0].used_bytes = 0; }
  else if (action === "revoke") list[0].status = "revoked";
  else if (action === "rotate-token") {
    if (loseMutation) throw new TypeError("fixture lost response");
    issuedToken=keys.next;recoverable=true;
    return response({device:list[0],client_token:keys.next,subscription_url:"https://example.invalid/s/"+keys.next+"/profile.json",status_url:null});
  }
  else throw new Error("unexpected device action");
  return response(list[0]);
};
HTMLAnchorElement.prototype.click = function() { observations.download = this.download; };
"""

WORKFLOW = r"""
(async () => {
  const id = s => document.getElementById(s);
  const wait = () => new Promise(resolve => setTimeout(resolve,2));
  const waitBandwidth = async predicate => {
    for(let i=0;i<80;i++) {
      if(predicate()) return;
      await new Promise(resolve => setTimeout(resolve,5));
    }
  };
  const byteText = n => new Intl.NumberFormat("en-GB",{style:"unit",unit:"byte",unitDisplay:"short",maximumFractionDigits:2}).format(n);
  const openDevice = () => id("rows").querySelector("button").click();
  const action = s => id("modalBody").querySelector('[data-action="'+s+'"]').click();
  const dispose = () => id("closeDialog").click();
  const confirm = () => id("modalBody").querySelector(".danger").click();
  const enter = (name,value) => { id("field-"+name).value = value; };
  const submit = () => id("modalBody").querySelector("form").requestSubmit();
  check(document.documentElement.dir === "rtl","default locale");
  for(const weight of [400,600,700]) {
    const faces=await document.fonts.load(weight+' 16px Vazirmatn',"پروفایل ۱۲۳");
    check(faces.length===1&&faces[0].status==="loaded","bundled admin font");
  }
  id("language").click();
  check(document.documentElement.lang === "en" && document.documentElement.dir === "ltr","English toggle");
  id("secret").value = "bad"; id("loginForm").requestSubmit(); await wait();
  check(id("dashboard").hidden && id("loginMessage").textContent.includes("rejected"),"rejected login");
  id("secret").value = keys.password; id("loginForm").requestSubmit(); await wait();
  check(!id("dashboard").hidden && !id("empty").hidden && !id("secret").value,"authenticated empty state");
  check(id("bandwidthStatus").textContent.includes("unavailable") && id("bandwidthApply").disabled,"old relay fallback");
  bandwidthFixture = {mode:"unlimited",mbps:null,remaining_seconds:null};
  id("refresh").click(); await waitBandwidth(()=>id("bandwidthStatus").textContent.includes("Unlimited") && !id("bandwidthApply").disabled);
  check(id("bandwidthStatus").textContent.includes("Unlimited") && !id("bandwidthApply").disabled,"confirmed unlimited");
  id("bandwidthMode").value = "capped"; id("bandwidthMbps").value = "7"; id("bandwidthMinutes").value = "3";
  id("bandwidthForm").requestSubmit(); await waitBandwidth(()=>id("bandwidthStatus").textContent.includes("7 Mbps"));
  check(id("bandwidthStatus").textContent.includes("7 Mbps") && id("bandwidthStatus").textContent.includes("expiry"),"confirmed cap expiry");
  id("language").click(); check(id("bandwidthStatus").textContent.includes("تأییدشده"),"Persian bandwidth"); id("language").click();
  id("bandwidthRestore").click(); await waitBandwidth(()=>id("bandwidthStatus").textContent.includes("Unlimited") && !id("bandwidthApply").disabled);
  check(id("bandwidthStatus").textContent.includes("Unlimited"),"confirmed restore");
  bandwidthLost = true; id("bandwidthForm").requestSubmit(); await waitBandwidth(()=>id("bandwidthStatus").textContent.includes("unknown"));
  check(id("bandwidthStatus").textContent.includes("unknown") && id("bandwidthApply").disabled,"unknown write outcome");
  check(bandwidthWrites === 3,"no bandwidth write retry");
  bandwidthLost = false; id("refresh").click(); await waitBandwidth(()=>id("bandwidthStatus").textContent.includes("Unlimited") && !id("bandwidthApply").disabled);
  check(id("bandwidthStatus").textContent.includes("Unlimited"),"read recovers bandwidth status");
  id("newDevice").click();
  const unsafeLabel = "<img onerror=alert(1)>";
  enter("label",unsafeLabel); enter("owner_label","Fixture"); enter("core_version","1.12.0");
  check(id("field-endpoint_mode").value==="default","domain default");
  enter("endpoint_mode","direct_ip");submit();await wait();
  check(payloads.length===0,"direct IP requires supported core");
  enter("core_version","1.14.7");
  check(id("field-quota_gb").parentElement.textContent.includes("GB") && id("field-validity_days").parentElement.textContent.includes("days"),"GB and day inputs");
  enter("quota_gb","0.000000100"); enter("validity_days","0.041666667"); submit(); await wait();
  check(id("field-subscription").type === "password" && id("field-subscription").value === profileURL(keys.device),"one-time issuance");
  dispose();
  check(!id("field-subscription") && !id("rows").querySelector("img") && id("rows").textContent.includes(unsafeLabel),"safe label rendering");
  check(payloads[0].quota_bytes === 100 && payloads[0].expires_at === null && payloads[0].validity_seconds === 3600,"create policy");
  check(payloads[0].endpoint_mode==="direct_ip" && id("rows").textContent.includes("Direct IP (trial)"),"managed direct IP creation");
  openDevice();action("endpointChange");
  check(id("field-endpoint_mode").value==="direct_ip","persisted mode shown");
  enter("endpoint_mode","default");submit();await wait();
  check(payloads.at(-1).endpoint_mode==="default"&&Object.keys(payloads.at(-1)).length===1,"delivery-only mode change");
  check(list[0].used_bytes===20&&list[0].quota_bytes===100,"mode switch preserves quota");
  check(id("rows").textContent.includes("Server default (domain)"),"default mode shown");
  openDevice();action("endpointChange");enter("endpoint_mode","direct_ip");submit();await wait();
  check(id("rows").textContent.includes("Direct IP (trial)"),"switch back to trial");
  const writesBeforeRecovery=payloads.length;
  openDevice();action("subscriptionAccess");await wait();
  check(id("field-subscription").value===profileURL(keys.device)&&id("field-subscription").type==="password","reopen identical subscription");
  check(payloads.length===writesBeforeRecovery,"retrieval makes no policy write");
  dispose();openDevice();action("subscriptionAccess");await wait();
  check(id("field-subscription").value===profileURL(keys.device),"repeat retrieval same token");
  dispose();recoverable=false;openDevice();action("subscriptionAccess");await wait();
  check(id("modalMessage").textContent.includes("hash-only") && !id("field-subscription"),"legacy link cannot be recovered");
  dispose();recoverable=true;
  check(id("rows").textContent.includes("Upload · Unknown") && id("rows").textContent.includes("Download · Unknown"),"older API list fallback");
  openDevice(); check(id("modalBody").textContent.includes("Directional breakdown unavailable"),"older API detail fallback"); dispose();
  check(id("rows").textContent.includes("Activity unknown"),"unavailable enforcement must not mean offline");
  Object.assign(list[0],{enforcement:"available",online:false}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("No recent traffic") && !id("rows").textContent.includes("Offline"),"idle is not disconnected");
  Object.assign(list[0],{online:true,last_seen_at:"2026-01-01T10:01:00Z"}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("Recent traffic") && id("onlineCount").textContent === "1","authenticated recent activity");
  Object.assign(list[0],{accounting_uncertain:true}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("Activity unknown") && id("onlineCount").textContent === "0","uncertainty suppresses presence claim");
  Object.assign(list[0],{accounting_uncertain:false,online:false,enforcement:"pending",last_seen_at:null});
  Object.assign(list[0],{upload_bytes:7,download_bytes:13}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("Upload · " + byteText(7)) && id("rows").textContent.includes("Download · " + byteText(13)) &&
    id("rows").textContent.includes("Total measured · " + byteText(20)) && id("rows").textContent.includes("Quota · " + byteText(100)),"directional list");
  Object.assign(list[0],{validity_state:"running",validity_elapsed_seconds:900,validity_remaining_seconds:2700,observed_at:"2027-01-15T08:03:00Z"});
  list.push({...list[0],id:"fixture-other",label:"Second account",owner_label:"Other",used_bytes:0,remaining_bytes:100,upload_bytes:0,download_bytes:0});
  id("refresh").click();await wait();
  check(id("rows").children.length===2,"all accounts shown");
  id("rows").children[0].querySelector("h3").click();
  check(id("dialog").open && id("dialog").classList.contains("account-detail"),"entire row opens graphic detail");
  check(id("modalBody").querySelectorAll(".metric-grid .metric").length===4,"four usage cards");
  check(id("modalBody").querySelector(".split-note").hidden && id("modalBody").querySelector(".split-chart"),"known detail split graphic");
  check(id("modalBody").querySelector(".time-meter").value===900 && id("modalBody").querySelector(".time-meter").max===3600,"server validity graphic");
  check(id("modalBody").textContent.includes("Phone tunnel state is unknown"),"no false tunnel claim");
  await waitBandwidth(()=>id("modalBody").querySelector(".traffic-chart"));
  check(id("modalBody").querySelector(".traffic-chart .unknown-fill") && id("modalBody").querySelector(".traffic-chart .idle-fill"),"unknown distinct from zero");
  check(id("modalBody").querySelectorAll(".history-table tbody tr").length===3,"all intervals visible");
  id("modalBody").querySelector(".history-more").open=true;
  check(id("dialog").scrollWidth<=id("dialog").clientWidth+1,"detail fits viewport");
  check(document.documentElement.scrollWidth<=document.documentElement.clientWidth,"directory fits viewport");
  const historyRefresh=()=>id("modalBody").querySelector(".history-toolbar button").click();
  historyFail=true; historyRefresh(); await wait();
  check(id("modalBody").querySelector(".traffic-chart") && id("modalBody").querySelector(".history-body").textContent.includes("last successful"),"history stale fallback");
  check(id("modalBody").querySelector(".history-more").open,"expanded history survives refresh");
  historyFail=false;historyInvalid=true;historyRefresh();await wait();
  check(id("modalBody").querySelector(".history-body").textContent.includes("History unavailable"),"invalid interval rejected");
  historyInvalid=false;
  historyDelayed=true;historyRefresh();await wait();dispose();
  id("rows").children[1].querySelector("h3").click();await wait();
  check(id("modalTitle").textContent==="Second account" && id("modalBody").querySelector(".history-body").textContent.includes("No observations recorded"),"second account has independent history");
  historyRelease();await wait();historyDelayed=false;
  check(!id("modalBody").querySelector(".traffic-chart") && id("modalTitle").textContent==="Second account","late history cannot leak to next account");
  dispose();list.pop();id("refresh").click();await wait();
  for (const pair of [[null,null],[7,null],[-1,21],[8,13]]) {
    Object.assign(list[0],{upload_bytes:pair[0],download_bytes:pair[1]}); id("refresh").click(); await wait();
    check(id("rows").textContent.includes("Upload · Unknown") && id("rows").textContent.includes("Download · Unknown"),"invalid or unavailable pair");
  }
  Object.assign(list[0],{upload_bytes:null,download_bytes:null,quota_bytes:null,remaining_bytes:null}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("Quota · Unlimited") && id("rows").textContent.includes("Upload · Unknown"),"unlimited is separate from unknown direction");
  Object.assign(list[0],{quota_bytes:100,remaining_bytes:null}); id("refresh").click(); await wait();
  check(id("rows").textContent.includes("Remaining data · Unknown"),"null finite balance is unknown");
  list[0].remaining_bytes=80; delete list[0].upload_bytes; delete list[0].download_bytes;
  id("refresh").click(); await wait();
  openDevice(); action("profile"); await wait();
  check(observations.download === "bynet-profile.json","authenticated attachment");
  action("disable"); check(list[0].status === "active","disable confirmation"); confirm(); await wait();
  check(list[0].status === "disabled","disable");
  openDevice(); action("enable"); await wait(); check(list[0].status === "active","enable");
  openDevice(); action("renew"); enter("quota_gb","0.000000150"); submit(); await wait();
  check(payloads.at(-1).reset_usage === false && list[0].used_bytes === 20 && list[0].quota_bytes === 150,"renew preserves counters");
  check(!Object.hasOwn(payloads.at(-1),"expires_at") && !Object.hasOwn(payloads.at(-1),"validity_seconds"),"unchanged limits preserved");
  openDevice(); action("renew"); enter("expiry_choice","replace");
  id("field-expiry_choice").dispatchEvent(new Event("change")); enter("expires_at","2030-01-01T10:00");
  enter("quota_gb","9007199.254740993"); submit(); await wait();
  check(observations.lastWrite.includes('"quota_bytes":9007199254740993') && list[0].expires_at.endsWith("Z"),"exact quota and UTC deadline");
  openDevice(); action("renew"); enter("expiry_choice","remove");
  id("field-expiry_choice").dispatchEvent(new Event("change")); submit(); await wait();
  check(payloads.at(-1).expires_at === null && !Object.hasOwn(payloads.at(-1),"quota_bytes"),"explicit deadline removal");
  openDevice();action("renew");enter("quota_gb","۱٫۵");enter("validity_days","۰٫۵");submit();await wait();
  check(payloads.at(-1).quota_bytes===1500000000&&payloads.at(-1).validity_seconds===43200,"localized GB and day conversion");
  openDevice();action("renew");const unchangedWrites=payloads.length;
  enter("quota_gb","1e3");submit();await wait();check(payloads.length===unchangedWrites&&id("modalMessage").textContent.includes("Check the fields"),"invalid decimal rejected locally");
  enter("quota_gb","1.5");submit();await wait();
  check(!Object.hasOwn(payloads.at(-1),"quota_bytes")&&!Object.hasOwn(payloads.at(-1),"validity_seconds"),"unchanged unit fields preserve exact policy");
  openDevice(); action("renew"); id("modalBody").querySelector("[type=checkbox]").click(); submit();
  check(list[0].used_bytes === 20,"reset confirmation"); confirm(); await wait(); check(list[0].used_bytes === 0,"explicit reset");
  openDevice(); action("rotate"); confirm(); await wait();
  const shownURL=id("field-subscription").value;
  check(shownURL===profileURL(keys.next) && id("field-subscription").type==="password","rotated credentials");
  check(!id("field-token")&&!id("field-statusLink")&&!id("field-singBoxImport"),"only one profile URL presented");
  check(id("modalBody").querySelectorAll("input").length===1 && id("modalBody").querySelectorAll(".qr-panel > button").length===1 && id("modalBody").querySelectorAll('[data-action="profile"]').length===1,"exact three profile outputs");
  check(!id("modalBody").querySelector(".qr-canvas"),"QR concealed initially");
  let profileBlob;
  const makeURL=URL.createObjectURL;
  URL.createObjectURL=function(blob){profileBlob=blob;return makeURL.call(URL,blob);};
  observations.download=null;
  action("profile");await wait();
  check(observations.download==="bynet-profile.json","admin profile JSON download");
  check(await profileBlob.text()===profileJSON,"download exact native profile body");
  URL.createObjectURL=makeURL;
  id("modalBody").querySelector(".qr-panel > button").click();
  const canvas=id("modalBody").querySelector(".qr-canvas");
  check(canvas,"local QR created");
  const pixels=canvas.getContext("2d").getImageData(0,0,canvas.width,canvas.height).data;
  const gray=new Uint8ClampedArray(canvas.width*canvas.height);
  for(let i=0;i<gray.length;i++)gray[i]=pixels[i*4];
  const z=window.ZXing, decoded=new z.QRCodeReader().decode(new z.BinaryBitmap(new z.HybridBinarizer(new z.RGBLuminanceSource(gray,canvas.width,canvas.height)))).getText();
  const expectedImport="sing-box://import-remote-profile?url="+encodeURIComponent(shownURL)+"#ByNet";
  check(decoded===expectedImport,"actual native import QR round trip");
  check(new URL(decoded).searchParams.get("url")===shownURL,"QR and displayed link identify same subscription");
  check(id("modalBody").querySelectorAll(".qr-canvas").length===1,"single generated QR");
  id("modalBody").querySelector(".qr-picture button").click();
  check(observations.download==="bynet-profile.png","QR PNG download");
  id("modalBody").querySelector(".qr-panel > button").click();
  check(!id("modalBody").querySelector(".qr-canvas"),"QR concealed");
  dispose();
  loseMutation = true; openDevice(); action("rotate"); confirm(); await wait();
  check(id("modalMessage").textContent.includes("not received"),"lost token response"); dispose();
  const rotationWrites = calls.filter(([,path]) => path.endsWith("/rotate-token")).length;
  check(rotationWrites === 2,"no automatic write retry");
  failList = true; id("refresh").click(); await wait();
  check(id("dashMessage").textContent.includes("last successful") && id("rows").children.length === 1,"last known list on error");
  openDevice(); check(id("modalBody").querySelector(".freshness").textContent.includes("last successful"),"stale detail"); dispose();
  failList = false; id("refresh").click(); await wait();
  const facts = () => Object.fromEntries([...id("modalBody").querySelectorAll(".attrs > div")].map(pair =>
    [pair.querySelector("dt").textContent, pair.querySelector("dd").textContent]));
  const oneAvailable = new Intl.NumberFormat("en-GB",{style:"unit",unit:"byte",unitDisplay:"short",maximumFractionDigits:2}).format(1);
  Object.assign(list[0],{used_bytes:15,upload_bytes:5,download_bytes:10,reserved_bytes:985,quota_bytes:1001,remaining_bytes:1,accounting_uncertain:true,last_stop_reason:"expired"});
  id("refresh").click(); await wait();
  check(id("rows").textContent.includes("At least " + byteText(15)) && id("rows").textContent.includes("Available allowance · "+oneAvailable),
    "directory distinguishes confirmed minimum and available allowance");
  openDevice();
  check(facts()["Upload"] === "At least " + byteText(5) && facts()["Download"] === "At least " + byteText(10),"directional confirmed minima");
  check(id("rows").textContent.includes("Allowance held for unmeasured traffic"),"held credit in list");
  check(id("modalBody").querySelector(".validity-warning").hidden,"uncertain usage alone does not affect validity");
  check(!id("modalBody").querySelector(".accounting").hidden && facts()["Total measured (minimum)"] === "At least " + byteText(15),"uncertain detail");
  check(facts()["Allowance held for unmeasured traffic"] === byteText(985),"reserved allowance is identified separately from measured use");
  check(facts()["Available allowance"] === oneAvailable && facts()["Last stop"] === "Expired","server-reported allowance and stop");
  for (const bar of document.querySelectorAll(".row progress,.row [role=progressbar],#modalBody progress,#modalBody [role=progressbar]")) {
    const fraction = Number(bar.getAttribute("aria-valuenow") ?? bar.value) / Number(bar.getAttribute("aria-valuemax") ?? bar.max);
    check(Math.abs(fraction - 15/1001) > .005,"quota meter must not imply all unmeasured bytes are available");
  }
  action("renew");
  check(id("modalBody").textContent.includes("Actual usage may be higher") &&
    id("modalBody").textContent.includes("Allowance held for unmeasured traffic · " + byteText(985)),"uncertain renewal");
  dispose();
  id("language").click(); openDevice();
  check(facts()["کل مصرف اندازه‌گیری‌شده (حداقل)"].includes("دست‌کم") && facts()["علت آخرین توقف"] === "منقضی","Persian lower bound and stop");
  check(facts()["سهمیهٔ کنارگذاشته‌شده برای ترافیک اندازه‌گیری‌نشده"].includes("۹۸۵"),"Persian reserved allowance");
  dispose(); id("language").click();
  const previousAccounting={...list[0]};
  Object.assign(list[0],{used_bytes:1059999999,upload_bytes:12345678,download_bytes:1047654321,
                         reserved_bytes:0,quota_bytes:2000000000,remaining_bytes:940000001,accounting_uncertain:true});
  id("refresh").click();await wait();
  check(id("rows").textContent.includes("At least 1.05 GB"),"compact minimum never rounds up");
  openDevice();await wait();
  check(id("modalBody").querySelector(".metric-grid").textContent.includes("At least 1.05 GB"),"compact minimum metric");
  check(facts()["Total measured (minimum)"]==="At least "+byteText(1059999999),"exact measured minimum in detailed attributes");
  dispose();Object.assign(list[0],previousAccounting);
  list[0].reserved_bytes = 0; list[0].accounting_uncertain = false; list[0].last_stop_reason = null;
  list[0].time_uncertain = true;
  id("refresh").click(); await wait(); openDevice();
  check(id("modalBody").querySelector(".accounting").hidden && !Object.hasOwn(facts(),"Total measured (minimum)") &&
    !Object.hasOwn(facts(),"Allowance held for unmeasured traffic"),"normal view after reconciliation");
  const validityWarning = () => id("modalBody").querySelector(".validity-warning");
  check(!validityWarning().hidden && validityWarning().textContent.includes("Administrator review is required"),"separate validity warning");
  action("renew"); check(validityWarning().textContent.includes("server clock"),"validity warning in renewal"); dispose();
  id("language").click(); openDevice(); check(validityWarning().textContent.includes("مدیر باید"),"Persian validity warning");
  action("renew"); check(validityWarning().textContent.includes("ساعت سرور"),"Persian validity warning in renewal"); dispose();
  id("language").click(); list[0].time_uncertain = false;
  id("refresh").click(); await wait(); openDevice(); check(validityWarning().hidden,"validity warning clears");
  action("revoke"); confirm(); await wait();
  openDevice(); check(!id("modalBody").querySelector("[data-action]"),"terminal revocation");
  dispose(); id("findDevice").value = "missing"; id("findDevice").dispatchEvent(new Event("input"));
  check(!id("empty").hidden && id("rows").children.length === 0,"empty filtered list");
  id("logout").click(); await wait();
  check(observations.signedOut && id("dashboard").hidden && !id("secret").value,"explicit logout revokes session");
  id("secret").value=keys.password; id("loginForm").requestSubmit(); await wait();
  check(!id("dashboard").hidden,"password login again");
  unauthorized = true; id("refresh").click(); await wait();
  check(id("dashboard").hidden && !id("gate").hidden && !id("rows").children.length,"401 clears state");
  check(document.body.scrollWidth <= document.documentElement.clientWidth,"horizontal overflow");
})().then(() => finish("pass")).catch(err => finish(err.message));
function finish(outcome) {
  const output = document.createElement("output"); output.id = "outcome"; output.textContent = outcome;
  document.body.append(output);
}
"""

if __name__ == "__main__":
    unittest.main()

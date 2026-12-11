"""Synthetic browser checks for historical accounting notice in both portals."""
import unittest
import test_bynet_admin_ui as admin
import test_bynet_admin_detail_ui as detail
import test_bynet_mobile_web as mobile

ADMIN_WORKFLOW = r"""
(async () => {
  const id = s => document.getElementById(s);
  const until = async p => {for(let i=0;i<200;i++){if(p())return;await new Promise(r=>setTimeout(r,10));}throw Error("timeout");};
  const warning = () => id("detailBody").querySelector(".accounting");
  let result="pass";
  try {
    Object.assign(list[0],{accounting_uncertain:true,accounting_historical_only:true});
    id("language").click();
    id("secret").value=keys.password;id("loginForm").requestSubmit();
    await until(()=>!id("devicePage").hidden && warning() && !warning().hidden);
    check(warning().dataset.tone==="info","historical tone");
    check(warning().textContent.includes("New account usage"),"historical copy");
    check(getComputedStyle(warning()).backgroundColor==="rgb(232, 242, 248)","blue background");
    id("language").click();
    check(warning().textContent.includes("پیش از بازیابی سرور"),"historical Persian");
    Object.assign(list[0],{accounting_historical_only:false,enforcement:"unavailable"});
    id("deviceRefresh").click();await until(()=>warning().dataset.tone==="warning");
    check(warning().textContent.includes("مصرف واقعی ممکن است بیشتر باشد"),"fault warning copy");
    check(getComputedStyle(warning()).backgroundColor==="rgb(255, 242, 214)","yellow background");
    Object.assign(list[0],{accounting_uncertain:false});
    id("deviceRefresh").click();await until(()=>warning().hidden);
  } catch(e) {result=e.message;}
  const out=document.createElement("output");out.id="outcome";out.textContent=result;document.body.append(out);
})();
"""
# Intercept the synthetic fixture's status response only; no real server data.
PRELOAD = r"""
const originalFetch=window.fetch;
let notices=0;
window.fetch=async(...args)=>{
  const response=await originalFetch(...args);
  const path=typeof args[0]==="string"?args[0]:args[0].url;
  if (!path.includes("/v1/client/status") || !response.ok) return response;
  const data=await response.json();
  notices++;
  Object.assign(data,{accounting_uncertain:true,time_uncertain:false,
      accounting_historical_only:notices===1,enforcement:notices===1?"available":"unavailable"});
  return new Response(JSON.stringify(data),{status:200,headers:{"Content-Type":"application/json"}});
};
"""
CLIENT_WORKFLOW = r"""
window.addEventListener("DOMContentLoaded",async()=>{
  const id=s=>document.getElementById(s);
  const wait=async p=>{for(let i=0;i<200;i++){if(p())return;await new Promise(r=>setTimeout(r,10));}throw Error("timeout");};
  function check(v,k){if(!v)throw Error(k);}
  let result="pass";
  try {
    id("secret").value="F".repeat(43);id("importForm").requestSubmit();
    await wait(()=>!id("accountingNote").hidden && id("accountingNote").dataset.tone==="info");
    check(id("accountingNote").textContent.includes("پیش از بازیابی سرور"),"persian-historical");
    check(getComputedStyle(id("accountingNote")).backgroundColor==="rgb(232, 242, 248)","blue");
    id("language").click();
    check(id("accountingNote").textContent.includes("New account usage"),"english-historical");
    id("refresh").click();await wait(()=>id("accountingNote").dataset.tone==="warning");
    check(id("accountingNote").textContent.includes("Actual usage may be higher"),"warning-copy");
    check(getComputedStyle(id("accountingNote")).backgroundColor==="rgb(255, 242, 214)","yellow");
  }catch(e){result=e.message;}
  await fetch("/fixture/result/"+(/^[a-z-]{1,60}$/.test(result)?result:"failed"),{cache:"no-store"});
});
"""

class AccountingNoticeBrowserTests(unittest.TestCase):
    @unittest.skipUnless(admin.BROWSER, "Headless Chrome unavailable")
    def test_admin_historical_and_live_warning(self):
        admin.AdminInterface.browser_workflow(self,"1280,900",admin.FIXTURE+detail.DETAIL_FIXTURE,
                                              ADMIN_WORKFLOW,budget=6500)

class CustomerNoticeBrowserTests(mobile.UserPortal):
    @unittest.skipUnless(mobile.CHROME,"Headless Chrome unavailable")
    def test_customer_historical_and_live_warning(self):
        self.browser_workflow(CLIENT_WORKFLOW,expect_profile=False,preload=PRELOAD)

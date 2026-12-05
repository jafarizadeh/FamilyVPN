(() => {
  "use strict";
  const words = {
    overview:["نمای کلی حساب","Account overview"], timeElapsed:["اعتبار سپری‌شده","Elapsed validity"], timeLeft:["اعتبار باقی‌مانده","Remaining validity"],
    calendarTime:["اعتبار تقویمی است، نه مدت اتصال تونل.","Calendar validity, not connected time."],
    tunnelUnknown:["وضعیت دقیق تونل روی گوشی نامشخص است.","Phone tunnel state is unknown."],
    observed:["زمان مشاهدهٔ سرور","Server observation"], quotaChart:["وضعیت سهمیه حجمی","Data allowance"], timeChart:["وضعیت اعتبار زمانی","Validity period"],
    consumedCapacity:["سهمیه مصرف‌شده یا کنارگذاشته‌شده","Allowance no longer available"],
    trafficChart:["تاریخچه ترافیک حساب","Account traffic history"], historyHint:["نمودار ۲۴ بازهٔ اخیر؛ پهنای ستون‌ها یکسان است، نه مدت بازه. داده نامشخص صفر نیست.","Latest 24 intervals; equal column widths do not represent interval duration. Unknown data is not zero."],
    historyEmpty:["هنوز مشاهده‌ای ثبت نشده است.","No observations recorded yet."], historyUnavailable:["تاریخچه در دسترس نیست یا هنوز تنظیم نشده است.","History unavailable or not configured."],
    historyIncomplete:["تاریخچه ناقص است؛ برخی بازه‌ها نامشخص‌اند.","History is incomplete; some intervals are unknown."],
    historyOlder:["تمام بازه‌های دریافت‌شده","All returned intervals"], historyTruncated:["بازه‌های قدیمی‌تر در این پاسخ نیستند.","Older intervals are not included in this response."],
    interval:["بازهٔ مشاهده","Observation interval"], evidence:["شواهد","Evidence"], observedTraffic:["ترافیک ثبت‌شده","Traffic observed"], noTraffic:["بدون ترافیک ثبت‌شده","No observed traffic"],
    unknownInterval:["دادهٔ نامشخص","Unknown data"], historyObserved:["آخرین مشاهدهٔ تاریخچه","Last history observation"], historySourceUnavailable:["آخرین مشاهدهٔ منبع یا حساب در دسترس نبود.","Source or device unavailable at last observation."],
    showQR:["نمایش QR برای Sing-Box و ByNet","Show QR for Sing-Box and ByNet"], hideQR:["پنهان کردن QR","Hide QR"], saveQR:["ذخیره QR","Save QR"], qrWarning:["این QR حاوی کلید دسترسی است؛ فقط خصوصی به مالک دستگاه تحویل دهید.","This QR contains an access credential. Share it privately with the device owner."],
    qrFailed:["ساخت QR ممکن نشد؛ از لینک یا فایل استفاده کنید.","QR generation unavailable; use the link or file."],
    validityRunning:["در حال سپری شدن","Running"], validityWaiting:["در انتظار اولین استفاده","Awaiting first use"],

    bandwidthTitle:["پهنای باند مشترک","Shared bandwidth"], bandwidthMode:["حالت","Mode"],
    bandwidthHint:["حالت عادی نامحدود است. سقف موقت برای مجموع ارسال و دریافت همهٔ نشست‌های این رله است؛ تضمین سرعت نیست. با راه‌اندازی دوبارهٔ رله، حالت نامحدود می‌شود.","Normally unlimited. Temporary cap covers combined upload and download across this relay’s sessions; speeds are not guaranteed. Relay restart resets to unlimited."],
    bandwidthUnavailable:["کنترل پهنای باند در دسترس نیست؛ وضعیت تأیید نشده است.","Bandwidth control unavailable; status unconfirmed."],
    bandwidthUncertain:["نتیجهٔ اعمال مشخص نیست؛ پیش از تلاش دوباره وضعیت را تازه‌سازی کنید.","Write outcome unknown. Refresh status before trying again."],
    bandwidthCapped:["سقف موقت","Temporary cap"], bandwidthMinutes:["دقیقه","Minutes"],
    bandwidthApply:["اعمال","Apply"], bandwidthRestore:["بازگشت به نامحدود","Restore unlimited"],
    bandwidthConfirmed:["آخرین وضعیت تأییدشده","Last confirmed status"], bandwidthExpiry:["پایان تقریبی سقف","Approximate cap expiry"],
    logout:["خروج","Sign out"], loginTitle:["ورود مدیر","Administrator sign-in"],
    loginIntro:["برای مدیریت حساب‌ها، رمز شخصی مدیر را وارد کنید.","Enter your administrator password to manage accounts."],
    adminKey:["رمز عبور مدیر","Administrator password"], passwordSetup:["ابتدا رمز مدیر را در ترمینال خصوصی تنظیم کنید.","Set the administrator password in a private terminal first."], sessionHint:["با بستن یا تازه‌سازی صفحه، از حساب خارج می‌شوید.","Closing or refreshing this page signs you out."],
    signIn:["ورود به پنل","Sign in"], deviceTitle:["دستگاه‌ها","Devices"], refresh:["تازه‌سازی","Refresh"], add:["افزودن دستگاه","Add device"],
    summary:["خلاصه دستگاه‌ها","Device summary"], registered:["ثبت‌شده","Registered"], online:["ترافیک اخیر","Recent traffic"], offline:["بدون ترافیک اخیر","No recent traffic"], activityUnknown:["وضعیت فعالیت نامشخص","Activity unknown"], activityRestricted:["دسترسی محدود","Access restricted"],
    restricted:["با دسترسی محدود","Restricted access"], deviceList:["فهرست دستگاه‌ها","Device directory"], search:["جست‌وجوی دستگاه یا مالک","Search devices or owners"],
    access:["وضعیت دسترسی","Access status"], all:["همه وضعیت‌ها","All statuses"], active:["فعال","Active"], disabled:["غیرفعال","Disabled"],
    revoked:["لغوشده","Revoked"], expired:["منقضی","Expired"], exhausted:["سهمیه تمام‌شده","Quota reached"], close:["بستن","Close"],
    loading:["در حال دریافت اطلاعات…","Loading…"], working:["در حال انجام درخواست…","Submitting…"],
    auth:["رمز مدیر پذیرفته نشد یا نشست منقضی شده است. دوباره وارد شوید.","Sign-in rejected or session expired. Sign in again."],
    denied:["دسترسی به این عملیات مجاز نیست.","Access to this operation was denied."],
    network:["ارتباط با سرور برقرار نشد.","Could not reach the server."], offlineHint:["اتصال شبکه قطع است.","Network connection is offline."],
    stale:["آخرین اطلاعات دریافت‌شده نمایش داده می‌شود.","Showing the last successful update."], updated:["آخرین به‌روزرسانی","Last updated"],
    invalid:["سرور داده‌های واردشده را نپذیرفت. مقادیر را بررسی کنید.","The server rejected the submitted values. Check the fields."],
    conflict:["این عملیات در وضعیت فعلی دستگاه مجاز نیست.","The device’s current state does not allow this action."],
    missing:["مورد درخواستی در دسترس نیست.","The requested resource is unavailable."], busy:["تعداد درخواست‌ها زیاد است. کمی بعد دوباره تلاش کنید.","Too many requests. Try again shortly."],
    server:["سرور نتوانست درخواست را انجام دهد.","The server could not complete the request."],
    badReply:["پاسخ سرور قابل استفاده نیست.","The server returned an unexpected response."],
    uncertain:["نتیجه درخواست مشخص نیست. پیش از تلاش مجدد، وضعیت دستگاه را تازه‌سازی کنید.","The outcome is unknown. Refresh the device status before retrying."],
    empty:["هنوز دستگاهی ثبت نشده است.","No devices registered yet."], noMatch:["هیچ دستگاهی با این جست‌وجو پیدا نشد.","No devices match your filters."],
    manage:["مدیریت","Manage"], owner:["مالک","Owner"], label:["نام دستگاه","Device name"], platform:["سیستم‌عامل","Platform"],
    core:["نسخه هسته","Core version"], android:["اندروید","Android"], ios:["iOS","iOS"], usage:["کل مصرف اندازه‌گیری‌شده","Total measured"],
    confirmedUse:["کل مصرف اندازه‌گیری‌شده (حداقل)","Total measured (minimum)"], atLeast:["دست‌کم","At least"],
    upload:["ارسال","Upload"], download:["دریافت","Download"],
    measuredShare:["درصد مصرف اندازه‌گیری‌شده","Measured share"], minimumShare:["حداقل درصد مصرف اندازه‌گیری‌شده","Minimum measured share"],
    splitUnknown:["تفکیک ارسال و دریافت در دسترس نیست.","Directional breakdown unavailable."],
    availableQuota:["حجم در دسترس","Available allowance"],
    heldAllowance:["سهمیهٔ کنارگذاشته‌شده برای ترافیک اندازه‌گیری‌نشده","Allowance held for unmeasured traffic"],
    uncertainValidity:["ساعت سرور برای تعیین اعتبار این اشتراک قابل اتکا نیست. مدیر باید اعتبار اشتراک را بررسی کند.","The server clock cannot reliably determine whether this subscription is valid. Administrator review is required."],
    incompleteUsage:["بخشی از مصرف ثبت نشده است. مصرف واقعی ممکن است بیشتر باشد.","Some traffic could not be measured. Actual usage may be higher."],
    lastStop:["علت آخرین توقف","Last stop"], normalStop:["پایان عادی نشست","Session ended normally"],
    shutdownStop:["توقف سرویس","Service stopped"], connectionStop:["سرویس اتصال از دسترس خارج شد","Connection service became unavailable"],
    checkStop:["شرایط شروع اتصال فراهم نبود","Connection could not start"],
    quota:["سهمیه","Quota"], remaining:["باقی‌مانده","Remaining data"], unlimited:["نامحدود","Unlimited"],
    expiry:["پایان اعتبار","Expiry"], seen:["آخرین ترافیک ثبت‌شده","Last observed traffic"], unknown:["نامشخص","Unknown"], never:["ثبت نشده","No observation"],
    activation:["آغاز اعتبار","Activated"], notYet:["هنوز فعال نشده","Awaiting first use"], validity:["مدت اعتبار پس از اولین استفاده","Validity after first use"],
    created:["زمان ثبت","Registered"], enforcement:["اجرای محدودیت‌ها","Policy enforcement"], available:["در دسترس","Available"],
    unavailable:["در دسترس نیست","Unavailable"], pending:["در انتظار","Pending"], presence:["فعالیت مشاهده‌شده (۱۰ ثانیهٔ اخیر)","Observed activity (last 10 seconds)"],
    disable:["غیرفعال‌سازی","Disable"], enable:["فعال‌سازی","Enable"], revoke:["لغو دائمی","Revoke permanently"],
    renew:["تمدید یا تغییر شرایط","Renew or edit limits"], rotate:["صدور مجدد لینک","Reissue link"], profile:["دریافت فایل پروفایل (JSON)","Download profile file (JSON)"],
    disableAsk:["دسترسی این دستگاه و نشست‌های فعال آن قطع می‌شوند.","Disabling this device stops its access and active sessions."],
    revokeAsk:["دسترسی این دستگاه برای همیشه لغو می‌شود. بازیابی این دستگاه ممکن نیست.","This permanently revokes access for this device. This action cannot be undone."],
    rotateAsk:["لینک و توکن قبلی نامعتبر می‌شوند. شناسه اتصال VPN، مصرف و اعتبار تغییر نمی‌کنند. لینک جدید را به مالک تحویل دهید.","The old link and API token stop working. VPN identity, usage and validity are unchanged. Give the replacement link to the owner."],
    reset:["صفر کردن مصرف ثبت‌شده","Reset recorded usage"], resetAsk:["مصرف ثبت‌شده این دستگاه صفر می‌شود.","This will clear the device’s recorded usage."],
    cancel:["انصراف","Cancel"], confirm:["تأیید","Confirm"], save:["ذخیره تغییرات","Save changes"], done:["عملیات انجام شد.","Operation completed."],
    quotaInput:["سهمیه (GB)","Allowance (GB)"], durationInput:["مدت اعتبار از اولین استفاده (روز)","Validity from first use (days)"], quotaHint:["۱ GB برابر یک میلیارد بایت است؛ اعشار مجاز است. برای نامحدود خالی بگذارید.","1 GB = one billion bytes. Decimals allowed; leave blank for unlimited."], durationHint:["برحسب روز؛ ۰٫۵ یعنی ۱۲ ساعت. برای نامحدود خالی بگذارید.","Enter days; 0.5 means 12 hours. Leave blank for unlimited."],
    absoluteInput:["پایان اعتبار (زمان محلی)","Absolute expiry (local time)"],
    expiryChoice:["تغییر پایان اعتبار مطلق","Absolute expiry setting"], preserve:["حفظ شرایط موجود","Keep existing setting"],
    replace:["تعیین تاریخ جدید","Set a new deadline"], remove:["حذف تاریخ پایان","Remove absolute deadline"],
    endpointMode:["روش اتصال VPN","VPN connection method"],
    endpointDefault:["پیش‌فرض سرور (دامنه)","Server default (domain)"],
    endpointDirect:["IP مستقیم (آزمایشی)","Direct IP (trial)"],
    endpointChange:["تغییر روش اتصال","Change connection method"],
    endpointHint:["برای آزمایش، IP مستقیم وابستگی اتصال اولیه به DNS را حذف می‌کند. گواهی، پورت، سهمیه و اعتبار تغییر نمی‌کنند. در صورت تغییر IP سرور، پروفایل باید دوباره دریافت شود.","Direct IP removes the initial VPN endpoint DNS dependency for testing. TLS, port, allowance and validity are unchanged. Refresh the profile if the server IP changes."],
    endpointChangeHint:["پس از تغییر، پروفایل گوشی را به‌روزرسانی کنید. نسخه‌های قبلی خودکار تغییر نمی‌کنند؛ شناسه و لینک اشتراک، مصرف و اعتبار حفظ می‌شوند.","Update the phone profile after changing this setting. Existing copies do not change automatically; identity, subscription URL, usage and validity are preserved."],
    endpointUnavailable:["آزمایش IP مستقیم با تنظیمات فعلی سرور در دسترس نیست.","Direct-IP trial is unavailable with the current server settings."],
    coreHint:["برای این گوشی از هستهٔ sing-box با نسخهٔ 1.14.7 استفاده کنید.","Use sing-box Core 1.14.7 for this phone."],
    capacity:["ظرفیت ثبت دستگاه تکمیل شده است.","The device registration limit has been reached."],
    resetBusy:["برای صفر کردن مصرف، ابتدا نشست‌های فعال دستگاه باید متوقف و مصرف نهایی ثبت شود.","Usage can be reset after sessions stop and their final usage is recorded."],
    profileUnavailable:["پیکربندی یا اجرای محدودیت‌های دستگاه هنوز آماده نیست.","The profile configuration or policy enforcement is not ready."],
    optional:["برای نامحدود بودن، این فیلد را خالی بگذارید.","Leave blank for unlimited."],
    exact:["یک عدد صحیح مثبت وارد کنید.","Enter a positive whole number."], dateInvalid:["زمان معتبر وارد کنید.","Enter a valid date and time."],
    noExpiry:["تعیین نشده","No deadline set"], sec:["ثانیه","seconds"], tokenTitle:["تحویل کلید دستگاه","Device key handoff"],
    oneTime:["هر سه روش به همان پروفایل و سهمیه تعلق دارند. فایل، لینک و QR محرمانه‌اند؛ فقط خصوصی به مالک دستگاه تحویل دهید.","All three methods belong to the same profile and allowance. The file, link and QR are private; share only with the device owner."],
    profileLinkHint:["این لینک را در Sing-Box به عنوان Remote Profile وارد کنید. QR همان لینک را در قالب رسمی وارد کردن پروفایل دارد.","Enter this URL as a Remote Profile in Sing-Box. The QR wraps the same URL in the official profile-import format."],
    subscriptionAccess:["فایل، لینک و QR پروفایل","Profile file, link and QR"],
    legacySubscription:["لینک قدیمی فقط به‌صورت هش ذخیره شده است و قابل بازیابی نیست. اگر لینک را ذخیره نکرده‌اید، یک بار «صدور مجدد لینک» را انتخاب کنید. مصرف و شناسه اتصال تغییر نمی‌کنند؛ لینک قبلی نامعتبر خواهد شد.","The old link is hash-only and cannot be recovered. If you did not save it, reissue the link once. Usage and VPN identity are preserved; the previous link stops working."],
    recoveryUnavailable:["بازیابی لینک در دسترس نیست. کلید خصوصی بازیابی یا داده اشتراک باید بررسی شود؛ بدون بررسی لینک را تعویض نکنید.","Link recovery unavailable. Check the private recovery key or subscription metadata; do not rotate without review."],
    backDetails:["بازگشت به حساب","Back to account"],
    subscription:["لینک پروفایل (HTTPS)","Profile URL (HTTPS)"],
    reveal:["نمایش","Reveal"], hide:["پنهان کردن","Hide"], copy:["کپی","Copy"], copied:["کپی شد.","Copied."],
    copyManual:["برای کپی دستی، مقدار را نمایش دهید و انتخاب کنید.","Reveal and select the value to copy it manually."],
    downloadStarted:["دریافت فایل آغاز شد.","File download started."], noneLinks:["پیوند اشتراک برای این دستگاه ارائه نشده است.","No subscription URL was issued for this device."],
    finish:["پایان","Done"], resultLost:["پاسخ صدور دریافت نشد. فهرست را تازه‌سازی کنید و لینک و QR را از مدیریت حساب باز کنید؛ صدور را خودکار تکرار نکنید.","The issuance response was not received. Refresh the list and reopen Link, QR and subscription file; do not automatically reissue."]
  };
  const $ = id => document.getElementById(id);
  const api = "/v1/admin/devices";
  const statuses = ["active", "disabled", "revoked", "expired", "exhausted"];
  let language = "fa", secret = "", devices = [], updatedAt = null;
  let generation = 0, refreshId = 0, refreshTimer = null, pending = false;
  let signingIn = false, refreshing = false, modal = null, dashNotice = null;
  const activeRequests = new Set();
  const t = key => words[key][language === "fa" ? 0 : 1];
  const locale = () => language === "fa" ? "fa-IR" : "en-GB";
  const number = value => new Intl.NumberFormat(locale()).format(value);
  function node(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined) element.textContent = value;
    return element;
  }
  function button(key, action, style = "secondary") {
    const b = node("button", style, t(key));
    b.type = "button";
    b.addEventListener("click", action);
    return b;
  }
  function notice(id, msg = "", tone = "error") {
    const el = $(id);
    el.textContent = msg;
    el.hidden = !msg;
    el.dataset.tone = tone;
  }
  function dashboardNotice(key, stale = false, tone = "error") {
    dashNotice = key ? {key, stale, tone} : null;
    notice("dashMessage", key ? t(key) + (stale ? " " + t("stale") : "") : "", tone);
  }
  function applyLanguage() {
    document.documentElement.lang = language;
    document.documentElement.dir = language === "fa" ? "rtl" : "ltr";
    document.title = "ByNet · " + t("deviceTitle");
    $("language").textContent = language === "fa" ? "English" : "فارسی";
    $("language").lang = language === "fa" ? "en" : "fa";
    for (const [attribute, target] of [["data-i", "textContent"], ["data-aria", "aria-label"], ["data-ph", "placeholder"]]) {
      document.querySelectorAll("[" + attribute + "]").forEach(el => {
        const value = t(el.getAttribute(attribute));
        if (target === "textContent") el.textContent = value;
        else el.setAttribute(target, value);
      });
    }
    if (secret) { renderDashboard(); renderBandwidth(); }
    if (dashNotice) dashboardNotice(dashNotice.key, dashNotice.stale, dashNotice.tone);
  }
  const bytes = value => {
    if (typeof value === "bigint") value = Number(value);
    if (!Number.isFinite(value) || value < 0) return t("unknown");
    const units = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte", "petabyte"];
    const i = value === 0 ? 0 : Math.min(units.length - 1, Math.floor(Math.log10(Math.max(1, value)) / 3));
    return new Intl.NumberFormat(locale(), {style:"unit", unit:units[i], unitDisplay:"short", maximumFractionDigits:2}).format(value / 1000 ** i);
  };
  function exactBytes(n) {
    return new Intl.NumberFormat(locale(), {style:"unit", unit:"byte", unitDisplay:"short", maximumFractionDigits:0}).format(n);
  }
  function minimumBytes(n) {
    if (!(typeof n === "bigint" ? n >= 0n : Number.isSafeInteger(n) && n >= 0)) return t("unknown");
    const units=["byte","kilobyte","megabyte","gigabyte","terabyte","petabyte"];
    const value=BigInt(n);let step=0,divisor=1n;
    while(value>=divisor*1000n && step<units.length-1){divisor*=1000n;step++;}
    const scaled=Number(value*100n/divisor)/100;
    return new Intl.NumberFormat(locale(),{style:"unit",unit:units[step],unitDisplay:"short",maximumFractionDigits:2}).format(scaled);
  }
  function confirmedMinimum(d, exact=false) { return t("atLeast") + " " + (exact?exactBytes(d.used_bytes):minimumBytes(d.used_bytes)); }
  function share(d) {
    if (d.quota_bytes === null || Number(d.quota_bytes) <= 0) return t("unknown");
    return new Intl.NumberFormat(locale(), {style:"percent", maximumFractionDigits:1}).format(Number(d.used_bytes) / Number(d.quota_bytes));
  }
  function allowance(d) { return d.quota_bytes === null ? t("unlimited") : bytes(d.remaining_bytes); }
  function directions(d, exact=false) {
    const valid = n => typeof n === "bigint" ? n >= 0n : Number.isSafeInteger(n) && n >= 0;
    const known = [d.upload_bytes, d.download_bytes, d.used_bytes].every(valid) &&
      BigInt(d.upload_bytes) + BigInt(d.download_bytes) === BigInt(d.used_bytes);
    return [d.upload_bytes, d.download_bytes].map(n => known ?
      (d.accounting_uncertain ? t("atLeast") + " " + (exact?exactBytes(n):minimumBytes(n)) : bytes(n)) : t("unknown"));
  }
  function lastStop(reason) {
    const keys = {clean:"normalStop", disabled:"disabled", revoked:"revoked", exhausted:"exhausted", expired:"expired",
      shutdown:"shutdownStop", runtime_unavailable:"connectionStop", controller_lost:"connectionStop", preflight_denied:"checkStop"};
    return t(Object.hasOwn(keys, reason) ? keys[reason] : "unknown");
  }
  function date(value, empty) {
    if (value == null) return t(empty);
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? t("unknown") : new Intl.DateTimeFormat(locale(), {dateStyle:"medium", timeStyle:"short"}).format(d);
  }
  function stateName(state, allowed) { return allowed.includes(state) ? t(state) : t("unknown"); }
  function platform(d) { return stateName(d.platform, ["android", "ios"]); }
  function endpointName(d) { return t(d.endpoint_mode==="direct_ip"?"endpointDirect":
    d.endpoint_mode==="default"||d.endpoint_mode===undefined?"endpointDefault":"unknown"); }
  // The compatibility field "online" means recently observed traffic, not
  // a connected session. Never infer disconnection from zero traffic.
  function connection(d) {
    if (d.activity_state === "restricted" && d.status !== "active") return t("activityRestricted");
    if (d.status === "active" && d.enforcement === "available" && !d.time_uncertain) {
      if (d.activity_state === "recent_traffic" && d.online === true) return t("online");
      if (d.activity_state === "no_recent_traffic" && d.online === false && !d.accounting_uncertain) return t("offline");
      if (d.activity_state === "unknown") return t("activityUnknown");
    }
    if (d.status !== "active") return t("activityRestricted");
    if (d.enforcement !== "available" || d.time_uncertain || d.accounting_uncertain) return t("activityUnknown");
    if (d.online === true) return t("online");
    return d.online === false ? t("offline") : t("activityUnknown");
  }
  function getDevices(payload) {
    const items = payload?.devices;
    const integer = n => typeof n === "bigint" ? n >= 0n : Number.isSafeInteger(n) && n >= 0;
    const instant = s => typeof s === "string" && Number.isFinite(Date.parse(s));
    if (!Array.isArray(items) || !items.every(d => d &&
      ["id","label","owner_label","core_version"].every(k => typeof d[k] === "string" && d[k].length) &&
      ["android","ios"].includes(d.platform) && statuses.includes(d.status) &&
      (d.endpoint_mode===undefined||["default","direct_ip","unknown"].includes(d.endpoint_mode)) &&
      ["available","unavailable","pending"].includes(d.enforcement) && typeof d.online === "boolean" &&
      ["accounting_uncertain","time_uncertain"].every(k => d[k] === undefined || typeof d[k] === "boolean") &&
      integer(d.used_bytes) && (d.reserved_bytes === undefined || integer(d.reserved_bytes)) && ["quota_bytes","remaining_bytes","validity_seconds"].every(k => d[k] === null || integer(d[k])) &&
      instant(d.created_at) && ["last_seen_at","activated_at","expires_at"].every(k => d[k] === null || instant(d[k]))) ||
      new Set(items.map(d => d.id)).size !== items.length) throw failure("badReply");
    return items;
  }
  function failure(key) { const e = new Error(key); e.key = key; return e; }
  function errorKey(e) { return e.key || "network"; }
  function itemUrl(d, action) { return api + "/" + encodeURIComponent(d.id) + "/" + action; }
  function encodeBody(data) {
    // JSON has integer literals, including quotas above the safe Number range.
    const fields = Object.entries(data).map(([k,v]) => JSON.stringify(k) + ":" +
      (typeof v === "bigint" ? v.toString() : JSON.stringify(v)));
    return "{" + fields.join(",") + "}";
  }
  function parseBody(raw) {
    return JSON.parse(raw, (key, value, context) => {
      if (["quota_bytes","used_bytes","reserved_bytes","remaining_bytes","upload_bytes","download_bytes"].includes(key) && typeof value === "number" &&
          !Number.isSafeInteger(value) && /^\d{1,20}$/.test(context?.source)) return BigInt(context.source);
      return value;
    });
  }
  async function request(url, {method = "GET", data, key = secret, attachment = false, controller = null} = {}) {
    const ctrl = controller || new AbortController();
    const timeout = setTimeout(() => ctrl.abort(), 15000);
    activeRequests.add(ctrl);
    try {
      const headers = {Accept: attachment ? "application/json, application/octet-stream" : "application/json"};
      if (key !== null) headers.Authorization = "Bearer " + key;
      if (data !== undefined) headers["Content-Type"] = "application/json";
      const r = await fetch(url, {method, headers, body:data === undefined ? undefined : encodeBody(data),
        cache:"no-store", credentials:"omit", redirect:"error", referrerPolicy:"no-referrer", signal:ctrl.signal});
      if (r.status === 401) throw failure("auth");
      if (!r.ok) {
        const key = ({400:"invalid",403:"denied",404:"missing",409:"conflict",422:"invalid",429:"busy"})[r.status];
        let code;
        try { code = (await r.json()).error?.code; } catch { /* Fall back to the HTTP status. */ }
        if (code === "password_setup_required") throw failure("passwordSetup");
        if (code === "subscription_legacy") throw failure("legacySubscription");
        if (code === "subscription_key_unavailable") throw failure("recoveryUnavailable");
        if (code === "unsupported_core") throw failure("coreHint");
        if (code === "endpoint_mode_unavailable") throw failure("endpointUnavailable");
        if (code === "capacity") throw failure("capacity");
        if (code === "runtime_busy") throw failure("resetBusy");
        if (code === "unavailable" && attachment) throw failure("profileUnavailable");
        throw failure(key || "server");
      }
      if (attachment) {
        if (!/\battachment\b/i.test(r.headers.get("Content-Disposition") || "")) throw failure("badReply");
        const blob = await r.blob();
        if (!blob.size) throw failure("badReply");
        return blob;
      }
      if (r.status === 204) return null;
      try { return parseBody(await r.text()); } catch { throw failure("badReply"); }
    } finally {
      clearTimeout(timeout);
      activeRequests.delete(ctrl);
    }
  }
  let bandwidthState = null, bandwidthBusy = false, bandwidthUnknown = false, bandwidthExpiryTimer = null;
  let bandwidthRefreshPending = false;
  function renderBandwidth() {
    const value = bandwidthState;
    $("bandwidthStatus").textContent = bandwidthUnknown ? t("bandwidthUncertain") : !value ? t("bandwidthUnavailable") :
      t("bandwidthConfirmed") + " · " + (value.mode === "unlimited" ? t("unlimited") :
        value.mbps + " Mbps · " + t("bandwidthExpiry") + " · " + date(value.expiry, "unknown"));
    $("bandwidthApply").disabled = $("bandwidthRestore").disabled = bandwidthBusy || !value;
  }
  async function bandwidthRequest(data) {
    if (!secret) return;
    if (bandwidthBusy) {
      // Preserve a requested status refresh, never repeat a mutation.
      if (data === undefined) bandwidthRefreshPending = true;
      return;
    }
    bandwidthBusy = true; renderBandwidth();
    const g = generation;
    clearTimeout(bandwidthExpiryTimer);
    try {
      const value = await request("/v1/admin/bandwidth", data === undefined ? {} : {method:"POST",data});
      if (g !== generation) return;
      if (!value || Object.keys(value).sort().join(",") !== "mbps,mode,remaining_seconds" ||
          !(value.mode === "unlimited" && value.mbps === null && value.remaining_seconds === null ||
            value.mode === "capped" && Number.isInteger(value.mbps) && value.mbps >= 1 && value.mbps <= 1000 &&
            Number.isInteger(value.remaining_seconds) && value.remaining_seconds >= 0 && value.remaining_seconds <= 14400)) throw failure("badReply");
      bandwidthState = {...value, expiry:new Date(Date.now() + value.remaining_seconds * 1000)};
      bandwidthUnknown = false;
      if (value.mode === "capped") bandwidthExpiryTimer = setTimeout(() => bandwidthRequest(), Math.max(1000,value.remaining_seconds * 1000));
    } catch (e) {
      if (g !== generation) return;
      bandwidthState = null; bandwidthUnknown = data !== undefined || bandwidthUnknown;
      if (e.key === "auth") endSession("auth");
    } finally {
      if (g === generation) {
        bandwidthBusy = false; renderBandwidth();
        if (bandwidthRefreshPending) {
          bandwidthRefreshPending = false;
          void bandwidthRequest();
        }
      }
    }
  }
  $("bandwidthForm").addEventListener("submit", e => {
    e.preventDefault();
    if (!bandwidthState || bandwidthBusy) return;
    const data = $("bandwidthMode").value === "unlimited" ? {mode:"unlimited"} :
      {mode:"capped",mbps:Number($("bandwidthMbps").value),minutes:Number($("bandwidthMinutes").value)};
    bandwidthRequest(data);
  });
  $("bandwidthRestore").addEventListener("click", () => {
    if (bandwidthState && !bandwidthBusy) bandwidthRequest({mode:"unlimited"});
  });
  function endSession(reason) {
    clearTimeout(bandwidthExpiryTimer);
    bandwidthState = null; bandwidthBusy = false; bandwidthUnknown = false; bandwidthRefreshPending = false; renderBandwidth();
    generation++; refreshId++;
    clearTimeout(refreshTimer);
    activeRequests.forEach(ctrl => ctrl.abort());
    secret = ""; devices = []; updatedAt = null; dashNotice = null;
    signingIn = false; refreshing = false; pending = false;
    if ($("dialog").open) $("dialog").close();
    clearModal();
    $("loginForm").reset(); $("findDevice").value = ""; $("statusFilter").value = "";
    $("rows").replaceChildren(); $("syncStamp").textContent = "";
    for (const id of ["total","onlineCount","restrictedCount"]) $(id).textContent = "—";
    $("dashboard").hidden = true; $("logout").hidden = true; $("gate").hidden = false;
    $("loginButton").disabled = false; $("refresh").disabled = false; $("newDevice").disabled = false;
    notice("dashMessage"); notice("loginMessage", reason ? t(reason) : "");
    $("secret").focus();
  }
  $("loginForm").addEventListener("submit", async e => {
    e.preventDefault();
    if (signingIn) return;
    signingIn = true;
    const g = ++generation, candidate = $("secret").value;
    $("secret").value = ""; $("loginButton").disabled = true;
    notice("loginMessage", t("loading"), "info");
    try {
      const login = await request("/v1/admin/login", {method:"POST", key:null, data:{password:candidate}});
      if (generation !== g) return;
      if (!/^[A-Za-z0-9_-]{43}$/.test(login?.session_token) || login.expires_in !== 3600) throw failure("badReply");
      const result = getDevices(await request(api, {key:login.session_token}));
      if (generation !== g) return;
      secret = login.session_token; devices = result; updatedAt = new Date();
      $("gate").hidden = true; $("dashboard").hidden = false; $("logout").hidden = false;
      notice("loginMessage"); renderDashboard(); bandwidthRequest(); schedule(); $("newDevice").focus();
    } catch (e) {
      if (generation === g) { notice("loginMessage", t(errorKey(e))); $("secret").focus(); }
    } finally { if (generation === g) { signingIn = false; $("loginButton").disabled = false; } }
  });
  function schedule() {
    clearTimeout(refreshTimer);
    if (secret && !document.hidden && navigator.onLine && !pending) refreshTimer = setTimeout(refresh, 30000);
  }
  async function refresh() {
    if (!secret || pending || refreshing || document.hidden) return;
    clearTimeout(refreshTimer);
    bandwidthRequest();
    const g = generation, id = ++refreshId;
    refreshing = true; $("refresh").disabled = true;
    try {
      const result = getDevices(await request(api));
      if (generation !== g || refreshId !== id) return;
      devices = result; updatedAt = new Date();
      if (dashNotice?.tone !== "success") dashboardNotice(null);
      renderDashboard();
      if (modal?.kind === "details") {
        const d = devices.find(item => item.id === modal.id);
        if (d) { updateDetails(d); loadHistory(modal, d); } else dismiss();
      }
    } catch (e) {
      if (generation !== g || refreshId !== id) return;
      if (e.key === "auth") endSession("auth");
      else {
        dashboardNotice(errorKey(e), !!updatedAt);
        if (modal?.kind === "details") updateDetails(devices.find(d => d.id === modal.id));
      }
    } finally {
      if (generation === g && refreshId === id) { refreshing = false; $("refresh").disabled = false; schedule(); }
    }
  }
  function renderDashboard() {
    $("total").textContent = number(devices.length);
    $("onlineCount").textContent = number(devices.filter(d => connection(d) === t("online")).length);
    $("restrictedCount").textContent = number(devices.filter(d => statuses.slice(1).includes(d.status)).length);
    $("syncStamp").textContent = updatedAt ? t("updated") + " · " + date(updatedAt, "unknown") : t("loading");
    const q = $("findDevice").value.trim().toLocaleLowerCase(locale()), filter = $("statusFilter").value;
    const items = devices.filter(d => (!filter || d.status === filter) &&
      (d.label + " " + d.owner_label).toLocaleLowerCase(locale()).includes(q));
    const focusId = $("rows").contains(document.activeElement) ? document.activeElement.dataset.deviceId : null;
    const rows = items.map(d => {
      const row = node("article", "row");
      const identity = node("div", "device-name");
      const icon = node("span", "platform", platform(d));
      icon.setAttribute("aria-hidden", "true");
      const title = node("div"); title.append(node("h3", "", d.label), node("span", "sub", d.owner_label));
      title.append(node("span","sub",endpointName(d)));
      identity.append(icon, title);
      const state = node("div"); state.append(node("span", "pill " + (statuses.includes(d.status) ? d.status : ""), stateName(d.status, statuses)),
        node("small", "sub", connection(d)));
      state.append(node("small", "sub", t("enforcement") + " · " + stateName(d.enforcement, ["available","unavailable","pending"])));
      const usage = node("div", "datum"), split = directions(d);
      for (const [label, value] of [
        ["upload", split[0]], ["download", split[1]],
        [d.accounting_uncertain ? "confirmedUse" : "usage", d.accounting_uncertain ? confirmedMinimum(d) : bytes(d.used_bytes)],
        ["quota", d.quota_bytes === null ? t("unlimited") : bytes(d.quota_bytes)],
        ...(d.quota_bytes !== null ? [[d.accounting_uncertain ? "minimumShare" : "measuredShare", share(d)]] : []),
        [d.accounting_uncertain || d.reserved_bytes > 0 ? "availableQuota" : "remaining", allowance(d)],
        ...(d.reserved_bytes > 0 ? [["heldAllowance", bytes(d.reserved_bytes)]] : [])
      ]) usage.append(node("small", "", t(label) + " · " + value));
      if (split[0] === t("unknown")) usage.append(node("small", "", t("splitUnknown")));
      if (d.accounting_uncertain) usage.append(node("small", "", t("incompleteUsage")));
      const manage = button("manage", () => details(d.id)); manage.dataset.deviceId = d.id;
      manage.setAttribute("aria-label", t("manage") + " · " + d.label);
      const quota = quotaMeter(d);
      if (quota) usage.append(quota);
      const time = validity(d);
      if (time.left !== null || time.state === "unlimited") usage.append(node("small", "", t("timeLeft") + " · " + timeText(time.left, time.state)));
      row.dataset.deviceId = d.id;
      // The visible Manage button remains the accessible keyboard entry.
      // Clicking anywhere else on the row opens the same detail view.
      row.addEventListener("click", event => {
        if (pending || event.target.closest("button")) return;
        returnTo = d.id; manage.focus({preventScroll:true}); details(d.id);
      });
      row.append(identity, state, usage, manage);
      return row;
    });
    $("rows").replaceChildren(...rows);
    if (focusId && !$("dialog").open) {
      const target = Array.from($("rows").querySelectorAll("button")).find(b => b.dataset.deviceId === focusId);
      target?.focus({preventScroll:true});
    }
    $("empty").hidden = !!rows.length; $("empty").textContent = t(devices.length ? "noMatch" : "empty");
  }
  let returnTo = null;
  function clearModal() {
    $("modalBody").replaceChildren(); $("modalTitle").textContent = ""; notice("modalMessage");
    modal?.historyController?.abort();
    modal = null; $("dialog").classList.remove("account-detail"); $("closeDialog").disabled = false;
  }
  function showModal(view, title) {
    const dlg = $("dialog");
    if (!dlg.open) returnTo = document.activeElement?.dataset.deviceId || null;
    clearModal(); modal = view;
    $("modalTitle").textContent = title;
    if (!dlg.open) dlg.showModal();
    $("modalTitle").tabIndex = -1; $("modalTitle").focus(); dlg.scrollTop = 0;
  }
  function dismiss() {
    if (pending) return;
    if ($("dialog").open) $("dialog").close();
    clearModal();
    const id = returnTo; returnTo = null;
    if (!secret) return;
    const target = Array.from($("rows").querySelectorAll("button")).find(b => b.dataset.deviceId === id);
    (target || $("newDevice")).focus({preventScroll:true});
  }
  $("closeDialog").addEventListener("click", dismiss);
  $("dialog").addEventListener("cancel", e => { e.preventDefault(); dismiss(); });
  const exactCount = n => typeof n === "bigint" ? n >= 0n && n <= 9223372036854775807n : Number.isSafeInteger(n) && n >= 0;
  function validity(d) {
    const states = ["awaiting_first_use","running","expired","unlimited","unknown"];
    const safeTime = n => Number.isSafeInteger(n) && n >= 0 && n <= 1e12;
    if (d.time_uncertain || !states.includes(d.validity_state) || d.validity_state === "unknown" ||
        ![d.validity_elapsed_seconds,d.validity_remaining_seconds].every(n => n === null || safeTime(n))) return {state:"unknown",elapsed:null,left:null};
    return {state:d.validity_state,elapsed:d.validity_elapsed_seconds,left:d.validity_remaining_seconds};
  }
  function timeText(value,state) {
    if (!Number.isSafeInteger(value) || value < 0) return t(state === "unlimited" ? "unlimited" : "unknown");
    const parts = [];
    for (const [unit,size] of [["day",86400],["hour",3600],["minute",60],["second",1]]) {
      const n = Math.floor(value/size); value %= size;
      if (n || (unit === "second" && !parts.length)) parts.push(new Intl.NumberFormat(locale(),{style:"unit",unit,unitDisplay:"short"}).format(n));
    }
    return parts.slice(0,2).join(" · ");
  }
  function quotaMeter(d) {
    if (!exactCount(d.quota_bytes) || BigInt(d.quota_bytes) === 0n || !exactCount(d.remaining_bytes) ||
        BigInt(d.remaining_bytes)>BigInt(d.quota_bytes)) return null;
    const m=node("progress","quota-meter");
    m.max=100; m.value=100 * (1-Number(d.remaining_bytes)/Number(d.quota_bytes));
    m.setAttribute("aria-label",t("consumedCapacity")); return m;
  }
  function svg(tag, attrs={}) {
    const n=document.createElementNS("http://www.w3.org/2000/svg",tag);
    for(const [key,value] of Object.entries(attrs)) n.setAttribute(key,String(value));
    return n;
  }
  function metric(label,value,cls="") {
    const card=node("div","metric "+cls);
    card.append(node("span","sub",t(label)),node("strong","",value));return card;
  }
  function renderVisuals(d) {
    const root=$("modalBody").querySelector(".account-visuals"), v=validity(d), split=directions(d);
    const header=node("div","visual-head");
    header.append(node("h3","",t("overview")),node("span","pill "+d.status,stateName(d.status,statuses)));
    const grid=node("div","metric-grid");
    grid.append(metric(d.accounting_uncertain?"confirmedUse":"usage",d.accounting_uncertain?confirmedMinimum(d):bytes(d.used_bytes)),
      metric("upload",split[0],"up-card"),metric("download",split[1],"down-card"),
      metric(d.accounting_uncertain || d.reserved_bytes>0?"availableQuota":"remaining",allowance(d),"balance-card"));
    const panels=node("div","visual-panels"), quota=node("section","visual-card"), time=node("section","visual-card");
    quota.append(node("h3","",t("quotaChart")));
    const meter=quotaMeter(d);
    if(meter) {
      // Available balance is authoritative. Never treat held bytes as free.
      const line=node("div","metric-line");
      line.append(node("span","",t("consumedCapacity")),node("strong","",new Intl.NumberFormat(locale(),{style:"percent",maximumFractionDigits:1}).format(meter.value/100)));
      quota.append(line,meter,node("p","sub",t("quota")+" · "+bytes(d.quota_bytes)));
    } else quota.append(node("p","sub",d.quota_bytes===null?t("unlimited"):t("unknown")));
    if (exactCount(d.reserved_bytes) && BigInt(d.reserved_bytes)>0n) quota.append(node("p","held-text",t("heldAllowance")+" · "+bytes(d.reserved_bytes)));
    if (split[0]!==t("unknown") && exactCount(d.used_bytes) && BigInt(d.used_bytes)>0n) {
      const chart=svg("svg",{viewBox:"0 0 300 14",class:"split-chart",role:"img","aria-label":t("upload")+" "+split[0]+" / "+t("download")+" "+split[1]});
      const width=300*Number(d.upload_bytes)/Number(d.used_bytes);
      chart.append(svg("rect",{x:0,y:0,width,height:14,class:"upload-fill"}),svg("rect",{x:width,y:0,width:300-width,height:14,class:"download-fill"}));
      quota.append(chart);
      const legend=node("div","chart-legend");legend.append(node("span","legend-up",t("upload")),node("span","legend-down",t("download")));quota.append(legend);
    }
    time.append(node("h3","",t("timeChart")));
    const tg=node("div","time-grid");
    tg.append(metric("timeElapsed",timeText(v.elapsed,"unknown")),metric("timeLeft",timeText(v.left,v.state))); time.append(tg);
    const stateLabel={awaiting_first_use:"validityWaiting",running:"validityRunning",expired:"expired",unlimited:"unlimited",unknown:"unknown"};
    time.append(node("p","sub",t(stateLabel[v.state])));
    if(v.elapsed!==null && v.left!==null && v.elapsed+v.left>0) {
      const m=node("meter","time-meter");m.min=0;m.max=v.elapsed+v.left;m.value=v.elapsed;m.setAttribute("aria-label",t("timeElapsed"));time.append(m);
    }
    time.append(node("p","sub",t("calendarTime")));
    panels.append(quota,time);
    const state=node("div","observation-strip");
    state.append(node("strong","",connection(d)),node("span","sub",t("tunnelUnknown")),node("span","sub",t("seen")+" · "+date(d.last_seen_at,"never")));
    if(typeof d.observed_at==="string") state.append(node("span","sub",t("observed")+" · "+date(d.observed_at,"unknown")));
    root.replaceChildren(header,grid,panels,state);
  }
  function validHistory(h) {
    const time=n=>typeof n==="number"&&Number.isFinite(n)&&n>=0&&n<=1e12;
    const reasons=new Set(["baseline","reboot","clock_discontinuity","sample_gap","source_unavailable","device_missing","observation_gap","epoch_disappeared","counter_rollback","accounting_uncertain","time_uncertain"]);
    if (!h || !Array.isArray(h.intervals) || h.intervals.length>120 || typeof h.truncated!=="boolean") throw failure("badReply");
    if(h.state==="no_observations" && !h.intervals.length && h.observed_at_unix===null) return h;
    if(h.state!=="sampled" || !time(h.observed_at_unix) || !["source_available","device_observation_available","history_incomplete"].every(k=>typeof h[k]==="boolean")) throw failure("badReply");
    for(const r of h.intervals) {
      if(!r||!time(r.start_unix)||!time(r.end_unix)||!Array.isArray(r.reasons)||r.reasons.length>reasons.size||!r.reasons.every(x=>reasons.has(x))) throw failure("badReply");
      if(r.evidence==="unknown" && r.upload_bytes===null && r.download_bytes===null && r.reasons.length) continue;
      if(!["activity_observed","no_observed_traffic"].includes(r.evidence)||r.reasons.length||r.start_unix>r.end_unix||!exactCount(r.upload_bytes)||!exactCount(r.download_bytes)||
          (BigInt(r.upload_bytes)+BigInt(r.download_bytes)>0n)!==(r.evidence==="activity_observed")) throw failure("badReply");
    }
    return h;
  }
  function renderHistory(view) {
    if(modal!==view || view?.kind!=="details") return;
    const body=$("modalBody").querySelector(".history-body"); if(!body) return;
    const h=view.history, info=node("div","history-toolbar");
    const reload=button("refresh",()=>{const d=devices.find(x=>x.id===view.id);if(d)loadHistory(view,d);},"quiet");
    reload.disabled=view.historyLoading||pending;
    info.append(node("span","sub",view.historyLoading?t("loading"):view.historyError||!h?t("historyUnavailable"):h.state==="sampled"?t("historyObserved")+" · "+date(h.observed_at_unix*1000,"unknown"):t("historyEmpty")),reload);
    const expanded=body.querySelector(".history-more")?.open===true;
    body.replaceChildren(info);
    if(!h || h.state==="no_observations") return;
    if(view.historyError) body.append(node("p","feedback",t("stale")));
    if(!h.source_available||!h.device_observation_available) body.append(node("p","feedback",t("historySourceUnavailable")));
    if(h.history_incomplete) body.append(node("p","sub",t("historyIncomplete")));
    if(h.truncated) body.append(node("p","sub",t("historyTruncated")));
    const rows=h.intervals.slice(0,24).reverse();
    if(!rows.length) {body.append(node("p","sub",t("historyEmpty")));return;}
    const chart=svg("svg",{viewBox:"0 0 640 165",class:"traffic-chart",role:"img","aria-label":t("trafficChart")});
    const scale=Math.max(1,...rows.filter(r=>r.evidence!=="unknown").map(r=>Number(r.upload_bytes)+Number(r.download_bytes)));
    const axis=svg("line",{x1:8,y1:132,x2:632,y2:132,class:"chart-axis"});chart.append(axis);
    const maxLabel=svg("text",{x:8,y:13,class:"chart-label"});maxLabel.textContent=bytes(scale);chart.append(maxLabel);
    const barWidth=624/rows.length;
    for(const [i,r] of rows.entries()) {
      const x=8+i*barWidth+barWidth*.12,w=barWidth*.76,g=svg("g");
      const title=svg("title");
      const span=date(r.start_unix*1000,"unknown")+" — "+date(r.end_unix*1000,"unknown");
      title.textContent=span+" · "+(r.evidence==="unknown"?t("unknownInterval"):t("upload")+" "+exactBytes(r.upload_bytes)+" · "+t("download")+" "+exactBytes(r.download_bytes));
      g.append(title);
      if(r.evidence==="unknown") g.append(svg("rect",{x,y:20,width:w,height:112,class:"unknown-fill"}));
      else {
        const up=112*Number(r.upload_bytes)/scale,down=112*Number(r.download_bytes)/scale;
        if(!up&&!down) g.append(svg("rect",{x,y:129,width:w,height:3,class:"idle-fill"}));
        else g.append(svg("rect",{x,y:132-down,width:w,height:down,class:"download-fill"}),svg("rect",{x,y:132-down-up,width:w,height:up,class:"upload-fill"}));
      }
      chart.append(g);
    }
    const dates=node("div","chart-dates");
    dates.append(node("span","",date(rows[0].start_unix*1000,"unknown")),node("span","",date(rows.at(-1).end_unix*1000,"unknown")));
    const legend=node("div","chart-legend");
    legend.append(node("span","legend-up",t("upload")),node("span","legend-down",t("download")),node("span","legend-unknown",t("unknownInterval")));
    body.append(node("p","hint",t("historyHint")),chart,dates,legend);
    const more=node("details","history-more");more.open=expanded;more.append(node("summary","",t("historyOlder")+" ("+number(h.intervals.length)+")"));
    const wrap=node("div","history-table-wrap"), table=node("table","history-table"), head=node("thead"), tr=node("tr");
    for(const k of ["interval","upload","download","evidence"])tr.append(node("th","",t(k)));head.append(tr);table.append(head);
    const tbody=node("tbody");
    for(const r of h.intervals) {
      const line=node("tr"), unknown=r.evidence==="unknown";
      line.append(node("td","",date(r.start_unix*1000,"unknown")+" — "+date(r.end_unix*1000,"unknown")),
        node("td","",unknown?t("unknown"):exactBytes(r.upload_bytes)),node("td","",unknown?t("unknown"):exactBytes(r.download_bytes)),
        node("td","",t(unknown?"unknownInterval":r.evidence==="activity_observed"?"observedTraffic":"noTraffic")));
      tbody.append(line);
    }
    table.append(tbody);wrap.append(table);more.append(wrap);body.append(more);
  }
  async function loadHistory(view,d) {
    if(!secret || modal!==view || view.historyLoading || pending || !navigator.onLine || document.hidden) return;
    const g=generation, ctrl=new AbortController();
    view.historyController=ctrl;view.historyLoading=true;renderHistory(view);
    try {
      const value=validHistory(await request(itemUrl(d,"history"),{controller:ctrl}));
      if(g===generation&&modal===view) {view.history=value;view.historyError=false;}
    } catch(e) {
      if(g!==generation||modal!==view) return;
      if(e.key==="auth") {endSession("auth");return;}
      if(modal===view) view.historyError=true;
    } finally {
      view.historyController=null;view.historyLoading=false;
      if(g===generation&&modal===view) renderHistory(view);
    }
  }
  function details(id) {
    const d = devices.find(item => item.id === id);
    if (!d) return;
    if (pending) return;
    showModal({kind:"details", id, history:null, historyLoading:false, historyError:false}, d.label);
    $("dialog").classList.add("account-detail");
    const historyPanel = node("section","history-panel");
    historyPanel.append(node("h3","",t("trafficChart")),node("div","history-body"));
    $("modalBody").append(node("p", "sub freshness"), node("div", "actions detail-actions"), node("p", "feedback validity-warning"), node("p", "feedback accounting"), node("p", "sub split-note"), node("section","account-visuals"), historyPanel, node("dl", "attrs"));
    updateDetails(d);
    loadHistory(modal,d);
  }
  function updateDetails(d) {
    if (!d) return;
    $("modalTitle").textContent = d.label;
    renderVisuals(d);
    renderHistory(modal);
    const dl = $("modalBody").querySelector("dl"), actions = $("modalBody").querySelector(".detail-actions");
    const split = directions(d,true);
    $("modalBody").querySelector(".freshness").textContent = (dashNotice?.stale ? t("stale") : t("updated")) + " · " + date(updatedAt, "unknown");
    const splitNote = $("modalBody").querySelector(".split-note");
    splitNote.hidden = split[0] !== t("unknown"); splitNote.textContent = t("splitUnknown");
    const validityWarning = $("modalBody").querySelector(".validity-warning");
    validityWarning.hidden = !d.time_uncertain;
    validityWarning.textContent = d.time_uncertain ? t("uncertainValidity") : "";
    const warning = $("modalBody").querySelector(".accounting");
    warning.hidden = !d.accounting_uncertain;
    warning.textContent = d.accounting_uncertain ? t("incompleteUsage") : "";
    const values = [["owner", d.owner_label],["platform", platform(d)],["core", d.core_version],["endpointMode",endpointName(d)],["access", stateName(d.status, statuses)],
      ["presence", connection(d)],["seen", date(d.last_seen_at, "never")],
      ["upload", split[0]], ["download", split[1]],
      d.accounting_uncertain ? ["confirmedUse", confirmedMinimum(d,true)] : ["usage", bytes(d.used_bytes)],
      ["quota", d.quota_bytes === null ? t("unlimited") : bytes(d.quota_bytes)],
      ...(d.quota_bytes !== null ? [[d.accounting_uncertain ? "minimumShare" : "measuredShare", share(d)]] : []),
      [d.accounting_uncertain || d.reserved_bytes > 0 ? "availableQuota" : "remaining", allowance(d)],
      ...(d.reserved_bytes > 0 ? [["heldAllowance", bytes(d.reserved_bytes)]] : []),
      ["validity", d.validity_seconds === null ? t("unlimited") : timeText(d.validity_seconds,"unknown")],
      ["timeElapsed", timeText(validity(d).elapsed,"unknown")],["timeLeft",timeText(validity(d).left,validity(d).state)],
      ["activation", date(d.activated_at,"notYet")],["expiry", d.time_uncertain ? t("unknown") : date(d.expires_at,"noExpiry")],
      ["enforcement", stateName(d.enforcement, ["available","unavailable","pending"])],["created",date(d.created_at,"unknown")]];
    if (d.accounting_uncertain && d.last_stop_reason) values.push(["lastStop", lastStop(d.last_stop_reason)]);
    dl.replaceChildren(...values.map(([key,value]) => {
      const pair = node("div"); pair.append(node("dt","",t(key)), node("dd","",value ?? t("unknown"))); return pair;
    }));
    const keys = [];
    if (d.status !== "revoked") {
      keys.push("subscriptionAccess","profile","renew","endpointChange");
      if (d.status === "active") keys.push("disable");
      if (d.status === "disabled") keys.push("enable");
      keys.push("rotate","revoke");
    }
    if (actions.dataset.keys === keys.join(",")) return;
    const focused = document.activeElement?.dataset.action;
    actions.replaceChildren(...keys.map(k => {
      const b = button(k, () => {
        const current = devices.find(item => item.id === d.id);
        if (!current) return;
        if (k === "subscriptionAccess") recoverSubscription(current);
        else if (k === "profile") downloadProfile(current);
        else if (k === "renew") policyForm(current);
        else if (k === "endpointChange") endpointForm(current);
        else if (k === "enable") perform(current, k);
        else confirmAction(current,k);
      }, k === "revoke" ? "danger" : k === "subscriptionAccess" ? "primary" : "secondary");
      b.dataset.action = k; return b;
    }));
    actions.dataset.keys = keys.join(",");
    if (focused) Array.from(actions.children).find(b => b.dataset.action === focused)?.focus();
  }
  function field(parent, name, key, type, value = "", wide = false) {
    const wrap = node("div", "field" + (wide ? " wide" : ""));
    const label = node("label", "", t(key));
    const input = node(type === "select" ? "select" : "input");
    input.id = "field-" + name; input.name = name; label.htmlFor = input.id;
    if (type !== "select") { input.type = type; input.value = value; }
    input.autocomplete = "off"; wrap.append(label,input); parent.append(wrap); return input;
  }
  // Decimal input is converted exactly to the existing wire units. A day
  // is 86400 seconds; non-integral seconds round to the nearest second.
  const unitScale=1000000000n;
  function unitValue(n,unit) {
    if (n===null || n===undefined) return "";
    const scaled=(BigInt(n)*unitScale+unit/2n)/unit;
    const frac=(scaled%unitScale).toString().padStart(9,"0").replace(/0+$/,"");
    return (scaled/unitScale).toString()+(frac?"."+frac:"");
  }
  function decimalUnits(text,unit,limit) {
    const value=text.trim().replace(/[۰-۹]/g,c=>String(c.charCodeAt(0)-1776))
      .replace(/[٠-٩]/g,c=>String(c.charCodeAt(0)-1632)).replace(/٫/g,".");
    if (!value) return null;
    if (!/^[0-9]{1,15}(?:[.][0-9]{1,9})?$/.test(value)) throw failure("invalid");
    const [whole,fraction=""]=value.split(".");
    const scaled=BigInt(whole)*unitScale+BigInt(fraction.padEnd(9,"0"));
    const amount=(scaled*unit+unitScale/2n)/unitScale;
    if(amount<1n||amount>limit)throw failure("invalid");
    return amount;
  }
  function endpointField(parent, value="default") {
    const select=field(parent,"endpoint_mode","endpointMode","select","",true);
    for(const [mode,key] of [["default","endpointDefault"],["direct_ip","endpointDirect"]]) {
      const opt=node("option","",t(key));opt.value=mode;select.append(opt);
    }
    select.value=value==="direct_ip"?"direct_ip":"default";
    const hint=node("p","hint",t("endpointHint"));hint.id="endpoint-mode-hint";
    select.parentElement.append(hint);select.setAttribute("aria-describedby",hint.id);
    return select;
  }
  function endpointForm(d) {
    showModal({kind:"endpoint",id:d.id},t("endpointChange")+" · "+d.label);
    const form=node("form");form.autocomplete="off";
    const select=endpointField(form,d.endpoint_mode);
    form.append(node("p","hint",t("endpointChangeHint")));
    const actions=node("div","actions"), save=node("button","primary",t("save"));save.type="submit";
    actions.append(save,button("cancel",()=>details(d.id)));form.append(actions);
    form.addEventListener("submit",e=>{
      e.preventDefault();if(pending)return;
      if(select.value==="direct_ip" && d.core_version!=="1.14.7"){notice("modalMessage",t("coreHint"));return;}
      if(select.value===(d.endpoint_mode||"default")){details(d.id);return;}
      perform(d,"endpoint-mode",{endpoint_mode:select.value});
    });
    $("modalBody").append(form);
  }
  function policyForm(d = null) {
    showModal({kind:"form", id:d?.id}, t(d ? "renew" : "add"));
    const form = node("form"); form.autocomplete = "off";
    if (d?.time_uncertain) form.append(node("p", "feedback validity-warning", t("uncertainValidity")));
    if (d?.accounting_uncertain || d?.reserved_bytes > 0) {
      const note = node("div", "feedback");
      if (d.accounting_uncertain) note.append(node("p", "", t("incompleteUsage")));
      if (d.reserved_bytes > 0) note.append(node("p", "", t("heldAllowance") + " · " + bytes(d.reserved_bytes)));
      note.append(node("p", "", t("availableQuota") + " · " + allowance(d)));
      form.append(note);
    }
    const grid = node("div", "fields"); form.append(grid);
    if (!d) {
      for (const [name,key] of [["owner_label","owner"],["label","label"]]) {
        const input = field(grid,name,key,"text"); input.required = true; input.maxLength = 80;
      }
      const platform = field(grid,"platform","platform","select");
      for (const key of ["android","ios"]) { const opt = node("option","",t(key)); opt.value = key; platform.append(opt); }
      const core = field(grid,"core_version","core","text","1.14.7"); core.required = true; core.dir = "ltr"; core.spellcheck = false;
      const hint = node("span","hint",t("coreHint")); hint.id = "core-hint";
      core.parentElement.append(hint); core.setAttribute("aria-describedby",hint.id);
      endpointField(grid);
    }
    const units=[["quota_gb","quotaInput","quotaHint","quota_bytes",1000000000n,2n**60n],
      ["validity_days","durationInput","durationHint","validity_seconds",86400n,BigInt(10*366*86400)]];
    const initial={};
    for (const [name,key,hintKey,wire,unit] of units) {
      initial[name]=unitValue(d?.[wire],unit);
      const input=field(grid,name,key,"text",initial[name]);
      input.inputMode="decimal";input.dir="ltr";input.maxLength=25;
      const hint=node("span","hint",t(hintKey));hint.id=name+"-hint";
      input.parentElement.append(hint);input.setAttribute("aria-describedby",hint.id);
    }
    let expiryChoice;
    if (d) {
      expiryChoice = field(grid,"expiry_choice","expiryChoice","select","",true);
      for (const key of ["preserve","replace","remove"]) {
        const option = node("option","",t(key)); option.value = key; expiryChoice.append(option);
      }
    }
    const expiry = field(grid,"expires_at","absoluteInput","datetime-local","",true); expiry.step = "any";
    if (expiryChoice) {
      expiry.parentElement.hidden = true;
      expiryChoice.addEventListener("change", () => {
        expiry.parentElement.hidden = expiryChoice.value !== "replace";
        expiry.required = !expiry.parentElement.hidden;
        if (!expiry.required) expiry.value = "";
      });
    }
    let reset;
    if (d) {
      const label = node("label","checkbox"); reset = node("input"); reset.type = "checkbox"; label.append(reset,document.createTextNode(t("reset")));
      form.append(label);
    }
    const actions = node("div","actions");
    const submit = node("button","primary",t(d ? "save" : "add")); submit.type = "submit";
    actions.append(submit,button("cancel", () => d ? details(d.id) : dismiss())); form.append(actions);
    form.addEventListener("submit", e => {
      e.preventDefault(); if (pending) return;
      const data = {};
      if (!d) {
        for (const name of ["owner_label","label","platform","core_version","endpoint_mode"]) {
          data[name] = form.elements[name].value.trim();
          if (!data[name]) { form.elements[name].focus(); notice("modalMessage",t("invalid")); return; }
        }
      }
      if(!d && data.endpoint_mode==="direct_ip" && data.core_version!=="1.14.7"){notice("modalMessage",t("coreHint"));return;}
      for(const [name,,,wire,unit,limit] of units) {
        const input=form.elements[name];
        if(d && input.value===initial[name])continue;
        try {
          const exact=decimalUnits(input.value,unit,limit);
          if(d && exact!==null && d[wire]!==null && exact===BigInt(d[wire]))continue;
          if(d && exact===null && d[wire]===null)continue;
          data[wire]=wire==="validity_seconds" && exact!==null ? Number(exact) : exact;
        }catch{input.focus();notice("modalMessage",t("invalid"));return;}
      }
      if (!d || expiryChoice.value !== "preserve") {
        const deadline = expiry.value ? new Date(expiry.value) : null;
        if (deadline && Number.isNaN(deadline.getTime())) { expiry.focus(); notice("modalMessage",t("dateInvalid")); return; }
        data.expires_at = deadline ? deadline.toISOString() : null;
      }
      if (d) data.reset_usage = reset.checked;
      if (d && reset.checked) confirmAction(d,"reset",data,form);
      else perform(d,d ? "renew" : "add",data);
    });
    $("modalBody").append(form);
  }
  function confirmAction(d,key,data,previousForm) {
    showModal({kind:"confirm",id:d.id},t(key) + " · " + d.label);
    const actions = node("div","actions");
    actions.append(button("cancel", () => {
      if (!previousForm) { details(d.id); return; }
      showModal({kind:"form",id:d.id},t("renew")); $("modalBody").append(previousForm);
    }), button("confirm", () => perform(d,key === "reset" ? "renew" : key,data), "danger"));
    $("modalBody").append(node("p","",t(key+"Ask")),actions);
    actions.firstChild.focus();
  }
  function setPending(value) {
    pending = value;
    if (value) {
      clearTimeout(refreshTimer); ++refreshId; refreshing = false;
    }
    $("refresh").disabled = value; $("newDevice").disabled = value; $("closeDialog").disabled = value;
    $("modalBody").querySelectorAll("button,input,select").forEach(el => { el.disabled = value; });
    if (value) notice("modalMessage",t("working"),"info");
    else schedule();
  }
  async function perform(d,key,data = {}) {
    if (pending || !secret) return;
    const g = generation; setPending(true);
    const issuing = key === "add" || key === "rotate";
    try {
      const url = key === "add" ? api : itemUrl(d,key === "rotate" ? "rotate-token" : key);
      const result = await request(url,{method:"POST", data});
      if (generation !== g) return;
      setPending(false);
      if (issuing) {
        if (typeof result?.client_token !== "string" || !result.client_token) throw failure("resultLost");
        issue(result);
      } else {
        dismiss(); dashboardNotice("done",false,"success");
      }
      await refresh();
    } catch (e) {
      if (generation !== g) return;
      setPending(false);
      if (e.key === "auth") { endSession("auth"); return; }
      const k = errorKey(e);
      const ambiguous = ["network","badReply","server","resultLost"].includes(k);
      if (ambiguous) {
        // A lost response can follow a committed write. Never replay a mutation.
        showModal({kind:"outcome"},t(key==="endpoint-mode"?"endpointChange":key)); $("modalBody").append(button("close",dismiss));
        notice("modalMessage", t(issuing ? "resultLost" : "uncertain"));
        await refresh();
      } else notice("modalMessage",t(k));
    }
  }
  async function recoverSubscription(d) {
    if (pending || !secret) return;
    const g=generation, view=modal;
    setPending(true);
    try {
      const result=await request(itemUrl(d,"subscription"));
      if(g!==generation||modal!==view)return;
      if(result?.device?.id!==d.id||typeof result.client_token!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(result.client_token))throw failure("badReply");
      setPending(false);
      issue(result,d);
    }catch(e){
      if(g!==generation||modal!==view)return;
      setPending(false);
      if(e.key==="auth")endSession("auth");
      else notice("modalMessage",t(errorKey(e)));
    }finally{
      if(g===generation&&pending)setPending(false);
    }
  }
  async function downloadProfile(d) {
    if (pending) return;
    const g = generation; setPending(true);
    try {
      const blob = await request(itemUrl(d,"profile"),{attachment:true});
      if (generation !== g) return;
      const url = URL.createObjectURL(blob), a = node("a");
      a.href = url; a.download = "bynet-profile.json"; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notice("modalMessage",t("downloadStarted"),"success");
    } catch (e) {
      if (generation !== g) return;
      if (e.key === "auth") endSession("auth"); else notice("modalMessage",t(errorKey(e)));
    } finally { if (generation === g) setPending(false); }
  }
  function validatedSubscriptionURL(value,token) {
    try {
      const url=new URL(value);
      if(url.protocol!=="https:"||url.username||url.password||url.search||url.hash||value.length>512||
          !/^[A-Za-z0-9_-]{43}$/.test(token)||url.pathname!=="/s/"+token+"/profile.json")return null;
      return url;
    } catch {return null;}
  }
  function addSubscriptionQR(body,importLink) {
    // Native Sing-Box scans its import URI; ByNet unwraps the same URI.
    // The QR remains bearer-equivalent, generated locally and concealed.
    const panel=node("section","qr-panel"), picture=node("div","qr-picture");
    const reveal=button("showQR",()=>{
      if(picture.children.length) {picture.replaceChildren();reveal.textContent=t("showQR");return;}
      try {
        const z=window.ZXing, matrix=new z.QRCodeWriter().encode(importLink,z.BarcodeFormat.QR_CODE,320,320,new Map());
        const canvas=node("canvas","qr-canvas");canvas.width=matrix.getWidth();canvas.height=matrix.getHeight();
        canvas.setAttribute("aria-label",t("showQR"));const ctx=canvas.getContext("2d");
        ctx.fillStyle="#fff";ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle="#000";
        for(let y=0;y<canvas.height;y++)for(let x=0;x<canvas.width;x++)if(matrix.get(x,y))ctx.fillRect(x,y,1,1);
        const save=button("saveQR",()=>{
          const a=node("a");a.href=canvas.toDataURL("image/png");a.download="bynet-profile.png";a.click();
        });
        picture.append(canvas,node("p","hint",t("qrWarning")),save);reveal.textContent=t("hideQR");
      } catch {picture.replaceChildren(node("p","feedback",t("qrFailed")));reveal.textContent=t("hideQR");}
    });
    panel.append(reveal,picture);body.append(panel);
  }
  function issue(result, previous=null) {
    showModal({kind:"issuance"},t("subscriptionAccess"));
    const body = $("modalBody");
    body.append(node("p","",t("oneTime")));
    function addCredential(key, value) {
      const input = field(body,key,key,"password",value,true);
      input.readOnly = true; input.className = "token"; input.dir = "ltr"; input.spellcheck = false;
      const actions = node("div","actions");
      const reveal = button("reveal", () => {
        input.type = input.type === "password" ? "text" : "password";
        reveal.textContent = t(input.type === "password" ? "reveal" : "hide");
      });
      const copy = button("copy",async () => {
        const view = modal;
        try {
          await navigator.clipboard.writeText(input.value);
          if (modal === view) notice("modalMessage",t("copied"),"success");
        } catch { if (modal === view) notice("modalMessage",t("copyManual"),"info"); }
      });
      actions.append(reveal,copy); input.parentElement.append(actions);
    }
    if (typeof result.device?.id === "string" && result.device.id) {
      const fileActions=node("div","actions");
      const fileButton=button("profile", () => downloadProfile(result.device));
      fileButton.dataset.action="profile";fileActions.append(fileButton);
      body.append(fileActions);
    }
    const url=typeof result.subscription_url === "string" ? validatedSubscriptionURL(result.subscription_url,result.client_token) : null;
    if(url) {
      addCredential("subscription",url.href);
      body.append(node("p","hint",t("profileLinkHint")));
      const importLink="sing-box://import-remote-profile?url="+encodeURIComponent(url.href)+"#ByNet";
      addSubscriptionQR(body,importLink);
    } else body.append(node("p","hint",t("noneLinks")));
    const actions = node("div","actions");
    actions.append(previous ? button("backDetails",()=>details(previous.id),"primary") : button("finish",dismiss,"primary")); body.append(actions);
  }
  $("language").addEventListener("click", () => {
    language = language === "fa" ? "en" : "fa"; applyLanguage();
    if (!signingIn) notice("loginMessage");
  });
  function signOut() {
    const key = secret;
    endSession();
    if (key) fetch("/v1/admin/logout", {method:"POST", headers:{Authorization:"Bearer "+key,"Content-Type":"application/json"}, body:"{}",
      cache:"no-store", credentials:"omit", redirect:"error", referrerPolicy:"no-referrer", keepalive:true}).catch(()=>{});
  }
  $("logout").addEventListener("click", signOut);
  $("newDevice").addEventListener("click", () => policyForm());
  $("findDevice").addEventListener("input", renderDashboard); $("statusFilter").addEventListener("change", renderDashboard);
  $("refresh").addEventListener("click", refresh);
  document.addEventListener("visibilitychange", () => { if (document.hidden) clearTimeout(refreshTimer); else refresh(); });
  window.addEventListener("online",refresh);
  window.addEventListener("offline", () => { clearTimeout(refreshTimer); if (secret) dashboardNotice("offlineHint",!!updatedAt); });
  window.addEventListener("pagehide", signOut);
  applyLanguage();
})();

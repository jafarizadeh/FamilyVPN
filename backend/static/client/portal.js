'use strict';
(() => {
    const $ = id => document.getElementById(id);
    const copy = {
        validityTitle:['اعتبار زمانی','Validity period'],elapsed:['سپری‌شده','Elapsed validity'],timeLeft:['باقی‌مانده','Remaining validity'],
        calendarTime:['اعتبار تقویمی است، نه مدت اتصال تونل.','Calendar validity, not connected time.'],
        validityRunning:['در حال سپری شدن','Running'],validityWaiting:['در انتظار اولین استفاده','Awaiting first use'],
        activityTitle:['فعالیت اشتراک','Subscription activity'],serverPolicy:['آمادگی سرویس','Service readiness'],recentTraffic:['ترافیک اخیر','Recent traffic'],
        idleTraffic:['بدون ترافیک اخیر','No recent traffic'],restricted:['دسترسی محدود','Restricted access'],
        tunnelNote:['فعالیت ثبت‌شده در سرور، وضعیت دقیق اتصال گوشی را نشان نمی‌دهد.','Server-observed activity is not the phone’s exact tunnel state.'],
        observed:['زمان مشاهدهٔ سرور','Server observation'],autoRefresh:['تازه‌سازی خودکار هر ۳۰ ثانیه، هنگام باز بودن صفحه','Automatically checks every 30 seconds while visible'],
        shareTitle:['استفاده روی دستگاه دیگر','Use on another device'],shareIntro:['همان اشتراک را به دستگاه مورد اعتماد دیگری منتقل کنید. مصرف و اعتبار بین همه استفاده‌کنندگان این اشتراک مشترک است.','Transfer the same subscription to another trusted device. Usage and validity are shared across all users of this subscription.'],
        shareOpen:['اشتراک‌گذاری پروفایل','Share subscription'],shareUnavailable:['برای انتقال، یک اشتراک معتبر و فعال را بارگذاری کنید.','Load a verified active subscription to share.'],
        shareReady:['آمادهٔ انتقال همان اشتراک','Ready to share the same subscription'],
        shareWarning:['فایل، لینک و QR مانند رمز دسترسی هستند. فقط با دستگاه‌های مورد اعتماد خود به اشتراک بگذارید. لغو پروفایل روی همه دستگاه‌های دارای همان کلید اثر می‌گذارد.','The file, link and QR are access credentials. Share privately with your own trusted devices only. Revoking the profile affects every device using it.'],
        samePlatform:['پروفایل فعلی برای سیستم‌عامل مشخصی صادر شده است. انتقال به همان سیستم‌عامل توصیه می‌شود؛ استفاده بین Android و iOS باید جداگانه بررسی شود.','This profile is issued for a specific operating system. Transfer to the same OS; cross-platform use requires separate validation.'],
        localShare:['این پیش‌نمایش فقط روی همین رایانه قابل استفاده است. لینک محلی روی گوشی دیگر کار نمی‌کند.','Local preview only: this loopback link cannot reach the server from another phone.'],
        shareConsent:['می‌دانم این اطلاعات دسترسی مشترک به حساب می‌دهند.','I understand this grants shared access to the account.'],
        reveal:['نمایش لینک','Reveal link'],hideLink:['پنهان کردن لینک','Hide link'],copyLink:['کپی لینک','Copy link'],copied:['لینک کپی شد.','Link copied.'],
        copyManual:['لینک را نمایش دهید و دستی کپی کنید.','Reveal the link and copy it manually.'],showQR:['نمایش QR برای Sing-Box و ByNet','Show QR for Sing-Box and ByNet'],saveQR:['ذخیره QR','Save QR'],
        saveShareFile:['دریافت فایل پروفایل (JSON)','Download profile file (JSON)'],profileLink:['لینک پروفایل (HTTPS)','Profile URL (HTTPS)'],nativeShare:['اشتراک‌گذاری سیستم','Share using device'],
        shareFileHint:['فایل JSON را مستقیماً در Sing-Box وارد کنید. برای مشاهده وضعیت حساب در پرتال، از لینک یا QR همین پروفایل استفاده کنید.','Import the JSON file directly in Sing-Box. Use the same profile URL or QR to view account status in the portal.'],
        qrUnavailable:['تولید QR ممکن نشد؛ از لینک یا فایل استفاده کنید.','QR generation unavailable; use the link or file.'],

        personal:['فضای شخصی','Personal portal'], title:['حساب من','My account'], clear:['پاک کردن نشست','Clear session'],
        usage:['کل مصرف اندازه‌گیری‌شده','Total measured'], remaining:['حجم باقی‌مانده','Remaining data'], expires:['پایان اعتبار','Expires'],
        recorded:['کل مصرف اندازه‌گیری‌شده (حداقل)','Total measured (minimum)'],exactUsage:['جزئیات دقیق مصرف (بایت)','Exact usage (bytes)'],available:['ماندهٔ سهمیه به گزارش سرور','Quota balance reported by server'],
        upload:['ارسال','Upload'],downloadLabel:['دریافت','Download'],atLeast:['دست‌کم','At least'],
        measuredShare:['درصد مصرف اندازه‌گیری‌شده','Measured share'],minimumShare:['حداقل درصد مصرف اندازه‌گیری‌شده','Minimum measured share'],
        splitUnknown:['تفکیک ارسال و دریافت در دسترس نیست.','Directional breakdown unavailable.'],
        held:['سهمیهٔ کنارگذاشته‌شده برای ترافیک اندازه‌گیری‌نشده','Allowance held for unmeasured traffic'],
        incomplete:['بخشی از ترافیک ثبت نشده است. مصرف واقعی ممکن است بیشتر باشد.','Some traffic could not be measured. Actual usage may be higher.'],
        validityReview:['مدیر باید مدت اعتبار این اشتراک را بررسی کند.','An administrator needs to review this subscription’s validity period.'],
        stopExpired:['آخرین نشست با پایان اعتبار متوقف شد.','The last session ended at expiry.'],stopController:['ارتباط سرور کنترل با آخرین نشست قطع شد.','The controller lost contact with the last session.'],
        stopRuntime:['سرویس VPN در آخرین نشست از دسترس خارج شد.','The VPN service became unavailable during the last session.'],
        meterLabel:['درصد سهمیه‌ای که دیگر در دسترس نیست','Share of allowance no longer available'],
        refresh:['به‌روزرسانی','Refresh'], connection:['اتصال دستگاه','Device connection'],
        engine:['برای شروع یا توقف VPN و دیدن وضعیت تونل، sing-box را روی دستگاه باز کنید.','Start or stop the VPN and check the tunnel state in sing-box on this device.'],
        open:['باز کردن در sing-box','Open in sing-box'], download:['دریافت فایل JSON','Download JSON'],
        import:['افزودن پروفایل','Add a profile'], importHint:['لینک اشتراک یا لینک Sing-Box، فایل ByNet یا JSON، یا کد QR را وارد کنید.','Enter a subscription or Sing-Box import link, a ByNet or JSON file, or scan a QR code.'],
        link:['لینک اشتراک یا توکن دستگاه','Subscription link or device token'],load:['بارگذاری اشتراک','Load subscription'],
        file:['فایل JSON','JSON file'],qr:['کد QR','QR code'],memory:['اطلاعات پروفایل فقط تا زمانی که این صفحه باز است نگه داشته می‌شود.','Profile details stay in memory while this page is open.'],
        guide:['راهنمای راه‌اندازی','Setup guide'],
        step1:['برنامهٔ رسمی sing-box را روی اندروید یا آیفون نصب کنید.','Install the official sing-box app on Android or iPhone.'],
        step2:['لینک دستگاه را در این صفحه بارگذاری کنید و «باز کردن در sing-box» را بزنید. برای فایل محلی، فایل JSON را از بخش پروفایل‌های sing-box وارد کنید.','Load your device link here and choose Open in sing-box. For a local file, import the JSON from the profiles screen in sing-box.'],
        step3:['پروفایل را در sing-box انتخاب کنید، اتصال را بزنید و به درخواست VPN سیستم پاسخ دهید. برای قطع اتصال به همان برنامه برگردید.','Select the profile in sing-box, start it, and approve the system VPN prompt. Return to sing-box to disconnect.'],
        install:['برای افزودن این پرتال به صفحهٔ اصلی، در اندروید منوی مرورگر و در آیفون منوی اشتراک‌گذاری Safari را باز کنید.','To add the portal to your Home Screen, use your browser menu on Android or the Share menu in Safari on iPhone.'],
        history:['رخدادهای این نشست','Session events'], close:['بستن','Close'],qrText:['QR مشترک Sing-Box و ByNet یا QR اشتراک قدیمی را اسکن کنید؛ یا تصویر ذخیره‌شده را انتخاب کنید.','Scan the shared Sing-Box and ByNet import QR or a legacy subscription QR, or choose a saved image.'],
        camera:['فعال کردن دوربین','Start camera'],image:['تصویر QR','QR image'], cameraOff:['دوربین در دسترس نیست. یک تصویر PNG یا JPEG انتخاب کنید.','Camera unavailable. Choose a PNG or JPEG image.'],
        scanning:['در حال خواندن کد…','Looking for a QR code…'],noQR:['کد اشتراک خوانده نشد. یک تصویر واضح PNG یا JPEG، حداکثر ۵ مگابایت، انتخاب کنید.','No readable subscription QR code. Choose a clear PNG or JPEG up to 5 MB.'],
        linked:['اشتراک بارگذاری شد','Subscription loaded'], rejected:['دسترسی رد شد','Access rejected'],
        pending:['در انتظار اشتراک','Awaiting subscription'], fileOnly:['فایل محلی','Local file'], empty:['برای دیدن مصرف و اعتبار، اشتراک خود را بارگذاری کنید.','Load your subscription to see usage and expiry.'],
        noMeta:['فایل JSON اطلاعات حساب سرور را ندارد.','This JSON file has no server account information.'],noCheck:['هنوز از سرور استعلام نشده است.','No server update yet.'],
        updated:['آخرین استعلام','Last checked'],offline:['آفلاین','Offline'],stale:['آخرین اطلاعات دریافت‌شده','Last available data'],ready:['آماده','Ready'],
        notReady:['سرویس پروفایل روی سرور آماده نیست.','The server’s profile service is unavailable.'], provisioning:['سرور در حال اعمال تنظیمات این دستگاه است.','The server is applying this device’s settings.'], lastTraffic:['آخرین ترافیک ثبت‌شده در سرور','Traffic last observed by the server'],
        checking:['در حال استعلام از سرور…','Checking with server…'],unknown:['نامشخص','Unknown'],unlimited:['بدون محدودیت','Unlimited'],
        firstUse:['از اولین استفاده','From first use'],noDeadline:['بدون تاریخ پایان','No deadline'],quota:['سهمیه','Quota'],
        active:['فعال','Active'],disabled:['غیرفعال','Disabled'],expired:['منقضی','Expired'],exhausted:['حجم تمام شده','Quota exhausted'],revoked:['لغو شده','Revoked'],
        invalid:['لینک اشتراک یا توکن دستگاه معتبر نیست.','Enter a valid ByNet subscription link or device token.'],
        wrongOrigin:['این اشتراک متعلق به سرور دیگری است. برای دیدن حساب، پرتال همان سرور را باز کنید؛ برای وارد کردن پروفایل می‌توانید sing-box را باز کنید.','This subscription belongs to a different server. Open that server’s portal to see the account, or import this link in sing-box.'],
        unauthorized:['توکن دستگاه پذیرفته نشد. لینک تازه را از مدیر دریافت کنید.','The device token was rejected. Ask the administrator for a current link.'],
        denied:['سیاست حساب اجازه دریافت پروفایل را نمی‌دهد.','Account policy prevents a profile download.'],unavailable:['سرور پاسخ معتبر نداد. دوباره تلاش کنید.','The server is unavailable or returned invalid data. Try again.'],
        invalidFile:['فایل معتبر ByNet یا JSON موبایل sing-box، حداکثر ۲۵۶ کیبی‌بایت، انتخاب کنید.','Choose a valid ByNet file or sing-box mobile JSON, up to 256 KiB.'],
        fileLoaded:['فایل محلی بارگذاری شد.','Local profile loaded.'],linkLoaded:['اشتراک بارگذاری شد.','Subscription loaded.'],statusOK:['وضعیت حساب دریافت شد.','Account status received.'],
        saved:['فایل برای دریافت آماده شد.','Profile download prepared.'],handed:['درخواست باز کردن sing-box ارسال شد. اگر باز نشد، فایل JSON را وارد کنید.','Requested sing-box to open. If it did not open, import the JSON file instead.'],
        noEvents:['هنوز رخدادی ثبت نشده است.','No events yet.'],fileGuide:['فایل را در بخش پروفایل‌های sing-box وارد کنید؛ سپس اتصال را در همان برنامه شروع کنید.','Import the file from the profiles screen in sing-box, then start the tunnel there.'],
        offlineHint:['دسترسی شبکه قطع است؛ حساب به‌روز نمی‌شود.','The network is offline. Account data cannot refresh.']
    };
    let en = false, profile = null, account = null, seen = null, feedback = '', problem = '', busy = false;
    let generation = 0, controller = null, refreshTimer = null, shareEpoch = 0, lastSuccess = null;
    const REFRESH_MS = 30000;
    const FRESH_MS = 45000;
    const objectURLs = new Set();
    const logs = [];
    const t = key => copy[key][en ? 1 : 0];
    const locale = () => en ? 'en-GB' : 'fa-IR';
    const date = value => new Intl.DateTimeFormat(locale(), {dateStyle:'medium',timeStyle:'short'}).format(new Date(value));
    function record(key) {
        if (logs[0]?.key === key && Date.now() - logs[0].at < 2000) return;
        logs.unshift({key, at:Date.now()}); if (logs.length > 30) logs.pop();
    }
    function inform(key, log = true) { feedback = key; if (log) record(key); paint(); }
    const integer = n => typeof n === 'bigint' ? n >= 0n : Number.isSafeInteger(n) && n >= 0;
    function bytes(n, minimum=false) {
        if (!integer(n)) return t('unknown');
        const units=['B','kB','MB','GB','TB','PB','EB'];
        let value=BigInt(n), divisor=1n, step=0;
        while(value>=divisor*1000n && step<units.length-1){divisor*=1000n;step++;}
        // For a recorded minimum, floor the decimal display rather than
        // rounding upwards and claiming unmeasured bytes.
        const scaled=minimum ? Number(value*100n/divisor)/100 : Number(value)/Number(divisor);
        return new Intl.NumberFormat(locale(),{maximumFractionDigits:2,useGrouping:false}).format(scaled)+' '+units[step];
    }
    function exactBytes(n) {
        if (!integer(n)) return t('unknown');
        return new Intl.NumberFormat(locale(),{style:'unit',unit:'byte',unitDisplay:'short',maximumFractionDigits:0}).format(n);
    }
    function paintAmount(element,n,minimum=false,empty='—') {
        if (!element)return;
        element.replaceChildren();element.removeAttribute('title');
        if(!integer(n)){element.textContent=empty;return;}
        if(minimum){
            const marker=document.createElement('span');marker.className='minimum-marker';marker.textContent=t('atLeast');element.append(marker,' ');
        }
        const amount=document.createElement('bdi');amount.dir='ltr';amount.className='amount';amount.textContent=bytes(n,minimum);element.append(amount);
        element.title=(minimum?t('atLeast')+' ':'')+exactBytes(n);
    }
    function paintExact(element,n,minimum=false) {
        if(!element)return;
        element.replaceChildren();
        if(!integer(n)){element.textContent=t('unknown');return;}
        if(minimum)element.append(t('atLeast')+' ');
        const value=document.createElement('bdi');value.dir='auto';value.textContent=exactBytes(n);element.append(value);
    }
    function parseStatus(raw) {
        return JSON.parse(raw, (key, value, context) => {
            if (['used_bytes','quota_bytes','remaining_bytes','reserved_bytes','upload_bytes','download_bytes'].includes(key) &&
                typeof value === 'number' && !Number.isSafeInteger(value) && /^\d{1,20}$/.test(context?.source)) return BigInt(context.source);
            return value;
        });
    }
    function directions(o) {
        const exact = n => typeof n === 'bigint' ? n >= 0n : Number.isSafeInteger(n) && n >= 0;
        return [o.upload_bytes,o.download_bytes,o.used_bytes].every(exact) &&
            BigInt(o.upload_bytes) + BigInt(o.download_bytes) === BigInt(o.used_bytes) ? [o.upload_bytes,o.download_bytes] : [null,null];
    }
    function timeText(value, state) {
        if (!Number.isSafeInteger(value) || value < 0) return t(state === 'unlimited' ? 'unlimited' : 'unknown');
        const parts = [];
        for (const [unit,size] of [['day',86400],['hour',3600],['minute',60],['second',1]]) {
            const n = Math.floor(value/size); value %= size;
            if(n || (unit === 'second' && !parts.length)) parts.push(new Intl.NumberFormat(locale(),{style:'unit',unit,unitDisplay:'short'}).format(n));
        }
        return parts.slice(0,2).join(' · ');
    }
    function validity(o) {
        const states=['awaiting_first_use','running','expired','unlimited','unknown'];
        const valid=n=>n===null || Number.isSafeInteger(n) && n>=0 && n<=1e12;
        if(o.time_uncertain || !states.includes(o.validity_state) || o.validity_state==='unknown' ||
           !valid(o.validity_elapsed_seconds) || !valid(o.validity_remaining_seconds)) return {state:'unknown',elapsed:null,left:null};
        return {state:o.validity_state,elapsed:o.validity_elapsed_seconds,left:o.validity_remaining_seconds};
    }
    const statuses = ['active','disabled','expired','exhausted','revoked'];
    function statusData(o) {
        if (!o || !statuses.includes(o.status)) throw Error('unavailable');
        for (const k of ['used_bytes','quota_bytes','remaining_bytes','validity_seconds']) {
            if (!(k in o)) throw Error('unavailable');
            if (o[k] === null && k !== 'used_bytes') continue;
            if (!integer(o[k]) || o[k] > (k === 'used_bytes' ? 2 ** 61 : k === 'validity_seconds' ? 10 * 366 * 86400 : 2 ** 60)) throw Error('unavailable');
        }
        for (const k of ['expires_at','activated_at']) {
            if (!(k in o) || (o[k] !== null && (typeof o[k] !== 'string' || !Number.isFinite(Date.parse(o[k]))))) throw Error('unavailable');
        }
        for (const flag of ['accounting_uncertain','time_uncertain']) {
            if (flag in o && typeof o[flag] !== 'boolean') throw Error('unavailable');
        }
        const [upload,download] = directions(o);
        const held = integer(o.reserved_bytes) && o.reserved_bytes <= 2 ** 60 ? o.reserved_bytes : null;
        return {upload,download,held,uncertain:o.accounting_uncertain === true, timeUncertain:o.time_uncertain === true, lastStop:o.last_stop_reason, status:o.status,used:o.used_bytes,limit:o.quota_bytes,left:o.remaining_bytes,ends:o.expires_at,duration:o.validity_seconds,activated:o.activated_at,
            label:typeof o.label==='string' && o.label.length<=80 ? o.label : null,
            platform:['android','ios'].includes(o.platform) ? o.platform : null,
            validity:validity(o),
            observed:typeof o.observed_at==='string' && Number.isFinite(Date.parse(o.observed_at)) ? o.observed_at : null,
            activity:['recent_traffic','no_recent_traffic','restricted','unknown'].includes(o.activity_state) ? o.activity_state : 'unknown',
            enforcement:o.enforcement,lastTraffic:typeof o.last_seen_at === 'string' && Number.isFinite(Date.parse(o.last_seen_at)) ? o.last_seen_at : null};
    }
    function paint() {
        document.documentElement.lang = en ? 'en' : 'fa'; document.documentElement.dir = en ? 'ltr' : 'rtl';
        document.title = 'ByNet | ' + t('title');
        $('language').textContent = en ? 'فارسی' : 'English'; $('language').lang = en ? 'fa' : 'en';
        document.querySelectorAll('[data-i]').forEach(n => { n.textContent = t(n.dataset.i); });
        const hasURL = profile?.kind === 'url', local = profile?.kind === 'file';
        const same = hasURL && profile.url.origin === location.origin;
        const blocked = problem === 'unauthorized' || problem === 'denied';
        const source = local ? 'fileOnly' : hasURL ? (blocked ? 'rejected' : 'linked') : 'pending';
        $('policy').textContent = t(account?.status || source);
        if($('profileLabel')) {
            const label=[account?.label,account?.platform==='android'?'Android':account?.platform==='ios'?'iOS':null].filter(Boolean).join(' · ');
            $('profileLabel').textContent=label;$('profileLabel').hidden=!label;
        }
        const incomplete = account?.uncertain === true;
        $('usageTitle').textContent = t(incomplete ? 'recorded' : 'usage');
        $('balanceTitle').textContent = t((incomplete || account?.held > 0) && account.limit !== null ? 'available' : 'remaining');
        const reason = {expired:'stopExpired',controller_lost:'stopController',runtime_unavailable:'stopRuntime'};
        const suffix = incomplete && Object.hasOwn(reason, account.lastStop) ? ' ' + t(reason[account.lastStop]) : '';
        $('accountingNote').textContent = incomplete ? t('incomplete') + suffix : '';
        $('accountingNote').hidden = !incomplete;
        paintAmount($('used'),account?.used,incomplete);
        // Optional elements let a new script coexist with the previous static shell.
        for (const [id,label,key] of [['upload','upload','upload'],['downloadUsage','downloadLabel','download']]) {
            paintAmount($(id),account?.[key],incomplete,t('unknown'));
            if ($(id + 'Title')) $(id + 'Title').textContent = t(label);
        }
        if ($('exactUsage')) {
            $('exactUsage').hidden=!account;
            $('exactUsage').querySelector('summary').textContent=t('exactUsage');
            if(!account)$('exactUsage').open=false;
            paintExact($('exactUsed'),account?.used,incomplete);
            paintExact($('exactUpload'),account?.upload,incomplete);
            paintExact($('exactDownload'),account?.download,incomplete);
        }
        if ($('splitNote')) { $('splitNote').hidden = !account || account.upload !== null; $('splitNote').textContent = t('splitUnknown'); }
        if ($('heldNote')) { $('heldNote').hidden = !(account?.held > 0); $('heldNote').textContent = account?.held > 0 ? t('held') + ' · ' + bytes(account.held) : ''; }
        $('quota').textContent = account ? t('quota') + ' · ' + (account.limit === null ? t('unlimited') : bytes(account.limit)) : t(local ? 'noMeta' : hasURL ? 'noCheck' : 'empty');
        paintAmount($('remaining'),account?.limit===null?null:account?.left,false,account?.limit===null?t('unlimited'):'—');
        if ($('elapsedTime')) {
            const v=account?.validity || {state:'unknown',elapsed:null,left:null};
            $('elapsedTime').textContent=account?timeText(v.elapsed,'unknown'):'—';
            $('remainingTime').textContent=account?timeText(v.left,v.state):'—';
            $('validityState').textContent=account?t({awaiting_first_use:'validityWaiting',running:'validityRunning',expired:'expired',unlimited:'unlimited',unknown:'unknown'}[v.state]):'—';
            const meter=$('timeMeter');meter.hidden=v.elapsed===null||v.left===null||v.elapsed+v.left<=0;
            if(!meter.hidden){meter.max=v.elapsed+v.left;meter.value=v.elapsed;meter.setAttribute('aria-label',t('elapsed'));}
        }
        if ($('directionChart')) {
            const show=account?.upload!==null && account?.download!==null && account && Number(account.used)>0;
            $('directionChart').toggleAttribute('hidden',!show);$('directionLegend').hidden=!show;
            if(show){const w=300*Number(account.upload)/Number(account.used);$('directionUp').setAttribute('width',w);$('directionDown').setAttribute('x',w);$('directionDown').setAttribute('width',300-w);
                $('directionChart').setAttribute('aria-label',t('upload')+' '+exactBytes(account.upload)+' / '+t('downloadLabel')+' '+exactBytes(account.download));}
        }
        $('timeNote').hidden = !account?.timeUncertain;
        $('timeNote').textContent = account?.timeUncertain ? t('validityReview') : '';
        $('expires').textContent = !account || account.timeUncertain ? '—' : account.ends ? date(account.ends) : account.duration !== null && !account.activated ? t('firstUse') : t('noDeadline');
        const percent = $('usagePercent');
        if (percent) {
            percent.hidden = !account || account.limit === null || Number(account.limit) <= 0;
            percent.textContent = percent.hidden ? '' : t(incomplete ? 'minimumShare' : 'measuredShare') + ' · ' +
                new Intl.NumberFormat(locale(),{style:'percent',maximumFractionDigits:1}).format(Number(account.used) / Number(account.limit));
        }
        const m = $('meter'); m.hidden = !account || account.limit === null || account.left === null;
        if (!m.hidden) { m.value = Number(account.limit) === 0 ? 100 : Math.max(0, (Number(account.limit) - Number(account.left)) / Number(account.limit) * 100); m.setAttribute('aria-label',t('meterLabel')); }
        let freshness = seen ? t('updated') + ' · ' + date(seen) : t('noCheck');
        if (seen && !currentObservation()) freshness = t('stale') + ' · ' + date(seen);
        $('fresh').textContent = !navigator.onLine ? t('offline') + ' · ' + freshness : busy === 'status' && same ? t('checking') : freshness;
        const observation = [];
        if(account?.observed) observation.push(t('observed')+' · '+date(account.observed));
        if(same && !blocked) observation.push(t('autoRefresh'));
        if($('enforcementState')) {
            const stale=!currentObservation();
            $('enforcementState').textContent=stale?t('unknown'):t({available:'ready',pending:'provisioning',unavailable:'notReady'}[account.enforcement]||'unknown');
            let a=stale?'unknown':account.status!=='active'?'restricted':account.enforcement!=='available'||account.timeUncertain?'unknown':account.activity;
            // Lack of new traffic does not establish a disconnected device.
            if(a==='no_recent_traffic'&&account?.uncertain)a='unknown';
            $('activityState').textContent=t({recent_traffic:'recentTraffic',no_recent_traffic:'idleTraffic',restricted:'restricted',unknown:'unknown'}[a]||'unknown');
        }
        if (account?.enforcement === 'unavailable') observation.push(t('notReady'));
        if (account?.enforcement === 'pending') observation.push(t('provisioning'));
        if (account?.lastTraffic) observation.push(t('lastTraffic') + ' · ' + date(account.lastTraffic));
        $('observation').textContent = observation.join(' '); $('observation').hidden = !observation.length;
        $('feedback').textContent = feedback ? t(feedback) : ''; $('feedback').hidden = !feedback;
        $('clear').hidden = !profile; $('refresh').hidden = !same; $('refresh').disabled = busy || !navigator.onLine;
        const denied = blocked || (account && account.status !== 'active');
        $('handoff').disabled = !hasURL || !!denied || !navigator.onLine;
        $('download').disabled = !local && (!same || busy || !!denied || !navigator.onLine);
        if($('shareOpen')) {
            $('revealShare').textContent=t($('shareLink').type==='text'?'hideLink':'reveal');
            const allowed=canShare();
            $('shareOpen').disabled=!allowed;
            $('saveShareFile').disabled=!!busy;
            if($('nativeShare'))$('nativeShare').hidden=true;
            $('shareStatus').textContent=t(allowed?'shareReady':'shareUnavailable');
            if(!allowed && $('shareDialog').open) closeShare();
        }
        $('events').replaceChildren(...(logs.length ? logs.map(e => {
            const li = document.createElement('li'); li.textContent = new Intl.DateTimeFormat(locale(),{timeStyle:'short'}).format(e.at) + ' · ' + t(e.key); return li;
        }) : [Object.assign(document.createElement('li'),{textContent:t('noEvents')})]));
        window.dispatchEvent(new Event('bynet-language'));
    }
    function clear() {
        clearTimeout(refreshTimer);refreshTimer=null;
        if($('shareDialog')) closeShare();
        for(const url of objectURLs)URL.revokeObjectURL(url);
        objectURLs.clear();
        generation++; controller?.abort(); controller = null; busy = false; profile = account = seen = lastSuccess = null; feedback = problem = '';
        $('secret').value = ''; $('file').value = ''; logs.length = 0; paint();
    }
    function importLink(url) {
        return 'sing-box://import-remote-profile?url='+encodeURIComponent(url.href)+'#ByNet';
    }
    function subscription(input) {
        let value = input.trim();
        const token = /^[A-Za-z0-9_-]{43}$/;
        // Parse the official native import URI as data, never navigate to it
        // during scanning. Unwrap exactly once and use the existing HTTPS
        // subscription validator and same-origin API boundary.
        if (value.startsWith('sing-box:')) {
            if(value.length>2048 || /[\s\\]/.test(value))throw Error('invalid');
            const m=/^sing-box:\/\/import-remote-profile\?url=([^&#]+)(?:#[^#]*)?$/.exec(value);
            if(!m)throw Error('invalid');
            value=decodeURIComponent(m[1]);
            if(!/^https?:\/\//.test(value))throw Error('invalid');
        }
        if (!value || value.length > 2048 || /[\s\\#%?]/.test(value)) throw Error('invalid');
        const u = new URL(token.test(value) ? location.origin + '/s/' + value + '/profile.json' : value);
        const dev = u.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(u.hostname) && u.origin === location.origin;
        if ((!dev && u.protocol !== 'https:') || u.username || u.password || !/^\/s\/[A-Za-z0-9_-]{43}\/profile\.json$/.test(u.pathname) ||
            (!token.test(value) && !/^https?:\/\/[^/]+\/s\/[A-Za-z0-9_-]{43}\/profile\.json$/.test(value))) throw Error('invalid');
        return u;
    }
    function mobileFile(raw) {
        const o = JSON.parse(raw);
        if (!o || !Array.isArray(o.inbounds) || o.inbounds.length !== 1 || o.inbounds[0]?.type !== 'tun' ||
            !Array.isArray(o.outbounds) || !o.outbounds.length || o.outbounds.length > 64 || !o.outbounds.every(x => x && typeof x.type === 'string'))
            throw Error('invalidFile');
        return raw;
    }
    async function readResponse(r,max) {
        if (!r.ok) throw Error(r.status === 401 ? 'unauthorized' : r.status === 403 ? 'denied' : 'unavailable');
        if (!r.body || Number(r.headers.get('Content-Length') || 0) > max) throw Error('unavailable');
        const reader = r.body.getReader(), chunks = []; let size = 0;
        try {
            for (;;) { const {value,done} = await reader.read(); if (done) break;
                size += value.byteLength; if (size > max) { await reader.cancel(); throw Error('unavailable'); } chunks.push(value);
            }
        } finally { reader.releaseLock(); }
        return new TextDecoder('utf-8',{fatal:true}).decode(await new Blob(chunks).arrayBuffer());
    }
    function scheduleRefresh() {
        clearTimeout(refreshTimer);refreshTimer=null;
        if(profile?.kind==='url' && profile.url.origin===location.origin && !document.hidden &&
           navigator.onLine && !busy && !['unauthorized','denied'].includes(problem))
            refreshTimer=setTimeout(()=>{refreshTimer=null;request('status');},REFRESH_MS);
    }
    async function request(resource, shareGuard=null) {
        if (!profile || profile.kind !== 'url' || profile.url.origin !== location.origin || busy) return;
        if (!navigator.onLine) { inform('offlineHint'); return; }
        clearTimeout(refreshTimer);refreshTimer=null;
        const current = generation, token = profile.url.pathname.split('/')[2], abort = new AbortController();
        controller = abort; busy = resource; paint(); const timeout = setTimeout(() => abort.abort(),12000);
        try {
            const response = await fetch('/v1/client/' + resource,{method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/json'},cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',signal:abort.signal});
            const raw = await readResponse(response,resource === 'status' ? 32768 : 262144);
            if (current !== generation) return;
            if (resource === 'status') { account = statusData(parseStatus(raw)); seen = Date.now(); lastSuccess=performance.now(); problem = ''; feedback = ''; record('statusOK'); }
            else {
                if(shareGuard && !shareGuard())return;
                download(mobileFile(raw));
                if(shareGuard && shareGuard())$('shareFeedback').textContent=t('shareFileHint');
            }
        } catch (e) {
            if (current !== generation) return;
            feedback = ['unauthorized','denied'].includes(e.message) ? e.message : 'unavailable';
            if (resource === 'status' || feedback !== 'unavailable') {problem = feedback;lastSuccess=null;}
            if (feedback === 'unauthorized' || feedback === 'denied') { account = seen = null; }
            record(feedback);
        } finally { clearTimeout(timeout); if (current === generation) { busy = false; controller = null; paint(); scheduleRefresh(); } }
    }
    function download(raw, filename="bynet-profile.json", type="application/json") {
        const url = URL.createObjectURL(new Blob([raw],{type}));objectURLs.add(url);
        const link = document.createElement('a'); link.href = url; link.download = filename; link.rel = 'noreferrer'; document.body.append(link);link.click();link.remove();
        setTimeout(() => {URL.revokeObjectURL(url);objectURLs.delete(url);},2000); inform('saved');
    }
    function loadURL(input) {
        let url; try { url = subscription(input); } catch { inform('invalid'); return false; }
        clear(); profile = {kind:'url',url}; record('linkLoaded');
        if (url.origin === location.origin) request('status'); else inform('wrongOrigin');
        return true;
    }
    $('importForm').addEventListener('submit',e => { e.preventDefault(); const text = $('secret').value; $('secret').value=''; loadURL(text); });
    $('pick').onclick = () => $('file').click();
    $('file').onchange = async () => {
        const f = $('file').files[0], before = generation; $('file').value = ''; if (!f) return;
        try { if (f.size === 0 || f.size > 262144) throw Error(); const raw = await f.text(); if (before !== generation) return;
            const parsed=JSON.parse(raw);
            if(parsed?.format==='bynet-subscription-v1') {
                if(Object.keys(parsed).sort().join(',')!=='format,subscription_url'||typeof parsed.subscription_url!=='string')throw Error();
                subscription(parsed.subscription_url); loadURL(parsed.subscription_url);return;
            }
            mobileFile(raw);clear(); profile = {kind:'file',raw}; record('fileLoaded'); inform('fileGuide',false);
        } catch { if (before === generation) inform('invalidFile'); }
    };
    $('clear').onclick=clear; $('language').onclick=()=>{en=!en;paint();}; $('refresh').onclick=()=>request('status');
    $('download').onclick=()=>{if(profile?.kind === 'file')download(profile.raw);else request('profile');};
    $('handoff').onclick=()=>{
        if (profile?.kind !== 'url' || $('handoff').disabled) return;
        const link = document.createElement('a');
        link.href=importLink(profile.url);
        link.rel='noreferrer'; link.click(); inform('handed');
    };
    function currentObservation() {
        return !!account && lastSuccess!==null && performance.now()-lastSuccess<=FRESH_MS &&
            !problem && navigator.onLine && !document.hidden;
    }
    function canShare() {
        return profile?.kind==='url' && profile.url.origin===location.origin &&
            account?.status==='active' && !account.timeUncertain && !['unknown','expired'].includes(account.validity.state) && currentObservation();
    }
    function resetShare() {
        shareEpoch++;
        $('shareConfirm').checked=false;$('shareActions').hidden=true;
        $('shareLink').type='password';$('shareLink').value='';$('revealShare').textContent=t('reveal');
        const canvas=$('shareCanvas');canvas.width=320;canvas.height=320;canvas.hidden=true;
        $('saveShareQR').hidden=true;$('shareFeedback').textContent='';
    }
    function closeShare() {
        resetShare();
        if($('shareDialog').open)$('shareDialog').close();
    }
    const sharing=()=>canShare()&&$('shareDialog').open&&$('shareConfirm').checked;
    if ($('shareOpen')) {
    $('shareOpen').onclick=()=>{
        if(!canShare())return;
        resetShare();$('localShareNote').hidden=profile.url.protocol==='https:';
        $('shareDialog').showModal();
    };
    $('closeShare').onclick=closeShare;
    $('shareDialog').addEventListener('close',()=>{if(!$('shareDialog').open)resetShare();});
    $('shareConfirm').onchange=()=>{
        if(!sharing()){resetShare();return;}
        $('shareLink').value=profile.url.href;$('shareActions').hidden=false;
    };
    $('revealShare').onclick=()=>{
        if(!sharing())return;
        const field=$('shareLink');field.type=field.type==='password'?'text':'password';
        $('revealShare').textContent=t(field.type==='text'?'hideLink':'reveal');
    };
    $('copyShare').onclick=async()=>{
        if(!sharing())return;
        const epoch=shareEpoch;
        try{await navigator.clipboard.writeText(profile.url.href);if(epoch===shareEpoch&&sharing())$('shareFeedback').textContent=t('copied');}
        catch{if(epoch===shareEpoch&&sharing())$('shareFeedback').textContent=t('copyManual');}
    };
    $('saveShareFile').onclick=()=>{
        if(!sharing()||busy)return;
        const epoch=shareEpoch;
        request('profile',()=>epoch===shareEpoch&&sharing());
    };
    $('showShareQR').onclick=async()=>{
        if(!sharing())return;
        const epoch=++shareEpoch, value=importLink(profile.url);
        try{
            const matrix=await window.ByNetQRTools.encode(value);
            if(epoch!==shareEpoch||!sharing())return;
            const canvas=$('shareCanvas');canvas.width=matrix.getWidth();canvas.height=matrix.getHeight();
            const ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#000';
            for(let y=0;y<canvas.height;y++)for(let x=0;x<canvas.width;x++)if(matrix.get(x,y))ctx.fillRect(x,y,1,1);
            canvas.setAttribute('aria-label',t('showQR'));canvas.hidden=false;$('saveShareQR').hidden=false;
        }catch{if(epoch===shareEpoch&&sharing())$('shareFeedback').textContent=t('qrUnavailable');}
    };
    $('saveShareQR').onclick=()=>{
        if(!sharing()||$('shareCanvas').hidden)return;
        const epoch=shareEpoch;
        $('shareCanvas').toBlob(blob=>{
            if(blob&&epoch===shareEpoch&&sharing())download(blob,'bynet-profile.png','image/png');
        },'image/png');
    };
    }
    window.addEventListener('offline',()=>{clearTimeout(refreshTimer);refreshTimer=null;lastSuccess=null;feedback='offlineHint';paint();});
    window.addEventListener('online',()=>{if(profile?.kind === 'url' && profile.url.origin === location.origin && !['unauthorized','denied'].includes(problem))request('status');else {feedback='';paint();}});
    document.addEventListener('visibilitychange',()=>{
        if(document.hidden){clearTimeout(refreshTimer);refreshTimer=null;lastSuccess=null;if($('shareDialog'))closeShare();}
        else if(profile?.kind==='url'&&profile.url.origin===location.origin&&!['unauthorized','denied'].includes(problem))request('status');
    });
    window.addEventListener('pagehide',clear);
    // Scanner hands only a decoded value to the same subscription validator.
    window.ByNetQR = Object.freeze({text:t, load:loadURL});
    paint();
    if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register('/app/sw.js',{scope:'/app/'}).catch(()=>{});
})();

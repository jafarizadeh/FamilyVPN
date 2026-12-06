# زیرساخت و اتصالات ByNet — وضعیت ۶ دسامبر ۲۰۲۶

[English reference](bynet-infrastructure.md) · [شواهد ساخت‌یافته](evidence/infrastructure-20261206/README.md)

**پیگیری پس از این snapshot:** [گزارش اصلاح زیرساخت](bynet-infrastructure-hardening-20261206-fa.md) شواهد جدید رزرو DHCP، بازیابی backup و مانیتورینگ را ثبت می‌کند. این سند، مشاهدات بازهٔ زمانی اولیه را حفظ می‌کند.

## ۱. هدف و مبنای اعتبار این سند

هدف تأییدشدهٔ مالک پروژه، فراهم کردن خروج اینترنت از فرانسه برای کاربر خارج از فرانسه، با اتصال ساده، سریع و پایدار است. ثابت بودن IP خروجی یک نیاز مهم محصول است. این هدف با جداسازی شبکه‌های داخلی و مدیریتی از ترافیک client سازگار است.

این سند وضعیت مشخص یک استقرار را ثبت می‌کند. منبع آن، موجودی ارسالی مالک با زمان اعلام‌شدهٔ ۶ دسامبر ۲۰۲۶ ساعت ۰۰:۱۰ CET، گزارش مستقیم مالک دربارهٔ clientها، بررسی خواندنی زنده و source توسعه است. زمان‌های این سند بر اساس `Europe/Paris` هستند. این سند مدرک اتصال پیوسته، آزمون بار یا پذیرش گوشی واقعی در این نوبت نیست.

| برچسب | معنی |
|---|---|
| `VERIFIED_LIVE` | مشاهدهٔ مستقیم با فرمان خواندنی در همین ممیزی |
| `OWNER_SUPPLIED_INVENTORY` | دادهٔ موجودی ارائه‌شده توسط مالک |
| `USER_REPORTED` | گزارش مستقیم مالک در این جلسه |
| `CODE_EXPECTED` | رفتار source بررسی‌شده، بدون ادعای آزمون عملیاتی آن |
| `HISTORICAL_CHECKPOINT` | نتیجهٔ ثبت‌شده در checkpoint قدیمی |
| `INFERRED` | استنتاج از شواهد و توپولوژی |
| `NOT_VERIFIED` | موضوعی که در این نوبت اثبات نشده است |

مقادیر واقعی آدرس‌ها و شناسه‌های عملیاتی در موجودی خصوصی نگهداری می‌شوند. مطابق سیاست مخزن، این سند از پارامترهای نقش‌محور استفاده می‌کند و credential، پروفایل واقعی، آدرس عمومی/خصوصی، MAC، serial و export روتر را منتشر نمی‌کند. نام فایل منبع و SHA-256 آن در فهرست شواهد ثبت شده است.

## ۲. نتیجه‌های تعیین‌کننده

- موجودی مالک، WAN عمومی را **پویا** اعلام می‌کند. تضمین IP خروجی ثابت در این استقرار برقرار نشده است. نوشتن IP در پروفایل یا استفاده از DDNS آن را ثابت نمی‌کند.
- مسیر داده، دو لایهٔ router/NAT و یک WAN مشترک دارد. چند transport روی این مسیر، اتصال اینترنت مستقل ایجاد نمی‌کنند.
- Pi دو رابط دارد؛ Ethernet مسیر داده و Wi-Fi مسیر مدیریت است. default route دوم در سطح میزبان وجود دارد، اما قواعد فعال UIDهای ByNet اجازهٔ خروج VPN از Wi-Fi را نمی‌دهند.
- سرویس‌های اصلی ByNet و trialهای موجود در مشاهدهٔ زنده فعال بودند. شمار listener/worker معادل شمار گوشی یا اتصال احرازشده نیست.
- اجرای خودکار backup محلی در ۶ دسامبر ساعت ۰۰:۰۰، خروج موفق ثبت کرده است. بازیابی واقعی و backup خارج از دستگاه، نتیجهٔ مستقلی می‌خواهند.
- فایل‌های بعضی اجزای استقرار با source فعلی توسعه برابرند و بعضی اجزای API عمومی متفاوت‌اند. وضعیت source، release نصب‌شده و process در حال اجرا نباید یکسان فرض شوند.

## ۳. دستگاه‌ها و نقش‌ها

| نقش | تجهیز و وظیفه | وضعیت شاهد |
|---|---|---|
| `EDGE_GATEWAY` | UniFi Cloud Gateway Fiber؛ مرز اینترنت، NAT، DHCP، firewall و سرویس‌های مستقل موجود | موجودی مالک و مشاهدهٔ زندهٔ روتر |
| `VPN_EDGE_ROUTER` | GL.iNet GL-MT6000 / Flint 2؛ WAN روی شبکهٔ اصلی و LAN جدا برای سرور | موجودی مالک و مشاهدهٔ زندهٔ روتر |
| `VPN_HOST` | Raspberry Pi 5 Model B Rev 1.1؛ اجرای ByNet، Xray و trialهای موجود | زنده |
| `MAIN_AP` | U7-Pro؛ دسترسی Wi-Fi شبکهٔ اصلی؛ سرور VPN نیست | نقش از موجودی؛ آدرس و firmware فعلی مستقلاً بررسی نشده |
| `DEV_WORKSTATION` | Ubuntu 26.04.1 LTS؛ توسعه، Git و مدیریت SSH | زنده |
| `HOME_CONTROL_HOST` | Pi جداگانه برای تجهیزات خانه | از موجودی؛ خارج از دامنهٔ سرویس ByNet |
| `CLIENT_ANDROID` و `CLIENT_IOS` | sing-box Core 1.14.7 روی گوشی‌های تست | نسخه و موفقیت IP مستقیم گزارش مالک؛ گوشی‌ها در دسترس ممیزی نبودند |

موجودی اولیه نسخهٔ Android/Core را نامعلوم نوشته بود. گزارش جدیدتر مالک، Core 1.14.7 را برای Android و iOS مشخص می‌کند. مدل گوشی، نسخهٔ دقیق سیستم‌عامل، شبکهٔ آزمون، مدت تست، leakage و عملکرد تحت بار هنوز از این گزارش قابل استخراج نیستند.

### توپولوژی منطقی

```mermaid
flowchart TD
  C["کاربر خارج فرانسه"] --> I["اینترنت"]
  I --> E["EDGE_GATEWAY / UCG-Fiber"]
  E --> M["MAIN_LAN /24"]
  M --> F["VPN_EDGE_ROUTER / Flint WAN"]
  F --> V["VPN_LAN /24"]
  V --> PD["VPN_HOST eth0 / داده"]
  M --> A["MAIN_AP / U7-Pro"]
  A --> PM["VPN_HOST wlan0 / مدیریت"]
  M --> D["DEV_WORKSTATION"]
  M --> H["HOME_CONTROL_HOST / مستقل"]
  subgraph P["یک Raspberry Pi اختصاصی ByNet"]
    PD
    PM
  end
```

نمودار، روابط منطقی اثبات‌شده یا اعلام‌شده را نشان می‌دهد. همهٔ switchها، کابل‌ها، شمارهٔ پورت فیزیکی و محیط برق/UPS در این ممیزی فهرست نشده‌اند.

## ۴. پارامترهای آدرس و رابطهٔ شبکه‌ها

| پارامتر | معنی و رابطه |
|---|---|
| `PUBLIC_WAN_IPV4` | آدرس فعلی WAN فرانسه؛ طبق موجودی پویا |
| `MAIN_LAN_CIDR` | شبکهٔ اصلی با prefix برابر /24 |
| `MAIN_LAN_GATEWAY` | آدرس LAN در UCG-Fiber |
| `VPN_ROUTER_WAN_IP` | آدرس WAN روتر Flint روی MAIN_LAN |
| `VPN_LAN_CIDR` | شبکهٔ downstream مستقل با prefix برابر /24 |
| `VPN_LAN_GATEWAY` | آدرس LAN روتر Flint |
| `VPN_HOST_DATA_IP` | آدرس eth0 سرور روی VPN_LAN |
| `VPN_HOST_MAIN_LAN_IP` | آدرس wlan0 همان سرور روی MAIN_LAN |
| `DEV_WIRED` و `DEV_WIFI` | دو آدرس کامپیوتر توسعه روی MAIN_LAN |
| `PORTAL_TLS_NAME` | نام دامنهٔ گواهی و پورتال؛ مقدار واقعی خصوصی است |

نام‌های مترادف نقش‌ها در JSONهای شواهد صرفاً برچسب‌اند. اپراتور مجاز باید آنها را با موجودی خصوصی زمان‌دار تطبیق دهد. هیچ مقدار نمونه‌ای در این سند مجوز کپی مستقیم به تنظیمات عملیاتی نیست.

### رابط‌ها، لینک‌ها و مسیرهای پیش‌فرض

| تجهیز/رابط | اتصال و نقش | مشاهدهٔ لینک/مسیر |
|---|---|---|
| UCG `eth4` | WAN | لینک 10000 Mbps full duplex، MTU 1500؛ default در table `201.eth4` با metric 200 و protocol DHCP |
| Flint `eth1` | WAN روی MAIN_LAN | لینک 2500 Mbps full duplex، MTU 1500؛ default به UCG با metric 10 |
| Flint `br-lan` | LAN روی VPN_LAN | مسیر دادهٔ downstream |
| Pi `eth0` | VPN_LAN | لینک 1000 Mbps full duplex، MTU 1500؛ default با metric 100 از Flint |
| Pi `wlan0` | MAIN_LAN | MTU 1500؛ default میزبان با metric 600 از UCG |
| Ubuntu `enp4s0` | MAIN_LAN | لینک 2500 Mbps full duplex، MTU 1500؛ default DHCP با metric 100 |
| Ubuntu `wlp5s0` | MAIN_LAN | MTU 1500؛ default DHCP با metric 600 |

سرعت لینک، سرعت قابل دستیابی اینترنت یا VPN نیست. protocol DHCP در route به‌تنهایی تعیین نمی‌کند lease رزرو شده است یا خیر. وضعیت رزروهای آدرس، مطابق شواهد روتر، باید جداگانه تفسیر شود. روی Pi فقط IPv6 link-local دیده شد و default عمومی IPv6 مشاهده نشد؛ این مشاهده، آزمون نشت IPv6 گوشی نیست.

نسخه‌های مشاهده‌شده: UCG firmware برابر `6.0.19` و `unifi-core` برابر `6.0.132`؛ Flint vendor firmware برابر `4.11.2` و پایهٔ OpenWrt برابر `21.02-SNAPSHOT` با kernel `5.4.238`. نسخهٔ vendor با نسخهٔ خام upstream یکسان فرض نمی‌شود؛ ممیزی آسیب‌پذیری firmware در این کار انجام نشده است.

## ۵. مسیر ورود عمومی، سرویس‌ها و پورت‌ها

مسیر وب و مسیر VPN دو سرویس جدا هستند. public HTTPS پس از ترجمهٔ UCG روی پورت 8443 روتر Flint به مسیر gateway می‌رسد؛ نتیجهٔ دقیق هر لایه در [شاهد روتر](evidence/infrastructure-20261206/router-observation-20261206.json) ثبت شده است. خالی بودن جدول iptables در Flint برای رد وجود forwarding کافی نیست؛ نمایش vendor نیز بررسی شد.

هر دو لایهٔ forwarding با مشاهدهٔ خواندنی تأیید شدند:

| کاربرد | ورودی عمومی UCG | مقصد روی WAN روتر Flint | مقصد روی data interface سرور Pi |
|---|---|---|---|
| پورتال HTTPS | TCP 443 | TCP 8443 | TCP 8443 |
| legacy pilot | TCP 18444 | TCP 18444 | TCP 18444 |
| slotهای مدیریت‌شده | TCP 21440–21459 | TCP 21440–21459 | TCP 21440–21459 |
| trial مستقل SS | TCP 21580 | TCP 21580 | TCP 21580 |
| trial مستقل SS | UDP 21580 | UDP 21580 | UDP 21580 |

در UCG، DNAT و قواعد مرتبط accept/return و در Flint پنج ورودی vendor از نوع Direct Forwarding در `/proc/port_forward_rules` دیده شدند. خروجی فیلترشدهٔ iptables معمول Flint، قاعدهٔ literal متناظر مقصد Pi نداشت. MASQUERADE در هر دو روتر مشاهده شد. این شواهد، وجود تنظیمات را تأیید می‌کنند؛ ترافیک خارجی جدید برای آزمودن مسیر تولید نشد.

| نقش | bind روی Pi | پورت مشاهده‌شده | محدودیت تفسیر |
|---|---|---|---|
| API مدیریت خصوصی | loopback | TCP 8788 | مسیر مدیریت عمومی نیست |
| API مشتری | loopback | TCP 8789 | gateway باید مرز دسترسی را اعمال کند |
| Caddy / public HTTPS | `VPN_HOST_DATA_IP` | TCP 8443 | از baseline Xray روی 443 جداست |
| ingress مدیریت‌شده | `VPN_HOST_DATA_IP` | TCP 21440–21459 | ۲۰ listener؛ شمار کاربران نیست |
| Xray workerهای مشاهده‌شده | loopback | TCP 21440–21452 | ۱۳ listener در زمان نمونه‌برداری |
| Stats همان workerها | loopback | TCP 31440–31452 | ۱۳ endpoint داخلی |
| legacy pilot | `VPN_HOST_DATA_IP` | TCP 18444 | trial مستقل موجود |
| Shadowsocks trial مستقل | `VPN_HOST_DATA_IP` | TCP و UDP 21580 | از accountهای پنل جداست |
| Stats مربوط به SS | loopback | TCP 21581 | رابط داخلی |
| baseline Xray | wildcard | TCP 443 | listener محلی به معنی انتشار WAN نیست |
| SSH | wildcard IPv4/IPv6 | TCP 22 | دسترسی مدیریت؛ از این bind نمی‌توان exposure عمومی را نتیجه گرفت |

گوشی، ترافیک را از طریق sing-box به transport می‌فرستد؛ پورتال مرورگر خودِ VPN سیستم را ایجاد نمی‌کند. ingress به worker loopback مربوط وصل می‌شود و admission و کنترل UID در همین مرز قرار دارند. Xray به‌صورت proxy در فضای کاربر اتصال خروجی ایجاد می‌کند. بنابراین `net.ipv4.ip_forward=0` و forwarding غیرفعال IPv6 روی Pi، با این data path سازگار است و نباید صرف نام VPN تغییر کند.

## ۶. Pi دوشبکه‌ای: مدیریت، جداسازی و مسیر برگشت HTTPS

در سطح routing میزبان، Ethernet با metric 100 بر Wi-Fi با metric 600 مقدم است. با این حال، قواعد فعال مربوط به UIDهای runtime و ingress، خروج داده را به loopback مجاز و `eth0` محدود و در انتها سایر مسیرها را رد می‌کنند. IPv6، مقصدهای private/special و مقصد WAN خودی نیز در مرز مربوط محدود می‌شوند.

**نتیجهٔ عملی:** Wi-Fi می‌تواند برای مدیریت میزبان باقی بماند، اما fallback خودکار VPN محسوب نمی‌شود. آزمون قطع کابل اجرا نشد؛ این نتیجه از routeها و predicateهای فعال firewall استنتاج می‌شود.

### مسیر برگشت اختصاصی پورتال

rule و table شمارهٔ **18443** در مشاهدهٔ زنده وجود داشتند:

| شرط | مقدار نمادین |
|---|---|
| source | `VPN_HOST_DATA_IP` |
| destination | `MAIN_LAN_CIDR` |
| protocol | TCP |
| source port | 8443 |
| next hop | `VPN_LAN_GATEWAY` |
| interface | `eth0` |

lookup خواندنی FIB تأیید کرد پاسخ متناظر HTTPS از Flint/eth0 برمی‌گردد؛ پاسخ عمومی مدیریت به MAIN_LAN بدون این شرط می‌تواند از wlan0 برود. این قاعده مشکل انتخاب مسیر مستقیم Wi-Fi برای پاسخ اتصال واردشده از data path را محدود می‌کند. این قاعده، default route جدید برای همهٔ ترافیک نیست. lookupها بسته‌ای به شبکه ارسال نکردند.

### WAN guard

در لحظهٔ مشاهده، set مجوز WAN یک عنصر فعال با حدود ۱۶۱ ثانیه اعتبار باقی‌مانده داشت. این عدد زمان باقی‌ماندهٔ همان نمونه است. policy مستند استقرار refresh برابر ۶۰ ثانیه و lease حداکثر ۱۸۰ ثانیه دارد. حضور عنصر، مجوز لحظه‌ای kernel را ثابت می‌کند؛ اتصال موفق خارجی یا uptime ممتد را ثابت نمی‌کند.

SS trial readiness مستقل و کوتاه‌مدت دارد؛ حدود دو ثانیهٔ باقی‌مانده در snapshot به معنی انقضای کل trial نیست. trial مستقل، `Restart=no` و RuntimeMaxSec سی‌روزه دارد؛ رفتار بازیابی آن با سرویس‌های اصلی `Restart=on-failure` یکسان نیست.

### حفاظت بالادست: پیکربندی فعال تأیید شد؛ آزمون بسته جداست

بررسی تکمیلی تا ساعت **۰۰:۳۰ CET** ابهام اولیه را حل کرد. UCG از `iptables v1.8.7 (legacy)` استفاده می‌کند و مجموعه‌های IPv4 از نوع `hash:net` داخل والدهای `list:set` هستند. قواعد به والدها اشاره می‌کنند؛ جست‌وجوی مستقیم نام مجموعهٔ فرزند آنها را نشان نمی‌داد.

| chain در UCG | شرط مشاهده‌شده | ترتیب action |
|---|---|---|
| `UBIOS_LAN_LAN_USER` | اتصال NEW؛ source و destination هر دو `VPN_ROUTER_WAN` | ابتدا NFLOG، سپس DROP در ردیف دوم |
| `UBIOS_LAN_LOCAL_USER` | اتصال NEW؛ source برابر `VPN_ROUTER_WAN`؛ destination خارج از مجموعهٔ استثناهای special-address | ابتدا NFLOG، سپس DROP در ردیف دوم |

عضویت مجموعه‌های والد، ترتیب قواعد و مسیر hookهای FORWARD/INPUT روی `br0` نیز ردیابی شدند. وضعیت این بخش **`VERIFIED_LIVE_CONFIG`** است: وجود همین پیکربندی فعال تأیید شده است. استثناهای قاعدهٔ gateway شامل کلاس‌های RFC1918، link-local، multicast، limited-broadcast و CGNAT هستند. استثنا شدن از این DROP به معنی اجازهٔ عمومی یا جایگزینی قواعد private-network روی Pi نیست.

تست بستهٔ جدید، رفتار sessionهای قبلی/conntrack و تغییر واقعی WAN انجام نشد. جداسازی کامل LAN داده از MAIN_LAN در Flint و سیاست کامل IPv6 روترها نیز اثبات نشده‌اند. بنابراین نتیجه، تأیید قواعد مشخص نصب‌شده است؛ پذیرش کامل isolation انتهابه‌انتها همچنان آزمون مستقل می‌خواهد. رزروهای DHCP بررسی نشدند و نباید نبودن آنها را نتیجه گرفت.

## ۷. وضعیت زنده و منابع سرور

snapshot اصلی Pi در **۶ دسامبر ۲۰۲۶ ساعت ۰۰:۱۵:۵۳ CET** گرفته شد؛ بررسی‌های تکمیلی route/firewall/release و hash source تا حدود ۰۰:۲۲ ادامه یافت. مقادیر لحظه‌ای در JSON به زمان خودشان وابسته‌اند.

| مورد | مشاهده |
|---|---|
| سیستم | Debian 13 / ARM64؛ kernel `6.18.60+rpt-rpi-2712` |
| نرم‌افزار | Python 3.13.5؛ systemd 257؛ Xray 26.11.9 |
| RAM گزارش‌شده | 2010 MiB؛ حدود 1.22 GiB available |
| swap | حدود 2 GiB zram؛ مصرف صفر در نمونه |
| root filesystem | ext4 روی MMC؛ ظرفیت 56.76 GiB و available برابر 49.85 GiB |
| load یک/پنج/پانزده دقیقه | حدود 0.074 / 0.257 / 0.609 |
| دما | 58.95 درجهٔ سانتی‌گراد |
| throttling | `0x0` در نمونه |
| خطا/drop رابط‌های بررسی‌شده | صفر در شمارنده‌های نمونه‌برداری‌شده |
| uptime میزبان | حدود 35.1 ساعت |

این اعداد یک baseline کم‌بار هستند. هیچ benchmark WAN، آزمون ظرفیت پایدار یا آزمون ۲۰ گوشی اجرا نشد. لینک Ethernet سرور 1 Gbps full duplex است؛ این نه اثبات throughput یک گیگابیت است و نه به دلیل عبور رفت‌وبرگشت، خودکار به 500 Mbps تبدیل می‌شود. در دانلود کاربر خارجی، ظرفیت upload اتصال فرانسه نیز یکی از سقف‌های مسیر است.

### محدودیت منابع

- `bynet.slice`: سقف **768 MiB**؛ مصرف لحظه‌ای حدود **429.4 MiB** و peak حدود **480.0 MiB**؛ ۱۵۲ task در برابر سقف ۵۱۲.
- runtime بخشی از همین slice است و حدود **281.6 MiB** مصرف داشت؛ نباید دوباره با مصرف slice جمع شود.
- SS trial در `system.slice` و خارج از سقف بالا، با سقف جداگانهٔ **256 MiB** اجرا می‌شود؛ مصرف حدود **29.4 MiB** مشاهده شد.
- legacyها و سیستم‌عامل نیز خارج از سقف اصلی هستند. 768 MiB سقف کل مصرف همهٔ VPNهای میزبان نیست.

API خصوصی، API عمومی، gateway، ingress، runtime، SS trial، legacy pilot، legacy guard، baseline Xray و SSH فعال بودند. سرویس شکست‌خوردهٔ پروژه مشاهده نشد. runtime مقدار `NRestarts=1` داشت و process فعلی از ۴ دسامبر ساعت ۱۳:۰۸:۱۵ شروع شده بود؛ این شمارنده علت restart یا رخداد خرابی جدید را مشخص نمی‌کند.

## ۸. backup، certificate و monitoring

backup محلی روزانه در **۶ دسامبر ۰۰:۰۰:۰۰** trigger شد و در **۰۰:۰۰:۰۱** با exit code صفر و `Result=success` پایان یافت. نوبت بعدی گزارش‌شده، **۷ دسامبر ۰۰:۰۰** بود. این مشاهده، وضعیت قدیمی «اولین اجرای خودکار بررسی نشده» را برای همین اجرای مشخص به‌روز می‌کند.

اما محتوای نسل backup و restore جدید بررسی نشدند. source backup شامل state database، history database و manifest است؛ credential/root material و کل میزبان را بازسازی نمی‌کند. snapshot محلی روی همان دستگاه، جای نسخهٔ مستقل خارج از دستگاه و تمرین restore را نمی‌گیرد. Ubuntu روی همان شبکه می‌تواند مقصد off-Pi باشد؛ از این توپولوژی نمی‌توان off-site بودن یا استقلال برق/WAN آن را نتیجه گرفت.

| timer | آخرین trigger مشاهده‌شده | نوبت بعدی در snapshot |
|---|---|---|
| ACME renewal | ۵ دسامبر ۱۵:۳۸:۵۹ | ۶ دسامبر ۰۳:۳۱:۴۷ |
| activity history | ۶ دسامبر ۰۰:۱۵ | ۰۰:۱۶ |
| domain monitor | ۶ دسامبر ۰۰:۱۵ | ۰۰:۳۰ |
| WAN refresh | ۶ دسامبر ۰۰:۱۵:۰۱ | timer فعال؛ زمان realtime بعدی در property برنگشت |

oneshot موفق معمولاً بین دو اجرا `inactive/dead` است؛ این وضعیت به معنی خرابی نیست. موفقیت ACME نیز الزاماً به معنی صدور گواهی جدید یا reload آن در worker VPN نیست. expiry و بارگذاری واقعی گواهی transport در این ممیزی تأیید نشد.

probe فعلی HTTPS/auth boundary، ترافیک VPN احرازشده از vantage مستقل ایجاد نمی‌کند. وضعیت صفحهٔ وب، نتیجهٔ مسیر VPN از کشور دیگر را ثابت نمی‌کند. استقرار monitor مستقل، تحویل هشدار و پذیرش off-device restore همچنان شواهد جداگانه می‌خواهند.

## ۹. تطبیق source، Git و release نصب‌شده

در ابتدای این کار، main محلی و remote هر دو روی `6d71b9758c8a035aa5e8750bc67e3e14ffa7463d` بودند. worktree توسعه روی `0f9ba285c02838a999075a22b0252db918d4a705` بود، با یک commit منتشرنشده، ۳۰ فایل tracked تغییریافته و ۲۸ مسیر untracked. شاخهٔ توسعه upstream نداشت. این آمار، **وضعیت پیش از commit همین مستندات** است.

مستندات زیرساخت به‌صورت تغییر مستقل مبتنی بر main تهیه شده‌اند. این commit به معنی انتشار تمام source توسعه یا deployment جدید نیست. برای مطالعهٔ کدهای جدیدتر که در main پایه نبودند، نام فایل‌ها به‌صورت provenance آمده است و پیوند نسبی شکسته به آنها ساخته نشده است.

| جزء نصب‌شده | release directory مشاهده‌شده |
|---|---|
| runtime و ingress | `20261204-recovery2b` |
| API خصوصی | `20261204-admin3-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1` |
| API عمومی | `20261204-platform2-portalroute1-sharedqr1-formats1-endpoint1-typography1-endpointmode1` |
| gateway عمومی | `20261203-public1` |

این نام‌ها از WorkingDirectory واحدهای systemd به دست آمده‌اند. ترکیب چند release به‌خودی‌خود خطا نیست، ولی بازتولید نیازمند دانستن همین ترکیب است.

در ساعت **۰۰:۲۲:۰۶**، SHA-256 فقط ده فایل source مشخص و غیرمحرمانه با development مقایسه شد:

- runtime: فایل‌های `admission.py`، `runtime.py`، `ingress.py` و `guard.py` برابر بودند.
- API خصوصی: `profile.py`، `http.py` و `state.py` برابر بودند.
- API عمومی: `profile.py` برابر و `http.py` و `state.py` متفاوت بودند.

این نتیجه، همسانی کل release، تنظیمات خصوصی یا کد loadشده در حافظهٔ process را ثابت نمی‌کند. جزئیات hashها در JSON ثبت شده‌اند.

### مسئلهٔ شناخته‌شدهٔ admission

بازبینی قبلی `backend/bynet/admission.py:211–227` و `runtime.py:419–488` نشان داد خطای `accept()` می‌تواند thread پذیرش را متوقف کند، در حالی که controller سلامت آن را نمی‌سنجد. بازتولید قبلی با mock خطای `EMFILE` انجام شد؛ خطا روی سرویس زنده تزریق یا مشاهده نشد. تطبیق hash نشان می‌دهد source نصب‌شدهٔ مربوط نیز همان نسخهٔ بررسی‌شده است. اصلاح health propagation و regression test باید به‌عنوان کار توسعهٔ مستقل پیگیری شود.

## ۱۰. پذیرش‌های باقی‌مانده

| موضوع | وضعیت این snapshot / کار لازم |
|---|---|
| IP خروجی ثابت | موجودی WAN پویا اعلام می‌کند؛ تخصیص ثابت و مسیر خروجی باید جداگانه تأیید شوند |
| اتصال گوشی | IP مستقیم روی Android/iOS با Core 1.14.7 گزارش موفق دارد؛ در این نوبت گوشی موجود نبود |
| پایداری، leakage و kill switch | آزمون واقعی تغییر Wi-Fi/داده، توقف tunnel، resume و DNS/IPv6 لازم است |
| ظرفیت و سرعت | link rate و baseline منابع مشخص‌اند؛ throughput/RTT/loss و بار پایدار اندازه‌گیری نشده‌اند |
| DHCP و آدرس forward targetها | باید مطابق شاهد روتر، رزرو/ثبات هر مقصد مشخص باشد؛ DHCP route به‌تنهایی کافی نیست |
| recovery | cold boot، قطع برق/کابل و WAN-change در این ممیزی انجام نشدند |
| backup کامل | اجرای محلی موفق تأیید شد؛ restore جدید، off-device و material لازم مستقلاً تأیید نشده‌اند |
| گواهی VPN | وضعیت timer دیده شد؛ expiry و reload transport تأیید نشده‌اند |
| monitoring مستقل | probe داخل محیط/HTTPS با VPN خارجی و تحویل هشدار برابر نیست |
| بازتولید source | بعضی releaseها با فایل‌های انتخابی development برابرند؛ source منتشرنشده و تفاوت API عمومی باید لحاظ شوند |

## ۱۱. نگهداری این سند برای پژوهشگران

برای هر تغییر شبکه یا release، زمان، نقش تغییرکرده، commit/source manifest، پیش‌شرط و نتیجهٔ verification را در checkpoint جدید ثبت کنید. موجودی خصوصی آدرس‌ها و این پارامترهای عمومی باید هماهنگ بمانند. به‌روزرسانی endpoint مستقیم باید همهٔ ارجاع‌های وابسته در پروفایل، portal exception و سیاست‌های سرور را پوشش دهد.

خواندن جدول اصلی route به‌تنهایی روی UCG کافی نیست؛ policy routing و table مربوط به WAN باید بررسی شود. روی Flint، iptables خالی برای نتیجه‌گیری دربارهٔ forwarding vendor کافی نیست. در Pi، route preference و مجوز خروج UID دو لایهٔ جدا هستند. listener، timer، readiness و test result هرکدام معنای محدود خود را دارند و نباید جای هم استفاده شوند.

در این ممیزی، credential، private key، database عملیاتی و پروفایل واقعی از دستگاه‌ها خوانده نشدند؛ هیچ restart، تغییر route/firewall، firmware update، flush conntrack، تست بار یا قطعی عمدی اجرا نشد. تنها تغییر مجاز این کار، مستندات Git است.

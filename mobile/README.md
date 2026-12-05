# Mobile client preparation

The current user interface is the [ByNet web portal](../docs/bynet-user-web.md). The [native Android checkpoint](../docs/bynet-mobile.md) records the debug APK, build evidence and pending device validation.

The private-stage Android and iOS sing-box candidate configurations are rendered by `scripts/mobile_client_profile.py`. The protected runtime profile is not checked into this repository. Core-level interoperability was verified on the dedicated Pi, but phone-level routing, DNS, trust import, app availability and calls are untested. See [Phase 05 preparation](../docs/phase-05-mobile-prep.md) for the test sequence and limitations.

Two independent lab credentials are enrolled, one for the owner Android and one for the owner iOS test. The actual profiles are in protected local storage on the Pi and authorized Ubuntu, not this repository. No profile has been distributed to or imported into a physical phone. They are private-LAN-only test profiles, not production or carrier configurations.

The owner iPhone LAN test succeeded for browsing, YouTube and Telegram. See [external pilot preparation](../docs/phase-05-external-pilot.md) for the next restricted cellular test and remaining phone checks.

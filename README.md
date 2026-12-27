<div align="center">

<img src="artwork/icon-512.png" width="132" alt="SNiBypass Android icon" />

# SNiBypass Android

**Rootless SNI-sharding relay for Android — one universal APK, 100% Java, zero root, zero VPN permission.**

![Version](https://img.shields.io/badge/version-1.1.0-38bdf8?style=flat-square)
![Platform](https://img.shields.io/badge/Android-7.0%2B-3ddc84?style=flat-square&logo=android&logoColor=white)
![Target API](https://img.shields.io/badge/targetSdk-34-3ddc84?style=flat-square)
![Language](https://img.shields.io/badge/language-Java%2017-ed8b00?style=flat-square)
![Root](https://img.shields.io/badge/root-not%20required-2ecc71?style=flat-square)
![Tests](https://img.shields.io/badge/JVM%20tests-61%20passing-2ecc71?style=flat-square)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square)](LICENSE)

[![Download APK](https://img.shields.io/badge/Download-APK%20v1.1.0-22c55e?style=for-the-badge&logo=android&logoColor=white)](https://github.com/mado3ein/SNiBypass-Android/releases/latest)
[![Windows edition](https://img.shields.io/badge/Also%20available-SNiBypass%20for%20Windows-0078d6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/mado3ein/SNiBypass)

<img src="artwork/banner.png" alt="SNiBypass Android banner" width="100%" />

**Crafted by [@iMoh4mm4d](https://t.me/iMoh4mm4d) &nbsp;·&nbsp; Telegram channel [@DevMado3ein](https://t.me/DevMado3ein)**

</div>

---

> **Disclaimer:** SNiBypass is **not a VPN, proxy or encryption tool**. It only reduces the effect of DPI on the SNI of **your own TLS traffic**; your data stays standard encrypted TLS and no certificate or encryption is modified. Use it only on your own connections and in accordance with your local laws.

---

## Support the project

💙 SNiBypass is free, open source and has no ads or trackers. If it helps you, you can support development with crypto — **tap an address in the app** (Home → SUPPORT SNIBYPASS) or copy it here:

| <img src="artwork/donate/bnb.svg" width="22" alt="BNB logo" /> **BNB** · BSC (BEP-20) | <img src="artwork/donate/trx.svg" width="22" alt="TRON logo" /> **TRON** · TRC-20 | <img src="artwork/donate/btc.svg" width="22" alt="Bitcoin logo" /> **Bitcoin** · BTC |
|---|---|---|
| `0x7cc924A20F2845B20adA9a376bA994E9195C015F` | `TUA59Mz1M34c8QdhWXvtogz6PdfbrboU2U` | `bc1q9a77axpz3s3c0vpxgegrpg0dfc2lc6jv2u75hs` |

Thank you! 💙

---

## Contents

- [Support the project](#support-the-project)
- [The SNiBypass family](#the-snibypass-family) · [SNiBypass for Windows](#snibypass-for-windows)
- [What's new in 1.1.0](#whats-new-in-110)
- [Download & install](#download--install) · [Quick start with v2rayNG](#quick-start-with-v2rayng)
- [How it works](#how-it-works) · [Features](#features) · [App tour](#app-tour)
- [Relay methods](#relay-methods) · [IP pool, health checks & failover](#ip-pool-health-checks--failover)
- [Build from source](#build-from-source) · [Testing](#testing)
- [Google Play readiness & privacy](#google-play-readiness--privacy)
- [Project structure](#project-structure) · [Troubleshooting](#troubleshooting) · [FAQ](#faq) · [Credits & license](#credits--license)

---

## The SNiBypass family

**SNiBypass** started as a Windows relay that beats DPI with out-of-window decoy packets. Today it is a small family of tools sharing the same idea, the same relay contract (`127.0.0.1:40443`) and the same public IP list:

| Edition | Platform | DPI-bypass engine | Privileges | Interface | Repository |
|---|---|---|---|---|---|
| **SNiBypass for Windows** | Windows 10/11 x64, Python 3.10+ | Out-of-window decoy `ClientHello` — `mask` / `ghost` | Administrator (WinDivert) | Custom CMD dashboard | [mado3ein/SNiBypass](https://github.com/mado3ein/SNiBypass) |
| **SNiBypass Android** ← *you are here* | Android 7.0+ (any ABI) | `ClientHello` sharding — `shard` / `shard-max` | **None** | Native Material 3 app | [mado3ein/SNiBypass-Android](https://github.com/mado3ein/SNiBypass-Android) |

Both editions point your client at `127.0.0.1:40443`, keep your real `ClientHello`/SNI untouched and sync targets from the same shared [`ips.txt`](https://github.com/mado3ein/SNiBypass/blob/main/ips.txt).

### Which edition should I use?

| I want to… | Use |
|---|---|
| Bypass DPI on an **Android phone or tablet** without root, with a real app UI, live dashboard and one-tap updates | **SNiBypass Android** (this repo) |
| Bypass DPI on a **Windows PC** with decoy-packet methods (`mask` / `ghost`), a CMD dashboard and a full CLI | **[SNiBypass for Windows](https://github.com/mado3ein/SNiBypass)** |

---

## SNiBypass for Windows

The original **SNiBypass** is a Python relay with a custom CMD UI for Windows 10/11. It sits between your V2Ray/Xray client and the destination server and fools DPI with **out-of-window decoy packets** built from the real `ClientHello` — the real handshake reaches the server untouched.

```text
 ____  _   _ _ ____
/ ___|| \ | (_) __ ) _   _ _ __   __ _ ___ ___
\___ \|  \| | |  _ \| | | | '_ \ / _` / __/ __|
 ___) | |\  | | |_) | |_| | |_) | (_| \__ \__ \
|____/|_| \_|_|____/ \__, | .__/ \__,_|___/___/
                     |___/|_|
```

**Highlights**

- **`mask` method (default)** — clones the real `ClientHello`, swaps only the SNI for an Iranian domain from the `FAKE_SNIS` pool, and sends it out-of-window with `PSH+ACK` (default 32 KB behind the real `seq`). No `RST`, no TLS alert, no fragmentation.
- **`ghost` method** — the single GhostSNI-confirmed `ws-ts-ack-tlsalert` recipe: `ACK+RST` with `win=0` + `Timestamp/NOP` options and a TLS `close_notify` record on the old sequence number.
- **`off` method** — plain TCP relay baseline that needs no Administrator rights.
- **Smart failover & health monitor** — healthy non-Cloudflare targets ranked by errors and latency, retries on the next IP, background health probes with automatic cooldown and recovery.
- **GitHub IP sync** — pulls the shared `ips.txt` from this organization's repos, filters Cloudflare/invalid entries, probes candidates and saves the fastest live IPs atomically. Edit `ips.txt` in the repo and every Windows and Android user gets it.
- **AUTO-TEST, 24-settings optimal profile, live CMD dashboard and a full headless CLI** (`start`, `update`, `scan`, `test`, `auto`, `config`).

**Requirements:** Windows 10/11 x64, Python 3.10+, `pydivert>=3.0` (auto-installed by `SNiBypass.bat`), Administrator for `mask`/`ghost`.

**Quick start**

```bat
git clone https://github.com/mado3ein/SNiBypass.git
cd SNiBypass
SNiBypass.bat
```

Then in the CMD menu:

1. **[4] UPDATE IPs FROM GITHUB → [1] Update now** to pull the latest shared IP list.
2. **[6] AUTO-TEST** with your server's real domain to confirm `mask` (or `ghost`) passes on your network.
3. **[1] START NOW**, then point your V2Ray/Xray client at `127.0.0.1:40443` (keep `serverName`, `Host`, UUID and TLS settings unchanged).

> 📖 Full documentation — every setting, packet-level method description and CLI example: **[SNiBypass for Windows README](https://github.com/mado3ein/SNiBypass#readme)**.

### Android vs Windows at a glance

| | SNiBypass for Windows | SNiBypass Android |
|---|---|---|
| DPI-bypass technique | Out-of-window decoy packets with a whitelisted Iranian SNI | Real `ClientHello` split into 1–8 byte TCP segments with jittered delays |
| Default method | `mask` | `shard` |
| Other methods | `ghost`, `off` | `shard-max`, `off` |
| Root / Administrator | Administrator required for `mask` / `ghost` | **Never** |
| Runtime | Python 3.10+ + WinDivert driver | Pure Java, no native libraries |
| Interface | CMD menu + CLI | Material 3 app with bottom navigation |
| Target list | GitHub `ips.txt` sync | Same GitHub `ips.txt` sync |
| Updates | `git pull` / re-download | Built-in GitHub update checker |

---

## What's new in 1.1.0

- 🎨 **New network-mesh launcher icon** — hub + six connected nodes in navy / cyan / green with a pink accent, replacing the old "S". Fresh resource names (`ic_launcher_n`, `ic_launcher_n_round`) with adaptive foreground/background, monochrome layer and PNG mipmaps in every density force launchers to drop the cached old icon.
- 💵 **Support / donation card** at the top of Home — golden **$** badge, collapsible header and three rows (BNB, TRON, BTC). **Tap any address to copy it**; a snackbar confirms the copy. The card can be collapsed or hidden completely.
- 📍 **One live status pill** — the duplicated RUNNING / STOPPED label on the Home relay-engine card is gone; the pill in the top bar is the single status indicator on every tab.
- ⚙️ **New options** — *Show support & donation card* switch in Settings, and a **COPY** button in Logs to copy the entire event stream.
- ✍️ **Bundled typography & artwork** — Inter (5 weights) for the UI, JetBrains Mono (3 weights) for addresses/code/logs, and a 2400×912 network-constellation banner in the About card. This brings the signed APK to **~11.6 MB** (up from ~4.9 MB in 1.0.2, as requested).
- 🛡️ **Play Protect / sideload clarity** — still release-signed (RSA 4096, v2 + v3), no `debuggable` / `testOnly`, no dangerous permissions; see [Google Play readiness & privacy](#google-play-readiness--privacy) for why sideloaded apps can still trigger a generic Play Protect prompt.

Full history: [CHANGELOG.md](CHANGELOG.md).

---

## Download & install

Get the latest signed APK from **[GitHub Releases](https://github.com/mado3ein/SNiBypass-Android/releases/latest)**:

| File | Size | SHA-256 | Purpose |
|---|---|---|---|
| `SNiBypass-Android-v1.1.0.apk` | 11,627,439 bytes (11.1 MiB) | `8F5C23D21254F0D72046BCF7DEA1F777BED79F0DE80EF991167C1825CE36978F` | Direct install on any Android 7.0+ device |
| `SNiBypass-Android-v1.1.0.aab` | 11,080,216 bytes (10.6 MiB) | `159F5FA22EC12C196C881C6CE67C31A9FEBD1D06ED373A85355169CABDF2BC6B` | Google Play upload (JAR-signed) |
| `SNiBypass-Android-v1.1.0-source.zip` | ~8.7 MB | — | Complete offline source tree (no keystore, no build outputs) |

**Install steps**

1. Download the APK on your phone and open it; allow "install unknown apps" for your browser/file manager if Android asks.
2. If an older **debug-signed** build is installed, uninstall it once. Builds signed with the release key (v1.0.1 and newer) install over each other normally.
3. Launch **SNiBypass** and grant the notification permission on Android 13+ so the foreground-service notification can appear.

**Package facts**

- Package `com.mado3ein.snibypass` · `versionCode 6` · `versionName 1.1.0` · `minSdk 24` (Android 7.0) · `targetSdk 34`.
- Signed with the private RSA-4096 release key (`CN=SNiBypass`), APK Signature Scheme v2 + v3.
- Universal APK — contains **no `.so` files**, runs on `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64`.

### About Play Protect warnings

SNiBypass is installed outside Google Play. Play Protect can show a generic "unknown app" / scan prompt for any APK whose signing certificate it hasn't seen distributed through Play — that is a Play Protect reputation signal, not a bug in the APK. The build here has no `debuggable` or `testOnly` flags, targets API 34, requests only minimal permissions and is signed with the same release key as every release since 1.0.1. Verify the SHA-256 above, download only from the official Releases page, let Play Protect scan the file if offered, and choose to install anyway if only the generic warning appears. For a build fully recognized by Google, upload the signed `.aab` to Google Play.

---

## Quick start with v2rayNG

1. Open **SNiBypass** and tap **START RELAY** on the Home tab. The top-bar pill turns green and shows `RUNNING`; the relay listens on `127.0.0.1:40443`.
2. Open **v2rayNG** and edit the server you want to use:
   - Change **only** the server **address** to `127.0.0.1` and the **port** to `40443`.
   - Keep the real `serverName` / SNI / Host / UUID / path and all TLS settings exactly as they are.
3. **Exclude SNiBypass from the VPN** using v2rayNG's per-app proxy — follow [Setting up per-app proxy in v2rayNG](#setting-up-per-app-proxy-in-v2rayng-required) below. This is required: otherwise v2rayNG captures the relay's own outbound connections to the target server and the traffic loops back.
4. Connect **v2rayNG** and accept the Android VPN prompt if it appears.
5. Optional: allow **SNiBypass** to run without battery restrictions (Android Settings → Apps → SNiBypass → Battery → Unrestricted) so the foreground service survives aggressive OEM task killers.

### Setting up per-app proxy in v2rayNG (required)

So that the relay's own connections to the target server do not get captured by v2rayNG's VPN, keep **SNiBypass outside the VPN**:

1. Open **v2rayNG** and tap the **☰ menu** (top-left corner).
2. Tap **Settings**.
3. Tap **Per-app proxy** (per-app settings).
4. Turn on **Enable per-app proxy**.
5. In the app list, find **SNiBypass** and **remove its tick (uncheck it)** so SNiBypass is not routed through the VPN. Keep the other apps you want to tunnel ticked.
6. Go back and connect v2rayNG.

> **Note:** if your v2rayNG version shows a **bypass mode** option, tick **SNiBypass** as a bypassed app instead (in bypass mode the list means the opposite). Either way the rule is the same: **SNiBypass must not go through the VPN.**

**Test without v2rayNG** (from a PC through `adb forward tcp:40443 tcp:40443`):

```bash
curl -k --connect-to example.com:443:127.0.0.1:40443 https://example.com/
```

---

## How it works

SNiBypass Android is a local TCP relay. DPI devices that only inspect single packets need to see the complete TLS `ClientHello` to find the SNI. The `shard` methods split the real `ClientHello` — from byte 0 through the end of the SNI **+ 4 bytes** — into many tiny TCP segments with a short random delay between them (`TCP_NODELAY`), so no single packet carries the complete SNI. The server reassembles the exact, unmodified `ClientHello`, and the rest of the TLS stream is relayed untouched.

```text
  Android apps              v2rayNG (VpnService)            SNiBypass Android               Server
  +-----------+   VPN   +------------------------+  TCP   +------------------------+  TCP   +--------+
  | Browser   | <-----> | Xray core              | <----> | 127.0.0.1:40443        | <----> | Target |
  | Apps ...  |         | address 127.0.0.1      |        | shard ClientHello      |        | Server |
  +-----------+         +------------------------+        +------------------------+        +--------+
                                                                     |
                                                                     +--> DPI sees only tiny segments
                                                                          (real ClientHello untouched)
```

- **Why not `mask` / `ghost` on Android?** Those methods inject out-of-window decoy packets with custom TCP sequence numbers, which requires WinDivert or raw sockets. Ordinary Android apps have neither, so this edition uses the strongest technique available to plain sockets: `ClientHello` sharding.
- **Hedged failover** — each connection starts on the best target; if it has not connected within 250 ms (or fails immediately), the next candidate is raced in parallel. The first TCP connect wins and the rest are cancelled, so a dead or blackholed IP costs at most ~250 ms.
- **Battery-friendly** — blocking sockets on a small worker pool, event-driven UI refresh only while visible, infrequent health probes and an optional partial wake-lock.

### Why one APK works on every architecture

The app is **100% Java + Android XML resources** with zero JNI / `.so` files. There is nothing CPU-specific inside the APK, so the same build installs and runs everywhere — and a pure-Java app also means no per-ABI packaging and no native crashes. The extra size of 1.1.0 comes from bundled fonts and artwork, not native libraries.

---

## Features

- **Rootless & permission-light** — pure Java sockets; no root, no WinDivert, no raw sockets, no VPN permission, no dangerous permissions.
- **`shard` method (default)** — 3–8 byte segments, 2–8 ms jittered delays, pacing budget 100 ms per `ClientHello`.
- **`shard-max` method** — 1–2 byte segments, 4–15 ms jittered delays, pacing budget 150 ms, for stubborn DPI.
- **`off` method** — plain TCP relay baseline for comparison and diagnostics.
- **Smart hedged failover** — non-Cloudflare targets ranked by health, failures and latency; 250 ms hedge; failed targets cool down automatically; cancelled slower attempts are not penalized.
- **IP sync (SYNC IP)** — pulls the shared list from `raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt` (same list as the Windows edition), drops Cloudflare / private / invalid IPs, optionally TCP-probes candidates and saves atomically. A failed or empty update never corrupts the existing list.
- **In-app update check** — checks GitHub Releases (with `version.json` on `main` as fallback) at most once every 6 hours when Settings opens, or on demand; one tap opens the download.
- **AUTO-TEST** — real TLS handshake + HTTP request through the relay for every method, with pass/fail, latency and fragment count.
- **Support & donate card** — collapsible golden **$** card at the top of Home with BNB, TRON and BTC addresses; tap an address to copy it with snackbar confirmation; can be hidden in Settings.
- **Material 3 UI** — dark navy theme with cyan/green accents, bottom navigation (Home / Targets / Logs / Settings), stat tiles, target cards with per-target status and a live colour-coded log stream. Bundled **Inter** + **JetBrains Mono** fonts.
- **Network-mesh branding** — matching launcher icon in every density (adaptive + monochrome layer) and a high-resolution constellation banner in the About card.
- **Foreground service** — keeps the relay alive while you use other apps, with a low-importance notification containing a **STOP** action (`specialUse` type, no 6-hour `dataSync` cap on Android 15+).
- **Release-grade security** — private RSA-4096 release key, v2 + v3 APK signatures, HTTPS everywhere with a network security config (cleartext only for loopback), no ads/analytics SDKs, `allowBackup="false"`.
- **Optimal profile by default** — every tunable starts pre-tuned; one tap restores the optimal values.

---

## App tour

### Home

- **Top bar** — the single **RUNNING / STARTING / STOPPED** status pill, visible on every tab, plus the app title.
- **SUPPORT SNIBYPASS card** — golden **$** badge and collapsible list with copy icons. Tap the header to expand/collapse; tap a row to copy the address:
  - **BNB · BSC (BEP-20)** — `0x7cc924A20F2845B20adA9a376bA994E9195C015F`
  - **TRON · TRC-20** — `TUA59Mz1M34c8QdhWXvtogz6PdfbrboU2U`
  - **BITCOIN · BTC** — `bc1q9a77axpz3s3c0vpxgegrpg0dfc2lc6jv2u75hs`
- **RELAY ENGINE card** — local relay address with copy button, method chips (`SHARD` / `SHARD-MAX` / `OFF`) and the big **START / STOP RELAY** button. Switching method while running restarts the relay automatically.
- **Stats** — total connections, active connections, shard segments sent and bytes transferred.
- **TARGETS → SMART FAILOVER** — first targets with live status; **PROBE** re-measures latency, **SYNC IP** pulls fresh IPs from GitHub.
- **AUTO-TEST → REAL TLS HANDSHAKE** — enter a domain (default `www.google.com`), tap **RUN**, and the app resolves it (DoH `1.1.1.1` / `8.8.8.8` with system DNS fallback) then runs a real TLS handshake + `GET /` through the relay for `shard`, `shard-max` and `off`.
- **LIVE LOG** — recent events; **VIEW ALL** opens the Logs tab.

### Targets

- **PROBE ALL** measures real TCP connect latency for every target.
- **SYNC IP** fetches `ips.txt`, filters Cloudflare / private / invalid addresses, probes and keeps the fastest live targets.
- **ADD TARGET** accepts `IP` or `IP:PORT` (IPv4); the delete action removes a target (at least one is kept); **RESET TARGETS** restores the built-in list.

### Logs

Colour-coded, timestamped event stream (relay start/stop, connections, failovers, shard counts, probe/sync results, settings changes). **COPY** copies the full log to the clipboard, **CLEAR** empties it. Debug lines appear only when `LOG_LEVEL` is `debug`.

### Settings

Every relay tunable is editable — listen port, connect timeout, connect retries, chunk min/max, delay min/max, probe timeout, health interval, failed-IP cooldown, max connections, update max, update max age — plus four switches:

- **Auto-update IPs on start** — sync IPs from GitHub when the list is older than the max age (default 6 h).
- **TCP-probe fetched IPs** — keep only live targets, sorted by latency (default on).
- **Keep CPU awake while relay runs** — partial wake-lock for reliable background connections; turn it off to save battery.
- **Show support & donation card** — show or hide the collapsible **$** card at the top of Home (stored in app preferences, not in `config.json`).

**SAVE & APPLY** stores `config.json` and restarts the relay if it was running. **RESET TO OPTIMAL PROFILE** restores the tuned values without touching your method, port, targets or sources. A status line tells you whether the current values match the optimal profile.

### About & updates

- The **ABOUT** card shows the app icon, the network-constellation banner, the Telegram channel (**@DevMado3ein**) and the GitHub repository (**mado3ein/SNiBypass-Android**).
- The **APP UPDATE** card asks GitHub for the latest release and falls back to `version.json`. If a newer version exists it shows **NEW UPDATE AVAILABLE → vX.Y.Z**; tapping opens the download. The check runs automatically at most every 6 hours when Settings is opened, or on demand with **CHECK UPDATE**.
- The installed version is shown under the button (`SNiBypass 1.1.0 · Android edition`).

---

## Relay methods

| Method | Chunk size | Delay between chunks | Pacing budget | Notes |
|---|---|---|---|---|
| `shard` *(default)* | 3–8 bytes | 2–8 ms | 100 ms | Best balance of DPI evasion, latency and battery |
| `shard-max` | 1–2 bytes | 4–15 ms | 150 ms | Maximum fragmentation for stubborn DPI |
| `off` | whole write | none | — | Plain TCP relay; useful as a baseline |

All methods fragment only the initial `ClientHello` flight, from byte 0 through the end of the SNI **+ 4 bytes**. The rest of the TLS stream is relayed untouched. Every method is TCP-only, so the bytes arriving at the real server are identical to the original `ClientHello`.

The pacing budget is only a safety ceiling: when the jittered plan already fits, the exact configured delays are used. For larger hellos the delays are scaled down proportionally (and a wall-clock deadline stops pacing once the budget is spent) while the byte-level fragmentation of `ClientHello` up to SNI + 4 bytes stays the same — `shard-max` still splits into hundreds of 1–2 byte TCP segments, but never holds a new connection for more than 150 ms (default `shard`: 100 ms).

---

## IP pool, health checks & failover

1. When the relay starts it probes all targets once in the background, then every `HEALTH_INTERVAL` seconds (default 60 s, `0` disables the periodic loop).
2. Each incoming connection picks up to `CONNECT_RETRIES` (default 3) candidates: truly healthy targets first, ordered by `(failures, latency)`. Offline and cooling-down targets stay at the tail and never rotate into the head.
3. Round-robin rotation only happens inside the fastest healthy band (same failure count and latency within `best × 1.5 + 10 ms`), so load spreads across similarly fast IPs without preferring a much slower one.
4. Connecting is **hedged**: the first candidate is tried immediately; if it is still pending after 250 ms, or fails right away, the next candidate starts in parallel. The first successful connect wins, the other sockets are closed, and a genuine connect failure puts that target into a 45 s cooldown. Cancelled slower attempts are not marked as failures.
5. A winning target is marked online with its measured latency; successful probes and relays reset its failure count. A probe-failed target stays `offline` until a later probe or connection succeeds again.

Target rows show `untested`, `online`, `offline` or `cool Ns` plus failure count and latency.

---

## Build from source

### Requirements

- JDK 17
- Android SDK with **platform `android-34`** and **build-tools `34.0.0`** (`compileSdk 34`, `minSdk 24`, `targetSdk 34`)
- Gradle 8.7+ (Android Gradle Plugin 8.5.2) — or use the included Gradle wrapper (`./gradlew`)

### Steps

```bash
# Point Gradle at your Android SDK (or set ANDROID_HOME)
echo "sdk.dir=C\:\\Android\\Sdk" > local.properties

# Create a private release keystore once (RSA 4096, valid 10,000 days) and tell Gradle about it
keytool -genkeypair -v -keystore ../SNiBypass-Android-keystore/snibypass-release.jks \
  -storetype PKCS12 -alias snibypass -keyalg RSA -keysize 4096 -sigalg SHA256withRSA \
  -validity 10000 -dname "CN=SNiBypass, OU=Android, O=SNiBypass, L=Tehran, ST=Tehran, C=IR"
cat > keystore.properties <<'EOF'
storeFile=../SNiBypass-Android-keystore/snibypass-release.jks
storePassword=YOUR_STORE_PASSWORD
keyAlias=snibypass
keyPassword=YOUR_KEY_PASSWORD
EOF

./gradlew :app:testDebugUnitTest     # 61 JVM unit tests — no device needed
./gradlew :app:assembleRelease       # signed APK  -> app/build/outputs/apk/release/app-release.apk
./gradlew :app:bundleRelease         # signed AAB  -> app/build/outputs/bundle/release/app-release.aab
```

`keystore.properties` and the keystore are local secrets — both are gitignored and never included in source archives. If `keystore.properties` is missing, the release build falls back to the debug key (with a Gradle warning) so a fresh checkout still compiles — **do not distribute such a build**.

> Note: the Gradle commands in this README are written with the wrapper (`./gradlew`; on Windows use `gradlew.bat`). If you prefer a system Gradle installation, replace `./gradlew` with `gradle`.

The release build is signed with your own release key (`signingConfigs.release`, v2 + v3 APK signature schemes). Keep the keystore and its passwords safe and backed up: every future update must be signed with the same key, and it is the upload key for Google Play.

### Dependencies

- `androidx.appcompat:appcompat:1.7.0`
- `androidx.core:core:1.13.1`
- `com.google.android.material:material:1.12.0`
- Tests: `junit:junit:4.13.2`, `org.json:json:20240303` (desktop replacement for Android's built-in `org.json`)

The app uses Android's built-in `org.json`, so the runtime has no JSON library dependency.

### Publishing a release

1. Bump the version in:
   - `app/build.gradle` → `versionCode` and `versionName`
   - `app/src/main/java/com/mado3ein/snibypass/Config.java` → `VERSION`
   - `version.json` → `"version"` and the `"apk"` file name
   - `app/src/main/res/layout/tab_home.xml` (footer) and `tab_settings.xml` (`settingsVersion` text)
   - `CHANGELOG.md`
2. Build and verify:

   ```bash
   ./gradlew :app:testDebugUnitTest :app:assembleRelease :app:bundleRelease
   $ANDROID_HOME/build-tools/34.0.0/apksigner verify --verbose --print-certs app/build/outputs/apk/release/app-release.apk
   $ANDROID_HOME/build-tools/34.0.0/zipalign -c 4 app/build/outputs/apk/release/app-release.apk
   ```

3. Create a GitHub Release tagged `vX.Y.Z` and attach the APK as `SNiBypass-Android-vX.Y.Z.apk` (the name `version.json` and the in-app updater expect). Optionally attach the AAB and source archive as well.
4. The in-app update checker reads the latest Release, falling back to `version.json` on `main` — so publishing the Release and pushing the updated `version.json` keeps installed apps up to date.

The launcher icon resource names are changed between major UI revisions (`ic_launcher_s` → `ic_launcher_n` in 1.1.0) so Android launchers and file managers drop a cached old icon.

---

## Testing

All core logic is pure Java, so it is covered by fast JVM unit tests (`./gradlew :app:testDebugUnitTest`, **61 tests, all passing**, no device or emulator required):

| Test class | What it covers |
|---|---|
| `ConfigTest` | Defaults match the optimal profile, clamping, endpoint/IPv4/Cloudflare validation, save/load, corrupt config fallback, apply optimal |
| `TlsShardTest` | `ClientHello`/SNI parsing, malformed payload rejection, segment reassembly, chunk/delay bounds, `shard-max` profile, pacing budget cap (unit + loopback wall-clock), `off` single write, byte-exact loopback delivery |
| `RelayServiceTest` | Echo relay, hedged failover without waiting for a slow/blackholed first target, failover + cooldown, all-targets-dead handling, `shard`/`shard-max` fragmentation, non-TLS passthrough, stop cleanup and stats |
| `TargetPoolTest` | Normalization/dedup, parallel probe online/offline, failover ordering and recovery, offline targets staying out of the healthy head, rotation only within similar-latency healthy targets, limit/rotation, state preservation, latency sorting |
| `UpdaterTest` | GitHub URL normalization and cache-buster, text/JSON parsing, Cloudflare/private/invalid filtering, local file and HTTP (with redirect) sources, atomic save, failed/empty update leaves the previous list untouched, auto-update freshness |
| `UpdateCheckerTest` | GitHub release parsing (newer / same / older), `version.json` and plain-text fallback, malformed responses, all-sources-failing errors, numeric version comparison and normalization |
| `TesterTest` | Real TLS handshake + HTTP GET through the relay for all three methods and a custom path, unknown method / dead target errors, DoH + system DNS resolve (the test-only trust-all context lives in test sources; production `Tester` uses the system trust store) |
| `LogBusTest` | Level filtering, ring-buffer bound, listener isolation |

The only Android-only code is the activity, the foreground service wrapper and the resource layer; all protocol, relay, pool, updater and tester logic runs on the desktop JVM.

---

## Google Play readiness & privacy

The project is set up to look like a clean, legitimate app to Google Play / Play Protect:

- **Proper release signing** — APK and AAB are signed with a private RSA-4096 key (`CN=SNiBypass`), never with the `Android Debug` certificate. The APK uses v2 + v3 signatures (required from Android 7.0, which is `minSdk 24`); the AAB is JAR-signed.
- **No insecure TLS code** — production code contains no trust-all `X509TrustManager` and no `HostnameVerifier` override. AUTO-TEST and the update checker validate certificates against the Android system trust store (only JVM unit tests use a test-only trust-all context for their self-signed loopback server).
- **No global cleartext traffic** — `usesCleartextTraffic="true"` was removed. `res/xml/network_security_config.xml` blocks cleartext HTTP except for `127.0.0.1`, `localhost` and `::1`. IP-list update sources must therefore be `https://` (or a local file / loopback URL); the default GitHub source is HTTPS.
- **Minimal permissions** — only `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `WAKE_LOCK` (plus the auto-generated `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`). No VPN service, overlay, accessibility, storage, location, contacts, SMS or `REQUEST_INSTALL_PACKAGES`.
- **Foreground service declared correctly** — `specialUse` type with the required `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` property and a low-importance notification containing a **STOP** action.
- **No ads, analytics or tracking SDKs** — no WebView, no dynamic code loading (`DexClassLoader`), `allowBackup="false"`, no `android:debuggable` or `testOnly` in release.
- **Themed icon** — the adaptive icon includes a `<monochrome>` network-mesh layer for Android 13+ themed icons.
- **Privacy policy** — see [PRIVACY.md](PRIVACY.md). The Play Console *Data safety* form answer is "No data collected / No data shared".

**Why Play Protect may still warn about sideloaded builds:** Play Protect flags APKs whose signing certificate is unknown to Play or that have no Play review history. That is a distribution signal, not an APK defect. Download only from GitHub Releases, compare the SHA-256 published beside each release, and let Play Protect scan the file. For a fully "known" install, upload the signed `.aab` to Google Play.

**Play Console notes:**

1. In *App content → Foreground service types* choose **Special use** and paste the same justification as in `AndroidManifest.xml`.
2. Host `PRIVACY.md` at a public URL (for example the GitHub file URL or GitHub Pages) and paste it as the privacy policy.
3. Play requires new apps and updates to target a recent Android API level; this build targets API 34 (`compileSdk 34`, `targetSdk 34`). If the Play Console asks for a newer target API at submission time, raise `compileSdk` / `targetSdk` and the Android Gradle Plugin accordingly and re-test edge-to-edge insets.

---

## Project structure

```text
SNiBypass-Android/
├── app/
│   ├── build.gradle                        # applicationId, versions, signing config
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml         # permissions, MainActivity, RelayAndroidService
│       │   ├── java/com/mado3ein/snibypass/
│       │   │   ├── Config.java             # config model, validation, optimal profile
│       │   │   ├── Engine.java             # process-wide owner (config, pool, relay)
│       │   │   ├── LogBus.java             # bounded in-memory event log
│       │   │   ├── MainActivity.java       # UI logic (tabs, dialogs, donate card, auto-test)
│       │   │   ├── RelayAndroidService.java# foreground service + notification + wake-lock
│       │   │   ├── RelayService.java       # multi-IP relay, sharding, health loop, stats
│       │   │   ├── Shard.java              # ClientHello segmentation and send pacing
│       │   │   ├── TargetPool.java         # pool, probes, cooldowns, failover ordering
│       │   │   ├── Tester.java             # DoH resolve + real TLS test through relay
│       │   │   ├── Tls.java                # TLS ClientHello / SNI parser
│       │   │   ├── UpdateChecker.java      # GitHub release / version.json update check
│       │   │   └── Updater.java            # GitHub / HTTP / file IP-list updater
│       │   └── res/
│       │       ├── layout/                 # activity_main, tab_home, tab_targets, tab_logs, tab_settings, item_target
│       │       ├── drawable/               # icons, backgrounds, ic_dollar badge, adaptive launcher layers (ic_launcher_net_*)
│       │       ├── drawable-nodpi/         # ic_brand.png, bg_about_network.png (2400×912 About banner)
│       │       ├── font/                   # Inter (5 weights) + JetBrains Mono (3 weights) + font-family XML
│       │       ├── mipmap-*/               # ic_launcher_n(.png/_round.png) in mdpi…xxxhdpi + adaptive XML (API 26+)
│       │       ├── values/                 # colors, strings, Material 3 theme
│       │       ├── color/ · menu/ · xml/   # chip/nav/switch selectors, bottom navigation, network security, backup rules
│       │       └── ...
│       └── test/java/com/mado3ein/snibypass/   # 61 JVM unit tests (8 test classes + fixtures)
├── artwork/
│   ├── icon-512.png                        # brand icon (README, store listing)
│   └── banner.png                          # 1280×640 README hero / GitHub social preview
├── licenses/                               # SIL OFL 1.1 texts for Inter and JetBrains Mono
├── gradle/wrapper/ · gradlew · gradlew.bat # Gradle 8.7 wrapper
├── README.md · CHANGELOG.md · PRIVACY.md · NOTICE · LICENSE (GPL-3.0)
├── version.json                            # latest published version for the in-app update check
├── build.gradle · settings.gradle · gradle.properties · .gitignore
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cannot listen on 127.0.0.1:40443` | The port is busy — close whatever is using it or change the listen port in Settings. |
| v2rayNG connects but nothing loads / traffic loops | Enable per-app proxy in v2rayNG and uncheck **SNiBypass** (Settings → Per-app proxy → Enable per-app proxy → remove the tick from SNiBypass) so the relay bypasses the VPN — see [Setting up per-app proxy in v2rayNG](#setting-up-per-app-proxy-in-v2rayng-required). |
| Client connects but sites do not open | Keep the real `serverName` / Host in v2rayNG and make sure `TARGET_IPS` / `ips.txt` contains your server's real IPs. Try `shard-max` or run **AUTO-TEST**. |
| Relay stops when the screen is off | Allow the app to run in the background / disable battery optimization for SNiBypass; keep *Keep CPU awake while relay runs* on. |
| No status notification on Android 13+ | Grant the notification permission when asked (Android Settings → Apps → SNiBypass → Notifications). |
| Play Protect warns that the app is unknown / unsafe during install | The APK is sideloaded, so Play Protect cannot match its certificate to a Play listing. Verify the SHA-256 against the release notes, download only from GitHub Releases, and allow the install if only the generic "unknown app" warning appears. |
| Where did the RUNNING / STOPPED chip on Home go? | Since 1.1.0 it lives only in the top bar (same pill, visible on all tabs), so the state is no longer shown twice. |
| Sync fails | Check internet access; the app keeps the current target list when a sync fails or returns no usable IPs. |
| First connection feels slow with `shard-max` | Update to 1.1.0: pacing is capped at 150 ms for `shard-max` and 100 ms for `shard`, and TCP connect failover is hedged every 250 ms. |
| Launcher still shows the old "S" icon | Uninstall/reinstall, reboot the launcher or clear the launcher's cache — 1.1.0 ships a fresh resource name (`ic_launcher_n`) so cached icons are dropped automatically. |

---

## FAQ

**Is SNiBypass a VPN?** No. It is a local TCP relay that only changes *how* your own TLS `ClientHello` is segmented on the wire. It does not encrypt, decrypt, proxy or route anything else; pair it with v2rayNG/Xray as usual.

**Do I need root?** No. That is the whole point of the Android edition: no root, no WinDivert, no raw sockets.

**Why is the APK ~11.6 MB now?** Because of the bundled Inter and JetBrains Mono fonts (8 TTF files) and the 2400×912 network banner artwork. In 1.0.2 the app was ~4.9 MB; there are still no native libraries.

**Which target list does the app use?** The same shared [`ips.txt`](https://github.com/mado3ein/SNiBypass/blob/main/ips.txt) as the Windows edition, plus any custom source you configure. To update everyone, edit `ips.txt` in the Windows repo and commit.

**Why not `mask` / `ghost` on Android?** They rely on out-of-window packet injection with forged sequence numbers, which needs WinDivert or raw sockets. Use [SNiBypass for Windows](https://github.com/mado3ein/SNiBypass) when you want those methods, and SNiBypass Android (`shard` / `shard-max`) on phones.

**Why does Play Protect show a warning?** See [About Play Protect warnings](#about-play-protect-warnings) and [Google Play readiness & privacy](#google-play-readiness--privacy).

**Can I reuse the code?** Yes, under GPL-3.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Bundled fonts are under SIL OFL 1.1 (texts in [`licenses/`](licenses/)).

---

## Credits & license

<div align="center">

**SNiBypass Android** — rootless SNI-sharding relay with a Material 3 UI

Made by [**@iMoh4mm4d**](https://t.me/iMoh4mm4d) &nbsp;·&nbsp; Telegram channel [**@DevMado3ein**](https://t.me/DevMado3ein)

[github.com/mado3ein/SNiBypass-Android](https://github.com/mado3ein/SNiBypass-Android) &nbsp;·&nbsp; [SNiBypass for Windows](https://github.com/mado3ein/SNiBypass)

</div>

- **Creator:** [@iMoh4mm4d](https://t.me/iMoh4mm4d)
- **Telegram channel:** [@DevMado3ein](https://t.me/DevMado3ein)
- Android edition of [SNiBypass](https://github.com/mado3ein/SNiBypass).
- UI components: AndroidX AppCompat, AndroidX Core and Material Components for Android (Apache License 2.0). Unit tests use JUnit 4 (Eclipse Public License 1.0) and org.json (JSON License) on the desktop JVM only.
- Bundled fonts: **Inter** © The Inter Project Authors and **JetBrains Mono** © The JetBrains Mono Project Authors, both under the SIL Open Font License 1.1.

Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

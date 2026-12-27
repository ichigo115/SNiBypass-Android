# SNiBypass Android — Privacy Policy

**Effective date:** 27 December 2026

SNiBypass Android ("the app") is a local, rootless TCP relay that fragments the TLS
`ClientHello` of your own connections. This policy explains what the app does with
your information: **it does not collect, store, share or transmit any personal data.**

## Data we collect

**None.**

- No account, sign-up or login.
- No analytics, crash reporting, advertising or tracking SDKs.
- No device identifiers, contacts, location, files, call logs or SMS access. The app never reads the clipboard; it only writes an address or the log text to the clipboard at the moment you tap a **copy** action.
- No data is sent to the developer or any third party for analytics or profiling.

## Data stored on your device

The app keeps its settings and target IP list in a private file (`config.json`) inside
the app's sandbox. The update-check result, its timestamp and small UI preferences (such as
whether the donation card on Home is shown or expanded) are stored in private
app preferences. This data never leaves your device and is removed when you uninstall
the app. Android cloud backup is disabled (`allowBackup="false"`).

## Network connections

The app only makes network connections needed to perform its visible features:

1. **Relay** — when you start the relay, it opens TCP connections to the IP addresses
   you configured (port 443 by default) and forwards the TLS traffic of the apps you
   point at `127.0.0.1:40443` (for example v2rayNG). TLS is passed through untouched;
   the app does not decrypt, inspect or store your traffic content.
2. **IP list sync** — downloads the public `ips.txt` list from
   `raw.githubusercontent.com/mado3ein/SNiBypass` (or a source you add yourself).
3. **App update check** — requests the public release information of
   `mado3ein/SNiBypass-Android` from GitHub (`api.github.com` / `raw.githubusercontent.com`)
   and opens the download page in your browser only when you tap it.
4. **AUTO-TEST (optional)** — when you run a test for a domain you enter, the app
   resolves it via DNS-over-HTTPS (`1.1.1.1` / `8.8.8.8`, with system DNS fallback) and
   performs one TLS + HTTP request to that domain through the relay.

These requests contain only what is technically necessary (HTTP headers such as a
`User-Agent`, the requested URL, and the relayed TLS bytes). No personal profile is
built or stored.

## Permissions

| Permission | Why it is used |
|------------|----------------|
| `INTERNET` | Relay connections, IP list sync, update check, AUTO-TEST |
| `ACCESS_NETWORK_STATE` | Check whether a network is available before syncing |
| `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_SPECIAL_USE` | Keep the relay running while you use other apps, with a visible notification |
| `POST_NOTIFICATIONS` | Show the relay status notification (Android 13+) |
| `WAKE_LOCK` | Optional partial wake-lock so the relay keeps working with the screen off (can be turned off in Settings) |

The app does **not** request location, storage, camera, microphone, contacts, phone,
SMS, accessibility, VPN (`VpnService`) or "install unknown apps" permissions.

## Security

- The app ships no native code and no third-party advertising/analytics libraries.
- AUTO-TEST and update checks use the platform's system certificate trust store;
  production code does not bypass TLS certificate validation.
- Cleartext HTTP traffic is disabled except for loopback addresses (`127.0.0.1`,
  `localhost`) in the network security configuration.

## Children

The app does not collect data from anyone, including children under 13.

## Changes

Any change to this policy will be published in this repository's `PRIVACY.md`.

## Contact

Telegram channel: [@DevMado3ein](https://t.me/DevMado3ein) ·
GitHub: [mado3ein/SNiBypass-Android](https://github.com/mado3ein/SNiBypass-Android)

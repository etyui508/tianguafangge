# TianguaFangge

**A guard against malicious device-wiping scripts on Android.**
**The project lead has gone AWOL!!Maintenance of this project has been suspended indefinitely!!**

TianguaFangge (甜瓜防格) watches for the kind of scripts that factory-reset your
phone, wipe `/data`, destroy the GPT, or brick the bootloader — the payloads that
circulate in modded-app and "free unlock" circles. It combines local rules with
cloud-side deep decoding, and gives you a physical escape hatch when the screen
is already unresponsive.

[中文说明](README.zh.md)

---

## What it does

- **Pre-execution inspection** — before the app runs a script through its own
  privileged channel, the script body is checked against local rules.
- **Runtime monitoring** — with Shizuku, Stellar, or root granted, it watches
  interpreter processes (`sh`, `toybox`, `busybox`) spawned by other apps and
  terminates them when a dangerous pattern appears.
- **Local rule engine** — 100 rules and a SHA-256 blacklist, updatable over the
  network. Detection runs offline; no upload required.
- **Cloud deep decoding** — files up to 20 MiB that miss the local blacklist can
  be submitted for multi-layer decode (XOR, gzip, base64, Bash/PowerShell
  obfuscation) plus static analysis. The server never executes anything.
- **Emergency console** — press the volume-down key seven times within 1.5 s to
  raise the rescue console, even when the UI is stuck.
- **Evidence grading** — a single weak signal does not raise an alarm; risk is
  scored from combinations (SMS exfiltration, accessibility + install, overlay +
  package install).

## Requirements

| | |
|---|---|
| Android | 8.0 (API 26) and above |
| Target SDK | 31 |
| Privilege | Shizuku, Stellar, or root — optional, but runtime protection needs one |
| Network | Optional; only for rule updates and cloud scan |

## Install

1. Download the latest APK from Releases.
2. Grant the permissions the app asks for. Each prompt explains its purpose.
3. To enable runtime monitoring, install and start **Shizuku** or **Stellar**,
   then authorize TianguaFangge from the privilege panel.

The app bundles an unmodified copy of Stellar v1.1 as `assets/stellar-v1.1-release.apk`
for convenience. It is a separate application and must be installed and started
by you.

## Build

### Requirements

| | |
|---|---|
| JDK | **17** (Gradle 7.6.4 supports 8–19) |
| Gradle | 7.6.4 (pinned in `gradle/wrapper`) |
| Android SDK | Build Tools 35, Platform 33 |

The JDK must be pinned, otherwise `:app:dexBuilderRelease` crashes:

```
D8: java.lang.NullPointerException
Caused by: DexArchiveBuilderException
Execution failed for task ':app:dexBuilderRelease'
```

Gradle 7.0.2 (the original pin) only supports JDK 8–16 and breaks on JDK 21+.
Either set `org.gradle.java.home` in `~/.gradle/gradle.properties`:

```properties
org.gradle.java.home=/path/to/jdk-17
```

or pass it per build:

```bash
./gradlew assembleRelease -Dorg.gradle.java.home=/path/to/jdk-17
```

### Commands

```bash
git clone https://github.com/<org>/tianguafangge.git
cd tianguafangge
./gradlew assembleRelease
```

Output:

```
app/build/outputs/apk/release/app-release.apk           main APK
app/build/outputs/apk/release/app-release.apk.idsig     v4 signature
randomclone/build/outputs/apk/release/
    tianguafangge-random-release.apk                    random-package-name copy
```

Release signing expects `TGFG_SIGNING_PROPERTIES` to point at a properties file
containing `storeFile`, `storePassword`, `keyAlias`, `keyPassword`. Without it the
build produces an unsigned APK.

### Signing schemes

```
v1  disabled   minSdk 26 makes it redundant
v2  enabled    baseline
v3  enabled    enables key rotation via proof-of-rotation
v4  enabled    incremental install (emits .idsig alongside the APK)
```

Verify with:

```bash
$ANDROID_HOME/build-tools/35.0.0/apksigner verify --print-certs -v app-release.apk
```

## Privacy

- No account, no analytics, no advertising SDK.
- Files are uploaded only when you explicitly run a cloud scan, and only if they
  are under 20 MiB and not already in the local blacklist.
- The server performs static analysis in memory. It does not execute, install, or
  unpack-and-run anything.
- Requests travel over HTTPS through Cloudflare Tunnel. Connection metadata (IP,
  timestamp, size, status) is processed for transport, rate limiting, and abuse
  prevention.

Full statement: `res/values/user_content.xml` → `cloud_privacy_statement`.

## Third-party components

| Component | Version | License |
|---|---|---|
| [Shizuku](https://github.com/RikkaApps/Shizuku) | 13.1.5 | Apache-2.0 |
| [Stellar](https://github.com/roro2239/Stellar) | 1.1 | MPL-2.0 |
| Kotlin Standard Library | 1.9.0 | Apache-2.0 |
| AndroidX Annotation | 1.9.1 | Apache-2.0 |

See [NOTICE](NOTICE) for details, including the bundled APK checksum.

## License

Mozilla Public License 2.0 — see [LICENSE](LICENSE).

Files you modify must be published under MPL-2.0. Files you do not modify carry
no obligation. The names "甜瓜防格" and "TianguaFangge" are project marks and are
not licensed under MPL-2.0 §2.3.

## Disclaimer

This software is provided "as is", without warranty of any kind. It reduces risk;
it does not make a device immune. Do not run untrusted scripts to test it.

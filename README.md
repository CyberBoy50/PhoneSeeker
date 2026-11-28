# PhoneSeeker

**PhoneSeeker** is a mobile app security-testing harness CLI for the user's **own** device and apps. It security-tests Android apps from files you supply — an APK, an `AndroidManifest.xml`, an `aapt dump badging` output, a logcat export, or a network-capture summary — and, optionally, by read-only live inspection of your own connected phone over ADB.

> **AUTHORIZED USE ONLY — test only your own device and apps you own or have written permission to test.**
>
> The same harness must **never** be used on someone else's phone, or on an app you do not own / have no permission to test. PhoneSeeker is a defensive security-testing tool. Accessing, monitoring or controlling a phone that is not yours may be illegal.

## Origin / credit

PhoneSeeker is an **original Python implementation** written from the public concept of **[phone-harness](https://github.com/phone-harness/phone-harness)** (MIT License) — "let your agent control your phone": a harness that lets a coding agent use a real phone (scroll, tap, type, read the screen, no jailbreak, via iPhone Mirroring/OCR or Android adb). phone-harness had **6,221 stars** on GitHub when its README was read live on 2026-11-28 (the count will have changed since).

PhoneSeeker is a separate tool built from that concept, not a copy: it does **not** drive a phone for general automation — it **security-tests** Android apps (static manifest/APK analysis, log/network leak detection, and optional read-only live ADB inspection). **No phone-harness code was copied.**

## What it does

1. **APK / manifest analysis** — numbered checks **PS-001…PS-031**:
   - `PS-001` debuggable build, `PS-002` allowBackup, `PS-003` cleartext traffic, `PS-004` missing network security config
   - `PS-005…PS-008` exported activities / services / receivers / providers with no permission guard (launcher activity exempt — it is exported by design)
   - `PS-009` dangerous permissions, `PS-010` signature/system-only permissions, `PS-016` sensitive permissions (SMS, location, camera, mic, accessibility…), `PS-022` install-packages / query-all-packages, `PS-023` overlay, `PS-025` accessibility service
   - `PS-011` outdated targetSdkVersion, `PS-012` very low minSdkVersion, `PS-013` deep links without autoVerify, `PS-027` plain-http deep-link schemes, `PS-014` custom taskAffinity, `PS-018` legacy external storage, `PS-024` broad storage access, `PS-026` sensitive foreground-service types, `PS-017` weak custom permissions, `PS-021` large exported attack surface
   - `PS-019` unsigned APK (no META-INF signature), `PS-020` native libraries, `PS-031` no DEX code, `PS-028/PS-029/PS-030` informational checks
   - A supplied `networkSecurityConfig` XML is also checked (`PS-003` family).
2. **Log / network leak detection** — checks **PS-101…PS-111**:
   - `PS-101` PII in logs (email, GPS coordinates, IMEI/serial, payment-card-shaped numbers)
   - `PS-102` tokens/secrets in logs (JWT, Bearer tokens, API keys, passwords)
   - `PS-103` HTTP Basic auth in logs, `PS-104` cleartext HTTP URLs/requests
   - `PS-105` sensitive capability used at runtime, `PS-106` crash/stack traces, `PS-108` app-private database paths in logs
   - `PS-107` WebView cleartext loads / JavaScript bridges, `PS-109` credentials in URL parameters, `PS-110` known tracker/analytics hosts (40+), `PS-111` connections to bare IP addresses
   - Secrets are **redacted** in reports — full tokens and credentials are never echoed.
3. **Optional live ADB mode** (`live`) — read-only inspection of your own connected device: `dumpsys package`, AppOps usage, and a bounded logcat snapshot. Never installs, taps, types or modifies anything. Requires `adb` and the explicit `--yes-i-own-this-device` confirmation. The tool works **fully** on supplied files without adb.

Every run produces a **severity-scored report** (0–100, grade A–F, risk Minimal → Critical) as human-readable text and/or JSON (`--json`, `--report`), with a concrete fix for each finding. `--fail-on High` exits 1 when a finding at/above that severity exists (CI-friendly).

## Requirements

- Python 3.9+ — **standard library only**, no third-party packages, works offline.
- `adb` (Android platform-tools) — **optional**, only for `live` mode.

## Install

```bash
git clone https://github.com/CyberBoy50/PhoneSeeker.git
cd PhoneSeeker
python3 phoneseeker.py doctor
```

No installation step and no dependencies. Run it directly, or use `./run.sh`.

## Usage

```bash
# Analyse a manifest (full checks)
python3 phoneseeker.py manifest fixtures/vulnerable-app-manifest.xml

# Analyse an APK (ZIP-level facts exact; binary manifest = best-effort strings,
# partial coverage — add --manifest or --aapt-dump for full checks)
python3 phoneseeker.py apk myapp.apk
python3 phoneseeker.py apk myapp.apk --manifest AndroidManifest.xml --json report.json
python3 phoneseeker.py apk myapp.apk --aapt-dump aapt.txt

# Check a network security config too
python3 phoneseeker.py manifest app.xml --nsc network_security_config.xml

# Scan a logcat export or network-capture summary for leaks
python3 phoneseeker.py logs logcat.txt
python3 phoneseeker.py logs capture.txt --kind network

# CI mode: exit 1 if any High-or-worse finding exists
python3 phoneseeker.py manifest app.xml --fail-on High

# Live read-only inspection of YOUR OWN connected phone (adb required)
python3 phoneseeker.py live --package com.example.myapp --yes-i-own-this-device
python3 phoneseeker.py live --logcat-lines 500 --yes-i-own-this-device

# Environment check
python3 phoneseeker.py doctor
```

### Getting the inputs (your own device/app only)

```bash
# Text manifest + aapt dump from your own APK
aapt2 dump xmltree myapp.apk AndroidManifest.xml > manifest.txt   # or: aapt dump xmltree
aapt dump badging myapp.apk > aapt.txt

# Logcat from your own phone (USB debugging on, device unlocked)
adb logcat -d > logcat.txt

# Network-capture summary: export your capture tool's connection list
# (one request/connection per line) to a text file and pass it to `logs`.
```

## Example output

```
PhoneSeeker v1.0.0 — mobile app security test
AUTHORIZED USE ONLY — test only your own device and apps you own ...
Target : manifest: fixtures/vulnerable-app-manifest.xml
Score  : 0/100  (grade F)  —  Risk: Critical
Findings: 38 total — 1 Critical, 9 High, 25 Medium, 3 Low, 0 Info

[Critical] PS-001 — App is debuggable (android:debuggable=true)
  Fix: Remove android:debuggable or set it to false in the release build.
```

The clean fixture scores 93/100 (grade A, 1 Medium finding).

## Fixtures

`fixtures/` holds **synthetic** test data only — no real APK, no real app data:

| File | What it is |
| --- | --- |
| `vulnerable-app-manifest.xml` | Deliberately insecure manifest (38 findings, score 0) |
| `clean-app-manifest.xml` | Well-configured manifest (score 93) |
| `sample-logcat.txt` | Synthetic logcat with PII / tokens / cleartext leaks |
| `clean-logcat.txt` | Clean logcat (no findings) |
| `sample-network.txt` | Synthetic network summary (cleartext, trackers, bare IP) |
| `sample-aapt-dump.txt` | `aapt dump badging`-style output for the vulnerable app |
| `insecure-nsc.xml` / `secure-nsc.xml` | Network security configs (bad / good) |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

**68 tests, all passing.** Covers manifest parsing, every check family, log/network leak detection (including secret redaction and de-duplication), APK/ZIP handling (synthetic APKs built in-test), scoring/grades, JSON + text reports, CLI exit codes, and live mode with mocked adb (no device needed).

## Limitations

- Real APKs store `AndroidManifest.xml` as **binary AXML**, which this stdlib-only tool does not fully decode: APK mode recovers manifest facts best-effort from strings and says so in the report. For full manifest checks, supply the text manifest (`--manifest`) or an aapt dump (`--aapt-dump`).
- Static checks and log scans only see what you supply — a clean report is not a guarantee the app is secure. Dynamic testing on your own device (`live`) adds runtime evidence.
- Android only. iPhone apps are out of scope (phone-harness itself supports iPhone Mirroring for control; PhoneSeeker does not analyse iOS apps).

## Dual-use caution

The harness concept behind this tool — driving or inspecting a real phone — is powerful. Used on your own device, with your own apps, it is legitimate security testing. Used on someone else's phone, it is surveillance. PhoneSeeker refuses to help with the second case: live mode requires you to confirm the device is yours, it is read-only, and it never taps, types, installs or exfiltrates anything.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.

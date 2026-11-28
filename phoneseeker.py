#!/usr/bin/env python3
"""
PhoneSeeker — mobile app security-testing harness CLI (v1.0.0).

Security-tests Android apps on the user's OWN device, from files the user
supplies (APK / AndroidManifest.xml / aapt dump / logcat / network-capture
summary), with an optional read-only live ADB mode.

> AUTHORIZED USE ONLY — test only your own device and apps you own or have
> written permission to test. The same harness must NEVER be used on someone
> else's phone, or on an app you do not own / have no permission to test.
> PhoneSeeker is a defensive security-testing tool. Misuse — accessing,
> monitoring or controlling a phone that is not yours — may be illegal.

Original concept credit: phone-harness (https://github.com/phone-harness/phone-harness,
MIT License) — "let your agent control your phone": a harness that lets a
coding agent use a real phone (scroll, tap, type, read the screen, no
jailbreak, via iPhone Mirroring/OCR or Android adb). PhoneSeeker is an
original, separate implementation built from that public concept: it does
not drive a phone for general automation — it security-tests Android apps
(static manifest/APK analysis + log/network leak detection + optional
read-only live ADB inspection). No phone-harness code was copied.

Standard library only. Python 3.9+. Works fully offline on supplied files;
live ADB mode is optional and never required.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

VERSION = "1.0.0"

AUTHORIZED_USE = (
    "AUTHORIZED USE ONLY — test only your own device and apps you own or "
    "have written permission to test. Never use this tool on someone else's "
    "phone."
)

# ---------------------------------------------------------------------------
# Severity model
# ---------------------------------------------------------------------------

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_WEIGHT = {"Critical": 25, "High": 15, "Medium": 7, "Low": 3, "Info": 0}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def make_finding(check_id, title, severity, category, detail, evidence="", fix=""):
    """Build one finding dict. Severity must be one of SEVERITIES."""
    if severity not in SEVERITIES:
        raise ValueError("bad severity: %r" % severity)
    return {
        "id": check_id,
        "title": title,
        "severity": severity,
        "category": category,
        "detail": detail,
        "evidence": evidence or "",
        "fix": fix or "",
    }


def score_findings(findings):
    """Return (score 0-100, grade A-F, risk label, counts dict)."""
    counts = {s: 0 for s in SEVERITIES}
    penalty = 0
    for f in findings:
        counts[f["severity"]] += 1
        penalty += SEVERITY_WEIGHT[f["severity"]]
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    if counts["Critical"]:
        risk = "Critical"
    elif counts["High"]:
        risk = "High"
    elif counts["Medium"]:
        risk = "Medium"
    elif counts["Low"]:
        risk = "Low"
    else:
        risk = "Minimal"
    return score, grade, risk, counts


# ---------------------------------------------------------------------------
# Permission knowledge base
# ---------------------------------------------------------------------------

# Permissions Android classifies as "dangerous" (runtime, user-granted).
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS", "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
}

# Highly sensitive / dual-use permissions that deserve their own call-out.
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS": "can read all SMS, including 2FA codes",
    "android.permission.RECEIVE_SMS": "can intercept incoming SMS",
    "android.permission.READ_CALL_LOG": "can read call history",
    "android.permission.CALL_PHONE": "can place calls without confirmation",
    "android.permission.RECORD_AUDIO": "can record audio from the microphone",
    "android.permission.CAMERA": "can take photos/video",
    "android.permission.ACCESS_FINE_LOCATION": "can track precise location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "can track location in the background",
    "android.permission.READ_CONTACTS": "can read the full contact list",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility service: can read screen content and simulate input",
    "android.permission.SYSTEM_ALERT_WINDOW": "can draw over other apps (tap-jacking risk)",
    "android.permission.REQUEST_INSTALL_PACKAGES": "can ask to install other apps",
    "android.permission.INSTALL_PACKAGES": "can install packages silently (system apps only)",
    "android.permission.QUERY_ALL_PACKAGES": "can list every installed app",
    "android.permission.READ_EXTERNAL_STORAGE": "can read shared storage files",
    "android.permission.WRITE_EXTERNAL_STORAGE": "can write shared storage files",
    "android.permission.BIND_DEVICE_ADMIN": "device-admin: can lock/wipe the device",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "can read all notifications",
    "android.permission.READ_PHONE_STATE": "can read device identifiers and call state",
    "android.permission.GET_ACCOUNTS": "can list accounts on the device",
}

# Signature / system-only permissions a normal third-party app should not ask for.
SIGNATURE_PERMISSIONS = {
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.CLEAR_APP_USER_DATA",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.DUMP",
    "android.permission.READ_LOGS",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.MASTER_CLEAR",
    "android.permission.SET_TIME",
    "android.permission.BROADCAST_PACKAGE_REMOVED",
    "android.permission.MODIFY_PHONE_STATE",
}

# Known analytics / advertising / tracking SDK hosts (substring match, lowercase).
KNOWN_TRACKERS = (
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.com", "graph.facebook.com", "flurry.com", "mixpanel.com",
    "amplitude.com", "appsflyer.com", "adjust.com", "branch.io",
    "crashlytics.com", "fabric.io", "firebase", "sentry.io",
    "segment.com", "segment.io", "heap.io", "hotjar.com",
    "appcenter.ms", "bugsnag.com", "instabug.com", "leanplum.com",
    "onesignal.com", "clevertap.com", "kochava.com", "singular.net",
    "taboola.com", "outbrain.com", "unity3d.com", "applovin.com",
    "mopub.com", "ironsource.com", "vungle.com", "tapjoy.com",
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------


def _attr(elem, name, default=None):
    return elem.get(ANDROID_NS + name, elem.get(name, default))


def _bool_attr(value):
    return str(value).strip().lower() == "true"


def parse_manifest_xml(text):
    """Parse an AndroidManifest.xml (plain-text XML) into a normalised dict.

    Returns dict with keys: package, version_name, version_code,
    min_sdk, target_sdk, compile_sdk, permissions (list), components
    (list of dicts: kind, name, exported, permission, intent_filters),
    application (dict of raw attributes), custom_permissions (list),
    uses_features (list), raw_text.
    Raises ValueError on unparseable XML.
    """
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("Could not parse AndroidManifest.xml: %s" % exc)
    if root.tag != "manifest":
        raise ValueError("Root element is <%s>, expected <manifest>" % root.tag)

    data = {
        "package": root.get("package", ""),
        "version_name": root.get(ANDROID_NS + "versionName", ""),
        "version_code": root.get(ANDROID_NS + "versionCode", ""),
        "min_sdk": None,
        "target_sdk": None,
        "compile_sdk": None,
        "permissions": [],
        "custom_permissions": [],
        "components": [],
        "uses_features": [],
        "application": {},
        "raw_text": text,
    }

    for child in root:
        tag = child.tag
        if tag == "uses-sdk":
            data["min_sdk"] = _int_or_none(_attr(child, "minSdkVersion"))
            data["target_sdk"] = _int_or_none(_attr(child, "targetSdkVersion"))
            data["compile_sdk"] = _int_or_none(_attr(child, "compileSdkVersion"))
        elif tag == "uses-permission":
            name = _attr(child, "name", "")
            if name:
                data["permissions"].append(name)
        elif tag == "uses-permission-sdk-23" or tag == "uses-permission-sdk-m":
            name = _attr(child, "name", "")
            if name:
                data["permissions"].append(name)
        elif tag == "permission":
            data["custom_permissions"].append({
                "name": _attr(child, "name", ""),
                "protection_level": _attr(child, "protectionLevel", ""),
            })
        elif tag == "uses-feature":
            data["uses_features"].append(_attr(child, "name", ""))
        elif tag == "application":
            app = child
            data["application"] = dict(app.attrib)
            for comp in app:
                if comp.tag in ("activity", "activity-alias", "service",
                                "receiver", "provider"):
                    filters = []
                    for f in comp:
                        if f.tag == "intent-filter":
                            actions = [_attr(a, "name", "") for a in f if a.tag == "action"]
                            categories = [_attr(c, "name", "") for c in f if c.tag == "category"]
                            datas = [{k.replace(ANDROID_NS, ""): v for k, v in d.attrib.items()}
                                     for d in f if d.tag == "data"]
                            filters.append({"actions": actions,
                                            "categories": categories,
                                            "data": datas})
                    exported_raw = _attr(comp, "exported")
                    # Android rule: exported defaults to true when an
                    # intent-filter is present (targetSdk < 31 behaviour);
                    # from API 31 it must be explicit. Treat an explicit
                    # value as truth, otherwise infer from intent filters.
                    if exported_raw is not None:
                        exported = _bool_attr(exported_raw)
                    else:
                        exported = bool(filters)
                    data["components"].append({
                        "kind": comp.tag,
                        "name": _attr(comp, "name", ""),
                        "exported": exported,
                        "exported_explicit": exported_raw is not None,
                        "permission": _attr(comp, "permission", "") or "",
                        "intent_filters": filters,
                        "attrs": dict(comp.attrib),
                    })
    return data


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_aapt_dump(text):
    """Parse `aapt dump badging` / `aapt2 dump badging` output into the same
    normalised dict shape as parse_manifest_xml (subset of fields)."""
    data = {
        "package": "", "version_name": "", "version_code": "",
        "min_sdk": None, "target_sdk": None, "compile_sdk": None,
        "permissions": [], "custom_permissions": [], "components": [],
        "uses_features": [], "application": {}, "raw_text": text,
        "source": "aapt-dump",
    }
    app_debuggable = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"package: name='([^']*)'(?: versionCode='([^']*)')?(?: versionName='([^']*)')?", line)
        if m:
            data["package"] = m.group(1) or ""
            data["version_code"] = m.group(2) or ""
            data["version_name"] = m.group(3) or ""
            continue
        m = re.match(r"sdkVersion:'(\d+)'", line)
        if m:
            data["min_sdk"] = int(m.group(1))
            continue
        m = re.match(r"targetSdkVersion:'(\d+)'", line)
        if m:
            data["target_sdk"] = int(m.group(1))
            continue
        m = re.match(r"uses-permission: name='([^']*)'", line)
        if m:
            data["permissions"].append(m.group(1))
            continue
        m = re.match(r"uses-feature: name='([^']*)'", line)
        if m:
            data["uses_features"].append(m.group(1))
            continue
        m = re.match(r"application: label='[^']*' icon='[^']*'", line)
        if m:
            continue
        m = re.match(r"application-debuggable", line)
        if m:
            app_debuggable = "true"
            continue
        m = re.match(r"launchable-activity: name='([^']*)'", line)
        if m:
            data["components"].append({
                "kind": "activity", "name": m.group(1), "exported": True,
                "exported_explicit": True, "permission": "",
                "intent_filters": [{"actions": ["android.intent.action.MAIN"],
                                    "categories": ["android.intent.category.LAUNCHER"],
                                    "data": []}],
                "attrs": {},
            })
            continue
    if app_debuggable is not None:
        data["application"][ANDROID_NS + "debuggable"] = app_debuggable
    return data


def extract_strings(raw):
    """Best-effort printable-string extraction from raw (possibly binary AXML)
    bytes. Returns a list of strings (UTF-8 and UTF-16LE)."""
    out = []
    try:
        text = raw.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    out.extend(s for s in re.findall(r"[ -~]{4,}", text) if s.strip())
    try:
        text16 = raw.decode("utf-16-le", errors="ignore")
    except Exception:
        text16 = ""
    out.extend(s for s in re.findall(r"[ -~]{4,}", text16) if s.strip())
    # De-duplicate, keep order.
    seen = set()
    unique = []
    for s in out:
        if s not in seen:
            seen.add(s)
            unique.append(s)
    return unique


def parse_apk(path):
    """Analyse an APK file (a ZIP). Returns (data_dict, notes).

    The AndroidManifest.xml inside a real APK is binary AXML, which this
    stdlib-only tool does not fully decode — so manifest strings are
    extracted best-effort and every finding derived from them is marked
    as partial coverage. For full checks, supply the text manifest
    (`--manifest`) or an aapt dump (`--aapt-dump`). ZIP-level facts
    (signature files, native libs, file list) are exact.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError("APK not found: %s" % path)
    if not zipfile.is_zipfile(path):
        raise ValueError("Not a ZIP/APK file: %s" % path)
    notes = []
    data = {
        "package": "", "version_name": "", "version_code": "",
        "min_sdk": None, "target_sdk": None, "compile_sdk": None,
        "permissions": [], "custom_permissions": [], "components": [],
        "uses_features": [], "application": {}, "raw_text": "",
        "source": "apk", "apk_path": path,
    }
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        data["apk_entries"] = names
        data["apk_size"] = os.path.getsize(path)
        data["has_signature"] = any(
            n.startswith("META-INF/") and n.rsplit(".", 1)[-1].upper() in ("RSA", "DSA", "EC", "SF")
            for n in names)
        data["signature_files"] = [n for n in names if n.startswith("META-INF/")]
        data["native_libs"] = [n for n in names if n.endswith(".so")]
        data["dex_files"] = [n for n in names if n.endswith(".dex")]
        if "AndroidManifest.xml" in names:
            raw = zf.read("AndroidManifest.xml")
            strings = extract_strings(raw)
            data["manifest_strings"] = strings
            joined = "\n".join(strings)
            data["raw_text"] = joined
            # Best-effort recovery of the fields we can see as strings.
            for perm in sorted(set(re.findall(r"android\.permission\.[A-Z_]+", joined))):
                if perm not in data["permissions"]:
                    data["permissions"].append(perm)
            if "android:debuggable" in joined or "debuggable" in joined:
                # Only trust an explicit true marker next to the attribute.
                pass
            notes.append(
                "AndroidManifest.xml inside this APK is binary (AXML). "
                "Manifest facts below are best-effort string recovery — "
                "partial coverage. For full checks run with --manifest "
                "AndroidManifest.xml (text) or --aapt-dump aapt.txt.")
        else:
            notes.append("APK contains no AndroidManifest.xml entry.")
    data["notes"] = notes
    return data, notes

# ---------------------------------------------------------------------------
# Manifest / APK checks  PS-001 .. PS-030
# ---------------------------------------------------------------------------

# Current-ish target SDK bar (Android 14 = API 34). Anything older is stale.
RECOMMENDED_TARGET_SDK = 34
MIN_REASONABLE_MIN_SDK = 21


def _app_flag(data, name):
    """Read an application attribute (namespaced or plain)."""
    app = data.get("application", {})
    for key, val in app.items():
        if key.endswith("}" + name) or key == name:
            return val
    return None


def analyse_manifest(data):
    """Run checks PS-001..PS-030 over a normalised manifest dict."""
    findings = []
    app = data.get("application", {})
    perms = data.get("permissions", [])
    comps = data.get("components", [])
    partial = data.get("source") in ("apk",)

    def add(check_id, title, severity, category, detail, evidence="", fix=""):
        if partial:
            detail = detail + " (Partial coverage: recovered from binary APK manifest strings.)"
        findings.append(make_finding(check_id, title, severity, category, detail, evidence, fix))

    # -- PS-001 debuggable -------------------------------------------------
    debuggable = _app_flag(data, "debuggable")
    if debuggable is not None and _bool_attr(debuggable):
        add("PS-001", "App is debuggable (android:debuggable=true)", "Critical", "manifest",
            "A debuggable app lets anyone with adb run code in the app's process, "
            "read memory and bypass checks on a rooted or user-debug device.",
            evidence="android:debuggable=true",
            fix="Remove android:debuggable or set it to false in the release build.")

    # -- PS-002 allowBackup ------------------------------------------------
    allow_backup = _app_flag(data, "allowBackup")
    if allow_backup is not None and _bool_attr(allow_backup):
        add("PS-002", "App data can be backed up (android:allowBackup=true)", "Medium", "manifest",
            "allowBackup lets app data (including tokens and databases) be copied "
            "off the device with adb backup on older Android versions.",
            evidence="android:allowBackup=true",
            fix="Set android:allowBackup=false, or provide a backup rules file that excludes sensitive data.")

    # -- PS-003 cleartext traffic ------------------------------------------
    cleartext = _app_flag(data, "usesCleartextTraffic")
    if cleartext is not None and _bool_attr(cleartext):
        add("PS-003", "Cleartext (HTTP) traffic explicitly allowed", "High", "network",
            "usesCleartextTraffic=true lets the app send data over plain HTTP, "
            "where it can be read or changed on the network.",
            evidence="android:usesCleartextTraffic=true",
            fix="Set android:usesCleartextTraffic=false and use HTTPS everywhere.")

    # -- PS-004 network security config ------------------------------------
    nsc = _app_flag(data, "networkSecurityConfig")
    if cleartext is None and nsc is None and data.get("target_sdk") is not None \
            and data["target_sdk"] < 28:
        add("PS-004", "No network security config; cleartext allowed by default on old target SDK",
            "Medium", "network",
            "Apps targeting below API 28 allow cleartext traffic by default and "
            "declare no networkSecurityConfig to restrict it.",
            evidence="targetSdkVersion=%s, no networkSecurityConfig" % data["target_sdk"],
            fix="Add a networkSecurityConfig that forbids cleartext, and raise targetSdkVersion to 28+.")

    # -- PS-005..PS-008 exported components --------------------------------
    for comp in comps:
        name = comp.get("name", "?")
        kind = comp.get("kind", "?")
        if not comp.get("exported"):
            continue
        perm = comp.get("permission", "")
        if perm:
            continue  # guarded by a permission — acceptable
        if kind in ("activity", "activity-alias"):
            # The MAIN/LAUNCHER activity is the app's normal entry point —
            # exported by design, not a flaw.
            is_launcher = any(
                "android.intent.action.MAIN" in f.get("actions", []) and
                "android.intent.category.LAUNCHER" in f.get("categories", [])
                for f in comp.get("intent_filters", []))
            if is_launcher:
                continue
            add("PS-005", "Exported activity with no permission guard: %s" % name, "High", "components",
                "Any other app on the device can launch this exported activity, "
                "which can bypass in-app navigation and access screens out of order.",
                evidence=name, fix="Add android:permission, or set android:exported=false if other apps do not need it.")
        elif kind == "service":
            add("PS-006", "Exported service with no permission guard: %s" % name, "High", "components",
                "Any other app can bind to or start this exported service and make "
                "it do work on the caller's behalf.",
                evidence=name, fix="Add android:permission, or set android:exported=false.")
        elif kind == "receiver":
            add("PS-007", "Exported receiver with no permission guard: %s" % name, "Medium", "components",
                "Any other app can send broadcasts to this receiver and trigger its behaviour.",
                evidence=name, fix="Add android:permission, or set android:exported=false.")
        elif kind == "provider":
            add("PS-008", "Exported content provider with no permission guard: %s" % name, "High", "components",
                "Any other app can query this provider and read the data it exposes — "
                "a classic source of data leaks.",
                evidence=name, fix="Set android:exported=false, or guard it with readPermission/writePermission.")

    # -- PS-009 dangerous permissions --------------------------------------
    dangerous = sorted(set(perms) & DANGEROUS_PERMISSIONS)
    if dangerous:
        add("PS-009", "Dangerous (runtime) permissions declared: %d" % len(dangerous),
            "Medium", "permissions",
            "The app requests permissions Android treats as dangerous — each one "
            "is a user-granted capability that can expose private data: %s"
            % ", ".join(dangerous),
            evidence=", ".join(dangerous),
            fix="Drop every dangerous permission the app does not truly need; request the rest only at the moment of use.")

    # -- PS-010 signature / system permissions ------------------------------
    sig = sorted(set(perms) & SIGNATURE_PERMISSIONS)
    if sig:
        add("PS-010", "Signature/system-only permissions requested: %d" % len(sig),
            "High", "permissions",
            "These permissions are only granted to system apps or apps signed with "
            "the platform key. A normal app requesting them is suspicious or "
            "misconfigured: %s" % ", ".join(sig),
            evidence=", ".join(sig),
            fix="Remove these permissions unless the app is genuinely a system/privileged app.")

    # -- PS-011 target SDK outdated ----------------------------------------
    target = data.get("target_sdk")
    if target is not None and target < RECOMMENDED_TARGET_SDK:
        sev = "High" if target < 28 else "Medium"
        add("PS-011", "targetSdkVersion is outdated (%d; current bar %d)" % (target, RECOMMENDED_TARGET_SDK),
            sev, "manifest",
            "An old target SDK means the app opts out of years of Android security "
            "behaviour changes (runtime permissions, scoped storage, cleartext rules).",
            evidence="targetSdkVersion=%d" % target,
            fix="Raise targetSdkVersion to %d and re-test." % RECOMMENDED_TARGET_SDK)

    # -- PS-012 min SDK very low --------------------------------------------
    minimum = data.get("min_sdk")
    if minimum is not None and minimum < MIN_REASONABLE_MIN_SDK:
        add("PS-012", "minSdkVersion is very low (%d)" % minimum, "Low", "manifest",
            "Supporting very old Android versions keeps the app exposed to old "
            "platform vulnerabilities and forces compatibility fallbacks.",
            evidence="minSdkVersion=%d" % minimum,
            fix="Raise minSdkVersion to %d or higher if the user base allows." % MIN_REASONABLE_MIN_SDK)

    # -- PS-013 deep links without autoVerify -------------------------------
    for comp in comps:
        for f in comp.get("intent_filters", []):
            actions = f.get("actions", [])
            cats = f.get("categories", [])
            if "android.intent.action.VIEW" in actions and \
                    "android.intent.category.BROWSABLE" in cats:
                datas = f.get("data", [])
                schemes = [d.get("scheme", "") for d in datas]
                auto_verify = _bool_attr(_attr_raw(comp, "autoVerify"))
                if not auto_verify:
                    add("PS-013", "Deep link without autoVerify: %s" % (comp.get("name", "?")),
                        "Medium", "components",
                        "This component handles web links (schemes: %s) but does not use "
                        "android:autoVerify, so the system cannot prove the app owns the "
                        "domain — another app could claim the same links."
                        % (", ".join(schemes) or "unspecified"),
                        evidence=comp.get("name", "?"),
                        fix="Add android:autoVerify=true and host the assetlinks.json file on the domain.")
                    break

    # -- PS-014 taskAffinity / reparenting ----------------------------------
    affinity = _app_flag(data, "taskAffinity")
    if affinity:
        add("PS-014", "Custom taskAffinity set on application", "Low", "manifest",
            "A custom taskAffinity can let a malicious app's activity sit in this "
            "app's task and spoof its screens (task hijacking).",
            evidence="taskAffinity=%s" % affinity,
            fix="Leave taskAffinity unset, or set it to an empty string.")

    # -- PS-015 backup rules missing ----------------------------------------
    if allow_backup is not None and _bool_attr(allow_backup):
        rules = _app_flag(data, "fullBackupContent")
        if not rules:
            add("PS-015", "Backups enabled but no backup rules file declared", "Low", "manifest",
                "allowBackup is on and no android:fullBackupContent rules file limits "
                "what gets backed up, so sensitive files may be included.",
                fix="Add android:fullBackupContent pointing at a rules file that excludes tokens and databases.")

    # -- PS-016 sensitive permission combinations ----------------------------
    for perm in sorted(set(perms) & set(SENSITIVE_PERMISSIONS)):
        add("PS-016", "Sensitive permission declared: %s" % perm, "Medium", "permissions",
            "This permission %s." % SENSITIVE_PERMISSIONS[perm],
            evidence=perm,
            fix="Confirm the feature genuinely needs it; remove it otherwise, and explain the need in the app's privacy disclosure.")

    # -- PS-017 custom permissions with weak protection ---------------------
    for cp in data.get("custom_permissions", []):
        level = (cp.get("protection_level") or "").lower()
        if level in ("normal", ""):
            add("PS-017", "Custom permission with weak protection: %s" % cp.get("name", "?"),
                "Medium", "permissions",
                "Custom permission %s has protectionLevel '%s' — any app can hold it, "
                "so it does not protect the component it guards."
                % (cp.get("name", "?"), level or "(unset)"),
                evidence=cp.get("name", "?"),
                fix="Use protectionLevel=\"signature\" for custom permissions that guard sensitive components.")

    # -- PS-018 legacy external storage --------------------------------------
    legacy = _app_flag(data, "requestLegacyExternalStorage")
    if legacy is not None and _bool_attr(legacy):
        add("PS-018", "Legacy external storage requested (requestLegacyExternalStorage=true)",
            "Medium", "manifest",
            "Opting out of scoped storage gives the app broad access to shared "
            "storage files belonging to other apps and the user.",
            evidence="requestLegacyExternalStorage=true",
            fix="Remove the flag and use scoped storage / the Storage Access Framework.")

    # -- PS-019 APK signature -------------------------------------------------
    if data.get("source") == "apk":
        if not data.get("has_signature"):
            add("PS-019", "APK has no META-INF signature files", "High", "apk",
                "No .RSA/.DSA/.EC signature was found in META-INF — the APK may be "
                "unsigned, which Android refuses to install, or stripped of its signature.",
                fix="Sign the release APK with a proper release keystore (apksigner).")
        if not data.get("dex_files"):
            add("PS-031", "APK contains no .dex code files", "Low", "apk",
                "No classes.dex was found — unusual for a real app; the file may be "
                "an app bundle, a resource-only APK, or corrupt.",
                fix="Verify the file is a real installable APK, not a bundle or partial download.")

    # -- PS-020 native libraries ----------------------------------------------
    if data.get("native_libs"):
        add("PS-020", "Native (.so) libraries bundled: %d" % len(data["native_libs"]),
            "Info", "apk",
            "Native code is harder to audit than DEX bytecode and can hide "
            "behaviour from static checks: %s"
            % ", ".join(data["native_libs"][:5]),
            evidence=", ".join(data["native_libs"][:5]))

    # -- PS-021 exported component count ---------------------------------------
    exported = [c for c in comps if c.get("exported")]
    if len(exported) >= 5:
        add("PS-021", "Large exported attack surface: %d exported components" % len(exported),
            "Medium", "components",
            "Many exported components widen the attack surface — every one is an "
            "entry point another app can reach.",
            evidence=", ".join(c.get("name", "?") for c in exported[:8]),
            fix="Set android:exported=false on every component other apps do not need.")

    # -- PS-022 install-packages / query-all-packages --------------------------
    if "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
        add("PS-022", "App can request installation of other packages", "High", "permissions",
            "REQUEST_INSTALL_PACKAGES lets the app prompt the user to install other "
            "APKs — a common vector for sideloaded malware when abused.",
            evidence="android.permission.REQUEST_INSTALL_PACKAGES",
            fix="Remove it unless the app is genuinely an installer / app store.")
    if "android.permission.QUERY_ALL_PACKAGES" in perms:
        add("PS-022", "App can list all installed packages", "High", "permissions",
            "QUERY_ALL_PACKAGES reveals every app on the device — device fingerprinting "
            "and targeting data.",
            evidence="android.permission.QUERY_ALL_PACKAGES",
            fix="Use targeted <queries> declarations instead of QUERY_ALL_PACKAGES.")

    # -- PS-023 overlay permission ----------------------------------------------
    if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        add("PS-023", "App can draw over other apps (SYSTEM_ALERT_WINDOW)", "Medium", "permissions",
            "Overlay permission enables tap-jacking: drawing fake UI on top of "
            "other apps to trick the user into tapping something else.",
            evidence="android.permission.SYSTEM_ALERT_WINDOW",
            fix="Remove it unless a genuine floating-window feature needs it.")

    # -- PS-024 broad storage permissions ---------------------------------------
    if "android.permission.READ_EXTERNAL_STORAGE" in perms and \
            "android.permission.WRITE_EXTERNAL_STORAGE" in perms:
        add("PS-024", "Broad shared-storage access (read + write external storage)",
            "Medium", "permissions",
            "Combined read/write external storage gives broad access to the user's "
            "shared files, including files written by other apps.",
            fix="Use scoped storage and request only the media permissions the app needs.")

    # -- PS-025 accessibility service --------------------------------------------
    if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms:
        add("PS-025", "Accessibility service binding declared", "High", "permissions",
            "An accessibility service can read screen content and simulate taps — "
            "one of the most powerful and most abused capabilities on Android. "
            "Dual-use: helpful for genuine accessibility, dangerous in the wrong app.",
            evidence="android.permission.BIND_ACCESSIBILITY_SERVICE",
            fix="Keep it only for a genuine accessibility feature; document exactly what it reads and why.")

    # -- PS-026 foreground service types ------------------------------------------
    for comp in comps:
        if comp.get("kind") == "service":
            fgs = _attr_raw(comp, "foregroundServiceType")
            if fgs and any(t in fgs for t in ("location", "camera", "microphone")):
                add("PS-026", "Foreground service with sensitive type: %s (%s)"
                    % (comp.get("name", "?"), fgs), "Medium", "components",
                    "This foreground service runs with a sensitive type (%s) and can "
                    "access location/camera/microphone while in the background."
                    % fgs,
                    evidence=comp.get("name", "?"),
                    fix="Use the least sensitive foreground service type, and stop the service when the work is done.")

    # -- PS-027 http deep-link scheme ----------------------------------------------
    for comp in comps:
        for f in comp.get("intent_filters", []):
            for d in f.get("data", []):
                if d.get("scheme") in ("http",):
                    add("PS-027", "Deep link uses plain http scheme: %s" % comp.get("name", "?"),
                        "Medium", "components",
                        "A deep link on the http scheme can be intercepted or downgraded — "
                        "use https, or an app-specific scheme.",
                        evidence=comp.get("name", "?"),
                        fix="Change the deep-link scheme to https.")
                    break

    # -- PS-028 no permissions at all / suspiciously few ------------------------------
    if not perms and data.get("source") != "apk":
        add("PS-028", "App declares no permissions at all", "Info", "permissions",
            "Unusual but not a flaw on its own — either a very simple app, or the "
            "manifest supplied is incomplete.",
            fix="Confirm the manifest supplied is the app's real manifest.")

    # -- PS-029 backup / data extraction flag ----------------------------------------
    data_extraction = _app_flag(data, "allowClearUserData")
    if data_extraction is not None and _bool_attr(data_extraction):
        add("PS-029", "allowClearUserData is enabled", "Info", "manifest",
            "Users can clear the app's data from Settings. Normal behaviour, noted for completeness.")

    # -- PS-030 version info present ---------------------------------------------------
    if not data.get("version_name") and not data.get("version_code"):
        add("PS-030", "No versionName / versionCode found", "Info", "manifest",
            "The manifest carries no version information — makes it harder to tell "
            "which build was tested.",
            fix="Add android:versionName and android:versionCode to the manifest.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    return findings


def _attr_raw(comp, name):
    """Read a raw attribute from a component dict (namespaced or plain)."""
    for key, val in comp.get("attrs", {}).items():
        if key.endswith("}" + name) or key == name:
            return val
    return None


def analyse_network_security_config(text):
    """Parse a networkSecurityConfig XML file for cleartext allowances.

    Returns findings (PS-003 family) — empty when the config is safe.
    """
    findings = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        findings.append(make_finding(
            "PS-003", "networkSecurityConfig could not be parsed", "Low", "network",
            "The supplied network security config is not valid XML: %s" % exc,
            fix="Fix the config XML and re-run."))
        return findings
    for base in root.iter("base-config"):
        if _bool_attr(base.get("cleartextTrafficPermitted", "false")):
            findings.append(make_finding(
                "PS-003", "networkSecurityConfig permits cleartext traffic (base-config)",
                "High", "network",
                "The base-config in networkSecurityConfig sets "
                "cleartextTrafficPermitted=true — all hosts may be reached over HTTP.",
                fix="Set cleartextTrafficPermitted=false in base-config."))
    for dom in root.iter("domain-config"):
        if _bool_attr(dom.get("cleartextTrafficPermitted", "false")):
            hosts = [d.text for d in dom.iter("domain") if d.text]
            findings.append(make_finding(
                "PS-003", "networkSecurityConfig permits cleartext for domains: %s" % ", ".join(hosts),
                "High", "network",
                "The domain-config allows cleartext traffic for: %s" % ", ".join(hosts),
                evidence=", ".join(hosts),
                fix="Remove cleartextTrafficPermitted from this domain-config."))
    if not findings:
        findings.append(make_finding(
            "PS-003", "networkSecurityConfig forbids cleartext traffic", "Info", "network",
            "The supplied networkSecurityConfig does not permit cleartext traffic. Good."))
    return findings

# ---------------------------------------------------------------------------
# Logcat / network-capture analysis  PS-101 .. PS-111
# ---------------------------------------------------------------------------

# Redaction: never echo full secrets into a report.
def redact(value, keep=4):
    value = str(value)
    if len(value) <= keep + 3:
        return "***"
    return value[:keep] + "***" + value[-2:]


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
GPS_RE = re.compile(r"\b-?\d{1,3}\.\d{4,},\s*-?\d{1,3}\.\d{4,}\b")
IMEI_RE = re.compile(r"\b\d{15}\b")
ANDROID_ID_RE = re.compile(r"\b[0-9a-f]{16}\b", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
BEARER_RE = re.compile(r"Bearer\s+([A-Za-z0-9\-._~+/=]{10,})", re.IGNORECASE)
API_KEY_RE = re.compile(r"(?i)(api[_-]?key|apikey|access[_-]?token|secret|passwd|password)\s*[=:]\s*['\"]?([^\s'\";]{8,})")
BASIC_AUTH_RE = re.compile(r"Basic\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
HTTP_URL_RE = re.compile(r"\bhttp://[^\s'\"<>]+", re.IGNORECASE)
HTTPS_URL_RE = re.compile(r"\bhttps://[^\s'\"<>]+", re.IGNORECASE)
IP_LITERAL_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
CREDIT_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,16}\d\b")

# Logcat lines that show a sensitive capability being used at runtime.
RUNTIME_SENSITIVE_RE = re.compile(
    r"(?i)(location|gps|latitude|longitude|camera|microphone|record audio|"
    r"contacts|read sms|send sms|call log|clipboard|getAccounts|"
    r"requestLocationUpdates|FusedLocation|getLastLocation)")


def _host_of(url):
    m = re.match(r"https?://([^/:?#]+)", url, re.IGNORECASE)
    return m.group(1).lower() if m else ""


def analyse_log_lines(lines, source_name="logcat"):
    """Scan logcat / log lines for leaks. Returns findings PS-101..PS-108."""
    findings = []
    seen = set()  # (check_id, normalised evidence) — one finding per leak type+value

    def once(check_id, title, severity, category, detail, evidence, fix="", key=None):
        # Dedup: same leak value reported once; behaviour checks (PS-105/106/108)
        # report once per scan by default (key defaults to the check id).
        dedup_key = (check_id, key) if key is not None else (check_id,)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        findings.append(make_finding(check_id, title, severity, category, detail, evidence, fix))

    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        tag = "line %d" % lineno

        m = EMAIL_RE.search(line)
        if m:
            once("PS-101", "Email address logged: %s" % redact(m.group(0)), "High", "leak-pii",
                 "An email address appears in %s output — logs on a device can be read "
                 "by other apps with log permission and are often included in bug reports."
                 % source_name,
                 evidence="%s: %s" % (tag, redact(m.group(0))),
                 fix="Never log email addresses or other user identifiers.",
                 key=m.group(0).lower())
        m = GPS_RE.search(line)
        if m:
            once("PS-101", "GPS coordinates logged: %s" % redact(m.group(0)), "High", "leak-pii",
                 "Precise location coordinates appear in the logs.",
                 evidence="%s: %s" % (tag, redact(m.group(0))),
                 fix="Never log location; round or drop coordinates before logging.",
                 key=m.group(0))
        m = IMEI_RE.search(line)
        if m and ("imei" in line.lower() or "deviceid" in line.lower() or "serial" in line.lower()):
            once("PS-101", "Device identifier (IMEI/serial) logged", "High", "leak-pii",
                 "A 15-digit device identifier appears in the logs next to an "
                 "identifier keyword — a persistent fingerprint for the device.",
                 evidence="%s: %s" % (tag, redact(m.group(0))),
                 fix="Never log IMEI, serial numbers or other persistent device IDs.",
                 key=m.group(0))
        m = CREDIT_CARD_RE.search(line)
        if m and ("card" in line.lower() or "payment" in line.lower() or "cc" in line.lower()):
            once("PS-101", "Possible payment-card number logged", "Critical", "leak-pii",
                 "A digit sequence shaped like a payment-card number appears in the "
                 "logs next to a payment keyword.",
                 evidence="%s: %s" % (tag, redact(m.group(0))),
                 fix="Never log payment data — this can breach PCI rules. Remove the logging call.",
                 key=re.sub(r"\D", "", m.group(0)))

        m = JWT_RE.search(line)
        if m:
            once("PS-102", "JWT token logged", "Critical", "leak-token",
                 "A JSON Web Token appears in the logs. Anyone who copies it can "
                 "impersonate the user until it expires.",
                 evidence="%s: %s" % (tag, redact(m.group(0), 6)),
                 fix="Never log tokens. Log only a truncated token id, if anything.",
                 key=m.group(0))
        m = BEARER_RE.search(line)
        if m:
            once("PS-102", "Bearer token logged", "Critical", "leak-token",
                 "An Authorization: Bearer token appears in the logs.",
                 evidence="%s: Bearer %s" % (tag, redact(m.group(1))),
                 fix="Never log Authorization headers or tokens.",
                 key=m.group(1))
        m = API_KEY_RE.search(line)
        if m:
            once("PS-102", "Possible API key / secret / password logged (%s)" % m.group(1).lower(),
                 "Critical", "leak-token",
                 "A line matching '%s=...' with a long value appears in the logs — "
                 "it looks like a credential." % m.group(1),
                 evidence="%s: %s=***" % (tag, m.group(1)),
                 fix="Never log credentials. Rotate any credential that has been logged.",
                 key=(m.group(1).lower(), m.group(2)))
        m = BASIC_AUTH_RE.search(line)
        if m:
            once("PS-103", "HTTP Basic auth credentials in log line", "Critical", "leak-cleartext",
                 "A Basic authorization value appears in the logs — it is just a "
                 "base64 username:password pair.",
                 evidence="%s: Basic ***" % tag,
                 fix="Use token auth over HTTPS and never log Authorization headers.",
                 key=m.group(1))
        for url in HTTP_URL_RE.findall(line):
            host = _host_of(url)
            if host in ("localhost", "127.0.0.1", "10.0.2.2"):
                continue
            once("PS-104", "Cleartext HTTP URL in logs: %s" % host, "High", "leak-cleartext",
                 "The app logged a plain-http URL (%s). Data sent to it travels "
                 "unencrypted." % redact(url, 12),
                 evidence="%s: %s" % (tag, redact(url, 12)),
                 fix="Use https:// for all network calls.",
                 key=host)
        if "password" in line.lower() and ("=" in line or ":" in line) and \
                not API_KEY_RE.search(line):
            once("PS-102", "Line mentions a password value", "High", "leak-token",
                 "A log line mentions a password alongside a value separator — "
                 "review it to confirm no credential is printed.",
                 evidence="%s: %s" % (tag, line.strip()[:80]),
                 fix="Audit the logging call; never print password values.")
        if RUNTIME_SENSITIVE_RE.search(line) and re.search(r"(?i)\b(access\w*|read\w*|request\w*|grant\w*|us(e|ing)\w*|start\w*|open\w*)\b", line):
            once("PS-105", "Sensitive capability used at runtime", "Medium", "runtime",
                 "A log line suggests a sensitive capability (location, camera, mic, "
                 "SMS, contacts or clipboard) was accessed while the app ran.",
                 evidence="%s: %s" % (tag, line.strip()[:100]),
                 fix="Check the access happens only while the user is using the feature, and only with permission.")
        if re.search(r"(?i)(exception|stacktrace|FATAL EXCEPTION|Caused by:)", line):
            once("PS-106", "Crash / stack trace in logs", "Medium", "runtime",
                 "A crash or stack trace appears in the logs. Stack traces often "
                 "carry file paths, user data and internal hostnames.",
                 evidence="%s: %s" % (tag, line.strip()[:100]),
                 fix="Sanitise crash reports before they leave the device; avoid logging user data in exceptions.")
        if re.search(r"(?i)(sqlite|/data/data/|content://|database.*\.db)", line):
            once("PS-108", "App-private database path exposed in logs", "Low", "leak-pii",
                 "A log line exposes an app-private database path — useful "
                 "reconnaissance for an attacker with local access.",
                 evidence="%s: %s" % (tag, line.strip()[:100]),
                 fix="Do not log internal file paths.")
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    return findings


def analyse_network_lines(lines, source_name="network capture"):
    """Scan network-capture summaries (one connection/request per line) for
    leaks and tracker traffic. Returns findings PS-104, PS-107, PS-109..PS-111."""
    findings = []
    seen = set()

    def once(check_id, title, severity, category, detail, evidence, fix="", key=None):
        # Dedup: same host/value reported once; behaviour checks report once
        # per scan by default (key defaults to the check id).
        dedup_key = (check_id, key) if key is not None else (check_id,)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        findings.append(make_finding(check_id, title, severity, category, detail, evidence, fix))

    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        tag = "line %d" % lineno
        for url in HTTP_URL_RE.findall(line):
            host = _host_of(url)
            if host in ("localhost", "127.0.0.1", "10.0.2.2"):
                continue
            once("PS-104", "Cleartext HTTP request to %s" % host, "High", "leak-cleartext",
                 "A request was made over plain HTTP to %s — readable and modifiable "
                 "on the network." % host,
                 evidence="%s: %s" % (tag, redact(url, 12)),
                 fix="Use HTTPS for this host.",
                 key=host)
            if re.search(r"(?i)(password|passwd|token|api[_-]?key|secret)=[^&\s]+", url):
                once("PS-109", "Credential or token sent as a URL parameter over HTTP", "Critical", "leak-cleartext",
                     "A secret appears in the query string of a cleartext URL — it is "
                     "visible to the network, proxies and server logs.",
                     evidence="%s: %s" % (tag, redact(url, 12)),
                     fix="Never put credentials in URLs; send them in POST bodies or headers over HTTPS.",
                     key=host)
        for url in HTTPS_URL_RE.findall(line):
            if re.search(r"(?i)(password|passwd|token|api[_-]?key|secret)=[^&\s]+", url):
                once("PS-109", "Credential or token sent as a URL parameter (HTTPS)", "High", "leak-token",
                     "A secret appears in the query string of a URL — URLs are stored in "
                     "server logs, history and analytics even over HTTPS.",
                     evidence="%s: %s" % (tag, redact(url, 12)),
                     fix="Send credentials in POST bodies or headers, never in the URL.",
                     key=_host_of(url))
            host = _host_of(url)
            if any(t in host for t in KNOWN_TRACKERS):
                once("PS-110", "Traffic to known tracker/analytics host: %s" % host, "Medium", "tracker",
                     "The app contacts %s, a known analytics/advertising/tracking host." % host,
                     evidence="%s: %s" % (tag, host),
                     fix="Confirm the SDK is needed and disclosed in the privacy policy; prefer privacy-respecting analytics.",
                     key=host)
        for m in IP_LITERAL_RE.finditer(line):
            ip = m.group(0)
            if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                              "172.2", "172.30.", "172.31.", "127.")):
                continue
            once("PS-111", "Connection to bare IP address: %s" % ip, "Low", "network",
                 "The app connects to a raw IP address instead of a hostname — TLS "
                 "validation is weaker and the endpoint is harder to audit.",
                 evidence="%s: %s" % (tag, ip),
                 fix="Use a hostname with a valid TLS certificate.",
                 key=ip)
        if re.search(r"(?i)webview.*http://", line):
            once("PS-107", "WebView loaded a cleartext (http) page", "Medium", "network",
                 "A WebView in the app loaded content over plain HTTP — page content "
                 "and injected scripts travel unencrypted.",
                 evidence="%s: %s" % (tag, line.strip()[:100]),
                 fix="Load WebView content over HTTPS only.")
        if re.search(r"(?i)(setJavaScriptEnabled.*true|addJavascriptInterface)", line):
            once("PS-107", "WebView JavaScript bridge enabled", "Medium", "webview",
                 "The app enables JavaScript in a WebView and/or exposes a JavaScript "
                 "interface — a bridge that lets web content call into app code.",
                 evidence="%s: %s" % (tag, line.strip()[:100]),
                 fix="Enable JavaScript only where needed; never expose a JS interface to untrusted content.")
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    return findings


def analyse_text_file(path, kind="auto"):
    """Auto-detect logcat vs network-summary and analyse. Returns findings."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    if kind == "auto":
        http_hits = sum(1 for ln in lines if HTTP_URL_RE.search(ln) or HTTPS_URL_RE.search(ln))
        logcat_hits = sum(1 for ln in lines if re.match(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", ln))
        kind = "network" if (http_hits >= 3 and logcat_hits == 0) else "logcat"
    if kind == "network":
        return analyse_network_lines(lines), kind
    return analyse_log_lines(lines), kind


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def build_report(target, findings, extra=None):
    """Assemble the report dict shared by text and JSON output."""
    score, grade, risk, counts = score_findings(findings)
    report = {
        "tool": "PhoneSeeker",
        "version": VERSION,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "authorized_use_only": AUTHORIZED_USE,
        "target": target,
        "score": score,
        "grade": grade,
        "risk": risk,
        "counts": counts,
        "total_findings": len(findings),
        "findings": findings,
    }
    if extra:
        report.update(extra)
    return report


def render_text(report):
    lines = []
    lines.append("=" * 68)
    lines.append("PhoneSeeker v%s — mobile app security test" % report["version"])
    lines.append("=" * 68)
    lines.append(AUTHORIZED_USE)
    lines.append("")
    lines.append("Target : %s" % report["target"])
    lines.append("Checked: %s" % report["generated_utc"])
    lines.append("Score  : %d/100  (grade %s)  —  Risk: %s"
                 % (report["score"], report["grade"], report["risk"]))
    c = report["counts"]
    lines.append("Findings: %d total — %d Critical, %d High, %d Medium, %d Low, %d Info"
                 % (report["total_findings"], c["Critical"], c["High"], c["Medium"],
                    c["Low"], c["Info"]))
    if report.get("notes"):
        lines.append("")
        for n in report["notes"]:
            lines.append("Note: " + n)
    lines.append("")
    if not report["findings"]:
        lines.append("No findings. Nothing suspicious was detected in the supplied input.")
        lines.append("This is not a guarantee the app is secure — static checks and log")
        lines.append("scans only see what was supplied.")
    else:
        for f in report["findings"]:
            lines.append("-" * 68)
            lines.append("[%s] %s — %s" % (f["severity"], f["id"], f["title"]))
            lines.append("  Category: %s" % f["category"])
            lines.append("  %s" % f["detail"])
            if f.get("evidence"):
                lines.append("  Evidence: %s" % f["evidence"])
            if f.get("fix"):
                lines.append("  Fix: %s" % f["fix"])
    lines.append("-" * 68)
    lines.append("Dual-use caution: this harness tests YOUR OWN device and apps only.")
    lines.append("Never run it against someone else's phone or an app you have no")
    lines.append("permission to test.")
    return "\n".join(lines) + "\n"


def write_outputs(report, json_path=None, text_path=None):
    """Write report files if paths given; return list of written paths."""
    written = []
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        written.append(json_path)
    if text_path:
        with open(text_path, "w", encoding="utf-8") as fh:
            fh.write(render_text(report))
        written.append(text_path)
    return written

# ---------------------------------------------------------------------------
# Live ADB mode (optional, read-only, own device only)
# ---------------------------------------------------------------------------


def adb_available():
    return shutil.which("adb") is not None


def run_adb(args, timeout=30):
    """Run an adb command. Returns (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(["adb"] + args, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "adb is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", "adb command timed out after %ds" % timeout


def list_devices():
    """Return a list of (serial, state) for connected devices."""
    rc, out, _err = run_adb(["devices"])
    devices = []
    if rc != 0:
        return devices
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("device", "unauthorized", "offline"):
            devices.append((parts[0], parts[1]))
    return devices


def live_inspect(package=None, logcat_lines=300):
    """Read-only inspection of the user's own connected device.

    Never installs, taps, types or modifies anything. Returns (report_dict,
    notes). Raises RuntimeError when adb/device preconditions fail.
    """
    if not adb_available():
        raise RuntimeError(
            "adb is not installed on this machine. Install Android platform-tools "
            "and re-run. File-based analysis (apk / logs) works without adb.")
    devices = list_devices()
    ready = [d for d in devices if d[1] == "device"]
    if not ready:
        if devices:
            raise RuntimeError(
                "A device is connected but not authorised/ready (%s). Unlock the "
                "phone and accept the USB-debugging prompt on the device, then retry."
                % ", ".join("%s=%s" % d for d in devices))
        raise RuntimeError(
            "No Android device detected. Connect your own phone with USB debugging "
            "enabled and run `adb devices` to confirm it shows as 'device'.")
    notes = ["Live mode inspected device(s): %s" % ", ".join(s for s, _ in ready)]
    findings = []
    target = "live device %s" % ready[0][0]

    if package:
        target += " package %s" % package
        rc, out, _err = run_adb(["shell", "dumpsys", "package", package])
        if rc != 0 or "Unable to find package" in out or not out.strip():
            notes.append("Package %s not found on the device (or dumpsys failed)." % package)
        else:
            # Parse the dumpsys text the same way aapt text is parsed where possible.
            data = {"package": package, "version_name": "", "version_code": "",
                    "min_sdk": None, "target_sdk": None, "compile_sdk": None,
                    "permissions": [], "custom_permissions": [], "components": [],
                    "uses_features": [], "application": {}, "raw_text": out}
            m = re.search(r"versionName=(\S+)", out)
            if m:
                data["version_name"] = m.group(1)
            m = re.search(r"versionCode=(\d+)", out)
            if m:
                data["version_code"] = m.group(1)
            m = re.search(r"targetSdk=(\d+)", out)
            if m:
                data["target_sdk"] = int(m.group(1))
            m = re.search(r"minSdk=(\d+)", out)
            if m:
                data["min_sdk"] = int(m.group(1))
            for perm in sorted(set(re.findall(r"android\.permission\.[A-Z_]+", out))):
                data["permissions"].append(perm)
            if re.search(r"flags=.*DEBUGGABLE", out):
                data["application"][ANDROID_NS + "debuggable"] = "true"
            findings.extend(analyse_manifest(data))
        # AppOps: which sensitive operations the app actually used.
        rc, out, _err = run_adb(["shell", "cmd", "appops", "get", package])
        if rc == 0 and out.strip():
            for op in ("CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION",
                       "READ_CONTACTS", "READ_SMS", "READ_CALL_LOG"):
                if re.search(r"\b%s\b" % op, out) and "allow" in out.lower():
                    findings.append(make_finding(
                        "PS-105", "Live: app has used %s (appops)" % op.replace("_", " ").title(),
                        "Medium", "runtime",
                        "AppOps on the device shows this app used %s. Confirm the use "
                        "matches a feature the user expects." % op,
                        evidence=op,
                        fix="Revoke the permission in Settings if the feature does not need it."))

    # Bounded logcat snapshot — read-only, last N lines.
    rc, out, _err = run_adb(["logcat", "-d", "-t", str(logcat_lines)])
    if rc == 0 and out.strip():
        log_findings = analyse_log_lines(out.splitlines())
        notes.append("Scanned %d recent logcat lines from the device." % len(out.splitlines()))
        findings.extend(log_findings)
    else:
        notes.append("Could not read logcat from the device (permission or adb error).")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    report = build_report(target, findings, extra={"notes": notes, "mode": "live-adb"})
    return report


def doctor():
    """Check the environment: python, adb, device. Returns (ok, lines)."""
    lines = []
    ok = True
    lines.append("PhoneSeeker doctor — v%s" % VERSION)
    lines.append("Python %s — OK" % sys.version.split()[0])
    if adb_available():
        lines.append("adb — found: %s" % shutil.which("adb"))
        devices = list_devices()
        if not devices:
            lines.append("device — none connected (file-based analysis still works)")
        for serial, state in devices:
            lines.append("device — %s (%s)" % (serial, state))
            if state != "device":
                ok = False
                lines.append("  -> unlock the phone and accept the USB-debugging prompt")
    else:
        lines.append("adb — NOT installed (optional; needed only for live mode)")
        lines.append("  -> install Android platform-tools to enable `phoneseeker live`")
    lines.append("File-based analysis (APK / manifest / logs) — available, no adb needed")
    return ok, lines


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _severity_at_or_above(sev, threshold):
    return SEVERITY_ORDER[sev] <= SEVERITY_ORDER[threshold]


def _fail_on_triggered(report, fail_on):
    if not fail_on or fail_on == "never":
        return False
    return any(_severity_at_or_above(f["severity"], fail_on)
               for f in report["findings"])


def _emit(report, args):
    text = render_text(report)
    if not getattr(args, "quiet", False):
        print(text)
    written = write_outputs(report, getattr(args, "json", None),
                            getattr(args, "report", None))
    for path in written:
        print("Wrote: %s" % path)
    if _fail_on_triggered(report, getattr(args, "fail_on", None)):
        return EXIT_FINDINGS
    return EXIT_OK


def build_parser():
    p = argparse.ArgumentParser(
        prog="phoneseeker",
        description="PhoneSeeker — security-test Android apps on YOUR OWN device. "
                    + AUTHORIZED_USE)
    p.add_argument("--version", action="version", version="PhoneSeeker " + VERSION)
    sub = p.add_subparsers(dest="command")

    pa = sub.add_parser("apk", help="Analyse an APK file (static checks PS-001..PS-031)")
    pa.add_argument("apk", help="Path to the .apk file (your own app)")
    pa.add_argument("--manifest", help="Plain-text AndroidManifest.xml for full checks")
    pa.add_argument("--aapt-dump", help="Output of `aapt dump badging` for full checks")
    pa.add_argument("--nsc", help="networkSecurityConfig XML file to check")
    pa.add_argument("--json", help="Write JSON report to this path")
    pa.add_argument("--report", help="Write text report to this path")
    pa.add_argument("--fail-on", choices=["never", "Low", "Medium", "High", "Critical"],
                    default="never", help="Exit 1 when a finding at/above this severity exists")
    pa.add_argument("--quiet", action="store_true", help="Suppress the text report on stdout")

    pm = sub.add_parser("manifest", help="Analyse a plain-text AndroidManifest.xml")
    pm.add_argument("manifest", help="Path to AndroidManifest.xml")
    pm.add_argument("--nsc", help="networkSecurityConfig XML file to check")
    pm.add_argument("--json", help="Write JSON report to this path")
    pm.add_argument("--report", help="Write text report to this path")
    pm.add_argument("--fail-on", choices=["never", "Low", "Medium", "High", "Critical"],
                    default="never")
    pm.add_argument("--quiet", action="store_true")

    pl = sub.add_parser("logs", help="Scan logcat / network-capture text for leaks (PS-101..PS-111)")
    pl.add_argument("file", help="Logcat export or network-capture summary (your own device)")
    pl.add_argument("--kind", choices=["auto", "logcat", "network"], default="auto")
    pl.add_argument("--json", help="Write JSON report to this path")
    pl.add_argument("--report", help="Write text report to this path")
    pl.add_argument("--fail-on", choices=["never", "Low", "Medium", "High", "Critical"],
                    default="never")
    pl.add_argument("--quiet", action="store_true")

    pv = sub.add_parser("live", help="Read-only live inspection of your own connected device via adb")
    pv.add_argument("--package", help="App package to inspect, e.g. com.example.myapp")
    pv.add_argument("--logcat-lines", type=int, default=300,
                    help="How many recent logcat lines to scan (default 300)")
    pv.add_argument("--yes-i-own-this-device", action="store_true",
                    help="Confirm the connected device is yours / you have permission to test it")
    pv.add_argument("--json", help="Write JSON report to this path")
    pv.add_argument("--report", help="Write text report to this path")
    pv.add_argument("--fail-on", choices=["never", "Low", "Medium", "High", "Critical"],
                    default="never")
    pv.add_argument("--quiet", action="store_true")

    sub.add_parser("doctor", help="Check adb / device setup")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_ERROR

    try:
        if args.command == "doctor":
            _ok, lines = doctor()
            print("\n".join(lines))
            return EXIT_OK

        if args.command == "apk":
            data, notes = parse_apk(args.apk)
            # Full-coverage sources override the partial APK recovery.
            if args.manifest:
                with open(args.manifest, "r", encoding="utf-8", errors="replace") as fh:
                    full = parse_manifest_xml(fh.read())
                full["apk_entries"] = data.get("apk_entries")
                full["apk_size"] = data.get("apk_size")
                full["has_signature"] = data.get("has_signature")
                full["signature_files"] = data.get("signature_files")
                full["native_libs"] = data.get("native_libs")
                full["dex_files"] = data.get("dex_files")
                full["source"] = "apk+manifest"
                data = full
                notes = ["Full manifest supplied as text; APK signature/native checks from the APK file."]
            elif args.aapt_dump:
                with open(args.aapt_dump, "r", encoding="utf-8", errors="replace") as fh:
                    full = parse_aapt_dump(fh.read())
                full["apk_entries"] = data.get("apk_entries")
                full["apk_size"] = data.get("apk_size")
                full["has_signature"] = data.get("has_signature")
                full["signature_files"] = data.get("signature_files")
                full["native_libs"] = data.get("native_libs")
                full["dex_files"] = data.get("dex_files")
                full["source"] = "apk+aapt"
                data = full
                notes = ["aapt dump supplied; APK signature/native checks from the APK file."]
            findings = analyse_manifest(data)
            if args.nsc:
                with open(args.nsc, "r", encoding="utf-8", errors="replace") as fh:
                    findings.extend(analyse_network_security_config(fh.read()))
            findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
            report = build_report("apk: %s" % args.apk, findings, extra={"notes": notes})
            return _emit(report, args)

        if args.command == "manifest":
            with open(args.manifest, "r", encoding="utf-8", errors="replace") as fh:
                data = parse_manifest_xml(fh.read())
            findings = analyse_manifest(data)
            if args.nsc:
                with open(args.nsc, "r", encoding="utf-8", errors="replace") as fh:
                    findings.extend(analyse_network_security_config(fh.read()))
            findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
            report = build_report("manifest: %s" % args.manifest, findings)
            return _emit(report, args)

        if args.command == "logs":
            findings, kind = analyse_text_file(args.file, args.kind)
            report = build_report("logs: %s (%s)" % (args.file, kind), findings)
            return _emit(report, args)

        if args.command == "live":
            if not args.yes_i_own_this_device:
                print("Live mode inspects a real, connected phone.")
                print(AUTHORIZED_USE)
                print("")
                print("Only continue if the connected device is YOUR OWN, or you have")
                print("written permission from its owner to test it.")
                print("Re-run with --yes-i-own-this-device to confirm.")
                return EXIT_ERROR
            report = live_inspect(package=args.package, logcat_lines=args.logcat_lines)
            return _emit(report, args)

    except FileNotFoundError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except RuntimeError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())

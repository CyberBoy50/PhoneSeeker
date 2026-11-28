#!/usr/bin/env python3
"""Tests for PhoneSeeker — run:  python3 -m unittest discover -s tests -v
(or: python3 -m unittest discover -v from the project root)."""

import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import phoneseeker as ps

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")


def fixture(name):
    with open(os.path.join(FIX, name), "r", encoding="utf-8") as fh:
        return fh.read()


def ids(findings):
    return [f["id"] for f in findings]


def by_id(findings, check_id):
    return [f for f in findings if f["id"] == check_id]


class TestScoring(unittest.TestCase):
    def test_clean_scores_100(self):
        score, grade, risk, counts = ps.score_findings([])
        self.assertEqual((score, grade, risk), (100, "A", "Minimal"))
        self.assertEqual(counts["Critical"], 0)

    def test_critical_dominates_risk(self):
        f = [ps.make_finding("PS-001", "x", "Critical", "c", "d")]
        _, _, risk, _ = ps.score_findings(f)
        self.assertEqual(risk, "Critical")

    def test_high_risk_without_critical(self):
        f = [ps.make_finding("PS-003", "x", "High", "c", "d")]
        score, grade, risk, _ = ps.score_findings(f)
        self.assertEqual((score, risk), (85, "High"))
        self.assertEqual(grade, "B")

    def test_score_floors_at_zero(self):
        f = [ps.make_finding("PS-001", "x", "Critical", "c", "d") for _ in range(10)]
        score, grade, risk, _ = ps.score_findings(f)
        self.assertEqual((score, grade), (0, "F"))

    def test_grade_boundaries(self):
        self.assertEqual(ps.score_findings(
            [ps.make_finding("PS-012", "x", "Low", "c", "d")])[1], "A")
        self.assertEqual(ps.score_findings(
            [ps.make_finding("PS-002", "x", "Medium", "c", "d") for _ in range(4)])[1], "C")

    def test_bad_severity_rejected(self):
        with self.assertRaises(ValueError):
            ps.make_finding("PS-001", "x", "Extreme", "c", "d")

    def test_redact_hides_secrets(self):
        self.assertNotIn("1234567890", ps.redact("BearerToken1234567890"))
        self.assertIn("***", ps.redact("BearerToken1234567890"))
        self.assertEqual(ps.redact("ab"), "***")


class TestManifestParsing(unittest.TestCase):
    def test_vulnerable_manifest_parses(self):
        data = ps.parse_manifest_xml(fixture("vulnerable-app-manifest.xml"))
        self.assertEqual(data["package"], "com.example.vulnerable")
        self.assertEqual(data["target_sdk"], 28)
        self.assertEqual(data["min_sdk"], 19)
        self.assertIn("android.permission.CAMERA", data["permissions"])
        self.assertEqual(len(data["components"]), 6)

    def test_clean_manifest_parses(self):
        data = ps.parse_manifest_xml(fixture("clean-app-manifest.xml"))
        self.assertEqual(data["package"], "com.example.clean")
        self.assertEqual(data["target_sdk"], 34)
        self.assertFalse(any(c["exported"] and not c["permission"]
                             for c in data["components"]
                             if c["kind"] in ("service", "receiver", "provider")))

    def test_invalid_xml_raises(self):
        with self.assertRaises(ValueError):
            ps.parse_manifest_xml("<manifest><unclosed>")

    def test_wrong_root_raises(self):
        with self.assertRaises(ValueError):
            ps.parse_manifest_xml("<activity></activity>")

    def test_exported_defaults_true_with_intent_filter(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
               'package="com.x"><application>'
               '<activity android:name=".A"><intent-filter>'
               '<action android:name="android.intent.action.VIEW" />'
               '</intent-filter></activity></application></manifest>')
        data = ps.parse_manifest_xml(xml)
        self.assertTrue(data["components"][0]["exported"])
        self.assertFalse(data["components"][0]["exported_explicit"])

    def test_exported_defaults_false_without_filter(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
               'package="com.x"><application>'
               '<activity android:name=".A" /></application></manifest>')
        data = ps.parse_manifest_xml(xml)
        self.assertFalse(data["components"][0]["exported"])

    def test_aapt_dump_parses(self):
        data = ps.parse_aapt_dump(fixture("sample-aapt-dump.txt"))
        self.assertEqual(data["package"], "com.example.vulnerable")
        self.assertEqual(data["target_sdk"], 28)
        self.assertEqual(data["min_sdk"], 19)
        self.assertIn("android.permission.READ_SMS", data["permissions"])
        self.assertEqual(data["application"].get(ps.ANDROID_NS + "debuggable"), "true")
        self.assertEqual(data["components"][0]["name"],
                         "com.example.vulnerable.MainActivity")


class TestManifestChecks(unittest.TestCase):
    def setUp(self):
        self.vuln = ps.parse_manifest_xml(fixture("vulnerable-app-manifest.xml"))
        self.clean = ps.parse_manifest_xml(fixture("clean-app-manifest.xml"))

    def test_vulnerable_manifest_many_findings(self):
        findings = ps.analyse_manifest(self.vuln)
        self.assertGreaterEqual(len(findings), 30)
        self.assertIn("PS-001", ids(findings))
        self.assertIn("PS-003", ids(findings))
        self.assertIn("PS-005", ids(findings))
        self.assertIn("PS-008", ids(findings))
        self.assertIn("PS-010", ids(findings))
        self.assertIn("PS-025", ids(findings))

    def test_vulnerable_scores_critical(self):
        findings = ps.analyse_manifest(self.vuln)
        score, grade, risk, counts = ps.score_findings(findings)
        self.assertEqual(risk, "Critical")
        self.assertEqual(grade, "F")
        self.assertLess(score, 40)
        self.assertGreaterEqual(counts["Critical"], 1)
        self.assertGreaterEqual(counts["High"], 5)

    def test_debuggable_is_critical(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-001")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "Critical")
        self.assertIn("false", f[0]["fix"])

    def test_exported_components_flagged(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-005")
        self.assertEqual(len(f), 2)  # Debug + DeepLink activities (launcher exempt)
        self.assertTrue(all(x["severity"] == "High" for x in f))

    def test_exported_provider_flagged(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-008")
        self.assertEqual(len(f), 1)

    def test_deep_link_without_autoverify(self):
        self.assertEqual(len(by_id(ps.analyse_manifest(self.vuln), "PS-013")), 1)

    def test_http_deep_link_scheme(self):
        self.assertEqual(len(by_id(ps.analyse_manifest(self.vuln), "PS-027")), 1)

    def test_outdated_target_sdk(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-011")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "Medium")  # 28 -> Medium

    def test_very_old_target_sdk_is_high(self):
        data = ps.parse_manifest_xml(fixture("vulnerable-app-manifest.xml"))
        data["target_sdk"] = 23
        f = by_id(ps.analyse_manifest(data), "PS-011")
        self.assertEqual(f[0]["severity"], "High")

    def test_sensitive_permissions_listed(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-016")
        self.assertGreaterEqual(len(f), 8)

    def test_clean_manifest_nearly_clean(self):
        findings = ps.analyse_manifest(self.clean)
        score, grade, risk, _ = ps.score_findings(findings)
        self.assertGreaterEqual(score, 90)
        self.assertEqual(grade, "A")
        self.assertNotIn("PS-001", ids(findings))
        self.assertNotIn("PS-003", ids(findings))
        self.assertNotIn("PS-005", ids(findings))

    def test_guarded_exported_component_not_flagged(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
               'package="com.x"><application>'
               '<activity android:name=".A" android:exported="true" '
               'android:permission="com.x.INTERNAL" /></application></manifest>')
        data = ps.parse_manifest_xml(xml)
        self.assertNotIn("PS-005", ids(ps.analyse_manifest(data)))

    def test_weak_custom_permission_flagged(self):
        f = by_id(ps.analyse_manifest(self.vuln), "PS-017")
        self.assertEqual(len(f), 1)

    def test_signature_custom_permission_not_flagged(self):
        findings = ps.analyse_manifest(self.clean)
        self.assertNotIn("PS-017", ids(findings))

    def test_no_permissions_info(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
               'package="com.x"><application></application></manifest>')
        data = ps.parse_manifest_xml(xml)
        self.assertIn("PS-028", ids(ps.analyse_manifest(data)))

    def test_findings_sorted_by_severity(self):
        findings = ps.analyse_manifest(self.vuln)
        order = [ps.SEVERITY_ORDER[f["severity"]] for f in findings]
        self.assertEqual(order, sorted(order))


class TestNetworkSecurityConfig(unittest.TestCase):
    def test_insecure_nsc_flagged(self):
        findings = ps.analyse_network_security_config(fixture("insecure-nsc.xml"))
        self.assertEqual(len([f for f in findings if f["severity"] == "High"]), 2)
        self.assertTrue(all(f["id"] == "PS-003" for f in findings))

    def test_secure_nsc_passes(self):
        findings = ps.analyse_network_security_config(fixture("secure-nsc.xml"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Info")

    def test_broken_nsc_reported(self):
        findings = ps.analyse_network_security_config("<not xml")
        self.assertEqual(findings[0]["severity"], "Low")


class TestLogAnalysis(unittest.TestCase):
    def test_logcat_finds_pii_and_tokens(self):
        findings = ps.analyse_log_lines(fixture("sample-logcat.txt").splitlines())
        found = ids(findings)
        self.assertIn("PS-101", found)  # email / GPS / IMEI
        self.assertIn("PS-102", found)  # JWT / Bearer / api key / password
        self.assertIn("PS-104", found)  # http URL
        self.assertIn("PS-105", found)  # location use
        self.assertIn("PS-106", found)  # crash
        self.assertIn("PS-108", found)  # db path

    def test_logcat_jwt_is_critical(self):
        findings = ps.analyse_log_lines(fixture("sample-logcat.txt").splitlines())
        jwt = [f for f in findings if "JWT" in f["title"]]
        self.assertEqual(len(jwt), 1)
        self.assertEqual(jwt[0]["severity"], "Critical")
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", jwt[0]["evidence"])

    def test_logcat_scores_critical(self):
        findings = ps.analyse_log_lines(fixture("sample-logcat.txt").splitlines())
        _, _, risk, counts = ps.score_findings(findings)
        self.assertEqual(risk, "Critical")
        self.assertGreaterEqual(counts["Critical"], 3)

    def test_clean_logcat_no_findings(self):
        findings = ps.analyse_log_lines(fixture("clean-logcat.txt").splitlines())
        self.assertEqual(findings, [])

    def test_duplicate_leaks_deduplicated(self):
        lines = ["D App: user alice@example.com logged in",
                 "D App: user alice@example.com logged in"]
        findings = ps.analyse_log_lines(lines)
        self.assertEqual(len([f for f in findings if f["id"] == "PS-101"]), 1)

    def test_localhost_http_not_flagged(self):
        lines = ["D App: fetching http://localhost:8080/test"]
        self.assertEqual(ps.analyse_log_lines(lines), [])


class TestNetworkAnalysis(unittest.TestCase):
    def test_network_finds_cleartext_and_trackers(self):
        findings = ps.analyse_network_lines(fixture("sample-network.txt").splitlines())
        found = ids(findings)
        self.assertIn("PS-104", found)
        self.assertIn("PS-109", found)  # credential in URL
        self.assertIn("PS-110", found)  # trackers
        self.assertIn("PS-111", found)  # bare IP
        self.assertIn("PS-107", found)  # WebView

    def test_password_over_http_is_critical(self):
        findings = ps.analyse_network_lines(fixture("sample-network.txt").splitlines())
        crit = [f for f in findings if f["id"] == "PS-109" and f["severity"] == "Critical"]
        self.assertEqual(len(crit), 1)

    def test_tracker_hosts_named(self):
        findings = ps.analyse_network_lines(fixture("sample-network.txt").splitlines())
        hosts = " ".join(f["evidence"] for f in findings if f["id"] == "PS-110")
        self.assertIn("google-analytics.com", hosts)
        self.assertIn("graph.facebook.com", hosts)

    def test_private_ip_not_flagged(self):
        lines = ["CONNECT 192.168.1.10:8443", "GET https://api.example.com/ 200"]
        self.assertNotIn("PS-111", ids(ps.analyse_network_lines(lines)))

    def test_auto_detect_network_kind(self):
        findings, kind = ps.analyse_text_file(
            os.path.join(FIX, "sample-network.txt"), "auto")
        self.assertEqual(kind, "network")
        self.assertGreater(len(findings), 0)

    def test_auto_detect_logcat_kind(self):
        findings, kind = ps.analyse_text_file(
            os.path.join(FIX, "sample-logcat.txt"), "auto")
        self.assertEqual(kind, "logcat")


class TestApkParsing(unittest.TestCase):
    def _make_apk(self, tmp, with_signature=True, with_manifest=True):
        path = os.path.join(tmp, "test.apk")
        with zipfile.ZipFile(path, "w") as zf:
            if with_manifest:
                zf.writestr("AndroidManifest.xml",
                            fixture("vulnerable-app-manifest.xml"))
            zf.writestr("classes.dex", b"\x64\x65\x78\x0a" + b"\x00" * 20)
            zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 20)
            if with_signature:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                zf.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 20)
        return path

    def test_apk_zip_facts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._make_apk(tmp)
            data, notes = ps.parse_apk(path)
            self.assertTrue(data["has_signature"])
            self.assertIn("classes.dex", data["dex_files"])
            self.assertEqual(len(data["native_libs"]), 1)
            self.assertTrue(any("binary" in n for n in notes))

    def test_apk_recovers_permissions_from_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._make_apk(tmp)
            data, _ = ps.parse_apk(path)
            self.assertIn("android.permission.CAMERA", data["permissions"])

    def test_unsigned_apk_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._make_apk(tmp, with_signature=False)
            data, _ = ps.parse_apk(path)
            findings = ps.analyse_manifest(data)
            self.assertIn("PS-019", ids(findings))
            self.assertEqual(by_id(findings, "PS-019")[0]["severity"], "High")

    def test_missing_apk_raises(self):
        with self.assertRaises(FileNotFoundError):
            ps.parse_apk("/nonexistent/app.apk")

    def test_non_zip_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".apk", delete=False) as fh:
            fh.write("this is not a zip")
            name = fh.name
        try:
            with self.assertRaises(ValueError):
                ps.parse_apk(name)
        finally:
            os.unlink(name)


class TestReporting(unittest.TestCase):
    def test_report_shape(self):
        report = ps.build_report("test target", [])
        self.assertEqual(report["tool"], "PhoneSeeker")
        self.assertEqual(report["version"], ps.VERSION)
        self.assertEqual(report["score"], 100)
        self.assertIn("authorized_use_only", report)
        self.assertIn("AUTHORIZED USE ONLY", report["authorized_use_only"])

    def test_text_report_contains_banner_and_findings(self):
        findings = ps.analyse_manifest(
            ps.parse_manifest_xml(fixture("vulnerable-app-manifest.xml")))
        text = ps.render_text(ps.build_report("x", findings))
        self.assertIn("AUTHORIZED USE ONLY", text)
        self.assertIn("PS-001", text)
        self.assertIn("Risk: Critical", text)
        self.assertIn("someone else's phone", text)

    def test_text_report_clean_case(self):
        text = ps.render_text(ps.build_report("x", []))
        self.assertIn("No findings", text)

    def test_json_output_round_trip(self):
        findings = ps.analyse_log_lines(fixture("sample-logcat.txt").splitlines())
        report = ps.build_report("logs", findings)
        with tempfile.TemporaryDirectory() as tmp:
            jp = os.path.join(tmp, "out.json")
            tp = os.path.join(tmp, "out.txt")
            written = ps.write_outputs(report, jp, tp)
            self.assertEqual(len(written), 2)
            with open(jp) as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["total_findings"], len(findings))
            self.assertTrue(os.path.getsize(tp) > 0)


class TestCLI(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(err):
            code = ps.main(argv)
        return code, buf.getvalue(), err.getvalue()

    def test_manifest_cli(self):
        code, out, _ = self._run(["manifest",
                                  os.path.join(FIX, "vulnerable-app-manifest.xml")])
        self.assertEqual(code, 0)
        self.assertIn("PS-001", out)

    def test_manifest_cli_fail_on_high(self):
        code, _, _ = self._run(["manifest",
                                os.path.join(FIX, "vulnerable-app-manifest.xml"),
                                "--fail-on", "High"])
        self.assertEqual(code, 1)

    def test_manifest_cli_clean_no_fail(self):
        code, _, _ = self._run(["manifest",
                                os.path.join(FIX, "clean-app-manifest.xml"),
                                "--fail-on", "High"])
        self.assertEqual(code, 0)

    def test_logs_cli(self):
        code, out, _ = self._run(["logs", os.path.join(FIX, "sample-logcat.txt")])
        self.assertEqual(code, 0)
        self.assertIn("PS-102", out)

    def test_logs_cli_with_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            jp = os.path.join(tmp, "r.json")
            code, out, _ = self._run(["logs", os.path.join(FIX, "sample-logcat.txt"),
                                      "--json", jp])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(jp))
            self.assertIn("Wrote:", out)

    def test_no_command_errors(self):
        code, _, _ = self._run([])
        self.assertEqual(code, 2)

    def test_missing_file_errors(self):
        code, _, err = self._run(["manifest", "/nonexistent/m.xml"])
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_bad_manifest_errors(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as fh:
            fh.write("<manifest><oops>")
            name = fh.name
        try:
            code, _, _ = self._run(["manifest", name])
            self.assertEqual(code, 2)
        finally:
            os.unlink(name)

    def test_live_requires_confirmation(self):
        code, out, _ = self._run(["live"])
        self.assertEqual(code, 2)
        self.assertIn("AUTHORIZED USE ONLY", out)

    def test_doctor_runs(self):
        code, out, _ = self._run(["doctor"])
        self.assertEqual(code, 0)
        self.assertIn("PhoneSeeker doctor", out)
        self.assertIn("File-based analysis", out)


class TestLiveMode(unittest.TestCase):
    def test_live_without_adb_errors(self):
        with mock.patch.object(ps, "adb_available", return_value=False):
            with self.assertRaises(RuntimeError) as ctx:
                ps.live_inspect()
            self.assertIn("adb is not installed", str(ctx.exception))

    def test_live_no_device_errors(self):
        with mock.patch.object(ps, "adb_available", return_value=True), \
             mock.patch.object(ps, "list_devices", return_value=[]):
            with self.assertRaises(RuntimeError) as ctx:
                ps.live_inspect()
            self.assertIn("No Android device", str(ctx.exception))

    def test_live_unauthorized_device_errors(self):
        with mock.patch.object(ps, "adb_available", return_value=True), \
             mock.patch.object(ps, "list_devices",
                               return_value=[("emulator-5554", "unauthorized")]):
            with self.assertRaises(RuntimeError):
                ps.live_inspect()

    def test_live_with_mocked_device(self):
        def fake_adb(args, timeout=30):
            if args == ["devices"]:
                return 0, "List of devices attached\nemulator-5554\tdevice\n", ""
            if args[:2] == ["logcat", "-d"] or args[0] == "logcat":
                return 0, "D App: user alice@example.com signed in\n", ""
            return 0, "", ""
        with mock.patch.object(ps, "adb_available", return_value=True), \
             mock.patch.object(ps, "list_devices",
                               return_value=[("emulator-5554", "device")]), \
             mock.patch.object(ps, "run_adb", side_effect=fake_adb):
            report = ps.live_inspect()
            self.assertEqual(report["mode"], "live-adb")
            self.assertIn("PS-101", ids(report["findings"]))


if __name__ == "__main__":
    unittest.main()

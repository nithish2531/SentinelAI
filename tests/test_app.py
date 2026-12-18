import sys
import types
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

import main


class SentinelAITests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app, base_url="http://127.0.0.1:8010")

    def test_demo_all_endpoints_without_external_services(self):
        with patch.object(main, "DEMO_MODE", True), patch.object(main, "fetch_json", side_effect=AssertionError("Demo called network")):
            self.assertEqual(self.client.get("/").json()["mode"], "demo")
            self.assertIn("SentinelAI", self.client.get("/dashboard").text)
            alerts = self.client.get("/alerts?limit=100&min_level=5").json()
            self.assertEqual(alerts["count"], len(alerts["alerts"]))
            self.assertTrue(all(a["severity"] >= 5 for a in alerts["alerts"]))
            self.assertTrue(self.client.get("/devices").json()["count"] > 0)
            preview = self.client.get("/analysis-preview?min_level=5").json()["security_data"]
            self.assertEqual(sum(preview["severity_classification"].values()), preview["sampled_alerts"])
            report = self.client.post("/analyze?min_level=5").json()
            self.assertEqual(report["mode"], "demo")
            self.assertIn("not a Gemini-generated report", report["analysis"])
            self.assertTrue(report["human_review_required"])
            self.assertEqual(self.client.get("/alerts?limit=101").status_code, 422)
            self.assertEqual(self.client.get("/alerts?min_level=-1").status_code, 422)
            self.assertEqual(self.client.post("/analyze", headers={"Origin": "https://untrusted.example"}).status_code, 403)

    def test_live_api_and_privacy_with_mocked_services(self):
        alert_json = {"hits": {"hits": [{"_source": {
            "timestamp": "2026-01-01T12:00:00Z",
            "agent": {"name": "PRIVATE-HOST"},
            "rule": {"id": "5401", "level": 5, "description": "PRIVATE-RAW-LOG", "mitre": {"id": ["T1548.003"]}},
        }}]}}
        device_json = {"devices": [{"devName": "PRIVATE-DEVICE", "devLastIP": "192.0.2.199", "devPresentLastScan": 1}]}
        def mock_fetch(method, url, service, **kwargs):
            if "wazuh-alerts-" in url:
                self.assertTrue(kwargs.get("verify"))
                self.assertLessEqual(kwargs["json"]["size"], 100)
                return alert_json
            self.assertIn("Bearer ", kwargs["headers"]["Authorization"])
            return device_json
        def generate_content(**kwargs):
            for secret in ["PRIVATE-HOST", "PRIVATE-RAW-LOG", "PRIVATE-DEVICE", "192.0.2.199"]:
                self.assertNotIn(secret, kwargs["contents"])
            self.assertIn("T1548.003", kwargs["contents"])
            return types.SimpleNamespace(text="# Simulated AI response")
        google = types.ModuleType("google")
        genai = types.ModuleType("google.genai")
        genai.Client = lambda **kwargs: types.SimpleNamespace(models=types.SimpleNamespace(generate_content=generate_content))
        genai.types = types.SimpleNamespace(GenerateContentConfig=lambda **kwargs: kwargs)
        google.genai = genai
        with TemporaryDirectory() as d:
            ca = Path(d) / "ca.pem"
            ca.touch()
            with patch.multiple(main, DEMO_MODE=False, WAZUH_USERNAME="mock", WAZUH_PASSWORD="mock", WAZUH_CA=ca, NETALERTX_TOKEN="mock", GEMINI_API_KEY="mock"), patch.object(main, "fetch_json", side_effect=mock_fetch), patch.dict(sys.modules, {"google": google, "google.genai": genai}):
                self.assertEqual(self.client.get("/alerts").json()["alerts"][0]["endpoint"], "PRIVATE-HOST")
                self.assertEqual(self.client.get("/devices").json()["devices"][0]["status"], "Online")
                data = self.client.get("/analysis-preview").json()
                self.assertEqual(data["security_data"]["sampled_alerts"], 1)
                self.assertNotIn("PRIVATE", str(data))
                result = self.client.post("/analyze").json()
                self.assertEqual(result["analysis"], "# Simulated AI response")
                self.assertTrue(result["human_review_required"])

    def test_defender_evidence_local_and_minimized(self):
        source = {
            "timestamp": "2026-01-01T12:00:00Z",
            "agent": {"name": "PRIVATE-HOST"},
            "rule": {"id": "62123", "level": 12, "description": "PRIVATE-RAW-LOG"},
            "data": {"win": {"system": {
                "providerName": "Microsoft-Windows-Windows Defender", "eventID": "1116"
            }, "eventdata": {
                "threatName": "Virus:DOS/EICAR_Test_File",
                "path": r"file:_C:\Users\PRIVATE-USER\eicar-test.txt",
                "processName": r"C:\PRIVATE-DIRECTORY\Notepad.exe",
                "severityName": "Severe", "sourceName": "Real-Time Protection",
            }}}
        }
        with TemporaryDirectory() as d:
            ca = Path(d) / "ca.pem"
            ca.touch()
            with patch.multiple(main, DEMO_MODE=False, WAZUH_USERNAME="mock", WAZUH_PASSWORD="mock", WAZUH_CA=ca, NETALERTX_TOKEN="mock", SHARE_DEFENDER_NAMES=False), patch.object(main, "fetch_json", side_effect=lambda method, url, service, **kw: {"hits": {"hits": [{"_source": source}]}} if "wazuh-alerts-" in url else {"devices": []}):
                local = self.client.get("/alerts?min_level=12").json()["alerts"][0]
                self.assertIn("PRIVATE-USER", local["defender"]["file_path"])
                preview = self.client.get("/analysis-preview?min_level=12").json()
                self.assertNotIn("PRIVATE", str(preview))
                stats = preview["security_data"]
                self.assertEqual(stats["severity_classification"]["High"], 1)
                self.assertIn("Defender", stats["rule_summary"][0]["description"])
                ev = stats["defender_event_evidence"][0]
                self.assertEqual(ev["file_name"], "eicar-test.txt")
                self.assertEqual(ev["process_file_name"], "Notepad.exe")
                self.assertTrue(ev["known_eicar_test_signature"])
                self.assertFalse(ev["remediation_verified"])

    def test_non_test_evidence_defaults_to_minimized(self):
        alert = {"rule_id": "62123", "defender": {
            "event_id": "1116", "threat_name": "PrivateThreat",
            "file_path": r"C:\PrivateFolder\private.doc", "process_name": "private.exe"
        }}
        with patch.object(main, "SHARE_DEFENDER_NAMES", False):
            result = main.ai_defender_evidence(alert, "Endpoint 1")
            self.assertNotIn("threat_name", result)
            self.assertNotIn("file_name", result)
            self.assertFalse(result["known_eicar_test_signature"])
        self.assertEqual(main.defender_details({}), {})

    def test_demo_high_alert(self):
        with patch.object(main, "DEMO_MODE", True):
            alerts = self.client.get("/alerts?min_level=12").json()["alerts"]
            self.assertTrue(any(a.get("defender", {}).get("threat_name") == "Virus:DOS/EICAR_Test_File" for a in alerts))
            report = self.client.post("/analyze?min_level=12").json()
            self.assertIn("Offline demonstration", report["model"])

    def test_severity_boundaries(self):
        self.assertEqual([main.severity_class(n) for n in (0, 6, 7, 11, 12, 14, 15, 16)],
                         ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"])


if __name__ == "__main__":
    unittest.main()

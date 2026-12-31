"""SOC-stack breadth (Phase 5): IOC store, SOAR playbook engine + MTTR, NDR view.

Proves the IOC store seeds and matches, that SOAR auto-fires the matching
playbook off ground-truth detection signals (recording actions and an MTTR), and
that the NDR view summarises flows/anomalies/captures from a real OT run.
"""

import unittest

from cyberrange import ndr, rbac, soar
from cyberrange.db import Database
from cyberrange.service import CyberRangeService


class SoarUnitTest(unittest.TestCase):
    def test_playbook_matches_technique_and_severity(self):
        pb = soar._playbook_for("T0855", "high")
        self.assertEqual(pb["id"], "PB-OT-UNAUTH-WRITE")

    def test_low_severity_below_threshold_does_not_match_high_playbook(self):
        self.assertIsNone(soar._playbook_for("T0855", "low"))

    def test_recon_playbook_medium(self):
        self.assertEqual(soar._playbook_for("T0861", "medium")["id"], "PB-OT-RECON")


class NdrUnitTest(unittest.TestCase):
    def test_analyze_counts_flows_and_captures(self):
        events = [
            {"kind": "ot-protocol", "payload": {"protocol": "modbus/tcp", "function": "write_coil"}},
            {"kind": "ot-protocol", "payload": {"protocol": "modbus/tcp", "function": "read_holding"}},
            {"kind": "ot-capture", "payload": {"format": "pcap", "protocol": "modbus/tcp", "frames": 6}},
            {"kind": "detection-signal", "technique_id": "T0855",
             "payload": {"severity": "high", "signal": "unauthorized Modbus write"}},
        ]
        out = ndr.analyze(events)
        self.assertEqual(out["totals"]["protocols"], 1)
        self.assertEqual(out["totals"]["writes"], 1)
        self.assertEqual(out["totals"]["captures"], 1)
        self.assertEqual(out["totals"]["high_severity"], 1)


class Phase5IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))

    def _run_ot(self, scenario, module):
        rng = self.svc.create_range("inst", "instructor", scenario)
        for a in ("preflight", "provision", "seed", "ready"):
            rng = self.svc.lifecycle_action("inst", "instructor", rng["id"], a)
        ex = self.svc.start_exercise("inst", "instructor", rng["id"])
        self.svc.execute_module("red", "red", ex["id"], module)
        return ex["id"]

    def test_ioc_store_seeds_and_matches(self):
        iocs = self.svc.ioc_list()
        self.assertTrue(any(i["value"] == "10.40.3.66" for i in iocs))
        self.assertTrue(self.svc.iocs.match("writes from 10.40.3.66 observed"))

    def test_ioc_add_requires_permission(self):
        with self.assertRaises(rbac.AuthorizationError):
            self.svc.ioc_add("red", "red", ioc_type="ip", value="1.2.3.4")
        out = self.svc.ioc_add("blue", "blue", ioc_type="ip", value="1.2.3.4")
        self.assertIn("id", out)

    def test_soar_auto_fires_and_scores_mttr(self):
        exid = self._run_ot("CR-ICS-S-IIOT-OPEN-BROKER", "CR-ICS-MQTT-OUTAGE")
        s = self.svc.soar_runs(exid)
        self.assertGreaterEqual(s["summary"]["runs"], 1)
        self.assertIsNotNone(s["summary"]["mttr_avg_s"])
        self.assertIn("PB-OT-UNAUTH-WRITE", s["summary"]["playbooks_fired"])
        actions = {a["type"] for run in s["runs"] for a in run["actions"]}
        self.assertIn("isolate_host", actions)

    def test_soar_action_on_timeline(self):
        exid = self._run_ot("CR-ICS-S-WATER-UNAUTH", "CR-ICS-IPC-001")
        kinds = {e["kind"] for e in self.svc.timeline(exid)}
        self.assertIn("soar-action", kinds)

    def test_soar_idempotent_no_duplicate_runs(self):
        exid = self._run_ot("CR-ICS-S-IIOT-OPEN-BROKER", "CR-ICS-MQTT-CMD")
        before = self.svc.soar_runs(exid)["summary"]["runs"]
        # a manual run of the same playbook must not double-respond to a trigger
        self.svc.run_soar_playbook("blue", "blue", exid, "PB-OT-UNAUTH-WRITE")
        after = self.svc.soar_runs(exid)["summary"]["runs"]
        self.assertEqual(before, after)

    def test_ndr_summary_from_run(self):
        exid = self._run_ot("CR-ICS-S-SPACE-TC-INJECT", "CR-ICS-CCSDS-OUTAGE")
        out = self.svc.ndr_summary(exid)
        self.assertGreaterEqual(out["totals"]["captures"], 1)
        self.assertGreaterEqual(out["totals"]["anomalies"], 1)
        self.assertTrue(any(f["protocol"] == "ccsds" for f in out["flows"]))

    def test_ioc_hunt_finds_indicator_in_timeline(self):
        # The MQTT command topic is a seeded IOC that appears verbatim in the
        # captured protocol events, so the hunt resolves it against the timeline.
        exid = self._run_ot("CR-ICS-S-IIOT-OPEN-BROKER", "CR-ICS-MQTT-OUTAGE")
        hits = self.svc.ioc_hunt(exid)
        self.assertTrue(any(h["ioc"]["value"] == "plant/pump/cmd" for h in hits))


if __name__ == "__main__":
    unittest.main()

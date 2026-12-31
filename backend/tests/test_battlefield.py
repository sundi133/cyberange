"""Battlefield / digital-twin operational picture (Phase 2).

Proves the aggregator builds a zone-laid-out topology graph and overlays real
run data: attack propagation onto the field devices, system impact from the OT
process, and defensive containment from SOAR.
"""

import unittest

from cyberrange import battlefield
from cyberrange.db import Database
from cyberrange.service import CyberRangeService


class BattlefieldUnitTest(unittest.TestCase):
    TOPO = {
        "id": "T", "name": "demo",
        "vms": [
            {"name": "attacker", "zone": "red", "os": "linux"},
            {"name": "jump", "zone": "purdue-l3.5", "os": "linux"},
            {"name": "hmi", "zone": "purdue-l2", "os": "windows"},
            {"name": "plc", "zone": "purdue-l1", "os": "linux"},
            {"name": "sec", "zone": "security", "os": "linux"},
        ],
    }

    def test_zones_ordered_and_nodes_built(self):
        bf = battlefield.analyze(self.TOPO, [], [])
        self.assertEqual(bf["nodes"][0]["id"], "attacker")
        zones = [z["zone"] for z in bf["zones"]]
        self.assertEqual(zones, sorted(zones, key=battlefield._zone_rank))

    def test_write_compromises_field_and_links_mark_attack(self):
        events = [{"kind": "ttp-exec", "technique_id": "T0855", "payload": {}},
                  {"kind": "detection-signal", "technique_id": "T0855",
                   "payload": {"severity": "high"}}]
        bf = battlefield.analyze(self.TOPO, events, [])
        plc = next(n for n in bf["nodes"] if n["id"] == "plc")
        self.assertEqual(plc["status"], "compromised")
        self.assertIn("T0855", plc["techniques"])
        self.assertTrue(any(l["state"] == "attack" for l in bf["links"]))

    def test_process_offline_sets_node_offline(self):
        bf = battlefield.analyze(self.TOPO, [], [],
                                 process={"loss_of_availability": True})
        plc = next(n for n in bf["nodes"] if n["id"] == "plc")
        self.assertEqual(plc["status"], "offline")
        self.assertTrue(bf["summary"]["impact"])

    def test_soar_contains_attacker(self):
        bf = battlefield.analyze(self.TOPO, [], [], soar_runs=[{"id": 1}])
        atk = next(n for n in bf["nodes"] if n["id"] == "attacker")
        self.assertEqual(atk["status"], "contained")
        self.assertTrue(all(l["state"] == "contained" for l in bf["links"]
                            if l["state"] != "watch"))


class BattlefieldIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))

    def test_battlefield_from_live_ot_run(self):
        rng = self.svc.create_range("inst", "instructor", "CR-ICS-S-WATER-UNAUTH")
        for a in ("preflight", "provision", "seed", "ready"):
            rng = self.svc.lifecycle_action("inst", "instructor", rng["id"], a)
        ex = self.svc.start_exercise("inst", "instructor", rng["id"])
        self.svc.execute_module("red", "red", ex["id"], "CR-ICS-IPC-001")
        bf = self.svc.battlefield(ex["id"])
        self.assertIn("Water", bf["topology_name"])
        statuses = {n["id"]: n["status"] for n in bf["nodes"]}
        self.assertTrue(any(s in ("compromised", "degraded", "offline")
                            for s in statuses.values()))
        self.assertIn("T0855", bf["summary"]["techniques"])


if __name__ == "__main__":
    unittest.main()

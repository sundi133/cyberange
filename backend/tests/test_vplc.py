"""Virtual-PLC tier (Phase 2) - a persistent soft PLC with live process physics.

These prove the hands-on behaviour: the PLC runs continuous physics on its own,
an attacker's write persists and the physics carry the process off-normal over
time, a range reset rolls it back, and the Modbus adapter + service drive the
live PLC instead of an ephemeral one.
"""

import time
import unittest

from cyberrange import execution
from cyberrange.db import Database
from cyberrange.otsim import modbus, vplc
from cyberrange.service import CyberRangeService


def _wait(fn, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return True
        time.sleep(0.02)
    return False


class VirtualPlcTest(unittest.TestCase):
    def setUp(self):
        self.plc = vplc.VirtualPlc("water", tick_s=0.02)
        self.plc.start()
        self.addCleanup(self.plc.stop)

    def test_snapshot_shape(self):
        s = self.plc.snapshot()
        self.assertEqual(s["sector"], "water")
        self.assertEqual(s["protocol"], "modbus/tcp")
        self.assertIn("tank_level_pct", s)
        self.assertIn(":", s["endpoint"])

    def test_attack_persists_and_physics_cause_overflow(self):
        self.assertFalse(self.plc.snapshot()["high_level_alarm"])
        host, port = self.plc.endpoint()
        # Attacker forces pump on, valve shut, max speed - then disconnects.
        with modbus.ModbusClient(host, port) as c:
            c.write_coil(0, True)
            c.write_coil(1, False)
            c.write_register(2, 100)
        # The PLC's own physics thread must now carry the tank to overflow.
        self.assertTrue(_wait(lambda: self.plc.snapshot()["high_level_alarm"]),
                        "physics should drive the tank to the high-level alarm")
        self.assertEqual(self.plc.snapshot()["tank_level_pct"], 100)

    def test_reset_rolls_back(self):
        host, port = self.plc.endpoint()
        with modbus.ModbusClient(host, port) as c:
            c.write_coil(0, True)
            c.write_coil(1, False)
        _wait(lambda: self.plc.snapshot()["tank_level_pct"] > 80)
        self.plc.reset()
        self.assertLess(self.plc.snapshot()["tank_level_pct"], 70)
        self.assertFalse(self.plc.snapshot()["high_level_alarm"])


class VirtualPlcManagerTest(unittest.TestCase):
    def test_disabled_provisions_nothing(self):
        m = vplc.VirtualPlcManager(enabled=False)
        self.assertIsNone(m.provision("r1", "water"))
        self.assertIsNone(m.endpoint("r1"))

    def test_unsupported_sector(self):
        m = vplc.VirtualPlcManager(enabled=True, tick_s=0.02)
        self.addCleanup(m.teardown_all)
        self.assertIsNone(m.provision("r1", "power"))

    def test_provision_endpoint_reset_teardown(self):
        m = vplc.VirtualPlcManager(enabled=True, tick_s=0.02)
        self.addCleanup(m.teardown_all)
        ep = m.provision("r1", "water")
        self.assertIsNotNone(ep)
        self.assertEqual(m.endpoint("r1"), ep)
        self.assertTrue(m.snapshot("r1")["sector"] == "water")
        m.reset("r1")
        m.teardown("r1")
        self.assertIsNone(m.endpoint("r1"))


class ModbusPersistentAdapterTest(unittest.TestCase):
    def test_adapter_drives_persistent_plc(self):
        plc = vplc.VirtualPlc("water", tick_s=0.02)
        host, port = plc.start()
        self.addCleanup(plc.stop)
        module = {"id": "CR-ICS-IPC-001", "technique_ids": ["T0855"], "safety_class": "S1",
                  "execution": {"adapter": "modbus-sim", "source": "attacker",
                                "ops": [{"fn": "write_coil", "address": 0, "value": 1},
                                        {"fn": "write_coil", "address": 1, "value": 0},
                                        {"fn": "write_register", "address": 2, "value": 100}]}}
        res = execution.ModbusSimAdapter(endpoint=(host, port)).run(module, {}, 60)
        self.assertTrue(res.summary["persistent"])
        # The write lands on the live PLC; its physics then cause overflow.
        self.assertTrue(_wait(lambda: plc.snapshot()["high_level_alarm"]))
        det = next(r for r in res.records if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")


class VplcServiceTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))
        # Enable the tier for this test regardless of the env default.
        self.svc._vplc = vplc.VirtualPlcManager(enabled=True, tick_s=0.02)
        self.addCleanup(self.svc._vplc.teardown_all)

    def _ready_exercise(self, scenario):
        rng = self.svc.create_range("inst", "instructor", scenario)
        for a in ("preflight", "provision", "seed", "ready"):
            self.svc.lifecycle_action("inst", "instructor", rng["id"], a)
        ex = self.svc.start_exercise("inst", "instructor", rng["id"])
        return rng["id"], ex["id"]

    def test_water_range_gets_live_plc_and_module_drives_it(self):
        rid, exid = self._ready_exercise("CR-ICS-S-WATER-UNAUTH")
        self.assertTrue(self.svc.range_process_state(rid)["live"])
        out = self.svc.execute_module("red", "red", exid, "CR-ICS-IPC-001")
        self.assertTrue(out["summary"]["persistent"])
        self.assertTrue(_wait(lambda: self.svc.range_process_state(rid)["high_level_alarm"]))

    def test_reset_rolls_the_process_back(self):
        rid, exid = self._ready_exercise("CR-ICS-S-WATER-UNAUTH")
        self.svc.execute_module("red", "red", exid, "CR-ICS-IPC-001")
        _wait(lambda: self.svc.range_process_state(rid)["tank_level_pct"] > 80)
        self.svc.lifecycle_action("inst", "instructor", rid, "reset")
        time.sleep(0.1)
        self.assertLess(self.svc.range_process_state(rid)["tank_level_pct"], 70)

    def test_non_ot_range_has_no_live_process(self):
        rng = self.svc.create_range("inst", "instructor", "CR-PHISH-001")
        self.assertFalse(self.svc.range_process_state(rng["id"])["live"])


if __name__ == "__main__":
    unittest.main()

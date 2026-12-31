"""OT/SCADA (ATT&CK for ICS) content-pack integrity.

ICS is a separate ATT&CK matrix (12 tactics, T0xxx techniques) shipped as a
`*.ics.json` pack merged into the catalog. These tests pin that the pack is
well-formed and fully wired: signed and safe modules, real ICS technique IDs,
every scenario reference resolving, full framework crosswalk coverage, and the
catalog reaching the quoted "50+ scenarios across IT, OT and SCADA".
"""

import unittest

from cyberrange import catalog


def _ics_modules():
    return [m for m in catalog.modules() if m["id"].startswith("CR-ICS-")]


def _ics_scenarios():
    return [s for s in catalog.scenarios() if s.get("matrix") == "ics"]


class IcsTacticsTest(unittest.TestCase):
    def test_twelve_ics_tactics_present(self):
        ics = [t for t in catalog.tactics() if t.get("matrix") == "ics"]
        names = {t["tactic"] for t in ics}
        self.assertEqual(len(ics), 12)
        for expected in ("Impair Process Control", "Inhibit Response Function",
                         "Impact", "Initial Access", "Lateral Movement"):
            self.assertIn(expected, names)

    def test_enterprise_tactics_still_present(self):
        # Merging the ICS pack must not drop the enterprise matrix.
        names = {t["tactic"] for t in catalog.tactics()}
        self.assertIn("Reconnaissance", names)


class IcsModulesTest(unittest.TestCase):
    def setUp(self):
        self.mods = _ics_modules()

    def test_pack_is_substantial(self):
        self.assertGreaterEqual(len(self.mods), 25)

    def test_all_signed_and_safe(self):
        for m in self.mods:
            self.assertTrue(m.get("signed"), f"{m['id']} not signed")
            self.assertIn(m["safety_class"], {"S0", "S1", "S2"}, m["id"])
            # The pack is simulation-only: nothing destructive ships as S2+ here.
            self.assertEqual(m["safety_class"], "S1", m["id"])

    def test_technique_ids_are_ics_matrix(self):
        for m in self.mods:
            self.assertTrue(m["technique_ids"], f"{m['id']} has no techniques")
            for t in m["technique_ids"]:
                self.assertRegex(t, r"^T0\d{3}$", f"{m['id']} -> {t} is not an ICS technique")

    def test_platform_is_ics(self):
        self.assertTrue(all(m.get("platform") == "ics" for m in self.mods))

    def test_executable(self):
        # Every module is runnable via a narrated docker simulation or (Phase 1)
        # a live protocol exchange (Modbus/TCP or DNP3/TCP) with declared ops.
        live_protocols = {"modbus-sim": "modbus/tcp", "dnp3-sim": "dnp3/tcp",
                          "iec104-sim": "iec104/tcp", "goose-sim": "iec61850-goose",
                          "mms-sim": "iec61850-mms", "s7-sim": "s7comm",
                          "mqtt-sim": "mqtt", "opcua-sim": "opcua",
                          "ccsds-sim": "ccsds", "mavlink-sim": "mavlink"}
        for m in self.mods:
            ex = m.get("execution", {})
            adapter = ex.get("adapter")
            self.assertIn(adapter, ("docker",) + tuple(live_protocols), m["id"])
            if adapter == "docker":
                self.assertIn("ICS-SIM", " ".join(ex.get("cmd", [])), m["id"])
            else:
                self.assertTrue(ex.get("ops"), f"{m['id']} {adapter} with no ops")
                self.assertEqual(m.get("live_protocol"), live_protocols[adapter], m["id"])

    def test_live_protocol_modules_present(self):
        # Phase 1 upgraded the protocol-expressible techniques to real frames.
        by = lambda a: [m for m in self.mods if m.get("execution", {}).get("adapter") == a]
        modbus, dnp3, iec104 = by("modbus-sim"), by("dnp3-sim"), by("iec104-sim")
        goose, mms, s7 = by("goose-sim"), by("mms-sim"), by("s7-sim")
        mqtt, opcua = by("mqtt-sim"), by("opcua-sim")
        ccsds, mavlink = by("ccsds-sim"), by("mavlink-sim")
        self.assertGreaterEqual(len(modbus), 6)
        self.assertGreaterEqual(len(dnp3), 4)     # substation DNP3
        self.assertGreaterEqual(len(iec104), 3)   # substation IEC-104
        self.assertGreaterEqual(len(goose), 3)    # substation IEC-61850 GOOSE
        self.assertGreaterEqual(len(mms), 3)      # substation IEC-61850 MMS
        self.assertGreaterEqual(len(s7), 3)       # manufacturing S7comm
        self.assertGreaterEqual(len(mqtt), 3)     # IIoT MQTT (Phase 3)
        self.assertGreaterEqual(len(opcua), 3)    # IIoT OPC-UA (Phase 3)
        self.assertGreaterEqual(len(ccsds), 3)    # space CCSDS (Phase 3)
        self.assertGreaterEqual(len(mavlink), 3)  # UAV MAVLink (Phase 3)
        tids = {t for m in (modbus + dnp3 + iec104 + goose + mms + s7
                            + mqtt + opcua + ccsds + mavlink) for t in m["technique_ids"]}
        self.assertIn("T0855", tids)   # unauthorized command message, live

    def test_crashoverride_scenario_uses_live_dnp3(self):
        cr = catalog.get_scenario("CR-ICS-S-POWER-CRASHOVERRIDE")
        self.assertIsNotNone(cr)
        live = [mid for mid in cr["module_ids"]
                if (catalog.get_module(mid) or {}).get("live_protocol") == "dnp3/tcp"]
        self.assertGreaterEqual(len(live), 3)

    def test_searchable_by_ics_platform(self):
        found = catalog.search_modules(platform="ics")
        self.assertEqual({m["id"] for m in found}, {m["id"] for m in self.mods})


class IcsTopologiesTest(unittest.TestCase):
    def test_purdue_topologies_present(self):
        ids = {t["id"] for t in catalog.topologies()}
        for tid in ("TOPO-ICS-WATER", "TOPO-ICS-POWER", "TOPO-ICS-MFG"):
            self.assertIn(tid, ids)

    def test_topologies_model_purdue_zones(self):
        water = catalog.get_topology("TOPO-ICS-WATER")
        zones = {vm["zone"] for vm in water["vms"]}
        # Purdue levels 0-3.5 should appear somewhere in the model.
        self.assertTrue(any(z.startswith("purdue-l") for z in zones))
        self.assertEqual(water.get("egress"), "default-deny")


class IcsScenariosTest(unittest.TestCase):
    def setUp(self):
        self.scn = _ics_scenarios()
        self.module_ids = {m["id"] for m in catalog.modules()}
        self.topo_ids = {t["id"] for t in catalog.topologies()}

    def test_pack_has_many_scenarios(self):
        self.assertGreaterEqual(len(self.scn), 14)

    def test_every_reference_resolves(self):
        for s in self.scn:
            self.assertIn(s["topology_id"], self.topo_ids, f"{s['id']} bad topology")
            self.assertTrue(s["module_ids"], f"{s['id']} has no modules")
            for mid in s["module_ids"]:
                self.assertIn(mid, self.module_ids, f"{s['id']} -> {mid} missing")

    def test_scenarios_carry_learning_content(self):
        for s in self.scn:
            learn = s.get("learning", {})
            self.assertTrue(learn.get("overview"), f"{s['id']} no overview")
            self.assertGreaterEqual(len(learn.get("steps", [])), 1, s["id"])
            self.assertGreaterEqual(len(learn.get("quiz", [])), 1, s["id"])

    def test_scenario_techniques_are_ics(self):
        for s in self.scn:
            self.assertTrue(s["technique_ids"], f"{s['id']} no techniques")
            for t in s["technique_ids"]:
                self.assertRegex(t, r"^T0\d{3}$", f"{s['id']} -> {t}")

    def test_sectors_cover_ot_verticals(self):
        sectors = {s.get("sector") for s in self.scn}
        for sector in ("water", "power", "manufacturing"):
            self.assertIn(sector, sectors)


class IcsFrameworkCoverageTest(unittest.TestCase):
    def test_all_ics_techniques_mapped(self):
        techs = sorted({t for m in _ics_modules() for t in m["technique_ids"]})
        cov = catalog.framework_coverage(techs)
        self.assertEqual(cov["unmapped_techniques"], [],
                         "every ICS technique must crosswalk to a framework")
        self.assertIn("Industrial Control Systems Security", cov["cae"])

    def test_enterprise_crosswalk_intact(self):
        # The overlay must add, not replace, the enterprise crosswalk.
        self.assertIn("T1566", catalog.frameworks().get("techniques", {}))


class CatalogTotalsTest(unittest.TestCase):
    def test_fifty_plus_scenarios_across_it_ot_scada(self):
        # The BOM promises "50+ prepackaged IT, OT and SCADA scenarios".
        self.assertGreaterEqual(len(catalog.scenarios()), 50)


if __name__ == "__main__":
    unittest.main()

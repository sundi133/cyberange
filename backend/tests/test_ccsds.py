"""CCSDS Space Packet - real primary-header encode/decode, telecommand uplink,
telemetry downlink, the bus process model, and the execution adapter.

These tests prove the CCSDS Space Packet framing is genuine (6-byte primary
header, TC/TM type, 11-bit APID, 14-bit sequence count, data-length = N-1) and
that an injected telecommand moves spacecraft-bus state to a loss of mission.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import ccsds


class CcsdsHeaderTest(unittest.TestCase):
    def test_primary_header_roundtrip(self):
        hdr = ccsds.build_primary_header(packet_type=ccsds.TYPE_TC, apid=0x064,
                                         seq_count=5, data_len=4)
        info = ccsds.parse_primary_header(hdr)
        self.assertEqual(info["type"], ccsds.TYPE_TC)
        self.assertEqual(info["apid"], 0x064)
        self.assertEqual(info["seq_count"], 5)
        self.assertEqual(info["data_len"], 4)

    def test_data_length_stored_minus_one(self):
        pkt = ccsds.telecommand(0x064, ccsds.TC_NOOP, b"\x01\x02")
        # 6-byte header; data field = opcode + 2 params = 3 bytes; length field = 2
        self.assertEqual(struct.unpack(">H", pkt[4:6])[0], 3 - 1)


class SpacecraftBusTest(unittest.TestCase):
    def setUp(self):
        self.bus = ccsds.SpacecraftBus()
        self.srv = ccsds.SpacecraftServer(self.bus)
        self.host, self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def test_exit_safe_and_payload_off(self):
        with ccsds.GroundStation(self.host, self.port) as g:
            self.assertTrue(g.command(ccsds.APID_ADCS, ccsds.TC_EXIT_SAFE)[0]["accepted"])
            g.command(ccsds.APID_POWER, ccsds.TC_PAYLOAD_OFF)
        snap = self.bus.snapshot()
        self.assertFalse(snap["safe_mode"])
        self.assertTrue(snap["loss_of_mission"])

    def test_hardened_rejects_telecommand(self):
        srv = ccsds.SpacecraftServer(ccsds.SpacecraftBus(), require_auth=True)
        host, port = srv.start()
        self.addCleanup(srv.stop)
        with ccsds.GroundStation(host, port) as g:
            r, _, _ = g.command(ccsds.APID_ADCS, ccsds.TC_EXIT_SAFE)
        self.assertFalse(r["accepted"])


class CcsdsSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {"id": "CR-ICS-CCSDS-TEST", "technique_ids": list(techs), "safety_class": "S1",
                "execution": {"adapter": "ccsds-sim", "source": source,
                              "ops": ops or [{"fn": "command", "apid": 100, "opcode": 0x02},
                                             {"fn": "command", "apid": 101, "opcode": 0x20}]}}

    def test_select_adapter_routes(self):
        self.assertIsInstance(execution.select_adapter(self._module(), docker_ok=False),
                              execution.CcsdsSimAdapter)

    def test_run_loss_of_mission_with_capture(self):
        res = execution.CcsdsSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "loss of mission (payload powered off)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        self.assertEqual(base64.b64decode(cap["payload"]["pcap_b64"])[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "ccsds")

    def test_dangerous_tc_flagged_high(self):
        det = next(r for r in execution.CcsdsSimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")

    def test_poll_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0861",),
                           ops=[{"fn": "command", "apid": 100, "opcode": 0x00}])
        det = next(r for r in execution.CcsdsSimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

"""DNP3 (IEEE 1815) substation simulation - real framing/CRC, the SELECT/OPERATE
breaker primitive, the outage consequence, and the execution adapter.

The CRASHOVERRIDE primitive is a CROB OPERATE that trips a breaker; these tests
prove it is genuine DNP3 on the wire (correct CRC, correct function codes) and
that it de-energizes the line.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import dnp3


class Dnp3CrcTest(unittest.TestCase):
    def test_catalogued_check_value(self):
        # CRC-16/DNP check value for "123456789" is 0xEA82 (the same algorithm
        # Wireshark validates DNP3 frames against).
        self.assertEqual(dnp3.crc16(b"123456789"), 0xEA82)

    def test_frame_header_crc_roundtrips(self):
        frame = dnp3.assemble(dnp3.LINK_MASTER, 10, 1, b"\xc0\xc1\x01")
        self.assertEqual(frame[:2], b"\x05\x64")              # DNP3 start octets
        # Header CRC must verify.
        self.assertEqual(dnp3.crc16(frame[:8]), struct.unpack("<H", frame[8:10])[0])


class Dnp3ServerClientTest(unittest.TestCase):
    def setUp(self):
        self.model = dnp3.SubstationModel(breakers=2)
        self.out = dnp3.Dnp3Outstation(self.model)
        self.host, self.port = self.out.start()
        self.addCleanup(self.out.stop)

    def test_read_class0_real_frame(self):
        with dnp3.Dnp3Master(self.host, self.port) as m:
            res, req, resp = m.read_class0()
        self.assertEqual(req[:2], b"\x05\x64")      # real DNP3 ADU
        self.assertEqual(res["func"], dnp3.FC_RESPONSE)
        self.assertEqual(res["iin"], 0x0000)

    def test_select_does_not_operate(self):
        with dnp3.Dnp3Master(self.host, self.port) as m:
            m.select(0, dnp3.CROB_TRIP)
        self.assertTrue(self.model.breakers[0])      # SELECT alone must not trip

    def test_operate_trips_breaker_and_causes_outage(self):
        self.assertTrue(self.model.snapshot()["fully_energized"])
        with dnp3.Dnp3Master(self.host, self.port) as m:
            m.select(0, dnp3.CROB_TRIP)
            m.operate(0, dnp3.CROB_TRIP)
            m.direct_operate(1, dnp3.CROB_TRIP)
        snap = self.model.snapshot()
        self.assertFalse(snap["breaker_1_closed"])
        self.assertFalse(snap["breaker_2_closed"])
        self.assertEqual(snap["bus_voltage_kv"], 0)
        self.assertTrue(snap["loss_of_availability"])

    def test_cold_restart_and_disable_unsol(self):
        with dnp3.Dnp3Master(self.host, self.port) as m:
            m.disable_unsolicited()
            m.cold_restart()
        snap = self.model.snapshot()
        self.assertFalse(snap["reporting_enabled"])
        self.assertTrue(snap["outstation_restarting"])


class Dnp3SimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-DNP-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "dnp3-sim", "process_model": "substation",
                          "breakers": 2, "source": source,
                          "ops": ops or [
                              {"fn": "read_class0"},
                              {"fn": "select", "index": 0, "control": "trip"},
                              {"fn": "operate", "index": 0, "control": "trip"},
                              {"fn": "direct_operate", "index": 1, "control": "trip"},
                          ]},
        }

    def test_select_adapter_routes(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.Dnp3SimAdapter)

    def test_run_causes_outage_with_capture(self):
        res = execution.Dnp3SimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "line de-energized (outage)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "dnp3/tcp")

    def test_pcap_uses_dnp3_port(self):
        res = execution.Dnp3SimAdapter().run(self._module(), {}, 60)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        # First record is a client->server request; its TCP dest port is 20000.
        off = 24 + 16
        frame = raw[off:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 20000)

    def test_unauthorized_control_flagged_high(self):
        det = next(r for r in execution.Dnp3SimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_master_not_flagged_high(self):
        res = execution.Dnp3SimAdapter().run(self._module(source="master"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_read_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0801",),
                           ops=[{"fn": "read_class0"}])
        det = next(r for r in execution.Dnp3SimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

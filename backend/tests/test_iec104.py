"""IEC 60870-5-104 substation simulation - real APCI framing, the STARTDT
handshake, interrogation, the breaker command primitive and its outage, plus the
execution adapter.

These prove the IEC-104 attack is genuine protocol on the wire (0x68 APCI, real
I/S/U formats, real ASDU type IDs and causes) and that a control-direction
command de-energizes the line.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import iec104


class Iec104FramingTest(unittest.TestCase):
    def test_u_frame(self):
        f = iec104.u_apdu(iec104.U_STARTDT_ACT)
        self.assertEqual(f[0], 0x68)
        self.assertEqual(f[1], 4)
        self.assertEqual(iec104.apdu_format(f[2:]), "U")

    def test_i_frame_roundtrip(self):
        a = iec104.asdu(iec104.C_IC_NA_1, iec104.COT_ACT, 1, iec104.interrogation_object())
        f = iec104.i_apdu(5, 3, a)
        self.assertEqual(f[0], 0x68)
        ns, nr, asdu_bytes = iec104.parse_i(f[2:])
        self.assertEqual((ns, nr), (5, 3))
        parsed = iec104.parse_asdu(asdu_bytes)
        self.assertEqual(parsed["type"], iec104.C_IC_NA_1)
        self.assertEqual(parsed["cot"], iec104.COT_ACT)

    def test_s_frame_is_supervisory(self):
        self.assertEqual(iec104.apdu_format(iec104.s_apdu(7)[2:]), "S")


class Iec104ExchangeTest(unittest.TestCase):
    def setUp(self):
        self.model = iec104.SubstationModel(breakers=2)
        self.out = iec104.Iec104Outstation(self.model)
        self.host, self.port = self.out.start()
        self.addCleanup(self.out.stop)

    def test_startdt_handshake(self):
        with iec104.Iec104Master(self.host, self.port):
            pass  # connect() raises if no STARTDT confirmation

    def test_interrogation_sequence(self):
        with iec104.Iec104Master(self.host, self.port) as m:
            res = m.interrogate()
        cots = [a["cot"] for a in res["responses"]]
        self.assertIn(iec104.COT_ACTCON, cots)   # 7
        self.assertIn(iec104.COT_INROGEN, cots)  # 20 (interrogated data)
        self.assertIn(iec104.COT_ACTTERM, cots)  # 10

    def test_double_command_opens_breaker_and_causes_outage(self):
        self.assertTrue(self.model.snapshot()["fully_energized"])
        with iec104.Iec104Master(self.host, self.port) as m:
            m.double_command(1, open_=True)
            m.double_command(2, open_=True)
        snap = self.model.snapshot()
        self.assertFalse(snap["breaker_1_closed"])
        self.assertFalse(snap["breaker_2_closed"])
        self.assertEqual(snap["bus_voltage_kv"], 0)
        self.assertTrue(snap["loss_of_availability"])

    def test_close_command_re_energizes(self):
        with iec104.Iec104Master(self.host, self.port) as m:
            m.double_command(1, open_=True)
            self.assertFalse(self.model.snapshot()["breaker_1_closed"])
            m.double_command(1, open_=False)
        self.assertTrue(self.model.snapshot()["breaker_1_closed"])


class Iec104SimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-I104-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "iec104-sim", "breakers": 2, "ca": 1, "source": source,
                          "ops": ops or [
                              {"fn": "interrogate"},
                              {"fn": "double_command", "ioa": 1, "control": "open"},
                              {"fn": "double_command", "ioa": 2, "control": "open"},
                          ]},
        }

    def test_select_adapter_routes(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.Iec104SimAdapter)

    def test_run_causes_outage_with_capture(self):
        res = execution.Iec104SimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "line de-energized (outage)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "iec104/tcp")

    def test_pcap_uses_iec104_port(self):
        res = execution.Iec104SimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        off = 24 + 16  # pcap global header + first record header
        frame = raw[off:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 2404)

    def test_unauthorized_command_flagged_high(self):
        det = next(r for r in execution.Iec104SimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_station_not_flagged_high(self):
        res = execution.Iec104SimAdapter().run(self._module(source="control-center"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_interrogate_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0801",), ops=[{"fn": "interrogate"}])
        det = next(r for r in execution.Iec104SimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

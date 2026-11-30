"""S7comm (Siemens) over TPKT/COTP - real transport + S7 framing, Read/Write Var,
the PLC Stop primitive and its process halt, and the execution adapter.

S7comm is the protocol Stuxnet targeted; these tests prove the transport is
genuine (TPKT/COTP on port 102, real S7 header + functions) and that a Write Var
forces an output and a PLC Stop halts the process.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import s7


class S7FramingTest(unittest.TestCase):
    def test_tpkt(self):
        f = s7.tpkt(b"abc")
        self.assertEqual(f[0], 0x03)
        self.assertEqual(struct.unpack(">H", f[2:4])[0], len(f))

    def test_s7_job_roundtrip(self):
        job = s7.s7_job(7, s7.read_param(s7.AREA_PA, 0, 0, 1))
        info = s7.parse_s7(job)
        self.assertEqual(info["rosctr"], s7.ROSCTR_JOB)
        self.assertEqual(info["function"], s7.FN_READ)
        self.assertEqual(info["pdu_ref"], 7)

    def test_s7any_addressing(self):
        p = s7.write_param(s7.AREA_DB, 1, 0, 2)
        area, db, addr, size = s7._parse_s7any(p[2:])
        self.assertEqual((area, db, addr, size), (s7.AREA_DB, 1, 0, 2))


class S7ExchangeTest(unittest.TestCase):
    def setUp(self):
        self.cell = s7.ManufacturingCell(outputs=4)
        self.srv = s7.S7Server(self.cell)
        self.host, self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def test_connect_does_cotp_and_setup(self):
        with s7.S7Client(self.host, self.port) as c:
            self.assertEqual(c.frames[0][1][:2], b"\x03\x00")   # TPKT
            self.assertEqual(c.frames[0][1][5], 0xE0)           # COTP CR

    def test_read_var(self):
        with s7.S7Client(self.host, self.port) as c:
            r = c.read_var(area=s7.AREA_PA, start=0, size=1)
        self.assertEqual(r["response"]["rosctr"], s7.ROSCTR_ACK_DATA)

    def test_write_output_forces_actuator(self):
        with s7.S7Client(self.host, self.port) as c:
            c.write_output(0, 0xFF)
        self.assertTrue(self.cell.snapshot()["outputs_forced"])

    def test_write_setpoint(self):
        with s7.S7Client(self.host, self.port) as c:
            c.write_setpoint(99)
        self.assertEqual(self.cell.snapshot()["setpoint"], 99)

    def test_plc_stop_halts_process(self):
        self.assertTrue(self.cell.snapshot()["cpu_running"])
        with s7.S7Client(self.host, self.port) as c:
            c.plc_stop()
        snap = self.cell.snapshot()
        self.assertFalse(snap["cpu_running"])
        self.assertTrue(snap["process_halted"])
        self.assertTrue(snap["loss_of_availability"])


class S7SimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-S7-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "s7-sim", "outputs": 4, "source": source,
                          "ops": ops or [{"fn": "read"},
                                         {"fn": "write_output", "value": 255},
                                         {"fn": "plc_stop"}]},
        }

    def test_select_adapter_routes(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.S7SimAdapter)

    def test_run_halts_process_with_capture(self):
        res = execution.S7SimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "process halted (PLC stopped)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "s7comm")

    def test_pcap_uses_port_102(self):
        res = execution.S7SimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        frame = raw[24 + 16:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 102)

    def test_control_flagged_high(self):
        det = next(r for r in execution.S7SimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_engineering_not_flagged_high(self):
        res = execution.S7SimAdapter().run(self._module(source="engineering"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_read_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0801",), ops=[{"fn": "read"}])
        res = execution.S7SimAdapter().run(mod, {}, 60)
        self.assertEqual(res.summary["process_outcome"], "running")
        det = next(r for r in res.records if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

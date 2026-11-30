"""IEC 61850 MMS (ISO 9506) over TPKT/COTP - real transport framing, the
association, the Read/Write service PDUs, the breaker-operate primitive and its
outage, and the execution adapter.

MMS is the client/server control stack CRASHOVERRIDE used to command breakers;
these tests prove the transport is genuine (TPKT/COTP on port 102) and that an
MMS Write to a control object's Oper attribute opens a breaker.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import mms


class MmsFramingTest(unittest.TestCase):
    def test_tpkt_header(self):
        f = mms.tpkt(b"\x02\xf0\x80hello")
        self.assertEqual(f[0], 0x03)
        self.assertEqual(struct.unpack(">H", f[2:4])[0], len(f))

    def test_ber_tlv_roundtrip(self):
        t = mms.tlv(0x02, b"\x05")
        tag, val, off = mms.read_tlv(t, 0)
        self.assertEqual((tag, val, off), (0x02, b"\x05", len(t)))

    def test_write_request_is_a_write_service(self):
        req = mms.write_oper_request(1, "IED", "XCBR1$CO$Pos$Oper", False)
        info = mms.parse_mms(req)
        self.assertEqual(info["pdu_tag"], mms.MMS_CONFIRMED_REQ)
        self.assertEqual(info["service"], mms.SVC_WRITE)
        self.assertEqual(mms._extract_object_name(info["service_body"])[1], "XCBR1$CO$Pos$Oper")
        self.assertIs(mms._extract_ctlval(info["service_body"]), False)


class MmsExchangeTest(unittest.TestCase):
    def setUp(self):
        self.ied = mms.SubstationIED(breakers=2)
        self.srv = mms.MmsServer(self.ied)
        self.host, self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def test_connect_does_cotp_and_initiate(self):
        with mms.MmsClient(self.host, self.port) as c:
            # The first frame on the wire is a TPKT-wrapped COTP CR.
            self.assertEqual(c.frames[0][1][:2], b"\x03\x00")
            self.assertEqual(c.frames[0][1][5], 0xE0)   # COTP CR code

    def test_read_status(self):
        with mms.MmsClient(self.host, self.port) as c:
            r = c.read_status(0)
        self.assertEqual(r["response"]["service"], mms.SVC_READ)

    def test_write_oper_opens_breaker_and_causes_outage(self):
        self.assertTrue(self.ied.snapshot()["fully_energized"])
        with mms.MmsClient(self.host, self.port) as c:
            c.operate(0, close=False)   # ctlVal open -> trip
            c.operate(1, close=False)
        snap = self.ied.snapshot()
        self.assertFalse(snap["breaker_1_closed"])
        self.assertFalse(snap["breaker_2_closed"])
        self.assertEqual(snap["bus_voltage_kv"], 0)
        self.assertTrue(snap["loss_of_availability"])

    def test_close_command_re_energizes(self):
        with mms.MmsClient(self.host, self.port) as c:
            c.operate(0, close=False)
            self.assertFalse(self.ied.snapshot()["breaker_1_closed"])
            c.operate(0, close=True)
        self.assertTrue(self.ied.snapshot()["breaker_1_closed"])


class MmsSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-MMS-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "mms-sim", "breakers": 2, "domain": "SubstationIED",
                          "source": source,
                          "ops": ops or [{"fn": "get_name_list"},
                                         {"fn": "operate", "index": 0, "control": "open"},
                                         {"fn": "operate", "index": 1, "control": "open"}]},
        }

    def test_select_adapter_routes(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.MmsSimAdapter)

    def test_run_causes_outage_with_capture(self):
        res = execution.MmsSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "line de-energized (outage)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "iec61850-mms")

    def test_pcap_uses_mms_port(self):
        res = execution.MmsSimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        frame = raw[24 + 16:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 102)

    def test_unauthorized_write_flagged_high(self):
        det = next(r for r in execution.MmsSimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_client_not_flagged_high(self):
        res = execution.MmsSimAdapter().run(self._module(source="control-center"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_read_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0801",),
                           ops=[{"fn": "get_name_list"}, {"fn": "read_status", "index": 0}])
        det = next(r for r in execution.MmsSimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

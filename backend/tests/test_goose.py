"""IEC 61850 GOOSE substation-automation simulation - real GOOSE frames, the
stNum-spoofing attack, the outage consequence, and the execution adapter.

GOOSE spoofing (inject a frame with a higher state number to override the
legitimate publisher) is IEC-61850's signature attack; these tests prove the
frames are genuine GOOSE (EtherType 0x88B8, BER goosePdu) and that a forged trip
opens a breaker.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import goose

GOCB = "IED1/LLN0$GO$gcb01"


class GooseFrameTest(unittest.TestCase):
    def test_build_and_parse_roundtrip(self):
        pdu = goose.build_pdu(gocb_ref=GOCB, dat_set="DS", go_id="gcb01",
                              st_num=5, sq_num=2, values=[True, False])
        frame = goose.build_frame(pdu)
        self.assertEqual(struct.unpack(">H", frame[12:14])[0], goose.GOOSE_ETHERTYPE)
        parsed = goose.parse_frame(frame)
        self.assertEqual(parsed["gocb_ref"], GOCB)
        self.assertEqual(parsed["st_num"], 5)
        self.assertEqual(parsed["values"], [True, False])

    def test_ethertype_is_goose(self):
        frame = goose.build_frame(goose.build_pdu(
            gocb_ref=GOCB, dat_set="DS", go_id="g", st_num=1, sq_num=0, values=[False]))
        self.assertEqual(frame[12:14], b"\x88\xb8")


class GooseIedTest(unittest.TestCase):
    def test_higher_stnum_trip_opens_breaker(self):
        ied = goose.ProtectionIED(breakers=2, gocb_ref=GOCB)
        self.assertTrue(ied.snapshot()["fully_energized"])
        # Legitimate heartbeat establishes stNum 1, no trip.
        ied.process({"gocb_ref": GOCB, "st_num": 1, "values": [False, False],
                     "src_mac": goose._IED_MAC})
        self.assertTrue(ied.snapshot()["fully_energized"])
        # Forged frame with a higher stNum and a trip is accepted.
        ied.process({"gocb_ref": GOCB, "st_num": 2, "values": [True, True],
                     "src_mac": goose._ATTACKER_MAC})
        snap = ied.snapshot()
        self.assertFalse(snap["breaker_1_closed"])
        self.assertTrue(snap["loss_of_availability"])
        self.assertEqual(snap["bus_voltage_kv"], 0)

    def test_stale_stnum_is_ignored(self):
        ied = goose.ProtectionIED(breakers=2, gocb_ref=GOCB)
        ied.process({"gocb_ref": GOCB, "st_num": 5, "values": [False, False],
                     "src_mac": goose._IED_MAC})
        # A forged trip with a LOWER stNum must be rejected as stale.
        ied.process({"gocb_ref": GOCB, "st_num": 3, "values": [True, True],
                     "src_mac": goose._ATTACKER_MAC})
        self.assertTrue(ied.snapshot()["fully_energized"])

    def test_wrong_gocb_ignored(self):
        ied = goose.ProtectionIED(breakers=1, gocb_ref=GOCB)
        ied.process({"gocb_ref": "OTHER/LLN0$GO$x", "st_num": 9, "values": [True],
                     "src_mac": goose._ATTACKER_MAC})
        self.assertTrue(ied.snapshot()["fully_energized"])


class GooseLiveExchangeTest(unittest.TestCase):
    def test_publish_subscribe_over_socket(self):
        ied = goose.ProtectionIED(breakers=2, gocb_ref=GOCB)
        sub = goose.GooseSubscriber(ied)
        host, port = sub.start()
        self.addCleanup(sub.stop)
        legit = goose.GoosePublisher(host, port, src_mac=goose._IED_MAC)
        atk = goose.GoosePublisher(host, port, src_mac=goose._ATTACKER_MAC)
        self.addCleanup(legit.close)
        self.addCleanup(atk.close)
        legit.publish(gocb_ref=GOCB, dat_set="DS", go_id="g", st_num=1, sq_num=0, values=[False, False])
        goose.wait_for(sub, 1)
        atk.publish(gocb_ref=GOCB, dat_set="DS", go_id="g", st_num=2, sq_num=0, values=[True, True])
        goose.wait_for(sub, 2)
        self.assertTrue(ied.snapshot()["loss_of_availability"])


class GooseSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-G61-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "goose-sim", "breakers": 2, "gocb": GOCB, "source": source,
                          "ops": ops or [{"fn": "sniff"},
                                         {"fn": "spoof_trip", "breakers": [1, 2]}]},
        }

    def test_select_adapter_routes(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.Goose61850SimAdapter)

    def test_run_causes_outage_with_goose_capture(self):
        res = execution.Goose61850SimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "line de-energized (outage)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "iec61850-goose")
        # The captured frames are real GOOSE (EtherType 0x88B8).
        first = raw[24 + 16:]
        self.assertEqual(first[12:14], b"\x88\xb8")

    def test_spoof_flagged_high(self):
        det = next(r for r in execution.Goose61850SimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_publisher_not_flagged_high(self):
        res = execution.Goose61850SimAdapter().run(self._module(source="ied"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_sniff_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0842",), ops=[{"fn": "sniff"}])
        res = execution.Goose61850SimAdapter().run(mod, {}, 60)
        self.assertEqual(res.summary["process_outcome"], "energized")   # no spoof -> no outage
        det = next(r for r in res.records if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

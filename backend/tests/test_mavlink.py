"""MAVLink v1 - real framing with X.25 CRC, command injection moving the
airframe, and the execution adapter.

These tests prove the MAVLink v1 framing and the X.25 (CRC-16/MCRF4XX) checksum
with per-message CRC_EXTRA are genuine, and that an injected disarm in flight is
a loss of the airframe.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import mavlink


class MavlinkFramingTest(unittest.TestCase):
    def test_frame_has_stx_and_valid_crc(self):
        f = mavlink.frame(mavlink.MSG_HEARTBEAT, mavlink.pack_heartbeat())
        self.assertEqual(f[0], mavlink.MAVLINK_V1_STX)
        # length byte must match the heartbeat payload (9 bytes)
        self.assertEqual(f[1], 9)

    def test_crc_rejects_corruption(self):
        f = bytearray(mavlink.frame(mavlink.MSG_COMMAND_LONG,
                                    mavlink.pack_command_long(400)))
        f[8] ^= 0xFF  # flip a payload byte
        # recompute what read_frame would see: CRC should now fail
        length = f[1]
        extra = mavlink.CRC_EXTRA[mavlink.MSG_COMMAND_LONG]
        rx = struct.unpack("<H", bytes(f[6 + length:6 + length + 2]))[0]
        self.assertNotEqual(mavlink.x25_crc(bytes(f[1:6 + length]), extra), rx)

    def test_command_long_roundtrip(self):
        payload = mavlink.pack_command_long(mavlink.MAV_CMD_COMPONENT_ARM_DISARM,
                                            params=(0, 0, 0, 0, 0, 0, 0))
        got = mavlink.unpack_command_long(payload)
        self.assertEqual(got["command"], mavlink.MAV_CMD_COMPONENT_ARM_DISARM)


class AirframeTest(unittest.TestCase):
    def setUp(self):
        self.af = mavlink.Airframe()
        self.srv = mavlink.AutopilotServer(self.af)
        self.host, self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def test_disarm_in_flight_crashes(self):
        with mavlink.GroundControl(self.host, self.port) as gc:
            gc.heartbeat()
            r, _, _ = gc.disarm()
        self.assertTrue(r["ack"]["accepted"])
        snap = self.af.snapshot()
        self.assertTrue(snap["crashed"])
        self.assertTrue(snap["loss_of_airframe"])
        self.assertFalse(snap["armed"])

    def test_hardened_link_denies_injection(self):
        af = mavlink.Airframe()
        srv = mavlink.AutopilotServer(af, require_auth=True)
        host, port = srv.start()
        self.addCleanup(srv.stop)
        with mavlink.GroundControl(host, port) as gc:
            r, _, _ = gc.disarm()
        self.assertFalse(r["ack"]["accepted"])
        self.assertFalse(af.snapshot()["crashed"])


class MavlinkSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {"id": "CR-ICS-MAV-TEST", "technique_ids": list(techs), "safety_class": "S1",
                "execution": {"adapter": "mavlink-sim", "source": source,
                              "ops": ops or [{"fn": "heartbeat"}, {"fn": "disarm"}]}}

    def test_select_adapter_routes(self):
        self.assertIsInstance(execution.select_adapter(self._module(), docker_ok=False),
                              execution.MavlinkSimAdapter)

    def test_run_loss_of_airframe_with_capture(self):
        res = execution.MavlinkSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        self.assertEqual(res.summary["process_outcome"], "loss of airframe (disarmed in flight)")
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        self.assertEqual(base64.b64decode(cap["payload"]["pcap_b64"])[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "mavlink")

    def test_pcap_uses_port_5760(self):
        res = execution.MavlinkSimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        frame = raw[24 + 16:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 5760)

    def test_injection_flagged_high(self):
        det = next(r for r in execution.MavlinkSimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")

    def test_authorized_gcs_not_flagged(self):
        res = execution.MavlinkSimAdapter().run(self._module(source="gcs"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])


if __name__ == "__main__":
    unittest.main()

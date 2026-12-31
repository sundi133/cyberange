"""MQTT 3.1.1 - real broker/client framing, anonymous connect, command publish
driving the process, and the execution adapter.

MQTT is the IIoT messaging backbone; these tests prove the wire protocol is
genuine (fixed headers, remaining-length encoding, CONNECT/CONNACK auth,
PUBLISH/PUBACK, SUBSCRIBE/SUBACK) and that an unauthorized command publish moves
the pump-station process.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import mqtt


class MqttCodecTest(unittest.TestCase):
    def test_remaining_length_roundtrip(self):
        for n in (0, 1, 127, 128, 16383, 16384, 2097151):
            enc = mqtt.encode_remaining_length(n)
            # decode the way read_packet does
            val, mult, i = 0, 1, 0
            while True:
                b = enc[i]
                val += (b & 0x7F) * mult
                i += 1
                if not (b & 0x80):
                    break
                mult *= 128
            self.assertEqual(val, n)

    def test_connect_packet_shape(self):
        pkt = mqtt.connect_packet("c1", username="u", password="p")
        self.assertEqual(pkt[0] >> 4, mqtt.CONNECT)
        self.assertIn(b"MQTT", pkt)

    def test_publish_packet_qos_flags(self):
        pkt = mqtt.publish_packet("a/b", "x", qos=1, packet_id=5)
        self.assertEqual(pkt[0] >> 4, mqtt.PUBLISH)
        self.assertEqual((pkt[0] >> 1) & 0x03, 1)


class MqttBrokerTest(unittest.TestCase):
    def setUp(self):
        self.gw = mqtt.IIoTGateway()
        self.broker = mqtt.MqttBroker(allow_anonymous=True, on_publish=self.gw.on_publish)
        self.host, self.port = self.broker.start()
        self.addCleanup(self.broker.stop)

    def test_anonymous_connect_accepted(self):
        with mqtt.MqttClient(self.host, self.port) as c:
            r, _, _ = c.connect()
        self.assertTrue(r["accepted"])
        self.assertEqual(r["return_code"], mqtt.CONNACK_ACCEPTED)

    def test_command_publish_moves_process(self):
        with mqtt.MqttClient(self.host, self.port) as c:
            c.connect()
            c.publish("plant/pump/cmd", "ON", qos=1)
            c.publish("plant/valve/cmd", "CLOSE", qos=1)
        for _ in range(20):
            self.gw.step(1)
        snap = self.gw.snapshot()
        self.assertTrue(snap["pump_run"])
        self.assertFalse(snap["discharge_valve"])
        self.assertTrue(snap["high_level_alarm"])

    def test_subscribe_granted(self):
        with mqtt.MqttClient(self.host, self.port) as c:
            c.connect()
            r, _, _ = c.subscribe("plant/#", qos=1)
        self.assertEqual(r["granted_qos"], [1])


class MqttAuthTest(unittest.TestCase):
    def test_bad_credentials_rejected(self):
        broker = mqtt.MqttBroker(allow_anonymous=False, accounts={"gw": "s3cret"})
        host, port = broker.start()
        self.addCleanup(broker.stop)
        with mqtt.MqttClient(host, port) as c:
            r, _, _ = c.connect(username="gw", password="wrong")
        self.assertFalse(r["accepted"])

    def test_anonymous_rejected_when_disabled(self):
        broker = mqtt.MqttBroker(allow_anonymous=False, accounts={"gw": "s3cret"})
        host, port = broker.start()
        self.addCleanup(broker.stop)
        with mqtt.MqttClient(host, port) as c:
            r, _, _ = c.connect()
        self.assertEqual(r["return_code"], mqtt.CONNACK_NOT_AUTHORIZED)


class MqttSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {"id": "CR-ICS-MQTT-TEST", "technique_ids": list(techs), "safety_class": "S1",
                "execution": {"adapter": "mqtt-sim", "source": source,
                              "ops": ops or [{"fn": "connect"},
                                             {"fn": "publish", "topic": "plant/pump/cmd", "payload": "ON", "qos": 1},
                                             {"fn": "publish", "topic": "plant/valve/cmd", "payload": "CLOSE"}]}}

    def test_select_adapter_routes(self):
        self.assertIsInstance(execution.select_adapter(self._module(), docker_ok=False),
                              execution.MqttSimAdapter)

    def test_run_injects_command_with_capture(self):
        res = execution.MqttSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "mqtt")

    def test_pcap_uses_port_1883(self):
        res = execution.MqttSimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        frame = raw[24 + 16:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 1883)

    def test_command_flagged_high(self):
        det = next(r for r in execution.MqttSimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")

    def test_authorized_gateway_not_flagged_high(self):
        res = execution.MqttSimAdapter().run(self._module(source="gateway"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_enum_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0861",),
                           ops=[{"fn": "connect"}, {"fn": "subscribe", "topic": "plant/#"}])
        det = next(r for r in execution.MqttSimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

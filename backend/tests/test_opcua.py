"""OPC-UA binary (opc.tcp) - real HEL/ACK handshake, OpenSecureChannel (None),
Read/Write services, the Write-moves-the-process consequence, and the adapter.

OPC-UA is the OT/IIoT convergence protocol; these tests prove the transport and
binary encoding are genuine and that an unauthenticated Write to a command node
(SecurityPolicy None) moves the pump-station process.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import opcua


class OpcUaCodecTest(unittest.TestCase):
    def test_nodeid_numeric_roundtrip(self):
        for ident in (1, 255, 631, 70000):
            enc = opcua.enc_nodeid_numeric(ident)
            (kind, ns, got), off = opcua.dec_nodeid(enc, 0)
            self.assertEqual(got, ident)
            self.assertEqual(off, len(enc))

    def test_variant_roundtrip(self):
        for tid, v in ((opcua.VT_BOOLEAN, True), (opcua.VT_INT32, -42),
                       (opcua.VT_STRING, "hi")):
            enc = opcua.enc_variant(tid, v)
            got, off = opcua.dec_variant(enc, 0)
            self.assertEqual(got, v)

    def test_message_header_size(self):
        m = opcua.message(b"MSG", b"abcd")
        self.assertEqual(struct.unpack("<I", m[4:8])[0], len(m))


class OpcUaServerTest(unittest.TestCase):
    def setUp(self):
        self.space = opcua.PumpStationAddressSpace()
        self.srv = opcua.OpcUaServer(self.space)
        self.host, self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def test_handshake_and_channel(self):
        with opcua.OpcUaClient(self.host, self.port) as c:
            self.assertGreater(c._channel, 0)

    def test_read_returns_values(self):
        with opcua.OpcUaClient(self.host, self.port) as c:
            r, _, _ = c.read(["Pump/Run", "Tank/Level", "Station/Name"])
        self.assertEqual(r["values"][0], True)
        self.assertEqual(r["values"][2], "PS-1")

    def test_write_moves_process(self):
        with opcua.OpcUaClient(self.host, self.port) as c:
            self.assertTrue(c.write("Pump/Run", opcua.VT_BOOLEAN, True)[0]["good"])
            self.assertTrue(c.write("Valve/Open", opcua.VT_BOOLEAN, False)[0]["good"])
        for _ in range(20):
            self.space.step(1)
        snap = self.space.snapshot()
        self.assertFalse(snap["discharge_valve"])
        self.assertTrue(snap["high_level_alarm"])

    def test_hardened_server_denies_write(self):
        srv = opcua.OpcUaServer(opcua.PumpStationAddressSpace(), require_auth=True)
        host, port = srv.start()
        self.addCleanup(srv.stop)
        with opcua.OpcUaClient(host, port) as c:
            r, _, _ = c.write("Pump/Run", opcua.VT_BOOLEAN, False)
        self.assertFalse(r["good"])


class OpcUaSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {"id": "CR-ICS-OPC-TEST", "technique_ids": list(techs), "safety_class": "S1",
                "execution": {"adapter": "opcua-sim", "source": source,
                              "ops": ops or [{"fn": "read", "nodes": ["Pump/Run", "Tank/Level"]},
                                             {"fn": "write", "node": "Valve/Open", "type": "bool", "value": False}]}}

    def test_select_adapter_routes(self):
        self.assertIsInstance(execution.select_adapter(self._module(), docker_ok=False),
                              execution.OpcUaSimAdapter)

    def test_run_writes_with_capture(self):
        res = execution.OpcUaSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        self.assertEqual(base64.b64decode(cap["payload"]["pcap_b64"])[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(cap["payload"]["protocol"], "opcua")

    def test_pcap_uses_port_4840(self):
        res = execution.OpcUaSimAdapter().run(self._module(), {}, 60)
        raw = base64.b64decode(next(r for r in res.records
                                    if r["kind"] == "ot-capture")["payload"]["pcap_b64"])
        frame = raw[24 + 16:]
        dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
        self.assertEqual(dport, 4840)

    def test_write_flagged_high(self):
        det = next(r for r in execution.OpcUaSimAdapter().run(self._module(), {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")

    def test_read_only_is_medium(self):
        mod = self._module(source="attacker", techs=("T0861",),
                           ops=[{"fn": "read", "nodes": ["Tank/Level"]}])
        det = next(r for r in execution.OpcUaSimAdapter().run(mod, {}, 60).records
                   if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

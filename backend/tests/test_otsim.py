"""OT protocol simulation (Phase 1) - real Modbus/TCP, process model, pcap,
and the execution adapter that ties them together.

These prove the OT attacks are genuine: a real client/server exchange real
frames, writes change PLC state, a process model turns that into a physical
consequence, unauthorized writes are flagged, and the capture is a valid pcap.
"""

import base64
import struct
import unittest

from cyberrange import execution
from cyberrange.otsim import modbus, pcap


class ModbusCodecTest(unittest.TestCase):
    def test_frame_roundtrip(self):
        pdu = bytes([modbus.READ_HOLDING, 0, 0, 0, 5])
        adu = modbus.frame(7, 1, pdu)
        txn, unit, body = modbus.unframe(adu)
        self.assertEqual((txn, unit, body), (7, 1, pdu))

    def test_handle_pdu_read_and_write(self):
        store = modbus.Datastore(16)
        store.holding[0] = 1234
        # read holding reg 0
        resp = modbus.handle_pdu(store, struct.pack(">BHH", modbus.READ_HOLDING, 0, 1))
        self.assertEqual(resp[0], modbus.READ_HOLDING)
        self.assertEqual(struct.unpack(">H", resp[2:4])[0], 1234)
        # write single register
        resp = modbus.handle_pdu(store, struct.pack(">BHH", modbus.WRITE_SINGLE_REG, 0, 999))
        self.assertEqual(store.holding[0], 999)

    def test_illegal_address_is_exception(self):
        store = modbus.Datastore(4)
        resp = modbus.handle_pdu(store, struct.pack(">BHH", modbus.READ_HOLDING, 10, 2))
        self.assertEqual(resp[0], modbus.READ_HOLDING | 0x80)
        self.assertEqual(resp[1], modbus.EXC_ILLEGAL_ADDRESS)


class ModbusServerClientTest(unittest.TestCase):
    def setUp(self):
        self.store = modbus.Datastore(16)
        self.store.holding[0] = 42
        self.store.coils[0] = False
        self.server = modbus.ModbusServer(self.store)
        self.host, self.port = self.server.start()
        self.addCleanup(self.server.stop)

    def test_real_read(self):
        with modbus.ModbusClient(self.host, self.port) as c:
            regs, req, resp = c.read_holding(0, 1)
        self.assertEqual(regs, [42])
        # The request really is a Modbus/TCP ADU on the wire.
        self.assertEqual(req[2:4], b"\x00\x00")       # protocol id 0
        self.assertEqual(req[7], modbus.READ_HOLDING)  # function code

    def test_real_write_changes_state(self):
        with modbus.ModbusClient(self.host, self.port) as c:
            c.write_coil(0, True)
            c.write_register(0, 777)
        self.assertTrue(self.store.coils[0])
        self.assertEqual(self.store.holding[0], 777)

    def test_client_raises_on_exception(self):
        with modbus.ModbusClient(self.host, self.port) as c:
            with self.assertRaises(modbus.ModbusException):
                c.read_holding(100, 2)   # out of range


class WaterProcessModelTest(unittest.TestCase):
    def test_attack_drives_overflow_and_alarm(self):
        m = modbus.WaterPlantModel()
        self.assertFalse(m.snapshot()["high_level_alarm"])
        srv = modbus.ModbusServer(m.store, on_write=m.on_write)
        host, port = srv.start()
        self.addCleanup(srv.stop)
        with modbus.ModbusClient(host, port) as c:
            c.write_coil(m.PUMP, True)     # force pump on
            c.write_coil(m.VALVE, False)   # shut discharge valve
            c.write_register(m.PUMP_SPEED, 100)
        m.step(14)
        snap = m.snapshot()
        self.assertEqual(snap["tank_level_pct"], 100)      # overflow
        self.assertTrue(snap["high_level_alarm"])          # alarm tripped
        self.assertTrue(m.writes_summary())                # writes recorded


class PcapTest(unittest.TestCase):
    def test_valid_pcap_with_modbus_port(self):
        store = modbus.Datastore(16)
        srv = modbus.ModbusServer(store)
        host, port = srv.start()
        self.addCleanup(srv.stop)
        frames = []
        with modbus.ModbusClient(host, port) as c:
            _, rq, rs = c.read_holding(0, 2)
            frames += [("c2s", rq), ("s2c", rs)]
        data = pcap.write_pcap(frames)
        # Global header magic + snaplen + ethernet linktype.
        magic, vmaj, vmin, tz, sig, snap, net = struct.unpack("<IHHiIII", data[:24])
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual(net, 1)
        # Walk records; confirm a TCP segment to port 502 is present.
        off = 24
        dports = []
        count = 0
        while off < len(data):
            ts, us, incl, orig = struct.unpack("<IIII", data[off:off + 16])
            off += 16
            frame = data[off:off + incl]
            off += incl
            count += 1
            dport = struct.unpack(">H", frame[14 + 20 + 2:14 + 20 + 4])[0]
            dports.append(dport)
        self.assertEqual(count, 2)
        self.assertIn(502, dports)   # request addressed to the Modbus port


class ModbusSimAdapterTest(unittest.TestCase):
    def _module(self, source="attacker", ops=None, techs=("T0855",)):
        return {
            "id": "CR-ICS-TEST", "technique_ids": list(techs), "safety_class": "S1",
            "execution": {"adapter": "modbus-sim", "process_model": "water",
                          "unit_id": 1, "source": source, "settle_ticks": 12,
                          "ops": ops or [
                              {"fn": "read_holding", "address": 0, "count": 5},
                              {"fn": "write_coil", "address": 0, "value": 1},
                              {"fn": "write_coil", "address": 1, "value": 0},
                          ]},
        }

    def test_select_adapter_routes_without_docker(self):
        a = execution.select_adapter(self._module(), docker_ok=False)
        self.assertIsInstance(a, execution.ModbusSimAdapter)

    def test_run_produces_real_records_and_capture(self):
        res = execution.ModbusSimAdapter().run(self._module(), {}, 60)
        self.assertTrue(res.real)
        kinds = {r["kind"] for r in res.records}
        for k in ("ttp-exec", "ot-protocol", "ot-process-state", "detection-signal", "ot-capture"):
            self.assertIn(k, kinds)
        # Real pcap attached and decodable.
        cap = next(r for r in res.records if r["kind"] == "ot-capture")
        raw = base64.b64decode(cap["payload"]["pcap_b64"])
        self.assertEqual(raw[:4], b"\xd4\xc3\xb2\xa1")
        # The process actually moved.
        self.assertEqual(res.summary["process_outcome"], "alarm tripped")

    def test_unauthorized_write_flagged_high(self):
        res = execution.ModbusSimAdapter().run(self._module(source="attacker"), {}, 60)
        det = next(r for r in res.records if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "high")
        self.assertEqual(det["technique_id"], "T0855")

    def test_authorized_source_not_flagged_high(self):
        res = execution.ModbusSimAdapter().run(self._module(source="hmi"), {}, 60)
        highs = [r for r in res.records
                 if r["kind"] == "detection-signal" and r["payload"].get("severity") == "high"]
        self.assertEqual(highs, [])

    def test_read_only_from_attacker_is_medium(self):
        mod = self._module(source="attacker", techs=("T0861",),
                           ops=[{"fn": "read_coils", "address": 0, "count": 4},
                                {"fn": "read_holding", "address": 0, "count": 6}])
        res = execution.ModbusSimAdapter().run(mod, {}, 60)
        det = next(r for r in res.records if r["kind"] == "detection-signal")
        self.assertEqual(det["payload"]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()

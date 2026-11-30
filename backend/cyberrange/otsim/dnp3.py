"""Minimal, real DNP3 (IEEE 1815) over TCP - outstation, master and a substation
process model.

DNP3 is the control protocol of electric utilities, and its defining primitive -
SELECT-then-OPERATE a Control Relay Output Block (CROB) to trip or close a
breaker - is exactly what CRASHOVERRIDE/Industroyer abused to black out the grid.
This implements a correct subset of the protocol so that attack is genuine:

- Data-link layer: the real DNP3 frame (0x05 0x64, length, control, 16-bit
  destination/source, a header CRC, and user data in 16-byte blocks each with
  its own CRC). The CRC is CRC-16/DNP (poly 0x3D65, reflected, final one's
  complement) - the same algorithm Wireshark validates against (its check value
  for "123456789" is 0xEA82; see the tests).
- Transport + application layers: real function codes - READ, SELECT, OPERATE,
  DIRECT OPERATE, COLD RESTART, DISABLE UNSOLICITED - carrying a real CROB.
- A substation model so an OPERATE lands physically: tripping a breaker opens
  the line, drops the bus voltage and current to zero, and raises loss of
  availability - a real, visible consequence.

Standard library only, loopback only, bounded. DNP3/TCP uses port 20000.
"""

from __future__ import annotations

import socket
import struct
import threading

DNP3_PORT = 20000

# Application function codes (subset)
FC_READ = 0x01
FC_WRITE = 0x02
FC_SELECT = 0x03
FC_OPERATE = 0x04
FC_DIRECT_OPERATE = 0x05
FC_COLD_RESTART = 0x0D
FC_WARM_RESTART = 0x0E
FC_ENABLE_UNSOL = 0x14
FC_DISABLE_UNSOL = 0x15
FC_RESPONSE = 0x81

# CROB (group 12 var 1) control codes: TCC (bits 6-7) | op-type (bits 0-3).
CROB_TRIP = 0x81   # trip + pulse-on  -> open the breaker
CROB_CLOSE = 0x41  # close + pulse-on -> close the breaker

# Data-link control octets (DIR|PRM|FC). Unconfirmed user data (FC=4).
LINK_MASTER = 0xC4
LINK_OUTSTATION = 0x44


class Dnp3Error(Exception):
    pass


# ----------------------------------------------------------------- CRC ------
def _build_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if (crc & 1) else (crc >> 1)
        table.append(crc & 0xFFFF)
    return table


_CRC_TABLE = _build_table()


def crc16(data: bytes) -> int:
    """CRC-16/DNP of `data` (check value 0xEA82 for b'123456789')."""
    c = 0
    for b in data:
        c = _CRC_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return (~c) & 0xFFFF


def _crc_bytes(data: bytes) -> bytes:
    return struct.pack("<H", crc16(data))


# ------------------------------------------------------------ link framing --
def assemble(control: int, dest: int, src: int, userdata: bytes) -> bytes:
    """Build a full DNP3 data-link frame around `userdata` (transport+app)."""
    if len(userdata) > 250:
        raise Dnp3Error("user data too long for a single DNP3 frame")
    header = bytes([0x05, 0x64, 5 + len(userdata), control]) + struct.pack("<HH", dest, src)
    out = bytearray(header + _crc_bytes(header))
    for i in range(0, len(userdata), 16):
        block = userdata[i:i + 16]
        out += block + _crc_bytes(block)
    return bytes(out)


def parse_user_data(frame_body: bytes, userdata_len: int) -> bytes:
    """Strip the per-block CRCs from the data section, returning user data."""
    data = bytearray()
    off = 0
    rem = userdata_len
    while rem > 0:
        blk = min(16, rem)
        data += frame_body[off:off + blk]
        off += blk + 2  # skip the block's CRC
        rem -= blk
    return bytes(data)


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_frame(conn):
    """Read one full DNP3 link frame from a socket. Returns (control, dest, src,
    userdata) or None at EOF. Verifies the header CRC."""
    header = _recvn(conn, 10)
    if len(header) < 10:
        return None
    if header[0] != 0x05 or header[1] != 0x64:
        raise Dnp3Error("bad DNP3 start octets")
    if crc16(header[:8]) != struct.unpack("<H", header[8:10])[0]:
        raise Dnp3Error("DNP3 header CRC mismatch")
    length = header[2]
    userdata_len = length - 5
    nblocks = (userdata_len + 15) // 16 if userdata_len > 0 else 0
    body = _recvn(conn, userdata_len + nblocks * 2)
    userdata = parse_user_data(body, userdata_len)
    ctrl = header[3]
    dest = struct.unpack("<H", header[4:6])[0]
    src = struct.unpack("<H", header[6:8])[0]
    return ctrl, dest, src, userdata


# ------------------------------------------------- transport + application --
def _transport(seq: int) -> int:
    return 0xC0 | (seq & 0x3F)  # FIR | FIN | sequence


def app_request(seq: int, func: int, objects: bytes = b"") -> bytes:
    """transport byte + application control + function + object data."""
    app_ctrl = 0xC0 | (seq & 0x0F)  # FIR | FIN | seq
    return bytes([_transport(seq), app_ctrl, func]) + objects


def crob_object(index: int, control_code: int) -> bytes:
    """Group 12 var 1 (CROB), qualifier 0x17 (1-byte count, 1-byte index prefix),
    one point. CROB = code, count, on-time(4), off-time(4), status(1)."""
    header = bytes([12, 1, 0x17, 1])            # g12 v1, qual 0x17, count 1
    crob = bytes([control_code, 1]) + struct.pack("<II", 100, 0) + bytes([0])
    return header + bytes([index]) + crob


def read_class0_object() -> bytes:
    return bytes([60, 1, 0x06])  # g60 v1 (class 0 data), qualifier 0x06 (all)


def disable_unsol_objects() -> bytes:
    # Classes 1/2/3 = g60 v2/v3/v4, qualifier 0x06.
    return bytes([60, 2, 0x06]) + bytes([60, 3, 0x06]) + bytes([60, 4, 0x06])


# ----------------------------------------------------------- process model --
class SubstationModel:
    """Two feeder breakers. Closed = energized. Tripping a breaker opens the
    line: its current goes to zero and, with any breaker open, the bus is no
    longer fully energized (loss of availability)."""

    NOMINAL_KV = 230

    def __init__(self, breakers: int = 2):
        self.breakers = [True] * breakers   # all closed/energized
        self.restarting = False
        self.unsol_enabled = True
        self.writes = []

    def operate(self, index: int, control_code: int):
        if index < 0 or index >= len(self.breakers):
            raise Dnp3Error(f"no breaker at index {index}")
        action = "trip" if control_code == CROB_TRIP else "close"
        self.breakers[index] = (control_code == CROB_CLOSE)
        self.writes.append({"point": f"breaker_{index + 1}", "action": action})

    def cold_restart(self):
        self.restarting = True
        self.writes.append({"point": "outstation", "action": "cold_restart"})

    def disable_unsolicited(self):
        self.unsol_enabled = False
        self.writes.append({"point": "reporting", "action": "disable_unsolicited"})

    def writes_summary(self):
        return list(self.writes)

    def snapshot(self) -> dict:
        energized = all(self.breakers)
        out = {}
        for i, closed in enumerate(self.breakers):
            out[f"breaker_{i + 1}_closed"] = bool(closed)
            out[f"feeder_{i + 1}_current_a"] = 480 if closed else 0
        out["bus_voltage_kv"] = self.NOMINAL_KV if energized else (
            self.NOMINAL_KV // 2 if any(self.breakers) else 0)
        out["fully_energized"] = energized
        out["loss_of_availability"] = not energized
        out["reporting_enabled"] = self.unsol_enabled
        out["outstation_restarting"] = self.restarting
        return out

    # Response object encoding for READ (binary inputs + analog inputs).
    def response_objects(self) -> bytes:
        n = len(self.breakers)
        # g1 v2 (binary input w/ flags), qualifier 0x00, range 0..n-1.
        bi = bytes([1, 2, 0x00, 0, n - 1])
        bi += bytes([0x81 if c else 0x01 for c in self.breakers])  # online + state
        # g30 v2 (16-bit analog input), qualifier 0x00, range 0..2 (voltage + 2 currents).
        snap = self.snapshot()
        analogs = [snap["bus_voltage_kv"], snap["feeder_1_current_a"],
                   snap.get("feeder_2_current_a", 0)]
        ai = bytes([30, 2, 0x00, 0, len(analogs) - 1])
        ai += b"".join(struct.pack("<H", v & 0xFFFF) for v in analogs)
        return bi + ai


# ---------------------------------------------------------------- outstation
class Dnp3Outstation:
    """Threaded DNP3/TCP outstation (server) backed by a SubstationModel."""

    def __init__(self, model: SubstationModel, *, address: int = 10,
                 master: int = 1, host: str = "127.0.0.1"):
        self.model = model
        self.address = address
        self.master = master
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.3)
        self.host, self.port = self._sock.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.host, self.port

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(2.0)
        with conn:
            while not self._stop.is_set():
                try:
                    frame = read_frame(conn)
                except (socket.timeout, OSError, Dnp3Error):
                    return
                if frame is None:
                    return
                _, _, src, userdata = frame
                resp_user = self._apply(userdata)
                out = assemble(LINK_OUTSTATION, src, self.address, resp_user)
                try:
                    conn.sendall(out)
                except OSError:
                    return

    def _apply(self, userdata: bytes) -> bytes:
        # userdata = transport(1) + app_ctrl(1) + func(1) + objects
        if len(userdata) < 3:
            return self._response(0x0000)
        func = userdata[2]
        objects = userdata[3:]
        iin = 0x0000
        payload = b""
        if func == FC_READ:
            payload = self.model.response_objects()
        elif func == FC_SELECT:
            # SELECT only arms the control; it echoes the CROB but does NOT
            # actuate. Only OPERATE (after a SELECT) or DIRECT OPERATE actuates.
            payload = objects
        elif func in (FC_OPERATE, FC_DIRECT_OPERATE):
            self._apply_crob(objects)
            payload = objects  # echo the control (as a real outstation does)
        elif func == FC_COLD_RESTART:
            self.model.cold_restart()
        elif func == FC_DISABLE_UNSOL:
            self.model.disable_unsolicited()
        return self._response(iin, payload)

    def _apply_crob(self, objects: bytes):
        # g12 v1, qual 0x17, count, [index, CROB(11)]...
        if len(objects) < 4 or objects[0] != 12:
            return
        count = objects[3]
        off = 4
        for _ in range(count):
            if off + 12 > len(objects):
                break
            index = objects[off]
            control_code = objects[off + 1]
            self.model.operate(index, control_code)
            off += 12

    def _response(self, iin: int, payload: bytes = b"") -> bytes:
        app_ctrl = 0xC0  # FIR | FIN
        return bytes([_transport(0), app_ctrl, FC_RESPONSE]) + struct.pack(">H", iin) + payload

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()


# ------------------------------------------------------------------- master -
class Dnp3Master:
    """A DNP3/TCP master (client). Each call returns the decoded result plus the
    exact request/response bytes on the wire, for capture."""

    def __init__(self, host, port, *, address: int = 1, outstation: int = 10,
                 timeout: float = 3.0):
        self.host, self.port = host, port
        self.address, self.outstation, self.timeout = address, outstation, timeout
        self._sock = None
        self._seq = 0

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        return self

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def _seq_next(self):
        self._seq = (self._seq + 1) & 0x0F
        return self._seq

    def _exchange(self, func: int, objects: bytes = b""):
        user = app_request(self._seq_next(), func, objects)
        req = assemble(LINK_MASTER, self.outstation, self.address, user)
        self._sock.sendall(req)
        frame = read_frame(self._sock)
        if frame is None:
            raise Dnp3Error("outstation closed the connection")
        _, _, _, resp_user = frame
        resp = assemble(LINK_OUTSTATION, self.address, self.outstation, resp_user)
        # resp_user = transport + app_ctrl + func(0x81) + IIN(2) + payload
        iin = struct.unpack(">H", resp_user[3:5])[0] if len(resp_user) >= 5 else 0
        return {"func": resp_user[2] if len(resp_user) > 2 else None, "iin": iin,
                "payload": resp_user[5:]}, req, resp

    # -- operations --
    def read_class0(self):
        return self._exchange(FC_READ, read_class0_object())

    def select(self, index: int, control_code: int):
        return self._exchange(FC_SELECT, crob_object(index, control_code))

    def operate(self, index: int, control_code: int):
        return self._exchange(FC_OPERATE, crob_object(index, control_code))

    def direct_operate(self, index: int, control_code: int):
        return self._exchange(FC_DIRECT_OPERATE, crob_object(index, control_code))

    def cold_restart(self):
        return self._exchange(FC_COLD_RESTART)

    def disable_unsolicited(self):
        return self._exchange(FC_DISABLE_UNSOL, disable_unsol_objects())

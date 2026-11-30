"""Minimal, real IEC 60870-5-104 (IEC-104) - controlled station, controlling
station and a substation process model.

IEC-104 is, with DNP3, one of the grid protocols CRASHOVERRIDE/Industroyer spoke
natively. Its sabotage primitive is a control-direction command (single or
double command) to a breaker's information object, which trips the line. This
implements a correct subset so that attack is genuine:

- APCI framing: the real 0x68 start, length, and the three control-field formats
  - I-format (information transfer, with N(S)/N(R) sequence numbers carrying an
  ASDU), S-format (supervisory ack) and U-format (STARTDT/STOPDT/TESTFR).
- ASDU: real type IDs and causes of transmission - C_IC_NA_1 interrogation,
  C_DC_NA_1 / C_SC_NA_1 commands (operate a breaker), and M_DP/M_ME monitoring
  responses (actcon -> data -> actterm).
- A substation model: a control-direction command to a breaker opens the line,
  drops the bus voltage to zero and raises loss of availability (the outage).

Standard library only, loopback only, bounded. IEC-104/TCP uses port 2404.
"""

from __future__ import annotations

import socket
import struct
import threading

IEC104_PORT = 2404

# ASDU type identifications (subset)
M_SP_NA_1 = 1    # single-point information
M_DP_NA_1 = 3    # double-point information (breaker state)
M_ME_NC_1 = 13   # measured value, short float (e.g. bus voltage)
C_SC_NA_1 = 45   # single command
C_DC_NA_1 = 46   # double command (breaker control)
C_IC_NA_1 = 100  # interrogation command

# Causes of transmission
COT_SPONT = 3
COT_ACT = 6
COT_ACTCON = 7
COT_ACTTERM = 10
COT_INROGEN = 20

# U-format function octets
U_STARTDT_ACT = 0x07
U_STARTDT_CON = 0x0B
U_STOPDT_ACT = 0x13
U_STOPDT_CON = 0x23
U_TESTFR_ACT = 0x43
U_TESTFR_CON = 0x83

# Double-command states (DCO bits 0-1)
DCS_OPEN = 1   # trip -> de-energize
DCS_CLOSE = 2


class Iec104Error(Exception):
    pass


# ----------------------------------------------------------------- APCI -----
def u_apdu(code: int) -> bytes:
    return bytes([0x68, 4, code, 0, 0, 0])


def s_apdu(nr: int) -> bytes:
    return bytes([0x68, 4, 0x01, 0, (nr & 0x7F) << 1, (nr >> 7) & 0xFF])


def i_apdu(ns: int, nr: int, asdu: bytes) -> bytes:
    ctrl = bytes([(ns & 0x7F) << 1, (ns >> 7) & 0xFF,
                  (nr & 0x7F) << 1, (nr >> 7) & 0xFF])
    return bytes([0x68, len(ctrl) + len(asdu)]) + ctrl + asdu


def apdu_format(body: bytes) -> str:
    if body[0] & 0x01 == 0:
        return "I"
    if body[0] & 0x03 == 0x01:
        return "S"
    return "U"


def parse_i(body: bytes):
    ns = (body[0] >> 1) | (body[1] << 7)
    nr = (body[2] >> 1) | (body[3] << 7)
    return ns, nr, body[4:]


# ----------------------------------------------------------------- ASDU -----
def _ioa(addr: int) -> bytes:
    return struct.pack("<I", addr & 0xFFFFFF)[:3]


def asdu(type_id: int, cot: int, ca: int, objects: bytes, num: int = 1, sq: int = 0) -> bytes:
    vsq = ((sq & 1) << 7) | (num & 0x7F)
    return bytes([type_id, vsq, cot & 0xFF, 0]) + struct.pack("<H", ca & 0xFFFF) + objects


def parse_asdu(data: bytes) -> dict:
    if len(data) < 6:
        return {}
    type_id = data[0]
    vsq = data[1]
    return {"type": type_id, "num": vsq & 0x7F, "sq": vsq >> 7,
            "cot": data[2] & 0x3F, "ca": data[4] | (data[5] << 8),
            "objects": data[6:]}


def interrogation_object() -> bytes:
    return _ioa(0) + bytes([20])  # IOA 0, QOI=20 (global/station interrogation)


def double_command_object(ioa: int, open_: bool, select: bool = False) -> bytes:
    dcs = DCS_OPEN if open_ else DCS_CLOSE
    dco = ((1 if select else 0) << 7) | (dcs & 0x03)
    return _ioa(ioa) + bytes([dco])


def single_command_object(ioa: int, on: bool, select: bool = False) -> bytes:
    sco = ((1 if select else 0) << 7) | (1 if on else 0)
    return _ioa(ioa) + bytes([sco])


# ----------------------------------------------------------- process model --
class SubstationModel:
    """Breakers addressed as IEC-104 information objects (IOA 1..n). Closed =
    energized. A control command opening a breaker de-energizes the line."""

    NOMINAL_KV = 230
    BASE_IOA = 1          # breakers at IOA 1..n
    VOLTAGE_IOA = 100     # bus voltage measured value

    def __init__(self, breakers: int = 2, ca: int = 1):
        self.breakers = [True] * breakers
        self.ca = ca
        self.writes = []

    def ioa_to_index(self, ioa: int) -> int:
        return ioa - self.BASE_IOA

    def operate(self, ioa: int, closed: bool):
        idx = self.ioa_to_index(ioa)
        if idx < 0 or idx >= len(self.breakers):
            raise Iec104Error(f"no breaker at IOA {ioa}")
        self.breakers[idx] = closed
        self.writes.append({"point": f"breaker_{idx + 1}", "ioa": ioa,
                            "action": "close" if closed else "open"})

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
        return out

    def double_points(self):
        objs = b""
        for i, closed in enumerate(self.breakers):
            diq = DCS_CLOSE if closed else DCS_OPEN
            objs += _ioa(self.BASE_IOA + i) + bytes([diq])
        return objs, len(self.breakers)

    def voltage_object(self) -> bytes:
        snap = self.snapshot()
        return _ioa(self.VOLTAGE_IOA) + struct.pack("<f", float(snap["bus_voltage_kv"])) + bytes([0])


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_apdu(conn):
    """Read one APDU: returns the control+ASDU body, or None at EOF."""
    head = _recvn(conn, 2)
    if len(head) < 2:
        return None
    if head[0] != 0x68:
        raise Iec104Error("bad IEC-104 start byte")
    length = head[1]
    body = _recvn(conn, length)
    if len(body) < length:
        return None
    return body


# -------------------------------------------------- controlled station ------
class Iec104Outstation:
    """Threaded IEC-104 controlled station (server) backed by a SubstationModel."""

    def __init__(self, model: SubstationModel, *, host: str = "127.0.0.1"):
        self.model = model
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
        ns = nr = 0
        ca = self.model.ca
        with conn:
            while not self._stop.is_set():
                try:
                    body = read_apdu(conn)
                except (socket.timeout, OSError, Iec104Error):
                    return
                if body is None:
                    return
                fmt = apdu_format(body)
                if fmt == "U":
                    code = body[0]
                    if code == U_STARTDT_ACT:
                        self._send(conn, u_apdu(U_STARTDT_CON))
                    elif code == U_STOPDT_ACT:
                        self._send(conn, u_apdu(U_STOPDT_CON))
                    elif code == U_TESTFR_ACT:
                        self._send(conn, u_apdu(U_TESTFR_CON))
                    continue
                if fmt == "S":
                    continue
                # I-format: an ASDU in the control direction.
                _, _, asdu_bytes = parse_i(body)
                nr += 1
                a = parse_asdu(asdu_bytes)
                for resp in self._respond(a, ca):
                    self._send(conn, i_apdu(ns, nr, resp))
                    ns += 1

    def _respond(self, a: dict, ca: int):
        t = a.get("type")
        if t == C_IC_NA_1:
            yield asdu(C_IC_NA_1, COT_ACTCON, ca, interrogation_object())
            objs, n = self.model.double_points()
            yield asdu(M_DP_NA_1, COT_INROGEN, ca, objs, num=n)
            yield asdu(M_ME_NC_1, COT_INROGEN, ca, self.model.voltage_object())
            yield asdu(C_IC_NA_1, COT_ACTTERM, ca, interrogation_object())
        elif t in (C_DC_NA_1, C_SC_NA_1):
            objs = a.get("objects", b"")
            ioa = objs[0] | (objs[1] << 8) | (objs[2] << 16) if len(objs) >= 3 else 0
            if t == C_DC_NA_1 and len(objs) >= 4:
                dcs = objs[3] & 0x03
                self.model.operate(ioa, closed=(dcs == DCS_CLOSE))
            elif t == C_SC_NA_1 and len(objs) >= 4:
                self.model.operate(ioa, closed=bool(objs[3] & 0x01))
            yield asdu(t, COT_ACTCON, ca, objs)
            yield asdu(t, COT_ACTTERM, ca, objs)

    @staticmethod
    def _send(conn, data):
        try:
            conn.sendall(data)
        except OSError:
            pass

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


# ------------------------------------------------ controlling station -------
class Iec104Master:
    """IEC-104 controlling station (client). connect() performs the STARTDT
    handshake. Each operation sends an I-frame and reads the response sequence
    (actcon -> data -> actterm); all frames are captured for the pcap."""

    def __init__(self, host, port, *, ca: int = 1, timeout: float = 3.0):
        self.host, self.port, self.ca, self.timeout = host, port, ca, timeout
        self._sock = None
        self.ns = self.nr = 0
        self.frames = []  # (direction, bytes) for capture

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._send(u_apdu(U_STARTDT_ACT))
        body = self._read()
        if body is None or apdu_format(body) != "U" or body[0] != U_STARTDT_CON:
            raise Iec104Error("no STARTDT confirmation from controlled station")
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

    def _send(self, data):
        self._sock.sendall(data)
        self.frames.append(("c2s", data))

    def _read(self):
        body = read_apdu(self._sock)
        if body is not None:
            self.frames.append(("s2c", bytes([0x68, len(body)]) + body))
        return body

    def _op(self, type_id: int, asdu_bytes: bytes):
        before = len(self.frames)
        self._send(i_apdu(self.ns, self.nr, asdu_bytes))
        self.ns += 1
        received = []
        # Read response I-frames until the activation terminates (or a cap).
        for _ in range(8):
            body = self._read()
            if body is None:
                break
            if apdu_format(body) != "I":
                continue
            _, _, resp_asdu = parse_i(body)
            self.nr += 1
            a = parse_asdu(resp_asdu)
            received.append(a)
            if a.get("cot") == COT_ACTTERM:
                break
        # Acknowledge with an S-frame.
        self._send(s_apdu(self.nr))
        op_frames = self.frames[before:]
        req_hex = op_frames[0][1].hex()
        resp_hex = "".join(f[1].hex() for f in op_frames[1:] if f[0] == "s2c")
        return {"responses": received, "request_hex": req_hex, "response_hex": resp_hex}

    # -- operations --
    def interrogate(self):
        return self._op(C_IC_NA_1, asdu(C_IC_NA_1, COT_ACT, self.ca, interrogation_object()))

    def double_command(self, ioa: int, open_: bool):
        obj = double_command_object(ioa, open_)
        return self._op(C_DC_NA_1, asdu(C_DC_NA_1, COT_ACT, self.ca, obj))

    def single_command(self, ioa: int, on: bool):
        obj = single_command_object(ioa, on)
        return self._op(C_SC_NA_1, asdu(C_SC_NA_1, COT_ACT, self.ca, obj))

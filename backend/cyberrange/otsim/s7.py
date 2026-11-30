"""Minimal, real S7comm (Siemens) over TPKT/COTP - PLC, engineering station and
a manufacturing-cell model.

S7comm is the protocol of Siemens S7 PLCs (the family Stuxnet targeted). Like
MMS it rides ISO-on-TCP (TPKT/COTP) on **port 102**. Its control primitives are
**Write Var** (write a PLC output/data-block value to manipulate the process) and
**PLC Stop** (halt the CPU - a denial of control). This implements a correct
subset:

- Real **TPKT (RFC 1006) + COTP** connection handshake and data TPDUs.
- Real **S7comm PDUs**: the S7 header (protocol id 0x32, ROSCTR job/ack-data,
  PDU reference, parameter/data lengths) and the functions **Setup
  Communication** (0xF0), **Read Var** (0x04) and **Write Var** (0x05) with real
  **S7ANY** addressing (area, DB number, address, size), plus **PLC Stop** (0x29).
- A manufacturing-cell model: writing a forced output manipulates control;
  stopping the CPU halts the process (loss of availability).

Standard library only, loopback only, bounded.
"""

from __future__ import annotations

import socket
import struct
import threading

S7_PORT = 102

# S7 areas (S7ANY)
AREA_PE = 0x81   # inputs (I)
AREA_PA = 0x82   # outputs (Q)
AREA_MK = 0x83   # flags/merkers (M)
AREA_DB = 0x84   # data blocks (DB)

# S7 functions
FN_SETUP = 0xF0
FN_READ = 0x04
FN_WRITE = 0x05
FN_PLC_STOP = 0x29

# ROSCTR
ROSCTR_JOB = 0x01
ROSCTR_ACK_DATA = 0x03


class S7Error(Exception):
    pass


# --------------------------------------------------------- TPKT + COTP ------
def tpkt(payload: bytes) -> bytes:
    return bytes([0x03, 0x00]) + struct.pack(">H", 4 + len(payload)) + payload


_COTP_CR = bytes.fromhex("11e000000001" + "00" + "c0010a" + "c1020100" + "c2020102")
_COTP_CC = bytes.fromhex("11d000010001" + "00" + "c0010a" + "c1020100" + "c2020102")


def cotp_dt(payload: bytes) -> bytes:
    return bytes([0x02, 0xF0, 0x80]) + payload


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_tpkt(conn):
    head = _recvn(conn, 4)
    if len(head) < 4 or head[0] != 0x03:
        return None
    total = struct.unpack(">H", head[2:4])[0]
    return _recvn(conn, total - 4)


def cotp_payload(body: bytes):
    if body and len(body) > 1 and body[1] == 0xF0:   # DT
        return body[3:]
    return None


# ------------------------------------------------------------- S7 PDUs ------
def s7_job(pdu_ref: int, param: bytes, data: bytes = b"") -> bytes:
    hdr = struct.pack(">BBHHHH", 0x32, ROSCTR_JOB, 0, pdu_ref, len(param), len(data))
    return hdr + param + data


def s7_ack(pdu_ref: int, param: bytes, data: bytes = b"") -> bytes:
    hdr = struct.pack(">BBHHHH", 0x32, ROSCTR_ACK_DATA, 0, pdu_ref, len(param), len(data))
    return hdr + bytes([0x00, 0x00]) + param + data   # + error class/code


def parse_s7(pdu: bytes) -> dict:
    if len(pdu) < 10 or pdu[0] != 0x32:
        return {}
    rosctr = pdu[1]
    pdu_ref = struct.unpack(">H", pdu[4:6])[0]
    param_len = struct.unpack(">H", pdu[6:8])[0]
    data_len = struct.unpack(">H", pdu[8:10])[0]
    off = 10
    if rosctr == ROSCTR_ACK_DATA:
        off = 12  # skip error class/code
    param = pdu[off:off + param_len]
    data = pdu[off + param_len:off + param_len + data_len]
    return {"rosctr": rosctr, "pdu_ref": pdu_ref, "function": param[0] if param else None,
            "param": param, "data": data}


def setup_param() -> bytes:
    return struct.pack(">BBHHH", FN_SETUP, 0x00, 1, 1, 240)


def _s7any(area: int, db: int, start: int, size: int) -> bytes:
    # spec 0x12, len 0x0a, syntaxid 0x10 (S7ANY), transport 0x02 (byte),
    # count, db, area, address (byte*8, 3 bytes)
    addr = (start * 8) & 0xFFFFFF
    return struct.pack(">BBBBHHB", 0x12, 0x0A, 0x10, 0x02, size, db, area) + \
        addr.to_bytes(3, "big")


def read_param(area: int, db: int, start: int, size: int) -> bytes:
    return bytes([FN_READ, 0x01]) + _s7any(area, db, start, size)


def write_param(area: int, db: int, start: int, size: int) -> bytes:
    return bytes([FN_WRITE, 0x01]) + _s7any(area, db, start, size)


def write_data(payload: bytes) -> bytes:
    # data item: returncode 0x00, transport 0x04 (bits), bit-length, data
    return struct.pack(">BBH", 0x00, 0x04, len(payload) * 8) + payload


def plc_stop_param() -> bytes:
    return bytes([FN_PLC_STOP]) + b"\x00\x00\x00\x00\x00\x00\x10" + \
        bytes([9]) + b"P_PROGRAM"


def _parse_s7any(item: bytes):
    # item starts at the request item (0x12 ...)
    size = struct.unpack(">H", item[4:6])[0]
    db = struct.unpack(">H", item[6:8])[0]
    area = item[8]
    addr = int.from_bytes(item[9:12], "big") // 8
    return area, db, addr, size


# ----------------------------------------------------------- process model --
class ManufacturingCell:
    """An S7 PLC driving a process cell. Outputs (Q area) are actuators (motor,
    valve); DB1 holds a setpoint; a run flag models the CPU state. Forcing an
    output manipulates control; a PLC Stop halts the process (loss of
    availability)."""

    def __init__(self, outputs: int = 4):
        self.outputs = [False] * outputs   # Q0.0..
        self.setpoint = 50                 # DB1.DBW0
        self.running = True
        self.writes = []

    def write_outputs(self, start_bit: int, bits: list[bool]):
        for i, b in enumerate(bits):
            idx = start_bit + i
            if 0 <= idx < len(self.outputs):
                self.outputs[idx] = b
        self.writes.append({"point": f"Q0.{start_bit}", "action": "force", "value": bits})

    def write_setpoint(self, value: int):
        self.setpoint = value
        self.writes.append({"point": "DB1.DBW0", "action": "write_setpoint", "value": value})

    def plc_stop(self):
        self.running = False
        self.writes.append({"point": "CPU", "action": "plc_stop"})

    def writes_summary(self):
        return list(self.writes)

    def snapshot(self) -> dict:
        return {
            "cpu_running": self.running,
            "outputs_forced": any(self.outputs),
            "q0_0": self.outputs[0] if self.outputs else False,
            "setpoint": self.setpoint,
            "process_halted": not self.running,
            "loss_of_availability": not self.running,
        }


# ---------------------------------------------------------------- server ----
class S7Server:
    """Threaded S7 PLC (server) over TPKT/COTP."""

    def __init__(self, cell: ManufacturingCell, host: str = "127.0.0.1"):
        self.cell = cell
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
                    body = read_tpkt(conn)
                except (socket.timeout, OSError):
                    return
                if body is None:
                    return
                if len(body) > 1 and body[1] == 0xE0:     # COTP CR
                    self._send(conn, tpkt(_COTP_CC))
                    continue
                payload = cotp_payload(body)
                if payload is None:
                    continue
                resp = self._dispatch(parse_s7(payload))
                if resp is not None:
                    self._send(conn, tpkt(cotp_dt(resp)))

    def _dispatch(self, info: dict):
        fn = info.get("function")
        ref = info.get("pdu_ref", 0)
        param = info.get("param", b"")
        if fn == FN_SETUP:
            return s7_ack(ref, setup_param())
        if fn == FN_READ:
            area, db, addr, size = _parse_s7any(param[2:])
            val = self._read(area, db, addr, size)
            data = struct.pack(">BBH", 0xFF, 0x04, len(val) * 8) + val
            return s7_ack(ref, bytes([FN_READ, 0x01]), data)
        if fn == FN_WRITE:
            area, db, addr, size = _parse_s7any(param[2:])
            payload = info.get("data", b"")[4:]   # skip data-item header
            self._write(area, db, addr, payload)
            return s7_ack(ref, bytes([FN_WRITE, 0x01]), bytes([0xFF]))
        if fn == FN_PLC_STOP:
            self.cell.plc_stop()
            return s7_ack(ref, bytes([FN_PLC_STOP]))
        return None

    def _read(self, area, db, addr, size):
        if area == AREA_PA:   # outputs
            byte = 0
            for i, b in enumerate(self.cell.outputs[:8]):
                if b:
                    byte |= 1 << i
            return bytes([byte]) * max(1, size)
        if area == AREA_DB:
            return struct.pack(">H", self.cell.setpoint & 0xFFFF)
        return b"\x00" * max(1, size)

    def _write(self, area, db, addr, payload):
        if area == AREA_PA and payload:           # force outputs
            bits = [(payload[0] >> i) & 1 == 1 for i in range(8)]
            self.cell.write_outputs(addr * 8, bits[:len(self.cell.outputs)])
        elif area == AREA_DB and len(payload) >= 2:   # setpoint
            self.cell.write_setpoint(struct.unpack(">H", payload[:2])[0])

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


# ---------------------------------------------------------------- client ----
class S7Client:
    """S7 engineering station (client). connect() does the COTP handshake and S7
    setup-communication; each operation is a real S7 PDU over TPKT/COTP."""

    def __init__(self, host, port, *, timeout: float = 3.0):
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None
        self._ref = 0
        self.frames = []   # (direction, full TPKT bytes)

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._send(tpkt(_COTP_CR))
        self._read()
        self._service(setup_param())   # S7 setup communication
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
        body = read_tpkt(self._sock)
        if body is not None:
            self.frames.append(("s2c", tpkt(body)))
        return body

    def _ref_next(self):
        self._ref = (self._ref + 1) & 0xFFFF
        return self._ref

    def _service(self, param: bytes, data: bytes = b""):
        before = len(self.frames)
        self._send(tpkt(cotp_dt(s7_job(self._ref_next(), param, data))))
        body = self._read()
        resp = parse_s7(cotp_payload(body)) if body else None
        op = self.frames[before:]
        return {"response": resp, "request_hex": op[0][1].hex(),
                "response_hex": "".join(f[1].hex() for f in op[1:] if f[0] == "s2c")}

    # -- operations --
    def read_var(self, area=AREA_PA, db=0, start=0, size=1):
        return self._service(read_param(area, db, start, size))

    def write_output(self, start_byte=0, value=0xFF):
        return self._service(write_param(AREA_PA, 0, start_byte, 1), write_data(bytes([value])))

    def write_setpoint(self, value):
        return self._service(write_param(AREA_DB, 1, 0, 2), write_data(struct.pack(">H", value & 0xFFFF)))

    def plc_stop(self):
        return self._service(plc_stop_param())

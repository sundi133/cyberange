"""Minimal, real Modbus/TCP - server, client and a process model.

This is a *genuine* implementation of the Modbus/TCP wire protocol (MBAP header
plus the common function codes), built on the standard library (socket, struct,
threading). It is enough to make an OT attack real: a client sends actual
read/write frames to a simulated PLC, the PLC's register/coil state changes, a
tiny process model turns that into a visible physical consequence (a tank
overflows, an alarm trips), and every frame on the wire is captured.

It is deliberately small and safe: loopback only, bounded register space, no
file or network side effects beyond the socket it is told to open.

Function codes implemented: 0x01 read coils, 0x02 read discrete inputs,
0x03 read holding registers, 0x04 read input registers, 0x05 write single coil,
0x06 write single register, 0x0F write multiple coils, 0x10 write multiple
registers. Unsupported codes return a proper Modbus exception response.
"""

from __future__ import annotations

import socket
import struct
import threading

# ------------------------------------------------------------- function codes
READ_COILS = 0x01
READ_DISCRETE_INPUTS = 0x02
READ_HOLDING = 0x03
READ_INPUT_REGS = 0x04
WRITE_SINGLE_COIL = 0x05
WRITE_SINGLE_REG = 0x06
WRITE_MULTI_COILS = 0x0F
WRITE_MULTI_REGS = 0x10

# Modbus exception codes
EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_ADDRESS = 0x02
EXC_ILLEGAL_VALUE = 0x03

MODBUS_PORT = 502


class ModbusError(Exception):
    pass


class ModbusException(ModbusError):
    """A protocol-level exception response (function_code | 0x80)."""
    def __init__(self, function: int, code: int):
        self.function = function
        self.code = code
        super().__init__(f"modbus exception fc=0x{function:02x} code=0x{code:02x}")


# ------------------------------------------------------------------ datastore
class Datastore:
    """The PLC's addressable memory: coils and discrete inputs (bits), holding
    and input registers (16-bit words)."""

    def __init__(self, size: int = 64):
        self.size = size
        self.coils = [False] * size
        self.discrete_inputs = [False] * size
        self.holding = [0] * size
        self.input_regs = [0] * size

    def _check(self, store, addr, count):
        if addr < 0 or count < 1 or addr + count > len(store):
            raise ModbusException(0, EXC_ILLEGAL_ADDRESS)

    def read_bits(self, store, addr, count):
        self._check(store, addr, count)
        return store[addr:addr + count]

    def read_words(self, store, addr, count):
        self._check(store, addr, count)
        return store[addr:addr + count]


# ------------------------------------------------------------------ PDU codec
def _bits_to_bytes(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _bytes_to_bits(raw, count):
    bits = []
    for i in range(count):
        bits.append(bool(raw[i // 8] & (1 << (i % 8))))
    return bits


def handle_pdu(store: Datastore, pdu: bytes, *, on_write=None) -> bytes:
    """Apply a request PDU to the datastore and return the response PDU.

    `on_write(kind, address, values)` is called after any successful write so a
    process model can react. Protocol errors are returned as Modbus exception
    PDUs, never raised to the caller."""
    if not pdu:
        return bytes([0x80, EXC_ILLEGAL_FUNCTION])
    fc = pdu[0]
    try:
        if fc == READ_COILS:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            bits = store.read_bits(store.coils, addr, qty)
            body = _bits_to_bytes(bits)
            return struct.pack(">BB", fc, len(body)) + body
        if fc == READ_DISCRETE_INPUTS:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            bits = store.read_bits(store.discrete_inputs, addr, qty)
            body = _bits_to_bytes(bits)
            return struct.pack(">BB", fc, len(body)) + body
        if fc == READ_HOLDING:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            regs = store.read_words(store.holding, addr, qty)
            return struct.pack(">BB", fc, qty * 2) + b"".join(struct.pack(">H", r) for r in regs)
        if fc == READ_INPUT_REGS:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            regs = store.read_words(store.input_regs, addr, qty)
            return struct.pack(">BB", fc, qty * 2) + b"".join(struct.pack(">H", r) for r in regs)
        if fc == WRITE_SINGLE_COIL:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if val not in (0x0000, 0xFF00):
                raise ModbusException(fc, EXC_ILLEGAL_VALUE)
            store._check(store.coils, addr, 1)
            on = val == 0xFF00
            store.coils[addr] = on
            if on_write:
                on_write("coil", addr, [on])
            return pdu  # echo
        if fc == WRITE_SINGLE_REG:
            addr, val = struct.unpack(">HH", pdu[1:5])
            store._check(store.holding, addr, 1)
            store.holding[addr] = val
            if on_write:
                on_write("register", addr, [val])
            return pdu  # echo
        if fc == WRITE_MULTI_COILS:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            store._check(store.coils, addr, qty)
            bits = _bytes_to_bits(pdu[6:6 + nbytes], qty)
            for i, b in enumerate(bits):
                store.coils[addr + i] = b
            if on_write:
                on_write("coil", addr, bits)
            return struct.pack(">BHH", fc, addr, qty)
        if fc == WRITE_MULTI_REGS:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            store._check(store.holding, addr, qty)
            vals = list(struct.unpack(">" + "H" * qty, pdu[6:6 + nbytes]))
            for i, v in enumerate(vals):
                store.holding[addr + i] = v
            if on_write:
                on_write("register", addr, vals)
            return struct.pack(">BHH", fc, addr, qty)
        raise ModbusException(fc, EXC_ILLEGAL_FUNCTION)
    except ModbusException as exc:
        return bytes([fc | 0x80, exc.code])
    except (struct.error, IndexError):
        return bytes([fc | 0x80, EXC_ILLEGAL_VALUE])


def frame(txn: int, unit: int, pdu: bytes) -> bytes:
    """Wrap a PDU in an MBAP header -> a full Modbus/TCP ADU."""
    return struct.pack(">HHHB", txn & 0xFFFF, 0, len(pdu) + 1, unit & 0xFF) + pdu


def unframe(adu: bytes) -> tuple[int, int, bytes]:
    txn, proto, length, unit = struct.unpack(">HHHB", adu[:7])
    return txn, unit, adu[7:7 + (length - 1)]


# ---------------------------------------------------------------- server ----
class ModbusServer:
    """A threaded Modbus/TCP server bound to loopback, backed by a Datastore (or
    a ProcessModel). Use start() to get the ephemeral port, stop() to tear down.
    """

    def __init__(self, store: Datastore, *, on_write=None, host: str = "127.0.0.1"):
        self.store = store
        self.on_write = on_write
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()

    def start(self) -> tuple[str, int]:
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
                    header = _recvn(conn, 7)
                except (socket.timeout, ConnectionError, OSError):
                    return
                if not header:
                    return
                _, proto, length, unit = struct.unpack(">HHHB", header)
                try:
                    pdu = _recvn(conn, length - 1)
                except (socket.timeout, ConnectionError, OSError):
                    return
                resp_pdu = handle_pdu(self.store, pdu, on_write=self.on_write)
                txn = struct.unpack(">H", header[:2])[0]
                try:
                    conn.sendall(frame(txn, unit, resp_pdu))
                except OSError:
                    return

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


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf if buf else b""
        buf += chunk
    return buf


# ---------------------------------------------------------------- client ----
class ModbusClient:
    """A real Modbus/TCP client. Each call returns the decoded result plus the
    exact request and response bytes on the wire, so callers can capture them."""

    def __init__(self, host: str, port: int, *, unit: int = 1, timeout: float = 3.0):
        self.host, self.port, self.unit, self.timeout = host, port, unit, timeout
        self._sock = None
        self._txn = 0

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

    def _txn_id(self):
        self._txn = (self._txn + 1) & 0xFFFF
        return self._txn

    def _exchange(self, pdu: bytes):
        txn = self._txn_id()
        req = frame(txn, self.unit, pdu)
        self._sock.sendall(req)
        header = _recvn(self._sock, 7)
        if len(header) < 7:
            raise ModbusError("short/closed response")
        length = struct.unpack(">H", header[4:6])[0]
        body = _recvn(self._sock, length - 1)
        resp = header + body
        resp_pdu = body
        if resp_pdu and resp_pdu[0] & 0x80:
            code = resp_pdu[1] if len(resp_pdu) > 1 else 0
            raise ModbusException(resp_pdu[0] & 0x7F, code)
        return resp_pdu, req, resp

    # -- reads --
    def read_coils(self, address: int, count: int):
        pdu, req, resp = self._exchange(struct.pack(">BHH", READ_COILS, address, count))
        nbytes = pdu[1]
        return _bytes_to_bits(pdu[2:2 + nbytes], count), req, resp

    def read_holding(self, address: int, count: int):
        pdu, req, resp = self._exchange(struct.pack(">BHH", READ_HOLDING, address, count))
        nbytes = pdu[1]
        regs = list(struct.unpack(">" + "H" * (nbytes // 2), pdu[2:2 + nbytes]))
        return regs, req, resp

    def write_coil(self, address: int, on: bool):
        val = 0xFF00 if on else 0x0000
        _, req, resp = self._exchange(struct.pack(">BHH", WRITE_SINGLE_COIL, address, val))
        return bool(on), req, resp

    def write_register(self, address: int, value: int):
        _, req, resp = self._exchange(struct.pack(">BHH", WRITE_SINGLE_REG, address, value & 0xFFFF))
        return value, req, resp

    def write_registers(self, address: int, values: list[int]):
        qty = len(values)
        body = struct.pack(">BHHB", WRITE_MULTI_REGS, address, qty, qty * 2)
        body += b"".join(struct.pack(">H", v & 0xFFFF) for v in values)
        _, req, resp = self._exchange(body)
        return values, req, resp

    def write_coils(self, address: int, bits: list[bool]):
        qty = len(bits)
        raw = _bits_to_bytes(bits)
        body = struct.pack(">BHHB", WRITE_MULTI_COILS, address, qty, len(raw)) + raw
        _, req, resp = self._exchange(body)
        return bits, req, resp


# ------------------------------------------------------------ process models
# A point map ties human names to Modbus addresses, plus a physics step() so a
# write has a visible consequence (the thing that makes an OT attack "land").
class ProcessModel:
    def __init__(self):
        self.store = Datastore(size=32)
        self.writes = []  # (kind, address, values) captured for detection/telemetry

    def on_write(self, kind, address, values):
        self.writes.append((kind, address, values))

    def writes_summary(self) -> list[dict]:
        return [{"kind": k, "address": a, "values": v} for (k, a, v) in self.writes]

    def points(self) -> dict:
        raise NotImplementedError

    def step(self, ticks: int = 1):
        raise NotImplementedError

    def snapshot(self) -> dict:
        """Human-readable state for telemetry/HMI."""
        s = self.store
        out = {}
        for name, (kind, addr) in self.points().items():
            if kind == "coil":
                out[name] = bool(s.coils[addr])
            elif kind == "discrete":
                out[name] = bool(s.discrete_inputs[addr])
            elif kind == "holding":
                out[name] = s.holding[addr]
            elif kind == "input":
                out[name] = s.input_regs[addr]
        return out


class WaterPlantModel(ProcessModel):
    """A pumped tank: a pump (coil 0) and discharge valve (coil 1) move the level
    (holding 0, %). Inflow/outflow and a high-level setpoint (holding 1) govern
    it; a high-level alarm (discrete 0) trips at >= 90%. Forcing the pump on and
    the valve shut drives the tank to overflow - a real, visible consequence."""

    PUMP, VALVE = 0, 1
    LEVEL, SETPOINT, PUMP_SPEED, INFLOW, OUTFLOW = 0, 1, 2, 3, 4
    HIGH_ALARM, LOW_ALARM = 0, 1

    def __init__(self):
        super().__init__()
        s = self.store
        s.coils[self.PUMP] = True
        s.coils[self.VALVE] = True
        s.holding[self.LEVEL] = 45
        s.holding[self.SETPOINT] = 60
        s.holding[self.PUMP_SPEED] = 50
        s.holding[self.INFLOW] = 20
        s.holding[self.OUTFLOW] = 22
        self.step(1)

    def points(self):
        return {
            "pump_run": ("coil", self.PUMP),
            "discharge_valve": ("coil", self.VALVE),
            "tank_level_pct": ("holding", self.LEVEL),
            "level_setpoint_pct": ("holding", self.SETPOINT),
            "pump_speed_pct": ("holding", self.PUMP_SPEED),
            "high_level_alarm": ("discrete", self.HIGH_ALARM),
            "low_level_alarm": ("discrete", self.LOW_ALARM),
        }

    def step(self, ticks: int = 1):
        s = self.store
        for _ in range(max(1, ticks)):
            level = s.holding[self.LEVEL]
            inflow = s.holding[self.INFLOW] * (s.holding[self.PUMP_SPEED] / 50.0) if s.coils[self.PUMP] else 0
            outflow = s.holding[self.OUTFLOW] if s.coils[self.VALVE] else 0
            level = level + (inflow - outflow) * 0.5
            level = max(0, min(100, round(level)))
            s.holding[self.LEVEL] = level
            s.discrete_inputs[self.HIGH_ALARM] = level >= 90
            s.discrete_inputs[self.LOW_ALARM] = level <= 10


def make_model(name: str) -> ProcessModel:
    name = (name or "water").lower()
    if name in ("water", "wastewater"):
        return WaterPlantModel()
    # Default to the water model; other sectors reuse it as a generic process.
    return WaterPlantModel()

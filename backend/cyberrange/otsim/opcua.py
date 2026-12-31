"""Minimal, real OPC-UA binary (opc.tcp) - server, client and a process model.

OPC-UA is the convergence protocol of modern OT/IIoT: SCADA, historians and
MES all speak it. Its security is optional, and the field-reality attack is a
server left on **SecurityPolicy#None with anonymous access** - an attacker opens
a secure channel with no certificate and no credentials and then Reads every
node (full process disclosure) or Writes a command node to drive an actuator.

This implements the genuine OPC-UA TCP wire protocol on the standard library:
the message framing (HEL/ACK handshake, OPN OpenSecureChannel, MSG, CLO), the
OPC-UA binary encoding (UInt32/String/ByteString/NodeId/Variant/StatusCode), and
the Read and Write services. The server models a pump-station address space; a
Write to a command node moves the process. Because the channel is None, no
cryptographic material is required - which is exactly the vulnerability being
demonstrated. Every byte is captured and dissects as OPC-UA (TCP port 4840).

Loopback only, bounded, no side effects beyond the socket.
"""

from __future__ import annotations

import socket
import struct
import threading

OPCUA_PORT = 4840
SECURITY_POLICY_NONE = "http://opcfoundation.org/UA/SecurityPolicy#None"

# Well-known ns=0 numeric NodeIds for the binary-encoded service messages.
ID_OPEN_SECURE_CHANNEL_REQ = 446
ID_OPEN_SECURE_CHANNEL_RESP = 449
ID_CLOSE_SECURE_CHANNEL_REQ = 452
ID_READ_REQ = 631
ID_READ_RESP = 634
ID_WRITE_REQ = 673
ID_WRITE_RESP = 676

# Variant built-in type ids (subset we use).
VT_BOOLEAN = 1
VT_INT32 = 6
VT_FLOAT = 10
VT_STRING = 12

# StatusCodes
STATUS_GOOD = 0x00000000
STATUS_BAD_NODE_UNKNOWN = 0x80340000


class OpcUaError(Exception):
    pass


# ------------------------------------------------------------ binary codec ---
def enc_u32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def enc_i32(v: int) -> bytes:
    return struct.pack("<i", v)


def enc_string(s: str | None) -> bytes:
    if s is None:
        return enc_i32(-1)
    raw = s.encode()
    return enc_i32(len(raw)) + raw


def dec_string(buf: bytes, off: int) -> tuple[str | None, int]:
    (ln,) = struct.unpack_from("<i", buf, off)
    off += 4
    if ln < 0:
        return None, off
    return buf[off:off + ln].decode(errors="replace"), off + ln


def enc_bytestring(b: bytes | None) -> bytes:
    if b is None:
        return enc_i32(-1)
    return enc_i32(len(b)) + b


def enc_nodeid_numeric(identifier: int, ns: int = 0) -> bytes:
    """Numeric NodeId. Uses the compact encodings where possible."""
    if ns == 0 and identifier < 256:
        return bytes([0x00, identifier & 0xFF])            # two-byte
    if ns < 256 and identifier < 65536:
        return bytes([0x01, ns & 0xFF]) + struct.pack("<H", identifier)  # four-byte
    return bytes([0x02]) + struct.pack("<HI", ns, identifier)            # numeric


def enc_nodeid_string(ident: str, ns: int = 1) -> bytes:
    return bytes([0x03]) + struct.pack("<H", ns) + enc_string(ident)


def dec_nodeid(buf: bytes, off: int):
    enc = buf[off]
    off += 1
    if enc == 0x00:
        return ("i", 0, buf[off]), off + 1
    if enc == 0x01:
        ns = buf[off]
        (ident,) = struct.unpack_from("<H", buf, off + 1)
        return ("i", ns, ident), off + 3
    if enc == 0x02:
        ns, ident = struct.unpack_from("<HI", buf, off)
        return ("i", ns, ident), off + 6
    if enc == 0x03:
        (ns,) = struct.unpack_from("<H", buf, off)
        off += 2
        s, off = dec_string(buf, off)
        return ("s", ns, s), off
    raise OpcUaError(f"unsupported NodeId encoding 0x{enc:02x}")


def enc_variant(type_id: int, value) -> bytes:
    out = bytes([type_id])
    if type_id == VT_BOOLEAN:
        out += bytes([1 if value else 0])
    elif type_id == VT_INT32:
        out += enc_i32(int(value))
    elif type_id == VT_FLOAT:
        out += struct.pack("<f", float(value))
    elif type_id == VT_STRING:
        out += enc_string(str(value))
    else:
        raise OpcUaError(f"unsupported Variant type {type_id}")
    return out


def dec_variant(buf: bytes, off: int):
    type_id = buf[off]
    off += 1
    if type_id == VT_BOOLEAN:
        return bool(buf[off]), off + 1
    if type_id == VT_INT32:
        (v,) = struct.unpack_from("<i", buf, off)
        return v, off + 4
    if type_id == VT_FLOAT:
        (v,) = struct.unpack_from("<f", buf, off)
        return v, off + 4
    if type_id == VT_STRING:
        return dec_string(buf, off)
    raise OpcUaError(f"unsupported Variant type {type_id}")


# -------------------------------------------------------------- framing ------
def message(msg_type: bytes, body: bytes, *, is_final: bytes = b"F") -> bytes:
    """Wrap a message body (everything after the 8-byte header) with the OPC-UA
    message header: 3-byte type, 1-byte chunk flag, UInt32 total size."""
    total = 8 + len(body)
    return msg_type + is_final + enc_u32(total) + body


def read_message(conn) -> tuple[bytes, bytes]:
    """Read one OPC-UA TCP message. Returns (msg_type, body_after_header)."""
    head = _recvn(conn, 8)
    if len(head) < 8:
        raise OpcUaError("connection closed")
    msg_type = head[:3]
    (total,) = struct.unpack("<I", head[4:8])
    body = _recvn(conn, total - 8) if total > 8 else b""
    return msg_type, body


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def hello(endpoint_url: str) -> bytes:
    body = (enc_u32(0) + enc_u32(65536) + enc_u32(65536)
            + enc_u32(0) + enc_u32(0) + enc_string(endpoint_url))
    return message(b"HEL", body)


def ack() -> bytes:
    body = enc_u32(0) + enc_u32(65536) + enc_u32(65536) + enc_u32(0) + enc_u32(0)
    return message(b"ACK", body)


def _secure_body(channel_id, token_id, seq, req_id, type_id, struct_bytes, *,
                 asymmetric=False):
    """Build an OPN/MSG body: security header + sequence header + (typeid+struct)."""
    out = enc_u32(channel_id)
    if asymmetric:
        out += enc_string(SECURITY_POLICY_NONE) + enc_bytestring(None) + enc_bytestring(None)
    else:
        out += enc_u32(token_id)
    out += enc_u32(seq) + enc_u32(req_id)
    out += enc_nodeid_numeric(type_id) + struct_bytes
    return out


def _parse_secure(body, *, asymmetric=False):
    """Return (channel_id, token_id, seq, req_id, type_nodeid, rest_offset, body)."""
    off = 0
    (channel_id,) = struct.unpack_from("<I", body, off)
    off += 4
    token_id = 0
    if asymmetric:
        _, off = dec_string(body, off)       # policy uri
        _, off = _skip_bytestring(body, off)  # sender cert
        _, off = _skip_bytestring(body, off)  # receiver thumbprint
    else:
        (token_id,) = struct.unpack_from("<I", body, off)
        off += 4
    seq, req_id = struct.unpack_from("<II", body, off)
    off += 8
    type_nid, off = dec_nodeid(body, off)
    return channel_id, token_id, seq, req_id, type_nid, off


def _skip_bytestring(buf, off):
    (ln,) = struct.unpack_from("<i", buf, off)
    off += 4
    if ln < 0:
        return None, off
    return buf[off:off + ln], off + ln


# ------------------------------------------------------------- process -------
class PumpStationAddressSpace:
    """An OPC-UA address space for a pump station. Nodes are keyed by their
    string identifier (ns=1). Writing a command node moves the process."""

    def __init__(self):
        # id -> [type_id, value, writable, is_command]
        self.nodes = {
            "Pump/Run": [VT_BOOLEAN, True, True, True],
            "Valve/Open": [VT_BOOLEAN, True, True, True],
            "Tank/Level": [VT_FLOAT, 45.0, False, False],
            "Pump/Speed": [VT_INT32, 50, True, True],
            "Station/Name": [VT_STRING, "PS-1", False, False],
        }
        self.writes = []   # (node_id, value, authenticated)
        self.step(1)

    def read(self, node_id: str):
        n = self.nodes.get(node_id)
        if n is None:
            return None, STATUS_BAD_NODE_UNKNOWN
        return (n[0], n[1]), STATUS_GOOD

    def write(self, node_id: str, type_id: int, value, *, authenticated: bool):
        n = self.nodes.get(node_id)
        if n is None:
            return STATUS_BAD_NODE_UNKNOWN
        n[1] = value
        self.writes.append((node_id, value, authenticated))
        return STATUS_GOOD

    def step(self, ticks: int = 1):
        for _ in range(max(1, ticks)):
            pump = self.nodes["Pump/Run"][1]
            valve = self.nodes["Valve/Open"][1]
            speed = self.nodes["Pump/Speed"][1]
            inflow = (20 * (speed / 50.0)) if pump else 0
            outflow = 22 if valve else 0
            lvl = self.nodes["Tank/Level"][1] + (inflow - outflow) * 0.5
            self.nodes["Tank/Level"][1] = round(max(0.0, min(100.0, lvl)), 1)

    def snapshot(self) -> dict:
        lvl = self.nodes["Tank/Level"][1]
        return {
            "pump_run": bool(self.nodes["Pump/Run"][1]),
            "discharge_valve": bool(self.nodes["Valve/Open"][1]),
            "tank_level_pct": lvl,
            "pump_speed_pct": self.nodes["Pump/Speed"][1],
            "high_level_alarm": lvl >= 90,
            "low_level_alarm": lvl <= 10,
        }


# -------------------------------------------------------------- server -------
class OpcUaServer:
    """A threaded OPC-UA TCP server on loopback, SecurityPolicy None.

    `require_auth` models a hardened server that refuses Writes without a
    (modelled) authenticated session; the default False is the insecure,
    anonymous, None configuration that the attack targets. `on_write` is called
    for each Write so a process model / detector can react."""

    def __init__(self, space: PumpStationAddressSpace, *, require_auth: bool = False,
                 on_write=None, host: str = "127.0.0.1"):
        self.space = space
        self.require_auth = require_auth
        self.on_write = on_write
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._next_channel = 1000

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
        channel_id = 0
        token_id = 7
        with conn:
            while not self._stop.is_set():
                try:
                    mtype, body = read_message(conn)
                except (OpcUaError, socket.timeout, OSError):
                    return
                if mtype == b"HEL":
                    conn.sendall(ack())
                elif mtype == b"OPN":
                    cid, _, seq, req_id, _, off = _parse_secure(body, asymmetric=True)
                    self._next_channel += 1
                    channel_id = self._next_channel
                    resp = self._open_channel_resp(channel_id, token_id, seq, req_id)
                    conn.sendall(resp)
                elif mtype == b"MSG":
                    cid, tid, seq, req_id, type_nid, off = _parse_secure(body)
                    reply = self._dispatch(type_nid, body, off, channel_id, token_id, seq, req_id)
                    if reply is not None:
                        conn.sendall(reply)
                elif mtype == b"CLO":
                    return

    def _open_channel_resp(self, channel_id, token_id, seq, req_id):
        # OpenSecureChannelResponse: responseHeader(timestamp u64, reqHandle u32,
        # serviceResult u32, diag(0x00), stringTable(0), additional(null nodeid+0))
        # then serverProtocolVersion u32, securityToken(channelId, tokenId,
        # createdAt u64, revisedLifetime u32), serverNonce(bytestring null)
        rh = struct.pack("<Q", 0) + enc_u32(0) + enc_u32(STATUS_GOOD) + bytes([0x00]) \
            + enc_i32(0) + enc_nodeid_numeric(0) + bytes([0x00])
        token = enc_u32(channel_id) + enc_u32(token_id) + struct.pack("<Q", 0) + enc_u32(3600000)
        struct_bytes = rh + enc_u32(0) + token + enc_bytestring(None)
        body = _secure_body(channel_id, token_id, seq, req_id,
                            ID_OPEN_SECURE_CHANNEL_RESP, struct_bytes, asymmetric=True)
        return message(b"OPN", body)

    def _dispatch(self, type_nid, body, off, channel_id, token_id, seq, req_id):
        ident = type_nid[2]
        if ident == ID_READ_REQ:
            return self._read_resp(body, off, channel_id, token_id, seq, req_id)
        if ident == ID_WRITE_REQ:
            return self._write_resp(body, off, channel_id, token_id, seq, req_id)
        if ident == ID_CLOSE_SECURE_CHANNEL_REQ:
            return None
        return None

    @staticmethod
    def _skip_request_header(buf, off):
        # authToken(nodeid), timestamp(u64), requestHandle(u32),
        # returnDiagnostics(u32), auditEntryId(string), timeoutHint(u32),
        # additionalHeader(nodeid + encodingByte)
        _, off = dec_nodeid(buf, off)
        off += 8 + 4 + 4
        _, off = dec_string(buf, off)
        off += 4
        _, off = dec_nodeid(buf, off)
        off += 1
        return off

    def _response_header(self):
        return (struct.pack("<Q", 0) + enc_u32(0) + enc_u32(STATUS_GOOD) + bytes([0x00])
                + enc_i32(0) + enc_nodeid_numeric(0) + bytes([0x00]))

    def _read_resp(self, body, off, channel_id, token_id, seq, req_id):
        off = self._skip_request_header(body, off)
        # maxAge(double), timestampsToReturn(u32), nodesToRead array
        off += 8 + 4
        (count,) = struct.unpack_from("<i", body, off)
        off += 4
        results = b""
        n = max(0, count)
        for _ in range(n):
            nid, off = dec_nodeid(body, off)
            (attr_id,) = struct.unpack_from("<i", body, off)
            off += 4
            _, off = dec_string(body, off)   # indexRange
            off += 2                          # dataEncoding QualifiedName: namespaceIndex
            _, off = dec_string(body, off)   # dataEncoding QualifiedName: name
            node_key = nid[2]
            val, status = self.space.read(node_key)
            if status == STATUS_GOOD:
                # DataValue: encodingMask 0x01 (value present) + Variant
                results += bytes([0x01]) + enc_variant(val[0], val[1])
            else:
                results += bytes([0x02]) + enc_u32(status)  # status present
        struct_bytes = self._response_header() + enc_i32(n) + results + enc_i32(0)
        body_out = _secure_body(channel_id, token_id, seq, req_id, ID_READ_RESP, struct_bytes)
        return message(b"MSG", body_out)

    def _write_resp(self, body, off, channel_id, token_id, seq, req_id):
        off = self._skip_request_header(body, off)
        (count,) = struct.unpack_from("<i", body, off)
        off += 4
        statuses = b""
        n = max(0, count)
        for _ in range(n):
            nid, off = dec_nodeid(body, off)
            (attr_id,) = struct.unpack_from("<i", body, off)
            off += 4
            _, off = dec_string(body, off)       # indexRange
            # DataValue: encodingMask + Variant
            mask = body[off]
            off += 1
            value, off = dec_variant(body, off)
            type_id = self.space.nodes.get(nid[2], [VT_INT32])[0]
            if self.require_auth:
                statuses += enc_u32(0x80200000)  # BadUserAccessDenied-ish
            else:
                st = self.space.write(nid[2], type_id, value, authenticated=False)
                if self.on_write:
                    self.on_write(nid[2], value, False)
                statuses += enc_u32(st)
        struct_bytes = self._response_header() + enc_i32(n) + statuses + enc_i32(0)
        body_out = _secure_body(channel_id, token_id, seq, req_id, ID_WRITE_RESP, struct_bytes)
        return message(b"MSG", body_out)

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


# -------------------------------------------------------------- client -------
class OpcUaClient:
    """A real OPC-UA TCP client. Opens the channel (None policy) and issues
    Read/Write services. Each call returns the decoded result plus wire bytes."""

    def __init__(self, host: str, port: int, *, timeout: float = 3.0):
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None
        self._channel = 0
        self._token = 0
        self._seq = 0
        self._req = 0
        self.frames = []

    def _seq_next(self):
        self._seq += 1
        self._req += 1
        return self._seq, self._req

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        hel = hello(f"opc.tcp://{self.host}:{self.port}")
        self._sock.sendall(hel)
        self.frames.append(("c2s", hel))
        mtype, body = read_message(self._sock)
        self.frames.append(("s2c", message(mtype, body)))
        # OpenSecureChannel (asymmetric, None policy)
        seq, req = self._seq_next()
        rh = self._request_header()
        # clientProtocolVersion u32, requestType u32(0=Issue),
        # securityMode u32(1=None), clientNonce bytestring, reqLifetime u32
        osc = rh + enc_u32(0) + enc_u32(0) + enc_u32(1) + enc_bytestring(None) + enc_u32(3600000)
        opn_body = _secure_body(0, 0, seq, req, ID_OPEN_SECURE_CHANNEL_REQ, osc, asymmetric=True)
        opn = message(b"OPN", opn_body)
        self._sock.sendall(opn)
        self.frames.append(("c2s", opn))
        mtype, body = read_message(self._sock)
        self.frames.append(("s2c", message(mtype, body)))
        cid, _, _, _, _, off = _parse_secure(body, asymmetric=True)
        # parse response header + protocolVersion to reach the security token
        off = self._skip_response_header(body, off)
        off += 4  # serverProtocolVersion
        self._channel, self._token = struct.unpack_from("<II", body, off)
        return {"channel_id": self._channel, "token_id": self._token}, opn, message(mtype, body)

    @staticmethod
    def _skip_response_header(buf, off):
        off += 8 + 4 + 4 + 1   # timestamp, handle, serviceResult, diag(0x00)
        (st_len,) = struct.unpack_from("<i", buf, off)  # stringTable
        off += 4
        for _ in range(max(0, st_len)):
            _, off = dec_string(buf, off)
        _, off = dec_nodeid(buf, off)   # additionalHeader nodeid
        off += 1                         # encoding byte
        return off

    def _request_header(self):
        # authToken(null nodeid), timestamp u64, requestHandle u32,
        # returnDiagnostics u32, auditEntryId string(null), timeoutHint u32,
        # additionalHeader(null nodeid + encoding byte)
        self._req += 1
        return (enc_nodeid_numeric(0) + struct.pack("<Q", 0) + enc_u32(self._req)
                + enc_u32(0) + enc_string(None) + enc_u32(10000)
                + enc_nodeid_numeric(0) + bytes([0x00]))

    def read(self, node_ids):
        if isinstance(node_ids, str):
            node_ids = [node_ids]
        seq, req = self._seq_next()
        rh = self._request_header()
        body_struct = rh + struct.pack("<d", 0.0) + enc_u32(0) + enc_i32(len(node_ids))
        for nid in node_ids:
            body_struct += (enc_nodeid_string(nid) + enc_i32(13)  # attribute 13 = Value
                            + enc_string(None)                     # indexRange (null)
                            + struct.pack("<H", 0) + enc_string(None))  # dataEncoding QualifiedName
        msg_body = _secure_body(self._channel, self._token, seq, req, ID_READ_REQ, body_struct)
        req_bytes = message(b"MSG", msg_body)
        self._sock.sendall(req_bytes)
        mtype, body = read_message(self._sock)
        resp_bytes = message(mtype, body)
        self.frames.append(("c2s", req_bytes))
        self.frames.append(("s2c", resp_bytes))
        values = self._parse_read_resp(body)
        return {"nodes": node_ids, "values": values}, req_bytes, resp_bytes

    def _parse_read_resp(self, body):
        _, _, _, _, _, off = _parse_secure(body)
        off = self._skip_response_header(body, off)
        (count,) = struct.unpack_from("<i", body, off)
        off += 4
        out = []
        for _ in range(max(0, count)):
            mask = body[off]
            off += 1
            if mask & 0x01:
                val, off = dec_variant(body, off)
                out.append(val)
            elif mask & 0x02:
                (st,) = struct.unpack_from("<I", body, off)
                off += 4
                out.append({"status": st})
        return out

    def write(self, node_id: str, type_id: int, value):
        seq, req = self._seq_next()
        rh = self._request_header()
        body_struct = rh + enc_i32(1)
        body_struct += (enc_nodeid_string(node_id) + enc_i32(13) + enc_string(None)
                        + bytes([0x01]) + enc_variant(type_id, value))
        msg_body = _secure_body(self._channel, self._token, seq, req, ID_WRITE_REQ, body_struct)
        req_bytes = message(b"MSG", msg_body)
        self._sock.sendall(req_bytes)
        mtype, body = read_message(self._sock)
        resp_bytes = message(mtype, body)
        self.frames.append(("c2s", req_bytes))
        self.frames.append(("s2c", resp_bytes))
        status = self._parse_write_resp(body)
        return {"node": node_id, "status": status, "good": status == STATUS_GOOD}, req_bytes, resp_bytes

    def _parse_write_resp(self, body):
        _, _, _, _, _, off = _parse_secure(body)
        off = self._skip_response_header(body, off)
        (count,) = struct.unpack_from("<i", body, off)
        off += 4
        if count > 0:
            (st,) = struct.unpack_from("<I", body, off)
            return st
        return STATUS_GOOD

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

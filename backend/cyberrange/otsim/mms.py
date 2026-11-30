"""Minimal, real IEC 61850 MMS (ISO 9506) over TPKT/COTP - controlled station,
controlling station and a substation model.

MMS is IEC 61850's client/server control stack (the companion to GOOSE), and the
protocol CRASHOVERRIDE/Industroyer used to command breakers. Its control
primitive is an **MMS Write to a control object's `Oper` attribute** (e.g.
`SubstationIED/XCBR1$CO$Pos$Oper`, `ctlVal` = open/close) - a *direct-operate* -
which drives the breaker. This implements a correct subset:

- **TPKT (RFC 1006)** + **COTP (ISO 8073)** on TCP **port 102**: the real
  CR/CC connection handshake and DT data TPDUs. These dissect as COTP in
  Wireshark.
- A compact **OSI session / presentation / ACSE** association (associate ->
  services -> the MMS layer runs on top).
- Real **MMS ASN.1-BER service PDUs**: initiate, getNameList (enumerate the
  model), Read (read a data attribute), and Write (operate a control object).
- A substation model where an MMS Write to a breaker's `Oper.ctlVal` opens the
  line and de-energizes the bus (loss of availability).

Standard library only, loopback only, bounded. The transport (TPKT/COTP) and the
MMS service PDUs are the attack-carrying parts and are faithful; the OSI
session/presentation/ACSE association is deliberately minimal (full interop with
arbitrary IED stacks such as libiec61850 is a later hardening item).
"""

from __future__ import annotations

import socket
import struct
import threading

MMS_PORT = 102


class MmsError(Exception):
    pass


# -------------------------------------------------------------- BER helpers --
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def enc_int(tag: int, n: int) -> bytes:
    if n == 0:
        return tlv(tag, b"\x00")
    v = b""
    m = n
    while m:
        v = bytes([m & 0xFF]) + v
        m >>= 8
    if v[0] & 0x80:
        v = b"\x00" + v
    return tlv(tag, v)


def enc_bool(tag: int, b: bool) -> bytes:
    return tlv(tag, b"\xff" if b else b"\x00")


def enc_str(tag: int, s: str) -> bytes:
    return tlv(tag, s.encode())


def read_tlv(buf: bytes, off: int):
    tag = buf[off]
    off += 1
    length = buf[off]
    off += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, buf[off:off + length], off + length


# --------------------------------------------------------- TPKT + COTP ------
def tpkt(payload: bytes) -> bytes:
    return bytes([0x03, 0x00]) + struct.pack(">H", 4 + len(payload)) + payload


# COTP connection request / confirm (class 0, with TPDU-size + TSAPs).
_COTP_CR = bytes.fromhex("11e000000001" + "00" + "c0010a" + "c1020001" + "c2020001")
_COTP_CC = bytes.fromhex("11d000010001" + "00" + "c0010a" + "c1020001" + "c2020001")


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


def cotp_payload(tpkt_body: bytes):
    """Return the user data carried by a COTP DT TPDU, or None for CR/CC."""
    if not tpkt_body:
        return None
    li = tpkt_body[0]
    code = tpkt_body[1]
    if code == 0xF0:              # DT
        return tpkt_body[3:]
    return None                   # CR/CC/other


# ---------------------------------------- OSI session/presentation wrapper --
# Compact session (give-tokens + data-transfer) + presentation user-data that
# carries the MMS PDU. Both ends share this framing.
_SESSION_DT = bytes([0x01, 0x00, 0x01, 0x00])   # GT (give tokens) + DT (data transfer)


def pres_wrap(mms_pdu: bytes, context_id: int = 3) -> bytes:
    # Fully-encoded-data: [APPLICATION 1] SEQ OF PDV-list { context-id, [0] mms }
    pdv = enc_int(0x02, context_id) + tlv(0xA0, mms_pdu)
    return _SESSION_DT + tlv(0x61, tlv(0x30, pdv))


def pres_unwrap(data: bytes) -> bytes | None:
    # Strip the session DT prefix and the presentation fully-encoded-data.
    if data[:4] != _SESSION_DT:
        # Association PDUs (initiate) carry the MMS directly after the prefix.
        body = data
    else:
        body = data[4:]
    off = 0
    # Expect [APPLICATION 1] (0x61) -> SEQ (0x30) -> int + [0] mms
    try:
        tag, val, _ = read_tlv(body, off)
        if tag != 0x61:
            return None
        tag, seqv, _ = read_tlv(val, 0)
        o = 0
        _, _, o = read_tlv(seqv, o)        # context id
        tag, mms, _ = read_tlv(seqv, o)    # [0] mms
        return mms
    except (IndexError, ValueError):
        return None


# ------------------------------------------------------------- MMS PDUs -----
# MMS PDU CHOICE context tags
MMS_CONFIRMED_REQ = 0xA0
MMS_CONFIRMED_RESP = 0xA1
MMS_INITIATE_REQ = 0xA8
MMS_INITIATE_RESP = 0xA9
# ConfirmedServiceRequest/Response CHOICE tags
SVC_GETNAMELIST = 0xA1   # [1]
SVC_READ = 0xA4          # [4]
SVC_WRITE = 0xA5         # [5]


def initiate_request() -> bytes:
    detail = (enc_int(0x80, 0xFFFF) + enc_int(0x81, 5) + enc_int(0x82, 5) +
              enc_int(0x83, 10) +
              tlv(0xA4, enc_int(0x80, 1) + tlv(0x81, b"\x03\x05\xf1\x00") +
                  tlv(0x82, b"\x0c\x03\x6e\x85\x18\x00\x30\x00\x00\x79\xef\x18")))
    return tlv(MMS_INITIATE_REQ, detail)


def initiate_response() -> bytes:
    detail = (enc_int(0x80, 0xFFFF) + enc_int(0x81, 5) + enc_int(0x82, 5) +
              enc_int(0x83, 10) +
              tlv(0xA4, enc_int(0x80, 1) + tlv(0x81, b"\x03\x05\xf1\x00") +
                  tlv(0x82, b"\x0c\x03\x6e\x85\x18\x00\x30\x00\x00\x79\xef\x18")))
    return tlv(MMS_INITIATE_RESP, detail)


def _object_name(domain: str, item: str) -> bytes:
    # ObjectName ::= domain-specific [1] SEQUENCE { domainId, itemId }
    return tlv(0xA1, enc_str(0x1A, domain) + enc_str(0x1A, item))


def _variable_spec(domain: str, item: str) -> bytes:
    # VariableSpecification ::= name [0] ObjectName
    return tlv(0xA0, _object_name(domain, item))


def confirmed_request(invoke_id: int, svc_tag: int, svc_body: bytes) -> bytes:
    return tlv(MMS_CONFIRMED_REQ, enc_int(0x02, invoke_id) + tlv(svc_tag, svc_body))


def confirmed_response(invoke_id: int, svc_tag: int, svc_body: bytes) -> bytes:
    return tlv(MMS_CONFIRMED_RESP, enc_int(0x02, invoke_id) + tlv(svc_tag, svc_body))


def read_request(invoke_id: int, domain: str, item: str) -> bytes:
    # Read-Request ::= variableAccessSpecification [1] listOfVariable [0] SEQ OF
    spec = tlv(0xA1, tlv(0xA0, _variable_spec(domain, item)))
    return confirmed_request(invoke_id, SVC_READ, spec)


def write_oper_request(invoke_id: int, domain: str, item: str, ctl_val: bool) -> bytes:
    # Write-Request ::= { variableAccessSpecification [0], listOfData [0] }
    spec = tlv(0xA0, tlv(0xA0, _variable_spec(domain, item)))
    # Data ::= structure [2] { ctlVal BOOLEAN [3], ... } - ctlVal is what matters.
    oper = tlv(0xA2, enc_bool(0x83, ctl_val))
    data = tlv(0xA0, oper)
    return confirmed_request(invoke_id, SVC_WRITE, spec + data)


def getnamelist_request(invoke_id: int, domain: str) -> bytes:
    # GetNameList-Request ::= { objectClass [0], objectScope [1] domainSpecific }
    body = tlv(0xA0, enc_int(0x80, 0)) + tlv(0xA1, enc_str(0x81, domain))
    return confirmed_request(invoke_id, SVC_GETNAMELIST, body)


def parse_mms(pdu: bytes) -> dict:
    tag, body, _ = read_tlv(pdu, 0)
    out = {"pdu_tag": tag}
    if tag in (MMS_CONFIRMED_REQ, MMS_CONFIRMED_RESP):
        o = 0
        t, inv, o = read_tlv(body, o)
        out["invoke_id"] = int.from_bytes(inv, "big")
        svc_tag, svc_body, _ = read_tlv(body, o)
        out["service"] = svc_tag
        out["service_body"] = svc_body
    return out


def _extract_object_name(svc_body: bytes):
    """Find (domain, item) from a Read/Write variableAccessSpecification."""
    # Walk for the domain-specific [1] (0xA1) holding two VisibleStrings.
    def walk(buf):
        off = 0
        while off < len(buf):
            try:
                tag, val, off = read_tlv(buf, off)
            except (IndexError, ValueError):
                return None
            if tag == 0xA1:
                # could be the ObjectName domain-specific: two 0x1A strings
                strs = []
                o = 0
                while o < len(val):
                    tt, vv, o = read_tlv(val, o)
                    if tt == 0x1A:
                        strs.append(vv.decode(errors="replace"))
                if len(strs) >= 2:
                    return strs[0], strs[1]
            if tag & 0x20:  # constructed -> recurse
                r = walk(val)
                if r:
                    return r
        return None
    return walk(svc_body)


def _extract_ctlval(svc_body: bytes):
    """Find the boolean ctlVal in a Write-Request's listOfData."""
    def walk(buf):
        off = 0
        while off < len(buf):
            try:
                tag, val, off = read_tlv(buf, off)
            except (IndexError, ValueError):
                return None
            if tag == 0x83 and len(val) == 1:
                return val[0] != 0x00
            if tag & 0x20:
                r = walk(val)
                if r is not None:
                    return r
        return None
    return walk(svc_body)


# ----------------------------------------------------------- process model --
class SubstationIED:
    """MMS controlled station. Breakers are control objects at
    `XCBR<n>$CO$Pos$Oper`; a Write with ctlVal=False (open) trips the breaker and
    de-energizes the line."""

    NOMINAL_KV = 230

    def __init__(self, breakers: int = 2, domain: str = "SubstationIED"):
        self.breakers = [True] * breakers
        self.domain = domain
        self.writes = []

    def oper_item(self, index: int) -> str:
        return f"XCBR{index + 1}$CO$Pos$Oper"

    def stval_item(self, index: int) -> str:
        return f"XCBR{index + 1}$ST$Pos$stVal"

    def operate(self, item: str, ctl_val: bool):
        # item like "XCBR1$CO$Pos$Oper"
        try:
            idx = int(item.split("$")[0].replace("XCBR", "")) - 1
        except ValueError:
            raise MmsError(f"unknown control object {item}")
        if idx < 0 or idx >= len(self.breakers):
            raise MmsError(f"no breaker for {item}")
        self.breakers[idx] = ctl_val   # ctlVal True=close, False=open(trip)
        self.writes.append({"point": f"breaker_{idx + 1}", "item": item,
                            "action": "close" if ctl_val else "open"})

    def writes_summary(self):
        return list(self.writes)

    def snapshot(self) -> dict:
        energized = all(self.breakers)
        out = {}
        for i, closed in enumerate(self.breakers):
            out[f"breaker_{i + 1}_closed"] = bool(closed)
        out["bus_voltage_kv"] = self.NOMINAL_KV if energized else (
            self.NOMINAL_KV // 2 if any(self.breakers) else 0)
        out["fully_energized"] = energized
        out["loss_of_availability"] = not energized
        return out


# ---------------------------------------------------------------- server ----
class MmsServer:
    """Threaded MMS controlled station (server) over TPKT/COTP."""

    def __init__(self, ied: SubstationIED, host: str = "127.0.0.1"):
        self.ied = ied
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
                code = body[1] if len(body) > 1 else 0
                if code == 0xE0:                       # COTP CR -> CC
                    self._send(conn, tpkt(_COTP_CC))
                    continue
                payload = cotp_payload(body)
                if payload is None:
                    continue
                mms = pres_unwrap(payload)
                if mms is None:
                    continue
                resp = self._dispatch(mms)
                if resp is not None:
                    self._send(conn, tpkt(cotp_dt(pres_wrap(resp))))

    def _dispatch(self, mms: bytes):
        tag = mms[0]
        if tag == MMS_INITIATE_REQ:
            return initiate_response()
        if tag != MMS_CONFIRMED_REQ:
            return None
        info = parse_mms(mms)
        inv = info["invoke_id"]
        svc = info["service"]
        sb = info["service_body"]
        if svc == SVC_GETNAMELIST:
            listv = b"".join(enc_str(0x1A, self.ied.oper_item(i))
                             for i in range(len(self.ied.breakers)))
            body = tlv(0xA1, tlv(0x30, listv)) + enc_bool(0x82, False)
            return confirmed_response(inv, SVC_GETNAMELIST, body)
        if svc == SVC_READ:
            name = _extract_object_name(sb)
            closed = True
            if name:
                try:
                    idx = int(name[1].split("$")[0].replace("XCBR", "")) - 1
                    closed = self.ied.breakers[idx]
                except (ValueError, IndexError):
                    pass
            # AccessResult success -> data boolean
            body = tlv(0xA1, tlv(0xA0, enc_bool(0x83, closed)))
            return confirmed_response(inv, SVC_READ, body)
        if svc == SVC_WRITE:
            name = _extract_object_name(sb)
            ctl = _extract_ctlval(sb)
            if name and ctl is not None and name[1].endswith("Oper"):
                try:
                    self.ied.operate(name[1], ctl)
                except MmsError:
                    pass
            # Write response: listOfData success [0]
            return confirmed_response(inv, SVC_WRITE, tlv(0x80, b""))
        return None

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
class MmsClient:
    """MMS controlling station (client). connect() does the COTP handshake and
    MMS initiate; each operation is a real MMS service PDU over TPKT/COTP."""

    def __init__(self, host, port, *, domain: str = "SubstationIED", timeout: float = 3.0):
        self.host, self.port, self.domain, self.timeout = host, port, domain, timeout
        self._sock = None
        self._inv = 0
        self.frames = []   # (direction, full TPKT bytes) for capture

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        # COTP connection
        self._send(tpkt(_COTP_CR))
        self._read()
        # MMS initiate (carried over COTP DT)
        self._send(tpkt(cotp_dt(pres_wrap(initiate_request()))))
        self._read()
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

    def _inv_next(self):
        self._inv += 1
        return self._inv

    def _service(self, mms_req: bytes):
        before = len(self.frames)
        self._send(tpkt(cotp_dt(pres_wrap(mms_req))))
        body = self._read()
        resp_mms = pres_unwrap(cotp_payload(body)) if body else None
        op_frames = self.frames[before:]
        return {"response": parse_mms(resp_mms) if resp_mms else None,
                "request_hex": op_frames[0][1].hex(),
                "response_hex": "".join(f[1].hex() for f in op_frames[1:] if f[0] == "s2c")}

    # -- operations --
    def get_name_list(self):
        return self._service(getnamelist_request(self._inv_next(), self.domain))

    def read_status(self, index: int):
        item = f"XCBR{index + 1}$ST$Pos$stVal"
        return self._service(read_request(self._inv_next(), self.domain, item))

    def operate(self, index: int, close: bool):
        item = f"XCBR{index + 1}$CO$Pos$Oper"
        return self._service(write_oper_request(self._inv_next(), self.domain, item, close))

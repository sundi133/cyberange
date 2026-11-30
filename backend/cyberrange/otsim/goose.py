"""Minimal, real IEC 61850 GOOSE - publisher, subscriber and a protection model.

GOOSE (Generic Object Oriented Substation Event) is IEC 61850's fast, layer-2
publish/subscribe protocol for protection signalling (trip/close). Its signature
attack - demonstrated against the grid and widely researched - is **GOOSE
spoofing**: inject a forged GOOSE frame for a subscribed control block with a
*higher state number* (stNum) than the legitimate publisher, so subscribers
accept it and act on the forged data (e.g. a trip that opens a breaker, or a
blocked trip that defeats protection).

This implements a correct subset so that attack is genuine:

- Real GOOSE frames: the Ethernet header with EtherType 0x88B8, the APPID/length
  header, and a BER-encoded goosePdu (gocbRef, timeAllowedtoLive, datSet, goID,
  t, stNum, sqNum, test, confRev, ndsCom, numDatSetEntries, allData). The frames
  dissect as GOOSE in Wireshark.
- A protection IED (subscriber) that applies the stNum rule: a frame with a
  higher stNum is a new state and is acted on; a spoofed higher-stNum trip opens
  the breaker and de-energizes the line (the outage).

GOOSE is really layer-2 multicast; raw L2 needs privileges, so the transport
here is loopback UDP (the frame bytes on the wire are the real GOOSE frame - the
delivery mechanism is the simulation, exactly as the TCP OT sims use loopback).
"""

from __future__ import annotations

import socket
import struct
import threading
import time

GOOSE_ETHERTYPE = 0x88B8
GOOSE_MULTICAST = bytes.fromhex("010ccd010001")   # 01:0c:cd:01:00:01
_ATTACKER_MAC = bytes.fromhex("02aa00000001")
_IED_MAC = bytes.fromhex("02bb00000001")


class GooseError(Exception):
    pass


# -------------------------------------------------------------- BER encode --
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _enc_int(tag: int, n: int) -> bytes:
    if n == 0:
        return _tlv(tag, b"\x00")
    v = b""
    m = n
    while m:
        v = bytes([m & 0xFF]) + v
        m >>= 8
    if v[0] & 0x80:            # keep it positive
        v = b"\x00" + v
    return _tlv(tag, v)


def _enc_bool(tag: int, b: bool) -> bytes:
    return _tlv(tag, b"\x01" if b else b"\x00")


def _enc_str(tag: int, s: str) -> bytes:
    return _tlv(tag, s.encode())


# --------------------------------------------------------------- GOOSE PDU --
def build_pdu(*, gocb_ref: str, dat_set: str, go_id: str, st_num: int, sq_num: int,
              values: list, test: bool = False, conf_rev: int = 1,
              time_allowed: int = 2000, nds_com: bool = False) -> bytes:
    all_data = b""
    for v in values:
        if isinstance(v, bool):
            all_data += _enc_bool(0x83, v)          # MMS Data boolean
        elif isinstance(v, int):
            all_data += _enc_int(0x85, v)
        else:
            all_data += _enc_str(0x8A, str(v))
    t = struct.pack(">I", int(time.time())) + b"\x00\x00\x00\x0a"  # secs + frac/quality
    body = (
        _enc_str(0x80, gocb_ref) + _enc_int(0x81, time_allowed) +
        _enc_str(0x82, dat_set) + _enc_str(0x83, go_id) + _tlv(0x84, t) +
        _enc_int(0x85, st_num) + _enc_int(0x86, sq_num) + _enc_bool(0x87, test) +
        _enc_int(0x88, conf_rev) + _enc_bool(0x89, nds_com) +
        _enc_int(0x8A, len(values)) + _tlv(0xAB, all_data)
    )
    return _tlv(0x61, body)


def build_frame(pdu: bytes, *, appid: int = 0x0001, src_mac: bytes = _ATTACKER_MAC,
                dst_mac: bytes = GOOSE_MULTICAST) -> bytes:
    goose = struct.pack(">HH", appid, 8 + len(pdu)) + b"\x00\x00\x00\x00" + pdu
    return dst_mac + src_mac + struct.pack(">H", GOOSE_ETHERTYPE) + goose


# --------------------------------------------------------------- BER parse --
def _read_tlv(buf: bytes, off: int):
    tag = buf[off]
    off += 1
    length = buf[off]
    off += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, buf[off:off + length], off + length


def parse_frame(frame: bytes) -> dict:
    if len(frame) < 16:
        raise GooseError("frame too short")
    ethertype = struct.unpack(">H", frame[12:14])[0]
    if ethertype != GOOSE_ETHERTYPE:
        raise GooseError("not a GOOSE EtherType")
    src_mac = frame[6:12]
    appid = struct.unpack(">H", frame[14:16])[0]
    pdu_start = 22  # 14 eth + 8 goose header
    tag, body, _ = _read_tlv(frame, pdu_start)
    if tag != 0x61:
        raise GooseError("not a goosePdu")
    out = {"appid": appid, "src_mac": src_mac, "values": []}
    off = 0
    while off < len(body):
        t, v, off = _read_tlv(body, off)
        if t == 0x80:
            out["gocb_ref"] = v.decode(errors="replace")
        elif t == 0x85:
            out["st_num"] = int.from_bytes(v, "big")
        elif t == 0x86:
            out["sq_num"] = int.from_bytes(v, "big")
        elif t == 0x87:
            out["test"] = bool(v[0]) if v else False
        elif t == 0xAB:
            vo = 0
            while vo < len(v):
                vt, vv, vo = _read_tlv(v, vo)
                if vt == 0x83:
                    out["values"].append(bool(vv[0]) if vv else False)
                elif vt == 0x85:
                    out["values"].append(int.from_bytes(vv, "big"))
                else:
                    out["values"].append(vv.decode(errors="replace"))
    return out


# ----------------------------------------------------------- protection IED -
class ProtectionIED:
    """Subscribes to a GOOSE control block. A frame with a higher stNum is a new
    state; its boolean dataset entries are trip signals (True = trip -> open the
    corresponding breaker). A spoofed higher-stNum trip therefore opens the
    breaker and de-energizes the line."""

    NOMINAL_KV = 230

    def __init__(self, breakers: int = 2, gocb_ref: str = "IED1/LLN0$GO$gcb01"):
        self.breakers = [True] * breakers
        self.gocb_ref = gocb_ref
        self.last_st_num = 0
        self.last_src = None
        self.accepted = []   # (st_num, src_mac, values) accepted as new state

    def process(self, frame_dict: dict) -> bool:
        if frame_dict.get("gocb_ref") != self.gocb_ref:
            return False
        st = frame_dict.get("st_num", 0)
        if st <= self.last_st_num:
            return False  # stale / heartbeat (sqNum increments only)
        self.last_st_num = st
        self.last_src = frame_dict.get("src_mac")
        vals = frame_dict.get("values", [])
        for i, trip in enumerate(vals[:len(self.breakers)]):
            if isinstance(trip, bool) and trip:
                self.breakers[i] = False   # trip -> open
        self.accepted.append((st, frame_dict.get("src_mac"), vals))
        return True

    def snapshot(self) -> dict:
        energized = all(self.breakers)
        out = {}
        for i, closed in enumerate(self.breakers):
            out[f"breaker_{i + 1}_closed"] = bool(closed)
        out["bus_voltage_kv"] = self.NOMINAL_KV if energized else (
            self.NOMINAL_KV // 2 if any(self.breakers) else 0)
        out["fully_energized"] = energized
        out["loss_of_availability"] = not energized
        out["last_st_num"] = self.last_st_num
        return out


# --------------------------------------------------- subscriber (transport) -
class GooseSubscriber:
    """Threaded loopback-UDP receiver that feeds frames to a ProtectionIED."""

    def __init__(self, ied: ProtectionIED, host: str = "127.0.0.1"):
        self.ied = ied
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self.received = 0

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, 0))
        self._sock.settimeout(0.3)
        self.host, self.port = self._sock.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.host, self.port

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.ied.process(parse_frame(data))
            except GooseError:
                pass
            self.received += 1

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


class GoosePublisher:
    """Publishes real GOOSE frames to a subscriber (loopback UDP). Captures every
    frame it sends for the pcap."""

    def __init__(self, host: str, port: int, *, src_mac: bytes = _ATTACKER_MAC):
        self.addr = (host, port)
        self.src_mac = src_mac
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.frames = []   # full Ethernet GOOSE frames sent

    def publish(self, *, gocb_ref, dat_set, go_id, st_num, sq_num, values,
                test=False, appid=0x0001):
        pdu = build_pdu(gocb_ref=gocb_ref, dat_set=dat_set, go_id=go_id,
                        st_num=st_num, sq_num=sq_num, values=values, test=test)
        frame = build_frame(pdu, appid=appid, src_mac=self.src_mac)
        self._sock.sendto(frame, self.addr)
        self.frames.append(frame)
        return frame

    def close(self):
        try:
            self._sock.close()
        except OSError:
            pass


def wait_for(subscriber: GooseSubscriber, count: int, timeout: float = 1.5):
    deadline = time.monotonic() + timeout
    while subscriber.received < count and time.monotonic() < deadline:
        time.sleep(0.005)

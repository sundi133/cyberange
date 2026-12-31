"""Minimal, real CCSDS Space Packet - telecommand uplink, telemetry downlink,
and a spacecraft-bus process model.

CCSDS Space Packet Protocol (CCSDS 133.0-B) is the standard for spacecraft
command and telemetry. The space-ground attack of record is **telecommand
injection**: ground-station uplinks frequently have no authentication on the
packet itself, so anyone who can reach the uplink can send a well-formed
telecommand - leave safe mode, fire a thruster, power off the payload - and the
bus obeys. Loss of attitude or loss of mission follows.

This implements the genuine CCSDS Space Packet primary header (6 bytes: version,
type TM/TC, secondary-header flag, 11-bit APID, sequence flags + 14-bit count,
and the 16-bit data length) on the standard library. A spacecraft server applies
telecommands to a bus model and answers with telemetry packets; a ground client
uplinks telecommands. Carried over TCP (the ground segment's uplink socket) so
the exchange captures and dissects as CCSDS space packets.

Loopback only, bounded, no side effects beyond the socket.
"""

from __future__ import annotations

import socket
import struct
import threading

# Packet types
TYPE_TM = 0   # telemetry (spacecraft -> ground)
TYPE_TC = 1   # telecommand (ground -> spacecraft)

# APIDs (subsystem addressing)
APID_ADCS = 0x064      # attitude determination & control
APID_POWER = 0x065     # electrical power subsystem
APID_CDH = 0x066       # command & data handling

# Telecommand opcodes (first byte of the data field)
TC_NOOP = 0x00
TC_ENTER_SAFE = 0x01
TC_EXIT_SAFE = 0x02
TC_FIRE_THRUSTER = 0x10
TC_PAYLOAD_OFF = 0x20
TC_PAYLOAD_ON = 0x21

CCSDS_PORT = 1234   # ground-segment uplink (illustrative)


class CcsdsError(Exception):
    pass


# ----------------------------------------------------------- packet codec ----
def build_primary_header(*, packet_type: int, apid: int, seq_count: int,
                         data_len: int, sec_hdr: bool = False,
                         seq_flags: int = 0b11, version: int = 0) -> bytes:
    """Build the 6-byte CCSDS Space Packet primary header.

    `data_len` is the length of the packet data field in bytes; the header
    stores data_len-1 as required by the standard."""
    first = ((version & 0x07) << 13) | ((packet_type & 0x01) << 12) \
        | ((1 if sec_hdr else 0) << 11) | (apid & 0x07FF)
    second = ((seq_flags & 0x03) << 14) | (seq_count & 0x3FFF)
    third = (data_len - 1) & 0xFFFF
    return struct.pack(">HHH", first, second, third)


def parse_primary_header(hdr: bytes) -> dict:
    first, second, third = struct.unpack(">HHH", hdr[:6])
    return {
        "version": (first >> 13) & 0x07,
        "type": (first >> 12) & 0x01,
        "sec_hdr": bool((first >> 11) & 0x01),
        "apid": first & 0x07FF,
        "seq_flags": (second >> 14) & 0x03,
        "seq_count": second & 0x3FFF,
        "data_len": third + 1,
    }


def build_packet(*, packet_type: int, apid: int, seq_count: int, data: bytes) -> bytes:
    if not data:
        data = b"\x00"
    return build_primary_header(packet_type=packet_type, apid=apid,
                                seq_count=seq_count, data_len=len(data)) + data


def telecommand(apid: int, opcode: int, params: bytes = b"", *, seq_count: int = 0) -> bytes:
    return build_packet(packet_type=TYPE_TC, apid=apid, seq_count=seq_count,
                        data=bytes([opcode]) + params)


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_packet(conn) -> tuple[dict, bytes, bytes]:
    """Read one space packet. Returns (parsed_header, data_field, full_bytes)."""
    hdr = _recvn(conn, 6)
    if len(hdr) < 6:
        raise CcsdsError("connection closed")
    info = parse_primary_header(hdr)
    data = _recvn(conn, info["data_len"])
    return info, data, hdr + data


# ------------------------------------------------------------- process -------
class SpacecraftBus:
    """A spacecraft bus: safe-mode hold, attitude control, payload power.

    An injected telecommand moves real state: EXIT_SAFE drops the protective
    hold, FIRE_THRUSTER while not under control loses attitude (tumble), and
    PAYLOAD_OFF kills the mission."""

    def __init__(self):
        self.safe_mode = True       # launched into a protective safe hold
        self.attitude_ok = True
        self.payload_power = True
        self.thruster_fires = 0
        self.commands = []          # (apid, opcode, authenticated)

    def apply(self, apid: int, opcode: int, params: bytes, *, authenticated: bool) -> dict:
        self.commands.append((apid, opcode, authenticated))
        ack = {"opcode": opcode, "accepted": True}
        if opcode == TC_ENTER_SAFE:
            self.safe_mode = True
        elif opcode == TC_EXIT_SAFE:
            self.safe_mode = False
        elif opcode == TC_FIRE_THRUSTER:
            self.thruster_fires += 1
            # Firing a thruster outside a controlled slew loses attitude.
            if self.safe_mode or self.thruster_fires > 1:
                self.attitude_ok = False
        elif opcode == TC_PAYLOAD_OFF:
            self.payload_power = False
        elif opcode == TC_PAYLOAD_ON:
            self.payload_power = True
        elif opcode == TC_NOOP:
            pass
        else:
            ack = {"opcode": opcode, "accepted": False, "reason": "unknown opcode"}
        return ack

    def snapshot(self) -> dict:
        return {
            "safe_mode": self.safe_mode,
            "attitude_ok": self.attitude_ok,
            "payload_power": self.payload_power,
            "thruster_fires": self.thruster_fires,
            "loss_of_attitude": not self.attitude_ok,
            "loss_of_mission": not self.payload_power,
        }

    def telemetry(self) -> bytes:
        s = self.snapshot()
        flags = ((1 if s["safe_mode"] else 0) | ((1 if s["attitude_ok"] else 0) << 1)
                 | ((1 if s["payload_power"] else 0) << 2))
        return struct.pack(">BB", flags, s["thruster_fires"] & 0xFF)


# -------------------------------------------------------------- server -------
class SpacecraftServer:
    """A threaded spacecraft that receives telecommands over the uplink socket
    and answers each with a telemetry packet. `authenticated` is a property of
    the (modelled) link, not the packet - an unauthenticated uplink is the
    vulnerability, so by default commands are accepted and flagged unauthed."""

    def __init__(self, bus: SpacecraftBus, *, require_auth: bool = False,
                 on_command=None, host: str = "127.0.0.1"):
        self.bus = bus
        self.require_auth = require_auth
        self.on_command = on_command
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._seq = 0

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
                    info, data, _ = read_packet(conn)
                except (CcsdsError, socket.timeout, OSError):
                    return
                if info["type"] != TYPE_TC or not data:
                    continue
                opcode = data[0]
                params = data[1:]
                if self.require_auth:
                    ack = {"opcode": opcode, "accepted": False, "reason": "unauthenticated uplink rejected"}
                else:
                    ack = self.bus.apply(info["apid"], opcode, params, authenticated=False)
                    if self.on_command:
                        self.on_command(info["apid"], opcode, False)
                self._seq = (self._seq + 1) & 0x3FFF
                tm = build_packet(packet_type=TYPE_TM, apid=info["apid"],
                                 seq_count=self._seq,
                                 data=bytes([0x00 if ack["accepted"] else 0xFF]) + self.bus.telemetry())
                try:
                    conn.sendall(tm)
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


# -------------------------------------------------------------- client -------
class GroundStation:
    """A ground station (or an attacker who reached the uplink). Sends real
    telecommands and reads the telemetry answer; returns wire bytes for capture."""

    def __init__(self, host: str, port: int, *, timeout: float = 3.0):
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None
        self._seq = 0

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        return self

    def command(self, apid: int, opcode: int, params: bytes = b""):
        self._seq = (self._seq + 1) & 0x3FFF
        req = telecommand(apid, opcode, params, seq_count=self._seq)
        self._sock.sendall(req)
        info, data, resp = read_packet(self._sock)
        accepted = bool(data and data[0] == 0x00)
        return {"apid": apid, "opcode": opcode, "accepted": accepted,
                "telemetry": data[1:].hex()}, req, resp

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

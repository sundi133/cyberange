"""Minimal, real MAVLink v1 - GCS/autopilot link, X.25 CRC, and an airframe
process model.

MAVLink is the command-and-control protocol of most drones and many robotic/
unmanned ground and maritime vehicles. Its classic weakness is that the link is
usually **unauthenticated**: anyone who can reach the telemetry/command channel
can inject a valid MAVLink command - arm/disarm, change flight mode, command a
land - and the airframe obeys. Disarming a vehicle in flight is loss of the
airframe.

This implements genuine MAVLink v1 framing on the standard library: the 0xFE
start byte, length/sequence/system/component/message-id header, the size-sorted
payload serialization for HEARTBEAT, COMMAND_LONG, COMMAND_ACK and SET_MODE, and
the real X.25 (CRC-16/MCRF4XX) checksum with the per-message CRC_EXTRA seed. An
autopilot server applies commands to an airframe model; a GCS (or attacker)
client injects them. Carried over TCP (the common mavlink-router TCP transport,
port 5760) so the exchange captures for analysis.

Loopback only, bounded, no side effects beyond the socket.
"""

from __future__ import annotations

import socket
import struct
import threading

MAVLINK_V1_STX = 0xFE
MAVLINK_PORT = 5760

# Message IDs
MSG_HEARTBEAT = 0
MSG_SET_MODE = 11
MSG_COMMAND_LONG = 76
MSG_COMMAND_ACK = 77

# Per-message CRC_EXTRA seeds (from the MAVLink common message set).
CRC_EXTRA = {
    MSG_HEARTBEAT: 50,
    MSG_SET_MODE: 89,
    MSG_COMMAND_LONG: 152,
    MSG_COMMAND_ACK: 143,
}

# MAV_CMD command codes
MAV_CMD_NAV_LAND = 21
MAV_CMD_DO_SET_MODE = 176
MAV_CMD_COMPONENT_ARM_DISARM = 400

# MAV_RESULT
MAV_RESULT_ACCEPTED = 0
MAV_RESULT_DENIED = 2

# base_mode flag: armed
MAV_MODE_FLAG_SAFETY_ARMED = 0x80


class MavlinkError(Exception):
    pass


# -------------------------------------------------------------- CRC ----------
def _x25_accumulate(byte: int, crc: int) -> int:
    tmp = byte ^ (crc & 0xFF)
    tmp = (tmp ^ (tmp << 4)) & 0xFF
    return ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF


def x25_crc(data: bytes, crc_extra: int) -> int:
    crc = 0xFFFF
    for b in data:
        crc = _x25_accumulate(b, crc)
    crc = _x25_accumulate(crc_extra & 0xFF, crc)
    return crc & 0xFFFF


# ------------------------------------------------------------- framing -------
def frame(msg_id: int, payload: bytes, *, seq: int = 0, sysid: int = 255,
          compid: int = 190) -> bytes:
    """Build a MAVLink v1 frame with a correct X.25 checksum."""
    if msg_id not in CRC_EXTRA:
        raise MavlinkError(f"unknown message id {msg_id} (no CRC_EXTRA)")
    header_wo_stx = bytes([len(payload), seq & 0xFF, sysid & 0xFF, compid & 0xFF, msg_id & 0xFF])
    crc = x25_crc(header_wo_stx + payload, CRC_EXTRA[msg_id])
    return bytes([MAVLINK_V1_STX]) + header_wo_stx + payload + struct.pack("<H", crc)


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_frame(conn) -> dict:
    """Read one MAVLink v1 frame; verify the checksum. Returns the parsed frame."""
    # Resync to STX.
    while True:
        b = _recvn(conn, 1)
        if not b:
            raise MavlinkError("connection closed")
        if b[0] == MAVLINK_V1_STX:
            break
    hdr = _recvn(conn, 5)
    if len(hdr) < 5:
        raise MavlinkError("truncated header")
    length, seq, sysid, compid, msg_id = hdr
    payload = _recvn(conn, length)
    ck = _recvn(conn, 2)
    if len(ck) < 2:
        raise MavlinkError("truncated checksum")
    (rx_crc,) = struct.unpack("<H", ck)
    extra = CRC_EXTRA.get(msg_id)
    valid = extra is not None and x25_crc(hdr + payload, extra) == rx_crc
    return {"msg_id": msg_id, "seq": seq, "sysid": sysid, "compid": compid,
            "payload": payload, "crc_ok": valid,
            "raw": bytes([MAVLINK_V1_STX]) + hdr + payload + ck}


# ---------------------------------------------------- payload (de)serialize --
# Fields are serialized largest-type-first, matching MAVLink wire order.
def pack_heartbeat(*, mav_type=2, autopilot=3, base_mode=0, custom_mode=0,
                   system_status=4, mavlink_version=3) -> bytes:
    return struct.pack("<IBBBBB", custom_mode, mav_type, autopilot, base_mode,
                       system_status, mavlink_version)


def pack_command_long(command, *, target_system=1, target_component=1,
                      confirmation=0, params=(0, 0, 0, 0, 0, 0, 0)) -> bytes:
    p = list(params) + [0] * (7 - len(params))
    return struct.pack("<7fHBBB", *[float(x) for x in p[:7]], command & 0xFFFF,
                       target_system, target_component, confirmation)


def unpack_command_long(payload: bytes) -> dict:
    vals = struct.unpack("<7fHBBB", payload[:33])
    return {"params": vals[0:7], "command": vals[7],
            "target_system": vals[8], "target_component": vals[9], "confirmation": vals[10]}


def pack_command_ack(command, result) -> bytes:
    return struct.pack("<HB", command & 0xFFFF, result & 0xFF)


def unpack_command_ack(payload: bytes) -> dict:
    command, result = struct.unpack("<HB", payload[:3])
    return {"command": command, "result": result}


def pack_set_mode(*, custom_mode=0, target_system=1, base_mode=0) -> bytes:
    return struct.pack("<IBB", custom_mode, target_system, base_mode)


def unpack_set_mode(payload: bytes) -> dict:
    custom_mode, target_system, base_mode = struct.unpack("<IBB", payload[:6])
    return {"custom_mode": custom_mode, "target_system": target_system, "base_mode": base_mode}


# ------------------------------------------------------------- process -------
class Airframe:
    """A drone airframe: armed state, flight mode, altitude. Starts armed and
    in flight (a mission in progress). Disarming in flight loses the airframe."""

    def __init__(self, *, armed=True, in_air=True, altitude=60.0, mode="AUTO"):
        self.armed = armed
        self.in_air = in_air
        self.altitude = altitude
        self.mode = mode
        self.crashed = False
        self.commands = []   # (command, authenticated)

    def command_long(self, cmd: dict, *, authenticated: bool) -> int:
        command = cmd["command"]
        self.commands.append((command, authenticated))
        if command == MAV_CMD_COMPONENT_ARM_DISARM:
            arm = cmd["params"][0] >= 0.5
            if not arm and self.in_air:
                # Disarm in flight: motors cut, airframe falls.
                self.armed = False
                self.in_air = False
                self.altitude = 0.0
                self.crashed = True
            else:
                self.armed = arm
            return MAV_RESULT_ACCEPTED
        if command == MAV_CMD_NAV_LAND:
            self.mode = "LAND"
            self.in_air = False
            self.altitude = 0.0
            return MAV_RESULT_ACCEPTED
        if command == MAV_CMD_DO_SET_MODE:
            self.mode = "GUIDED"
            return MAV_RESULT_ACCEPTED
        return MAV_RESULT_DENIED

    def set_mode(self, m: dict, *, authenticated: bool):
        self.commands.append((f"SET_MODE:{m['custom_mode']}", authenticated))
        self.armed = bool(m["base_mode"] & MAV_MODE_FLAG_SAFETY_ARMED)
        self.mode = f"custom:{m['custom_mode']}"

    def snapshot(self) -> dict:
        return {
            "armed": self.armed,
            "in_air": self.in_air,
            "altitude_m": round(self.altitude, 1),
            "mode": self.mode,
            "crashed": self.crashed,
            "loss_of_airframe": self.crashed,
        }


# -------------------------------------------------------------- server -------
class AutopilotServer:
    """A threaded autopilot that receives MAVLink commands over TCP, applies them
    to an airframe, and ACKs. `require_auth` models a signed/authenticated link
    that rejects injected commands; the default (False) is the unauthenticated
    link the attack targets. `on_command(name, authed)` fires for each command."""

    def __init__(self, airframe: Airframe, *, require_auth: bool = False,
                 on_command=None, host: str = "127.0.0.1"):
        self.airframe = airframe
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

    def _ack(self, conn, command, result):
        self._seq = (self._seq + 1) & 0xFF
        try:
            conn.sendall(frame(MSG_COMMAND_ACK, pack_command_ack(command, result),
                               seq=self._seq, sysid=1, compid=1))
        except OSError:
            pass

    def _handle(self, conn):
        conn.settimeout(2.0)
        with conn:
            while not self._stop.is_set():
                try:
                    f = read_frame(conn)
                except (MavlinkError, socket.timeout, OSError):
                    return
                if not f["crc_ok"]:
                    continue
                if f["msg_id"] == MSG_COMMAND_LONG:
                    cmd = unpack_command_long(f["payload"])
                    if self.require_auth:
                        result = MAV_RESULT_DENIED
                    else:
                        result = self.airframe.command_long(cmd, authenticated=False)
                        if self.on_command:
                            self.on_command(f"CMD:{cmd['command']}", False)
                    self._ack(conn, cmd["command"], result)
                elif f["msg_id"] == MSG_SET_MODE:
                    m = unpack_set_mode(f["payload"])
                    if not self.require_auth:
                        self.airframe.set_mode(m, authenticated=False)
                        if self.on_command:
                            self.on_command("SET_MODE", False)
                    self._ack(conn, MAV_CMD_DO_SET_MODE,
                              MAV_RESULT_DENIED if self.require_auth else MAV_RESULT_ACCEPTED)
                elif f["msg_id"] == MSG_HEARTBEAT:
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


# -------------------------------------------------------------- client -------
class GroundControl:
    """A ground control station (or an attacker on the link). Sends real MAVLink
    commands and reads the ACK; returns wire bytes for capture."""

    def __init__(self, host: str, port: int, *, sysid: int = 255, compid: int = 190,
                 timeout: float = 3.0):
        self.host, self.port, self.timeout = host, port, timeout
        self.sysid, self.compid = sysid, compid
        self._sock = None
        self._seq = 0

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        return self

    def _seq_next(self):
        self._seq = (self._seq + 1) & 0xFF
        return self._seq

    def heartbeat(self):
        req = frame(MSG_HEARTBEAT, pack_heartbeat(mav_type=6), seq=self._seq_next(),
                    sysid=self.sysid, compid=self.compid)
        self._sock.sendall(req)
        return {"sent": "HEARTBEAT"}, req, b""

    def command_long(self, command, params=(0, 0, 0, 0, 0, 0, 0), *,
                     target_system=1, target_component=1):
        payload = pack_command_long(command, target_system=target_system,
                                    target_component=target_component, params=params)
        req = frame(MSG_COMMAND_LONG, payload, seq=self._seq_next(),
                    sysid=self.sysid, compid=self.compid)
        self._sock.sendall(req)
        ack = self._read_ack()
        return {"command": command, "params": params, "ack": ack}, req, ack.get("raw", b"")

    def arm(self, arm=True, **kw):
        return self.command_long(MAV_CMD_COMPONENT_ARM_DISARM,
                                 params=(1.0 if arm else 0.0, 0, 0, 0, 0, 0, 0), **kw)

    def disarm(self, **kw):
        return self.arm(arm=False, **kw)

    def land(self, **kw):
        return self.command_long(MAV_CMD_NAV_LAND, **kw)

    def _read_ack(self):
        try:
            f = read_frame(self._sock)
        except MavlinkError:
            return {}
        if f["msg_id"] == MSG_COMMAND_ACK:
            d = unpack_command_ack(f["payload"])
            d["raw"] = f["raw"]
            d["accepted"] = d["result"] == MAV_RESULT_ACCEPTED
            return d
        return {"raw": f.get("raw", b"")}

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

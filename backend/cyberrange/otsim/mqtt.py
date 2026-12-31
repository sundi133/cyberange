"""Minimal, real MQTT 3.1.1 - broker, client and an IIoT process model.

MQTT is the messaging backbone of modern IIoT / smart-infrastructure estates:
sensors and actuators publish and subscribe to topics through a broker. The
classic OT/IIoT attack is a *misconfigured broker that allows anonymous
connections* - an attacker connects with no credentials and PUBLISHes a command
to an actuator's control topic, moving the physical process, or SUBSCRIBEs to
the sensor topics to exfiltrate the whole plant telemetry.

This is a genuine implementation of the MQTT 3.1.1 wire protocol on the standard
library (socket, struct, threading): real fixed headers, the variable-length
"remaining length" encoding, CONNECT/CONNACK with authentication, SUBSCRIBE/
SUBACK, PUBLISH/PUBACK (QoS 0 and 1), PINGREQ/PINGRESP and DISCONNECT. A tiny
process model turns a command publish into a visible consequence (a pump forced
on, a tank overflowing). Every byte on the wire is captured, so the exchange
opens in Wireshark and dissects as MQTT (TCP port 1883).

Loopback only, bounded, no side effects beyond the socket it is told to open.
"""

from __future__ import annotations

import socket
import struct
import threading

# ----------------------------------------------------------- packet types ---
CONNECT = 1
CONNACK = 2
PUBLISH = 3
PUBACK = 4
SUBSCRIBE = 8
SUBACK = 9
PINGREQ = 12
PINGRESP = 13
DISCONNECT = 14

# CONNACK return codes
CONNACK_ACCEPTED = 0x00
CONNACK_BAD_CREDENTIALS = 0x04
CONNACK_NOT_AUTHORIZED = 0x05

MQTT_PORT = 1883


class MqttError(Exception):
    pass


# --------------------------------------------------------------- codec -------
def encode_remaining_length(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out.append(byte)
        if n == 0:
            break
    return bytes(out)


def _str(s: str | bytes) -> bytes:
    raw = s.encode() if isinstance(s, str) else s
    return struct.pack(">H", len(raw)) + raw


def _read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    (ln,) = struct.unpack(">H", buf[off:off + 2])
    off += 2
    return buf[off:off + ln], off + ln


def connect_packet(client_id: str, *, username: str | None = None,
                   password: str | None = None, clean: bool = True,
                   keepalive: int = 60) -> bytes:
    """Build a CONNECT control packet (protocol level 4 = MQTT 3.1.1)."""
    vh = _str("MQTT") + bytes([0x04])
    flags = 0
    if clean:
        flags |= 0x02
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    vh += bytes([flags]) + struct.pack(">H", keepalive)
    payload = _str(client_id)
    if username is not None:
        payload += _str(username)
    if password is not None:
        payload += _str(password)
    body = vh + payload
    return bytes([CONNECT << 4]) + encode_remaining_length(len(body)) + body


def connack_packet(code: int, *, session_present: bool = False) -> bytes:
    body = bytes([0x01 if session_present else 0x00, code])
    return bytes([CONNACK << 4]) + encode_remaining_length(len(body)) + body


def publish_packet(topic: str, payload: bytes | str, *, qos: int = 0,
                   packet_id: int = 0, retain: bool = False, dup: bool = False) -> bytes:
    flags = (0x08 if dup else 0) | ((qos & 0x03) << 1) | (0x01 if retain else 0)
    vh = _str(topic)
    if qos > 0:
        vh += struct.pack(">H", packet_id)
    raw = payload.encode() if isinstance(payload, str) else payload
    body = vh + raw
    return bytes([(PUBLISH << 4) | flags]) + encode_remaining_length(len(body)) + body


def puback_packet(packet_id: int) -> bytes:
    body = struct.pack(">H", packet_id)
    return bytes([PUBACK << 4]) + encode_remaining_length(len(body)) + body


def subscribe_packet(topic: str, packet_id: int, *, qos: int = 0) -> bytes:
    body = struct.pack(">H", packet_id) + _str(topic) + bytes([qos & 0x03])
    return bytes([(SUBSCRIBE << 4) | 0x02]) + encode_remaining_length(len(body)) + body


def suback_packet(packet_id: int, codes: list[int]) -> bytes:
    body = struct.pack(">H", packet_id) + bytes(codes)
    return bytes([SUBACK << 4]) + encode_remaining_length(len(body)) + body


def _recvn(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def read_packet(conn) -> tuple[int, int, bytes]:
    """Read one MQTT control packet from a socket.

    Returns (packet_type, flags, body_bytes). Raises MqttError on close."""
    first = _recvn(conn, 1)
    if not first:
        raise MqttError("connection closed")
    ptype = first[0] >> 4
    flags = first[0] & 0x0F
    multiplier = 1
    remaining = 0
    while True:
        b = _recvn(conn, 1)
        if not b:
            raise MqttError("truncated remaining-length")
        remaining += (b[0] & 0x7F) * multiplier
        if not (b[0] & 0x80):
            break
        multiplier *= 128
        if multiplier > 128 ** 3:
            raise MqttError("malformed remaining-length")
    body = _recvn(conn, remaining) if remaining else b""
    return ptype, flags, body


# ------------------------------------------------------------- process -------
class IIoTGateway:
    """An IIoT pump-station gateway reachable over MQTT.

    Actuators are driven by command topics; sensors are published on telemetry
    topics. A command publish from any client moves the process - which is the
    whole point: on an open broker, that client may be an attacker.

    Topics:
        plant/pump/cmd      -> "ON"/"OFF" forces the pump
        plant/valve/cmd     -> "OPEN"/"CLOSE" the discharge valve
        plant/tank/level    <- level %   (sensor, published by the gateway)
    """

    CMD_TOPICS = {"plant/pump/cmd", "plant/valve/cmd"}

    def __init__(self):
        self.pump = True
        self.valve = True
        self.level = 45
        self.commands = []   # (topic, payload, client_id, authenticated)
        self.step(1)

    def on_publish(self, topic: str, payload: bytes, client_id: str, authenticated: bool):
        self.commands.append((topic, payload, client_id, authenticated))
        val = payload.decode(errors="replace").strip().upper()
        if topic == "plant/pump/cmd":
            self.pump = val in ("ON", "1", "TRUE")
        elif topic == "plant/valve/cmd":
            self.valve = val in ("OPEN", "1", "TRUE")

    def step(self, ticks: int = 1):
        for _ in range(max(1, ticks)):
            inflow = 20 if self.pump else 0
            outflow = 22 if self.valve else 0
            self.level = max(0, min(100, round(self.level + (inflow - outflow) * 0.5)))

    def snapshot(self) -> dict:
        return {
            "pump_run": bool(self.pump),
            "discharge_valve": bool(self.valve),
            "tank_level_pct": self.level,
            "high_level_alarm": self.level >= 90,
            "low_level_alarm": self.level <= 10,
        }


# -------------------------------------------------------------- broker -------
class MqttBroker:
    """A threaded MQTT 3.1.1 broker on loopback.

    `allow_anonymous=True` models the common misconfiguration: a client with no
    credentials is accepted. When credentials are required, only a client that
    presents a username/password in `accounts` is accepted; anyone else gets a
    CONNACK 'not authorized'. `on_publish(topic, payload, client_id, authed)` is
    called for each PUBLISH so a process model can react.
    """

    def __init__(self, *, allow_anonymous: bool = True, accounts: dict | None = None,
                 on_publish=None, host: str = "127.0.0.1"):
        self.allow_anonymous = allow_anonymous
        self.accounts = accounts or {}
        self.on_publish = on_publish
        self.host = host
        self.port = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._subs = {}      # conn -> set(topic filters)
        self._lock = threading.Lock()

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

    def _authenticate(self, username, password) -> int:
        if username is None:
            return CONNACK_ACCEPTED if self.allow_anonymous else CONNACK_NOT_AUTHORIZED
        if self.accounts.get(username) == password:
            return CONNACK_ACCEPTED
        return CONNACK_BAD_CREDENTIALS

    def _handle(self, conn):
        conn.settimeout(2.0)
        client_id = ""
        authed = False
        with conn:
            with self._lock:
                self._subs[conn] = set()
            try:
                while not self._stop.is_set():
                    try:
                        ptype, flags, body = read_packet(conn)
                    except (MqttError, socket.timeout, OSError):
                        return
                    if ptype == CONNECT:
                        client_id, username, password = self._parse_connect(body)
                        code = self._authenticate(username, password)
                        authed = code == CONNACK_ACCEPTED and username is not None
                        conn.sendall(connack_packet(code))
                        if code != CONNACK_ACCEPTED:
                            return
                    elif ptype == PUBLISH:
                        self._handle_publish(conn, flags, body, client_id, authed)
                    elif ptype == SUBSCRIBE:
                        self._handle_subscribe(conn, body)
                    elif ptype == PINGREQ:
                        conn.sendall(bytes([PINGRESP << 4, 0x00]))
                    elif ptype == DISCONNECT:
                        return
            finally:
                with self._lock:
                    self._subs.pop(conn, None)

    @staticmethod
    def _parse_connect(body):
        name, off = _read_str(body, 0)
        off += 1  # protocol level
        flags = body[off]
        off += 1
        off += 2  # keepalive
        client_id, off = _read_str(body, off)
        username = password = None
        if flags & 0x80:
            username, off = _read_str(body, off)
            username = username.decode(errors="replace")
        if flags & 0x40:
            password, off = _read_str(body, off)
            password = password.decode(errors="replace")
        return client_id.decode(errors="replace"), username, password

    def _handle_publish(self, conn, flags, body, client_id, authed):
        qos = (flags >> 1) & 0x03
        topic, off = _read_str(body, 0)
        packet_id = 0
        if qos > 0:
            (packet_id,) = struct.unpack(">H", body[off:off + 2])
            off += 2
        payload = body[off:]
        topic_s = topic.decode(errors="replace")
        if self.on_publish:
            self.on_publish(topic_s, payload, client_id, authed)
        # Route to subscribers (exact-match; '#' wildcard matches everything).
        with self._lock:
            targets = [c for c, filt in self._subs.items()
                       if c is not conn and (topic_s in filt or "#" in filt)]
        for c in targets:
            try:
                c.sendall(publish_packet(topic_s, payload, qos=0))
            except OSError:
                pass
        if qos == 1:
            conn.sendall(puback_packet(packet_id))

    def _handle_subscribe(self, conn, body):
        (packet_id,) = struct.unpack(">H", body[0:2])
        off = 2
        codes = []
        with self._lock:
            subs = self._subs.setdefault(conn, set())
            while off < len(body):
                topic, off = _read_str(body, off)
                req_qos = body[off]
                off += 1
                subs.add(topic.decode(errors="replace"))
                codes.append(min(req_qos, 1))
        conn.sendall(suback_packet(packet_id, codes))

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


# --------------------------------------------------------------- client ------
class MqttClient:
    """A real MQTT 3.1.1 client. Each call returns the decoded result plus the
    request and response bytes on the wire, for capture."""

    def __init__(self, host: str, port: int, *, client_id: str = "cr-client",
                 timeout: float = 3.0):
        self.host, self.port, self.client_id, self.timeout = host, port, client_id, timeout
        self._sock = None
        self._pid = 0

    def _pid_next(self):
        self._pid = (self._pid % 0xFFFF) + 1
        return self._pid

    def connect(self, *, username: str | None = None, password: str | None = None,
                clean: bool = True):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        req = connect_packet(self.client_id, username=username, password=password, clean=clean)
        self._sock.sendall(req)
        ptype, _, body = read_packet(self._sock)
        if ptype != CONNACK:
            raise MqttError(f"expected CONNACK, got {ptype}")
        code = body[1] if len(body) > 1 else 0xFF
        return {"return_code": code, "accepted": code == CONNACK_ACCEPTED}, req, connack_packet(code)

    def publish(self, topic: str, payload: bytes | str, *, qos: int = 0):
        pid = self._pid_next() if qos > 0 else 0
        req = publish_packet(topic, payload, qos=qos, packet_id=pid)
        self._sock.sendall(req)
        resp = b""
        if qos == 1:
            ptype, _, body = read_packet(self._sock)
            resp = puback_packet(struct.unpack(">H", body[0:2])[0]) if ptype == PUBACK else b""
        return {"topic": topic, "qos": qos}, req, resp

    def subscribe(self, topic: str, *, qos: int = 0):
        pid = self._pid_next()
        req = subscribe_packet(topic, pid, qos=qos)
        self._sock.sendall(req)
        ptype, _, body = read_packet(self._sock)
        codes = list(body[2:]) if ptype == SUBACK else []
        return {"topic": topic, "granted_qos": codes}, req, suback_packet(pid, codes)

    def disconnect(self):
        if self._sock:
            try:
                self._sock.sendall(bytes([DISCONNECT << 4, 0x00]))
            except OSError:
                pass

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disconnect()
        self.close()

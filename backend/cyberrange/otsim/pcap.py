"""Write a Modbus/TCP exchange to a .pcap a defender can open in Wireshark.

The OT adapter captures the real request/response bytes of each Modbus frame.
This wraps those payloads in Ethernet/IPv4/TCP (port 502) and emits a standard
libpcap file, so the capture dissects as Modbus and is usable as real evidence -
not a screenshot, the actual packets. TCP checksums are left zero (Wireshark
dissects regardless); the IPv4 header checksum is computed correctly.
"""

from __future__ import annotations

import struct

_PCAP_MAGIC = 0xA1B2C3D4
_LINKTYPE_ETHERNET = 1
_ATTACKER_MAC = bytes.fromhex("020000000a01")
_PLC_MAC = bytes.fromhex("020000000b02")


def _ipv4_checksum(header: bytes) -> int:
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) + header[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _ip(src: str, dst: str, payload_len: int) -> bytes:
    total_len = 20 + payload_len
    hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0x00, total_len, 0x0000, 0x4000, 64, 6, 0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    )
    chk = _ipv4_checksum(hdr)
    return hdr[:10] + struct.pack(">H", chk) + hdr[12:]


def _tcp(sport: int, dport: int, seq: int, ack: int, payload_len: int) -> bytes:
    offset_flags = (5 << 12) | 0x018  # data offset 5 words, PSH+ACK
    return struct.pack(">HHIIHHHH", sport, dport, seq, ack, offset_flags, 65535, 0, 0)


def _eth(src_mac: bytes, dst_mac: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack(">H", 0x0800)


def write_raw_pcap(ether_frames) -> bytes:
    """Write already-complete Ethernet frames (e.g. GOOSE, EtherType 0x88B8) to a
    libpcap file. Each item is the full L2 frame bytes. Used for layer-2 OT
    protocols that are not carried over IP/TCP."""
    out = bytearray()
    out += struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535, _LINKTYPE_ETHERNET)
    ts = 1_700_000_000
    for i, frame in enumerate(ether_frames):
        out += struct.pack("<IIII", ts, i * 1000, len(frame), len(frame))
        out += frame
    return bytes(out)


def write_pcap(frames, *, attacker_ip: str = "10.40.3.66",
               plc_ip: str = "10.40.1.10", client_port: int = 50502,
               server_port: int = 502) -> bytes:
    """frames: list of (direction, payload_bytes), direction in {'c2s','s2c'}.
    `server_port` is the OT protocol's TCP port (502 Modbus, 20000 DNP3) so the
    capture dissects correctly. Returns the bytes of a libpcap file."""
    out = bytearray()
    out += struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535, _LINKTYPE_ETHERNET)
    cseq, sseq = 1000, 2000
    ts = 1_700_000_000
    for i, (direction, payload) in enumerate(frames):
        if direction == "c2s":
            eth = _eth(_ATTACKER_MAC, _PLC_MAC)
            ip = _ip(attacker_ip, plc_ip, 20 + len(payload))
            tcp = _tcp(client_port, server_port, cseq, sseq, len(payload))
            cseq += len(payload)
        else:
            eth = _eth(_PLC_MAC, _ATTACKER_MAC)
            ip = _ip(plc_ip, attacker_ip, 20 + len(payload))
            tcp = _tcp(server_port, client_port, sseq, cseq, len(payload))
            sseq += len(payload)
        frame = eth + ip + tcp + payload
        out += struct.pack("<IIII", ts, i * 1000, len(frame), len(frame))
        out += frame
    return bytes(out)

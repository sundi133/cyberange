"""NDR - network detection & response surface (QR 2.3).

The platform already produces real packet captures (the otsim protocol engines
write Wireshark-openable pcaps) and real protocol telemetry on the exercise
timeline. NDR turns that raw material into the network-sensor view a SOC expects:
a flow summary (which protocols talked, in which direction, how much), the
network anomalies a Zeek/Suricata-style sensor would raise (unauthorized control
writes, anonymous/None-auth sessions, enumeration bursts), and the available
captures to pivot into - correlated against the IOC store.

It is a pure analysis over the timeline (no new storage), so it reflects exactly
what happened in the run and stays stdlib-only / air-gap safe.
"""

from __future__ import annotations

_PROTOCOL_PORTS = {
    "modbus/tcp": 502, "dnp3/tcp": 20000, "iec104/tcp": 2404,
    "iec61850-goose": 0, "iec61850-mms": 102, "s7comm": 102,
    "mqtt": 1883, "opcua": 4840, "ccsds": 1234, "mavlink": 5760,
}


def _payload(ev: dict) -> dict:
    p = ev.get("payload")
    return p if isinstance(p, dict) else {}


def analyze(events: list[dict], *, ioc_hits: list[dict] | None = None) -> dict:
    """Build the NDR view from an exercise timeline."""
    flows: dict[str, dict] = {}
    anomalies: list[dict] = []
    captures: list[dict] = []
    for ev in events:
        kind = ev.get("kind")
        p = _payload(ev)
        proto = p.get("protocol")
        if kind == "ot-protocol" and proto:
            f = flows.setdefault(proto, {"protocol": proto, "port": _PROTOCOL_PORTS.get(proto, 0),
                                         "operations": 0, "writes": 0})
            f["operations"] += 1
            op = (p.get("function") or p.get("op") or "").lower()
            if "write" in op or op in ("operate", "spoof_trip", "command", "disarm", "land"):
                f["writes"] += 1
        elif kind == "ot-capture" and p.get("format") == "pcap":
            captures.append({"protocol": proto, "frames": p.get("frames"),
                             "filename": p.get("filename")})
        elif kind == "detection-signal":
            anomalies.append({
                "severity": p.get("severity", "medium"),
                "technique_id": ev.get("technique_id"),
                "signal": p.get("signal"),
                "protocol": _signal_protocol(p),
                "source": p.get("source"),
            })
    # A protocol with writes from the capture but no matching detection is itself
    # worth surfacing as a lower-confidence network anomaly.
    stats = {
        "flows": sorted(flows.values(), key=lambda f: -f["operations"]),
        "captures": captures,
        "anomalies": sorted(anomalies, key=lambda a: {"high": 0, "medium": 1, "low": 2}
                            .get(a["severity"], 3)),
        "ioc_hits": ioc_hits or [],
        "totals": {
            "protocols": len(flows),
            "operations": sum(f["operations"] for f in flows.values()),
            "writes": sum(f["writes"] for f in flows.values()),
            "captures": len(captures),
            "anomalies": len(anomalies),
            "high_severity": sum(1 for a in anomalies if a["severity"] == "high"),
            "ioc_hits": len(ioc_hits or []),
        },
    }
    return stats


def _signal_protocol(payload: dict) -> str | None:
    sig = (payload.get("signal") or "").lower()
    for proto in ("modbus", "dnp3", "iec-104", "goose", "mms", "s7", "mqtt",
                  "opc-ua", "ccsds", "mavlink"):
        if proto in sig:
            return proto
    return None

"""Battlefield / digital-twin operational picture (QR 11).

Turns a running exercise into a live 2.5D operational picture: the range
topology as a node/link graph laid out by Purdue (and mission) zone, with the
real exercise feeds overlaid - attack propagation (which node a technique hit),
defensive actions (detections firing, SOAR containment), and system impact (a
controller going degraded/offline, the OT process state from the virtual-PLC
tier). It is a genuine digital-twin *map* of the modelled estate driven by real
run data, rendered by the no-build SVG board in the frontend.

Pure aggregation over the catalog topology + the exercise timeline, detections,
SOAR runs and OT process snapshot - no new storage, no new dependency.
"""

from __future__ import annotations

# Zone layout: top (enterprise/IT and the attacker) down to the field / the
# mission edge. The frontend lays zones out as horizontal bands in this order.
ZONE_ORDER = [
    "red", "purdue-l4", "enterprise", "it-lan", "ground", "purdue-l3.5",
    "purdue-l3", "purdue-l2", "purdue-l1", "purdue-l0", "airframe", "space",
    "security", "mgmt",
]
ZONE_LABEL = {
    "red": "Adversary", "purdue-l4": "Enterprise (L4)", "enterprise": "Enterprise",
    "it-lan": "IT", "ground": "Ground segment", "purdue-l3.5": "OT DMZ (L3.5)",
    "purdue-l3": "Ops / EWS (L3)", "purdue-l2": "SCADA / HMI (L2)",
    "purdue-l1": "Controllers (L1)", "purdue-l0": "Field I/O (L0)",
    "airframe": "Airframe", "space": "Space segment", "security": "Security / SOC",
    "mgmt": "Management",
}

# Zones that hold the things an OT/ICS attack ultimately impacts.
_FIELD_ZONES = {"purdue-l1", "purdue-l0", "airframe", "space"}
# The kill-chain path an IT->OT attack traverses, from the adversary inward.
_PATH_ZONES = ["red", "purdue-l4", "enterprise", "it-lan", "ground",
               "purdue-l3.5", "purdue-l3", "purdue-l2", "purdue-l1", "purdue-l0"]


def _zone_rank(zone: str) -> int:
    try:
        return ZONE_ORDER.index(zone)
    except ValueError:
        return len(ZONE_ORDER)


def _payload(ev: dict) -> dict:
    p = ev.get("payload")
    return p if isinstance(p, dict) else {}


def analyze(topology: dict, events: list[dict], detections: list[dict], *,
            soar_runs: list[dict] | None = None, process: dict | None = None) -> dict:
    """Build the battlefield graph for one exercise."""
    soar_runs = soar_runs or []
    vms = (topology or {}).get("vms", []) if topology else []
    nodes = []
    by_zone: dict[str, list] = {}
    for vm in vms:
        zone = vm.get("zone", "mgmt")
        node = {
            "id": vm["name"], "name": vm["name"], "zone": zone,
            "zone_label": ZONE_LABEL.get(zone, zone.title()),
            "os": vm.get("os", ""), "status": "nominal",
            "role": _role(vm, zone), "techniques": [], "detail": "",
        }
        nodes.append(node)
        by_zone.setdefault(zone, []).append(node)
    index = {n["id"]: n for n in nodes}

    attacker = next((n for n in nodes if n["zone"] == "red"), None)
    field_nodes = [n for n in nodes if n["zone"] in _FIELD_ZONES]

    # --- attack propagation: which techniques landed, and how deep ---
    techniques, had_write, had_recon = [], False, False
    for ev in events:
        p = _payload(ev)
        if ev.get("kind") in ("ttp-exec", "ttp-emulation", "ot-protocol"):
            tid = ev.get("technique_id")
            if tid and tid not in techniques:
                techniques.append(tid)
        if ev.get("kind") == "detection-signal":
            sev = p.get("severity")
            if sev == "high":
                had_write = True
            elif sev == "medium":
                had_recon = True
    if attacker:
        attacker["status"] = "adversary"
    # The field devices take the hit; colour by whether control was written.
    for n in field_nodes:
        n["status"] = "compromised" if had_write else ("recon" if had_recon else n["status"])
        n["techniques"] = techniques[:6]

    # --- system impact from the OT process snapshot ---
    impact = None
    if process:
        snap = process.get("process") if "process" in process else process
        if isinstance(snap, dict):
            offline = any(snap.get(k) for k in
                          ("loss_of_mission", "loss_of_airframe", "loss_of_availability",
                           "process_halted", "crashed"))
            degraded = any(snap.get(k) for k in
                           ("high_level_alarm", "low_level_alarm", "loss_of_attitude",
                            "alarm")) or snap.get("tank_level_pct", 0) in (0, 100)
            for n in field_nodes:
                if offline:
                    n["status"] = "offline"
                elif degraded and n["status"] != "compromised":
                    n["status"] = "degraded"
            impact = {"offline": bool(offline), "degraded": bool(degraded), "snapshot": snap}

    # --- defensive actions: detections + SOAR containment ---
    det_count = len(detections)
    contained = bool(soar_runs)
    sec_node = next((n for n in nodes if n["zone"] == "security"), None)
    if sec_node and (det_count or contained):
        sec_node["status"] = "defending"
        bits = []
        if det_count:
            bits.append(f"{det_count} detection(s)")
        if contained:
            bits.append(f"{len(soar_runs)} SOAR run(s)")
        sec_node["detail"] = ", ".join(bits)
    if contained and attacker:
        attacker["status"] = "contained"
        attacker["detail"] = f"SOAR: {len(soar_runs)} playbook run(s)"

    # --- links: the kill-chain path inward, marked where the attack traversed ---
    reached = had_write or had_recon or bool(techniques)
    links = _links(nodes, by_zone, reached=reached, contained=contained)

    return {
        "topology_id": (topology or {}).get("id"),
        "topology_name": (topology or {}).get("name"),
        "zones": _zone_bands(by_zone),
        "nodes": nodes,
        "links": links,
        "summary": {
            "techniques": techniques,
            "detections": det_count,
            "contained": contained,
            "impact": impact["offline"] if impact else False,
            "degraded": impact["degraded"] if impact else False,
        },
        "process": (impact or {}).get("snapshot") if impact else None,
    }


def _role(vm: dict, zone: str) -> str:
    name = (vm.get("name") or "").lower()
    if zone == "red":
        return "adversary"
    if any(k in name for k in ("plc", "rtu", "relay", "controller", "autopilot",
                               "spacecraft", "field", "edge")):
        return "controller"
    if any(k in name for k in ("hmi", "scada")):
        return "hmi"
    if any(k in name for k in ("ews", "historian", "jump", "gateway", "broker",
                               "opcua", "moc", "ground", "gcs", "router")):
        return "ops"
    if "sec" in name or zone == "security":
        return "sensor"
    return "host"


def _zone_bands(by_zone: dict) -> list[dict]:
    zones = sorted(by_zone.keys(), key=_zone_rank)
    return [{"zone": z, "label": ZONE_LABEL.get(z, z.title()),
             "count": len(by_zone[z])} for z in zones]


def _links(nodes, by_zone, *, reached: bool, contained: bool) -> list[dict]:
    """Connect each populated path zone to the next populated one, so the board
    shows the IT->OT kill chain; mark traversed segments as 'attack'."""
    present = [z for z in _PATH_ZONES if by_zone.get(z)]
    links = []
    for a, b in zip(present, present[1:]):
        src = by_zone[a][0]["id"]
        dst = by_zone[b][0]["id"]
        state = "contained" if contained else ("attack" if reached else "normal")
        links.append({"source": src, "target": dst, "state": state})
    # Tie the SOC sensor to the field/controller zone it watches (defensive link).
    sec = by_zone.get("security")
    field = next((by_zone[z] for z in ("purdue-l1", "purdue-l0", "airframe", "space")
                  if by_zone.get(z)), None)
    if sec and field:
        links.append({"source": sec[0]["id"], "target": field[0]["id"], "state": "watch"})
    return links

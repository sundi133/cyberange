"""IOC database (QR 2.3) - a first-class indicator-of-compromise store.

A shared, queryable indicator store that the detection engine, the NDR view, the
SOAR playbooks and the IOC-hunt labs all read from. Indicators are typed (ip,
domain, url, hash, email, ot-point), scoped either globally or to one exercise,
and tagged. A built-in seed set ships with the OT/ICS content so hunts and
block actions have something to resolve against out of the box; analysts and the
SIEM forwarder can add more at runtime.

This is an adapter onto the existing data model, not a MISP deployment: it stays
stdlib + SQLite/Postgres and works air-gapped.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import rbac
from .service import ServiceError

_TYPES = ("ip", "domain", "url", "hash", "email", "ot-point", "user-agent")

# Built-in indicators tied to the shipped OT/ICS + ransomware content. These are
# the ground-truth artefacts the live protocol engines and scenarios produce
# (attacker source addresses, C2 looking flows, known-bad control points), so a
# hunt or a block action resolves against real exercise data.
_SEED: list[dict] = [
    {"ioc_type": "ip", "value": "10.40.3.66", "severity": "high", "technique_id": "T0855",
     "tags": ["ot", "attacker-source"], "description": "Non-HMI source of unauthorized OT control writes (otsim capture)."},
    {"ioc_type": "ip", "value": "10.41.3.66", "severity": "high", "technique_id": "T0855",
     "tags": ["ot", "substation", "attacker-source"], "description": "Non-master source of DNP3/IEC-104 control in the substation range."},
    {"ioc_type": "ot-point", "value": "coil:0", "severity": "medium", "technique_id": "T0831",
     "tags": ["ot", "actuator"], "description": "Pump-run coil forced by unauthorized Modbus/MQTT/OPC-UA writes."},
    {"ioc_type": "ot-point", "value": "plant/pump/cmd", "severity": "high", "technique_id": "T0855",
     "tags": ["iiot", "mqtt", "actuator"], "description": "MQTT actuator command topic targeted by anonymous publishers."},
    {"ioc_type": "domain", "value": "update-telemetry.ot-cdn.net", "severity": "high", "technique_id": "T0869",
     "tags": ["c2", "ot"], "description": "Beacon-like C2 domain riding OT-looking telemetry traffic."},
    {"ioc_type": "hash", "value": "44d88612fea8a8f36de82e1278abb02f", "severity": "high", "technique_id": "T0853",
     "tags": ["malware", "eicar"], "description": "Benign EICAR-style test sample hash used by the malware-analysis labs."},
    {"ioc_type": "email", "value": "ot-maintenance@vendor-portal-support.com", "severity": "medium", "technique_id": "T0865",
     "tags": ["phishing", "initial-access"], "description": "Spearphish sender pattern used in the BlackEnergy/grid scenarios."},
    {"ioc_type": "user-agent", "value": "Cyберrange-ot-scan/1.0", "severity": "low", "technique_id": "T0842",
     "tags": ["recon"], "description": "OT discovery scanner user-agent seen during enumeration steps."},
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Iocs:
    def __init__(self, db, audit):
        self.db = db
        self._audit = audit
        self._seeded = False

    def _ensure_seed(self):
        if self._seeded:
            return
        row = self.db.query_one("SELECT id FROM iocs WHERE source='seed' LIMIT 1")
        if not row:
            for item in _SEED:
                self.db.execute(
                    "INSERT INTO iocs (ioc_type, value, source, severity, technique_id, "
                    "exercise_id, tags, description, added_by, ts_utc) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (item["ioc_type"], item["value"], "seed", item.get("severity", "medium"),
                     item.get("technique_id"), None, json.dumps(item.get("tags", [])),
                     item.get("description", ""), "system", _now()))
        self._seeded = True

    # ---- write ----------------------------------------------------------
    def add(self, actor: str, role: str, *, ioc_type: str, value: str,
            severity: str = "medium", technique_id: str | None = None,
            exercise_id: str | None = None, tags: list | None = None,
            description: str = "", source: str = "analyst") -> dict:
        rbac.require(role, "soar:respond")
        self._ensure_seed()
        if ioc_type not in _TYPES:
            raise ServiceError(f"ioc_type must be one of {', '.join(_TYPES)}", 400)
        if not (value or "").strip():
            raise ServiceError("indicator value is required", 400)
        new_id = self.db.execute_returning_id(
            "INSERT INTO iocs (ioc_type, value, source, severity, technique_id, "
            "exercise_id, tags, description, added_by, ts_utc) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (ioc_type, value.strip(), source, severity, technique_id, exercise_id,
             json.dumps(tags or []), description.strip(), actor, _now()))
        self._audit(actor, role, "ioc:add", f"{ioc_type}:{value}", severity)
        return {"id": new_id, "ioc_type": ioc_type, "value": value.strip()}

    # ---- read -----------------------------------------------------------
    def list(self, *, exercise_id: str | None = None, ioc_type: str | None = None,
             limit: int = 500) -> list[dict]:
        self._ensure_seed()
        where, params = ["(exercise_id IS NULL OR exercise_id=?)"], [exercise_id]
        if ioc_type:
            where.append("ioc_type=?")
            params.append(ioc_type)
        params.append(int(limit))
        rows = self.db.query(
            "SELECT * FROM iocs WHERE " + " AND ".join(where) + " ORDER BY id DESC LIMIT ?",
            tuple(params))
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["tags"] = json.loads(d.get("tags") or "[]")
            except (ValueError, TypeError):
                d["tags"] = []
            out.append(d)
        return out

    def match(self, text, *, exercise_id: str | None = None) -> list[dict]:
        """Return the IOCs whose value appears in `text` (a string, or any object
        JSON-serialised). The primitive the hunt labs and NDR view use."""
        if not isinstance(text, str):
            text = json.dumps(text, default=str)
        hits = []
        for ioc in self.list(exercise_id=exercise_id):
            if ioc["value"] and ioc["value"] in text:
                hits.append(ioc)
        return hits

    def match_timeline(self, events: list[dict], *, exercise_id: str | None = None) -> list[dict]:
        """Hunt the IOC store across a whole timeline. Returns {ioc, event_count}."""
        blob = json.dumps(events, default=str)
        out = []
        for ioc in self.list(exercise_id=exercise_id):
            n = blob.count(ioc["value"]) if ioc["value"] else 0
            if n:
                out.append({"ioc": ioc, "event_count": n})
        return out

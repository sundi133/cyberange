"""SOAR - security orchestration, automation & response (QR 2.3).

A playbook engine that fires response actions on detection events and scores the
mean time to respond (MTTR). Playbooks map a trigger (ATT&CK technique(s) + a
minimum severity) to an ordered set of response actions (isolate a host, disable
an account, block an IOC, restore a safe setpoint, snapshot for forensics,
notify). When the detection engine records a verdict, the matching playbook
fires automatically; the run is recorded with the actions taken and an MTTR
derived from the detection latency plus the orchestration time.

Actions are *simulated* - they are recorded as the response that would be taken,
not executed against live infrastructure - which keeps the platform inside its
safety contract while still exercising the SOC's response workflow and MTTR. It
is an adapter onto the existing detection feed, stdlib-only and air-gap safe.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import rbac
from .service import ServiceError

# Action catalog: type -> (human label, orchestration seconds).
_ACTION_SECONDS = {
    "isolate_host": 8, "disable_account": 5, "block_ioc": 4,
    "restore_setpoint": 12, "snapshot": 15, "rate_limit": 3, "notify": 2,
    "failover": 20, "quarantine_mailbox": 6,
}

# Response playbooks. `triggers` is matched against a detection's technique_id;
# `min_severity` gates which detections fire it.
_SEV_RANK = {"low": 1, "medium": 2, "high": 3}

PLAYBOOKS: list[dict] = [
    {
        "id": "PB-OT-UNAUTH-WRITE",
        "name": "OT unauthorized control write",
        "description": "Contain an unauthorized command/setpoint write to a controller or actuator.",
        "triggers": ["T0855", "T0831", "T0836", "T0806"],
        "min_severity": "high",
        "actions": [
            {"type": "isolate_host", "target": "attacker-source", "note": "quarantine the non-HMI source on the OT segment"},
            {"type": "restore_setpoint", "target": "controller", "note": "revert the forced coil/register/setpoint to the safe value"},
            {"type": "block_ioc", "target": "ot-point", "note": "block further writes to the targeted control point"},
            {"type": "notify", "target": "role:blue", "note": "alert the OT response team"},
        ],
    },
    {
        "id": "PB-OT-OUTAGE",
        "name": "OT loss of availability",
        "description": "Respond to a breaker trip / process stop / loss of availability.",
        "triggers": ["T0826", "T0814", "T0880", "T0816"],
        "min_severity": "high",
        "actions": [
            {"type": "isolate_host", "target": "attacker-source", "note": "cut the attacker's path to the control network"},
            {"type": "failover", "target": "control", "note": "fail control over to the backup/standby path"},
            {"type": "snapshot", "target": "historian", "note": "snapshot the historian for forensics"},
            {"type": "notify", "target": "role:instructor", "note": "escalate the outage to exercise control"},
        ],
    },
    {
        "id": "PB-OT-RECON",
        "name": "OT enumeration / discovery",
        "description": "Slow down and flag point/tag enumeration from a non-HMI host.",
        "triggers": ["T0861", "T0842", "T0840", "T0801"],
        "min_severity": "medium",
        "actions": [
            {"type": "rate_limit", "target": "attacker-source", "note": "rate-limit the enumerating host"},
            {"type": "notify", "target": "role:blue", "note": "raise a recon alert for correlation"},
        ],
    },
    {
        "id": "PB-RANSOMWARE",
        "name": "Ransomware / destructive impact",
        "description": "Contain ransomware or destructive wiper activity on a host.",
        "triggers": ["T1486", "T1490", "T0809", "T0828"],
        "min_severity": "high",
        "actions": [
            {"type": "isolate_host", "target": "infected-host", "note": "network-isolate the affected host"},
            {"type": "disable_account", "target": "compromised-user", "note": "disable the abused account"},
            {"type": "snapshot", "target": "infected-host", "note": "snapshot for recovery and forensics"},
            {"type": "notify", "target": "role:instructor", "note": "declare an incident"},
        ],
    },
    {
        "id": "PB-C2",
        "name": "Command-and-control beacon",
        "description": "Cut a C2 channel and block the indicator.",
        "triggers": ["T0869", "T0885", "T1071", "T1571"],
        "min_severity": "medium",
        "actions": [
            {"type": "block_ioc", "target": "c2", "note": "block the C2 domain/IP at the egress"},
            {"type": "isolate_host", "target": "beaconing-host", "note": "isolate the beaconing host"},
            {"type": "notify", "target": "role:blue", "note": "alert on the contained beacon"},
        ],
    },
    {
        "id": "PB-PHISH",
        "name": "Phishing / initial access",
        "description": "Respond to spearphishing used for initial access.",
        "triggers": ["T0865", "T1566", "T1078"],
        "min_severity": "medium",
        "actions": [
            {"type": "quarantine_mailbox", "target": "recipient", "note": "quarantine the phishing message"},
            {"type": "disable_account", "target": "recipient", "note": "reset/disable the targeted account"},
            {"type": "notify", "target": "role:blue", "note": "alert on the phishing attempt"},
        ],
    },
]

_BY_ID = {p["id"]: p for p in PLAYBOOKS}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _playbook_for(technique_id: str, severity: str) -> dict | None:
    rank = _SEV_RANK.get(severity, 0)
    for pb in PLAYBOOKS:
        if technique_id in pb["triggers"] and rank >= _SEV_RANK.get(pb["min_severity"], 0):
            return pb
    return None


def _orchestration_seconds(actions: list[dict]) -> int:
    return sum(_ACTION_SECONDS.get(a["type"], 5) for a in actions)


class Soar:
    def __init__(self, db, audit):
        self.db = db
        self._audit = audit

    def list_playbooks(self) -> list[dict]:
        out = []
        for pb in PLAYBOOKS:
            d = dict(pb)
            d["orchestration_seconds"] = _orchestration_seconds(pb["actions"])
            out.append(d)
        return out

    # ---- automatic response --------------------------------------------
    def auto_respond(self, exercise_id: str, detections: list[dict], *,
                     actor: str = "soar-engine") -> list[dict]:
        """Fire the matching playbook for each detection not yet responded to.
        Returns the new runs (each carries an `event` payload for the timeline).
        Idempotent per detection id."""
        done = {r["trigger_detection"] for r in self.db.query(
            "SELECT trigger_detection FROM soar_runs WHERE exercise_id=?", (exercise_id,))
            if r["trigger_detection"] is not None}
        runs = []
        for det in detections:
            did = det.get("id")
            if did in done:
                continue
            tech = det.get("technique_id") or ""
            sev = det.get("severity") or "medium"
            pb = _playbook_for(tech, sev)
            if not pb:
                continue
            run = self._record_run(exercise_id, pb, det, actor, status="auto")
            runs.append(run)
            done.add(did)
        return runs

    def run_playbook(self, actor: str, role: str, exercise_id: str, playbook_id: str,
                     detections: list[dict]) -> dict:
        """Manually fire a named playbook over the exercise's matching detections."""
        rbac.require(role, "soar:respond")
        pb = _BY_ID.get(playbook_id)
        if not pb:
            raise ServiceError(f"unknown playbook: {playbook_id}", 404)
        done = {r["trigger_detection"] for r in self.db.query(
            "SELECT trigger_detection FROM soar_runs WHERE exercise_id=?", (exercise_id,))
            if r["trigger_detection"] is not None}
        fired = []
        for det in detections:
            if det.get("id") in done:
                continue
            if det.get("technique_id") in pb["triggers"]:
                fired.append(self._record_run(exercise_id, pb, det, actor, status="manual"))
        self._audit(actor, role, "soar:run", f"{exercise_id}:{playbook_id}",
                    f"{len(fired)} action(s)")
        return {"playbook_id": playbook_id, "fired": len(fired), "runs": fired}

    def _record_run(self, exercise_id, pb, det, actor, *, status) -> dict:
        orchestration = _orchestration_seconds(pb["actions"])
        mttr = round(float(det.get("latency_s") or 0.0) + orchestration, 2)
        actions = [{"type": a["type"], "target": a["target"], "note": a["note"],
                    "label": a["type"].replace("_", " ")} for a in pb["actions"]]
        run_id = self.db.execute_returning_id(
            "INSERT INTO soar_runs (exercise_id, playbook_id, trigger_detection, "
            "technique_id, severity, actions, mttr_s, status, actor, ts_utc) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (exercise_id, pb["id"], det.get("id"), det.get("technique_id"),
             det.get("severity"), json.dumps(actions), mttr, status, actor, _now()))
        return {
            "id": run_id, "playbook_id": pb["id"], "playbook_name": pb["name"],
            "technique_id": det.get("technique_id"), "severity": det.get("severity"),
            "trigger_detection": det.get("id"), "actions": actions, "mttr_s": mttr,
            "status": status,
            "event": {"real": False, "playbook_id": pb["id"], "playbook": pb["name"],
                      "technique_id": det.get("technique_id"), "severity": det.get("severity"),
                      "actions": [a["type"] for a in actions], "mttr_s": mttr,
                      "title": f"SOAR: {pb['name']} ({len(actions)} actions, MTTR {mttr}s)"},
        }

    # ---- read -----------------------------------------------------------
    def runs(self, exercise_id: str) -> list[dict]:
        rows = self.db.query(
            "SELECT * FROM soar_runs WHERE exercise_id=? ORDER BY id", (exercise_id,))
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["actions"] = json.loads(d.get("actions") or "[]")
            except (ValueError, TypeError):
                d["actions"] = []
            out.append(d)
        return out

    def summary(self, exercise_id: str) -> dict:
        runs = self.runs(exercise_id)
        mttrs = [r["mttr_s"] for r in runs if r.get("mttr_s") is not None]
        actions = sum(len(r["actions"]) for r in runs)
        return {
            "runs": len(runs),
            "actions_taken": actions,
            "mttr_avg_s": round(sum(mttrs) / len(mttrs), 2) if mttrs else None,
            "mttr_best_s": round(min(mttrs), 2) if mttrs else None,
            "mttr_worst_s": round(max(mttrs), 2) if mttrs else None,
            "playbooks_fired": sorted({r["playbook_id"] for r in runs}),
        }

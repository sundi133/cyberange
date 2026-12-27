"""Notifications & participant communication (QR 14.6 / 13).

A lightweight, polled messaging layer so instructors and exercise controllers
can reach participants (announcements, real-time alerts, scenario updates) and
participants can message the instructor team back. No websockets - the dashboard
polls the feed, consistent with the rest of the UI, and it works air-gapped.

Audiences:
  * broadcast          - everyone on the platform
  * role   + audience  - everyone holding a role (e.g. all blue)
  * user   + audience  - a single account (direct message)
  * exercise + audience - everyone looking at a given exercise run

Kinds: announcement, alert, scenario-update, instructor-message, message
(participant -> instructors), event.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import rbac
from .service import ServiceError

_SCOPES = ("broadcast", "role", "user", "exercise")
_KINDS = ("announcement", "alert", "scenario-update", "instructor-message",
          "message", "event")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Notifications:
    def __init__(self, db, audit):
        self.db = db
        self._audit = audit

    # ---- posting --------------------------------------------------------
    def post(self, actor: str, actor_role: str, *, scope: str, kind: str,
             body: str, title: str = "", audience: str = "") -> dict:
        """Instructor/admin broadcast or targeted notification."""
        rbac.require(actor_role, "notify:send")
        return self._insert(actor, actor_role, scope, kind, body, title, audience)

    def send_to_instructors(self, actor: str, actor_role: str, body: str,
                            title: str = "") -> dict:
        """Any participant -> the instructor team (the participant comms channel).
        Needs only a valid session, not a send permission."""
        if not (body or "").strip():
            raise ServiceError("message body is required", 400)
        return self._insert(actor, actor_role, "role", "message", body,
                            title or f"Message from {actor}", "instructor")

    def _insert(self, actor, actor_role, scope, kind, body, title, audience) -> dict:
        if scope not in _SCOPES:
            raise ServiceError(f"scope must be one of {', '.join(_SCOPES)}", 400)
        if kind not in _KINDS:
            raise ServiceError(f"kind must be one of {', '.join(_KINDS)}", 400)
        if not (body or "").strip():
            raise ServiceError("message body is required", 400)
        if scope in ("role", "user", "exercise") and not audience:
            raise ServiceError(f"scope '{scope}' needs an audience", 400)
        if scope == "role" and audience not in rbac.ROLES:
            raise ServiceError(f"unknown role audience: {audience}", 400)
        nid = self.db.execute_returning_id(
            "INSERT INTO notifications (ts_utc, from_user, from_role, scope, "
            "audience, kind, title, body, meta) VALUES (?,?,?,?,?,?,?,?,?)",
            (_now(), actor, actor_role, scope, audience, kind, title.strip(),
             body.strip(), json.dumps({})))
        self._audit(actor, actor_role, "notify:post", f"{scope}:{audience or '*'}", kind)
        return {"id": nid, "scope": scope, "kind": kind, "audience": audience}

    # ---- reading --------------------------------------------------------
    def _visible_clause(self, role: str, exercise_id: str = ""):
        clauses = ["scope='broadcast'", "(scope='role' AND audience=?)",
                   "(scope='user' AND audience=?)"]
        params: list = [role, None]  # second filled with username by caller
        if exercise_id:
            clauses.append("(scope='exercise' AND audience=?)")
        return clauses, params

    def feed(self, username: str, role: str, *, exercise_id: str = "",
             limit: int = 50) -> list[dict]:
        where = ["scope='broadcast'", "(scope='role' AND audience=?)",
                 "(scope='user' AND audience=?)"]
        params: list = [role, username]
        if exercise_id:
            where.append("(scope='exercise' AND audience=?)")
            params.append(exercise_id)
        sql = ("SELECT * FROM notifications WHERE " + " OR ".join(where)
               + " ORDER BY id DESC LIMIT ?")
        params.append(int(limit))
        rows = self.db.query(sql, tuple(params))
        read = {r["notification_id"] for r in self.db.query(
            "SELECT notification_id FROM notification_reads WHERE username=?",
            (username,))}
        out = []
        for r in rows:
            d = dict(r)
            d.pop("meta", None)
            d["read"] = d["id"] in read
            out.append(d)
        return out

    def unread_count(self, username: str, role: str, *, exercise_id: str = "") -> int:
        return sum(1 for n in self.feed(username, role, exercise_id=exercise_id,
                                        limit=200) if not n["read"])

    def mark_read(self, username: str, notification_id: int) -> dict:
        self.db.execute(
            "INSERT OR IGNORE INTO notification_reads (notification_id, username, "
            "read_at) VALUES (?,?,?)", (int(notification_id), username, _now()))
        return {"ok": True}

    def mark_all_read(self, username: str, role: str) -> dict:
        for n in self.feed(username, role, limit=200):
            if not n["read"]:
                self.mark_read(username, n["id"])
        return {"ok": True}

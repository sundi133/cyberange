"""Stdlib HTTP server exposing the CyberRange REST API (FR-14) + static UI.

Auth is a lightweight header-based identity for the MVP: callers send
`X-CR-Role` and `X-CR-User`. In production this is replaced by SSO/OIDC
(spec section 6); the RBAC layer is unchanged.
"""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, quote

from . import catalog, execution, rbac, reporting
from .db import connect as db_connect
from .service import CyberRangeService, ServiceError


class FileResponse:
    """Return this from a handler to send a downloadable file."""
    def __init__(self, body, content_type: str, filename: str):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.content_type = content_type
        self.filename = filename


class RedirectResponse:
    """Return this from a handler to send a 302 redirect (used by the SSO flow)."""
    def __init__(self, location: str):
        self.location = location

FRONTEND_DIR = Path(__file__).parent.parent.parent / "frontend"

_STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


class Router:
    def __init__(self):
        self.routes: list[tuple[str, re.Pattern, callable]] = []

    def add(self, method: str, pattern: str, handler):
        regex = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")
        self.routes.append((method, regex, handler))

    def match(self, method: str, path: str):
        for m, regex, handler in self.routes:
            if m != method:
                continue
            match = regex.match(path)
            if match:
                return handler, match.groupdict()
        return None, None


def build_router(svc: CyberRangeService) -> Router:
    r = Router()

    # ---- catalog (FR-01) ----
    r.add("GET", "/api/health", lambda ctx: {
        "status": "ok", "service": "cyberrange",
        "execution": execution.execution_mode(svc._docker_ok),
        "targets": svc.target_tier(),
        "oidc": svc.oidc_enabled(),
        "saml": svc.saml_enabled(),
        "vplc": svc._vplc.enabled,
    })
    r.add("GET", "/api/tactics", lambda ctx: catalog.tactics())
    r.add("GET", "/api/reference", lambda ctx: catalog.reference())
    r.add("GET", "/api/topologies", lambda ctx: catalog.topologies())
    r.add("GET", "/api/topologies/{tid}",
          lambda ctx: catalog.get_topology(ctx["params"]["tid"])
          or _notfound("topology"))

    def scenarios_handler(ctx):
        q = ctx["query"]
        return catalog.search_scenarios(
            role=_first(q, "role"), tactic=_first(q, "tactic"),
            difficulty=_first(q, "difficulty"), technique=_first(q, "technique"),
            platform=_first(q, "platform"), query=_first(q, "q"),
        )
    r.add("GET", "/api/scenarios", scenarios_handler)
    r.add("GET", "/api/scenarios/{sid}",
          lambda ctx: catalog.get_scenario(ctx["params"]["sid"]) or _notfound("scenario"))
    r.add("POST", "/api/scenarios",
          lambda ctx: svc.create_scenario(ctx["user"], ctx["role"], ctx["body"]))

    def modules_handler(ctx):
        q = ctx["query"]
        return catalog.search_modules(
            platform=_first(q, "platform"), safety_class=_first(q, "safety_class"),
            technique=_first(q, "technique"), tactic=_first(q, "tactic"),
        )
    r.add("GET", "/api/modules", modules_handler)
    r.add("GET", "/api/modules/{mid}",
          lambda ctx: catalog.get_module(ctx["params"]["mid"]) or _notfound("module"))
    r.add("GET", "/api/detection-rules", lambda ctx: catalog.detection_rules())
    r.add("GET", "/api/frameworks", lambda ctx: catalog.frameworks())

    # ---- ranges (FR-03) ----
    r.add("GET", "/api/ranges", lambda ctx: svc.list_ranges(_first(ctx["query"], "tenant")))
    r.add("GET", "/api/ranges/{rid}", lambda ctx: svc.get_range(ctx["params"]["rid"]))
    r.add("GET", "/api/ranges/{rid}/process",
          lambda ctx: svc.range_process_state(ctx["params"]["rid"]))

    def create_range(ctx):
        b = ctx["body"]
        return svc.create_range(ctx["user"], ctx["role"], b["scenario_id"],
                                tenant=b.get("tenant", "default"),
                                ttl_hours=int(b.get("ttl_hours", 8)))
    r.add("POST", "/api/ranges", create_range)

    def range_action(ctx):
        b = ctx["body"]
        return svc.lifecycle_action(ctx["user"], ctx["role"],
                                    ctx["params"]["rid"], b["action"])
    r.add("POST", "/api/ranges/{rid}/actions", range_action)

    # ---- exercises ----
    r.add("GET", "/api/exercises",
          lambda ctx: svc.list_exercises(_first(ctx["query"], "range_id")))
    r.add("GET", "/api/exercises/{exid}", lambda ctx: svc.get_exercise(ctx["params"]["exid"]))

    def start_exercise(ctx):
        return svc.start_exercise(ctx["user"], ctx["role"], ctx["body"]["range_id"])
    r.add("POST", "/api/exercises", start_exercise)

    def timeline(ctx):
        # Role-aware: defenders get the redacted view so the timeline is
        # telemetry to investigate, not a list of what the attacker just did.
        return svc.search_logs(ctx["params"]["exid"], ctx["role"], limit=1000)["results"]
    r.add("GET", "/api/exercises/{exid}/timeline", timeline)

    def log_search(ctx):
        qs = ctx["query"]
        return svc.search_logs(
            ctx["params"]["exid"], ctx["role"],
            q=_first(qs, "q"), kind=_first(qs, "kind"),
            source=_first(qs, "source"), technique=_first(qs, "technique"),
            limit=int(_first(qs, "limit") or 300),
        )
    r.add("GET", "/api/exercises/{exid}/logs", log_search)
    r.add("GET", "/api/exercises/{exid}/log-sources",
          lambda ctx: svc.log_sources(ctx["params"]["exid"], ctx["role"]))

    def inject(ctx):
        b = ctx["body"]
        return svc.inject(ctx["user"], ctx["role"], ctx["params"]["exid"],
                          b["text"], b.get("type", "instructor"))
    r.add("POST", "/api/exercises/{exid}/injects", inject)

    def execute_module(ctx):
        b = ctx["body"]
        return svc.execute_module(ctx["user"], ctx["role"], ctx["params"]["exid"],
                                  b["module_id"], b.get("inputs"))
    r.add("POST", "/api/exercises/{exid}/modules", execute_module)

    def submit_evidence(ctx):
        b = ctx["body"]
        return svc.submit_evidence(ctx["user"], ctx["role"], ctx["params"]["exid"],
                                   description=b["description"],
                                   classification=b.get("classification", "synthetic"),
                                   linked_event=b.get("linked_event"))
    r.add("POST", "/api/exercises/{exid}/evidence", submit_evidence)
    r.add("GET", "/api/exercises/{exid}/evidence",
          lambda ctx: svc.list_evidence(ctx["params"]["exid"]))

    def record_detection(ctx):
        b = ctx["body"]
        return svc.record_detection(ctx["user"], ctx["role"], ctx["params"]["exid"],
                                    technique_id=b["technique_id"], verdict=b["verdict"],
                                    rule_version=b.get("rule_version", "v1"),
                                    latency_s=float(b.get("latency_s", 0)),
                                    fp_context=b.get("fp_context", ""))
    r.add("POST", "/api/exercises/{exid}/detections", record_detection)
    r.add("GET", "/api/exercises/{exid}/detections",
          lambda ctx: svc.list_detections(ctx["params"]["exid"]))

    # ---- SOC stack: SOAR / NDR / IOC-DB (QR 2.3, Phase 5) ----
    r.add("GET", "/api/soar/playbooks", lambda ctx: svc.soar_playbooks())
    r.add("GET", "/api/exercises/{exid}/soar",
          lambda ctx: svc.soar_runs(ctx["params"]["exid"]))

    def run_soar(ctx):
        return svc.run_soar_playbook(ctx["user"], ctx["role"], ctx["params"]["exid"],
                                     ctx["body"].get("playbook_id", ""))
    r.add("POST", "/api/exercises/{exid}/soar/run", run_soar)

    r.add("GET", "/api/exercises/{exid}/ndr",
          lambda ctx: svc.ndr_summary(ctx["params"]["exid"]))
    r.add("GET", "/api/exercises/{exid}/ioc-hunt",
          lambda ctx: svc.ioc_hunt(ctx["params"]["exid"]))

    r.add("GET", "/api/iocs",
          lambda ctx: svc.ioc_list(exercise_id=_first(ctx["query"], "exercise"),
                                    ioc_type=_first(ctx["query"], "type")))

    def add_ioc(ctx):
        b = ctx["body"]
        return svc.ioc_add(ctx["user"], ctx["role"], ioc_type=b.get("ioc_type", ""),
                           value=b.get("value", ""), severity=b.get("severity", "medium"),
                           technique_id=b.get("technique_id"),
                           exercise_id=b.get("exercise_id"), tags=b.get("tags"),
                           description=b.get("description", ""))
    r.add("POST", "/api/iocs", add_ioc)

    # ---- DFIR & malware-analysis labs (QR 5, Phase 4) ----
    r.add("GET", "/api/dfir-labs", lambda ctx: svc.dfir_labs())

    # ---- battlefield / digital-twin operational picture (QR 11, Phase 2) ----
    r.add("GET", "/api/exercises/{exid}/battlefield",
          lambda ctx: svc.battlefield(ctx["params"]["exid"]))

    def score(ctx):
        b = ctx["body"]
        return svc.score_exercise(ctx["user"], ctx["role"], ctx["params"]["exid"],
                                  b.get("raw_scores", {}), penalties=b.get("penalties"),
                                  overrides=b.get("overrides"))
    r.add("POST", "/api/exercises/{exid}/score", score)
    r.add("GET", "/api/exercises/{exid}/derived-scores",
          lambda ctx: svc.derived_dimension_scores(ctx["params"]["exid"]))

    def end_exercise(ctx):
        return svc.end_exercise(ctx["user"], ctx["role"], ctx["params"]["exid"])
    r.add("POST", "/api/exercises/{exid}/end", end_exercise)

    r.add("GET", "/api/exercises/{exid}/report",
          lambda ctx: svc.build_report(ctx["params"]["exid"]))

    def _report_dl(ctx, fmt, renderer, ctype):
        exid = ctx["params"]["exid"]
        report = svc.build_report(exid)
        return FileResponse(renderer(report), ctype, f"cyberrange-report-{exid}.{fmt}")
    r.add("GET", "/api/exercises/{exid}/report.json",
          lambda ctx: _report_dl(ctx, "json", reporting.report_json, "application/json"))
    r.add("GET", "/api/exercises/{exid}/report.csv",
          lambda ctx: _report_dl(ctx, "csv", reporting.report_csv, "text/csv"))
    r.add("GET", "/api/exercises/{exid}/report.html",
          lambda ctx: _report_dl(ctx, "html", reporting.report_html, "text/html; charset=utf-8"))
    r.add("GET", "/api/exercises/{exid}/report.docx",
          lambda ctx: _report_dl(ctx, "docx", reporting.report_docx,
                                 "application/vnd.openxmlformats-officedocument.wordprocessingml.document"))

    def purple(ctx):
        b = ctx["body"]
        return svc.purple_compare(b["baseline"], b["replay"])
    r.add("POST", "/api/purple/compare", purple)

    # ---- auth & users (FR-12) ----
    def login(ctx):
        b = ctx["body"]
        return svc.login(b.get("username", ""), b.get("password", ""),
                         b.get("mfa_code", ""))
    r.add("POST", "/api/login", login)

    def logout(ctx):
        if ctx.get("token"):
            svc.logout(ctx["token"])
        return {"ok": True}
    r.add("POST", "/api/logout", logout)

    def whoami(ctx):
        return {"username": ctx["user"], "role": ctx["role"],
                "display_name": ctx.get("display_name") or ctx["user"],
                "permissions": sorted(rbac.permissions_for(ctx["role"]))}
    r.add("GET", "/api/me", whoami)

    def change_password(ctx):
        b = ctx["body"]
        return svc.change_password(ctx["user"], ctx["role"],
                                   b.get("old_password", ""), b.get("new_password", ""))
    r.add("POST", "/api/me/password", change_password)

    # ---- MFA (TOTP + backup codes) ----
    r.add("GET", "/api/me/mfa", lambda ctx: svc.mfa_status(ctx["user"]))
    r.add("POST", "/api/me/mfa/setup", lambda ctx: svc.mfa_setup(ctx["user"]))
    r.add("POST", "/api/me/mfa/enable",
          lambda ctx: svc.mfa_enable(ctx["user"], ctx["body"].get("code", "")))
    r.add("POST", "/api/me/mfa/disable",
          lambda ctx: svc.mfa_disable(ctx["user"], ctx["body"].get("code", "")))

    # ---- notifications & participant communication (QR 14.6 / 13) ----
    r.add("GET", "/api/notifications",
          lambda ctx: svc.notifications.feed(
              ctx["user"], ctx["role"],
              exercise_id=_first(ctx["query"], "exercise") or ""))
    r.add("GET", "/api/notifications/unread",
          lambda ctx: {"unread": svc.notifications.unread_count(ctx["user"], ctx["role"])})

    def post_notification(ctx):
        b = ctx["body"]
        return svc.notifications.post(
            ctx["user"], ctx["role"], scope=b.get("scope", "broadcast"),
            kind=b.get("kind", "announcement"), body=b.get("body", ""),
            title=b.get("title", ""), audience=b.get("audience", ""))
    r.add("POST", "/api/notifications", post_notification)

    r.add("POST", "/api/notifications/read",
          lambda ctx: svc.notifications.mark_read(ctx["user"], ctx["body"].get("id")))
    r.add("POST", "/api/notifications/read-all",
          lambda ctx: svc.notifications.mark_all_read(ctx["user"], ctx["role"]))

    def message_instructors(ctx):
        b = ctx["body"]
        return svc.notifications.send_to_instructors(
            ctx["user"], ctx["role"], b.get("body", ""), b.get("title", ""))
    r.add("POST", "/api/messages", message_instructors)

    # ---- adversary (APT) profiles & randomized TTP (QR 2.2) ----
    r.add("GET", "/api/apt-profiles", lambda ctx: svc.apt_profiles())
    r.add("POST", "/api/apt/campaign",
          lambda ctx: svc.apt_campaign_plan(ctx["role"], ctx["body"].get("profile_id", "")))

    def apt_randomize(ctx):
        b = ctx["body"]
        return svc.apt_randomize(ctx["role"], int(b.get("count", 3) or 3),
                                 tactic=b.get("tactic", ""), matrix=b.get("matrix", ""))
    r.add("POST", "/api/apt/randomize", apt_randomize)

    # ---- OIDC single sign-on (optional) ----
    r.add("GET", "/api/auth/oidc/login",
          lambda ctx: RedirectResponse(svc.oidc_login_url()))

    def oidc_callback(ctx):
        q = ctx["query"]
        try:
            onetime = svc.oidc_callback(_first(q, "code"), _first(q, "state"))
            return RedirectResponse(f"/#sso={onetime}")
        except ServiceError as exc:
            return RedirectResponse(f"/#sso_error={quote(str(exc))}")
    r.add("GET", "/api/auth/oidc/callback", oidc_callback)

    r.add("POST", "/api/auth/oidc/exchange",
          lambda ctx: svc.oidc_exchange(ctx["body"].get("code", "")))

    # ---- SAML single sign-on (optional) ----
    r.add("GET", "/api/auth/saml/login",
          lambda ctx: RedirectResponse(svc.saml_login_redirect()))

    def saml_acs(ctx):
        # The IdP POSTs the signed assertion here (HTTP-POST binding, form
        # encoded). On success we hand the SPA the same one-time code the OIDC
        # flow uses; on failure we bounce to the login screen with a reason.
        try:
            onetime = svc.saml_acs(ctx["body"])
            return RedirectResponse(f"/#sso={onetime}")
        except ServiceError as exc:
            return RedirectResponse(f"/#sso_error={quote(str(exc))}")
    r.add("POST", "/api/auth/saml/acs", saml_acs)

    r.add("GET", "/api/auth/saml/metadata",
          lambda ctx: FileResponse(
              svc.saml_metadata(), "application/xml", "cyberrange-sp-metadata.xml"))

    r.add("POST", "/api/auth/saml/exchange",
          lambda ctx: svc.oidc_exchange(ctx["body"].get("code", "")))

    r.add("GET", "/api/roles", lambda ctx: rbac.role_matrix())

    r.add("GET", "/api/users", lambda ctx: svc.list_users(ctx["user"], ctx["role"]))

    def create_user(ctx):
        b = ctx["body"]
        return svc.create_user(ctx["user"], ctx["role"], b.get("username", ""),
                               b.get("password", ""), b.get("role", ""),
                               b.get("display_name"))
    r.add("POST", "/api/users", create_user)

    def set_active(ctx):
        b = ctx["body"]
        return svc.set_user_active(ctx["user"], ctx["role"],
                                   ctx["params"]["username"], bool(b.get("active", True)))
    r.add("POST", "/api/users/{username}/active", set_active)

    # ---- learning: cohorts / classes ----
    r.add("GET", "/api/cohorts", lambda ctx: svc.list_cohorts(ctx["user"], ctx["role"]))
    r.add("POST", "/api/cohorts",
          lambda ctx: svc.create_cohort(ctx["user"], ctx["role"], ctx["body"].get("name", "")))
    r.add("GET", "/api/cohorts/{cid}", lambda ctx: svc.get_cohort(ctx["params"]["cid"]))

    def cohort_member(ctx):
        b = ctx["body"]
        if b.get("remove"):
            return svc.remove_member(ctx["user"], ctx["role"], ctx["params"]["cid"], b["username"])
        return svc.add_member(ctx["user"], ctx["role"], ctx["params"]["cid"], b["username"])
    r.add("POST", "/api/cohorts/{cid}/members", cohort_member)

    r.add("POST", "/api/cohorts/{cid}/roster",
          lambda ctx: svc.import_roster(ctx["user"], ctx["role"], ctx["params"]["cid"],
                                        ctx["body"].get("csv", "")))

    def create_assignment(ctx):
        b = ctx["body"]
        return svc.create_assignment(ctx["user"], ctx["role"], ctx["params"]["cid"],
                                     b["scenario_id"], b.get("title"), b.get("due_at"))
    r.add("POST", "/api/cohorts/{cid}/assignments", create_assignment)
    r.add("GET", "/api/cohorts/{cid}/gradebook",
          lambda ctx: svc.gradebook(ctx["user"], ctx["role"], ctx["params"]["cid"]))
    r.add("GET", "/api/cohorts/{cid}/gradebook.csv",
          lambda ctx: FileResponse(
              reporting.gradebook_csv(svc.gradebook(ctx["user"], ctx["role"], ctx["params"]["cid"])),
              "text/csv", f"gradebook-{ctx['params']['cid']}.csv"))

    # ---- learning: student ----
    r.add("GET", "/api/learn/assignments",
          lambda ctx: svc.my_assignments(ctx["user"], ctx["role"]))
    r.add("GET", "/api/learn/lesson/{sid}",
          lambda ctx: (catalog.get_scenario(ctx["params"]["sid"]) or _notfound("lesson")))

    def learn_start(ctx):
        b = ctx["body"]
        return svc.start_lesson(ctx["user"], ctx["role"], b["scenario_id"],
                                b.get("assignment_id", "self"))
    r.add("POST", "/api/learn/start", learn_start)

    def learn_step(ctx):
        b = ctx["body"]
        return svc.run_lesson_step(ctx["user"], ctx["role"], b["scenario_id"],
                                   int(b["step_index"]), b.get("assignment_id", "self"))
    r.add("POST", "/api/learn/step", learn_step)

    def learn_quiz(ctx):
        b = ctx["body"]
        return svc.submit_quiz(ctx["user"], ctx["role"], b["scenario_id"],
                               b.get("answers", []), b.get("assignment_id", "self"))
    r.add("POST", "/api/learn/quiz", learn_quiz)

    # ---- SIEM (Wazuh alert-forwarder ingest) ----
    def siem_alert(ctx):
        b = ctx["body"]
        return svc.ingest_siem_alert(
            ctx["user"], ctx["role"], exercise_id=b["exercise_id"],
            rule_id=str(b.get("rule_id", "")), level=int(b.get("level", 0)),
            description=b.get("description", ""), technique_id=b.get("technique_id"),
            full_log=b.get("full_log"))
    r.add("POST", "/api/siem/alert", siem_alert)

    # ---- competitions / CTF / leaderboards ----
    r.add("GET", "/api/competitions", lambda ctx: svc.competitions.list(ctx["role"]))
    r.add("GET", "/api/competitions/{cid}",
          lambda ctx: svc.competitions.get(ctx["params"]["cid"], ctx["user"], ctx["role"]))

    def create_competition(ctx):
        b = ctx["body"]
        return svc.competitions.create(
            ctx["user"], ctx["role"], name=b.get("name", ""),
            description=b.get("description", ""), mode=b.get("mode", "ctf"),
            scoring=b.get("scoring", "static"), start_at=b.get("start_at"),
            end_at=b.get("end_at"), published=bool(b.get("published", False)),
            first_blood_bonus_pct=b.get("first_blood_bonus_pct", 0))
    r.add("POST", "/api/competitions", create_competition)

    def update_competition(ctx):
        return svc.competitions.update(ctx["user"], ctx["role"],
                                       ctx["params"]["cid"], **ctx["body"])
    r.add("POST", "/api/competitions/{cid}", update_competition)

    def add_challenge(ctx):
        b = ctx["body"]
        return svc.competitions.add_challenge(
            ctx["user"], ctx["role"], ctx["params"]["cid"], title=b.get("title", ""),
            flag=b.get("flag", ""), category=b.get("category", "misc"),
            technique_id=b.get("technique_id", ""), difficulty=b.get("difficulty", "medium"),
            points=b.get("points", 100), prompt=b.get("prompt", ""),
            hint=b.get("hint", ""), module_id=b.get("module_id", ""),
            min_points=b.get("min_points"), decay=b.get("decay"))
    r.add("POST", "/api/competitions/{cid}/challenges", add_challenge)

    def join_competition(ctx):
        return svc.competitions.join(ctx["user"], ctx["role"],
                                     ctx["params"]["cid"], ctx["body"].get("team", ""))
    r.add("POST", "/api/competitions/{cid}/teams", join_competition)

    def submit_flag(ctx):
        b = ctx["body"]
        return svc.competitions.submit_flag(
            ctx["user"], ctx["role"], ctx["params"]["cid"],
            b.get("challenge_id", ""), b.get("flag", ""))
    r.add("POST", "/api/competitions/{cid}/submit", submit_flag)

    def run_lab(ctx):
        return svc.competitions.run_lab(ctx["user"], ctx["role"],
                                        ctx["params"]["cid"], ctx["params"]["chid"])
    r.add("POST", "/api/competitions/{cid}/challenges/{chid}/run", run_lab)

    r.add("GET", "/api/competitions/{cid}/leaderboard",
          lambda ctx: svc.competitions.leaderboard(ctx["params"]["cid"], ctx["role"]))

    # ---- credentials: skills reports & certificates ----
    _DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    r.add("GET", "/api/learn/skills",
          lambda ctx: svc.credentials.skills(ctx["user"], ctx["role"]))
    r.add("GET", "/api/learn/skills.docx",
          lambda ctx: FileResponse(
              reporting.skills_report_docx(svc.credentials.skills(ctx["user"], ctx["role"])),
              _DOCX, "cyberrange-skills.docx"))
    r.add("GET", "/api/learn/skills/{username}",
          lambda ctx: svc.credentials.skills(ctx["user"], ctx["role"], ctx["params"]["username"]))

    def issue_cert(ctx):
        b = ctx["body"]
        return svc.credentials.issue(
            ctx["user"], ctx["role"], username=b.get("username", ""),
            kind=b.get("kind", "skills"), subject_id=b.get("subject_id"),
            title=b.get("title"))
    r.add("POST", "/api/certificates", issue_cert)
    r.add("GET", "/api/certificates",
          lambda ctx: svc.credentials.list(ctx["user"], ctx["role"],
                                           _first(ctx["query"], "username")))
    r.add("GET", "/api/certificates/{cid}",
          lambda ctx: svc.credentials.get(ctx["params"]["cid"]))
    r.add("GET", "/api/certificates/{cid}/cert.docx",
          lambda ctx: FileResponse(
              reporting.certificate_docx(svc.credentials.get(ctx["params"]["cid"])),
              _DOCX, f"certificate-{ctx['params']['cid']}.docx"))
    r.add("GET", "/api/verify/{code}",
          lambda ctx: svc.credentials.verify(ctx["params"]["code"]))

    # ---- admin ----
    r.add("GET", "/api/audit",
          lambda ctx: svc.audit_log(ctx["role"], int(_first(ctx["query"], "limit") or 200)))

    return r


def _first(query: dict, key: str):
    v = query.get(key)
    return v[0] if v else None


def _notfound(kind: str):
    raise ServiceError(f"Unknown {kind}", 404)


PUBLIC_ROUTES = {("POST", "/api/login"), ("GET", "/api/health")}


class _Handler(BaseHTTPRequestHandler):
    router: Router = None
    svc: CyberRangeService = None
    dev_auth: bool = False
    server_version = "CyberRange/0.1"

    def log_message(self, fmt, *args):  # quieter default logging
        pass

    # Security response headers applied to every response (API, files, static,
    # and errors). TLS/HSTS is terminated and set at the reverse proxy, so it is
    # intentionally not emitted here. CSP allows inline styles because the SPA
    # writes a few inline style attributes; no inline <script> is used.
    _SECURITY_HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        ),
    }

    def end_headers(self):
        for name, value in self._SECURITY_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, fr: "FileResponse"):
        self.send_response(200)
        self.send_header("Content-Type", fr.content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{fr.filename}"')
        self.send_header("Content-Length", str(len(fr.body)))
        self.end_headers()
        self.wfile.write(fr.body)

    def _serve_static(self, path):
        if path in ("/", ""):
            path = "/index.html"
        target = (FRONTEND_DIR / path.lstrip("/")).resolve()
        try:
            target.relative_to(FRONTEND_DIR.resolve())
        except ValueError:
            self._send_json({"error": "forbidden"}, 403)
            return
        if not target.is_file():
            self._send_json({"error": "not found"}, 404)
            return
        ctype = _STATIC_TYPES.get(target.suffix, "application/octet-stream")
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, method):
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            if method == "GET":
                return self._serve_static(path)
            self._send_json({"error": "not found"}, 404)
            return

        handler, params = self.router.match(method, path)
        if handler is None:
            self._send_json({"error": f"no route for {method} {path}"}, 404)
            return

        # Identity resolution: a Bearer session token is the real path. Header
        # identity (X-CR-Role/X-CR-User) is a dev/testing convenience and is
        # OFF unless dev_auth is enabled (CR_DEV_AUTH=1) - otherwise a public
        # deployment would grant admin to any unauthenticated caller.
        token = None
        display_name = None
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()

        is_public = ((method, path) in PUBLIC_ROUTES
                     or (method == "GET" and path.startswith("/api/verify/"))
                     or path.startswith("/api/auth/oidc/")
                     or path.startswith("/api/auth/saml/"))
        role = user = None
        if token:
            session = self.svc.resolve_token(token)
            if not session and not is_public:
                self._send_json({"error": "invalid or expired session"}, 401)
                return
            if session:
                role = session["role"]
                user = session["username"]
                display_name = session["display_name"]
        elif self.dev_auth:
            role = self.headers.get("X-CR-Role", "admin")
            user = self.headers.get("X-CR-User", "anonymous")
            if role not in rbac.ROLES:
                self._send_json({"error": f"unknown role '{role}'"}, 401)
                return

        if role is None and not is_public:
            self._send_json({"error": "authentication required"}, 401)
            return
        if role is None:  # public route reached without identity
            role, user = "admin", "anonymous"

        body = {}
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            raw = self.rfile.read(length)
            ctype = (self.headers.get("Content-Type", "") or "").split(";")[0].strip()
            if ctype == "application/x-www-form-urlencoded":
                # Used by the SAML HTTP-POST binding: the IdP posts the assertion
                # as a form, not JSON. Flatten to first values.
                from urllib.parse import parse_qs as _pq
                body = {k: v[0] for k, v in _pq(raw.decode("utf-8", "replace")).items()}
            else:
                try:
                    body = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    self._send_json({"error": "invalid JSON body"}, 400)
                    return

        ctx = {
            "params": params, "query": parse_qs(parsed.query),
            "body": body, "role": role, "user": user,
            "token": token, "display_name": display_name,
        }
        try:
            result = handler(ctx)
            if isinstance(result, FileResponse):
                self._send_file(result)
            elif isinstance(result, RedirectResponse):
                self.send_response(302)
                self.send_header("Location", result.location)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_json(result if result is not None else {})
        except ServiceError as exc:
            self._send_json({"error": str(exc)}, exc.status)
        except rbac.AuthorizationError as exc:
            self._send_json({"error": str(exc)}, 403)
        except KeyError as exc:
            self._send_json({"error": f"missing field: {exc}"}, 400)
        except Exception as exc:  # noqa: BLE001 - surface unexpected errors as 500
            self._send_json({"error": f"internal error: {exc}"}, 500)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def make_server(host: str = "127.0.0.1", port: int = 8080,
                db_path: str | None = None,
                dev_auth: bool = False) -> ThreadingHTTPServer:
    db = db_connect(db_path)  # Postgres/Supabase if DATABASE_URL is set, else SQLite
    svc = CyberRangeService(db)
    router = build_router(svc)
    handler = type("BoundHandler", (_Handler,),
                   {"router": router, "svc": svc, "dev_auth": dev_auth})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.cyberrange_service = svc  # type: ignore[attr-defined]
    return httpd


def run(host: str = "127.0.0.1", port: int = 8080, db_path: str | None = None,
        dev_auth: bool | None = None):
    if dev_auth is None:
        dev_auth = os.environ.get("CR_DEV_AUTH", "").lower() in ("1", "true", "yes")
    httpd = make_server(host, port, db_path, dev_auth=dev_auth)
    mode = "DEV header-auth ENABLED" if dev_auth else "token auth only"
    print(f"CyberRange control plane listening on http://{host}:{port} ({mode})")
    print(f"Dashboard: http://{host}:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        httpd.shutdown()

"""Named adversary (APT) profiles and randomized TTP selection (QR 2.2).

Each profile is a real-world threat actor mapped to the ATT&CK techniques it is
known for. At runtime the profile is resolved against the signed module catalog
so the UI shows which of the actor's TTPs can actually be launched now, and can
run them as a campaign (in ATT&CK-tactic order) or pick a randomized subset.

Pure module: no service import. Resolution raises ValueError; the service layer
translates to a ServiceError. Launching still goes through the normal signed,
safety-classed execution path - this only *selects* the modules.
"""

from __future__ import annotations

import random

from . import catalog

# ATT&CK tactic order (Enterprise, then ICS) used to sequence a campaign.
_TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
    # ICS tactics
    "Inhibit Response Function", "Impair Process Control",
]

PROFILES = [
    {"id": "APT29", "name": "APT29 (Cozy Bear)", "origin": "RU-SVR",
     "matrix": "enterprise",
     "description": "Stealthy espionage: spear-phish, valid accounts, living-off-the-land, slow exfil.",
     "techniques": ["T1566", "T1204", "T1059", "T1078", "T1021", "T1003",
                    "T1552", "T1070", "T1071", "T1041"]},
    {"id": "APT28", "name": "APT28 (Fancy Bear)", "origin": "RU-GRU",
     "matrix": "enterprise",
     "description": "Aggressive intrusion set: exploit public apps, credential theft, scheduled tasks.",
     "techniques": ["T1566", "T1190", "T1059", "T1053", "T1003", "T1021",
                    "T1005", "T1041"]},
    {"id": "LAZARUS", "name": "Lazarus Group", "origin": "KP",
     "matrix": "enterprise",
     "description": "Financially-motivated + destructive: phishing, user execution, ransomware impact.",
     "techniques": ["T1566", "T1204", "T1059", "T1486", "T1070", "T1105",
                    "T1041"]},
    {"id": "FIN7", "name": "FIN7", "origin": "CRIME",
     "matrix": "enterprise",
     "description": "E-crime: weaponized documents, scheduled tasks, collection and exfil of payment data.",
     "techniques": ["T1566", "T1204", "T1059", "T1053", "T1021", "T1005",
                    "T1041"]},
    {"id": "VOLT", "name": "Volt Typhoon", "origin": "CN",
     "matrix": "enterprise",
     "description": "Living-off-the-land against critical infrastructure: valid accounts, LOTL discovery, no malware.",
     "techniques": ["T1190", "T1078", "T1059", "T1003", "T1021", "T1070",
                    "T1552"]},
    {"id": "SANDWORM", "name": "Sandworm (OT)", "origin": "RU-GRU",
     "matrix": "ics",
     "description": "ICS-capable destructive actor: unauthorized command, alarm suppression, loss of control.",
     "techniques": ["T0866", "T0855", "T0831", "T0836", "T0863", "T0816",
                    "T0813"]},
]

_BY_ID = {p["id"]: p for p in PROFILES}


def _tactic_rank(tactic: str) -> int:
    try:
        return _TACTIC_ORDER.index(tactic)
    except ValueError:
        return len(_TACTIC_ORDER)


def _is_runnable(m: dict) -> bool:
    return bool(m.get("signed")) and bool((m.get("execution") or {}).get("adapter"))


def _modules_for(techniques, modules) -> list[dict]:
    want = set(techniques)
    hit = [m for m in modules if want.intersection(m.get("technique_ids", []))]
    # dedupe by id, keep first
    seen, out = set(), []
    for m in hit:
        if m["id"] not in seen:
            seen.add(m["id"])
            out.append(m)
    return out


def _curated_rank(m: dict) -> int:
    """Prefer hand-authored modules over bulk-imported atomics in a campaign."""
    mid = m.get("id", "")
    if mid.startswith("CR-MOD-"):
        return 0
    if mid.startswith("CR-ICS-"):
        return 1
    return 2


def _one_module_per_technique(techniques, modules, runnable_only=True) -> list[dict]:
    """A clean campaign: the single best runnable module for each of the actor's
    techniques (curated preferred), rather than every atomic that matches."""
    pool = modules
    if runnable_only:
        pool = [m for m in modules if _is_runnable(m)]
    chosen, used_ids = [], set()
    for tech in techniques:
        cands = [m for m in pool if tech in m.get("technique_ids", [])
                 and m["id"] not in used_ids]
        if not cands:
            continue
        best = sorted(cands, key=lambda m: (_curated_rank(m), m["id"]))[0]
        chosen.append(best)
        used_ids.add(best["id"])
    return chosen


def _slim(m: dict) -> dict:
    return {"id": m["id"], "name": m.get("name", ""),
            "technique_ids": m.get("technique_ids", []),
            "tactic": m.get("tactic", ""), "safety_class": m.get("safety_class", ""),
            "platform": m.get("platform", ""), "runnable": _is_runnable(m)}


def list_profiles() -> list[dict]:
    """All profiles with live coverage against the current module catalog."""
    modules = catalog.modules()
    out = []
    for p in PROFILES:
        matched = _modules_for(p["techniques"], modules)
        covered = sorted({t for m in matched for t in m.get("technique_ids", [])
                          if t in set(p["techniques"])})
        campaign = _one_module_per_technique(p["techniques"], modules,
                                             runnable_only=True)
        out.append({
            "id": p["id"], "name": p["name"], "origin": p["origin"],
            "matrix": p["matrix"], "description": p["description"],
            "techniques": p["techniques"],
            "techniques_covered": covered,
            "coverage_pct": round(100 * len(covered) / len(p["techniques"])),
            "modules_matched": len(matched),
            "runnable_modules": len(campaign),  # clean campaign step count
        })
    return out


def campaign_plan(profile_id: str, *, runnable_only: bool = True) -> dict:
    """The ordered module sequence for an actor's campaign (ATT&CK-tactic order)."""
    p = _BY_ID.get((profile_id or "").upper())
    if not p:
        raise ValueError(f"unknown APT profile: {profile_id}")
    matched = _one_module_per_technique(p["techniques"], catalog.modules(),
                                        runnable_only=runnable_only)
    matched.sort(key=lambda m: (_tactic_rank(m.get("tactic", "")), m["id"]))
    return {"profile": {"id": p["id"], "name": p["name"], "matrix": p["matrix"],
                        "description": p["description"]},
            "steps": [_slim(m) for m in matched]}


def randomized_ttp(count: int = 3, *, tactic: str = "", matrix: str = "",
                   seed=None) -> list[dict]:
    """A random selection of runnable modules, optionally scoped to a tactic or
    matrix (enterprise vs ics). Deterministic when `seed` is given."""
    pool = [m for m in catalog.modules() if _is_runnable(m)]
    if matrix == "ics":
        pool = [m for m in pool if any(t.startswith("T0") for t in m.get("technique_ids", []))]
    elif matrix == "enterprise":
        pool = [m for m in pool if not any(t.startswith("T0") for t in m.get("technique_ids", []))]
    if tactic:
        pool = [m for m in pool if m.get("tactic", "").lower() == tactic.lower()]
    if not pool:
        raise ValueError("no runnable modules match that filter")
    rng = random.Random(seed)
    k = max(1, min(int(count), len(pool)))
    picks = rng.sample(pool, k)
    picks.sort(key=lambda m: (_tactic_rank(m.get("tactic", "")), m["id"]))
    return [_slim(m) for m in picks]

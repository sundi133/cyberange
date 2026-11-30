"""Content catalog loader (FR-01).

Loads immutable seed content (tactics, TTP modules, scenarios, topologies,
reference tables) from JSON and offers search/filter over it.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path

SEED_DIR = Path(__file__).parent / "seed"


@functools.lru_cache(maxsize=None)
def _load(name: str):
    with open(SEED_DIR / f"{name}.json", encoding="utf-8") as fh:
        return json.load(fh)


@functools.lru_cache(maxsize=None)
def _ics_pack(name: str):
    """Optional ATT&CK-for-ICS (OT/SCADA) content shipped as a cohesive, removable
    `*.ics.json` pack and merged into the catalog. ICS is a separate ATT&CK matrix
    (its own 12 tactics and T0xxx techniques), so it lives beside the enterprise
    seed rather than inside it. Absent file -> empty (pack simply not installed)."""
    path = SEED_DIR / f"{name}.ics.json"
    if not path.exists():
        return {} if name == "frameworks" else []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def tactics() -> list[dict]:
    # Enterprise ATT&CK tactics plus the ATT&CK-for-ICS tactics (OT/SCADA pack).
    return list(_load("tactics")) + list(_ics_pack("tactics"))


@functools.lru_cache(maxsize=None)
def _staged_modules() -> list[dict]:
    # Imported-but-unreviewed content (e.g. from import_atomics.py) lands here.
    # Every entry is signed: false, so the service refuses to execute it until a
    # reviewer classifies and signs it. Optional: absent file -> no staged content.
    path = SEED_DIR / "modules.staged.json"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


@functools.lru_cache(maxsize=None)
def _imported_modules() -> list[dict]:
    # Vetted, signed external content shipped with the product (e.g. the
    # reviewed Atomic Red Team Linux-shell starter pack). Unlike the staged
    # file this is committed, so the hands-on labs it backs ship by default.
    # Optional: absent file -> none.
    path = SEED_DIR / "modules.imported.json"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def modules() -> list[dict]:
    """Curated seed modules, the shipped imported pack, the OT/SCADA (ICS) pack,
    and any locally staged (imported, unsigned) modules."""
    return (list(_load("modules")) + list(_imported_modules())
            + list(_ics_pack("modules")) + list(_staged_modules()))


@functools.lru_cache(maxsize=None)
def _staged_scenarios() -> list[dict]:
    # Authored scenarios (e.g. from build_scenarios.py) land here. A scenario is
    # a composition of already-signed modules, so it carries no signing of its
    # own; the builder validates that every referenced module exists and is
    # signed. Optional: absent file -> no custom scenarios.
    path = SEED_DIR / "scenarios.staged.json"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


@functools.lru_cache(maxsize=None)
def _imported_scenarios() -> list[dict]:
    # Committed, generated drill scenarios (e.g. per-technique ART drills from
    # scenario_gen). Shipped with the product, unlike the local staged file.
    path = SEED_DIR / "scenarios.imported.json"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def scenarios() -> list[dict]:
    """Curated seed scenarios, the shipped generated drills, the OT/SCADA (ICS)
    pack, and any authored (locally staged) scenarios."""
    return (list(_load("scenarios")) + list(_imported_scenarios())
            + list(_ics_pack("scenarios")) + list(_staged_scenarios()))


def topologies() -> list[dict]:
    # Enterprise reference topologies plus the Purdue-model OT ranges (ICS pack).
    return list(_load("topologies")) + list(_ics_pack("topologies"))


def reference() -> dict:
    return _load("reference")


def detection_rules() -> list[dict]:
    return _load("detections")


def frameworks() -> dict:
    # Enterprise crosswalk, with the ATT&CK-for-ICS technique overlay merged in so
    # OT/SCADA (T0xxx) techniques count toward NIST CSF / NICE / CIS / CAE coverage.
    base = _load("frameworks")
    overlay = _ics_pack("frameworks")
    if not overlay:
        return base
    merged = dict(base)
    techs = dict(base.get("techniques", {}))
    techs.update(overlay.get("techniques", {}))
    merged["techniques"] = techs
    return merged


def technique_frameworks(technique_id: str) -> dict:
    """Crosswalk entry (NIST CSF / NICE / CIS / CAE) for one ATT&CK technique."""
    return frameworks().get("techniques", {}).get(technique_id, {})


def framework_coverage(technique_ids) -> dict:
    """Aggregate the framework crosswalk across a set of ATT&CK techniques.

    Returns, per framework, the distinct set of items those techniques map to
    (e.g. which NIST CSF functions, NICE roles, CIS controls, CAE units were
    exercised). Used for accreditation-evidence style coverage reporting.
    """
    fw = frameworks().get("techniques", {})
    out = {"nist_csf": set(), "nice": set(), "cis": set(), "cae": set(),
           "mapped": [], "unmapped": []}
    for tid in technique_ids:
        entry = fw.get(tid)
        if not entry:
            out["unmapped"].append(tid)
            continue
        out["mapped"].append(tid)
        for key in ("nist_csf", "nice", "cis", "cae"):
            out[key].update(entry.get(key, []))
    return {
        "nist_csf": sorted(out["nist_csf"]),
        "nice": sorted(out["nice"]),
        "cis": sorted(out["cis"]),
        "cae": sorted(out["cae"]),
        "mapped_techniques": sorted(out["mapped"]),
        "unmapped_techniques": sorted(out["unmapped"]),
    }


def get_scenario(scenario_id: str) -> dict | None:
    return next((s for s in scenarios() if s["id"] == scenario_id), None)


def get_module(module_id: str) -> dict | None:
    return next((m for m in modules() if m["id"] == module_id), None)


def get_topology(topology_id: str) -> dict | None:
    return next((t for t in topologies() if t["id"] == topology_id), None)


def search_scenarios(
    *,
    role: str | None = None,
    tactic: str | None = None,
    difficulty: str | None = None,
    technique: str | None = None,
    platform: str | None = None,
    query: str | None = None,
) -> list[dict]:
    """FR-01: search/filter the scenario catalog."""
    results = scenarios()
    if difficulty:
        results = [s for s in results if s.get("difficulty") == difficulty]
    if technique:
        results = [s for s in results if technique in s.get("technique_ids", [])]
    if role:
        results = [
            s for s in results
            if any(o.get("role") == role for o in s.get("objectives", []))
            or role in s.get("mode", "")
        ]
    if platform:
        results = [
            s for s in results
            if any(
                (get_module(mid) or {}).get("platform") == platform
                for mid in s.get("module_ids", [])
            )
        ]
    if tactic:
        tactic_l = tactic.lower()
        tech_for_tactic = {
            t["attack"] for t in tactics() if tactic_l in t["tactic"].lower()
        }
        # attack fields may be compound like "T1087/T1018"
        flat = set()
        for a in tech_for_tactic:
            flat.update(a.split("/"))
        results = [
            s for s in results
            if flat & set(s.get("technique_ids", []))
        ]
    if query:
        q = query.lower()
        results = [
            s for s in results
            if q in s["name"].lower() or q in s.get("team_objective", "").lower()
        ]
    return results


def search_modules(
    *,
    platform: str | None = None,
    safety_class: str | None = None,
    technique: str | None = None,
    tactic: str | None = None,
) -> list[dict]:
    results = modules()
    if platform:
        results = [m for m in results if m.get("platform") == platform]
    if safety_class:
        results = [m for m in results if m.get("safety_class") == safety_class]
    if technique:
        results = [m for m in results if technique in m.get("technique_ids", [])]
    if tactic:
        results = [m for m in results if m.get("tactic", "").lower() == tactic.lower()]
    return results

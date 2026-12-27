"""APT-profile resolution and randomized TTP selection."""

import unittest

from cyberrange import apt
from cyberrange.db import Database
from cyberrange.service import CyberRangeService, ServiceError


class AptModuleTest(unittest.TestCase):
    def test_profiles_resolve_against_catalog(self):
        profs = apt.list_profiles()
        self.assertGreaterEqual(len(profs), 6)
        by_id = {p["id"]: p for p in profs}
        self.assertIn("APT29", by_id)
        self.assertIn("SANDWORM", by_id)
        for p in profs:
            self.assertLessEqual(p["coverage_pct"], 100)
            self.assertGreaterEqual(p["coverage_pct"], 0)

    def test_campaign_is_one_module_per_technique_in_tactic_order(self):
        plan = apt.campaign_plan("APT29")
        steps = plan["steps"]
        self.assertTrue(steps)
        # no more steps than techniques, and no duplicate modules
        self.assertLessEqual(len(steps), len(by_techniques("APT29")))
        ids = [s["id"] for s in steps]
        self.assertEqual(len(ids), len(set(ids)))
        # tactic order is non-decreasing
        ranks = [apt._tactic_rank(s["tactic"]) for s in steps]
        self.assertEqual(ranks, sorted(ranks))
        # every step is runnable
        self.assertTrue(all(s["runnable"] for s in steps))

    def test_sandworm_selects_ics_modules(self):
        plan = apt.campaign_plan("SANDWORM")
        self.assertTrue(plan["steps"])
        self.assertTrue(any(s["id"].startswith("CR-ICS-") for s in plan["steps"]))

    def test_unknown_profile_raises(self):
        with self.assertRaises(ValueError):
            apt.campaign_plan("NOPE")

    def test_randomized_is_deterministic_with_seed(self):
        a = apt.randomized_ttp(3, seed=42)
        b = apt.randomized_ttp(3, seed=42)
        self.assertEqual([m["id"] for m in a], [m["id"] for m in b])
        self.assertLessEqual(len(a), 3)

    def test_randomized_matrix_filter(self):
        ics = apt.randomized_ttp(5, matrix="ics", seed=1)
        self.assertTrue(all(any(t.startswith("T0") for t in m["technique_ids"])
                            for m in ics))
        ent = apt.randomized_ttp(5, matrix="enterprise", seed=1)
        self.assertTrue(all(not any(t.startswith("T0") for t in m["technique_ids"])
                            for m in ent))


def by_techniques(pid):
    return next(p["techniques"] for p in apt.PROFILES if p["id"] == pid)


class AptServiceTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))

    def test_campaign_requires_execute_permission(self):
        # blue cannot execute modules -> cannot plan an attack campaign
        with self.assertRaises(Exception):
            self.svc.apt_campaign_plan("blue", "APT29")
        plan = self.svc.apt_campaign_plan("admin", "APT29")
        self.assertTrue(plan["steps"])

    def test_randomize_bad_filter(self):
        with self.assertRaises(ServiceError):
            self.svc.apt_randomize("admin", 3, tactic="NoSuchTactic")


if __name__ == "__main__":
    unittest.main()

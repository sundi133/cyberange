"""DFIR & malware-analysis labs (Phase 4): deterministic, self-contained, benign.

Proves every lab has a derivable flag that matches the artefact embedded in its
prompt, that the families QR 5 names are covered, and that the labs fold into the
Practice Arena competition.
"""

import base64
import codecs
import hashlib
import re
import unittest

from cyberrange import dfir
from cyberrange.competitions import Competitions
from cyberrange.db import Database


class DfirLabShapeTest(unittest.TestCase):
    def setUp(self):
        self.labs = dfir.generate_dfir_labs()

    def test_labs_present_and_well_formed(self):
        self.assertGreaterEqual(len(self.labs), 12)
        for l in self.labs:
            for key in ("title", "flag", "category", "points", "difficulty", "prompt"):
                self.assertTrue(l.get(key) not in (None, ""), f"{l['title']} missing {key}")
            self.assertIn(l["category"], ("malware-analysis", "forensics"))

    def test_titles_unique(self):
        titles = [l["title"] for l in self.labs]
        self.assertEqual(len(titles), len(set(titles)))

    def test_both_families_covered(self):
        cats = {l["category"] for l in self.labs}
        self.assertIn("malware-analysis", cats)
        self.assertIn("forensics", cats)

    def test_summary_counts(self):
        s = dfir.dfir_summary()
        self.assertEqual(s["total"], len(self.labs))
        self.assertEqual(sum(s["by_category"].values()), s["total"])


class DfirFlagDerivationTest(unittest.TestCase):
    """Each lab's flag must be derivable from the artefact in its prompt - proving
    the lab is genuinely solvable, not hand-waved."""

    def setUp(self):
        self.labs = {l["title"]: l for l in dfir.generate_dfir_labs()}

    def _lab(self, needle):
        return next(l for t, l in self.labs.items() if needle in t)

    def test_base64_c2_decodes_to_flag(self):
        lab = self._lab("pull the C2")
        b64 = re.search(r"CFG=([A-Za-z0-9+/=]+)", lab["prompt"]).group(1)
        url = base64.b64decode(b64).decode()
        self.assertIn(lab["flag"], url)
        self.assertNotIn("http", lab["flag"])  # hostname only

    def test_sha256_matches_sample(self):
        lab = self._lab("SHA-256")
        sample = re.search(r'"([^"]+)"', lab["prompt"]).group(1)
        self.assertEqual(hashlib.sha256(sample.encode()).hexdigest(), lab["flag"])

    def test_rot13_crackme(self):
        lab = self._lab("ROT13")
        compared = re.search(r'== "([^"]+)"', lab["prompt"]).group(1)
        self.assertEqual(codecs.decode(compared, "rot_13"), lab["flag"])

    def test_xor_crackme(self):
        lab = self._lab("single-byte XOR")
        ct = bytes.fromhex(re.search(r"`([0-9a-f]+)`", lab["prompt"]).group(1))
        self.assertEqual(bytes(b ^ 0x42 for b in ct).decode(), lab["flag"])

    def test_deleted_file_name_in_artifact(self):
        lab = self._lab("recover the deleted archive")
        self.assertIn(lab["flag"], lab["prompt"])

    def test_injected_pid_in_artifact(self):
        lab = self._lab("injected process")
        self.assertIn(lab["flag"], lab["prompt"])


class DfirPracticeArenaTest(unittest.TestCase):
    def test_dfir_labs_seed_into_practice_arena(self):
        comp = Competitions(Database(":memory:"), lambda *a, **k: None, docker_ok=False)
        res = comp.seed_practice_arena()
        self.assertTrue(res["challenges"] > 0)
        rows = comp.db.query(
            "SELECT title FROM competition_challenges WHERE competition_id=?", (res["id"],))
        titles = {r["title"] for r in rows}
        for lab in dfir.generate_dfir_labs():
            self.assertIn(lab["title"], titles)


if __name__ == "__main__":
    unittest.main()

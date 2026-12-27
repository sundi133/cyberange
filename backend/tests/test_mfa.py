"""MFA: TOTP/HOTP correctness (RFC 4226 vectors), backup codes, and the
end-to-end login enforcement through the service."""

import base64
import unittest

from cyberrange import mfa
from cyberrange.db import Database
from cyberrange.service import CyberRangeService, ServiceError

# RFC 4226 Appendix D reference secret and HOTP values.
_RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
_RFC_HOTP = ["755224", "287082", "359152", "969429", "338314",
             "254676", "287922", "162583", "399871", "520489"]


class HotpTotpTest(unittest.TestCase):
    def test_hotp_rfc4226_vectors(self):
        for counter, expected in enumerate(_RFC_HOTP):
            self.assertEqual(mfa.hotp(_RFC_SECRET, counter), expected)

    def test_totp_matches_hotp_at_time(self):
        # TOTP at time t uses counter floor(t/30).
        self.assertEqual(mfa.totp(_RFC_SECRET, at=59), mfa.hotp(_RFC_SECRET, 1))

    def test_verify_window(self):
        at = 1000.0
        code = mfa.totp(_RFC_SECRET, at=at)
        self.assertTrue(mfa.verify_totp(_RFC_SECRET, code, at=at))
        # within +/- 1 step
        self.assertTrue(mfa.verify_totp(_RFC_SECRET, code, at=at + 30))
        self.assertTrue(mfa.verify_totp(_RFC_SECRET, code, at=at - 30))
        # two steps away is rejected
        self.assertFalse(mfa.verify_totp(_RFC_SECRET, code, at=at + 90))

    def test_verify_rejects_garbage(self):
        self.assertFalse(mfa.verify_totp(_RFC_SECRET, ""))
        self.assertFalse(mfa.verify_totp(_RFC_SECRET, "abcdef"))
        self.assertFalse(mfa.verify_totp(_RFC_SECRET, "12345"))

    def test_provisioning_uri(self):
        uri = mfa.provisioning_uri("JBSWY3DPEHPK3PXP", "alice", "CyberRange")
        self.assertTrue(uri.startswith("otpauth://totp/CyberRange:alice?"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("issuer=CyberRange", uri)


class BackupCodeTest(unittest.TestCase):
    def test_generate_and_match_consume(self):
        codes = mfa.generate_backup_codes(10)
        self.assertEqual(len(codes), 10)
        self.assertTrue(all("-" in c for c in codes))
        hashed, salt = mfa.hash_backup_codes(codes)
        # raw codes never appear in storage
        self.assertTrue(all(c not in hashed for c in codes))
        idx = mfa.match_backup_code(codes[3], hashed, salt)
        self.assertEqual(idx, 3)
        # case/format insensitive
        self.assertGreaterEqual(
            mfa.match_backup_code(codes[0].lower().replace("-", ""), hashed, salt), 0)
        self.assertEqual(mfa.match_backup_code("NOPE-NOPE", hashed, salt), -1)


class MfaServiceFlowTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))
        self.svc.create_user("admin", "admin", "bob", "password123", "red")

    def test_setup_enable_login_cycle(self):
        setup = self.svc.mfa_setup("bob")
        self.assertIn("secret", setup)
        self.assertTrue(setup["qr_svg"].startswith("<svg"))
        self.assertFalse(self.svc.mfa_status("bob")["enabled"])
        self.assertTrue(self.svc.mfa_status("bob")["pending"])

        # wrong code cannot enable
        with self.assertRaises(ServiceError):
            self.svc.mfa_enable("bob", "000000")
        res = self.svc.mfa_enable("bob", mfa.totp(setup["secret"]))
        self.assertEqual(len(res["backup_codes"]), 10)
        self.assertTrue(self.svc.mfa_status("bob")["enabled"])

        # password alone now returns the mfa_required signal
        with self.assertRaises(ServiceError) as cm:
            self.svc.login("bob", "password123")
        self.assertEqual(str(cm.exception), "mfa_required")

        # correct TOTP logs in
        sess = self.svc.login("bob", "password123", mfa.totp(setup["secret"]))
        self.assertTrue(sess["token"])

        # a backup code logs in and is consumed
        code = res["backup_codes"][0]
        self.assertTrue(self.svc.login("bob", "password123", code)["token"])
        self.assertEqual(self.svc.mfa_status("bob")["backup_codes_remaining"], 9)
        with self.assertRaises(ServiceError):
            self.svc.login("bob", "password123", code)  # reuse rejected

    def test_disable_requires_valid_code(self):
        setup = self.svc.mfa_setup("bob")
        self.svc.mfa_enable("bob", mfa.totp(setup["secret"]))
        with self.assertRaises(ServiceError):
            self.svc.mfa_disable("bob", "000000")
        self.svc.mfa_disable("bob", mfa.totp(setup["secret"]))
        self.assertFalse(self.svc.mfa_status("bob")["enabled"])
        # login no longer needs a code
        self.assertTrue(self.svc.login("bob", "password123")["token"])

    def test_non_mfa_user_logs_in_normally(self):
        self.assertTrue(self.svc.login("bob", "password123")["token"])


if __name__ == "__main__":
    unittest.main()

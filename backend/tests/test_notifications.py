"""Notifications & participant communication + the new Yellow/Green roles."""

import unittest

from cyberrange import rbac
from cyberrange.db import Database
from cyberrange.service import CyberRangeService, ServiceError


class RolesTest(unittest.TestCase):
    def test_yellow_green_present(self):
        self.assertIn("yellow", rbac.ROLES)
        self.assertIn("green", rbac.ROLES)
        # yellow builds but cannot launch attacker modules
        self.assertTrue(rbac.has_permission("yellow", "scenario:author"))
        self.assertFalse(rbac.has_permission("yellow", "module:execute"))
        # green is a detection/automation role that can replay modules
        self.assertTrue(rbac.has_permission("green", "module:execute"))
        self.assertTrue(rbac.has_permission("green", "scoring:read"))

    def test_role_matrix_includes_new_roles(self):
        roles = {r["role"] for r in rbac.role_matrix()}
        self.assertIn("yellow", roles)
        self.assertIn("green", roles)

    def test_notify_send_permission(self):
        self.assertTrue(rbac.has_permission("instructor", "notify:send"))
        self.assertTrue(rbac.has_permission("admin", "notify:send"))
        self.assertFalse(rbac.has_permission("red", "notify:send"))


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        self.svc = CyberRangeService(Database(":memory:"))
        self.n = self.svc.notifications
        self.svc.create_user("admin", "admin", "red1", "password123", "red")
        self.svc.create_user("admin", "admin", "blue1", "password123", "blue")

    def test_broadcast_visible_to_all(self):
        self.n.post("admin", "admin", scope="broadcast", kind="announcement",
                    body="Exercise starts at 0900")
        self.assertEqual(len(self.n.feed("red1", "red")), 1)
        self.assertEqual(len(self.n.feed("blue1", "blue")), 1)

    def test_role_scoped_only_to_role(self):
        self.n.post("admin", "admin", scope="role", audience="blue",
                    kind="alert", body="SOC: investigate host victim")
        self.assertEqual(len(self.n.feed("blue1", "blue")), 1)
        self.assertEqual(len(self.n.feed("red1", "red")), 0)

    def test_direct_message_to_user(self):
        self.n.post("admin", "admin", scope="user", audience="red1",
                    kind="instructor-message", body="Focus on persistence")
        self.assertEqual(len(self.n.feed("red1", "red")), 1)
        self.assertEqual(len(self.n.feed("blue1", "blue")), 0)

    def test_participant_messages_reach_instructors(self):
        self.svc.create_user("admin", "admin", "teach", "password123", "instructor")
        self.n.send_to_instructors("red1", "red", "I'm blocked on the foothold")
        self.assertEqual(len(self.n.feed("teach", "instructor")), 1)
        self.assertEqual(len(self.n.feed("blue1", "blue")), 0)

    def test_read_tracking(self):
        res = self.n.post("admin", "admin", scope="broadcast", kind="event",
                          body="Inject published")
        self.assertEqual(self.n.unread_count("red1", "red"), 1)
        self.n.mark_read("red1", res["id"])
        self.assertEqual(self.n.unread_count("red1", "red"), 0)
        # per-user: blue still unread
        self.assertEqual(self.n.unread_count("blue1", "blue"), 1)

    def test_exercise_scope_filter(self):
        self.n.post("admin", "admin", scope="exercise", audience="EX-1",
                    kind="scenario-update", body="New inject on EX-1")
        # not in the global feed...
        self.assertEqual(len(self.n.feed("red1", "red")), 0)
        # ...but visible when scoped to that exercise
        self.assertEqual(len(self.n.feed("red1", "red", exercise_id="EX-1")), 1)

    def test_permission_and_validation(self):
        with self.assertRaises(rbac.AuthorizationError):
            self.n.post("red1", "red", scope="broadcast", kind="announcement",
                        body="not allowed")
        with self.assertRaises(ServiceError):
            self.n.post("admin", "admin", scope="role", audience="nosuchrole",
                        kind="alert", body="x")
        with self.assertRaises(ServiceError):
            self.n.post("admin", "admin", scope="broadcast", kind="announcement",
                        body="   ")


if __name__ == "__main__":
    unittest.main()

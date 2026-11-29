"""
Scheduled publishing: which locations are due, and the worker command a
platform scheduler runs.

Nothing here runs on a timer. The scheduler outside fires often and dumbly;
these tests cover the only question the application answers — "is this location
due now?" — and the CLI that asks it.

Run with:  python -m unittest test_scheduling -v
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import ldap_client  # noqa: E402
import publish_worker  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
# Saves the fixtures. A real admin in the mock directory, because publishing
# re-checks that whoever saved an expression can still read its sources.
SAVER = "uid=alice,ou=people,dc=example,dc=com"
GROUPS_BASE = "ou=groups,dc=example,dc=com"
ENG = f"cn=engineering,{GROUPS_BASE}"

HOUR = 3600


class Base(unittest.TestCase):
    """A file-backed database, as the worker opens its own connection."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "schedule.db")
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": self.path,
            "LDAP_MOCK": "1",
        })
        db.bootstrap(self.path)
        ldap_client.mock_output_reset()

        self.admin = store.Principal.create(SAVER, [ADMIN_GROUP])
        conn = self.conn()
        server = store.add_server(conn, self.admin, "s", "ldap://x")
        store.add_source_branch(conn, self.admin, server, GROUPS_BASE, "Src")
        folder = store.create_folder(conn, self.admin, "area")
        store.create_expression(conn, self.admin, "eng",
                                {"type": "group", "dn": ENG, "name": "eng"},
                                parent_id=folder)
        self.a = store.add_output_location(conn, self.admin, folder, server,
                                           "ou=a,dc=example,dc=com", "A")
        self.b = store.add_output_location(conn, self.admin, folder, server,
                                           "ou=b,dc=example,dc=com", "B")
        conn.commit()

    def conn(self):
        """One connection for the whole test. Reaping an expired lease is a
        write, so a second connection left mid-transaction would block the
        worker's own — which is the situation this module is about."""
        if getattr(self, "_conn", None) is None:
            self._conn = db.connect(self.path)
            self.addCleanup(self._close)
        return self._conn

    def _close(self):
        self._conn.close()
        self._conn = None

    def read(self, fn, *args, **kwargs):
        """Run something that may reap, then release the write lock so the
        worker under test can open its own connection."""
        conn = self.conn()
        try:
            return fn(conn, *args, **kwargs)
        finally:
            conn.commit()

    def schedule(self, location_id, interval=HOUR, paused=False):
        conn = self.conn()
        store.set_publish_schedule(conn, self.admin, location_id,
                                   interval_seconds=interval, paused=paused)
        conn.commit()

    def finished_run(self, location_id, ago_seconds, state=store.SUCCEEDED,
                     error=None):
        """A completed run, back-dated so the next-due comparison has something
        to work with. Written directly: making an hour pass for real is not a
        practical way to test an hourly interval."""
        conn = self.conn()
        when = (store.utcnow() - timedelta(seconds=ago_seconds)) \
            .strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO publish_run
                   (location_id, worker_id, state, started_at, finished_at,
                    lease_expires_at, error)
               VALUES (?, 'test', ?, ?, ?, ?, ?)""",
            (location_id, state, when, when, when, error))
        conn.commit()

    def state(self, location_id):
        return self.read(store.schedule_state, location_id)

    def due_ids(self):
        return [loc["id"] for loc in self.read(store.due_locations)]


class TestWhetherALocationIsDue(Base):
    def test_a_new_location_is_not_scheduled_until_an_interval_is_set(self):
        # Adding a row must not, by itself, start writing to a directory.
        state = self.state(self.a)
        self.assertFalse(state["due"])
        self.assertEqual(state["reason"], "not scheduled")
        self.assertEqual(self.due_ids(), [])

    def test_a_scheduled_location_that_has_never_run_is_due_at_once(self):
        self.schedule(self.a)
        state = self.state(self.a)
        self.assertTrue(state["due"])
        self.assertEqual(state["reason"], "never published")
        self.assertEqual(self.due_ids(), [self.a])

    def test_it_is_not_due_again_until_the_interval_has_passed(self):
        self.schedule(self.a)
        self.finished_run(self.a, ago_seconds=60)
        state = self.state(self.a)
        self.assertFalse(state["due"])
        self.assertEqual(state["reason"], "waiting")
        self.assertIsNotNone(state["next_due_at"])
        self.assertEqual(self.due_ids(), [])

    def test_it_is_due_once_the_interval_has_passed(self):
        self.schedule(self.a)
        self.finished_run(self.a, ago_seconds=HOUR + 60)
        self.assertTrue(self.state(self.a)["due"])
        self.assertEqual(self.due_ids(), [self.a])

    def test_next_due_at_is_an_interval_after_the_last_finish(self):
        self.schedule(self.a, interval=900)
        self.finished_run(self.a, ago_seconds=300)
        expected = store.utcnow() - timedelta(seconds=300) + timedelta(seconds=900)
        self.assertEqual(self.state(self.a)["next_due_at"],
                         expected.strftime("%Y-%m-%d %H:%M:%S"))

    def test_a_paused_location_is_never_due(self):
        self.schedule(self.a)
        self.schedule(self.a, paused=True)
        state = self.state(self.a)
        self.assertFalse(state["due"])
        self.assertTrue(state["paused"])
        self.assertEqual(state["reason"], "paused")
        # The interval is remembered, so unpausing restores it.
        self.assertEqual(state["interval_seconds"], HOUR)

    def test_unpausing_makes_it_due_again(self):
        self.schedule(self.a, paused=True)
        self.schedule(self.a, paused=False)
        self.assertTrue(self.state(self.a)["due"])

    def test_a_location_being_written_is_not_offered_again(self):
        # Otherwise a tick that lands mid-run queues a second writer behind the
        # lease for no reason.
        self.schedule(self.a)
        conn = self.conn()
        store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        state = self.state(self.a)
        self.assertFalse(state["due"])
        self.assertEqual(state["reason"], "a run is already in progress")

    def test_a_location_whose_worker_died_stops_blocking_the_schedule(self):
        # An expired lease is a failed run rather than a run in progress, so
        # the location backs off instead of being held forever by a corpse.
        self.schedule(self.a)
        conn = self.conn()
        store.acquire_lease(conn, self.a, "dead-worker", seconds=0)
        conn.commit()
        state = self.state(self.a)
        self.assertNotEqual(state["reason"], "a run is already in progress")
        self.assertEqual(state["failures"], 1)
        self.assertIn("failed", state["reason"])

    def test_locations_are_due_independently(self):
        self.schedule(self.a)
        self.schedule(self.b)
        self.finished_run(self.a, ago_seconds=60)
        self.assertEqual(self.due_ids(), [self.b])


class TestBackoffAfterFailure(Base):
    def test_the_wait_doubles_with_each_consecutive_failure(self):
        self.assertEqual(store.effective_interval(HOUR, 0), HOUR)
        self.assertEqual(store.effective_interval(HOUR, 1), 2 * HOUR)
        self.assertEqual(store.effective_interval(HOUR, 2), 4 * HOUR)

    def test_the_wait_is_capped_so_it_always_recovers(self):
        self.assertEqual(store.effective_interval(HOUR, 99),
                         store.BACKOFF_CEILING_SECONDS)

    def test_a_failed_run_is_not_retried_on_the_next_tick(self):
        # An unreachable target would otherwise fill the history with the same
        # error every few minutes.
        self.schedule(self.a)
        self.finished_run(self.a, ago_seconds=HOUR + 60, state=store.FAILED,
                          error="connection refused")
        state = self.state(self.a)
        self.assertFalse(state["due"])
        self.assertEqual(state["failures"], 1)
        self.assertEqual(state["reason"], "waiting after 1 failed run")

    def test_it_is_retried_once_the_stretched_wait_has_passed(self):
        self.schedule(self.a)
        self.finished_run(self.a, ago_seconds=2 * HOUR + 60, state=store.FAILED,
                          error="connection refused")
        self.assertTrue(self.state(self.a)["due"])

    def test_failures_are_counted_only_back_to_the_last_success(self):
        self.finished_run(self.a, ago_seconds=5 * HOUR, state=store.FAILED)
        self.finished_run(self.a, ago_seconds=4 * HOUR, state=store.SUCCEEDED)
        self.finished_run(self.a, ago_seconds=3 * HOUR, state=store.FAILED)
        self.assertEqual(self.read(store.consecutive_failures, self.a), 1)

    def test_an_expired_lease_counts_as_a_failure(self):
        # A worker that keeps dying is as good a reason to back off as a target
        # that keeps refusing.
        self.finished_run(self.a, ago_seconds=HOUR, state=store.EXPIRED)
        self.assertEqual(self.read(store.consecutive_failures, self.a), 1)

    def test_a_success_clears_the_backoff(self):
        self.schedule(self.a)
        self.finished_run(self.a, ago_seconds=3 * HOUR, state=store.FAILED)
        self.finished_run(self.a, ago_seconds=HOUR + 60, state=store.SUCCEEDED)
        state = self.state(self.a)
        self.assertEqual(state["failures"], 0)
        self.assertTrue(state["due"])


class TestSettingTheSchedule(Base):
    def test_changing_the_interval_is_administrative(self):
        nobody = store.Principal.create("uid=nobody", [])
        with self.assertRaises(store.PermissionDenied):
            store.set_publish_schedule(self.conn(), nobody, self.a,
                                       interval_seconds=HOUR)

    def test_an_implausibly_short_interval_is_refused(self):
        with self.assertRaises(store.Conflict):
            store.set_publish_schedule(self.conn(), self.admin, self.a,
                                       interval_seconds=30)

    def test_clearing_the_interval_stops_scheduled_publishing(self):
        self.schedule(self.a)
        self.schedule(self.a, interval=None)
        self.assertEqual(self.state(self.a)["reason"], "not scheduled")

    def test_an_unknown_location_is_refused(self):
        with self.assertRaises(store.NotFound):
            store.set_publish_schedule(self.conn(), self.admin, 9999,
                                       interval_seconds=HOUR)

    def test_pausing_alone_leaves_the_interval_untouched(self):
        self.schedule(self.a, interval=900)
        conn = self.conn()
        store.set_publish_schedule(conn, self.admin, self.a, paused=True)
        conn.commit()
        self.assertEqual(self.state(self.a)["interval_seconds"], 900)


class TestTheWorkerCommand(Base):
    def run_worker(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = publish_worker.run(list(argv))
        return code, out.getvalue()

    def test_it_does_nothing_when_nothing_is_due(self):
        code, _ = self.run_worker()
        self.assertEqual(code, 0)
        self.assertIsNone(self.read(store.last_run, self.a))

    def test_it_publishes_a_location_that_is_due(self):
        self.schedule(self.a)
        code, _ = self.run_worker()
        self.assertEqual(code, 0)
        run = self.read(store.last_run, self.a)
        self.assertEqual(run["state"], store.SUCCEEDED)

    def test_it_leaves_a_location_that_is_not_due_alone(self):
        self.schedule(self.a)
        self.assertEqual(self.run_worker()[0], 0)
        # Immediately again: the first run has just finished, so nothing is due.
        self.assertEqual(self.run_worker()[0], 0)
        self.assertEqual(len(self.read(store.run_history, self.a)), 1)

    def test_list_reports_what_is_due_without_publishing(self):
        self.schedule(self.a)
        code, _ = self.run_worker("--list")
        self.assertEqual(code, 0)
        self.assertIsNone(self.read(store.last_run, self.a))

    def test_a_dry_run_writes_nothing(self):
        self.schedule(self.a)
        code, _ = self.run_worker("--dry-run")
        self.assertEqual(code, 0)
        self.assertIsNone(self.read(store.last_run, self.a))

    def test_a_named_location_is_published_whether_due_or_not(self):
        code, _ = self.run_worker("--location", str(self.a))
        self.assertEqual(code, 0)
        self.assertIsNotNone(self.read(store.last_run, self.a))
        self.assertIsNone(self.read(store.last_run, self.b))

    def test_all_publishes_unscheduled_locations_too(self):
        code, _ = self.run_worker("--all")
        self.assertEqual(code, 0)
        self.assertIsNotNone(self.read(store.last_run, self.a))
        self.assertIsNotNone(self.read(store.last_run, self.b))

    def test_json_output_is_machine_readable(self):
        self.schedule(self.a)
        code, out = self.run_worker("--json")
        self.assertEqual(code, 0)
        self.assertIn("locations", json.loads(out))

    def test_a_location_someone_else_is_writing_is_skipped_not_stolen(self):
        self.schedule(self.a)
        conn = self.conn()
        store.acquire_lease(conn, self.a, "another-worker")
        conn.commit()
        code, _ = self.run_worker("--location", str(self.a))
        self.assertEqual(code, 0)
        history = self.read(store.run_history, self.a)
        self.assertEqual([r["worker_id"] for r in history], ["another-worker"])


class TestThroughTheApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": os.path.join(tmp, "schedule-api.db"),
            "GROUPTHINK_SECRET_KEY": "test-key",
            "GROUPTHINK_MOCK_LOGIN": "1",
            "LDAP_MOCK": "1",
        })
        import importlib
        import app as app_module
        importlib.reload(app_module)
        app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.client = app_module.app.test_client()
        self.login("uid=alice,ou=people,dc=example,dc=com")

        folder = self.client.post("/api/nodes", json={
            "kind": "folder", "name": "area"}).get_json()["id"]
        self.client.post("/api/nodes", json={
            "kind": "expression", "name": "eng", "parent_id": folder,
            "expression": {"type": "group", "dn": ENG, "name": "eng"}})
        server = self.client.get("/api/admin/overview").get_json()["servers"][0]["id"]
        self.client.post("/api/admin/output-locations", json={
            "node_id": folder, "server_id": server,
            "base_dn": "ou=a,dc=example,dc=com", "label": "A",
            "publish_interval_seconds": HOUR})
        self.location = self.location_json()["id"]

    def login(self, dn):
        self.client.post("/auth/mock/login", data={"user_dn": dn})

    def location_json(self):
        overview = self.client.get("/api/admin/overview").get_json()
        return overview["publications"][0]["locations"][0]

    def put(self, body):
        return self.client.put(f"/api/admin/output-locations/{self.location}",
                               json=body)

    def test_the_interval_given_when_adding_is_kept(self):
        schedule = self.location_json()["schedule"]
        self.assertEqual(schedule["interval_seconds"], HOUR)
        self.assertTrue(schedule["due"])

    def test_the_interval_can_be_changed(self):
        self.assertEqual(self.put({"publish_interval_seconds": 900}).status_code, 200)
        self.assertEqual(self.location_json()["schedule"]["interval_seconds"], 900)

    def test_it_can_be_taken_off_the_schedule(self):
        self.assertEqual(self.put({"publish_interval_seconds": None}).status_code, 200)
        schedule = self.location_json()["schedule"]
        self.assertIsNone(schedule["interval_seconds"])
        self.assertFalse(schedule["due"])

    def test_it_can_be_paused_and_resumed(self):
        self.put({"paused": True})
        self.assertTrue(self.location_json()["schedule"]["paused"])
        self.put({"paused": False})
        schedule = self.location_json()["schedule"]
        self.assertFalse(schedule["paused"])
        self.assertTrue(schedule["due"])

    def test_an_implausibly_short_interval_is_reported_readably(self):
        res = self.put({"publish_interval_seconds": 5})
        self.assertEqual(res.status_code, 409)
        self.assertIn("minute", res.get_json()["error"])

    def test_changing_the_schedule_is_admin_only(self):
        self.client.post("/auth/logout")
        self.login("uid=bob,ou=people,dc=example,dc=com")
        self.assertEqual(self.put({"paused": True}).status_code, 403)


if __name__ == "__main__":
    unittest.main()

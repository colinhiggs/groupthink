"""
Publishing leases: one writer per output location, and recovery when a worker
dies holding one.

Run with:  python -m unittest test_leases -v
"""

import os
import tempfile
import threading
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
# Saves the fixtures. A real admin in the mock directory, because publishing
# re-checks that whoever saved an expression can still read its sources.
SAVER = "uid=alice,ou=people,dc=example,dc=com"
GROUPS_BASE = "ou=groups,dc=example,dc=com"
ENG = f"cn=engineering,{GROUPS_BASE}"


class Base(unittest.TestCase):
    """A file-backed database: leases exist to coordinate separate connections,
    and an in-memory one gives each connection its own private copy."""

    def setUp(self):
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "leases.db")
        db.bootstrap(self.path)

        self.admin = store.Principal.create(SAVER, [ADMIN_GROUP])
        conn = db.connect(self.path)
        server = store.add_server(conn, self.admin, "s", "ldap://x")
        store.add_source_branch(conn, self.admin, server, GROUPS_BASE, "Src")
        area = store.create_folder(conn, self.admin, "area")
        other = store.create_folder(conn, self.admin, "other")
        self.a = store.add_output_location(conn, self.admin, area, server,
                                           "ou=a,dc=example,dc=com", "A")
        self.b = store.add_output_location(conn, self.admin, other, server,
                                           "ou=b,dc=example,dc=com", "B")
        conn.commit()
        conn.close()

    def conn(self):
        conn = db.connect(self.path)
        self.addCleanup(conn.close)
        return conn


class TestAcquisition(Base):
    def test_a_lease_can_be_taken(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        self.assertIsNotNone(run)
        self.assertEqual(run["state"], store.RUNNING)
        self.assertEqual(run["worker_id"], "worker-1")

    def test_a_second_worker_is_turned_away(self):
        first, second = self.conn(), self.conn()
        self.assertIsNotNone(store.acquire_lease(first, self.a, "worker-1"))
        first.commit()
        self.assertIsNone(store.acquire_lease(second, self.a, "worker-2"))

    def test_locations_are_leased_independently(self):
        # A slow or unreachable target must not stop everything else.
        first, second = self.conn(), self.conn()
        self.assertIsNotNone(store.acquire_lease(first, self.a, "worker-1"))
        first.commit()
        self.assertIsNotNone(store.acquire_lease(second, self.b, "worker-2"))
        second.commit()

    def test_an_unknown_location_is_refused(self):
        with self.assertRaises(store.NotFound):
            store.acquire_lease(self.conn(), 9999, "worker-1")

    def test_the_database_enforces_one_live_run_even_if_a_caller_skips_the_check(self):
        conn = self.conn()
        store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        with self.assertRaises(store.Conflict):
            store._guard_integrity(lambda: conn.execute(
                """INSERT INTO publish_run (location_id, worker_id, state, lease_expires_at)
                   VALUES (?, 'sneaky', 'running', datetime('now', '+300 seconds'))""",
                (self.a,)))


class TestExpiryAndRecovery(Base):
    def test_an_expired_lease_is_reclaimed(self):
        # A worker that dies holding a lease must not wedge the location. A
        # zero-second lease is one that has already run out.
        first, second = self.conn(), self.conn()
        store.acquire_lease(first, self.a, "dead-worker", seconds=0)
        first.commit()

        run = store.acquire_lease(second, self.a, "live-worker")
        second.commit()
        self.assertIsNotNone(run)
        self.assertEqual(run["worker_id"], "live-worker")

    def test_the_dead_run_is_recorded_as_expired_rather_than_deleted(self):
        conn = self.conn()
        store.acquire_lease(conn, self.a, "dead-worker", seconds=0)
        conn.commit()
        store.acquire_lease(conn, self.a, "live-worker")
        conn.commit()

        history = store.run_history(conn, self.a)
        self.assertEqual([r["state"] for r in history], [store.RUNNING, store.EXPIRED])
        self.assertIn("expired", history[1]["error"].lower())

    def test_active_run_reports_nothing_once_a_lease_has_lapsed(self):
        conn = self.conn()
        store.acquire_lease(conn, self.a, "dead-worker", seconds=0)
        conn.commit()
        self.assertIsNone(store.active_run(conn, self.a))


class TestRenewal(Base):
    def test_renewing_extends_the_lease(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "worker-1", seconds=1)
        conn.commit()
        self.assertTrue(store.renew_lease(conn, run["id"], "worker-1", seconds=300))
        conn.commit()
        self.assertIsNotNone(store.active_run(conn, self.a))

    def test_a_worker_that_lost_its_lease_finds_out_on_renewal(self):
        # This is the signal to stop: carrying on would write over whoever took
        # the location instead.
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "slow-worker", seconds=0)
        conn.commit()
        store.acquire_lease(conn, self.a, "new-worker")   # reaps the old one
        conn.commit()
        self.assertFalse(store.renew_lease(conn, run["id"], "slow-worker"))

    def test_another_worker_cannot_renew_someone_elses_lease(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        self.assertFalse(store.renew_lease(conn, run["id"], "worker-2"))


class TestCompletion(Base):
    def test_completing_records_what_was_done_and_frees_the_location(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        self.assertTrue(store.complete_run(conn, run["id"], "worker-1",
                                           created=3, updated=2, deleted=1))
        conn.commit()

        done = store.last_run(conn, self.a)
        self.assertEqual(done["state"], store.SUCCEEDED)
        self.assertEqual((done["created"], done["updated"], done["deleted"]), (3, 2, 1))
        self.assertIsNone(store.active_run(conn, self.a))
        self.assertIsNotNone(store.acquire_lease(conn, self.a, "worker-2"))

    def test_an_error_marks_the_run_failed_but_still_releases(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        store.complete_run(conn, run["id"], "worker-1", error="connection refused")
        conn.commit()
        done = store.last_run(conn, self.a)
        self.assertEqual(done["state"], store.FAILED)
        self.assertEqual(done["error"], "connection refused")
        self.assertIsNone(store.active_run(conn, self.a))

    def test_completing_a_lease_you_no_longer_hold_records_nothing(self):
        conn = self.conn()
        run = store.acquire_lease(conn, self.a, "slow-worker", seconds=0)
        conn.commit()
        store.acquire_lease(conn, self.a, "new-worker")
        conn.commit()
        # The counts would describe writes the new worker has since redone.
        self.assertFalse(store.complete_run(conn, run["id"], "slow-worker", created=99))
        conn.commit()
        self.assertEqual(store.run_history(conn, self.a)[1]["created"], 0)


class TestBreakingALease(Base):
    def test_an_admin_can_release_a_wedged_location(self):
        conn = self.conn()
        store.acquire_lease(conn, self.a, "wedged-worker")
        conn.commit()
        self.assertEqual(store.break_lease(conn, self.admin, self.a), 1)
        conn.commit()
        self.assertIsNone(store.active_run(conn, self.a))
        self.assertIn("administrator", store.last_run(conn, self.a)["error"])

    def test_breaking_nothing_is_harmless(self):
        self.assertEqual(store.break_lease(self.conn(), self.admin, self.a), 0)

    def test_it_is_administrative(self):
        conn = self.conn()
        store.acquire_lease(conn, self.a, "worker-1")
        conn.commit()
        nobody = store.Principal.create("uid=nobody", [])
        with self.assertRaises(store.PermissionDenied):
            store.break_lease(conn, nobody, self.a)
        self.assertIsNotNone(store.active_run(conn, self.a))


class TestConcurrentAcquisition(Base):
    def test_only_one_of_many_workers_gets_the_location(self):
        # The point of the whole table: several workers starting at once, on
        # their own connections, must not all conclude the location is free.
        workers = 6
        gate = threading.Barrier(workers, timeout=15)
        won, lock = [], threading.Lock()

        def attempt(name):
            conn = db.connect(self.path)
            try:
                gate.wait()
                run = store.acquire_lease(conn, self.a, name)
                if run is not None:
                    conn.commit()
                    with lock:
                        won.append(name)
                else:
                    conn.rollback()
            finally:
                conn.close()

        threads = [threading.Thread(target=attempt, args=(f"w{i}",)) for i in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        self.assertEqual(len(won), 1, f"{len(won)} workers took the same location: {won}")
        conn = self.conn()
        live = store.run_history(conn, self.a)
        self.assertEqual([r["state"] for r in live], [store.RUNNING])
        self.assertEqual(live[0]["worker_id"], won[0])

    def test_workers_on_different_locations_all_proceed(self):
        gate = threading.Barrier(2, timeout=15)
        results = {}

        def attempt(name, location):
            conn = db.connect(self.path)
            try:
                gate.wait()
                run = store.acquire_lease(conn, location, name)
                if run is not None:
                    conn.commit()
                results[name] = run is not None
            finally:
                conn.close()

        threads = [threading.Thread(target=attempt, args=("wa", self.a)),
                   threading.Thread(target=attempt, args=("wb", self.b))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(results, {"wa": True, "wb": True})


class TestThroughTheApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": os.path.join(tmp, "lease-api.db"),
            "GROUPTHINK_SECRET_KEY": "test-key",
            "GROUPTHINK_MOCK_LOGIN": "1",
            "LDAP_MOCK": "1",
        })
        import importlib
        import app as app_module
        importlib.reload(app_module)
        app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.client = app_module.app.test_client()
        self.client.post("/auth/mock/login",
                         data={"user_dn": "uid=alice,ou=people,dc=example,dc=com"})

        folder = self.client.post("/api/nodes", json={
            "kind": "folder", "name": "area"}).get_json()["id"]
        self.client.post("/api/nodes", json={
            "kind": "expression", "name": "eng", "parent_id": folder,
            "expression": {"type": "group", "dn": ENG, "name": "eng"}})
        server = self.client.get("/api/admin/overview").get_json()["servers"][0]["id"]
        self.client.post("/api/admin/output-locations", json={
            "node_id": folder, "server_id": server,
            "base_dn": "ou=a,dc=example,dc=com", "label": "A"})
        self.location = self.overview()["publications"][0]["locations"][0]["id"]

    def overview(self):
        return self.client.get("/api/admin/overview").get_json()

    def take_lease(self, worker="worker-1", seconds=300):
        conn = db.connect()
        try:
            run = store.acquire_lease(conn, self.location, worker, seconds=seconds)
            conn.commit()
            return run
        finally:
            conn.close()

    def location_json(self):
        return self.overview()["publications"][0]["locations"][0]

    def test_a_running_lease_shows_on_the_admin_page(self):
        self.assertIsNone(self.location_json()["active_run"])
        self.take_lease()
        active = self.location_json()["active_run"]
        self.assertEqual(active["state"], "running")
        self.assertEqual(active["worker_id"], "worker-1")

    def test_a_preview_warns_while_a_run_is_in_progress(self):
        self.take_lease()
        report = self.client.get("/api/admin/publish/preview").get_json()
        warnings = report["locations"][0]["warnings"]
        self.assertTrue(any("still in progress" in w for w in warnings), warnings)

    def test_history_is_available(self):
        run = self.take_lease()
        conn = db.connect()
        store.complete_run(conn, run["id"], "worker-1", created=2)
        conn.commit()
        conn.close()
        runs = self.client.get(
            f"/api/admin/output-locations/{self.location}/runs").get_json()["runs"]
        self.assertEqual([r["state"] for r in runs], ["succeeded"])
        self.assertEqual(runs[0]["created"], 2)

    def test_an_admin_can_break_a_lease(self):
        self.take_lease()
        res = self.client.delete(f"/api/admin/output-locations/{self.location}/lease")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["broken"], 1)
        self.assertIsNone(self.location_json()["active_run"])

    def test_breaking_a_lease_is_admin_only(self):
        self.take_lease()
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login",
                         data={"user_dn": "uid=bob,ou=people,dc=example,dc=com"})
        self.assertEqual(self.client.delete(
            f"/api/admin/output-locations/{self.location}/lease").status_code, 403)
        self.assertEqual(self.client.get(
            f"/api/admin/output-locations/{self.location}/runs").status_code, 403)

    def test_deleting_a_location_takes_its_history_with_it(self):
        self.take_lease()
        self.client.delete(f"/api/admin/output-locations/{self.location}")
        conn = db.connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) c FROM publish_run").fetchone()["c"], 0)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()

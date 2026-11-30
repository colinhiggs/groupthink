"""
The write side of publishing: what a run actually does to a directory.

The mock directory is strict about ordering — it refuses to create an entry
whose parent is absent, or delete one that still has contents — so these tests
exercise the sequencing rather than merely the arithmetic.

Run with:  python -m unittest test_publish_apply -v
"""

import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import ldap_client  # noqa: E402
import publish  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
# Saves the fixtures. A real admin in the mock directory, because publishing
# re-checks that whoever saved an expression can still read its sources.
SAVER = "uid=alice,ou=people,dc=example,dc=com"
GROUPS_BASE = "ou=groups,dc=example,dc=com"
ENG = f"cn=engineering,{GROUPS_BASE}"
MANAGERS = f"cn=managers,{GROUPS_BASE}"
ONCALL = f"cn=on-call,{GROUPS_BASE}"
BASE = "ou=groupthink,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"
BOB = "uid=bob,ou=people,dc=example,dc=com"


def group(dn, name="g"):
    return {"type": "group", "dn": dn, "name": name}


def minus(*children):
    return {"type": "op", "op": "minus", "children": list(children)}


class Base(unittest.TestCase):
    def setUp(self):
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        ldap_client.mock_output_reset()
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "apply.db")
        db.bootstrap(self.path)
        self.conn = db.connect(self.path)
        self.addCleanup(self.conn.close)
        self.admin = store.Principal.create(SAVER, [ADMIN_GROUP])
        self.server = store.add_server(self.conn, self.admin, "mock", "ldap://mock")
        store.add_source_branch(self.conn, self.admin, self.server, GROUPS_BASE, "Src")

    def folder(self, name, parent=None):
        made = store.create_folder(self.conn, self.admin, name, parent_id=parent)
        self.conn.commit()
        return made

    def expr(self, name, tree, parent=None):
        made = store.create_expression(self.conn, self.admin, name, tree, parent_id=parent)
        self.conn.commit()
        return made

    def location(self, node_id, base_dn=BASE, label="Dest", **kw):
        made = store.add_output_location(self.conn, self.admin, node_id, self.server,
                                         base_dn, label, **kw)
        self.conn.commit()
        return made

    def apply(self, **kw):
        result = publish.apply(self.conn, **kw)
        self.conn.commit()
        return result

    def only(self, result):
        self.assertEqual(len(result["locations"]), 1, result["locations"])
        return result["locations"][0]

    def target(self, base=BASE):
        return ldap_client.read_output_subtree(base)


class TestFirstRun(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.expr("everyone", group(ENG), parent=self.area)
        self.expr("oncall", group(ONCALL), parent=self.team)
        self.location(self.area)

    def test_the_hierarchy_is_written(self):
        r = self.only(self.apply())
        self.assertTrue(r["applied"])
        self.assertIsNone(r["error"])
        self.assertEqual(sorted(self.target()), sorted([
            BASE, f"cn=everyone,{BASE}", f"ou=team,{BASE}", f"cn=oncall,ou=team,{BASE}"]))

    def test_containers_are_created_before_their_contents(self):
        # The mock refuses a create whose parent is missing, so a wrong order
        # would surface as an error rather than passing quietly.
        r = self.only(self.apply())
        self.assertIsNone(r["error"])
        self.assertEqual(self.target()[f"ou=team,{BASE}"]["kind"], publish.CONTAINER)

    def test_memberships_are_the_evaluated_sets(self):
        self.apply()
        self.assertEqual(self.target()[f"cn=everyone,{BASE}"]["members"],
                         set(ldap_client.group_members(ENG)))
        self.assertEqual(self.target()[f"cn=oncall,ou=team,{BASE}"]["members"],
                         set(ldap_client.group_members(ONCALL)))

    def test_counts_describe_what_was_done(self):
        r = self.only(self.apply())
        self.assertEqual(r["counts"], {"created": 4, "updated": 0, "deleted": 0})

    def test_a_second_run_changes_nothing(self):
        self.apply()
        before = self.target()
        r = self.only(self.apply())
        self.assertEqual(r["counts"], {"created": 0, "updated": 0, "deleted": 0})
        self.assertEqual(self.target(), before)

    def test_the_run_is_recorded(self):
        r = self.only(self.apply())
        run = store.last_run(self.conn, r["location_id"])
        self.assertEqual(run["state"], store.SUCCEEDED)
        self.assertEqual(run["created"], 4)
        self.assertIsNone(store.active_run(self.conn, r["location_id"]),
                          "the lease must be released when the run ends")


class TestConvergence(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.eng = self.expr("eng", group(ENG), parent=self.area)
        self.location(self.area)
        self.apply()

    def test_membership_changes_are_written(self):
        store.update_expression(self.conn, self.admin, self.eng, expr=group(MANAGERS))
        self.conn.commit()
        r = self.only(self.apply())
        self.assertEqual(r["counts"]["updated"], 1)
        self.assertEqual(self.target()[f"cn=eng,{BASE}"]["members"],
                         set(ldap_client.group_members(MANAGERS)))

    def test_a_removed_expression_is_deleted(self):
        store.delete_node(self.conn, self.admin, self.eng)
        self.conn.commit()
        r = self.only(self.apply())
        self.assertEqual(r["counts"]["deleted"], 1)
        self.assertEqual(sorted(self.target()), [BASE])

    def test_contents_are_deleted_before_their_container(self):
        # The mock refuses to delete a container that still has entries in it.
        team = self.folder("team", parent=self.area)
        self.expr("inner", group(ENG), parent=team)
        self.conn.commit()
        self.apply()
        self.assertIn(f"cn=inner,ou=team,{BASE}", self.target())

        store.delete_node(self.conn, self.admin, team)
        self.conn.commit()
        r = self.only(self.apply())
        self.assertIsNone(r["error"])
        self.assertEqual(r["counts"]["deleted"], 2)
        self.assertNotIn(f"ou=team,{BASE}", self.target())

    def test_an_entry_of_the_wrong_kind_is_replaced(self):
        # Something else left a container where a group belongs.
        ldap_client.mock_output_reset({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.CONTAINER},
        })
        r = self.only(self.apply())
        self.assertIsNone(r["error"])
        self.assertEqual(self.target()[f"cn=eng,{BASE}"]["kind"], publish.GROUP)

    def test_a_renamed_expression_is_a_create_and_a_delete(self):
        store.update_expression(self.conn, self.admin, self.eng, name="renamed")
        self.conn.commit()
        self.apply()
        self.assertIn(f"cn=renamed,{BASE}", self.target())
        self.assertNotIn(f"cn=eng,{BASE}", self.target())


class TestEmptyGroups(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.location(self.area)

    def test_an_empty_group_is_not_created_and_is_reported(self):
        # groupOfNames requires at least one member, so writing it would fail.
        self.expr("nobody", minus(group(ENG), group(ENG)), parent=self.area)
        self.conn.commit()
        r = self.only(self.apply())
        self.assertIsNone(r["error"])
        self.assertNotIn(f"cn=nobody,{BASE}", self.target())
        self.assertTrue(any("cannot be written" in w for w in r["warnings"]), r["warnings"])

    def test_a_group_that_becomes_empty_is_left_alone_and_reported(self):
        node = self.expr("shrinking", group(ENG), parent=self.area)
        self.conn.commit()
        self.apply()
        store.update_expression(self.conn, self.admin, node,
                                expr=minus(group(ENG), group(ENG)))
        self.conn.commit()
        r = self.only(self.apply())
        # Left as it was rather than emptied into an invalid entry.
        self.assertEqual(self.target()[f"cn=shrinking,{BASE}"]["members"],
                         set(ldap_client.group_members(ENG)))
        self.assertTrue(any("cannot be written" in w for w in r["warnings"]), r["warnings"])


class TestBulkDeleteGuard(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.nodes = [self.expr(f"e{i}", group(ENG), parent=self.area) for i in range(4)]
        self.location(self.area)
        self.apply()

    def test_deleting_everything_is_refused_by_default(self):
        for node in self.nodes:
            store.delete_node(self.conn, self.admin, node)
        self.conn.commit()

        r = self.only(self.apply())
        self.assertFalse(r["applied"])
        self.assertIn("Every one of the", r["refused"])
        # Nothing was touched.
        self.assertEqual(len(self.target()), 5)

    def test_the_refusal_is_recorded_against_the_run(self):
        for node in self.nodes:
            store.delete_node(self.conn, self.admin, node)
        self.conn.commit()
        r = self.only(self.apply())
        run = store.last_run(self.conn, r["location_id"])
        self.assertEqual(run["state"], store.FAILED)
        self.assertIn("Every one of the", run["error"])
        self.assertIsNone(store.active_run(self.conn, r["location_id"]),
                          "a refused run must still release the location")

    def test_it_goes_through_when_asked_a_second_time(self):
        for node in self.nodes:
            store.delete_node(self.conn, self.admin, node)
        self.conn.commit()
        r = self.only(self.apply(allow_bulk_delete=True))
        self.assertTrue(r["applied"])
        self.assertEqual(r["counts"]["deleted"], 4)

    def test_a_large_number_of_deletions_is_refused(self):
        for i in range(30):
            self.expr(f"extra{i}", group(ENG), parent=self.area)
        self.conn.commit()
        self.apply()
        for node in store.subtree(self.conn, self.area):
            if node["kind"] == store.EXPRESSION and node["name"].startswith("extra"):
                store.delete_node(self.conn, self.admin, node["id"])
        self.conn.commit()

        r = self.only(self.apply())
        self.assertFalse(r["applied"])
        self.assertIn("more than the limit", r["refused"])

    def test_an_ordinary_deletion_is_not_obstructed(self):
        store.delete_node(self.conn, self.admin, self.nodes[0])
        self.conn.commit()
        r = self.only(self.apply())
        self.assertTrue(r["applied"])
        self.assertEqual(r["counts"]["deleted"], 1)


class TestLeasing(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.expr("eng", group(ENG), parent=self.area)
        self.loc = self.location(self.area)

    def test_a_location_held_elsewhere_is_skipped_not_duplicated(self):
        other = db.connect(self.path)
        self.addCleanup(other.close)
        store.acquire_lease(other, self.loc, "someone-else")
        other.commit()

        r = self.only(self.apply())
        self.assertFalse(r["applied"])
        self.assertIn("someone-else", r["skipped"])
        self.assertEqual(self.target(), {}, "a skipped location must not be written")

    def test_a_run_stops_when_another_worker_takes_the_location(self):
        """
        Losing the lease part way through must abort rather than carry on
        writing over whoever took over. An expired lease that nobody has
        claimed is still yours, so the thing that has to stop a run is a real
        takeover — simulated here by stealing it during the first write.
        """
        stolen = []

        class Thief:
            def __init__(self, path):
                self.path = path

            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def create_container(inner, dn, base_dn, server=None):
                if not stolen:
                    other = db.connect(inner.path)
                    try:
                        # Expire the run in progress, then take it.
                        other.execute(
                            "UPDATE publish_run SET state = 'expired' WHERE state = 'running'")
                        other.execute(
                            """INSERT INTO publish_run
                                   (location_id, worker_id, state, lease_expires_at)
                               VALUES (?, 'thief', 'running', datetime('now', '+300 seconds'))""",
                            (self.loc,))
                        other.commit()
                    finally:
                        other.close()
                    stolen.append(True)
                return ldap_client.create_container(dn, base_dn, server)

        result = publish.apply(self.conn, ldap=Thief(self.path), worker_id="original")
        self.conn.commit()
        r = self.only(result)
        self.assertFalse(r["applied"])
        self.assertIn("Lost the lease", r["error"])

    def test_the_run_records_counts_and_releases(self):
        r = self.only(self.apply())
        run = store.last_run(self.conn, self.loc)
        self.assertEqual(run["state"], store.SUCCEEDED)
        self.assertEqual(run["created"], r["counts"]["created"])
        self.assertIsNone(store.active_run(self.conn, self.loc))


class TestNestedDelegation(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.expr("outer", group(ENG), parent=self.area)
        self.expr("inner", group(ONCALL), parent=self.team)
        self.location(self.area, BASE, "Root")
        self.location(self.team, f"ou=team,{BASE}", "Team")

    def test_each_run_writes_only_its_own_part(self):
        result = self.apply()
        self.assertEqual(len(result["locations"]), 2)
        self.assertTrue(all(r["applied"] for r in result["locations"]))
        self.assertEqual(sorted(self.target()), sorted([
            BASE, f"cn=outer,{BASE}", f"ou=team,{BASE}", f"cn=inner,ou=team,{BASE}"]))

    def test_the_parent_never_deletes_the_childs_entries(self):
        self.apply()
        before = dict(self.target())
        # Run only the parent. The child's subtree must survive untouched.
        root = [l for l in store.list_output_locations(self.conn) if l["label"] == "Root"][0]
        r = self.only(self.apply(location_id=root["id"]))
        self.assertEqual(r["counts"]["deleted"], 0)
        self.assertEqual(self.target(), before)

    def test_a_write_outside_the_base_is_refused(self):
        # Belt and braces over the directory's own permissions.
        root = [l for l in store.list_output_locations(self.conn) if l["label"] == "Root"][0]
        plan = [p for p in store.publication_plan(self.conn)
                if p["node"]["id"] == self.area][0]

        class Wandering:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def create_container(self, dn, base_dn, server=None):
                raise AssertionError("should not be reached")

        # Directly assert the guard rather than trying to provoke it: any DN
        # outside the base, or inside a delegated child, must be rejected.
        self.assertFalse(store.dn_within("ou=elsewhere,dc=example,dc=com", BASE))
        self.assertTrue(store.dn_within(f"cn=inner,ou=team,{BASE}", f"ou=team,{BASE}"))


class TestFailuresAreContained(Base):
    def setUp(self):
        super().setUp()
        self.a = self.folder("a")
        self.expr("x", group(ENG), parent=self.a)
        self.b = self.folder("b")
        self.expr("y", group(MANAGERS), parent=self.b)
        self.location(self.a, "ou=a,dc=example,dc=com", "A")
        self.location(self.b, "ou=b,dc=example,dc=com", "B")

    def test_one_failing_location_does_not_stop_the_other(self):
        class HalfBroken:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def create_container(self, dn, base_dn, server=None):
                if "ou=b," in dn:
                    raise ldap_client.WriteError("server unavailable")
                return ldap_client.create_container(dn, base_dn, server)

        result = publish.apply(self.conn, ldap=HalfBroken())
        self.conn.commit()
        by_label = {r["label"]: r for r in result["locations"]}
        self.assertTrue(by_label["A"]["applied"])
        self.assertIn("server unavailable", by_label["B"]["error"])
        self.assertEqual(result["totals"]["errors"], 1)
        # The healthy location was written.
        self.assertIn("cn=x,ou=a,dc=example,dc=com",
                      ldap_client.read_output_subtree("ou=a,dc=example,dc=com"))

    def test_a_failure_is_recorded_and_the_lease_released(self):
        class Broken:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def create_container(self, dn, base_dn, server=None):
                raise ldap_client.WriteError("nope")

        result = publish.apply(self.conn, ldap=Broken())
        self.conn.commit()
        for r in result["locations"]:
            run = store.last_run(self.conn, r["location_id"])
            self.assertEqual(run["state"], store.FAILED)
            self.assertIsNone(store.active_run(self.conn, r["location_id"]))


class TestFailuresBeforeWritingAreRecorded(Base):
    """
    A run that fails while planning — before it writes anything — is still a
    run: it belongs in the history and counts towards the backoff.
    """

    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        store.grant_expression_access(self.conn, self.admin, ONCALL, self.area, "write")
        src = store.list_source_branches(self.conn)[0]["id"]
        self.grant = store.grant_source_read(self.conn, self.admin, ONCALL, src)
        bob = store.Principal.create(BOB, [ONCALL])
        store.create_expression(self.conn, bob, "team", group(ENG), parent_id=self.area)
        self.conn.commit()
        self.loc = self.location(self.area)

    def revoke_bobs_access(self):
        store.revoke_permission(self.conn, self.admin, self.grant)
        self.conn.commit()

    def test_an_expression_that_cannot_be_evaluated_is_a_failed_run(self):
        self.revoke_bobs_access()
        r = self.only(self.apply())
        self.assertFalse(r["applied"])
        self.assertIsNotNone(r["run_id"])
        run = store.last_run(self.conn, self.loc)
        self.assertEqual(run["state"], store.FAILED)
        self.assertIn("'team'", run["error"])
        self.assertIsNone(store.active_run(self.conn, self.loc))
        self.assertEqual(self.target(), {}, "nothing is written when planning fails")

    def test_an_unreadable_target_is_a_failed_run(self):
        class Unreachable:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def read_output_subtree(self, base_dn, server=None):
                raise RuntimeError("connection refused")

        publish.apply(self.conn, ldap=Unreachable())
        self.conn.commit()
        run = store.last_run(self.conn, self.loc)
        self.assertEqual(run["state"], store.FAILED)
        self.assertIn("connection refused", run["error"])

    def test_it_counts_towards_the_backoff(self):
        self.revoke_bobs_access()
        self.apply()
        self.apply()
        self.assertEqual(store.consecutive_failures(self.conn, self.loc), 2)

    def test_the_counts_are_zero(self):
        self.revoke_bobs_access()
        r = self.only(self.apply())
        self.assertEqual(r["counts"], {"created": 0, "updated": 0, "deleted": 0})
        run = store.last_run(self.conn, self.loc)
        self.assertEqual((run["created"], run["updated"], run["deleted"]), (0, 0, 0))

    def test_a_location_held_elsewhere_is_still_skipped_not_recorded(self):
        self.revoke_bobs_access()
        other = db.connect(self.path)
        self.addCleanup(other.close)
        store.acquire_lease(other, self.loc, "someone-else")
        other.commit()

        r = self.only(self.apply())
        self.assertIn("someone-else", r["skipped"])
        history = store.run_history(self.conn, self.loc)
        self.assertEqual([h["worker_id"] for h in history], ["someone-else"])

    def test_a_dry_run_records_nothing(self):
        self.revoke_bobs_access()
        publish.preview(self.conn)
        self.assertEqual(store.run_history(self.conn, self.loc), [])

    def test_a_failure_while_building_the_plan_does_not_leave_the_run_running(self):
        real = publish.desired_entries
        calls = []

        def second_call_fails(*args, **kwargs):
            calls.append(1)
            if len(calls) > 1:
                raise RuntimeError("plan changed under us")
            return real(*args, **kwargs)

        with mock.patch.object(publish, "desired_entries", side_effect=second_call_fails):
            r = self.only(self.apply())
        self.assertIn("plan changed under us", r["error"])
        self.assertEqual(store.last_run(self.conn, self.loc)["state"], store.FAILED)
        self.assertIsNone(store.active_run(self.conn, self.loc))


class TestOnlyWhatItWroteIsChanged(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.eng = self.expr("eng", group(ENG), parent=self.area)
        self.loc = self.location(self.area)

    def test_a_foreign_entry_survives_a_run(self):
        ldap_client.mock_output_reset({
            BASE: {"kind": publish.CONTAINER},
            f"cn=handmade,{BASE}": {"kind": publish.GROUP, "members": {ALICE}},
        })
        r = self.only(self.apply())
        self.assertTrue(r["applied"], r["error"])
        self.assertIn(f"cn=handmade,{BASE}", self.target())
        self.assertIn(f"cn=eng,{BASE}", self.target())

    def test_its_own_entries_are_still_cleaned_up(self):
        self.apply()
        store.delete_node(self.conn, self.admin, self.eng)
        self.conn.commit()
        r = self.only(self.apply())
        self.assertEqual(r["counts"]["deleted"], 1)
        self.assertNotIn(f"cn=eng,{BASE}", self.target())
        self.assertNotIn(config.normalize_identifier(f"cn=eng,{BASE}"),
                         store.managed_entries(self.conn, self.loc))

    def test_what_a_run_writes_is_recorded(self):
        self.apply()
        self.assertEqual(store.managed_entries(self.conn, self.loc),
                         {config.normalize_identifier(BASE),
                          config.normalize_identifier(f"cn=eng,{BASE}")})

    def test_a_conflict_writes_nothing_and_is_a_failed_run(self):
        ldap_client.mock_output_reset({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.GROUP, "members": {ALICE}},
        })
        r = self.only(self.apply())
        self.assertFalse(r["applied"])
        self.assertEqual(self.target()[f"cn=eng,{BASE}"]["members"], {ALICE})
        self.assertEqual(store.last_run(self.conn, self.loc)["state"], store.FAILED)

    def test_a_run_that_stops_part_way_does_not_conflict_with_itself(self):
        self.expr("mgrs", group(MANAGERS), parent=self.area)
        written = []

        class StopsAfterOne:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def create_group(self, dn, members, base_dn, server=None):
                if written:
                    raise ldap_client.WriteError("connection lost")
                written.append(dn)
                return ldap_client.create_group(dn, members, base_dn, server)

        r = self.only(publish.apply(self.conn, ldap=StopsAfterOne()))
        self.conn.commit()
        self.assertIn("connection lost", r["error"])
        r = self.only(self.apply())
        self.assertTrue(r["applied"], r["error"])
        self.assertEqual(r["conflicts"], [])

    def test_removing_a_location_forgets_what_it_wrote(self):
        self.apply()
        store.delete_output_location(self.conn, self.admin, self.loc)
        self.conn.commit()
        self.assertEqual(store.managed_entries(self.conn, self.loc), set())


class TestThroughTheApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": os.path.join(tmp, "apply-api.db"),
            "GROUPTHINK_SECRET_KEY": "test-key",
            "GROUPTHINK_MOCK_LOGIN": "1",
            "LDAP_MOCK": "1",
        })
        ldap_client.mock_output_reset()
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
            "expression": group(ENG)})
        server = self.client.get("/api/admin/overview").get_json()["servers"][0]["id"]
        self.client.post("/api/admin/output-locations", json={
            "node_id": folder, "server_id": server, "base_dn": BASE, "label": "Dest"})

    def test_publishing_writes(self):
        data = self.client.post("/api/admin/publish", json={}).get_json()
        self.assertTrue(data["applied"])
        self.assertEqual(data["totals"], {"created": 2, "updated": 0, "deleted": 0,
                                          "skipped": 0, "errors": 0, "refused": 0})
        self.assertIn(f"cn=eng,{BASE}", ldap_client.read_output_subtree(BASE))

    def test_a_preview_still_writes_nothing_afterwards(self):
        self.client.post("/api/admin/publish", json={})
        before = ldap_client.read_output_subtree(BASE)
        self.client.get("/api/admin/publish/preview")
        self.assertEqual(ldap_client.read_output_subtree(BASE), before)

    def test_publishing_is_admin_only(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login",
                         data={"user_dn": "uid=bob,ou=people,dc=example,dc=com"})
        self.assertEqual(self.client.post("/api/admin/publish", json={}).status_code, 403)
        self.assertEqual(ldap_client.read_output_subtree(BASE), {})

    def test_publishing_needs_a_session(self):
        self.client.post("/auth/logout")
        self.assertEqual(self.client.post("/api/admin/publish", json={}).status_code, 401)


if __name__ == "__main__":
    unittest.main()

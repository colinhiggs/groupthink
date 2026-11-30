"""
Tests for the dry run: what a publishing run would change, without changing it.

Run with:  python -m unittest test_publish -v
"""

import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import identity  # noqa: E402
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


def union(*children):
    return {"type": "op", "op": "union", "children": list(children)}


def minus(*children):
    return {"type": "op", "op": "minus", "children": list(children)}


def ref(node_id, name="r"):
    return {"type": "ref", "node_id": node_id, "name": name}


class Base(unittest.TestCase):
    def setUp(self):
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        ldap_client.mock_output_reset()
        self.conn = db.init_db(db.connect(":memory:"))
        self.addCleanup(self.conn.close)
        self.admin = store.Principal.create(SAVER, [ADMIN_GROUP])
        self.server = store.add_server(self.conn, self.admin, "mock", "ldap://mock")
        store.add_source_branch(self.conn, self.admin, self.server, GROUPS_BASE, "Src")

    def folder(self, name, parent=None):
        return store.create_folder(self.conn, self.admin, name, parent_id=parent)

    def expr(self, name, tree, parent=None):
        return store.create_expression(self.conn, self.admin, name, tree, parent_id=parent)

    def location(self, node_id, base_dn=BASE, label="Dest", **kw):
        return store.add_output_location(self.conn, self.admin, node_id, self.server,
                                         base_dn, label, **kw)

    def preview(self, **kw):
        return publish.preview(self.conn, **kw)

    def only(self, report):
        self.assertEqual(len(report["locations"]), 1, report["locations"])
        return report["locations"][0]

    def dns(self, items):
        return sorted(i["dn"] for i in items)


class TestDnConstruction(unittest.TestCase):
    def test_names_map_onto_rdns(self):
        self.assertEqual(publish.child_dn("access", "ou=x,dc=y", "ou"), "ou=access,ou=x,dc=y")
        self.assertEqual(publish.child_dn("eng", "ou=x,dc=y", "cn"), "cn=eng,ou=x,dc=y")

    def test_a_name_with_a_comma_cannot_alter_the_dn(self):
        # Without escaping, "a,b" would silently become two RDNs.
        dn = publish.child_dn("a,b", "ou=x,dc=y", "cn")
        self.assertEqual(dn, "cn=a\\,b,ou=x,dc=y")

    def test_other_special_characters_are_escaped(self):
        for name, expected in [("a+b", "a\\+b"), ("a=b", "a\\=b"), ('a"b', 'a\\"b'),
                               ("a<b", "a\\<b"), ("#lead", "\\#lead"), (" pad", "\\ pad")]:
            self.assertEqual(publish.escape_rdn_value(name), expected, name)


class TestNothingConfigured(Base):
    def test_no_locations_means_nothing_to_do(self):
        self.folder("area")
        report = self.preview()
        self.assertEqual(report["locations"], [])
        self.assertEqual(report["totals"]["create"], 0)

    def test_a_report_says_plainly_that_it_applied_nothing(self):
        self.assertFalse(self.preview()["applied"])


class TestFirstRun(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.expr("everyone", group(ENG), parent=self.area)
        self.expr("oncall", group(ONCALL), parent=self.team)
        self.location(self.area)

    def test_everything_is_a_creation_against_an_empty_target(self):
        r = self.only(self.preview())
        self.assertEqual(r["delete"], [])
        self.assertEqual(r["unchanged"], 0)
        self.assertEqual(self.dns(r["create"]), sorted([
            BASE,
            f"cn=everyone,{BASE}",
            f"ou=team,{BASE}",
            f"cn=oncall,ou=team,{BASE}",
        ]))

    def test_the_hierarchy_mirrors_the_tree(self):
        r = self.only(self.preview())
        kinds = {c["dn"]: c["kind"] for c in r["create"]}
        self.assertEqual(kinds[f"ou=team,{BASE}"], publish.CONTAINER)
        self.assertEqual(kinds[f"cn=oncall,ou=team,{BASE}"], publish.GROUP)

    def test_memberships_are_evaluated_not_just_named(self):
        r = self.only(self.preview())
        everyone = [c for c in r["create"] if c["dn"] == f"cn=everyone,{BASE}"][0]
        self.assertEqual(everyone["member_count"], len(ldap_client.group_members(ENG)))
        self.assertTrue(everyone["members"], "a sample of members should be shown")

    def test_nothing_is_written(self):
        self.preview()
        self.assertEqual(ldap_client.read_output_subtree(BASE), {},
                         "a dry run must leave the directory alone")


class ExistingStateBase(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.expr("eng", group(ENG), parent=self.area)
        self.loc = self.location(self.area)

    def seed(self, entries, ours=True):
        """Put entries in the target, as if earlier runs here had written them."""
        ldap_client.mock_output_reset(entries)
        if ours:
            store.mark_managed(self.conn, self.loc, entries)


class TestDiffAgainstExistingState(ExistingStateBase):

    def test_matching_state_is_unchanged(self):
        self.seed({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.GROUP,
                               "members": ldap_client.group_members(ENG)},
        })
        r = self.only(self.preview())
        self.assertEqual((r["create"], r["update"], r["delete"]), ([], [], []))
        self.assertEqual(r["unchanged"], 2)

    def test_membership_drift_is_an_update_with_both_sides(self):
        members = set(ldap_client.group_members(ENG))
        stale = (members - {ALICE}) | {"uid=ghost,ou=people,dc=example,dc=com"}
        self.seed({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.GROUP, "members": stale},
        })
        r = self.only(self.preview())
        self.assertEqual(len(r["update"]), 1)
        change = r["update"][0]
        self.assertEqual(change["add"], [ALICE])
        self.assertEqual(change["remove"], ["uid=ghost,ou=people,dc=example,dc=com"])

    def test_entries_that_should_not_exist_are_deletions(self):
        self.seed({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.GROUP,
                               "members": ldap_client.group_members(ENG)},
            f"cn=leftover,{BASE}": {"kind": publish.GROUP, "members": {ALICE}},
            f"ou=old,{BASE}": {"kind": publish.CONTAINER},
        })
        r = self.only(self.preview())
        self.assertEqual(self.dns(r["delete"]), [f"cn=leftover,{BASE}", f"ou=old,{BASE}"])

    def test_a_container_where_a_group_belongs_is_flagged(self):
        self.seed({
            BASE: {"kind": publish.CONTAINER},
            f"cn=eng,{BASE}": {"kind": publish.CONTAINER},
        })
        r = self.only(self.preview())
        self.assertTrue(any("should be a group" in w for w in r["warnings"]), r["warnings"])


class TestEntriesGroupthinkDidNotWrite(ExistingStateBase):
    """Something else living under an output base DN is not Groupthink's to change."""

    def eng_members(self):
        return set(ldap_client.group_members(ENG))

    def test_a_foreign_entry_is_left_alone_not_deleted(self):
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=handmade,{BASE}": {"kind": publish.GROUP, "members": {ALICE}}},
                  ours=False)
        r = self.only(self.preview())
        self.assertEqual(r["delete"], [])
        self.assertEqual(r["unmanaged"], [f"cn=handmade,{BASE}"])
        self.assertTrue(any("left alone" in w for w in r["warnings"]))
        self.assertIsNone(r["error"])

    def test_a_foreign_group_where_one_belongs_stops_the_run(self):
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=eng,{BASE}": {"kind": publish.GROUP, "members": {ALICE}}},
                  ours=False)
        r = self.only(self.preview())
        self.assertEqual([c["dn"] for c in r["conflicts"]], [f"cn=eng,{BASE}"])
        self.assertIn("not written by it", r["error"])
        self.assertEqual(r["update"], [])

    def test_a_foreign_entry_of_the_wrong_kind_stops_the_run(self):
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=eng,{BASE}": {"kind": publish.CONTAINER}}, ours=False)
        self.assertIn("not written by it", self.only(self.preview())["error"])

    def test_a_foreign_group_that_already_matches_is_taken_over(self):
        # Most likely written by a run that stopped before recording it.
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=eng,{BASE}": {"kind": publish.GROUP, "members": self.eng_members()}},
                  ours=False)
        r = self.only(self.preview())
        self.assertIsNone(r["error"])
        self.assertEqual(r["adopt"], [f"cn=eng,{BASE}"])

    def test_a_foreign_container_is_used_but_not_owned(self):
        # An OU an administrator created for this location is fine to write into.
        self.seed({BASE: {"kind": publish.CONTAINER}}, ours=False)
        r = self.only(self.preview())
        self.assertIsNone(r["error"])
        self.assertEqual(self.dns(r["create"]), [f"cn=eng,{BASE}"])

    def test_the_bulk_guard_counts_only_entries_it_could_delete(self):
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=a,{BASE}": {"kind": publish.GROUP, "members": {ALICE}},
                   f"cn=b,{BASE}": {"kind": publish.GROUP, "members": {ALICE}}},
                  ours=False)
        self.assertEqual(self.only(self.preview())["current_deletable"], 0)

    def test_a_location_published_before_records_were_kept_adopts_what_is_there(self):
        # Earlier runs already deleted anything foreign, so what remains is its own.
        self.seed({BASE: {"kind": publish.CONTAINER},
                   f"cn=eng,{BASE}": {"kind": publish.GROUP, "members": {ALICE}},
                   f"cn=leftover,{BASE}": {"kind": publish.GROUP, "members": {ALICE}}},
                  ours=False)
        run = store.acquire_lease(self.conn, self.loc, "old-version")
        store.complete_run(self.conn, run["id"], "old-version")
        r = self.only(self.preview())
        self.assertTrue(r["adopting_all"])
        self.assertIsNone(r["error"])
        self.assertEqual(len(r["update"]), 1)
        self.assertEqual(self.dns(r["delete"]), [f"cn=leftover,{BASE}"])


class TestNestedDelegationIsSkipped(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.expr("outer", group(ENG), parent=self.area)
        self.expr("inner", group(ONCALL), parent=self.team)
        self.location(self.area, BASE, "Root")
        self.location(self.team, f"ou=team,{BASE}", "Team")

    def test_each_location_covers_only_its_own_part(self):
        reports = {r["label"]: r for r in self.preview()["locations"]}
        root = self.dns(reports["Root"]["create"])
        team = self.dns(reports["Team"]["create"])
        self.assertEqual(root, sorted([BASE, f"cn=outer,{BASE}"]))
        self.assertEqual(team, sorted([f"ou=team,{BASE}", f"cn=inner,ou=team,{BASE}"]))

    def test_the_parent_reports_what_it_is_skipping(self):
        reports = {r["label"]: r for r in self.preview()["locations"]}
        self.assertEqual(reports["Root"]["skipped_subtrees"], [f"ou=team,{BASE}"])

    def test_the_parent_never_proposes_deleting_the_childs_entries(self):
        ldap_client.mock_output_reset({
            BASE: {"kind": publish.CONTAINER},
            f"cn=outer,{BASE}": {"kind": publish.GROUP, "members": ldap_client.group_members(ENG)},
            f"ou=team,{BASE}": {"kind": publish.CONTAINER},
            f"cn=inner,ou=team,{BASE}": {"kind": publish.GROUP,
                                         "members": ldap_client.group_members(ONCALL)},
        })
        reports = {r["label"]: r for r in self.preview()["locations"]}
        # The child's entries are invisible to the parent's pass entirely.
        self.assertEqual(reports["Root"]["delete"], [])
        self.assertEqual(reports["Root"]["update"], [])

    def test_one_location_can_be_previewed_alone(self):
        locs = store.list_output_locations(self.conn)
        one = [l for l in locs if l["label"] == "Team"][0]
        report = self.preview(location_id=one["id"])
        self.assertEqual([r["label"] for r in report["locations"]], ["Team"])


class TestEvaluation(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")

    def test_operators_are_actually_applied(self):
        self.expr("both", union(group(ENG), group(MANAGERS)), parent=self.area)
        self.location(self.area)
        r = self.only(self.preview())
        made = [c for c in r["create"] if c["dn"] == f"cn=both,{BASE}"][0]
        expected = ldap_client.group_members(ENG) | ldap_client.group_members(MANAGERS)
        self.assertEqual(made["member_count"], len(expected))

    def test_references_are_resolved(self):
        base = self.expr("base", group(ENG), parent=self.area)
        self.expr("derived", minus(ref(base), group(MANAGERS)), parent=self.area)
        self.location(self.area)
        r = self.only(self.preview())
        made = {c["dn"]: c for c in r["create"]}
        expected = ldap_client.group_members(ENG) - ldap_client.group_members(MANAGERS)
        self.assertEqual(made[f"cn=derived,{BASE}"]["member_count"], len(expected))

    def test_a_shared_source_group_is_read_once(self):
        # Three expressions over the same group: the run should read it once,
        # both for speed and so every group sees the same snapshot.
        for name in ("a", "b", "c"):
            self.expr(name, group(ENG), parent=self.area)
        self.location(self.area)
        report = self.preview()
        self.assertEqual(report["source_groups_read"], 1)
        self.assertEqual(report["expressions_evaluated"], 3)

    def test_a_shared_expression_is_evaluated_once(self):
        shared = self.expr("shared", group(ENG), parent=self.area)
        self.expr("x", ref(shared), parent=self.area)
        self.expr("y", ref(shared), parent=self.area)
        self.location(self.area)
        report = self.preview()
        self.assertEqual(report["expressions_evaluated"], 3)
        self.assertEqual(report["source_groups_read"], 1)

    def test_an_empty_group_is_reported_as_unwritable_not_as_work(self):
        # groupOfNames requires at least one member, so a run cannot create it.
        # Counting it as a create would leave the preview permanently reporting
        # work that every run then declines to do.
        self.expr("nobody", minus(group(ENG), group(ENG)), parent=self.area)
        self.location(self.area)
        r = self.only(self.preview())
        self.assertTrue(any("no members" in w for w in r["warnings"]), r["warnings"])
        self.assertEqual([c["dn"] for c in r["cannot_write"]], [f"cn=nobody,{BASE}"])
        self.assertNotIn(f"cn=nobody,{BASE}", [c["dn"] for c in r["create"]])

    def test_a_vanished_source_group_does_not_stop_the_run(self):
        # The expression evaluates to nothing rather than the run failing — but
        # an empty group still cannot be written, so it is reported that way.
        self.expr("gone", group("cn=deleted,ou=groups,dc=example,dc=com"), parent=self.area)
        self.location(self.area)
        r = self.only(self.preview())
        self.assertIsNone(r["error"])
        self.assertEqual([c["dn"] for c in r["cannot_write"]], [f"cn=gone,{BASE}"])


class TestReporting(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.expr("eng", group(ENG), parent=self.area)

    def test_the_writing_identity_is_reported(self):
        self.location(self.area, bind_dn="cn=writer", bind_password_env="GROUPTHINK_BIND_WRITE")
        r = self.only(self.preview())
        self.assertEqual(r["writes_as"], "cn=writer")
        self.assertEqual(r["writes_as_identity"], "location")

    def test_a_missing_password_is_warned_about_before_a_run_fails_on_it(self):
        os.environ.pop("GROUPTHINK_BIND_WRITE", None)
        self.location(self.area, bind_dn="cn=writer", bind_password_env="GROUPTHINK_BIND_WRITE")
        r = self.only(self.preview())
        self.assertTrue(any("not set" in w for w in r["warnings"]), r["warnings"])

        os.environ["GROUPTHINK_BIND_WRITE"] = "x"
        try:
            r = self.only(self.preview())
            self.assertFalse(any("not set" in w for w in r["warnings"]))
        finally:
            os.environ.pop("GROUPTHINK_BIND_WRITE", None)

    def test_an_unreachable_target_is_reported_per_location_not_fatal(self):
        self.location(self.area, BASE, "Good")
        other = self.folder("other")
        self.expr("x", group(ENG), parent=other)
        self.location(other, "ou=broken,dc=example,dc=com", "Broken")

        class Failing:
            def __getattr__(self, name):
                return getattr(ldap_client, name)

            def read_output_subtree(self, base_dn, server=None):
                if "broken" in base_dn:
                    raise RuntimeError("connection refused")
                return ldap_client.read_output_subtree(base_dn, server)

        report = publish.preview(self.conn, ldap=Failing())
        by_label = {r["label"]: r for r in report["locations"]}
        self.assertIsNone(by_label["Good"]["error"])
        self.assertIn("connection refused", by_label["Broken"]["error"])
        self.assertEqual(report["totals"]["errors"], 1)
        # The healthy one still produced a usable plan.
        self.assertTrue(by_label["Good"]["create"])

    def test_totals_add_up_across_locations(self):
        self.location(self.area, BASE, "One")
        other = self.folder("other")
        self.expr("x", group(ENG), parent=other)
        self.location(other, "ou=two,dc=example,dc=com", "Two")
        report = self.preview()
        self.assertEqual(report["totals"]["create"],
                         sum(len(r["create"]) for r in report["locations"]))


class TestEvaluationIsNotCallerScoped(Base):
    """A published group reflects the expression, not whoever pressed the button."""

    def test_a_run_evaluates_with_full_rights(self):
        area = self.folder("area", None)
        self.expr("eng", group(ENG), parent=area)
        self.location(area)
        # No permissions granted to anyone; the run still evaluates it.
        r = self.only(self.preview())
        made = [c for c in r["create"] if c["dn"] == f"cn=eng,{BASE}"][0]
        self.assertEqual(made["member_count"], len(ldap_client.group_members(ENG)))

    def test_the_system_principal_is_an_administrator(self):
        self.assertTrue(publish.system_principal().is_admin)


class TestRevokedAccessStopsPublishing(Base):
    """
    A run evaluates with full rights, so it re-checks on the saver's behalf:
    a formula only publishes while whoever saved it can still read its sources.
    """

    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        store.grant_expression_access(self.conn, self.admin, ONCALL, self.area, "write")
        src = store.list_source_branches(self.conn)[0]["id"]
        self.grant = store.grant_source_read(self.conn, self.admin, ONCALL, src)
        self.bob = store.Principal.create(BOB, [ONCALL])
        self.team = store.create_expression(self.conn, self.bob, "team", group(ENG),
                                            parent_id=self.area)
        self.location(self.area)

    def made(self, report):
        return {c["dn"] for c in report["create"]}

    def revoke(self):
        store.revoke_permission(self.conn, self.admin, self.grant)

    def test_publishes_while_the_saver_can_read_the_sources(self):
        r = self.only(self.preview())
        self.assertIsNone(r["error"])
        self.assertIn(f"cn=team,{BASE}", self.made(r))

    def test_stops_once_the_savers_access_is_revoked(self):
        self.revoke()
        r = self.only(self.preview())
        self.assertIn("'team'", r["error"])
        self.assertIn(BOB, r["error"])
        self.assertEqual(r["create"], [])

    def test_stops_once_the_saver_has_left_the_directory(self):
        with mock.patch.object(identity, "user_exists", lambda dn, conn=None: dn != BOB):
            r = self.only(self.preview())
        self.assertIn("'team'", r["error"])

    def test_an_expression_reading_it_through_a_reference_stops_too(self):
        self.expr("derived", minus(ref(self.team), group(MANAGERS)), parent=self.area)
        self.revoke()
        self.assertIn("'team'", self.only(self.preview())["error"])

    def test_saving_again_by_someone_with_access_restores_it(self):
        self.revoke()
        store.update_expression(self.conn, self.admin, self.team, expr=group(ENG))
        self.assertEqual(store.get_node(self.conn, self.team)["expr_saved_by_dn"], SAVER)
        r = self.only(self.preview())
        self.assertIsNone(r["error"])
        self.assertIn(f"cn=team,{BASE}", self.made(r))

    def test_renaming_does_not_change_who_vouches_for_it(self):
        store.update_expression(self.conn, self.admin, self.team, name="team2")
        self.assertEqual(store.get_node(self.conn, self.team)["expr_saved_by_dn"], BOB)

    def test_a_row_saved_before_this_was_recorded_falls_back_to_its_owner(self):
        self.conn.execute("UPDATE expression_node SET expr_saved_by_dn = NULL WHERE id = ?",
                          (self.team,))
        node = store.get_node(self.conn, self.team)
        self.assertEqual(store.expression_voucher(node), BOB)   # Bob owns it
        self.revoke()
        self.assertIn(BOB, self.only(self.preview())["error"])


class TestThroughTheApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": os.path.join(tmp, "pub.db"),
            "GROUPTHINK_SECRET_KEY": "test-key",
            "GROUPTHINK_MOCK_LOGIN": "1",
            "LDAP_MOCK": "1",
        })
        ldap_client.mock_output_reset()
        import importlib
        import app as app_module
        importlib.reload(app_module)
        app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.app_module = app_module
        self.client = app_module.app.test_client()
        self.client.post("/auth/mock/login", data={"user_dn": ALICE})

    def test_preview_is_admin_only(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": BOB})
        self.assertEqual(self.client.get("/api/admin/publish/preview").status_code, 403)

    def test_preview_needs_a_session(self):
        self.client.post("/auth/logout")
        self.assertEqual(self.client.get("/api/admin/publish/preview").status_code, 401)

    def test_preview_reports_what_would_change(self):
        folder = self.client.post("/api/nodes", json={
            "kind": "folder", "name": "area"}).get_json()["id"]
        self.client.post("/api/nodes", json={
            "kind": "expression", "name": "eng", "parent_id": folder,
            "expression": group(ENG)})
        server = self.client.get("/api/admin/overview").get_json()["servers"][0]["id"]
        self.client.post("/api/admin/output-locations", json={
            "node_id": folder, "server_id": server, "base_dn": BASE, "label": "Dest"})

        data = self.client.get("/api/admin/publish/preview").get_json()
        self.assertFalse(data["applied"])
        self.assertEqual(len(data["locations"]), 1)
        self.assertEqual(data["totals"]["create"], 2)
        self.assertEqual(ldap_client.read_output_subtree(BASE), {})


if __name__ == "__main__":
    unittest.main()

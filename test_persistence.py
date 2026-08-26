"""
Tests for the persistence layer: schema invariants and the permission model.

Run with:  python -m unittest test_persistence -v
"""

import json
import os
import tempfile
import threading
import unittest

import config
import db
import set_expr
import store

ADMIN_GROUP = "cn=set-builder-admins,ou=groups,dc=example,dc=com"
SRC_BASE = "ou=groups,dc=example,dc=com"
ENG_DN = "cn=engineering,ou=eng,ou=groups,dc=example,dc=com"
HR_DN = "cn=payroll,ou=hr,ou=groups,dc=example,dc=com"


def expr_group(dn, name="g"):
    return {"type": "group", "dn": dn, "name": name}


def expr_union(*children):
    return {"type": "op", "op": "union", "children": list(children)}


def expr_ref(node_id, name="ref"):
    return {"type": "ref", "node_id": node_id, "name": name}


class Base(unittest.TestCase):
    def setUp(self):
        config.reload({"SETBUILDER_ADMIN_GROUP": ADMIN_GROUP})
        self.conn = db.init_db(db.connect(":memory:"))
        self.addCleanup(self.conn.close)

        self.admin = store.Principal.create("uid=root,dc=example,dc=com", [ADMIN_GROUP])
        self.alice = store.Principal.create("uid=alice,dc=example,dc=com", ["cn=eng-leads,dc=example,dc=com"])
        self.bob = store.Principal.create("uid=bob,dc=example,dc=com", ["cn=hr,dc=example,dc=com"])
        self.nobody = store.Principal.create("uid=nobody,dc=example,dc=com", [])

        self.server = store.add_server(self.conn, self.admin, "primary", "ldaps://ldap1.example.com")
        self.src = store.add_branch(self.conn, self.admin, self.server, SRC_BASE, "source", "Groups")
        self.out = store.add_branch(
            self.conn, self.admin, self.server, "ou=sets,dc=example,dc=com", "output", "Sets"
        )


class TestConfig(unittest.TestCase):
    def test_env_overrides_config_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cfg.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"admin_group": "cn=from-file", "database": "from-file.db"}, fh)

            # File alone supplies both values.
            cfg = config.load({config.ENV_CONFIG_FILE: path})
            self.assertEqual(cfg.admin_group, "cn=from-file")
            self.assertEqual(cfg.database, "from-file.db")

            # Environment wins for the key it sets, file still supplies the rest.
            cfg = config.load({
                config.ENV_CONFIG_FILE: path,
                config.ENV_ADMIN_GROUP: "cn=from-env",
            })
            self.assertEqual(cfg.admin_group, "cn=from-env")
            self.assertEqual(cfg.database, "from-file.db")

    def test_defaults_when_nothing_set(self):
        cfg = config.load({})
        self.assertEqual(cfg.admin_group, config.DEFAULT_ADMIN_GROUP)

    def test_missing_config_file_is_an_error(self):
        with self.assertRaises(config.ConfigError):
            config.load({config.ENV_CONFIG_FILE: "/no/such/file.json"})

    def test_admin_group_comparison_ignores_case_and_spacing(self):
        config.reload({config.ENV_ADMIN_GROUP: "CN=Admins, DC=Example"})
        p = store.Principal.create("uid=x", ["cn=admins,dc=example"])
        self.assertTrue(p.is_admin)


class TestBranches(Base):
    def test_mirror_must_target_a_primary_output(self):
        mirror = store.add_branch(
            self.conn, self.admin, self.server, "ou=mirror,dc=example,dc=com",
            "output", "Mirror", mirror_of_id=self.out,
        )
        self.assertIsNotNone(mirror)

        # A mirror of a mirror is refused: replication order would be ambiguous.
        with self.assertRaises(store.Conflict):
            store.add_branch(
                self.conn, self.admin, self.server, "ou=mirror2,dc=example,dc=com",
                "output", "Mirror2", mirror_of_id=mirror,
            )

        # A source branch cannot be mirrored.
        with self.assertRaises(store.Conflict):
            store.add_branch(
                self.conn, self.admin, self.server, "ou=mirror3,dc=example,dc=com",
                "output", "Mirror3", mirror_of_id=self.src,
            )

    def test_source_branch_cannot_be_a_mirror(self):
        with self.assertRaises(store.Conflict):
            store.add_branch(
                self.conn, self.admin, self.server, "ou=x,dc=example,dc=com",
                "source", "X", mirror_of_id=self.out,
            )

    def test_publication_targets_are_primary_then_mirrors(self):
        m1 = store.add_branch(self.conn, self.admin, self.server, "ou=m1,dc=example,dc=com",
                              "output", "M1", mirror_of_id=self.out)
        m2 = store.add_branch(self.conn, self.admin, self.server, "ou=m2,dc=example,dc=com",
                              "output", "M2", mirror_of_id=self.out)
        ids = [b["id"] for b in store.publication_targets(self.conn, self.out)]
        self.assertEqual(ids, [self.out, m1, m2])
        # Asking a mirror gives the same full fan-out.
        self.assertEqual([b["id"] for b in store.publication_targets(self.conn, m1)], [self.out, m1, m2])

    def test_expressions_rejected_in_a_mirror_or_source(self):
        mirror = store.add_branch(self.conn, self.admin, self.server, "ou=m,dc=example,dc=com",
                                  "output", "M", mirror_of_id=self.out)
        for branch in (mirror, self.src):
            with self.assertRaises(store.Conflict):
                store.create_folder(self.conn, self.admin, branch, "team")

    def test_non_admin_cannot_register_infrastructure(self):
        with self.assertRaises(store.PermissionDenied):
            store.add_server(self.conn, self.alice, "rogue", "ldap://rogue")
        with self.assertRaises(store.PermissionDenied):
            store.add_branch(self.conn, self.alice, self.server, "ou=x,dc=example,dc=com", "source", "X")

    def test_duplicate_base_dn_on_one_server_rejected(self):
        with self.assertRaises(store.Conflict):
            store.add_branch(self.conn, self.admin, self.server, SRC_BASE, "source", "Dup")


class TestTree(Base):
    def setUp(self):
        super().setUp()
        self.team = store.create_folder(self.conn, self.admin, self.out, "team", owner_dn=self.alice.dn)

    def test_path_is_maintained_on_create(self):
        sub = store.create_folder(self.conn, self.admin, self.out, "sub", parent_id=self.team)
        self.assertEqual(store.get_node(self.conn, self.team)["path"], f"/{self.team}/")
        self.assertEqual(store.get_node(self.conn, sub)["path"], f"/{self.team}/{sub}/")

    def test_sibling_names_must_be_unique(self):
        store.create_folder(self.conn, self.admin, self.out, "sub", parent_id=self.team)
        with self.assertRaises(store.Conflict):
            store.create_folder(self.conn, self.admin, self.out, "sub", parent_id=self.team)
        # Root-level siblings are constrained too, despite the NULL parent.
        with self.assertRaises(store.Conflict):
            store.create_folder(self.conn, self.admin, self.out, "team")

    def test_expression_cannot_hold_children(self):
        e = store.create_expression(self.conn, self.admin, self.out, "e",
                                    expr_group(ENG_DN), parent_id=self.team)
        with self.assertRaises(store.Conflict):
            store.create_folder(self.conn, self.admin, self.out, "under", parent_id=e)

    def test_folder_rejects_an_expression_and_vice_versa(self):
        with self.assertRaises(store.Conflict):
            store.create_expression(self.conn, self.admin, self.out, "bad", None, parent_id=self.team)
        with self.assertRaises(store.Conflict):
            store.update_expression(self.conn, self.admin, self.team, expr=expr_group(ENG_DN))

    def test_malformed_expression_rejected(self):
        with self.assertRaises(store.Conflict):
            store.create_expression(self.conn, self.admin, self.out, "bad",
                                    {"type": "op", "op": "union", "children": [expr_group(ENG_DN)]},
                                    parent_id=self.team)

    def test_move_rewrites_the_whole_subtree(self):
        a = store.create_folder(self.conn, self.admin, self.out, "a", parent_id=self.team)
        b = store.create_folder(self.conn, self.admin, self.out, "b", parent_id=a)
        e = store.create_expression(self.conn, self.admin, self.out, "e", expr_group(ENG_DN), parent_id=b)
        other = store.create_folder(self.conn, self.admin, self.out, "other")

        store.move_node(self.conn, self.admin, a, other)

        self.assertEqual(store.get_node(self.conn, a)["path"], f"/{other}/{a}/")
        self.assertEqual(store.get_node(self.conn, b)["path"], f"/{other}/{a}/{b}/")
        self.assertEqual(store.get_node(self.conn, e)["path"], f"/{other}/{a}/{b}/{e}/")

    def test_move_into_own_subtree_rejected(self):
        a = store.create_folder(self.conn, self.admin, self.out, "a", parent_id=self.team)
        with self.assertRaises(store.Conflict):
            store.move_node(self.conn, self.admin, self.team, a)

    def test_delete_cascades(self):
        a = store.create_folder(self.conn, self.admin, self.out, "a", parent_id=self.team)
        store.create_expression(self.conn, self.admin, self.out, "e", expr_group(ENG_DN), parent_id=a)
        store.delete_node(self.conn, self.admin, self.team)
        self.assertEqual(store.roots_of_branch(self.conn, self.out), [])

    def test_deleting_a_branch_removes_its_tree(self):
        store.delete_branch(self.conn, self.admin, self.out)
        self.assertIsNone(store._node_or_none(self.conn, self.team))

    def test_branch_with_mirrors_cannot_be_deleted(self):
        store.add_branch(self.conn, self.admin, self.server, "ou=m,dc=example,dc=com",
                         "output", "M", mirror_of_id=self.out)
        with self.assertRaises(store.Conflict):
            store.delete_branch(self.conn, self.admin, self.out)


class TestPermissions(Base):
    def setUp(self):
        super().setUp()
        # Alice owns the eng area; source reads are granted per-subtree.
        self.team = store.create_folder(self.conn, self.admin, self.out, "eng", owner_dn=self.alice.dn)
        store.grant_source_read(self.conn, self.admin, "cn=eng-leads,dc=example,dc=com",
                                self.src, scope_dn="ou=eng," + SRC_BASE)

    def test_admin_can_do_everything(self):
        self.assertEqual(store.expression_access(self.conn, self.admin, self.team), store.WRITE)
        self.assertTrue(store.can_read_source_dn(self.conn, self.admin, HR_DN))

    def test_owner_has_write_on_their_subtree(self):
        sub = store.create_folder(self.conn, self.alice, self.out, "sub", parent_id=self.team)
        self.assertEqual(store.expression_access(self.conn, self.alice, sub), store.WRITE)
        # Ownership does not leak sideways.
        other = store.create_folder(self.conn, self.admin, self.out, "hr")
        self.assertIsNone(store.expression_access(self.conn, self.alice, other))

    def test_grant_is_inherited_by_descendants(self):
        sub = store.create_folder(self.conn, self.alice, self.out, "sub", parent_id=self.team)
        deep = store.create_expression(self.conn, self.alice, self.out, "e",
                                       expr_group(ENG_DN), parent_id=sub)
        self.assertIsNone(store.expression_access(self.conn, self.bob, deep))
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", self.team, store.READ)
        self.assertEqual(store.expression_access(self.conn, self.bob, deep), store.READ)

    def test_write_implies_read_and_is_the_stronger_grant(self):
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", self.team, store.READ)
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", self.team, store.WRITE)
        self.assertEqual(store.expression_access(self.conn, self.bob, self.team), store.WRITE)
        store.require_expression_access(self.conn, self.bob, self.team, store.READ)

    def test_read_grant_does_not_allow_writing(self):
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", self.team, store.READ)
        with self.assertRaises(store.PermissionDenied):
            store.create_folder(self.conn, self.bob, self.out, "sneak", parent_id=self.team)

    def test_stranger_has_no_access(self):
        self.assertIsNone(store.expression_access(self.conn, self.nobody, self.team))
        with self.assertRaises(store.PermissionDenied):
            store.require_expression_access(self.conn, self.nobody, self.team, store.READ)

    def test_source_scope_limits_which_groups_are_readable(self):
        self.assertTrue(store.can_read_source_dn(self.conn, self.alice, ENG_DN))
        self.assertFalse(store.can_read_source_dn(self.conn, self.alice, HR_DN))
        self.assertFalse(store.can_read_source_dn(self.conn, self.bob, ENG_DN))

    def test_whole_branch_grant_covers_every_subtree(self):
        store.grant_source_read(self.conn, self.admin, "cn=hr,dc=example,dc=com", self.src)
        self.assertTrue(store.can_read_source_dn(self.conn, self.bob, ENG_DN))
        self.assertTrue(store.can_read_source_dn(self.conn, self.bob, HR_DN))

    def test_dn_outside_every_source_branch_is_refused(self):
        self.assertFalse(store.can_read_source_dn(self.conn, self.alice, "cn=x,dc=elsewhere,dc=com"))

    def test_cannot_save_an_expression_over_unreadable_sources(self):
        # Alice may read ou=eng but not ou=hr, so an expression spanning both fails.
        with self.assertRaises(store.PermissionDenied):
            store.create_expression(self.conn, self.alice, self.out, "mixed",
                                    expr_union(expr_group(ENG_DN), expr_group(HR_DN)),
                                    parent_id=self.team)
        # The readable half alone is fine.
        ok = store.create_expression(self.conn, self.alice, self.out, "eng-only",
                                     expr_group(ENG_DN), parent_id=self.team)
        self.assertIsNotNone(ok)

    def test_update_revalidates_sources(self):
        node = store.create_expression(self.conn, self.alice, self.out, "e",
                                       expr_group(ENG_DN), parent_id=self.team)
        with self.assertRaises(store.PermissionDenied):
            store.update_expression(self.conn, self.alice, node,
                                    expr=expr_union(expr_group(ENG_DN), expr_group(HR_DN)))

    def test_source_grant_scope_must_be_inside_the_branch(self):
        with self.assertRaises(store.Conflict):
            store.grant_source_read(self.conn, self.admin, "cn=x", self.src,
                                    scope_dn="ou=other,dc=elsewhere,dc=com")

    def test_source_grants_require_a_source_branch(self):
        with self.assertRaises(store.Conflict):
            store.grant_source_read(self.conn, self.admin, "cn=x", self.out)

    def test_only_owner_or_admin_may_reassign_ownership(self):
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com",
                                      self.team, store.WRITE)
        # Bob has write, but write is not enough to take the node.
        with self.assertRaises(store.PermissionDenied):
            store.set_owner(self.conn, self.bob, self.team, self.bob.dn)
        store.set_owner(self.conn, self.alice, self.team, self.bob.dn)
        self.assertEqual(store.get_node(self.conn, self.team)["owner_dn"], self.bob.dn)

    def test_only_admin_may_create_at_branch_root(self):
        with self.assertRaises(store.PermissionDenied):
            store.create_folder(self.conn, self.alice, self.out, "toplevel")

    def test_duplicate_grant_rejected(self):
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", self.team, store.READ)
        with self.assertRaises(store.Conflict):
            store.grant_expression_access(self.conn, self.alice, "cn=HR, dc=example, dc=com",
                                          self.team, store.READ)

    def test_revoke_removes_access(self):
        pid = store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com",
                                            self.team, store.READ)
        self.assertEqual(store.expression_access(self.conn, self.bob, self.team), store.READ)
        store.revoke_permission(self.conn, self.alice, pid)
        self.assertIsNone(store.expression_access(self.conn, self.bob, self.team))

    def test_deleting_a_node_removes_its_grants(self):
        pid = store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com",
                                            self.team, store.READ)
        store.delete_node(self.conn, self.admin, self.team)
        # The node's grant is gone with it; the unrelated source grant survives.
        self.assertIsNone(store._row(self.conn, "SELECT * FROM permission WHERE id = ?", (pid,)))
        remaining = store.list_permissions(self.conn)
        self.assertEqual([r["source_branch_id"] for r in remaining], [self.src])

    def test_visible_tree_prunes_but_keeps_paths_to_readable_nodes(self):
        sub = store.create_folder(self.conn, self.alice, self.out, "sub", parent_id=self.team)
        deep = store.create_expression(self.conn, self.alice, self.out, "e",
                                       expr_group(ENG_DN), parent_id=sub)
        store.grant_expression_access(self.conn, self.alice, "cn=hr,dc=example,dc=com", deep, store.READ)

        tree = store.visible_tree(self.conn, self.bob, self.out)
        # Bob reaches the granted leaf through folders he cannot read himself.
        self.assertEqual(len(tree), 1)
        self.assertIsNone(tree[0]["access"])
        self.assertIsNone(tree[0]["expression"])
        leaf = tree[0]["children"][0]["children"][0]
        self.assertEqual(leaf["id"], deep)
        self.assertEqual(leaf["access"], store.READ)
        self.assertIsNotNone(leaf["expression"])

        # A principal with nothing sees nothing at all.
        self.assertEqual(store.visible_tree(self.conn, self.nobody, self.out), [])

    def test_node_expression_requires_read(self):
        node = store.create_expression(self.conn, self.alice, self.out, "e",
                                       expr_group(ENG_DN), parent_id=self.team)
        self.assertEqual(store.node_expression(self.conn, self.alice, node)["dn"], ENG_DN)
        with self.assertRaises(store.PermissionDenied):
            store.node_expression(self.conn, self.bob, node)


class TestReferences(Base):
    def setUp(self):
        super().setUp()
        self.folder = store.create_folder(self.conn, self.admin, self.out, "sets")
        self.a = store.create_expression(self.conn, self.admin, self.out, "a",
                                         expr_group(ENG_DN), parent_id=self.folder)
        self.b = store.create_expression(self.conn, self.admin, self.out, "b",
                                         expr_union(expr_ref(self.a), expr_group(HR_DN)),
                                         parent_id=self.folder)

    def test_raw_leaves_are_no_longer_a_valid_expression(self):
        with self.assertRaises(store.Conflict):
            store.create_expression(self.conn, self.admin, self.out, "raw",
                                    {"type": "raw", "filter": "(department=Sales)"},
                                    parent_id=self.folder)

    def test_dependency_edges_are_recorded(self):
        self.assertEqual(store.dependencies_closure(self.conn, self.b), {self.a})
        self.assertEqual(store.dependents_closure(self.conn, self.a), {self.b})

    def test_edges_are_rewritten_on_update(self):
        c = store.create_expression(self.conn, self.admin, self.out, "c",
                                    expr_group(ENG_DN), parent_id=self.folder)
        store.update_expression(self.conn, self.admin, self.b, expr=expr_ref(c))
        self.assertEqual(store.dependencies_closure(self.conn, self.b), {c})
        self.assertEqual(store.dependents_closure(self.conn, self.a), set())

    def test_transitive_closure(self):
        c = store.create_expression(self.conn, self.admin, self.out, "c",
                                    expr_ref(self.b), parent_id=self.folder)
        self.assertEqual(store.dependencies_closure(self.conn, c), {self.a, self.b})
        self.assertEqual(store.dependents_closure(self.conn, self.a), {self.b, c})

    def test_direct_self_reference_rejected(self):
        with self.assertRaises(store.Conflict) as cm:
            store.update_expression(self.conn, self.admin, self.a, expr=expr_ref(self.a))
        self.assertIn("cannot reference itself", str(cm.exception))

    def test_two_step_cycle_rejected_on_edit(self):
        # b already references a; making a reference b closes the loop.
        with self.assertRaises(store.Conflict) as cm:
            store.update_expression(self.conn, self.admin, self.a, expr=expr_ref(self.b))
        self.assertIn("circular", str(cm.exception).lower())

    def test_long_cycle_rejected_and_path_reported(self):
        c = store.create_expression(self.conn, self.admin, self.out, "c",
                                    expr_ref(self.b), parent_id=self.folder)
        d = store.create_expression(self.conn, self.admin, self.out, "d",
                                    expr_ref(c), parent_id=self.folder)
        with self.assertRaises(store.Conflict) as cm:
            store.update_expression(self.conn, self.admin, self.a, expr=expr_ref(d))
        msg = str(cm.exception)
        self.assertIn("circular", msg.lower())
        # The message names the actual chain back to 'a'.
        self.assertIn("d → c → b → a", msg)

    def test_new_expression_can_reference_anything_readable(self):
        # A brand-new node has no dependants, so no reference can be circular.
        node = store.create_expression(self.conn, self.admin, self.out, "fresh",
                                       expr_ref(self.b), parent_id=self.folder)
        self.assertEqual(store.dependencies_closure(self.conn, node), {self.a, self.b})

    def test_forbidden_targets_match_what_the_picker_hides(self):
        c = store.create_expression(self.conn, self.admin, self.out, "c",
                                    expr_ref(self.b), parent_id=self.folder)
        forbidden = store.forbidden_reference_targets(self.conn, self.a)
        self.assertEqual(forbidden, {self.a, self.b, c})
        offered = {r["id"] for r in store.referenceable_nodes(self.conn, self.admin, for_node_id=self.a)}
        self.assertTrue(offered.isdisjoint(forbidden))

    def test_referenceable_excludes_folders_and_unreadable_nodes(self):
        offered = {r["id"] for r in store.referenceable_nodes(self.conn, self.admin)}
        self.assertNotIn(self.folder, offered)
        # Alice cannot read anything here, so nothing is offered to her.
        self.assertEqual(store.referenceable_nodes(self.conn, self.alice), [])

    def test_referencing_an_unreadable_expression_denied(self):
        team = store.create_folder(self.conn, self.admin, self.out, "team", owner_dn=self.alice.dn)
        store.grant_source_read(self.conn, self.admin, "cn=eng-leads,dc=example,dc=com", self.src)
        with self.assertRaises(store.PermissionDenied):
            store.create_expression(self.conn, self.alice, self.out, "peek",
                                    expr_ref(self.a), parent_id=team)

    def test_referencing_a_folder_rejected(self):
        with self.assertRaises(store.Conflict) as cm:
            store.create_expression(self.conn, self.admin, self.out, "x",
                                    expr_ref(self.folder), parent_id=self.folder)
        self.assertIn("folder", str(cm.exception))

    def test_referencing_a_missing_node_rejected(self):
        with self.assertRaises(store.Conflict):
            store.create_expression(self.conn, self.admin, self.out, "x",
                                    expr_ref(9999), parent_id=self.folder)

    def test_cannot_delete_a_referenced_expression(self):
        with self.assertRaises(store.Conflict) as cm:
            store.delete_node(self.conn, self.admin, self.a)
        self.assertIn("'b'", str(cm.exception))

    def test_cannot_delete_a_folder_containing_a_referenced_expression(self):
        outside = store.create_folder(self.conn, self.admin, self.out, "outside")
        store.create_expression(self.conn, self.admin, self.out, "user",
                                expr_ref(self.a), parent_id=outside)
        with self.assertRaises(store.Conflict):
            store.delete_node(self.conn, self.admin, self.folder)

    def test_deleting_a_whole_self_contained_subtree_is_allowed(self):
        # a and b both live in 'sets' and only reference each other, so removing
        # the folder leaves nothing dangling.
        store.delete_node(self.conn, self.admin, self.folder)
        self.assertEqual(store.roots_of_branch(self.conn, self.out), [])

    def test_resolver_expands_references_for_compile_and_evaluate(self):
        resolve = store.resolver_for(self.conn, self.admin)
        expr = store.node_expression(self.conn, self.admin, self.b)
        flt = set_expr.compile_filter(expr, resolve)
        self.assertIn(ENG_DN, flt)   # expanded from 'a'
        self.assertIn(HR_DN, flt)

        members = set_expr.evaluate(expr, lambda dn: {f"m:{dn}"}, resolve)
        self.assertEqual(members, {f"m:{ENG_DN}", f"m:{HR_DN}"})

    def test_resolver_enforces_read_permission(self):
        resolve = store.resolver_for(self.conn, self.alice)
        with self.assertRaises(store.PermissionDenied):
            set_expr.compile_filter(expr_ref(self.a), resolve)

    def test_compile_refuses_a_reference_without_a_resolver(self):
        with self.assertRaises(set_expr.ExprError):
            set_expr.compile_filter(expr_ref(self.a))

    def test_resolution_terminates_even_if_a_cycle_reaches_the_database(self):
        # Force a cycle past the store's guard to prove the compiler still
        # stops rather than recursing until the stack runs out.
        self.conn.execute(
            "UPDATE expression_node SET expr_json = ? WHERE id = ?",
            (json.dumps(expr_ref(self.b)), self.a),
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO expression_dependency (node_id, depends_on_id) VALUES (?, ?)",
            (self.a, self.b),
        )
        resolve = store.resolver_for(self.conn, self.admin)
        with self.assertRaises(set_expr.CircularReference):
            set_expr.compile_filter(expr_ref(self.a), resolve)


class TestConcurrentCycles(unittest.TestCase):
    """
    Two edits that are each legal on their own but together close a loop.

    This needs a real file and two connections — an in-memory database gives
    every connection its own private copy, so the race cannot happen there.
    """

    def setUp(self):
        config.reload({"SETBUILDER_ADMIN_GROUP": ADMIN_GROUP})
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "race.db")
        db.bootstrap(self.path)
        self.admin = store.Principal.create("uid=root", [ADMIN_GROUP])

        conn = db.connect(self.path)
        srv = store.add_server(conn, self.admin, "s", "ldap://x")
        self.out = store.add_branch(conn, self.admin, srv, "ou=sets,dc=x", "output", "Sets")
        store.add_branch(conn, self.admin, srv, SRC_BASE, "source", "Src")
        folder = store.create_folder(conn, self.admin, self.out, "f")
        self.a = store.create_expression(conn, self.admin, self.out, "a",
                                         expr_group(ENG_DN), parent_id=folder)
        self.b = store.create_expression(conn, self.admin, self.out, "b",
                                         expr_group(ENG_DN), parent_id=folder)
        conn.commit()
        conn.close()

    def _cycles(self):
        conn = db.connect(self.path)
        try:
            return [r["id"] for r in conn.execute(
                        "SELECT id FROM expression_node WHERE kind='expression'")
                    if r["id"] in store.dependencies_closure(conn, r["id"])]
        finally:
            conn.close()

    def test_simultaneous_edits_cannot_close_a_loop(self):
        # Both sessions validate before either writes — the interleaving that a
        # deferred transaction would allow.
        gate = threading.Barrier(2, timeout=10)
        outcomes = {}

        def edit(label, node, target):
            conn = db.connect(self.path)
            try:
                expr = expr_ref(target)
                store.validate_expression_references(conn, self.admin, expr, node_id=node)
                gate.wait()
                store.update_expression(conn, self.admin, node, expr=expr)
                conn.commit()
                outcomes[label] = "committed"
            except store.StoreError as e:
                outcomes[label] = f"refused: {e}"
            except Exception as e:                       # pragma: no cover
                outcomes[label] = f"{type(e).__name__}: {e}"
            finally:
                conn.close()

        threads = [threading.Thread(target=edit, args=("a->b", self.a, self.b)),
                   threading.Thread(target=edit, args=("b->a", self.b, self.a))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)

        self.assertEqual(self._cycles(), [], f"a cycle survived: {outcomes}")
        committed = [k for k, v in outcomes.items() if v == "committed"]
        refused = [k for k, v in outcomes.items() if v.startswith("refused")]
        self.assertEqual(len(committed), 1, outcomes)
        self.assertEqual(len(refused), 1, outcomes)
        self.assertIn("circular", outcomes[refused[0]].lower())

    def test_post_write_guard_catches_a_cycle_the_pre_check_missed(self):
        # Simulate a caller that skipped validation: write the edge directly and
        # let _sync_dependencies' own check find it.
        conn = db.connect(self.path)
        try:
            conn.execute("INSERT INTO expression_dependency (node_id, depends_on_id) VALUES (?, ?)",
                         (self.b, self.a))
            with self.assertRaises(store.Conflict):
                store._sync_dependencies(conn, self.a, expr_ref(self.b))
            conn.rollback()
        finally:
            conn.close()
        self.assertEqual(self._cycles(), [])


class TestForeignKeysEnforced(Base):
    def test_foreign_keys_are_on(self):
        # Without PRAGMA foreign_keys=ON this insert would quietly succeed.
        with self.assertRaises(store.Conflict):
            store._guard_integrity(lambda: self.conn.execute(
                "INSERT INTO directory_branch (server_id, base_dn, base_dn_key, role, label) "
                "VALUES (9999, 'ou=x', 'ou=x', 'source', 'X')"
            ))


if __name__ == "__main__":
    unittest.main()

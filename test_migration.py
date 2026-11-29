"""
Migration from the previous schema, where a single `directory_branch` table both
named a source of groups and contained the published set tree, and output
branches mirrored each other.

Run with:  python -m unittest test_migration -v
"""

import json
import os
import sqlite3
import tempfile
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"

OLD_SCHEMA = """
CREATE TABLE ldap_server (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, uri TEXT NOT NULL,
    bind_dn TEXT, bind_password_env TEXT,
    start_tls INTEGER NOT NULL DEFAULT 0, created_at TEXT);
CREATE TABLE directory_branch (
    id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, base_dn TEXT NOT NULL,
    base_dn_key TEXT NOT NULL, role TEXT NOT NULL, label TEXT NOT NULL,
    mirror_of_id INTEGER, created_at TEXT);
CREATE TABLE expression_node (
    id INTEGER PRIMARY KEY, branch_id INTEGER NOT NULL, parent_id INTEGER,
    name TEXT NOT NULL, kind TEXT NOT NULL, owner_dn TEXT NOT NULL,
    owner_key TEXT NOT NULL, expr_json TEXT, description TEXT,
    path TEXT NOT NULL DEFAULT '', created_at TEXT, updated_at TEXT);
CREATE UNIQUE INDEX idx_node_sibling_name
    ON expression_node(parent_id, name) WHERE parent_id IS NOT NULL;
CREATE UNIQUE INDEX idx_node_root_name
    ON expression_node(branch_id, name) WHERE parent_id IS NULL;
CREATE TABLE expression_dependency (
    node_id INTEGER NOT NULL, depends_on_id INTEGER NOT NULL,
    PRIMARY KEY (node_id, depends_on_id));
CREATE TABLE permission (
    id INTEGER PRIMARY KEY, group_dn TEXT NOT NULL, group_key TEXT NOT NULL,
    access TEXT NOT NULL, source_branch_id INTEGER, source_scope_dn TEXT,
    source_scope_key TEXT, expression_node_id INTEGER, granted_by TEXT,
    created_at TEXT);
"""


def build_old_database(path, two_output_branches=False):
    conn = sqlite3.connect(path)
    conn.executescript(OLD_SCHEMA)
    conn.execute("INSERT INTO ldap_server (id, name, uri) VALUES (1, 'mock', 'ldap://mock')")
    conn.execute("""INSERT INTO directory_branch (id, server_id, base_dn, base_dn_key, role, label)
                    VALUES (1, 1, 'ou=groups,dc=example,dc=com', 'ou=groups,dc=example,dc=com',
                            'source', 'Mock groups')""")
    conn.execute("""INSERT INTO directory_branch (id, server_id, base_dn, base_dn_key, role, label)
                    VALUES (2, 1, 'ou=sets,dc=example,dc=com', 'ou=sets,dc=example,dc=com',
                            'output', 'Published sets')""")
    conn.execute("""INSERT INTO directory_branch
                        (id, server_id, base_dn, base_dn_key, role, label, mirror_of_id)
                    VALUES (3, 1, 'ou=dr,dc=example,dc=com', 'ou=dr,dc=example,dc=com',
                            'output', 'DR copy', 2)""")
    if two_output_branches:
        conn.execute("""INSERT INTO directory_branch (id, server_id, base_dn, base_dn_key, role, label)
                        VALUES (4, 1, 'ou=other,dc=example,dc=com', 'ou=other,dc=example,dc=com',
                                'output', 'Other sets')""")

    def node(nid, branch, parent, name, kind, expr=None):
        path = f"/{nid}/" if parent is None else None
        conn.execute("""INSERT INTO expression_node
                            (id, branch_id, parent_id, name, kind, owner_dn, owner_key,
                             expr_json, path)
                        VALUES (?, ?, ?, ?, ?, 'uid=alice', 'uid=alice', ?, ?)""",
                     (nid, branch, parent, name, kind,
                      json.dumps(expr) if expr else None, path or ""))

    g = {"type": "group", "dn": "cn=engineering,ou=groups,dc=example,dc=com", "name": "eng"}
    node(1, 2, None, "area", "folder")
    conn.execute("UPDATE expression_node SET path='/1/' WHERE id=1")
    node(2, 2, 1, "one", "expression", g)
    conn.execute("UPDATE expression_node SET path='/1/2/' WHERE id=2")
    node(3, 2, 1, "two", "expression", {"type": "ref", "node_id": 2, "name": "one"})
    conn.execute("UPDATE expression_node SET path='/1/3/' WHERE id=3")
    conn.execute("INSERT INTO expression_dependency VALUES (3, 2)")

    if two_output_branches:
        # Same root name in a different old branch — legal then, a collision now.
        node(4, 4, None, "area", "folder")
        conn.execute("UPDATE expression_node SET path='/4/' WHERE id=4")

    conn.execute("""INSERT INTO permission (id, group_dn, group_key, access, source_branch_id)
                    VALUES (1, 'cn=managers,ou=groups,dc=example,dc=com',
                            'cn=managers,ou=groups,dc=example,dc=com', 'read', 1)""")
    conn.execute("""INSERT INTO permission (id, group_dn, group_key, access, expression_node_id)
                    VALUES (2, 'cn=on-call,ou=groups,dc=example,dc=com',
                            'cn=on-call,ou=groups,dc=example,dc=com', 'write', 1)""")
    conn.commit()
    conn.close()


class TestMigration(unittest.TestCase):
    def setUp(self):
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "old.db")

    def migrate(self, **kw):
        build_old_database(self.path, **kw)
        summary = db.bootstrap(self.path)
        self.assertIsNotNone(summary, "the old schema was not detected")
        return summary

    def test_nothing_to_do_on_a_fresh_database(self):
        self.assertIsNone(db.bootstrap(self.path))

    def test_migration_is_not_repeated(self):
        self.migrate()
        self.assertIsNone(db.bootstrap(self.path))

    def test_servers_and_source_branches_survive(self):
        summary = self.migrate()
        self.assertEqual(summary["servers"], 1)
        self.assertEqual(summary["source_branches"], 1)
        conn = db.connect(self.path)
        self.assertEqual([s["name"] for s in store.list_servers(conn)], ["mock"])
        self.assertEqual([b["label"] for b in store.list_source_branches(conn)], ["Mock groups"])
        conn.close()

    def test_the_expression_tree_survives_intact(self):
        self.migrate()
        conn = db.connect(self.path)
        self.assertEqual([r["name"] for r in store.roots(conn)], ["area"])
        node = store.get_node(conn, 3)
        self.assertEqual(node["name"], "two")
        self.assertEqual(node["path"], "/1/3/")
        # References are preserved, so the cycle guard still has its graph.
        self.assertEqual(store.dependencies_closure(conn, 3), {2})
        conn.close()

    def test_permissions_survive(self):
        summary = self.migrate()
        self.assertEqual(summary["permissions"], 2)
        conn = db.connect(self.path)
        self.assertEqual(len(store.list_permissions(conn, source_branch_id=1)), 1)
        self.assertEqual(len(store.list_permissions(conn, node_id=1)), 1)
        conn.close()

    def test_output_branches_are_dropped_and_reported(self):
        summary = self.migrate()
        # The primary and its mirror both go: "the tree lives here" has no
        # equivalent, so output locations are set up again on the admin page.
        self.assertEqual(summary["dropped_output_branches"], 2)
        conn = db.connect(self.path)
        self.assertEqual(store.list_output_locations(conn), [])
        self.assertEqual(store.publication_plan(conn), [])
        conn.close()

    def test_colliding_root_names_are_renamed_rather_than_lost(self):
        # Root names were unique per output branch before and are unique across
        # the one tree now, so two trees can collide on the way in.
        summary = self.migrate(two_output_branches=True)
        self.assertEqual(summary["renamed_roots"], [("area", "area (2)")])
        conn = db.connect(self.path)
        self.assertEqual(sorted(r["name"] for r in store.roots(conn)), ["area", "area (2)"])
        conn.close()

    def test_saved_by_column_reaches_an_existing_database(self):
        db.bootstrap(self.path)
        conn = db.connect(self.path)
        conn.execute("ALTER TABLE expression_node DROP COLUMN expr_saved_by_dn")
        conn.commit()
        conn.close()
        summary = db.bootstrap(self.path)
        self.assertIn("expression_node.expr_saved_by_dn", summary["added_columns"])

    def test_columns_added_later_reach_an_existing_database(self):
        # CREATE TABLE IF NOT EXISTS does nothing to a table that already
        # exists, so a new column in schema.sql never arrives without this.
        db.bootstrap(self.path)
        conn = db.connect(self.path)
        conn.execute("DROP TABLE output_location")
        conn.execute("""CREATE TABLE output_location (
            id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
            base_dn TEXT NOT NULL, base_dn_key TEXT NOT NULL, label TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')))""")
        conn.commit()
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(output_location)")}
        self.assertNotIn("bind_dn", cols)
        conn.close()

        summary = db.bootstrap(self.path)
        expected = sorted(f"{table}.{column}" for table, column, _ in db.ADDITIVE_COLUMNS
                          if table == "output_location")
        self.assertEqual(sorted(summary["added_columns"]), expected)
        conn = db.connect(self.path)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(output_location)")}
        self.assertTrue(set(c for t, c, _ in db.ADDITIVE_COLUMNS if t == "output_location") <= cols)
        conn.close()
        # And it is not repeated.
        self.assertIsNone(db.bootstrap(self.path))

    def test_the_migrated_database_is_usable(self):
        self.migrate()
        conn = db.connect(self.path)
        admin = store.Principal.create("uid=root", [ADMIN_GROUP])
        folder = store.create_folder(conn, admin, "new-area")
        loc = store.add_output_location(conn, admin, folder, 1, "ou=out,dc=example,dc=com", "Prod")
        conn.commit()
        self.assertEqual([p["node"]["id"] for p in store.publication_plan(conn)], [folder])
        self.assertEqual(store.get_output_location(conn, loc)["label"], "Prod")
        conn.close()


if __name__ == "__main__":
    unittest.main()

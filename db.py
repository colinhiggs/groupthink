"""
SQLite connection handling and schema setup.

sqlite3 ships with Python, so the persistence layer adds no dependency. The
schema itself lives in schema.sql next to this file.

Two things have to be set on *every* connection, because SQLite scopes them per
connection rather than per database:

  - foreign_keys = ON, without which every REFERENCES clause in the schema is
    decorative and cascading deletes silently do nothing.
  - a busy_timeout, so a concurrent writer waits its turn instead of raising
    "database is locked" immediately.
"""

import os
import sqlite3
from contextlib import contextmanager

import config

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")

BUSY_TIMEOUT_MS = 5000


def connect(database=None):
    """Open a connection with the pragmas and row factory this app expects."""
    if database is None:
        database = config.current().database
    conn = sqlite3.connect(database)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    return conn


def init_db(conn):
    """Create the schema if it is not already there. Safe to call repeatedly."""
    with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
        conn.executescript(fh.read())
    conn.commit()
    return conn


def begin_immediate(conn):
    """
    Start — or join — a transaction that holds SQLite's write lock.

    Several operations here are check-then-write: validate that an edit keeps
    the reference graph acyclic, then write the edit. That is only sound if no
    other session can slip its own write in between.

    SQLite's default deferred transaction takes no lock until the first write,
    so two sessions can each validate against a graph that lacks the other's
    change and then both commit — together closing a cycle that neither could
    have created alone. BEGIN IMMEDIATE takes the write lock up front, so the
    second session waits on busy_timeout and re-validates against the first
    one's committed result.

    Joining an existing transaction is a no-op: the outermost caller's lock
    already covers everything nested inside it.
    """
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


@contextmanager
def session(database=None):
    """
    A connection that commits on success and rolls back on any exception.

    Rolling back on failure matters more than usual here: a single logical
    change — creating a node and setting its materialised path, say — spans
    several statements, and a half-applied one would leave the tree malformed.
    """
    conn = connect(database)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _table_exists(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def migrate(conn):
    """
    Bring a database written against the previous schema up to the current one.

    The previous schema had a single `directory_branch` table doing two jobs:
    naming a source of groups, and containing the published set tree, with
    output branches mirroring each other. Output locations are now a property
    of a folder in that tree, so the two jobs have been separated.

    Servers, source branches, the whole expression tree and every permission
    are carried across. **Output branches are not**: an old output branch meant
    "the tree lives here", which has no equivalent in the new model, so output
    locations have to be set up again on the admin page. The count is returned
    so the caller can say so rather than leaving it to be discovered.

    Returns None when there was nothing to migrate.
    """
    if not _table_exists(conn, "directory_branch"):
        return None

    fetch = lambda sql: [dict(r) for r in conn.execute(sql)]
    servers = fetch("SELECT * FROM ldap_server")
    sources = fetch("SELECT * FROM directory_branch WHERE role = 'source'")
    dropped_outputs = conn.execute(
        "SELECT COUNT(*) AS c FROM directory_branch WHERE role = 'output'").fetchone()["c"]
    nodes = fetch("SELECT * FROM expression_node ORDER BY path")
    perms = fetch("SELECT * FROM permission")
    deps = fetch("SELECT * FROM expression_dependency")

    # Dropping a table takes its indexes and triggers with it, which matters:
    # index names are global in SQLite, so a leftover index of the same name
    # would silently stop the new one being created.
    conn.commit()
    conn.execute("PRAGMA foreign_keys = OFF")
    for table in ("expression_dependency", "permission", "output_location",
                  "expression_node", "directory_branch", "source_branch", "ldap_server"):
        conn.execute(f"DROP TABLE IF EXISTS {table}")
    conn.commit()

    init_db(conn)

    for s in servers:
        conn.execute(
            """INSERT INTO ldap_server (id, name, uri, bind_dn, bind_password_env, start_tls)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (s["id"], s["name"], s["uri"], s.get("bind_dn"),
             s.get("bind_password_env"), s.get("start_tls", 0)))
    for b in sources:
        conn.execute(
            """INSERT INTO source_branch (id, server_id, base_dn, base_dn_key, label)
               VALUES (?, ?, ?, ?, ?)""",
            (b["id"], b["server_id"], b["base_dn"], b["base_dn_key"], b["label"]))

    # Root names were unique per output branch before and are unique across the
    # single tree now, so two trees could collide on the way in.
    renamed, seen_roots = [], set()
    for n in nodes:
        name = n["name"]
        if n["parent_id"] is None:
            original, suffix = name, 2
            while name.lower() in seen_roots:
                name = f"{original} ({suffix})"
                suffix += 1
            if name != original:
                renamed.append((original, name))
            seen_roots.add(name.lower())
        conn.execute(
            """INSERT INTO expression_node
                   (id, parent_id, name, kind, owner_dn, owner_key, expr_json,
                    description, path, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,
                       COALESCE(?, datetime('now')), COALESCE(?, datetime('now')))""",
            # COALESCE rather than relying on the column default: passing NULL
            # explicitly overrides a DEFAULT, so a row that never had timestamps
            # would fail the NOT NULL instead of picking one up.
            (n["id"], n["parent_id"], name, n["kind"], n["owner_dn"], n["owner_key"],
             n.get("expr_json"), n.get("description"), n["path"],
             n.get("created_at"), n.get("updated_at")))

    for p in perms:
        conn.execute(
            """INSERT INTO permission (id, group_dn, group_key, access, source_branch_id,
                                       source_scope_dn, source_scope_key,
                                       expression_node_id, granted_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (p["id"], p["group_dn"], p["group_key"], p["access"], p.get("source_branch_id"),
             p.get("source_scope_dn"), p.get("source_scope_key"),
             p.get("expression_node_id"), p.get("granted_by")))
    for d in deps:
        conn.execute("INSERT INTO expression_dependency (node_id, depends_on_id) VALUES (?, ?)",
                     (d["node_id"], d["depends_on_id"]))

    conn.commit()
    conn.execute("PRAGMA foreign_keys = ON")
    return {"servers": len(servers), "source_branches": len(sources),
            "nodes": len(nodes), "permissions": len(perms),
            "dropped_output_branches": dropped_outputs, "renamed_roots": renamed}


def _ensure_column(conn, table, column, declaration):
    """Add a column to an existing table if it is not already there."""
    existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column in existing:
        return False
    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
    return True


# Columns added to tables that already exist, as (table, column, declaration).
# Keep this in step with schema.sql: a column added there alone reaches new
# databases only.
ADDITIVE_COLUMNS = (
    ("output_location", "bind_dn", "TEXT"),
    ("output_location", "bind_password_env", "TEXT"),
    ("output_location", "publish_interval_seconds", "INTEGER"),
    ("output_location", "paused", "INTEGER NOT NULL DEFAULT 0"),
    ("expression_node", "expr_saved_by_dn", "TEXT"),
)


def apply_additive_migrations(conn):
    """
    Add any of ADDITIVE_COLUMNS that this database is missing.

    schema.sql uses CREATE TABLE IF NOT EXISTS, which does nothing at all to a
    table that is already there — so a new column in the file never reaches an
    existing database. These run after it and add what is missing. Only
    additive changes belong here; anything that drops or reshapes a table needs
    the rebuild in migrate().
    """
    added = []
    for table, column, declaration in ADDITIVE_COLUMNS:
        if _ensure_column(conn, table, column, declaration):
            added.append(f"{table}.{column}")
    if added:
        conn.commit()
    return added


def bootstrap(database=None):
    """Create the database file and schema if needed. Called at app startup."""
    if database is None:
        database = config.current().database
    if database == ":memory:":
        # Each connection to ':memory:' gets its own private, empty database, so
        # the schema created here would vanish when this connection closes and
        # every later request would fail with a baffling "no such table". Tests
        # that want an in-memory database should call connect(':memory:')
        # directly and keep the one connection.
        raise RuntimeError(
            "':memory:' cannot be used as the configured database — each connection "
            "would get its own empty copy. Use a file path."
        )
    conn = connect(database)
    try:
        summary = migrate(conn)
        init_db(conn)
        added = apply_additive_migrations(conn)
        if added and summary is None:
            summary = {"added_columns": added}
        elif added:
            summary["added_columns"] = added
        return summary
    finally:
        conn.close()

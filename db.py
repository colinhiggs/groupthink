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
        init_db(conn)
    finally:
        conn.close()

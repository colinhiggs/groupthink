"""
Data access and the authorisation model for saved set expressions.

Every read and write goes through a Principal — the acting user plus the groups
they belong to — and the functions here decide what that principal may see or
change. The rules, in the order they are applied:

  1. The administrative group named in the configuration may do anything. It is
     checked first and short-circuits everything below.

  2. An owner has read+write on the node they own and on everything beneath it.
     Ownership on a folder therefore carries down the subtree, which is what
     makes "this team's area" expressible with a single row.

  3. Otherwise, access is the strongest grant found on the node itself or on any
     of its ancestors. 'write' implies 'read'. Grants are additive: there are no
     deny rules, so an ancestor grant can never be narrowed further down.

Source branches work the same way but only ever grant 'read', because this
application reads groups out of a source tree and never writes back to one.

Building an expression is itself gated on source permissions: you cannot save an
expression that references a source group you are not allowed to read, or the
expression would be a way to launder membership data you have no rights to.

  SECURITY NOTE — raw filter leaves. An expression may contain a hand-written
  LDAP filter ({"type": "raw"}), which is not tied to any one group DN and so
  cannot be checked against the source grants above. A principal who may write
  any expression can therefore use a raw leaf to select entries outside the
  source subtrees they were granted. Raw leaves are accepted here because the
  existing UI offers them, but a deployment that relies on source permissions
  for confidentiality should restrict who may write them. See
  referenced_source_dns() and validate_expression_sources().
"""

import json
import sqlite3
from dataclasses import dataclass, field

import config
import db
import set_expr

READ = "read"
WRITE = "write"

_RANK = {None: 0, READ: 1, WRITE: 2}

FOLDER = "folder"
EXPRESSION = "expression"



class StoreError(Exception):
    """Base class for everything this module raises."""


class NotFound(StoreError):
    pass


class Conflict(StoreError):
    """A uniqueness or invariant violation, including the schema's triggers."""


class PermissionDenied(StoreError):
    pass


def _norm(value):
    return config.normalize_identifier(value)


def dn_within(dn, ancestor):
    """True if `dn` is `ancestor` or sits underneath it. See config.dn_within."""
    return config.dn_within(dn, ancestor)


# ---------------------------------------------------------------------------
# Principals
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Principal:
    """
    Who is acting, and which groups they belong to.

    Group membership is resolved by the caller — it comes from the directory,
    not from this database — and is passed in whole so that authorisation is a
    pure function of the request rather than something that re-queries LDAP
    part-way through a transaction.
    """
    dn: str
    group_dns: frozenset = field(default_factory=frozenset)

    @classmethod
    def create(cls, dn, group_dns=()):
        return cls(dn=dn, group_dns=frozenset(group_dns))

    @property
    def group_keys(self):
        return frozenset(_norm(g) for g in self.group_dns if g)

    @property
    def identity_keys(self):
        """Everything this principal answers to: their own DN and their groups.

        Ownership is checked against this set because an owner may be recorded
        as either a person or a group."""
        return self.group_keys | {_norm(self.dn)}

    @property
    def is_admin(self):
        return config.current().admin_group_key in self.group_keys


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _row(conn, sql, args=()):
    cur = conn.execute(sql, args)
    return cur.fetchone()


def _rows(conn, sql, args=()):
    return conn.execute(sql, args).fetchall()


def _placeholders(values):
    return ",".join("?" for _ in values)


# SQLite reports a uniqueness failure by naming the columns or the index. Those
# messages are accurate but leak schema detail into API responses, so the ones a
# user can actually trigger are given a sentence instead.
_FRIENDLY_CONFLICTS = (
    ("expression_node.name",
     "A node with that name already exists at the top of the tree"),
    ("idx_node_root_name",
     "A node with that name already exists at the top of the tree"),
    ("output_location.server_id, output_location.base_dn_key",
     "Something is already published to that base DN on that server"),
    ("expression_node.parent_id, expression_node.name",
     "A node with that name already exists in that folder"),
    ("idx_node_sibling_name",
     "A node with that name already exists in that folder"),
    ("source_branch.server_id, source_branch.base_dn",
     "That base DN is already registered on this server"),
    ("ldap_server.name", "A server with that name is already registered"),
    ("idx_perm_node_unique", "That group already has that access on this node"),
    ("idx_perm_source_unique", "That group already has read access to that source scope"),
)


def _guard_integrity(fn):
    """Turn SQLite integrity failures — including RAISE(ABORT) from the schema's
    triggers — into this module's Conflict, so callers handle one exception
    type rather than reaching into sqlite3."""
    try:
        return fn()
    except sqlite3.IntegrityError as e:
        raw = str(e)
        for needle, message in _FRIENDLY_CONFLICTS:
            if needle in raw:
                raise Conflict(message) from e
        raise Conflict(raw) from e


def _path_ids(path):
    """['/1/4/9/'] -> [1, 4, 9]: the node's ancestors, then itself."""
    return [int(part) for part in path.strip("/").split("/") if part]


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------

def _check_password_env(name):
    try:
        config.check_bind_password_env(name)
    except config.ConfigError as e:
        raise Conflict(str(e)) from e


def add_server(conn, principal, name, uri, bind_dn=None, bind_password_env=None, start_tls=False):
    """Register a directory. Administrative: only the admin group may do this."""
    _require_admin(principal, "register an LDAP server")
    _check_password_env(bind_password_env)
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO ldap_server (name, uri, bind_dn, bind_password_env, start_tls)
           VALUES (?, ?, ?, ?, ?)""",
        (name, uri, bind_dn, bind_password_env, 1 if start_tls else 0),
    ))
    return cur.lastrowid


def get_server(conn, server_id):
    row = _row(conn, "SELECT * FROM ldap_server WHERE id = ?", (server_id,))
    if row is None:
        raise NotFound(f"No such server: {server_id}")
    return row


def list_servers(conn):
    return _rows(conn, "SELECT * FROM ldap_server ORDER BY name")


_UNSET = object()


def update_server(conn, principal, server_id, name=_UNSET, uri=_UNSET, bind_dn=_UNSET,
                  bind_password_env=_UNSET, start_tls=_UNSET):
    """Change a registered server. Administrative."""
    _require_admin(principal, "change an LDAP server")
    get_server(conn, server_id)
    if bind_password_env is not _UNSET:
        _check_password_env(bind_password_env)
    fields = {"name": name, "uri": uri, "bind_dn": bind_dn,
              "bind_password_env": bind_password_env, "start_tls": start_tls}
    sets, args = [], []
    for column, value in fields.items():
        if value is _UNSET:
            continue
        sets.append(f"{column} = ?")
        args.append(1 if (column == "start_tls" and value) else
                    0 if column == "start_tls" else value)
    if not sets:
        return
    args.append(server_id)
    _guard_integrity(lambda: conn.execute(
        f"UPDATE ldap_server SET {', '.join(sets)} WHERE id = ?", args))


def delete_server(conn, principal, server_id, force=False):
    """
    Remove a server. Refused while it still has branches unless forced, because
    the cascade would take those branches' saved expressions with it — a lot of
    work to destroy behind a single click.
    """
    _require_admin(principal, "delete an LDAP server")
    get_server(conn, server_id)
    branches = _rows(conn, "SELECT * FROM source_branch WHERE server_id = ?", (server_id,))
    branches += _rows(conn, "SELECT * FROM identity_branch WHERE server_id = ?", (server_id,))
    if branches and not force:
        labels = ", ".join(f"'{b['label']}'" for b in branches)
        raise Conflict(
            f"That server still holds {len(branches)} branch"
            f"{'' if len(branches) == 1 else 'es'} ({labels}). Remove them first, "
            "or confirm that you want them and everything saved in them deleted."
        )
    _guard_integrity(lambda: conn.execute("DELETE FROM ldap_server WHERE id = ?", (server_id,)))


# ---------------------------------------------------------------------------
# Branches
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Directory namespaces
# ---------------------------------------------------------------------------
#
# Permissions name groups by DN alone, with no server attached. That is only
# unambiguous if each DN the authorisation model reads can belong to one
# directory: otherwise a group in one directory would satisfy a grant meant for
# a same-named group in another, and any directory a user signs in from could
# assert membership of any group at all, the admin group included.
#
# So every source and identity branch claims its subtree for its own server,
# claims may not overlap across servers, and a server's word on group
# membership counts only inside its own claims (see identity.groups_for).
# Output locations are not claims: they are where results are written, and
# mirroring a published set into a second directory with the same layout is a
# legitimate thing to do.

def namespace_claims(conn):
    """(server_id, base_dn) for every source and identity branch."""
    return _rows(conn, """SELECT server_id, base_dn FROM source_branch
                          UNION ALL
                          SELECT server_id, base_dn FROM identity_branch""")


def namespace_servers(conn, dn):
    """The ids of the servers whose registered branches contain `dn`."""
    return {r["server_id"] for r in namespace_claims(conn) if dn_within(dn, r["base_dn"])}


def _require_namespace_free(conn, server_id, base_dn):
    """Refuse a branch that is not a DN, or that overlaps another server's claim."""
    if not config.parse_dn(base_dn):
        raise Conflict(f"{base_dn!r} is not a valid DN")
    for claim in namespace_claims(conn):
        if claim["server_id"] == server_id:
            continue
        if dn_within(base_dn, claim["base_dn"]) or dn_within(claim["base_dn"], base_dn):
            other = get_server(conn, claim["server_id"])
            raise Conflict(
                f"{base_dn} overlaps {claim['base_dn']}, which is already registered on "
                f"server '{other['name']}'. Permissions name groups by DN alone, so the "
                "same DN on two directories would make a grant on one apply to the other."
            )


def add_source_branch(conn, principal, server_id, base_dn, label):
    """Register a base DN to read groups from."""
    _require_admin(principal, "register a source branch")
    get_server(conn, server_id)
    _require_namespace_free(conn, server_id, base_dn)
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO source_branch (server_id, base_dn, base_dn_key, label)
           VALUES (?, ?, ?, ?)""",
        (server_id, base_dn, _norm(base_dn), label),
    ))
    return cur.lastrowid


def get_source_branch(conn, branch_id):
    row = _row(conn, "SELECT * FROM source_branch WHERE id = ?", (branch_id,))
    if row is None:
        raise NotFound(f"No such source branch: {branch_id}")
    return row


def list_source_branches(conn):
    return _rows(conn, "SELECT * FROM source_branch ORDER BY label")


def update_source_branch(conn, principal, branch_id, label):
    """Rename a source branch. Its server and base DN are what it *is*, so
    changing those means registering a different branch."""
    _require_admin(principal, "change a source branch")
    get_source_branch(conn, branch_id)
    _guard_integrity(lambda: conn.execute(
        "UPDATE source_branch SET label = ? WHERE id = ?", (label, branch_id)))


def delete_source_branch(conn, principal, branch_id):
    """Remove a source branch, and with it the read grants scoped to it."""
    _require_admin(principal, "delete a source branch")
    get_source_branch(conn, branch_id)
    _guard_integrity(lambda: conn.execute("DELETE FROM source_branch WHERE id = ?", (branch_id,)))


# ---------------------------------------------------------------------------
# Identity branches
# ---------------------------------------------------------------------------
#
# Where users are looked up when somebody signs in. Kept apart from source
# branches because the trust is different in kind: a source branch supplies
# groups to build expressions from, while an identity branch decides who a
# signed-in person *is*, and therefore what the whole permission model is
# evaluated against.

DEFAULT_USER_FILTER = "(objectClass=inetOrgPerson)"


def add_identity_branch(conn, principal, server_id, base_dn, label,
                        user_filter=None, enabled=True):
    """Register a base DN to look users up in. Administrative."""
    _require_admin(principal, "register an identity branch")
    get_server(conn, server_id)
    _require_namespace_free(conn, server_id, base_dn)
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO identity_branch
               (server_id, base_dn, base_dn_key, label, user_filter, enabled)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (server_id, base_dn, _norm(base_dn), label,
         (user_filter or DEFAULT_USER_FILTER).strip(), 1 if enabled else 0),
    ))
    return cur.lastrowid


def get_identity_branch(conn, branch_id):
    row = _row(conn, "SELECT * FROM identity_branch WHERE id = ?", (branch_id,))
    if row is None:
        raise NotFound(f"No such identity branch: {branch_id}")
    return row


def list_identity_branches(conn, enabled_only=False):
    """
    Every identity branch, in a stable order.

    Ordered by id rather than by label: sign-in searches all of them and
    refuses an ambiguous match, so the order is for people reading the page,
    not something the outcome depends on.
    """
    clause = " WHERE enabled = 1" if enabled_only else ""
    return _rows(conn, f"SELECT * FROM identity_branch{clause} ORDER BY id")


def update_identity_branch(conn, principal, branch_id, label=_UNSET,
                           user_filter=_UNSET, enabled=_UNSET):
    """
    Change an identity branch. Its server and base DN are what it *is*, so
    moving those means registering a different branch.
    """
    _require_admin(principal, "change an identity branch")
    get_identity_branch(conn, branch_id)
    sets, args = [], []
    if label is not _UNSET:
        sets.append("label = ?")
        args.append(label)
    if user_filter is not _UNSET:
        filter_string = (user_filter or DEFAULT_USER_FILTER).strip()
        if not (filter_string.startswith("(") and filter_string.endswith(")")):
            raise Conflict("A user filter must be a parenthesised LDAP filter, "
                           "such as (objectClass=inetOrgPerson)")
        sets.append("user_filter = ?")
        args.append(filter_string)
    if enabled is not _UNSET:
        sets.append("enabled = ?")
        args.append(1 if enabled else 0)
    if not sets:
        return
    args.append(branch_id)
    _guard_integrity(lambda: conn.execute(
        f"UPDATE identity_branch SET {', '.join(sets)} WHERE id = ?", args))


def delete_identity_branch(conn, principal, branch_id):
    """
    Stop looking users up here.

    Deliberately allowed even when it is the last one: a deployment with none
    falls back to the single directory named in the environment, which is the
    arrangement a small installation starts with.
    """
    _require_admin(principal, "delete an identity branch")
    get_identity_branch(conn, branch_id)
    _guard_integrity(lambda: conn.execute(
        "DELETE FROM identity_branch WHERE id = ?", (branch_id,)))


# ---------------------------------------------------------------------------
# Output locations
# ---------------------------------------------------------------------------
#
# Where a folder of the published set tree is written out as real groups with
# fully evaluated memberships. A folder may name several, and each is an
# independent destination — two locations on one folder is how the same groups
# reach two directories.

def add_output_location(conn, principal, node_id, server_id, base_dn, label,
                        bind_dn=None, bind_password_env=None):
    """
    Send a folder's contents to a place in a directory. Administrative.

    bind_dn names the identity that writes here, when it should differ from the
    server's own — the expected arrangement being an account the directory
    admin has given write access to one delegated branch and nothing else.
    """
    _require_admin(principal, "add an output location")
    _check_password_env(bind_password_env)
    node = get_node(conn, node_id)
    if node["kind"] != FOLDER:
        raise Conflict("only a folder can be published to a location — an "
                       "expression is written inside whichever folder covers it")
    get_server(conn, server_id)
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO output_location
               (node_id, server_id, base_dn, base_dn_key, label, bind_dn, bind_password_env)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (node_id, server_id, base_dn, _norm(base_dn), label,
         bind_dn or None, bind_password_env or None)))
    return cur.lastrowid


def output_connection(conn, location_id):
    """
    How to connect in order to write to a location.

    The location's own credentials replace the server's in full rather than
    field by field: a half-inherited identity — this location's DN with the
    server's password — is not something anyone means, and would fail in a way
    that looks like a directory problem rather than a configuration one.
    """
    location = get_output_location(conn, location_id)
    server = get_server(conn, location["server_id"])
    if location["bind_dn"]:
        bind_dn = location["bind_dn"]
        password_env = location["bind_password_env"]
        identity = "location"
    else:
        bind_dn = server["bind_dn"]
        password_env = server["bind_password_env"]
        identity = "server"
    return {
        "uri": server["uri"],
        "start_tls": server["start_tls"],
        "bind_dn": bind_dn,
        "bind_password_env": password_env,
        "identity": identity,
        "base_dn": location["base_dn"],
    }


def locations_within(conn, location_id):
    """
    Other output locations nested inside this one, on the same server.

    Nesting is deliberate: it is how a delegated branch is sub-delegated. A
    reconciliation pass over this location must skip these subtrees entirely —
    they are written by their own passes, and treating their entries as
    unrecognised would delete another location's work.
    """
    location = get_output_location(conn, location_id)
    return [row for row in _rows(
        conn, "SELECT * FROM output_location WHERE server_id = ? AND id <> ? ORDER BY base_dn",
        (location["server_id"], location_id))
        if dn_within(row["base_dn"], location["base_dn"])]


def get_output_location(conn, location_id):
    row = _row(conn, "SELECT * FROM output_location WHERE id = ?", (location_id,))
    if row is None:
        raise NotFound(f"No such output location: {location_id}")
    return row


def list_output_locations(conn, node_id=None):
    if node_id is None:
        return _rows(conn, "SELECT * FROM output_location ORDER BY label")
    return _rows(conn, "SELECT * FROM output_location WHERE node_id = ? ORDER BY label",
                 (node_id,))


def update_output_location(conn, principal, location_id, label=_UNSET,
                           bind_dn=_UNSET, bind_password_env=_UNSET):
    """Change a location's label or the identity that writes to it."""
    _require_admin(principal, "change an output location")
    get_output_location(conn, location_id)
    if bind_password_env is not _UNSET:
        _check_password_env(bind_password_env)
    sets, args = [], []
    for column, value in (("label", label), ("bind_dn", bind_dn),
                          ("bind_password_env", bind_password_env)):
        if value is _UNSET:
            continue
        sets.append(f"{column} = ?")
        args.append(value or None if column != "label" else value)
    if not sets:
        return
    args.append(location_id)
    _guard_integrity(lambda: conn.execute(
        f"UPDATE output_location SET {', '.join(sets)} WHERE id = ?", args))


def delete_output_location(conn, principal, location_id):
    _require_admin(principal, "remove an output location")
    get_output_location(conn, location_id)
    conn.execute("DELETE FROM output_location WHERE id = ?", (location_id,))


def output_locations_for(conn, node_id):
    """
    Where a node's evaluated group is written: the locations of the nearest
    folder at or above it that has any.

    Deepest wins. A folder inside a folder that both have locations does not
    publish to its parent's as well — the closer one takes over its subtree
    entirely, so every group lands in exactly one place per chain.
    """
    node = get_node(conn, node_id)
    for ancestor in reversed(_path_ids(node["path"]) or [node_id]):
        found = list_output_locations(conn, ancestor)
        if found:
            return {"node_id": ancestor, "locations": found}
    return {"node_id": None, "locations": []}


def publication_plan(conn):
    """
    What gets written where: one entry per folder that has output locations,
    listing the nodes it covers.

    A folder covers its whole subtree except the parts a deeper folder with its
    own locations has taken over. Publishing code should walk exactly this, so
    that adding a location needs no change anywhere else.
    """
    anchored = {r["node_id"] for r in _rows(conn, "SELECT DISTINCT node_id FROM output_location")}
    if not anchored:
        return []

    nodes = {r["id"]: r for r in _rows(conn, "SELECT * FROM expression_node ORDER BY path")}
    plan = []
    for anchor_id in sorted(anchored, key=lambda i: nodes[i]["path"] if i in nodes else ""):
        anchor = nodes.get(anchor_id)
        if anchor is None:
            continue
        covered = []
        for node in nodes.values():
            if not node["path"].startswith(anchor["path"]) or node["id"] == anchor_id:
                continue
            chain = _path_ids(node["path"])
            # The nearest anchored ancestor decides; anything closer than this
            # anchor claims the node instead.
            nearest = next((a for a in reversed(chain[:-1]) if a in anchored), None)
            if nearest == anchor_id:
                covered.append(node)
        plan.append({
            "node": anchor,
            "locations": list_output_locations(conn, anchor_id),
            "covered": covered,
            "expressions": [n for n in covered if n["kind"] == EXPRESSION],
        })
    return plan


def source_branch_for_dn(conn, dn):
    """
    The source branch whose base DN contains `dn`, or None.

    If nested source branches both contain the DN the most specific one wins,
    so a narrow branch registered inside a broad one behaves the way the
    permissions on it read.
    """
    best = None
    for branch in list_source_branches(conn):
        if dn_within(dn, branch["base_dn"]):
            if best is None or len(branch["base_dn_key"]) > len(best["base_dn_key"]):
                best = branch
    return best


# ---------------------------------------------------------------------------
# Publishing leases
# ---------------------------------------------------------------------------
#
# A worker takes the output location it is about to write, so that two workers
# never write one LDAP subtree at once. The lease is per location rather than
# global: a slow or unreachable target should not stop everything else.
#
# These functions take no principal. They are not user actions — the worker is
# a system process, and the database connection is the trust boundary. The
# administrative view of them, and breaking a stuck one, do go through a
# principal.

RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
EXPIRED = "expired"

DEFAULT_LEASE_SECONDS = 300


def default_worker_id():
    """Something identifying this process, so the history reads sensibly."""
    import os
    import socket
    return f"{socket.gethostname()}:{os.getpid()}"


def _reap_expired(conn, location_id=None):
    """
    Mark runs whose lease has run out.

    Called before acquiring, so a worker that died does not leave its location
    unusable until somebody notices.
    """
    clause = "AND location_id = ?" if location_id is not None else ""
    args = (location_id,) if location_id is not None else ()
    cur = conn.execute(
        f"""UPDATE publish_run
               SET state = ?, finished_at = datetime('now'),
                   error = COALESCE(error, 'Lease expired; the worker stopped reporting.')
             WHERE state = ? AND lease_expires_at <= datetime('now') {clause}""",
        (EXPIRED, RUNNING, *args))
    return cur.rowcount


def acquire_lease(conn, location_id, worker_id=None, seconds=DEFAULT_LEASE_SECONDS):
    """
    Take an output location for writing, or return None if someone else holds it.

    Reaping and acquiring happen in one write transaction, so two workers
    racing cannot both conclude the location is free.
    """
    db.begin_immediate(conn)
    get_output_location(conn, location_id)
    _reap_expired(conn, location_id)

    if _row(conn, "SELECT 1 FROM publish_run WHERE location_id = ? AND state = ?",
            (location_id, RUNNING)) is not None:
        return None

    worker_id = worker_id or default_worker_id()
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO publish_run (location_id, worker_id, state, lease_expires_at)
           VALUES (?, ?, ?, datetime('now', ? || ' seconds'))""",
        (location_id, worker_id, RUNNING, f"+{int(seconds)}")))
    return _row(conn, "SELECT * FROM publish_run WHERE id = ?", (cur.lastrowid,))


def renew_lease(conn, run_id, worker_id, seconds=DEFAULT_LEASE_SECONDS):
    """
    Extend a lease. False means it is no longer yours — it expired and someone
    else took the location — and the caller must stop rather than carry on
    writing over whoever took over.
    """
    db.begin_immediate(conn)
    cur = conn.execute(
        """UPDATE publish_run
              SET heartbeat_at = datetime('now'),
                  lease_expires_at = datetime('now', ? || ' seconds')
            WHERE id = ? AND worker_id = ? AND state = ?""",
        (f"+{int(seconds)}", run_id, worker_id, RUNNING))
    return cur.rowcount == 1


def complete_run(conn, run_id, worker_id, created=0, updated=0, deleted=0, error=None):
    """
    Finish a run and release the location.

    False if the lease had already been lost, in which case the counts are not
    recorded: they would describe writes another worker has since redone.
    """
    db.begin_immediate(conn)
    cur = conn.execute(
        """UPDATE publish_run
              SET state = ?, finished_at = datetime('now'),
                  created = ?, updated = ?, deleted = ?, error = ?
            WHERE id = ? AND worker_id = ? AND state = ?""",
        (FAILED if error else SUCCEEDED, created, updated, deleted, error,
         run_id, worker_id, RUNNING))
    return cur.rowcount == 1


def break_lease(conn, principal, location_id):
    """
    Release a location by hand. Administrative, and a last resort: a lease
    expires on its own, so needing this means a worker is wedged rather than
    dead — and breaking it while that worker is still alive allows two writers.
    """
    _require_admin(principal, "break a publishing lease")
    db.begin_immediate(conn)
    get_output_location(conn, location_id)
    cur = conn.execute(
        """UPDATE publish_run
              SET state = ?, finished_at = datetime('now'),
                  error = COALESCE(error, 'Lease broken by an administrator.')
            WHERE location_id = ? AND state = ?""",
        (EXPIRED, location_id, RUNNING))
    return cur.rowcount


def active_run(conn, location_id):
    """The live run for a location, if one holds it. Expired ones are reaped."""
    _reap_expired(conn, location_id)
    return _row(conn, "SELECT * FROM publish_run WHERE location_id = ? AND state = ?",
                (location_id, RUNNING))


def last_run(conn, location_id):
    return _row(conn,
                "SELECT * FROM publish_run WHERE location_id = ? ORDER BY id DESC LIMIT 1",
                (location_id,))


# ---------------------------------------------------------------------------
# When a location is next due
# ---------------------------------------------------------------------------
#
# There is no scheduler here, deliberately. Something outside — cron, a systemd
# timer, Task Scheduler — fires often and dumbly; all this has to answer is
# "which locations are due now?", which is a comparison against the finishing
# time already recorded in publish_run. That leaves no tick loop to write, no
# catch-up rules, and nothing to get wrong about daylight saving.

BACKOFF_CEILING_SECONDS = 6 * 3600


def _parse_time(value):
    from datetime import datetime
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def utcnow():
    """The clock the database writes with, so comparisons are like for like."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def consecutive_failures(conn, location_id):
    """How many runs have failed in a row since the last success."""
    count = 0
    for row in _rows(conn,
                     "SELECT state FROM publish_run WHERE location_id = ? ORDER BY id DESC",
                     (location_id,)):
        if row["state"] == SUCCEEDED:
            break
        if row["state"] == RUNNING:
            continue
        count += 1
    return count


def effective_interval(interval_seconds, failures):
    """
    The wait before the next attempt, stretched after repeated failures.

    Without this a location whose target is unreachable retries every tick for
    as long as that lasts, filling the history with the same error and hammering
    a directory that is already unwell. Capped, so it always recovers on its own
    once the target comes back.
    """
    if not failures:
        return interval_seconds
    return min(interval_seconds * (2 ** failures), BACKOFF_CEILING_SECONDS)


def schedule_state(conn, location_id, now=None):
    """
    Whether a location is due, and why or why not. Used by the worker to pick
    what to run and by the admin page to say when the next run is expected.
    """
    from datetime import timedelta

    now = now or utcnow()
    location = get_output_location(conn, location_id)
    interval = location["publish_interval_seconds"]
    state = {"location_id": location_id, "interval_seconds": interval,
             "paused": bool(location["paused"]), "due": False,
             "next_due_at": None, "failures": 0, "reason": None}

    if location["paused"]:
        state["reason"] = "paused"
        return state
    if not interval:
        state["reason"] = "not scheduled"
        return state
    if active_run(conn, location_id) is not None:
        state["reason"] = "a run is already in progress"
        return state

    last = _row(conn,
                """SELECT * FROM publish_run
                    WHERE location_id = ? AND finished_at IS NOT NULL
                    ORDER BY id DESC LIMIT 1""", (location_id,))
    if last is None:
        state.update(due=True, reason="never published")
        return state

    state["failures"] = failures = consecutive_failures(conn, location_id)
    wait = effective_interval(interval, failures)
    finished = _parse_time(last["finished_at"])
    if finished is None:
        state.update(due=True, reason="last run has no finishing time")
        return state

    due_at = finished + timedelta(seconds=wait)
    state["next_due_at"] = due_at.strftime("%Y-%m-%d %H:%M:%S")
    if now >= due_at:
        state.update(due=True, reason="due")
    else:
        state["reason"] = ("waiting after %d failed run%s" % (failures, "" if failures == 1 else "s")
                           if failures else "waiting")
    return state


def due_locations(conn, now=None):
    """Every location a scheduled run should write right now."""
    now = now or utcnow()
    due = []
    for location in list_output_locations(conn):
        if schedule_state(conn, location["id"], now)["due"]:
            due.append(location)
    return due


def set_publish_schedule(conn, principal, location_id, interval_seconds=_UNSET, paused=_UNSET):
    """Change how often a location is published, or stop scheduling it."""
    _require_admin(principal, "change a publishing schedule")
    get_output_location(conn, location_id)
    sets, args = [], []
    if interval_seconds is not _UNSET:
        if interval_seconds is not None and int(interval_seconds) < 60:
            raise Conflict("A publishing interval below a minute would spend "
                           "more time reading the directory than anything else")
        sets.append("publish_interval_seconds = ?")
        args.append(int(interval_seconds) if interval_seconds else None)
    if paused is not _UNSET:
        sets.append("paused = ?")
        args.append(1 if paused else 0)
    if not sets:
        return
    args.append(location_id)
    _guard_integrity(lambda: conn.execute(
        f"UPDATE output_location SET {', '.join(sets)} WHERE id = ?", args))


# ---------------------------------------------------------------------------
# What publishing has written (see published_entry in schema.sql)
# ---------------------------------------------------------------------------

def managed_entries(conn, location_id):
    """Folded DNs of the entries a location's runs have written or taken over."""
    return {r["dn_key"] for r in _rows(
        conn, "SELECT dn_key FROM published_entry WHERE location_id = ?", (location_id,))}


def mark_managed(conn, location_id, dns):
    conn.executemany(
        "INSERT OR IGNORE INTO published_entry (location_id, dn_key) VALUES (?, ?)",
        [(location_id, _norm(dn)) for dn in dns])


def unmark_managed(conn, location_id, dns):
    conn.executemany(
        "DELETE FROM published_entry WHERE location_id = ? AND dn_key = ?",
        [(location_id, _norm(dn)) for dn in dns])


def has_published_before(conn, location_id):
    """Whether a run has ever succeeded here."""
    return _row(conn, "SELECT 1 FROM publish_run WHERE location_id = ? AND state = ?",
                (location_id, SUCCEEDED)) is not None


def run_history(conn, location_id, limit=20):
    return _rows(conn,
                 "SELECT * FROM publish_run WHERE location_id = ? ORDER BY id DESC LIMIT ?",
                 (location_id, limit))


# ---------------------------------------------------------------------------
# Expression trees
# ---------------------------------------------------------------------------

def _node_or_none(conn, node_id):
    return _row(conn, "SELECT * FROM expression_node WHERE id = ?", (node_id,))


def get_node(conn, node_id):
    row = _node_or_none(conn, node_id)
    if row is None:
        raise NotFound(f"No such node: {node_id}")
    return row


def _validate_expression_json(expr):
    """Reject a malformed tree at save time rather than at publish time."""
    if expr is None:
        raise Conflict("an expression node needs an expression")
    try:
        set_expr.validate_structure(expr)
    except (set_expr.ExprError, KeyError, TypeError) as e:
        raise Conflict(f"Not a valid set expression: {e}") from e


def expression_voucher(node):
    """
    Whose read access an expression's sources rest on: whoever last saved its
    formula, or its owner for a row saved before that was recorded.
    """
    return node["expr_saved_by_dn"] or node["owner_dn"]


def require_sources_still_readable(conn, node, voucher):
    """
    Refuse to evaluate a saved expression whose voucher can no longer read a
    source group it reads directly.

    Saving checks the saver's read access once. Without checking again, a
    formula saved while someone could read a group would go on publishing that
    group's membership long after their access was withdrawn, or after they
    left. `voucher` is the Principal for expression_voucher(node).
    """
    expr = json.loads(node["expr_json"]) if node["expr_json"] else None
    if expr is None:
        return
    try:
        validate_expression_sources(conn, voucher, expr)
    except PermissionDenied as e:
        raise PermissionDenied(
            f"'{node['name']}' (#{node['id']}) was saved by {voucher.dn}, who can no longer "
            f"read everything it reads, so it is not evaluated: {e}. Someone who can "
            "read its sources needs to save it again."
        ) from e


def validate_expression_sources(conn, principal, expr):
    """
    Refuse to save an expression that reads a source group the principal has no
    read grant for. Without this, write access anywhere in the expression tree
    would be enough to extract membership from any source branch.
    """
    if principal.is_admin:
        return
    for dn in set_expr.referenced_group_dns(expr):
        if not can_read_source_dn(conn, principal, dn):
            raise PermissionDenied(f"You do not have read access to the source group {dn}")


# ---------------------------------------------------------------------------
# The reference graph
# ---------------------------------------------------------------------------

def dependencies_closure(conn, node_id):
    """Everything `node_id` reads, directly or through further references."""
    rows = _rows(conn, """
        WITH RECURSIVE reach(id) AS (
            SELECT depends_on_id FROM expression_dependency WHERE node_id = ?
            UNION
            SELECT d.depends_on_id FROM expression_dependency d
              JOIN reach ON d.node_id = reach.id
        ) SELECT id FROM reach""", (node_id,))
    return {r["id"] for r in rows}


def dependents_closure(conn, node_id):
    """
    Every expression that reads `node_id`, directly or through further
    references — i.e. everything that would be affected by editing it.
    """
    rows = _rows(conn, """
        WITH RECURSIVE reach(id) AS (
            SELECT node_id FROM expression_dependency WHERE depends_on_id = ?
            UNION
            SELECT d.node_id FROM expression_dependency d
              JOIN reach ON d.depends_on_id = reach.id
        ) SELECT id FROM reach""", (node_id,))
    return {r["id"] for r in rows}


def direct_dependents(conn, node_id):
    return _rows(conn, """
        SELECT n.* FROM expression_node n
          JOIN expression_dependency d ON d.node_id = n.id
         WHERE d.depends_on_id = ? ORDER BY n.name""", (node_id,))


def forbidden_reference_targets(conn, node_id):
    """
    Which expressions `node_id` must not reference: itself, and anything that
    already reads it however indirectly.

    This is the whole cycle rule in one set. Referencing X from N adds the edge
    N -> X, which closes a loop exactly when X can already reach N — that is,
    when X is one of N's dependants. The API hands this same set to the browser
    so the picker cannot offer a choice the save would then reject.
    """
    return {node_id} | dependents_closure(conn, node_id)


def _reference_path(conn, start_id, target_id):
    """
    A concrete path start -> ... -> target through the reference graph, for
    error messages. Breadth-first, so it reports the shortest explanation.
    """
    if start_id == target_id:
        return [start_id]
    seen = {start_id}
    queue = [(start_id, [start_id])]
    while queue:
        current, path = queue.pop(0)
        for row in _rows(conn,
                         "SELECT depends_on_id FROM expression_dependency WHERE node_id = ?",
                         (current,)):
            nxt = row["depends_on_id"]
            if nxt == target_id:
                return path + [nxt]
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, path + [nxt]))
    return None


def _describe_path(conn, ids):
    names = []
    for nid in ids:
        row = _node_or_none(conn, nid)
        names.append(row["name"] if row else f"#{nid}")
    return " → ".join(names)


def check_no_cycles(conn, node_id, expr):
    """
    Refuse an expression that would make the reference graph circular.

    `node_id` is None when creating: a brand-new expression has nothing
    pointing at it yet, so it cannot close a loop.
    """
    refs = set(set_expr.referenced_node_ids(expr))
    if not refs or node_id is None:
        return
    clashing = refs & forbidden_reference_targets(conn, node_id)
    if not clashing:
        return

    offender = sorted(clashing)[0]
    this = _node_or_none(conn, node_id)
    this_name = this["name"] if this else f"#{node_id}"
    if offender == node_id:
        raise Conflict(f"'{this_name}' cannot reference itself")

    back = _reference_path(conn, offender, node_id)
    trail = _describe_path(conn, back) if back else _describe_path(conn, [offender, node_id])
    raise Conflict(
        f"That would be circular: '{this_name}' would reference "
        f"'{_describe_path(conn, [offender])}', which already leads back to it "
        f"({trail})."
    )


def validate_expression_references(conn, principal, expr, node_id=None):
    """
    Check every referenced expression exists, is an expression rather than a
    folder, may be read by this principal, and does not close a cycle.
    """
    for ref_id in sorted(set(set_expr.referenced_node_ids(expr))):
        ref = _node_or_none(conn, ref_id)
        if ref is None:
            raise Conflict(f"This expression references saved expression #{ref_id}, which no longer exists")
        if ref["kind"] != EXPRESSION:
            raise Conflict(f"'{ref['name']}' is a folder, so it has no membership to reference")
        require_expression_access(conn, principal, ref_id, READ)
    check_no_cycles(conn, node_id, expr)


def _sync_dependencies(conn, node_id, expr):
    """Rewrite this node's outgoing edges to match its stored expression."""
    conn.execute("DELETE FROM expression_dependency WHERE node_id = ?", (node_id,))
    for ref_id in sorted(set(set_expr.referenced_node_ids(expr))):
        _guard_integrity(lambda r=ref_id: conn.execute(
            "INSERT INTO expression_dependency (node_id, depends_on_id) VALUES (?, ?)",
            (node_id, r),
        ))
    _assert_acyclic(conn, node_id)


def _assert_acyclic(conn, node_id):
    """
    Last line of defence: after the edges are written, confirm the node cannot
    reach itself.

    The checks before the write should already have caught this. This one reads
    the graph as it now stands, so it also catches a caller that forgot to
    validate — and, because it runs inside the transaction, raising here rolls
    the whole edit back rather than leaving a cycle behind.
    """
    if node_id in dependencies_closure(conn, node_id):
        raise Conflict(
            "That edit would make the reference graph circular. Nothing has been saved."
        )


def accessible_expression_index(conn, principal):
    """
    Every node the principal can see, with its access and its path, resolved in
    two queries rather than two per node.

    expression_access() is the readable way to ask about one node, but a picker
    over thousands of saved expressions would issue thousands of pairs of
    queries. This pulls the nodes and the principal's grants once each and does
    the same walk in Python, so listing stays flat in the number of round trips.

    Returns {node_id: {"row", "access", "path_names"}} for nodes
    with any access at all.
    """
    rows = _rows(conn, "SELECT * FROM expression_node ORDER BY path")
    by_id = {r["id"]: r for r in rows}
    name_of = {r["id"]: r["name"] for r in rows}

    admin = principal.is_admin
    identity = principal.identity_keys
    group_keys = principal.group_keys

    grants = {}
    if group_keys and not admin:
        for r in _rows(conn,
                       f"""SELECT expression_node_id AS nid, access FROM permission
                            WHERE expression_node_id IS NOT NULL
                              AND group_key IN ({_placeholders(group_keys)})""",
                       list(group_keys)):
            if _RANK[r["access"]] > _RANK[grants.get(r["nid"])]:
                grants[r["nid"]] = r["access"]

    out = {}
    for node_id, row in by_id.items():
        chain = _path_ids(row["path"]) or [node_id]
        if admin:
            access = WRITE
        else:
            access = None
            for ancestor in chain:
                anc = by_id.get(ancestor)
                if anc is not None and anc["owner_key"] in identity:
                    access = WRITE
                    break
                granted = grants.get(ancestor)
                if granted and _RANK[granted] > _RANK[access]:
                    access = granted
        if access is None:
            continue
        out[node_id] = {
            "row": row,
            "access": access,
            "path_names": [name_of[i] for i in chain if i in name_of],
        }
    return out


def referenceable_nodes(conn, principal, for_node_id=None):
    """
    The saved expressions this principal may reference from `for_node_id`:
    readable, an expression rather than a folder, and not cycle-forming.
    """
    forbidden = forbidden_reference_targets(conn, for_node_id) if for_node_id is not None else set()
    index = accessible_expression_index(conn, principal)
    rows = [e["row"] for e in index.values()
            if e["row"]["kind"] == EXPRESSION
            and e["row"]["id"] not in forbidden
            ]
    return sorted(rows, key=lambda r: r["name"].lower())


def resolver_for(conn, principal):
    """
    A resolve_ref callback for set_expr, gated on read access.

    Membership flows through a reference, so resolving one has to be an
    authorised read in its own right — otherwise referencing an expression
    would be a way to read it without permission.
    """
    def resolve(node_id):
        node = _node_or_none(conn, node_id)
        if node is None:
            raise set_expr.ExprError(f"Referenced expression #{node_id} no longer exists")
        if node["kind"] != EXPRESSION:
            raise set_expr.ExprError(f"'{node['name']}' is a folder and has no membership")
        require_expression_access(conn, principal, node_id, READ)
        return json.loads(node["expr_json"])
    return resolve


def _parent_path(conn, parent_id):
    if parent_id is None:
        return "/"
    parent = get_node(conn, parent_id)
    if parent["kind"] != FOLDER:
        raise Conflict("only a folder can contain other nodes")
    return parent["path"]


def _create_node(conn, principal, parent_id, name, kind, owner_dn, expr, description):
    db.begin_immediate(conn)

    # Creating inside a folder needs write on that folder; creating at the top
    # of the tree shapes the tree itself, so it needs the admin group.
    if parent_id is None:
        _require_admin(principal, "create a node at the top of the published set tree")
    else:
        require_expression_access(conn, principal, parent_id, WRITE)

    if kind == EXPRESSION:
        _validate_expression_json(expr)
        validate_expression_sources(conn, principal, expr)
        # node_id is None: nothing references a node that does not exist yet,
        # so the only check needed here is that the targets are legitimate.
        validate_expression_references(conn, principal, expr, node_id=None)
    elif kind == FOLDER:
        if expr is not None:
            raise Conflict("a folder cannot have an expression")
    else:
        raise Conflict(f"kind must be '{FOLDER}' or '{EXPRESSION}', not {kind!r}")

    owner = owner_dn or principal.dn
    expr_json = json.dumps(expr) if expr is not None else None

    _parent_path(conn, parent_id)  # validates placement before insert

    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO expression_node
               (parent_id, name, kind, owner_dn, owner_key, expr_json, expr_saved_by_dn,
                description)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (parent_id, name, kind, owner, _norm(owner), expr_json,
         principal.dn if expr is not None else None, description),
    ))
    node_id = cur.lastrowid

    # The path can only be written once the row has an id.
    path = f"{_parent_path(conn, parent_id)}{node_id}/"
    conn.execute("UPDATE expression_node SET path = ? WHERE id = ?", (path, node_id))
    if kind == EXPRESSION:
        _sync_dependencies(conn, node_id, expr)
    return node_id


def create_folder(conn, principal, name, parent_id=None, owner_dn=None, description=None):
    """A folder publishes as an OU and gives the tree its shape."""
    return _create_node(conn, principal, parent_id, name, FOLDER, owner_dn, None, description)


def create_expression(conn, principal, name, expr, parent_id=None,
                      owner_dn=None, description=None):
    """An expression publishes as a group whose members are the evaluated set."""
    return _create_node(conn, principal, parent_id, name, EXPRESSION, owner_dn, expr, description)


def update_expression(conn, principal, node_id, expr=None, name=None, description=None):
    """Change a saved expression. Needs write on the node."""
    db.begin_immediate(conn)
    node = get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)

    sets, args = [], []
    if expr is not None:
        if node["kind"] != EXPRESSION:
            raise Conflict("a folder has no expression to update")
        _validate_expression_json(expr)
        validate_expression_sources(conn, principal, expr)
        # Editing is where a cycle can appear: this node already has dependants,
        # and a new reference may point at one of them.
        validate_expression_references(conn, principal, expr, node_id=node_id)
        sets.append("expr_json = ?")
        args.append(json.dumps(expr))
        sets.append("expr_saved_by_dn = ?")
        args.append(principal.dn)
    if name is not None:
        sets.append("name = ?")
        args.append(name)
    if description is not None:
        sets.append("description = ?")
        args.append(description)
    if not sets:
        return

    sets.append("updated_at = datetime('now')")
    args.append(node_id)
    _guard_integrity(lambda: conn.execute(
        f"UPDATE expression_node SET {', '.join(sets)} WHERE id = ?", args
    ))
    if expr is not None:
        _sync_dependencies(conn, node_id, expr)


def set_owner(conn, principal, node_id, owner_dn):
    """Hand a node to a new owner. Only an owner or an admin may do this —
    plain write access is not enough, or anyone who could edit a node could
    also take it."""
    node = get_node(conn, node_id)
    if not (principal.is_admin or _owns(conn, principal, node)):
        raise PermissionDenied("Only the owner or an administrator may change ownership")
    _guard_integrity(lambda: conn.execute(
        "UPDATE expression_node SET owner_dn = ?, owner_key = ?, updated_at = datetime('now') WHERE id = ?",
        (owner_dn, _norm(owner_dn), node_id),
    ))


def move_node(conn, principal, node_id, new_parent_id):
    """
    Re-parent a node, taking its subtree with it.

    Needs write at both ends: on the node being moved and on the destination
    folder, since a move is a removal from one place and an addition to another.
    """
    db.begin_immediate(conn)
    node = get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)

    if new_parent_id is None:
        _require_admin(principal, "move a node to the top of the published set tree")
        new_parent_path = "/"
    else:
        parent = get_node(conn, new_parent_id)
        require_expression_access(conn, principal, new_parent_id, WRITE)
        if parent["kind"] != FOLDER:
            raise Conflict("only a folder can contain other nodes")
        # Moving a folder inside itself would detach the subtree from the tree.
        if parent["path"].startswith(node["path"]):
            raise Conflict("a node cannot move into its own subtree")
        new_parent_path = parent["path"]

    old_path = node["path"]
    new_path = f"{new_parent_path}{node_id}/"

    _guard_integrity(lambda: conn.execute(
        "UPDATE expression_node SET parent_id = ?, path = ?, updated_at = datetime('now') WHERE id = ?",
        (new_parent_id, new_path, node_id),
    ))
    # Rewrite the subtree's paths by swapping the old prefix for the new one.
    conn.execute(
        """UPDATE expression_node
              SET path = ? || substr(path, ?)
            WHERE path LIKE ? AND id <> ?""",
        (new_path, len(old_path) + 1, old_path + "%", node_id),
    )


def delete_node(conn, principal, node_id):
    """
    Delete a node and, by cascade, everything under it.

    Refused while anything still references it, or references something inside
    it — a dangling reference would turn a saved expression into a broken one
    without its owner ever touching it. The schema would refuse this anyway via
    ON DELETE RESTRICT, but checking here lets us name the dependants.
    """
    db.begin_immediate(conn)
    node = get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)

    doomed = [r["id"] for r in subtree(conn, node_id)]
    blockers = []
    for victim in doomed:
        for dep in direct_dependents(conn, victim):
            if dep["id"] not in doomed:
                blockers.append(dep["name"])
    if blockers:
        unique = sorted(set(blockers))
        names = ", ".join(f"'{n}'" for n in unique)
        verb = "references" if len(unique) == 1 else "reference"
        target = "it" if node["kind"] == EXPRESSION else "something inside it"
        raise Conflict(
            f"'{node['name']}' cannot be deleted while {names} still {verb} {target}"
        )

    # Drop the edges that start inside the doomed subtree. They are all internal
    # — the check above proved nothing outside points in — but ON DELETE
    # RESTRICT cannot see that the dependant is being deleted too, and would
    # refuse a subtree that only references itself. Clearing them first leaves
    # RESTRICT in place as a backstop for anything this check might have missed.
    conn.execute(
        f"DELETE FROM expression_dependency WHERE node_id IN ({_placeholders(doomed)})",
        doomed,
    )
    _guard_integrity(lambda: conn.execute("DELETE FROM expression_node WHERE id = ?", (node_id,)))


def children_of(conn, node_id):
    return _rows(conn, "SELECT * FROM expression_node WHERE parent_id = ? ORDER BY kind, name", (node_id,))


def roots(conn):
    """The top-level nodes of the published set tree."""
    return _rows(
        conn,
        "SELECT * FROM expression_node WHERE parent_id IS NULL ORDER BY kind, name")


def node_path_names(conn, node):
    """['access', 'eng'] — the node's ancestors and itself, by name."""
    chain = _path_ids(node["path"]) or [node["id"]]
    rows = _rows(conn, f"SELECT id, name FROM expression_node WHERE id IN ({_placeholders(chain)})", chain)
    by_id = {r["id"]: r["name"] for r in rows}
    return [by_id[i] for i in chain if i in by_id]


def find_child_folder(conn, parent_id, name):
    """
    A folder by name among a parent's children, matched case-insensitively.

    Case-insensitive on purpose: the schema would happily hold both 'Access'
    and 'access' side by side, and a save that quietly created the second one
    next to the first would be a nasty surprise.
    """
    if parent_id is None:
        rows = _rows(conn,
                     "SELECT * FROM expression_node WHERE parent_id IS NULL AND kind = ?",
                     (FOLDER,))
    else:
        rows = _rows(conn, "SELECT * FROM expression_node WHERE parent_id = ? AND kind = ?",
                     (parent_id, FOLDER))
    wanted = name.strip().lower()
    for row in rows:
        if row["name"].strip().lower() == wanted:
            return row
    return None


def resolve_folder_path(conn, principal, segments, create=False):
    """
    Walk a list of folder names from a branch root and return the id of the
    last one, creating any that are missing when `create` is set.

    No permission logic of its own: each folder that has to be created goes
    through create_folder, which already requires the administrative group at a
    branch root and write access anywhere below. A caller who may not create
    the folder therefore cannot create it by naming it in a path.
    """
    parent_id = None
    for name in segments:
        name = (name or "").strip()
        if not name:
            continue
        existing = find_child_folder(conn, parent_id, name)
        if existing is not None:
            parent_id = existing["id"]
            continue
        if not create:
            raise NotFound(f"No folder named '{name}' in that location")
        parent_id = create_folder(conn, principal, name, parent_id=parent_id)
    return parent_id


def writable_folders(conn, principal):
    """Folders this principal may create inside."""
    rows = _rows(
        conn, "SELECT * FROM expression_node WHERE kind = ? ORDER BY path", (FOLDER,))
    return [r for r in rows
            if _RANK[expression_access(conn, principal, r["id"])] >= _RANK[WRITE]]


def subtree(conn, node_id):
    """The node and everything beneath it, in path order."""
    node = get_node(conn, node_id)
    return _rows(
        conn, "SELECT * FROM expression_node WHERE path LIKE ? ORDER BY path", (node["path"] + "%",)
    )


def node_expression(conn, principal, node_id):
    """The stored expression tree, decoded. Needs read on the node."""
    node = get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, READ)
    if node["kind"] != EXPRESSION:
        return None
    return json.loads(node["expr_json"])


def visible_tree(conn, principal):
    """
    The branch's expression tree as nested dicts, pruned to what the principal
    may read.

    A folder is kept when the principal can read it *or* anything inside it —
    otherwise a readable expression buried under an unreadable folder would be
    unreachable, and grants made directly on a deep node would appear to do
    nothing.
    """
    rows = _rows(conn, "SELECT * FROM expression_node ORDER BY path")
    by_id = {r["id"]: r for r in rows}

    def render(row):
        access = expression_access(conn, principal, row["id"])
        kids = [render(by_id[c["id"]]) for c in children_of(conn, row["id"])]
        kids = [k for k in kids if k is not None]
        if access is None and not kids:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "owner_dn": row["owner_dn"],
            "description": row["description"],
            "access": access,
            "expression": json.loads(row["expr_json"]) if (access and row["expr_json"]) else None,
            "children": kids,
        }

    out = [render(r) for r in rows if r["parent_id"] is None]
    return [n for n in out if n is not None]


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

def grant_source_read(conn, principal, group_dn, source_branch_id, scope_dn=None, granted_by=None):
    """Let members of `group_dn` read source groups in a branch, or in a
    subtree of it when scope_dn is given."""
    _require_admin(principal, "grant source permissions")
    branch = get_source_branch(conn, source_branch_id)
    if scope_dn is not None and not dn_within(scope_dn, branch["base_dn"]):
        raise Conflict("the scope DN is not inside that source branch")

    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO permission
               (group_dn, group_key, access, source_branch_id, source_scope_dn, source_scope_key, granted_by)
           VALUES (?, ?, 'read', ?, ?, ?, ?)""",
        (group_dn, _norm(group_dn), source_branch_id, scope_dn, _norm(scope_dn),
         granted_by or principal.dn),
    ))
    return cur.lastrowid


def grant_expression_access(conn, principal, group_dn, node_id, access, granted_by=None):
    """
    Let members of `group_dn` read (or write) a node and its descendants.

    Granting requires write on the node, so a team lead can delegate within
    their own area without needing the admin group.
    """
    if access not in (READ, WRITE):
        raise Conflict(f"access must be '{READ}' or '{WRITE}', not {access!r}")
    # Also check-then-write: the write access being relied on here could
    # otherwise be revoked between the check and the insert.
    db.begin_immediate(conn)
    get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)

    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO permission (group_dn, group_key, access, expression_node_id, granted_by)
           VALUES (?, ?, ?, ?, ?)""",
        (group_dn, _norm(group_dn), access, node_id, granted_by or principal.dn),
    ))
    return cur.lastrowid


def set_expression_access(conn, principal, group_dn, node_id, access):
    """
    Give a group exactly this access on a node, replacing whatever it had here.

    Granting read and then write leaves two rows, since they differ in the
    unique index; the effective access is the stronger of them, but a UI that
    shows one row per group would then have no honest way to display it. This
    replaces instead, so "what this group has here" is always a single fact.

    Requires write on the node, like every other change to its permissions.
    """
    if access not in (READ, WRITE):
        raise Conflict(f"access must be '{READ}' or '{WRITE}', not {access!r}")
    db.begin_immediate(conn)
    get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)

    conn.execute(
        "DELETE FROM permission WHERE expression_node_id = ? AND group_key = ?",
        (node_id, _norm(group_dn)),
    )
    cur = _guard_integrity(lambda: conn.execute(
        """INSERT INTO permission (group_dn, group_key, access, expression_node_id, granted_by)
           VALUES (?, ?, ?, ?, ?)""",
        (group_dn, _norm(group_dn), access, node_id, principal.dn),
    ))
    return cur.lastrowid


def revoke_expression_access(conn, principal, group_dn, node_id):
    """Remove a group's grant *on this node*. Requires write on the node.

    Says nothing about access the group inherits from an ancestor — that can
    only be removed where it was granted, which is why the panel shows the two
    apart."""
    db.begin_immediate(conn)
    get_node(conn, node_id)
    require_expression_access(conn, principal, node_id, WRITE)
    conn.execute("DELETE FROM permission WHERE expression_node_id = ? AND group_key = ?",
                 (node_id, _norm(group_dn)))


def access_provenance(conn, node_id):
    """
    Where access on a node comes from: grants made here, grants inherited from
    ancestors, and ownership above.

    Deliberately has no permission check of its own — callers decide who may
    see it. It exists because expression_access() answers *whether* someone has
    access but not *why*, and "why can they see this?" is the question a
    permissions screen has to answer.
    """
    node = get_node(conn, node_id)
    chain = _path_ids(node["path"]) or [node_id]
    nodes = {r["id"]: r for r in _rows(
        conn, f"SELECT * FROM expression_node WHERE id IN ({_placeholders(chain)})", chain)}

    granted_here, inherited = [], []
    for p in _rows(conn,
                   f"""SELECT * FROM permission
                        WHERE expression_node_id IN ({_placeholders(chain)})
                        ORDER BY group_dn, access""", chain):
        item = {"id": p["id"], "group_dn": p["group_dn"], "access": p["access"],
                "granted_by": p["granted_by"]}
        if p["expression_node_id"] == node_id:
            granted_here.append(item)
        else:
            source = nodes.get(p["expression_node_id"])
            inherited.append({**item,
                              "from_node_id": p["expression_node_id"],
                              "from_name": source["name"] if source else "?"})

    # 'node_name' rather than 'name': the caller decorates each entry with the
    # owner's display name, and two different things called 'name' in one object
    # is how you end up rendering "alice owns 'alice'".
    ancestor_owners = [
        {"node_id": nid, "node_name": nodes[nid]["name"], "owner_dn": nodes[nid]["owner_dn"]}
        for nid in chain if nid != node_id and nid in nodes
    ]
    return {
        "node": node,
        "owner_dn": node["owner_dn"],
        "granted_here": granted_here,
        "inherited": inherited,
        "ancestor_owners": ancestor_owners,
    }


def revoke_permission(conn, principal, permission_id):
    db.begin_immediate(conn)
    row = _row(conn, "SELECT * FROM permission WHERE id = ?", (permission_id,))
    if row is None:
        raise NotFound(f"No such permission: {permission_id}")
    if row["expression_node_id"] is not None:
        require_expression_access(conn, principal, row["expression_node_id"], WRITE)
    else:
        _require_admin(principal, "revoke source permissions")
    conn.execute("DELETE FROM permission WHERE id = ?", (permission_id,))


def list_permissions(conn, node_id=None, source_branch_id=None, group_dn=None):
    clauses, args = [], []
    if node_id is not None:
        clauses.append("expression_node_id = ?")
        args.append(node_id)
    if source_branch_id is not None:
        clauses.append("source_branch_id = ?")
        args.append(source_branch_id)
    if group_dn is not None:
        clauses.append("group_key = ?")
        args.append(_norm(group_dn))
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return _rows(conn, f"SELECT * FROM permission {where} ORDER BY id", args)


# ---------------------------------------------------------------------------
# Access decisions
# ---------------------------------------------------------------------------

def _require_admin(principal, action):
    if not principal.is_admin:
        raise PermissionDenied(
            f"Only members of {config.current().admin_group} may {action}"
        )


def _owns(conn, principal, node):
    """True if the principal owns this node or any folder above it."""
    keys = principal.identity_keys
    chain = _path_ids(node["path"]) or [node["id"]]
    rows = _rows(
        conn,
        f"SELECT owner_key FROM expression_node WHERE id IN ({_placeholders(chain)})",
        chain,
    )
    return any(r["owner_key"] in keys for r in rows)


def expression_access(conn, principal, node_id):
    """The principal's effective access on a node: None, 'read' or 'write'."""
    if principal.is_admin:
        return WRITE

    node = get_node(conn, node_id)
    if _owns(conn, principal, node):
        return WRITE

    group_keys = principal.group_keys
    if not group_keys:
        return None

    chain = _path_ids(node["path"]) or [node_id]
    rows = _rows(
        conn,
        f"""SELECT access FROM permission
             WHERE expression_node_id IN ({_placeholders(chain)})
               AND group_key IN ({_placeholders(group_keys)})""",
        list(chain) + list(group_keys),
    )
    best = None
    for r in rows:
        if _RANK[r["access"]] > _RANK[best]:
            best = r["access"]
    return best


def require_expression_access(conn, principal, node_id, needed):
    have = expression_access(conn, principal, node_id)
    if _RANK[have] < _RANK[needed]:
        raise PermissionDenied(f"{needed} access required on node {node_id}")
    return have


def source_access(conn, principal, source_branch_id, dn=None):
    """
    Whether the principal may read a source branch, or a particular DN in it.

    With dn=None this answers "may they read *any* of this branch", which is
    what a branch listing needs; with a dn it answers the narrower question.
    """
    if principal.is_admin:
        return READ

    group_keys = principal.group_keys
    if not group_keys:
        return None

    rows = _rows(
        conn,
        f"""SELECT source_scope_dn FROM permission
             WHERE source_branch_id = ?
               AND group_key IN ({_placeholders(group_keys)})""",
        [source_branch_id] + list(group_keys),
    )
    for r in rows:
        scope = r["source_scope_dn"]
        if scope is None or dn is None or dn_within(dn, scope):
            return READ
    return None


def can_read_source_dn(conn, principal, dn):
    """Whether the principal may read a source group, found by its DN."""
    if principal.is_admin:
        return True
    branch = source_branch_for_dn(conn, dn)
    if branch is None:
        # A DN outside every registered source branch is not something the
        # permission model can vouch for, so it is refused rather than allowed.
        return False
    return source_access(conn, principal, branch["id"], dn) == READ


def readable_source_branches(conn, principal):
    return [b for b in list_source_branches(conn) if source_access(conn, principal, b["id"])]

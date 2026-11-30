-- Set Builder persistence schema (SQLite).
--
-- The model in one paragraph: groups are read from SOURCE BRANCHES on LDAP
-- servers; expressions built from them are saved in the PUBLISHED SET TREE,
-- which is application data and lives only here; and a folder of that tree can
-- name one or more OUTPUT LOCATIONS, which are places in LDAP where its
-- contents get materialised as real groups with fully evaluated memberships,
-- under the same names and the same hierarchy.
--
--   ldap_server        a directory we talk to, for reading or for writing
--   source_branch      a base DN to read groups from
--   expression_node    the published set tree: folders and saved expressions
--   output_location    where a folder of that tree is written out to
--   permission         who may read a source subtree, and who may read or
--                      write part of the published set tree
--   expression_dependency  which saved expressions read which others
--
-- A folder with two output locations is published to both, which is what
-- "mirroring" means here — it is a property of the tree, not a relationship
-- between two LDAP branches.
--
-- Where a folder inside another folder has its own locations, the deeper one
-- wins for its subtree: every group is written once per location chain, and the
-- enclosing location receives everything except that subtree.
--
-- Rules that SQLite's CHECK cannot express (they need to look at other rows)
-- are enforced by the triggers at the bottom, so they hold no matter who is
-- writing — the Python layer is not the only line of defence.
--
-- Requires PRAGMA foreign_keys = ON, which db.py sets on every connection.


-- ---------------------------------------------------------------------------
-- Servers
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS ldap_server (
    id                 INTEGER PRIMARY KEY,
    name               TEXT    NOT NULL UNIQUE,
    uri                TEXT    NOT NULL,              -- ldaps://host:636
    bind_dn            TEXT,
    -- The NAME of an environment variable holding the bind password, never the
    -- password itself. Keeps secrets out of the database and out of backups.
    bind_password_env  TEXT,
    start_tls          INTEGER NOT NULL DEFAULT 0 CHECK (start_tls IN (0, 1)),
    created_at         TEXT    NOT NULL DEFAULT (datetime('now'))
);


-- ---------------------------------------------------------------------------
-- Source branches
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS source_branch (
    id            INTEGER PRIMARY KEY,
    server_id     INTEGER NOT NULL REFERENCES ldap_server(id) ON DELETE CASCADE,
    base_dn       TEXT    NOT NULL,
    -- base_dn folded for comparison (see config.normalize_identifier). Stored
    -- rather than computed so DN matching is indexable, and kept alongside the
    -- original because that is what we hand back to the server verbatim.
    base_dn_key   TEXT    NOT NULL,
    label         TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (server_id, base_dn)
);


-- ---------------------------------------------------------------------------
-- Identity branches
-- ---------------------------------------------------------------------------
--
-- Where people are looked up. An OAuth provider establishes who somebody is, in
-- whatever terms it uses; the permission model is written in DNs; these are the
-- branches where that join is made.
--
-- Separate from source_branch, and deliberately so. Listing a directory here
-- says it may assert *who a person is*, which is a far stronger statement than
-- being allowed to supply groups: an entry it returns becomes the identity the
-- whole permission model is then evaluated against. Nothing outside these
-- branches can ever become a signed-in DN, which is what keeps a mistake in a
-- resolver — or in a service owner's own callout — from reaching further than
-- the directories an administrator chose.

CREATE TABLE IF NOT EXISTS identity_branch (
    id            INTEGER PRIMARY KEY,
    server_id     INTEGER NOT NULL REFERENCES ldap_server(id) ON DELETE CASCADE,
    base_dn       TEXT    NOT NULL,
    base_dn_key   TEXT    NOT NULL,
    label         TEXT    NOT NULL,

    -- Which entries under base_dn count as people. Narrowing this is the way to
    -- keep service accounts, contacts or disabled entries from signing in.
    user_filter   TEXT    NOT NULL DEFAULT '(objectClass=inetOrgPerson)',

    -- Turned off without being forgotten: a directory being migrated away from
    -- stops being consulted, and its settings survive to be turned back on.
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),

    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (server_id, base_dn)
);

CREATE INDEX IF NOT EXISTS idx_identity_branch_server ON identity_branch(server_id);


-- ---------------------------------------------------------------------------
-- The published set tree
-- ---------------------------------------------------------------------------
--
-- One tree. Its top-level folders are its branches; there is no container above
-- them, because a container that only ever held one tree was a concept with
-- nothing to distinguish.

CREATE TABLE IF NOT EXISTS expression_node (
    id          INTEGER PRIMARY KEY,
    parent_id   INTEGER REFERENCES expression_node(id) ON DELETE CASCADE,

    -- The OU (folder) or CN (expression) this node publishes as.
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('folder', 'expression')),

    -- Whoever owns this node: always read+write on it and everything under it.
    -- May be a user DN or a group DN.
    owner_dn    TEXT    NOT NULL,
    owner_key   TEXT    NOT NULL,

    -- The set expression tree, as the JSON the browser builds. Folders have no
    -- expression of their own; they exist to give the tree its shape.
    expr_json   TEXT,

    description TEXT,

    -- Who last saved expr_json. Their read access to its source groups was
    -- checked then, and publishing checks it again, so a formula stops being
    -- published once the person who vouched for it can no longer read what it
    -- reads. NULL for folders, and for rows saved before this was recorded,
    -- where the owner is checked instead.
    expr_saved_by_dn TEXT,

    -- Materialised path of ancestor ids including self, e.g. '/1/4/9/'.
    -- Makes "everything under node N" a single indexed LIKE instead of a
    -- recursive walk, which matters because every permission check needs it.
    path        TEXT    NOT NULL DEFAULT '',

    created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),

    CHECK ((kind = 'folder'     AND expr_json IS NULL)
        OR (kind = 'expression' AND expr_json IS NOT NULL))
);

-- Siblings must not collide, or the published hierarchy would too. SQLite
-- treats NULLs as distinct in a UNIQUE constraint, so roots need their own.
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_sibling_name
    ON expression_node(parent_id, name) WHERE parent_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_root_name
    ON expression_node(name) WHERE parent_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_node_parent ON expression_node(parent_id);
CREATE INDEX IF NOT EXISTS idx_node_path   ON expression_node(path);


-- ---------------------------------------------------------------------------
-- Output locations
-- ---------------------------------------------------------------------------
--
-- Where a folder's contents are written as real, fully evaluated groups. A
-- folder may have several, and each is an independent destination — two
-- locations on one folder is how the same groups end up in two directories.
--
-- ON DELETE RESTRICT on server_id: a server that something publishes to cannot
-- be deleted out from under it.

CREATE TABLE IF NOT EXISTS output_location (
    id           INTEGER PRIMARY KEY,
    node_id      INTEGER NOT NULL REFERENCES expression_node(id) ON DELETE CASCADE,
    server_id    INTEGER NOT NULL REFERENCES ldap_server(id) ON DELETE RESTRICT,
    base_dn      TEXT    NOT NULL,
    base_dn_key  TEXT    NOT NULL,
    label        TEXT    NOT NULL,

    -- The identity that writes here, when it differs from the server's own.
    -- Reading source groups and writing evaluated ones are different jobs with
    -- different risk: the writer is expected to be an account the directory
    -- admin has given write access to one delegated branch and nothing else.
    -- Naming it per location keeps that credential next to what it writes to.
    -- NULL bind_dn means fall back to the server's credentials entirely.
    bind_dn            TEXT,
    bind_password_env  TEXT,

    -- How often a scheduled run should write this location. NULL means it is
    -- never published on a timer and only ever by hand: writing to a directory
    -- on a schedule should be something somebody chose, not something that
    -- starts happening because a row was added.
    publish_interval_seconds  INTEGER,
    paused                    INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),

    created_at   TEXT    NOT NULL DEFAULT (datetime('now')),

    -- One destination cannot be claimed twice: two locations writing the same
    -- base DN would fight over its contents. Nesting one location inside
    -- another is fine and deliberate — that is sub-delegation, and a
    -- reconciliation pass skips any subtree that is itself delegated.
    UNIQUE (server_id, base_dn_key)
);

CREATE INDEX IF NOT EXISTS idx_output_node   ON output_location(node_id);
CREATE INDEX IF NOT EXISTS idx_output_server ON output_location(server_id);


-- ---------------------------------------------------------------------------
-- Publishing runs
-- ---------------------------------------------------------------------------
--
-- One row per attempt to write a location, serving as both the history and the
-- lock. Two workers writing one LDAP subtree at once would fight, so a worker
-- takes the location before it starts.
--
-- A *lease* rather than a flag, because a worker can die. A flag set by a
-- process that then crashes stays set forever and the location is stuck until
-- somebody notices; a lease simply expires, and the next worker to come along
-- reclaims it. That is also why a run carries a heartbeat: a long run extends
-- its own lease, and a worker that has been reclaimed finds out when its
-- renewal fails, which is its signal to stop rather than write on top of
-- whoever took over.
--
-- The partial unique index is what actually enforces "one live run per
-- location". It holds regardless of which process is asking, so the rule does
-- not depend on every caller remembering to check first.

CREATE TABLE IF NOT EXISTS publish_run (
    id                INTEGER PRIMARY KEY,
    location_id       INTEGER NOT NULL REFERENCES output_location(id) ON DELETE CASCADE,

    -- Identifies the process holding the lease, so a renewal by anyone else is
    -- refused and shows up in the history as the takeover it was.
    worker_id         TEXT    NOT NULL,

    state             TEXT    NOT NULL
                              CHECK (state IN ('running', 'succeeded', 'failed', 'expired')),

    started_at        TEXT    NOT NULL DEFAULT (datetime('now')),
    heartbeat_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    lease_expires_at  TEXT    NOT NULL,
    finished_at       TEXT,

    -- What the run actually did, for the admin page and for spotting a run
    -- that quietly changed far more than expected.
    created           INTEGER NOT NULL DEFAULT 0,
    updated           INTEGER NOT NULL DEFAULT 0,
    deleted           INTEGER NOT NULL DEFAULT 0,

    error             TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_publish_run_live
    ON publish_run(location_id) WHERE state = 'running';

CREATE INDEX IF NOT EXISTS idx_publish_run_location
    ON publish_run(location_id, started_at);


-- ---------------------------------------------------------------------------
-- Reference graph
-- ---------------------------------------------------------------------------
--
-- One row per {"type": "ref"} leaf: node_id's expression reads depends_on_id's
-- membership. Kept as a table rather than re-parsed out of expr_json because
-- two questions need to be fast and are asked constantly:
--
--   "what would referencing X from N make circular?"  (walk forwards)
--   "which expressions include N?"                    (walk backwards)
--
-- ON DELETE RESTRICT on depends_on_id is what stops a referenced expression
-- being deleted out from under its dependants, leaving a dangling reference.

CREATE TABLE IF NOT EXISTS expression_dependency (
    node_id       INTEGER NOT NULL REFERENCES expression_node(id) ON DELETE CASCADE,
    depends_on_id INTEGER NOT NULL REFERENCES expression_node(id) ON DELETE RESTRICT,
    PRIMARY KEY (node_id, depends_on_id),
    CHECK (node_id <> depends_on_id)
);

CREATE INDEX IF NOT EXISTS idx_dep_depends_on ON expression_dependency(depends_on_id);


-- ---------------------------------------------------------------------------
-- Permissions
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS permission (
    id                 INTEGER PRIMARY KEY,

    -- The group being granted access. Members of this group get the access.
    group_dn           TEXT    NOT NULL,
    group_key          TEXT    NOT NULL,
    access             TEXT    NOT NULL CHECK (access IN ('read', 'write')),

    -- Exactly one of the two scopes below is set.

    -- Source scope: a source branch, optionally narrowed to a subtree of it.
    -- NULL source_scope_dn means the whole branch.
    source_branch_id   INTEGER REFERENCES source_branch(id) ON DELETE CASCADE,
    source_scope_dn    TEXT,
    source_scope_key   TEXT,

    -- Expression scope: a node in the tree; inherited by its descendants.
    expression_node_id INTEGER REFERENCES expression_node(id) ON DELETE CASCADE,

    granted_by         TEXT,
    created_at         TEXT    NOT NULL DEFAULT (datetime('now')),

    CHECK ((source_branch_id IS NOT NULL AND expression_node_id IS NULL)
        OR (source_branch_id IS NULL     AND expression_node_id IS NOT NULL)),

    -- A scope DN only means something alongside a source branch.
    CHECK (source_branch_id IS NOT NULL OR source_scope_dn IS NULL),

    -- Source trees are read-only to this application: it reads groups from
    -- them and never writes back, so 'write' on a source is meaningless.
    CHECK (source_branch_id IS NULL OR access = 'read')
);

-- One grant per (group, scope). COALESCE because a NULL scope DN — "the whole
-- branch" — must still collide with itself.
CREATE UNIQUE INDEX IF NOT EXISTS idx_perm_source_unique
    ON permission(group_key, source_branch_id, COALESCE(source_scope_key, ''))
    WHERE source_branch_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_perm_node_unique
    ON permission(group_key, expression_node_id, access)
    WHERE expression_node_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_perm_group  ON permission(group_key);
CREATE INDEX IF NOT EXISTS idx_perm_node   ON permission(expression_node_id);
CREATE INDEX IF NOT EXISTS idx_perm_source ON permission(source_branch_id);


-- ---------------------------------------------------------------------------
-- Cross-row invariants
-- ---------------------------------------------------------------------------

-- Only a folder can contain other nodes.
CREATE TRIGGER IF NOT EXISTS trg_node_placement_insert
BEFORE INSERT ON expression_node
FOR EACH ROW WHEN NEW.parent_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'parent must be a folder')
    WHERE NOT EXISTS (
        SELECT 1 FROM expression_node WHERE id = NEW.parent_id AND kind = 'folder'
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_node_placement_update
BEFORE UPDATE ON expression_node
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'parent must be a folder')
    WHERE NEW.parent_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM expression_node WHERE id = NEW.parent_id AND kind = 'folder'
    );

    SELECT RAISE(ABORT, 'a node cannot be its own parent')
    WHERE NEW.parent_id = NEW.id;
END;

-- An output location writes a hierarchy under a base DN, so it belongs to a
-- folder. An expression is a single group; it is published inside whichever
-- folder's location covers it.
CREATE TRIGGER IF NOT EXISTS trg_output_folder_only_insert
BEFORE INSERT ON output_location
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'output locations belong to folders')
    WHERE NOT EXISTS (
        SELECT 1 FROM expression_node WHERE id = NEW.node_id AND kind = 'folder'
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_output_folder_only_update
BEFORE UPDATE ON output_location
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'output locations belong to folders')
    WHERE NOT EXISTS (
        SELECT 1 FROM expression_node WHERE id = NEW.node_id AND kind = 'folder'
    );
END;

-- Source grants must name a source branch.
CREATE TRIGGER IF NOT EXISTS trg_permission_scope_insert
BEFORE INSERT ON permission
FOR EACH ROW WHEN NEW.source_branch_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'source permissions must name a source branch')
    WHERE NOT EXISTS (SELECT 1 FROM source_branch WHERE id = NEW.source_branch_id);
END;


-- ---------------------------------------------------------------------------
-- Sign-in sessions
-- ---------------------------------------------------------------------------
--
-- The session cookie is signed but held by the browser, so on its own it
-- cannot be withdrawn: a copy taken before sign-out would keep working until it
-- expired. Each sign-in therefore gets a row here, the cookie carries its id,
-- and a request is only signed in while the row exists. Signing out deletes it.
-- Only a hash of the id is stored, so a copy of this table signs nobody in.

CREATE TABLE IF NOT EXISTS login_session (
    id_hash     TEXT PRIMARY KEY,
    user_dn     TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_session_expiry ON login_session(expires_at);

-- ---------------------------------------------------------------------------
-- What publishing has written
-- ---------------------------------------------------------------------------
--
-- The entries a location's runs have created, updated or taken over, by
-- folded DN. A run only ever changes or deletes entries listed here, so
-- something else living under an output base DN — groups an administrator put
-- there by hand, another tool's output — is left alone rather than deleted for
-- not being in the tree. Cleared with its location.

CREATE TABLE IF NOT EXISTS published_entry (
    location_id  INTEGER NOT NULL REFERENCES output_location(id) ON DELETE CASCADE,
    dn_key       TEXT    NOT NULL,
    PRIMARY KEY (location_id, dn_key)
);

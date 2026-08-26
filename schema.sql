-- Set Builder persistence schema (SQLite).
--
-- Four tables:
--
--   ldap_server       a directory we talk to, source or destination
--   directory_branch  a base DN on one of those servers; either a SOURCE of
--                     groups to build expressions from, or an OUTPUT that
--                     published groups get written into. An output branch is
--                     either a primary or a mirror of exactly one primary.
--   expression_node   the saved set expressions, as a tree. Folders become OUs
--                     and expressions become groups when published, so this
--                     table *is* the shape of the output subtree.
--   permission        which group may read which source subtree, and which
--                     group may read or write which part of the expression
--                     tree. Both kinds of grant are inherited by descendants.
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
-- Branches
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS directory_branch (
    id            INTEGER PRIMARY KEY,
    server_id     INTEGER NOT NULL REFERENCES ldap_server(id) ON DELETE CASCADE,
    base_dn       TEXT    NOT NULL,
    -- base_dn folded for comparison (see config.normalize_identifier). Stored
    -- rather than computed so DN matching is indexable, and kept alongside the
    -- original because that is what we hand back to the server verbatim.
    base_dn_key   TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('source', 'output')),
    label         TEXT    NOT NULL,

    -- Output branches only. NULL means this branch is a primary; otherwise it
    -- names the primary whose group tree this branch mirrors verbatim.
    mirror_of_id  INTEGER REFERENCES directory_branch(id) ON DELETE RESTRICT,

    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),

    UNIQUE (server_id, base_dn),
    CHECK (mirror_of_id IS NULL OR role = 'output')
);

CREATE INDEX IF NOT EXISTS idx_branch_role      ON directory_branch(role);
CREATE INDEX IF NOT EXISTS idx_branch_mirror_of ON directory_branch(mirror_of_id);


-- ---------------------------------------------------------------------------
-- Saved set expressions
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS expression_node (
    id          INTEGER PRIMARY KEY,
    branch_id   INTEGER NOT NULL REFERENCES directory_branch(id) ON DELETE CASCADE,
    parent_id   INTEGER REFERENCES expression_node(id) ON DELETE CASCADE,

    -- The OU (folder) or CN (expression) component this node publishes as.
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('folder', 'expression')),

    -- Whoever owns this node: always read+write on it and everything under it.
    -- May be a user DN or a group DN.
    owner_dn    TEXT    NOT NULL,
    owner_key   TEXT    NOT NULL,

    -- The set expression tree, as the JSON the browser builds. Folders have no
    -- expression of their own; they exist to give the output tree its shape.
    expr_json   TEXT,

    description TEXT,

    -- Materialised path of ancestor ids including self, e.g. '/1/4/9/'.
    -- Makes "everything under node N" a single indexed LIKE instead of a
    -- recursive walk, which matters because every permission check needs it.
    path        TEXT    NOT NULL DEFAULT '',

    created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),

    CHECK ((kind = 'folder'     AND expr_json IS NULL)
        OR (kind = 'expression' AND expr_json IS NOT NULL))
);

-- Siblings must not collide, or the published OU tree would too. SQLite treats
-- NULLs as distinct in a UNIQUE constraint, so roots need their own index.
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_sibling_name
    ON expression_node(parent_id, name) WHERE parent_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_root_name
    ON expression_node(branch_id, name) WHERE parent_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_node_branch ON expression_node(branch_id);
CREATE INDEX IF NOT EXISTS idx_node_parent ON expression_node(parent_id);
CREATE INDEX IF NOT EXISTS idx_node_path   ON expression_node(path);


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
    source_branch_id   INTEGER REFERENCES directory_branch(id) ON DELETE CASCADE,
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

-- A mirror must point at a branch that is itself an output *primary*. This
-- rules out mirroring a source branch, mirroring a mirror (which would make
-- the replication order ambiguous), and mirroring a row that does not exist.
CREATE TRIGGER IF NOT EXISTS trg_branch_mirror_target_insert
BEFORE INSERT ON directory_branch
FOR EACH ROW WHEN NEW.mirror_of_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a mirror must point at a primary output branch')
    WHERE NOT EXISTS (
        SELECT 1 FROM directory_branch
        WHERE id = NEW.mirror_of_id AND role = 'output' AND mirror_of_id IS NULL
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_branch_mirror_target_update
BEFORE UPDATE ON directory_branch
FOR EACH ROW WHEN NEW.mirror_of_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a branch cannot mirror itself')
    WHERE NEW.mirror_of_id = NEW.id;

    SELECT RAISE(ABORT, 'a mirror must point at a primary output branch')
    WHERE NOT EXISTS (
        SELECT 1 FROM directory_branch
        WHERE id = NEW.mirror_of_id AND role = 'output' AND mirror_of_id IS NULL
    );

    -- Demoting a primary that other branches mirror would orphan them.
    SELECT RAISE(ABORT, 'this branch has mirrors and cannot become one')
    WHERE EXISTS (SELECT 1 FROM directory_branch WHERE mirror_of_id = NEW.id);
END;

-- Expressions live only in a primary output branch. A mirror's contents are
-- derived from its primary, so giving it its own tree would be a contradiction.
CREATE TRIGGER IF NOT EXISTS trg_node_placement_insert
BEFORE INSERT ON expression_node
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'expressions belong to a primary output branch')
    WHERE NOT EXISTS (
        SELECT 1 FROM directory_branch
        WHERE id = NEW.branch_id AND role = 'output' AND mirror_of_id IS NULL
    );

    SELECT RAISE(ABORT, 'parent must be a folder in the same branch')
    WHERE NEW.parent_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM expression_node
        WHERE id = NEW.parent_id AND kind = 'folder' AND branch_id = NEW.branch_id
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_node_placement_update
BEFORE UPDATE ON expression_node
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'expressions belong to a primary output branch')
    WHERE NOT EXISTS (
        SELECT 1 FROM directory_branch
        WHERE id = NEW.branch_id AND role = 'output' AND mirror_of_id IS NULL
    );

    SELECT RAISE(ABORT, 'parent must be a folder in the same branch')
    WHERE NEW.parent_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM expression_node
        WHERE id = NEW.parent_id AND kind = 'folder' AND branch_id = NEW.branch_id
    );

    SELECT RAISE(ABORT, 'a node cannot be its own parent')
    WHERE NEW.parent_id = NEW.id;
END;

-- Source grants must name a source branch; expression grants must not.
CREATE TRIGGER IF NOT EXISTS trg_permission_scope_insert
BEFORE INSERT ON permission
FOR EACH ROW WHEN NEW.source_branch_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'source permissions must name a source branch')
    WHERE NOT EXISTS (
        SELECT 1 FROM directory_branch
        WHERE id = NEW.source_branch_id AND role = 'source'
    );
END;

import datetime
import logging
import os
import re
import sys
from urllib.parse import urlsplit

from flask import Flask, g, jsonify, redirect, request, render_template, url_for

import auth
import config
import db
import identity
import ldap_client
import publish
import set_expr
import store

logging.basicConfig(level=logging.INFO)

# The published set tree has no container above it, but a breadcrumb still
# needs a word for where a saved expression lives.
SET_TREE_LABEL = "Published sets"

app = Flask(__name__)

try:
    _cfg = config.current()
except config.ConfigError as _e:
    raise SystemExit(f"Configuration error: {_e}")
app.secret_key = _cfg.secret_key
# Secure cookies are TLS-only. Getting this wrong fails silently in both
# directions — on in plain http and the session cookie never comes back, off
# behind TLS and it can travel in clear — so it follows whether this is a
# development run, and GROUPTHINK_SECURE_COOKIES overrides when that guess is
# wrong (a dev run behind a TLS proxy, say).
_secure_override = os.environ.get("GROUPTHINK_SECURE_COOKIES")
_secure_cookies = (not _cfg.mock_login if _secure_override is None
                   else _secure_override.lower() not in ("0", "false", "no"))

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    # Lax rather than Strict: the OAuth callback is a top-level navigation back
    # from the provider, and Strict would withhold the cookie on that hop, so
    # the state stored before the redirect would appear to be missing. Lax also
    # blocks the cookie on cross-site POSTs, which is what stands in for CSRF
    # tokens here.
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_secure_cookies,
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=12),
)

if _cfg.secret_key_is_ephemeral:
    if _cfg.has_real_sign_in:
        raise SystemExit(
            f"{config.ENV_SECRET_KEY} must be set when an OAuth provider or REMOTE_USER "
            "sign-in is configured — "
            "sessions are the authentication boundary, and a key regenerated on every "
            "restart would sign users out and cannot be shared across processes."
        )
    app.logger.warning(
        "%s is not set; using a random key. Sessions will not survive a restart "
        "and will not work across multiple processes.", config.ENV_SECRET_KEY
    )

# A resolver list is only ever exercised at sign-in, so a typo in it would
# otherwise surface as the first person of the day being unable to get in.
try:
    identity.configured_resolvers()
except config.ConfigError as _e:
    raise SystemExit(f"{config.ENV_IDENTITY_RESOLVERS}: {_e}")
if _cfg.remote_user:
    try:
        identity.configured_remote_user_resolvers()
    except config.ConfigError as _e:
        raise SystemExit(f"{config.ENV_REMOTE_USER_RESOLVERS}: {_e}")

# Endpoints reachable without a session. Everything else requires one.
PUBLIC_ENDPOINTS = {"auth.login", "auth.start", "auth.callback", "auth.mock_login", "static"}


# ---------------------------------------------------------------------------
# Request-scoped database connection
# ---------------------------------------------------------------------------

def get_conn():
    if "db" not in g:
        g.db = db.connect()
    return g.db


@app.teardown_appcontext
def _close_conn(exc):
    conn = g.pop("db", None)
    if conn is None:
        return
    try:
        if exc is None:
            conn.commit()
        else:
            conn.rollback()
    finally:
        conn.close()


@app.errorhandler(store.StoreError)
def _handle_store_error(e):
    # Roll back before responding: a refusal part-way through a multi-statement
    # change must not leave the earlier statements committed by the teardown.
    conn = g.get("db")
    if conn is not None:
        conn.rollback()
    status = {
        store.NotFound: 404,
        store.PermissionDenied: 403,
        store.Conflict: 409,
    }.get(type(e), 400)
    return jsonify({"error": str(e)}), status


# ---------------------------------------------------------------------------
# Principal
# ---------------------------------------------------------------------------


def current_principal():
    """
    The principal this request acts as — the signed-in user, or whoever they are
    impersonating. Authorisation everywhere else is expressed in terms of this.
    """
    return auth.current_principal()


# Not consulted on the sign-in and sign-out pages themselves: signing out has to
# be able to show that it happened, even though the web server will sign the
# person straight back in on the next request it vouches for.
REMOTE_USER_EXEMPT = {"auth.login", "auth.logout", "static"}


@app.before_request
def _honour_remote_user():
    """When a web server in front authenticates people, let it say who this is."""
    if request.endpoint in REMOTE_USER_EXEMPT:
        return None
    return auth.honour_remote_user()


@app.before_request
def _require_sign_in():
    """
    Nothing but the sign-in flow itself is reachable without a session.

    A browser navigation is redirected to the sign-in page; an API call gets a
    401 with a JSON body, because redirecting fetch() to an HTML page produces a
    confusing parse error rather than a usable message.
    """
    if request.endpoint in PUBLIC_ENDPOINTS or request.endpoint is None:
        return None
    if auth.signed_in():
        return None
    if request.path.startswith("/api/"):
        return jsonify({"error": "Not signed in", "login_url": url_for("auth.login")}), 401
    return redirect(url_for("auth.login"))


UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


# Registered after _require_sign_in, so a request with no session is told that
# first rather than being told about its content type.
@app.before_request
def _refuse_cross_site_writes():
    """
    Stand in for CSRF tokens on every request that changes something.

    SameSite=Lax keeps the session cookie off cross-site requests, but "site"
    means the registrable domain, so a page on a sibling subdomain still counts
    as the same site. Two checks close that gap:

      - Browsers send Origin on every POST, PUT and DELETE they make. One naming
        a different host (or "null", from a sandboxed frame) is refused.
      - A POST to /api/ must be sent as application/json. POST is the only
        method another origin can send without a CORS preflight, and only as
        a form or plain text; a JSON POST needs the preflight, which this
        application never approves. PUT and DELETE always need it.

    Requests with no Origin header are not browsers acting for someone, and
    are judged by the content-type rule alone.
    """
    if request.method not in UNSAFE_METHODS:
        return None
    origin = request.headers.get("Origin")
    if origin is not None and urlsplit(origin).netloc.lower() != request.host.lower():
        app.logger.warning("refused %s %s from origin %s", request.method, request.path, origin)
        return jsonify({"error": "Cross-site request refused"}), 403
    if request.method == "POST" and request.path.startswith("/api/") and not request.is_json:
        return jsonify({"error": "Send changes as application/json"}), 415
    return None


# What an administrator viewing as someone else may still send: requests that
# only read (preview and validation are POSTs because they carry a tree), and
# the ones that change who they are viewing as.
WHILE_IMPERSONATING = {"api_preview", "api_validate_expression", "api_resolve_leaves",
                       "api_impersonate", "api_stop_impersonating", "auth.logout"}


@app.before_request
def _impersonation_is_read_only():
    """
    Viewing as someone else is for seeing what they see, not acting for them.

    A change made while impersonating would be recorded as the impersonated
    person's: as the owner of what was created, as who granted a permission,
    and as who last saved a formula, which is whose access publishing then
    checks. Recording the administrator instead would be no better, since their
    access would then vouch for a formula saved under someone else's rights.
    So changes are refused until they return to themselves.
    """
    if request.method not in UNSAFE_METHODS or not auth.impersonating():
        return None
    if request.endpoint in WHILE_IMPERSONATING:
        return None
    return jsonify({"error": "You're viewing as someone else, so changes are turned off. "
                             "Return to yourself to make changes."}), 403


def rdn_value(dn):
    """The value of a DN's first component: 'cn=eng,ou=x' -> 'eng'."""
    head = str(dn).split(",")[0]
    _, _, value = head.partition("=")
    return value.strip() or str(dn)


def display_uid(dn):
    """
    The uid to show for a user DN.

    Prefers an explicit uid= component wherever it appears, and falls back to
    the first RDN's value so a cn=-style DN still shows something useful. This
    is naive DN splitting for display only — never use it to compare DNs, which
    is what config.normalize_identifier is for.
    """
    for part in str(dn).split(","):
        attr, _, value = part.strip().partition("=")
        if attr.strip().lower() == "uid" and value.strip():
            return value.strip()
    return rdn_value(dn)


def principal_summary():
    """
    Who the page is acting as, for the header. None when no user is configured,
    which is the normal state against a real directory with no authentication
    layer in front — the page still renders, it just says so.
    """
    try:
        principal = current_principal()
    except store.StoreError:
        return None

    admin_key = config.current().admin_group_key
    groups = [
        {"dn": g, "name": rdn_value(g),
         "is_admin": config.normalize_identifier(g) == admin_key}
        for g in principal.group_dns
    ]
    # Administrative group first, then alphabetical — it is the one that changes
    # what the user can do, so it should not be hunted for in a long list.
    groups.sort(key=lambda g: (not g["is_admin"], g["name"].lower()))

    return {
        "dn": principal.dn,
        "uid": display_uid(principal.dn),
        "groups": groups,
        "is_admin": principal.is_admin,
    }


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template(
        "index.html",
        mock_mode=ldap_client.USE_MOCK,
        user=principal_summary(),
        session_info=auth.session_summary(),
    )


# ---------------------------------------------------------------------------
# Administration: servers, source branches, and output locations
# ---------------------------------------------------------------------------
#
# Every route here is administrative. The store already refuses these
# operations to anyone outside the configured admin group; the explicit check
# is so a non-admin gets one clear refusal rather than a page that renders and
# then fails on each action.

def _require_admin_request():
    principal = current_principal()
    if not principal.is_admin:
        raise store.PermissionDenied(
            f"This page is for members of {config.current().admin_group}"
        )
    return principal


@app.get("/admin")
def admin_page():
    try:
        _require_admin_request()
    except store.PermissionDenied as e:
        return render_template("admin_denied.html", message=str(e)), 403
    return render_template("admin.html", user=principal_summary(),
                           session_info=auth.session_summary(),
                           mock_mode=ldap_client.USE_MOCK,
                           # The actual command for this install, so it can be
                           # copied into a crontab rather than reconstructed.
                           worker_command=f"{sys.executable} -m publish_worker")


def _server_json(row):
    return {
        "id": row["id"], "name": row["name"], "uri": row["uri"],
        "bind_dn": row["bind_dn"], "bind_password_env": row["bind_password_env"],
        # Whether the named variable is actually set in this process. Reporting
        # the name and its presence — never its value — turns "why can't it
        # bind?" into something answerable from the page.
        "bind_password_env_set": config.bind_password_set(row["bind_password_env"]),
        "start_tls": bool(row["start_tls"]),
    }


def _location_json(conn, loc, server_names):
    """
    One output location, including which identity writes to it.

    Reports the environment variable's *name* and whether it is set, never its
    value — the same rule as for a server's own credentials.
    """
    conn_info = store.output_connection(conn, loc["id"])
    return {
        "id": loc["id"], "label": loc["label"], "base_dn": loc["base_dn"],
        "server_id": loc["server_id"],
        "server_name": server_names.get(loc["server_id"], ""),
        "bind_dn": loc["bind_dn"],
        "bind_password_env": loc["bind_password_env"],
        # Which credentials would actually be used, and whether they are usable.
        "writes_as": conn_info["bind_dn"],
        "writes_as_identity": conn_info["identity"],
        "bind_password_env_set": config.bind_password_set(conn_info["bind_password_env"]),
        # Nested locations are sub-delegations: a pass over this one skips them.
        "delegated_children": [
            {"id": c["id"], "label": c["label"], "base_dn": c["base_dn"]}
            for c in store.locations_within(conn, loc["id"])
        ],
        "active_run": _run_json(store.active_run(conn, loc["id"])),
        "last_run": _run_json(store.last_run(conn, loc["id"])),
        "schedule": store.schedule_state(conn, loc["id"]),
    }


def _run_json(row):
    if row is None:
        return None
    return {
        "id": row["id"], "state": row["state"], "worker_id": row["worker_id"],
        "started_at": row["started_at"], "finished_at": row["finished_at"],
        "heartbeat_at": row["heartbeat_at"], "lease_expires_at": row["lease_expires_at"],
        "created": row["created"], "updated": row["updated"], "deleted": row["deleted"],
        "error": row["error"],
    }


@app.get("/api/admin/overview")
def api_admin_overview():
    """Everything the admin page shows, in one request."""
    _require_admin_request()
    conn = get_conn()

    servers = [_server_json(s) for s in store.list_servers(conn)]
    server_names = {s["id"]: s["name"] for s in servers}

    sources = []
    for b in store.list_source_branches(conn):
        grants = store.list_permissions(conn, source_branch_id=b["id"])
        sources.append({
            **_branch_json(b), "server_name": server_names.get(b["server_id"], ""),
            "grants": [{"id": g["id"], "group_dn": g["group_dn"],
                        "group_name": rdn_value(g["group_dn"]),
                        "scope_dn": g["source_scope_dn"]} for g in grants],
        })

    identities = [
        {**_identity_branch_json(b),
         "server_name": server_names.get(b["server_id"], "")}
        for b in store.list_identity_branches(conn)
    ]

    # The publication plan answers "which published sets are stored where":
    # one entry per folder that has output locations, with the nodes it covers.
    plan = []
    for entry in store.publication_plan(conn):
        node = entry["node"]
        plan.append({
            "node_id": node["id"],
            "name": node["name"],
            "path": store.node_path_names(conn, node),
            "locations": [_location_json(conn, loc, server_names) for loc in entry["locations"]],
            "expression_count": len(entry["expressions"]),
            "folder_count": len(entry["covered"]) - len(entry["expressions"]),
        })

    # Folders that could carry a location, so the page can offer them.
    folders = [{"id": f["id"], "path": store.node_path_names(conn, f)}
               for f in _all_folders(conn)]

    # Expressions that no location covers are simply not published anywhere —
    # worth saying out loud rather than leaving to be discovered.
    unpublished = _unpublished_expressions(conn)

    return jsonify({"servers": servers, "sources": sources,
                    "identities": identities,
                    "identity_fallback": _identity_fallback(identities),
                    "identity_resolvers": _resolver_summary(),
                    "remote_user": _remote_user_summary(),
                    "publications": plan, "folders": folders,
                    "unpublished": unpublished,
                    "admin_group": config.current().admin_group})


def _identity_branch_json(row):
    return {
        "id": row["id"],
        "server_id": row["server_id"],
        "base_dn": row["base_dn"],
        "label": row["label"],
        "user_filter": row["user_filter"],
        "enabled": bool(row["enabled"]),
    }


def _identity_fallback(identities):
    """
    What sign-in does when no identity branch is enabled: fall back to the one
    directory named in the environment. Worth saying on the page, because an
    empty list otherwise looks like nobody can sign in, when in fact the lookup
    has quietly gone somewhere else.
    """
    if any(b["enabled"] for b in identities):
        return None
    branch = identity.env_branch()
    return {"base_dn": branch["base_dn"], "user_filter": branch["user_filter"],
            "mock": ldap_client.USE_MOCK}


def _resolver_summary(configured=None):
    """
    How this deployment turns a provider identity into a directory entry.

    Read-only: resolvers are deployment configuration, like the admin group,
    and this application does not get to rewrite the rules about who may sign
    in to it.
    """
    try:
        specs = (configured or identity.configured_resolvers)()
    except config.ConfigError as e:
        return [{"strategy": "misconfigured", "detail": str(e)}]
    summary = []
    for spec in specs:
        detail = ""
        if spec["strategy"] == "dn":
            detail = f"the {spec['claim']} claim, taken as a DN"
        elif spec["strategy"] == "email":
            detail = ", ".join(spec.get("attributes") or identity.DEFAULT_EMAIL_ATTRIBUTES)
        elif spec["strategy"] == "attribute":
            detail = f"{spec['attribute']} = the {spec['claim']} claim"
        elif spec["strategy"] == "template":
            detail = spec["dn"]
        elif spec["strategy"] == "python":
            detail = spec["handler"]
        elif spec["strategy"] == "command":
            detail = " ".join(spec["command"])
        summary.append({"strategy": spec["strategy"], "detail": detail})
    return summary


def _remote_user_summary():
    """REMOTE_USER sign-in as configured, or None when it is off."""
    cfg = config.current()
    if not cfg.remote_user:
        return None
    return {
        "header": cfg.remote_user_header,
        "trusted_proxies": [str(n) for n in cfg.remote_user_trusted_proxies],
        "pattern": cfg.remote_user_pattern.pattern if cfg.remote_user_pattern else None,
        "resolvers": _resolver_summary(identity.configured_remote_user_resolvers),
    }


def _all_folders(conn):
    return [r for r in store._rows(
        conn, "SELECT * FROM expression_node WHERE kind = ? ORDER BY path", (store.FOLDER,))]


def _unpublished_expressions(conn):
    """Saved expressions with no output location covering them."""
    covered = set()
    for entry in store.publication_plan(conn):
        covered.update(n["id"] for n in entry["expressions"])
    out = []
    for row in store._rows(
            conn, "SELECT * FROM expression_node WHERE kind = ? ORDER BY path", (store.EXPRESSION,)):
        if row["id"] not in covered:
            out.append({"id": row["id"], "path": store.node_path_names(conn, row)})
    return out


@app.post("/api/admin/servers")
def api_admin_add_server():
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    for field in ("name", "uri"):
        if not (body.get(field) or "").strip():
            return jsonify({"error": f"{field} is required"}), 400
    server_id = store.add_server(
        conn, principal, body["name"].strip(), body["uri"].strip(),
        bind_dn=(body.get("bind_dn") or "").strip() or None,
        bind_password_env=(body.get("bind_password_env") or "").strip() or None,
        start_tls=bool(body.get("start_tls")))
    conn.commit()
    return jsonify({"id": server_id}), 201


@app.put("/api/admin/servers/<int:server_id>")
def api_admin_update_server(server_id):
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    fields = {}
    for key in ("name", "uri", "bind_dn", "bind_password_env"):
        if key in body:
            fields[key] = (body[key] or "").strip() or None
    if "start_tls" in body:
        fields["start_tls"] = bool(body["start_tls"])
    store.update_server(conn, principal, server_id, **fields)
    conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/servers/<int:server_id>")
def api_admin_delete_server(server_id):
    principal = _require_admin_request()
    conn = get_conn()
    store.delete_server(conn, principal, server_id,
                        force=request.args.get("force") == "1")
    conn.commit()
    return jsonify({"ok": True})


@app.post("/api/admin/source-branches")
def api_admin_add_source_branch():
    """Body: {server_id, base_dn, label}"""
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    for field in ("base_dn", "label"):
        if not (body.get(field) or "").strip():
            return jsonify({"error": f"{field} is required"}), 400
    if body.get("server_id") is None:
        return jsonify({"error": "server_id is required"}), 400

    branch_id = store.add_source_branch(conn, principal, body["server_id"],
                                        body["base_dn"].strip(), body["label"].strip())
    conn.commit()
    return jsonify({"id": branch_id}), 201


@app.put("/api/admin/source-branches/<int:branch_id>")
def api_admin_update_source_branch(branch_id):
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    store.update_source_branch(conn, principal, branch_id, (body.get("label") or "").strip())
    conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/source-branches/<int:branch_id>")
def api_admin_delete_source_branch(branch_id):
    principal = _require_admin_request()
    conn = get_conn()
    store.delete_source_branch(conn, principal, branch_id)
    conn.commit()
    return jsonify({"ok": True})


@app.post("/api/admin/identity-branches")
def api_admin_add_identity_branch():
    """Body: {server_id, base_dn, label, user_filter?, enabled?}"""
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    for field in ("base_dn", "label"):
        if not (body.get(field) or "").strip():
            return jsonify({"error": f"{field} is required"}), 400
    if body.get("server_id") is None:
        return jsonify({"error": "server_id is required"}), 400

    branch_id = store.add_identity_branch(
        conn, principal, body["server_id"], body["base_dn"].strip(),
        body["label"].strip(), (body.get("user_filter") or "").strip() or None,
        enabled=body.get("enabled", True))
    conn.commit()
    return jsonify({"id": branch_id}), 201


@app.put("/api/admin/identity-branches/<int:branch_id>")
def api_admin_update_identity_branch(branch_id):
    """Body: {label?, user_filter?, enabled?}"""
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    fields = {}
    if "label" in body:
        fields["label"] = (body.get("label") or "").strip()
    if "user_filter" in body:
        fields["user_filter"] = (body.get("user_filter") or "").strip() or None
    if "enabled" in body:
        fields["enabled"] = bool(body["enabled"])
    store.update_identity_branch(conn, principal, branch_id, **fields)
    conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/identity-branches/<int:branch_id>")
def api_admin_delete_identity_branch(branch_id):
    principal = _require_admin_request()
    conn = get_conn()
    store.delete_identity_branch(conn, principal, branch_id)
    conn.commit()
    return jsonify({"ok": True})


@app.get("/api/admin/identity-branches/<int:branch_id>/users")
def api_admin_identity_branch_users(branch_id):
    """
    Who this branch would find, and how many.

    The quickest way to tell a base DN that is right from one that is a level
    off — which otherwise shows up as people being unable to sign in.
    """
    _require_admin_request()
    conn = get_conn()
    row = store.get_identity_branch(conn, branch_id)
    server = store.get_server(conn, row["server_id"])
    branch = {"base_dn": row["base_dn"], "user_filter": row["user_filter"]}
    users = ldap_client.list_users_in(branch, dict(server))
    return jsonify({"count": len(users), "users": users[:25]})


@app.get("/api/admin/publish/preview")
def api_admin_publish_preview():
    """
    A dry run: what a publishing run would change, without changing it.

    `location_id` narrows it to one location. Reads every source group involved,
    so it is not cheap — but it is the only way to see the consequences of a
    change to an expression before a directory feels them.
    """
    _require_admin_request()
    conn = get_conn()
    location_id = request.args.get("location_id", type=int)
    return jsonify(publish.preview(conn, location_id=location_id))


@app.post("/api/admin/publish")
def api_admin_publish():
    """
    Publish for real. Body: {location_id?, allow_bulk_delete?}

    Each location is leased, so a run started elsewhere is skipped rather than
    duplicated, and a failure against one does not stop the rest. Deleting
    implausibly much is refused until asked for a second time — see
    publish.MAX_DELETES.
    """
    _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    result = publish.apply(
        conn,
        location_id=body.get("location_id"),
        allow_bulk_delete=bool(body.get("allow_bulk_delete")),
    )
    conn.commit()
    return jsonify(result)


@app.get("/api/admin/output-locations/<int:location_id>/runs")
def api_admin_run_history(location_id):
    """Recent publishing attempts against one location."""
    _require_admin_request()
    conn = get_conn()
    store.get_output_location(conn, location_id)
    return jsonify({"runs": [_run_json(r) for r in store.run_history(conn, location_id)]})


@app.delete("/api/admin/output-locations/<int:location_id>/lease")
def api_admin_break_lease(location_id):
    """
    Release a location held by a run that is not going to finish.

    A last resort: leases expire on their own, so this is for a worker that is
    wedged rather than dead, and breaking it while that worker is still alive
    would allow two writers at once.
    """
    principal = _require_admin_request()
    conn = get_conn()
    broken = store.break_lease(conn, principal, location_id)
    conn.commit()
    return jsonify({"broken": broken})


@app.post("/api/admin/output-locations")
def api_admin_add_output_location():
    """
    Body: {node_id, server_id, base_dn, label}

    Sends a folder of the published set tree to a place in a directory. A folder
    may have several; a folder nested inside one that already has locations
    takes over its own subtree rather than adding to them.
    """
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    for field in ("base_dn", "label"):
        if not (body.get(field) or "").strip():
            return jsonify({"error": f"{field} is required"}), 400
    for field in ("node_id", "server_id"):
        if body.get(field) is None:
            return jsonify({"error": f"{field} is required"}), 400

    location_id = store.add_output_location(
        conn, principal, body["node_id"], body["server_id"],
        body["base_dn"].strip(), body["label"].strip(),
        bind_dn=(body.get("bind_dn") or "").strip() or None,
        bind_password_env=(body.get("bind_password_env") or "").strip() or None)
    if body.get("publish_interval_seconds"):
        store.set_publish_schedule(conn, principal, location_id,
                                   interval_seconds=body["publish_interval_seconds"])
    conn.commit()
    return jsonify({"id": location_id}), 201


@app.put("/api/admin/output-locations/<int:location_id>")
def api_admin_update_output_location(location_id):
    """
    Body: {label?, bind_dn?, bind_password_env?, publish_interval_seconds?, paused?}

    An empty bind_dn hands writing back to the server's own credentials; a null
    interval stops the location being published on a schedule at all, leaving it
    to be run by hand.
    """
    principal = _require_admin_request()
    conn = get_conn()
    body = request.get_json(force=True, silent=True) or {}
    kwargs = {}
    if "label" in body:
        kwargs["label"] = (body["label"] or "").strip()
    for key in ("bind_dn", "bind_password_env"):
        if key in body:
            kwargs[key] = (body[key] or "").strip() or None
    if kwargs:
        store.update_output_location(conn, principal, location_id, **kwargs)

    schedule = {}
    if "publish_interval_seconds" in body:
        schedule["interval_seconds"] = body["publish_interval_seconds"] or None
    if "paused" in body:
        schedule["paused"] = bool(body["paused"])
    if schedule:
        store.set_publish_schedule(conn, principal, location_id, **schedule)

    conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/output-locations/<int:location_id>")
def api_admin_delete_output_location(location_id):
    principal = _require_admin_request()
    conn = get_conn()
    store.delete_output_location(conn, principal, location_id)
    conn.commit()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Impersonation
# ---------------------------------------------------------------------------

@app.get("/api/users")
def api_users():
    """Directory users, for the impersonation picker. Administrative."""
    principal = auth.real_principal()
    if not principal.is_admin:
        raise store.PermissionDenied("Only administrators may list directory users")
    return jsonify({"users": identity.list_users(get_conn())})


@app.post("/api/impersonate")
def api_impersonate():
    """Body: {"user_dn": "..."} — act as another user."""
    body = request.get_json(force=True, silent=True) or {}
    auth.start_impersonating(body.get("user_dn"))
    return jsonify({"ok": True, "session": auth.session_summary()})


@app.delete("/api/impersonate")
def api_stop_impersonating():
    auth.stop_impersonating()
    return jsonify({"ok": True, "session": auth.session_summary()})


# ---------------------------------------------------------------------------
# Source groups and expression preview (unchanged behaviour)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Leaf picker: search and browse
# ---------------------------------------------------------------------------
#
# Both endpoints are bounded and permission-filtered on this side. The browser
# never receives the whole directory, and never decides what may be seen.

def _server_dict(row):
    return {"uri": row["uri"], "bind_dn": row["bind_dn"],
            "bind_password_env": row["bind_password_env"], "start_tls": row["start_tls"]}


# --- canonical-name paths ---------------------------------------------------
#
# A DN reads most-significant-last and repeats its attribute names:
#
#     cn=platform,ou=eng,ou=groups,dc=example,dc=com
#
# Active Directory's canonicalName says the same thing the way people say it:
#
#     example.com/groups/eng/platform
#
# The search box accepts that form. Attribute names may be dropped, any suffix
# of the path will do, and the segments need not be contiguous — so all of
# "eng/platform", "groups/eng/platform", "ou=eng/cn=platform" and
# "example.com/platform" find the same group. A trailing slash drops the leaf
# requirement, so "eng/" means everything underneath ou=eng.


def canonical_segments(dn):
    """
    ['example.com', 'groups', 'eng', 'platform'] for a DN.

    Domain components collapse into one dotted segment the way AD shows them;
    everything else keeps its own segment, reversed into most-significant-first
    order with the attribute names dropped.
    """
    values, domain_parts = [], []
    for rdn in [r.strip() for r in str(dn).split(",") if r.strip()]:
        attr, _, value = rdn.partition("=")
        if attr.strip().lower() == "dc":
            domain_parts.append(value.strip())
        else:
            values.append(value.strip())
    segments = list(reversed(values))
    return ([".".join(domain_parts)] if domain_parts else []) + segments


def _segment_score(candidate, token):
    """How one path segment matches one typed segment; None for no match."""
    c, t = candidate.lower(), token.lower()
    if c == t:
        return 0
    if c.startswith(t):
        return 1
    if re.search(r"\b" + re.escape(t), c):
        return 2
    if t in c:
        return 3
    return None


def parse_path_query(query):
    """
    Split a slash query into (ancestor tokens, leaf token).

    'attr=' is stripped from each segment, so 'ou=eng/cn=plat' and 'eng/plat'
    are the same query. A trailing slash yields a leaf of None, meaning
    "anything under here".
    """
    raw = [p.strip() for p in query.split("/")]
    parts = [(p.partition("=")[2].strip() if "=" in p else p) for p in raw]
    trailing = bool(parts) and parts[-1] == ""
    parts = [p for p in parts if p]
    if not parts:
        return None, None
    if trailing:
        return parts, None
    return parts[:-1], parts[-1]


def _canonical_path_score(segments, query):
    """
    Score a candidate against a slash query, or None if it does not match.

    Ancestor tokens must appear in order but need not be adjacent, which is
    what lets a short suffix of a long path work. The rank comes from how the
    final token meets the leaf name, matching the whole-word search below.
    """
    if not segments:
        return None
    ancestors, leaf_token = parse_path_query(query)
    if ancestors is None:
        return None

    if leaf_token is None:
        leaf_score = 4                      # "everything under here"
    else:
        leaf_score = _segment_score(segments[-1], leaf_token)
        if leaf_score is None:
            return None

    # Only the segments above the leaf can satisfy ancestor tokens, so "plat/"
    # does not match the platform group itself.
    pool, i = segments[:-1], 0
    for token in ancestors:
        matched = False
        while i < len(pool):
            found = _segment_score(pool[i], token) is not None
            i += 1
            if found:
                matched = True
                break
        if not matched:
            return None
    return leaf_score


def _match_score(name, path, query, segments=None):
    """
    How well one candidate matches, lower being better, or None for no match.

    A query containing '/' is read as a canonical-name path. Otherwise every
    whitespace-separated token has to appear somewhere in the name or the path,
    so "eng contract" finds a contractors group under eng. Either way the rank
    comes from how the leading token meets the *name*, which is what the reader
    is looking at.
    """
    if not query:
        return 5
    if "/" in query:
        return _canonical_path_score(segments or [], query)

    hay_name = name.lower()
    hay_all = f"{name} {path}".lower()
    tokens = query.lower().split()
    if not all(t in hay_all for t in tokens):
        return None
    first = tokens[0]
    if hay_name == first:
        return 0
    if hay_name.startswith(first):
        return 1
    if re.search(r"\b" + re.escape(first), hay_name):
        return 2
    if first in hay_name:
        return 3
    return 4


def directory_term(query):
    """
    The part of a query worth sending to the directory.

    A path query like 'eng/platform' would match nothing as an LDAP substring
    filter, so only the leaf token goes to the server and the ancestors are
    applied here afterwards.
    """
    if "/" not in query:
        return query
    _, leaf = parse_path_query(query)
    return leaf or ""


def _relative_path(dn, base_dn):
    """
    'eng' — where a group sits inside its source branch, in the same slash form
    the search box accepts, so the results show you what you could have typed.
    """
    if not dn.lower().endswith(base_dn.lower()):
        return ""
    remainder = dn[: max(0, len(dn) - len(base_dn) - 1)]
    rdns = [p.strip() for p in remainder.split(",")[1:] if p.strip()]
    values = [r.partition("=")[2].strip() or r for r in rdns]
    return " / ".join(reversed(values))


def _search_groups(conn, principal, query, limit):
    """Matching source groups from every source branch this principal can read."""
    results = []
    term = directory_term(query)
    for branch in store.readable_source_branches(conn, principal):
        server = _server_dict(store.get_server(conn, branch["server_id"]))
        try:
            found = ldap_client.search_groups(term, branch["base_dn"], limit=limit, server=server)
        except Exception as e:
            app.logger.warning("group search failed on %s: %s", branch["label"], e)
            continue
        for g in found:
            # A branch-level grant may still be narrowed to a subtree, so each
            # hit is checked rather than assumed.
            if not store.can_read_source_dn(conn, principal, g["dn"]):
                continue
            path = _relative_path(g["dn"], branch["base_dn"])
            score = _match_score(g["name"], path, query, canonical_segments(g["dn"]))
            if score is None:
                continue
            results.append({
                "kind": "group", "dn": g["dn"], "name": g["name"],
                "path": path, "source": branch["label"],
                "member_count": g.get("member_count"),
                "_score": score,
            })
    return results


def _search_expressions(conn, principal, query, limit, for_node):
    """Matching saved expressions, minus anything that would be circular."""
    forbidden = (store.forbidden_reference_targets(conn, for_node)
                 if for_node is not None else set())
    results = []
    for node_id, entry in store.accessible_expression_index(conn, principal).items():
        row = entry["row"]
        if row["kind"] != store.EXPRESSION or node_id in forbidden:
            continue
        path = " / ".join(entry["path_names"][:-1])
        # An expression's canonical path is simply the folders it sits in — the
        # same shape a group's DN gives, with no container above it.
        score = _match_score(row["name"], path, query, entry["path_names"])
        if score is None:
            continue
        results.append({
            "kind": "expression", "node_id": node_id, "name": row["name"],
            "path": path, "source": SET_TREE_LABEL,
            "access": entry["access"], "description": row["description"],
            "_score": score,
        })
    return results


@app.get("/api/search")
def api_search():
    """
    Leaves this principal may add, ranked. Query params:

      q          search text; empty returns the first page of everything
      kind       'all' (default), 'group' or 'expression'
      for_node   the expression being edited, so its cycle-forming
                 references are left out of the results
      limit      capped server-side
    """
    conn, principal = get_conn(), current_principal()
    query = (request.args.get("q") or "").strip()
    kind = request.args.get("kind", "all")
    for_node = request.args.get("for_node", type=int)
    limit = max(1, min(request.args.get("limit", default=50, type=int),
                       ldap_client.MAX_SEARCH_LIMIT))

    # Ask each source for one more than we intend to show. Capping at the source
    # would make truncation undetectable — the page would always look complete.
    results = []
    if kind in ("all", "group"):
        results += _search_groups(conn, principal, query, limit + 1)
    if kind in ("all", "expression"):
        results += _search_expressions(conn, principal, query, limit + 1, for_node)

    results.sort(key=lambda r: (r["_score"], r["name"].lower()))
    truncated = len(results) > limit
    for r in results:
        r.pop("_score", None)
    return jsonify({"results": results[:limit], "truncated": truncated, "query": query})


@app.get("/api/browse")
def api_browse():
    """
    One level of the browse tree.

    `node` is an opaque id from a previous response — 'src:<branch>:<dn>' or
    'exp::<node_id>'. Without it, the roots are returned: one per readable
    source branch, plus the published set tree.
    """
    conn, principal = get_conn(), current_principal()
    node = request.args.get("node")

    if not node:
        roots = []
        for b in store.readable_source_branches(conn, principal):
            roots.append({"id": f"src:{b['id']}:{b['base_dn']}", "name": b["label"],
                          "type": "container", "source": b["label"], "expandable": True})
        if store.accessible_expression_index(conn, principal):
            roots.append({"id": "exp::", "name": SET_TREE_LABEL, "type": "container",
                          "source": SET_TREE_LABEL, "expandable": True})
        return jsonify({"children": roots})

    scope, _, rest = node.partition(":")
    branch_id, _, target = rest.partition(":")

    if scope == "src":
        branch = store.get_source_branch(conn, int(branch_id))
        if not store.source_access(conn, principal, branch["id"]):
            raise store.PermissionDenied("You cannot read that source branch")
        if not store.can_read_source_dn(conn, principal, target) and target != branch["base_dn"]:
            raise store.PermissionDenied("You cannot read that part of the directory")
        server = _server_dict(store.get_server(conn, branch["server_id"]))
        level = ldap_client.list_children(target, server=server)
        children = [{"id": f"src:{branch['id']}:{c['dn']}", "name": c["name"],
                     "type": "container", "expandable": True} for c in level["containers"]]
        children += [{"id": f"src:{branch['id']}:{g['dn']}", "name": g["name"],
                      "type": "group", "dn": g["dn"], "member_count": g["member_count"],
                      "source": branch["label"], "expandable": False}
                     for g in level["groups"]
                     if store.can_read_source_dn(conn, principal, g["dn"])]
        return jsonify({"children": children})

    if scope == "exp":
        index = store.accessible_expression_index(conn, principal)
        parent_id = int(target) if target else None
        forbidden = set()
        for_node = request.args.get("for_node", type=int)
        if for_node is not None:
            forbidden = store.forbidden_reference_targets(conn, for_node)
        children = []
        for node_id, entry in index.items():
            row = entry["row"]
            if row["parent_id"] != parent_id:
                continue
            if row["kind"] == store.EXPRESSION and node_id in forbidden:
                continue
            children.append({
                "id": f"exp::{node_id}", "name": row["name"],
                "type": "folder" if row["kind"] == store.FOLDER else "expression",
                "node_id": node_id, "source": SET_TREE_LABEL,
                "expandable": row["kind"] == store.FOLDER,
                # Lets the browser show the permissions control only where the
                # server would actually allow a change.
                "access": entry["access"],
            })
        children.sort(key=lambda c: (c["type"] != "folder", c["name"].lower()))
        return jsonify({"children": children})

    raise store.Conflict(f"Unknown browse scope: {scope!r}")


@app.post("/api/leaves/resolve")
def api_resolve_leaves():
    """
    Re-check a list of remembered leaves and return the ones still usable.

    The browser keeps a recently-used list, which can go stale: a group may be
    removed, an expression deleted, a permission revoked, or a reference may
    have become circular. Recents are therefore resolved here rather than
    trusted, so a stale entry disappears instead of failing on use.
    """
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    items = body.get("items") or []
    for_node = body.get("for_node")

    wanted_dns = {i.get("dn") for i in items if i.get("kind") == "group" and i.get("dn")}
    wanted_nodes = {i.get("node_id") for i in items if i.get("kind") == "expression"}

    resolved = {}
    for branch in store.readable_source_branches(conn, principal):
        server = _server_dict(store.get_server(conn, branch["server_id"]))
        for dn in list(wanted_dns):
            if not store.dn_within(dn, branch["base_dn"]):
                continue
            if not store.can_read_source_dn(conn, principal, dn):
                continue
            try:
                found = ldap_client.group_display(dn, server=server)
            except Exception:
                continue
            if found:
                resolved[("group", dn)] = {
                    "kind": "group", "dn": dn, "name": found["name"],
                    "path": _relative_path(dn, branch["base_dn"]),
                    "source": branch["label"], "member_count": found.get("member_count"),
                }

    if wanted_nodes:
        forbidden = (store.forbidden_reference_targets(conn, for_node)
                     if for_node is not None else set())
        index = store.accessible_expression_index(conn, principal)
        for node_id in wanted_nodes:
            entry = index.get(node_id)
            if entry is None or entry["row"]["kind"] != store.EXPRESSION or node_id in forbidden:
                continue
            resolved[("expression", node_id)] = {
                "kind": "expression", "node_id": node_id, "name": entry["row"]["name"],
                "path": " / ".join(entry["path_names"][:-1]),
                "source": SET_TREE_LABEL,
                "access": entry["access"],
            }

    # Preserve the order the caller sent, which is most-recent-first.
    out = []
    for item in items:
        key = ("group", item.get("dn")) if item.get("kind") == "group" else ("expression", item.get("node_id"))
        if key in resolved:
            out.append(resolved.pop(key))
    return jsonify({"items": out})


@app.post("/api/preview")
def api_preview():
    """
    Body: {"tree": <expression tree>}
    Returns the compiled LDAP filter, the resolved member list (computed
    directly in Python from real group membership), and a count.

    Source groups are checked against the caller's read grants exactly as a
    save would check them, and references to saved expressions are expanded
    through the store, where each expansion is an authorised read — so a
    preview can never show membership the caller could not have read directly.
    """
    body = request.get_json(force=True, silent=True) or {}
    tree = body.get("tree")
    if not tree:
        return jsonify({"error": "Missing 'tree' in request body"}), 400

    conn, principal = get_conn(), current_principal()
    try:
        set_expr.validate_structure(tree)
    except set_expr.ExprError as e:
        return jsonify({"error": f"Not a valid set expression: {e}"}), 400
    store.validate_expression_sources(conn, principal, tree)
    resolve = store.resolver_for(conn, principal)

    try:
        ldap_filter = set_expr.compile_filter(tree, resolve)
    except set_expr.ExprError as e:
        return jsonify({"error": f"Could not compile filter: {e}"}), 400

    try:
        member_dns = set_expr.evaluate(tree, ldap_client.group_members, resolve)
    except set_expr.ExprError as e:
        return jsonify({"error": f"Could not evaluate expression: {e}"}), 400
    except store.StoreError:
        raise
    except Exception as e:
        return jsonify({"error": f"LDAP lookup failed: {e}"}), 502

    members = [ldap_client.member_display(dn) for dn in sorted(member_dns)]

    return jsonify({
        "filter": ldap_filter,
        "member_count": len(members),
        "members": members,
    })


@app.post("/api/expressions/validate")
def api_validate_expression():
    """
    Body: {"expression": <tree>, "node_id": <id being edited, optional>}

    The same checks the save would run, without saving. The browser calls this
    as an expression is built so a problem surfaces immediately.
    """
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    expr = body.get("expression")
    if not expr:
        return jsonify({"error": "Missing 'expression'"}), 400
    try:
        set_expr.validate_structure(expr)
    except set_expr.ExprError as e:
        return jsonify({"ok": False, "error": str(e)}), 200

    try:
        store.validate_expression_sources(conn, principal, expr)
        store.validate_expression_references(conn, principal, expr, node_id=body.get("node_id"))
    except store.StoreError as e:
        return jsonify({"ok": False, "error": str(e)}), 200
    return jsonify({"ok": True})


@app.get("/api/nodes/<int:node_id>/dependents")
def api_node_dependents(node_id):
    """Which saved expressions read this one — what an edit here would affect."""
    conn, principal = get_conn(), current_principal()
    store.require_expression_access(conn, principal, node_id, store.READ)
    ids = store.dependents_closure(conn, node_id)
    names = []
    for nid in sorted(ids):
        row = store._node_or_none(conn, nid)
        if row is not None and store.expression_access(conn, principal, nid):
            names.append({"id": row["id"], "name": row["name"]})
    return jsonify({"dependents": names, "count": len(ids)})


# ---------------------------------------------------------------------------
# Saved expressions
# ---------------------------------------------------------------------------

def _branch_json(row):
    return {
        "id": row["id"],
        "server_id": row["server_id"],
        "base_dn": row["base_dn"],
        "label": row["label"],
    }


@app.get("/api/branches")
def api_branches():
    conn, principal = get_conn(), current_principal()
    sources = [_branch_json(b) for b in store.readable_source_branches(conn, principal)]
    return jsonify({"sources": sources, "set_tree": SET_TREE_LABEL,
                    "is_admin": principal.is_admin})


@app.get("/api/save-locations")
def api_save_locations():
    """
    Places this principal may save an expression, searchable by the same
    canonical path syntax the leaf picker accepts.

    Only folders are offered — an expression cannot contain another node — and
    only ones the principal can write to. A branch root appears only for an
    administrator, matching who create_folder would actually let create there.
    """
    conn, principal = get_conn(), current_principal()
    query = (request.args.get("q") or "").strip()
    limit = max(1, min(request.args.get("limit", default=50, type=int),
                       ldap_client.MAX_SEARCH_LIMIT))

    locations = []
    if principal.is_admin:
        # The top of the tree, where only an administrator may create.
        locations.append({"segments": [], "label": SET_TREE_LABEL, "path": ""})

    for entry in store.accessible_expression_index(conn, principal).values():
        row = entry["row"]
        if row["kind"] != store.FOLDER or entry["access"] != store.WRITE:
            continue
        names = entry["path_names"]
        locations.append({
            "segments": names,
            "label": " / ".join([SET_TREE_LABEL] + names),
            "path": " / ".join(names),
        })

    scored = []
    for loc in locations:
        leaf = loc["segments"][-1] if loc["segments"] else SET_TREE_LABEL
        segments = [SET_TREE_LABEL] + loc["segments"]
        score = _match_score(leaf, loc["path"], query, segments)
        if score is None:
            continue
        scored.append((score, loc["label"].lower(), loc))
    scored.sort(key=lambda s: (s[0], s[1]))

    return jsonify({"locations": [loc for _, _, loc in scored[:limit]],
                    "truncated": len(scored) > limit})


@app.get("/api/tree")
def api_tree():
    conn, principal = get_conn(), current_principal()
    return jsonify({"tree": store.visible_tree(conn, principal)})


@app.post("/api/nodes")
def api_create_node():
    """
    Body: {kind, name, parent_id? | folder_path?, expression?, owner_dn?, description?}

    `folder_path` is a list of folder names from the top of the tree — the same
    hierarchy the location picker shows. Any that do not exist yet are created
    on the way down, so saving into a new area is one action rather than
    "make the folder, then come back and save". Every folder created goes
    through the usual permission check, and the whole walk shares this
    request's transaction, so a refusal part-way leaves nothing behind.
    """
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    kind = body.get("kind", store.EXPRESSION)
    name = (body.get("name") or "").strip()
    if not name:
        return jsonify({"error": "A name is required"}), 400

    parent_id = body.get("parent_id")
    if body.get("folder_path") is not None:
        parent_id = store.resolve_folder_path(
            conn, principal, body["folder_path"], create=True)

    if body.get("owner_dn"):
        _require_real_owner(body["owner_dn"])
    common = dict(parent_id=parent_id, owner_dn=body.get("owner_dn"),
                  description=body.get("description"))
    if kind == store.FOLDER:
        node_id = store.create_folder(conn, principal, name, **common)
    else:
        node_id = store.create_expression(conn, principal, name,
                                          body.get("expression"), **common)
    conn.commit()
    return jsonify({"id": node_id}), 201


@app.get("/api/nodes/<int:node_id>")
def api_get_node(node_id):
    conn, principal = get_conn(), current_principal()
    node = store.get_node(conn, node_id)
    store.require_expression_access(conn, principal, node_id, store.READ)
    return jsonify({
        "id": node["id"],
        "parent_id": node["parent_id"],
        "name": node["name"],
        "kind": node["kind"],
        "owner_dn": node["owner_dn"],
        "description": node["description"],
        "expression": store.node_expression(conn, principal, node_id),
        "updated_at": node["updated_at"],
    })


@app.put("/api/nodes/<int:node_id>")
def api_update_node(node_id):
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    if "owner_dn" in body:
        _require_real_owner(body["owner_dn"])
    store.update_expression(conn, principal, node_id,
                            expr=body.get("expression"),
                            name=body.get("name"),
                            description=body.get("description"))
    if "owner_dn" in body:
        store.set_owner(conn, principal, node_id, body["owner_dn"])
    if "parent_id" in body:
        store.move_node(conn, principal, node_id, body["parent_id"])
    conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/nodes/<int:node_id>")
def api_delete_node(node_id):
    conn, principal = get_conn(), current_principal()
    store.delete_node(conn, principal, node_id)
    conn.commit()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

def _permission_json(row):
    return {
        "id": row["id"],
        "group_dn": row["group_dn"],
        "access": row["access"],
        "source_branch_id": row["source_branch_id"],
        "source_scope_dn": row["source_scope_dn"],
        "expression_node_id": row["expression_node_id"],
        "granted_by": row["granted_by"],
    }


@app.get("/api/permissions")
def api_list_permissions():
    conn, principal = get_conn(), current_principal()
    node_id = request.args.get("node_id", type=int)
    branch_id = request.args.get("source_branch_id", type=int)
    if node_id is not None:
        store.require_expression_access(conn, principal, node_id, store.READ)
    elif not principal.is_admin:
        raise store.PermissionDenied("Listing all permissions requires the administrative group")
    rows = store.list_permissions(conn, node_id=node_id, source_branch_id=branch_id)
    return jsonify({"permissions": [_permission_json(r) for r in rows]})


def _require_real_group(group_dn):
    """
    Refuse a grant to a group the directory does not have.

    Validated here rather than in store.py so the permission layer keeps no
    dependency on LDAP: the store enforces who may change what, and this
    enforces that the thing being named actually exists.
    """
    if not ldap_client.group_exists(group_dn):
        raise store.Conflict(
            f"No group named {group_dn} in the directory. A grant to a group that "
            "does not exist would match nobody and fail silently."
        )


def _require_real_owner(owner_dn):
    """
    Refuse an owner that is neither a person nor a group in the directory.

    An owner is shown to everyone who opens the node's access panel, admins
    included, so an unchecked one is arbitrary text planted in other people's
    pages as well as an ownership that matches nobody.
    """
    owner_dn = (owner_dn or "").strip() if isinstance(owner_dn, str) else None
    if not owner_dn or not (identity.user_exists(owner_dn) or ldap_client.group_exists(owner_dn)):
        raise store.Conflict(
            f"No person or group named {owner_dn} in the directory, so it cannot own anything."
        )


@app.get("/api/nodes/<int:node_id>/access")
def api_node_access(node_id):
    """
    Who has access to a node and where each grant comes from.

    Readable by anyone who can read the node — seeing who else has access is
    part of understanding a shared area — while every *change* below needs
    write.
    """
    conn, principal = get_conn(), current_principal()
    store.require_expression_access(conn, principal, node_id, store.READ)

    prov = store.access_provenance(conn, node_id)
    node = prov["node"]
    your_access = store.expression_access(conn, principal, node_id)

    def named(dn):
        return {"dn": dn, "name": rdn_value(dn)}

    return jsonify({
        "node": {
            "id": node["id"], "name": node["name"], "kind": node["kind"],
            "branch": SET_TREE_LABEL,
            "path": store.node_path_names(conn, node),
        },
        "owner": named(prov["owner_dn"]),
        "your_access": your_access,
        # Only write lets you change anything here; the panel greys itself out
        # rather than offering controls the server would refuse.
        "can_manage": your_access == store.WRITE,
        "is_admin": principal.is_admin,
        "granted_here": [{**g, **named(g["group_dn"])} for g in prov["granted_here"]],
        "inherited": [{**g, **named(g["group_dn"])} for g in prov["inherited"]],
        "ancestor_owners": [{**a, **named(a["owner_dn"])} for a in prov["ancestor_owners"]],
    })


@app.get("/api/directory/groups")
def api_directory_groups():
    """
    Groups to grant access to, searched across the whole directory.

    Broader than the leaf picker's search, which is limited to source branches
    the user may read — a grantee can be any group. Gated on being able to
    grant somewhere: write on `for_node`, or the administrative group when no
    node is named (which is the source-branch case).
    """
    conn, principal = get_conn(), current_principal()
    for_node = request.args.get("for_node", type=int)
    if for_node is not None:
        store.require_expression_access(conn, principal, for_node, store.WRITE)
    elif not principal.is_admin:
        raise store.PermissionDenied("Only administrators may browse directory groups")

    query = (request.args.get("q") or "").strip()
    limit = max(1, min(request.args.get("limit", default=25, type=int),
                       ldap_client.MAX_SEARCH_LIMIT))
    try:
        groups = ldap_client.search_all_groups(query, limit=limit)
    except Exception as e:
        app.logger.warning("directory group search failed: %s", e)
        return jsonify({"error": "Could not search the directory"}), 502
    return jsonify({"groups": groups})


@app.put("/api/permissions")
def api_set_permission():
    """
    Body: {group_dn, expression_node_id, access}

    Sets a group's access on one node, replacing whatever it had there. Needs
    write on the node, and the group must exist.
    """
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    group_dn = (body.get("group_dn") or "").strip()
    node_id = body.get("expression_node_id")
    if not group_dn or node_id is None:
        return jsonify({"error": "group_dn and expression_node_id are required"}), 400

    _require_real_group(group_dn)
    pid = store.set_expression_access(conn, principal, group_dn, node_id,
                                      body.get("access", store.READ))
    conn.commit()
    return jsonify({"id": pid})


@app.delete("/api/permissions")
def api_revoke_by_group():
    """Body: {group_dn, expression_node_id} — remove a grant made on this node."""
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    group_dn = (body.get("group_dn") or "").strip()
    node_id = body.get("expression_node_id")
    if not group_dn or node_id is None:
        return jsonify({"error": "group_dn and expression_node_id are required"}), 400
    store.revoke_expression_access(conn, principal, group_dn, node_id)
    conn.commit()
    return jsonify({"ok": True})


@app.post("/api/permissions")
def api_grant_permission():
    """Body: {group_dn, access, expression_node_id} or
             {group_dn, source_branch_id, source_scope_dn?}"""
    conn, principal = get_conn(), current_principal()
    body = request.get_json(force=True, silent=True) or {}
    group_dn = (body.get("group_dn") or "").strip()
    if not group_dn:
        return jsonify({"error": "group_dn is required"}), 400

    if body.get("expression_node_id") is not None:
        _require_real_group(group_dn)
        pid = store.grant_expression_access(conn, principal, group_dn,
                                            body["expression_node_id"],
                                            body.get("access", store.READ))
    elif body.get("source_branch_id") is not None:
        _require_real_group(group_dn)
        pid = store.grant_source_read(conn, principal, group_dn,
                                      body["source_branch_id"],
                                      body.get("source_scope_dn"))
    else:
        return jsonify({"error": "Give either expression_node_id or source_branch_id"}), 400
    conn.commit()
    return jsonify({"id": pid}), 201


@app.delete("/api/permissions/<int:permission_id>")
def api_revoke_permission(permission_id):
    conn, principal = get_conn(), current_principal()
    store.revoke_permission(conn, principal, permission_id)
    conn.commit()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

def seed_mock_directory():
    """
    Give the mock directory one source branch to read from, so a fresh checkout
    can actually build something. Only runs against the mock directory and only
    while the database has no servers in it.

    An identity branch is seeded alongside it, because sign-in has to find
    people somewhere and a developer should see the same arrangement a real
    deployment has rather than the unconfigured fallback.

    No output location is seeded: where evaluated groups get written is a real
    decision about a real directory, and guessing one would be worse than
    leaving the admin page to say there is nowhere yet.
    """
    if not ldap_client.USE_MOCK:
        return
    with db.session() as conn:
        if store.list_servers(conn):
            return
        admin = store.Principal.create("system", [config.current().admin_group])
        server = store.add_server(conn, admin, "mock", "ldap://mock.example.com")
        store.add_source_branch(conn, admin, server, "ou=groups,dc=example,dc=com", "Mock groups")
        store.add_identity_branch(conn, admin, server, "ou=people,dc=example,dc=com",
                                  "Mock people")


db.bootstrap()
seed_mock_directory()
auth.init_app(app)


if __name__ == "__main__":
    # PORT lets a launcher hand us a free port; 5050 stays the default for a
    # plain `python app.py`.
    app.run(debug=True, port=int(os.environ.get("PORT", 5050)))

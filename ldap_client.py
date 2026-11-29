"""
LDAP access layer.

Two modes, chosen by the LDAP_MOCK environment variable:

- LDAP_MOCK=1 (default): an in-memory fake directory so the app runs with
  zero setup. Good for trying the UI and understanding the data model.
- LDAP_MOCK=0: connects to a real LDAP/AD server using ldap3, configured
  via LDAP_URL / LDAP_BIND_DN / LDAP_BIND_PASSWORD / LDAP_BASE_DN.

Both modes expose the same three functions the rest of the app relies on:
  - list_groups()          -> [{"dn": ..., "name": ..., "member_count": ...}]
  - group_members(dn)      -> set of member DNs (strings)
  - member_display(dn)     -> {"dn": ..., "name": ..., "email": ...}
"""

import os

import config

USE_MOCK = os.environ.get("LDAP_MOCK", "1") != "0"


# ---------------------------------------------------------------------------
# Mock directory
# ---------------------------------------------------------------------------
# A small, deliberately overlapping org so union/intersect/minus produce
# visibly different results in the demo.

_MOCK_USERS = {
    "uid=alice,ou=people,dc=example,dc=com": {"name": "Alice Chen", "email": "alice@example.com"},
    "uid=bob,ou=people,dc=example,dc=com": {"name": "Bob Martinez", "email": "bob@example.com"},
    "uid=carla,ou=people,dc=example,dc=com": {"name": "Carla Ibrahim", "email": "carla@example.com"},
    "uid=dev1,ou=people,dc=example,dc=com": {"name": "Dev Patel", "email": "dev1@example.com"},
    "uid=erin,ou=people,dc=example,dc=com": {"name": "Erin Walsh", "email": "erin@example.com"},
    "uid=felix,ou=people,dc=example,dc=com": {"name": "Felix Novak", "email": "felix@example.com"},
    "uid=grace,ou=people,dc=example,dc=com": {"name": "Grace Kim", "email": "grace@example.com"},
    "uid=harish,ou=people,dc=example,dc=com": {"name": "Harish Rao", "email": "harish@example.com"},
    "uid=ivy,ou=people,dc=example,dc=com": {"name": "Ivy Thompson", "email": "ivy@example.com"},
    "uid=jon,ou=people,dc=example,dc=com": {"name": "Jon Baptiste", "email": "jon@example.com"},
}

_MOCK_GROUPS = {
    "cn=engineering,ou=groups,dc=example,dc=com": {
        "name": "engineering",
        "members": {
            "uid=alice,ou=people,dc=example,dc=com",
            "uid=bob,ou=people,dc=example,dc=com",
            "uid=carla,ou=people,dc=example,dc=com",
            "uid=dev1,ou=people,dc=example,dc=com",
            "uid=erin,ou=people,dc=example,dc=com",
        },
    },
    "cn=on-call,ou=groups,dc=example,dc=com": {
        "name": "on-call",
        "members": {
            "uid=bob,ou=people,dc=example,dc=com",
            "uid=erin,ou=people,dc=example,dc=com",
            "uid=felix,ou=people,dc=example,dc=com",
        },
    },
    "cn=contractors,ou=groups,dc=example,dc=com": {
        "name": "contractors",
        "members": {
            "uid=dev1,ou=people,dc=example,dc=com",
            "uid=grace,ou=people,dc=example,dc=com",
        },
    },
    "cn=managers,ou=groups,dc=example,dc=com": {
        "name": "managers",
        "members": {
            "uid=carla,ou=people,dc=example,dc=com",
            "uid=harish,ou=people,dc=example,dc=com",
        },
    },
    # The group named by GROUPTHINK_ADMIN_GROUP by default. It lives in the mock
    # directory like any other group so that signing in as one of its members is
    # what confers administrative rights — rather than the application handing
    # them out to whoever is running it.
    "cn=groupthink-admins,ou=groups,dc=example,dc=com": {
        "name": "groupthink-admins",
        "members": {
            "uid=alice,ou=people,dc=example,dc=com",
        },
    },
    # A couple of nested OUs, so the tree browser has something to browse. The
    # flat groups above keep their original DNs deliberately — saved expressions
    # reference them, and moving them would orphan those references.
    "cn=platform,ou=eng,ou=groups,dc=example,dc=com": {
        "name": "platform",
        "members": {
            "uid=alice,ou=people,dc=example,dc=com",
            "uid=dev1,ou=people,dc=example,dc=com",
        },
    },
    "cn=sre,ou=eng,ou=groups,dc=example,dc=com": {
        "name": "sre",
        "members": {
            "uid=bob,ou=people,dc=example,dc=com",
            "uid=erin,ou=people,dc=example,dc=com",
            "uid=felix,ou=people,dc=example,dc=com",
        },
    },
    "cn=finance,ou=corp,ou=groups,dc=example,dc=com": {
        "name": "finance",
        "members": {
            "uid=harish,ou=people,dc=example,dc=com",
            "uid=ivy,ou=people,dc=example,dc=com",
        },
    },
    "cn=legal,ou=corp,ou=groups,dc=example,dc=com": {
        "name": "legal",
        "members": {
            "uid=jon,ou=people,dc=example,dc=com",
        },
    },
    "cn=vpn-access,ou=groups,dc=example,dc=com": {
        "name": "vpn-access",
        "members": {
            "uid=alice,ou=people,dc=example,dc=com",
            "uid=bob,ou=people,dc=example,dc=com",
            "uid=carla,ou=people,dc=example,dc=com",
            "uid=erin,ou=people,dc=example,dc=com",
            "uid=grace,ou=people,dc=example,dc=com",
            "uid=harish,ou=people,dc=example,dc=com",
            "uid=ivy,ou=people,dc=example,dc=com",
            "uid=jon,ou=people,dc=example,dc=com",
        },
    },
}


def _mock_list_groups():
    return [
        {"dn": dn, "name": g["name"], "member_count": len(g["members"])}
        for dn, g in sorted(_MOCK_GROUPS.items(), key=lambda kv: kv[1]["name"])
    ]


def _mock_group_members(dn):
    g = _MOCK_GROUPS.get(dn)
    if not g:
        raise KeyError(f"Unknown group DN: {dn}")
    return set(g["members"])


def _mock_member_display(dn):
    u = _MOCK_USERS.get(dn, {})
    return {"dn": dn, "name": u.get("name", dn), "email": u.get("email", "")}


# ---------------------------------------------------------------------------
# Real LDAP backend (ldap3)
# ---------------------------------------------------------------------------

def _tls():
    """
    Certificate checking for every connection, ldaps:// and StartTLS alike.

    ldap3 accepts any certificate unless told otherwise, which would let anyone
    on the network path read the bind passwords and answer with group
    memberships of their choosing — and every permission here is a group
    membership. The system's trusted CAs are used, plus LDAP_CA_CERTS when a
    directory's certificate comes from a private CA.
    """
    import ssl
    from ldap3 import Tls

    return Tls(validate=ssl.CERT_REQUIRED,
               ca_certs_file=os.environ.get("LDAP_CA_CERTS") or None)


def _open_connection(uri, bind_dn, password, start_tls=False):
    from ldap3 import ALL, AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, Connection, Server

    # StartTLS has to happen before the bind, not after it: binding first sends
    # the password over the connection while it is still in clear text.
    return Connection(
        Server(uri, get_info=ALL, tls=_tls()),
        user=bind_dn,
        password=password,
        auto_bind=AUTO_BIND_TLS_BEFORE_BIND if start_tls else AUTO_BIND_NO_TLS,
    )


def _get_real_connection():
    return _open_connection(os.environ["LDAP_URL"],
                            os.environ.get("LDAP_BIND_DN"),
                            os.environ.get("LDAP_BIND_PASSWORD"))


def _real_list_groups():
    from ldap3 import SUBTREE

    conn = _get_real_connection()
    base_dn = os.environ["LDAP_BASE_DN"]
    group_filter = os.environ.get("LDAP_GROUP_FILTER", "(objectClass=groupOfNames)")
    conn.search(
        search_base=base_dn,
        search_filter=group_filter,
        search_scope=SUBTREE,
        attributes=["cn", "member"],
    )
    groups = []
    for entry in conn.entries:
        dn = entry.entry_dn
        name = str(entry.cn) if "cn" in entry else dn
        members = entry.member.values if "member" in entry else []
        groups.append({"dn": dn, "name": name, "member_count": len(members)})
    conn.unbind()
    return sorted(groups, key=lambda g: g["name"])


def _real_group_members(dn):
    from ldap3 import SUBTREE, BASE

    conn = _get_real_connection()
    conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE, attributes=["member"])
    if not conn.entries:
        raise KeyError(f"Unknown group DN: {dn}")
    entry = conn.entries[0]
    members = set(entry.member.values) if "member" in entry else set()
    conn.unbind()
    return members


def _real_member_display(dn):
    from ldap3 import BASE

    conn = _get_real_connection()
    conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE, attributes=["cn", "mail", "uid"])
    if not conn.entries:
        conn.unbind()
        return {"dn": dn, "name": dn, "email": ""}
    entry = conn.entries[0]
    name = str(entry.cn) if "cn" in entry else (str(entry.uid) if "uid" in entry else dn)
    email = str(entry.mail) if "mail" in entry else ""
    conn.unbind()
    return {"dn": dn, "name": name, "email": email}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def list_groups():
    return _mock_list_groups() if USE_MOCK else _real_list_groups()


def group_members(dn):
    return _mock_group_members(dn) if USE_MOCK else _real_group_members(dn)


def member_display(dn):
    return _mock_member_display(dn) if USE_MOCK else _real_member_display(dn)

# ---------------------------------------------------------------------------
# Scoped search and one-level browsing
# ---------------------------------------------------------------------------
#
# Everything below takes a base DN and a limit rather than returning the whole
# directory. A production directory holds far more groups than can be sent to a
# browser, and filtering client-side would put the permission decision in the
# wrong place, so the search and the size cap both belong here.

DEFAULT_SEARCH_LIMIT = 50
MAX_SEARCH_LIMIT = 200


def _dn_under(dn, base_dn):
    return config.dn_within(dn, base_dn)


def _rdn_of(dn):
    head = dn.split(",")[0]
    _, _, value = head.partition("=")
    return value.strip() or dn


def _connection_for(server=None):
    """
    A connection to one registered server, or to the single env-configured one.

    `server` is a plain dict (uri, bind_dn, bind_password_env, start_tls) taken
    from the ldap_server table. The password is read from the environment
    variable the row names — the table stores the name, never the secret.
    Only an allowed name is read (see config.bind_password), which also covers
    rows stored before that rule existed: they fail here rather than send
    whatever variable they name.
    """
    if server is None:
        return _get_real_connection()

    password = config.bind_password(server.get("bind_password_env"))
    return _open_connection(server["uri"], server.get("bind_dn"), password,
                            start_tls=bool(server.get("start_tls")))


def search_groups(query, base_dn, limit=DEFAULT_SEARCH_LIMIT, server=None):
    """
    Groups under `base_dn` whose name or DN matches `query`, capped at `limit`.

    An empty query returns the first `limit` groups in the subtree, which is
    what the picker shows before anything is typed.
    """
    limit = max(1, min(int(limit), MAX_SEARCH_LIMIT))

    if USE_MOCK:
        q = (query or "").strip().lower()
        out = []
        for dn, g in sorted(_MOCK_GROUPS.items(), key=lambda kv: kv[1]["name"]):
            if not _dn_under(dn, base_dn):
                continue
            if q and q not in g["name"].lower() and q not in dn.lower():
                continue
            out.append({"dn": dn, "name": g["name"], "member_count": len(g["members"])})
        return out[:limit]

    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    conn = _connection_for(server)
    base_filter = os.environ.get("LDAP_GROUP_FILTER", "(objectClass=groupOfNames)")
    if query and query.strip():
        safe = escape_filter_chars(query.strip())
        search_filter = f"(&{base_filter}(|(cn=*{safe}*)(description=*{safe}*)))"
    else:
        search_filter = base_filter

    conn.search(search_base=base_dn, search_filter=search_filter, search_scope=SUBTREE,
                attributes=["cn", "member"], size_limit=limit)
    groups = []
    for entry in conn.entries:
        members = entry.member.values if "member" in entry else []
        groups.append({
            "dn": entry.entry_dn,
            "name": str(entry.cn) if "cn" in entry else entry.entry_dn,
            "member_count": len(members),
        })
    conn.unbind()
    return sorted(groups, key=lambda g: g["name"].lower())[:limit]


def list_children(base_dn, server=None):
    """
    One level below `base_dn`: {"containers": [...], "groups": [...]}.

    One level at a time is what makes the tree affordable — a subtree search at
    the root would pull the whole directory back, which is the thing being
    avoided.
    """
    if USE_MOCK:
        base = base_dn.strip()
        containers, groups = {}, []
        for dn, g in _MOCK_GROUPS.items():
            if not _dn_under(dn, base) or dn.lower() == base.lower():
                continue
            remainder = dn[: len(dn) - len(base) - 1]        # strip ",base"
            parts = remainder.split(",")
            if len(parts) == 1:
                groups.append({"dn": dn, "name": g["name"], "member_count": len(g["members"])})
            else:
                child_dn = f"{parts[-1]},{base}"
                containers[child_dn] = _rdn_of(child_dn)
        return {
            "containers": [{"dn": dn, "name": name}
                           for dn, name in sorted(containers.items(), key=lambda kv: kv[1].lower())],
            "groups": sorted(groups, key=lambda g: g["name"].lower()),
        }

    from ldap3 import LEVEL

    conn = _connection_for(server)
    group_filter = os.environ.get("LDAP_GROUP_FILTER", "(objectClass=groupOfNames)")
    container_filter = os.environ.get(
        "LDAP_CONTAINER_FILTER", "(|(objectClass=organizationalUnit)(objectClass=container))")

    conn.search(search_base=base_dn, search_filter=container_filter,
                search_scope=LEVEL, attributes=["ou", "cn"])
    containers = [{"dn": e.entry_dn, "name": _rdn_of(e.entry_dn)} for e in conn.entries]

    conn.search(search_base=base_dn, search_filter=group_filter,
                search_scope=LEVEL, attributes=["cn", "member"])
    groups = []
    for e in conn.entries:
        members = e.member.values if "member" in e else []
        groups.append({"dn": e.entry_dn,
                       "name": str(e.cn) if "cn" in e else e.entry_dn,
                       "member_count": len(members)})
    conn.unbind()
    return {
        "containers": sorted(containers, key=lambda c: c["name"].lower()),
        "groups": sorted(groups, key=lambda g: g["name"].lower()),
    }


def search_all_groups(query, limit=DEFAULT_SEARCH_LIMIT, server=None):
    """
    Groups anywhere in the directory, for choosing who to grant access to.

    Deliberately *not* scoped to the source branches a user may read: a grantee
    can be any group in the directory, including ones that are never used as
    expression inputs. That makes this a broader lookup than search_groups, so
    the API gates it on being able to grant in the first place.
    """
    limit = max(1, min(int(limit), MAX_SEARCH_LIMIT))
    if USE_MOCK:
        q = (query or "").strip().lower()
        out = [{"dn": dn, "name": g["name"], "member_count": len(g["members"])}
               for dn, g in sorted(_MOCK_GROUPS.items(), key=lambda kv: kv[1]["name"])
               if not q or q in g["name"].lower() or q in dn.lower()]
        return out[:limit]

    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    conn = _connection_for(server)
    base_dn = os.environ["LDAP_BASE_DN"]
    base_filter = os.environ.get("LDAP_GROUP_FILTER", "(objectClass=groupOfNames)")
    if query and query.strip():
        safe = escape_filter_chars(query.strip())
        search_filter = f"(&{base_filter}(cn=*{safe}*))"
    else:
        search_filter = base_filter
    conn.search(search_base=base_dn, search_filter=search_filter, search_scope=SUBTREE,
                attributes=["cn"], size_limit=limit)
    groups = [{"dn": e.entry_dn, "name": str(e.cn) if "cn" in e else e.entry_dn}
              for e in conn.entries]
    conn.unbind()
    return sorted(groups, key=lambda g: g["name"].lower())[:limit]


def group_exists(dn):
    """
    Whether a DN names a real group — checked before a grant is stored.

    A grant to a group that does not exist matches nobody and fails silently,
    which is the worst way for a permission to be wrong.
    """
    if not dn:
        return False
    if USE_MOCK:
        # Compared the same way the permission layer compares DNs. Plain
        # lowercasing would reject 'cn=x, ou=y' — a valid spelling of a DN that
        # exists — as missing, which would block a legitimate grant.
        wanted = config.normalize_identifier(dn)
        return any(config.normalize_identifier(g) == wanted for g in _MOCK_GROUPS)

    from ldap3 import BASE

    try:
        conn = _connection_for(None)
        conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE,
                    attributes=["cn"])
        found = bool(conn.entries)
        conn.unbind()
        return found
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Output directories
# ---------------------------------------------------------------------------
#
# What a publishing run reads back in order to work out what has to change.
# Against the mock directory this is a plain dictionary, which starts empty —
# so a first dry run correctly reports that everything would be created, and a
# test can seed it to exercise updates and deletions.

CONTAINER = "container"
GROUP = "group"

_MOCK_OUTPUT = {}


def mock_output_reset(entries=None):
    """Replace the mock output directory. For tests and demonstration only."""
    _MOCK_OUTPUT.clear()
    for dn, entry in (entries or {}).items():
        _MOCK_OUTPUT[dn] = {"kind": entry["kind"], "members": set(entry.get("members") or ())}


def read_output_subtree(base_dn, server=None):
    """
    Everything under `base_dn`, as {dn: {"kind", "members"}}.

    Includes the base itself when it exists, because a run has to know whether
    it needs creating. Returns an empty mapping when the base is absent, which
    is the normal state before anything has been published.
    """
    if USE_MOCK:
        return {dn: {"kind": e["kind"], "members": set(e["members"])}
                for dn, e in _MOCK_OUTPUT.items() if _dn_under(dn, base_dn)}

    from ldap3 import SUBTREE

    conn = _connection_for(server)
    group_filter = os.environ.get("LDAP_GROUP_FILTER", "(objectClass=groupOfNames)")
    container_filter = os.environ.get(
        "LDAP_CONTAINER_FILTER", "(|(objectClass=organizationalUnit)(objectClass=container))")
    out = {}
    conn.search(search_base=base_dn, search_filter=container_filter,
                search_scope=SUBTREE, attributes=["ou", "cn"])
    for entry in conn.entries:
        out[entry.entry_dn] = {"kind": CONTAINER, "members": set()}
    conn.search(search_base=base_dn, search_filter=group_filter,
                search_scope=SUBTREE, attributes=["cn", "member"])
    for entry in conn.entries:
        members = set(entry.member.values) if "member" in entry else set()
        out[entry.entry_dn] = {"kind": GROUP, "members": members}
    conn.unbind()
    return out


class WriteError(Exception):
    """A write the directory refused."""


def _mock_parent_of(dn):
    parts = dn.split(",", 1)
    return parts[1].strip() if len(parts) == 2 else None


def _mock_require_parent(dn, base_dn):
    """
    The mock enforces what a real directory would: you cannot create an entry
    underneath something that does not exist.

    This is deliberately strict. Publishing has to create containers before
    their contents and delete contents before their containers, and a mock that
    quietly accepted any order would let an ordering bug through to the one
    place it would really hurt.
    """
    if dn == base_dn:
        return                                  # its parent is outside our area
    parent = _mock_parent_of(dn)
    if parent and parent not in _MOCK_OUTPUT:
        raise WriteError(f"Cannot create {dn}: {parent} does not exist")


def create_container(dn, base_dn, server=None):
    if USE_MOCK:
        _mock_require_parent(dn, base_dn)
        _MOCK_OUTPUT[dn] = {"kind": CONTAINER, "members": set()}
        return
    conn = _connection_for(server)
    try:
        if not conn.add(dn, "organizationalUnit", {"ou": _rdn_of(dn)}):
            raise WriteError(f"Could not create {dn}: {conn.result}")
    finally:
        conn.unbind()


def create_group(dn, members, base_dn, server=None):
    if USE_MOCK:
        _mock_require_parent(dn, base_dn)
        _MOCK_OUTPUT[dn] = {"kind": GROUP, "members": set(members)}
        return
    conn = _connection_for(server)
    try:
        attrs = {"cn": _rdn_of(dn), "member": sorted(members)}
        if not conn.add(dn, "groupOfNames", attrs):
            raise WriteError(f"Could not create {dn}: {conn.result}")
    finally:
        conn.unbind()


def set_group_members(dn, members, server=None):
    if USE_MOCK:
        if dn not in _MOCK_OUTPUT:
            raise WriteError(f"Cannot modify {dn}: it does not exist")
        _MOCK_OUTPUT[dn]["members"] = set(members)
        return
    from ldap3 import MODIFY_REPLACE

    conn = _connection_for(server)
    try:
        if not conn.modify(dn, {"member": [(MODIFY_REPLACE, sorted(members))]}):
            raise WriteError(f"Could not update {dn}: {conn.result}")
    finally:
        conn.unbind()


def delete_entry(dn, server=None):
    if USE_MOCK:
        if dn not in _MOCK_OUTPUT:
            raise WriteError(f"Cannot delete {dn}: it does not exist")
        children = [d for d in _MOCK_OUTPUT if d != dn and _dn_under(d, dn)]
        if children:
            raise WriteError(f"Cannot delete {dn}: it still contains {len(children)} entries")
        del _MOCK_OUTPUT[dn]
        return
    conn = _connection_for(server)
    try:
        if not conn.delete(dn):
            raise WriteError(f"Could not delete {dn}: {conn.result}")
    finally:
        conn.unbind()


def group_display(dn, server=None):
    """Name and member count for one group DN, or None if it is gone."""
    if USE_MOCK:
        g = _MOCK_GROUPS.get(dn)
        return None if g is None else {"dn": dn, "name": g["name"], "member_count": len(g["members"])}

    from ldap3 import BASE

    conn = _connection_for(server)
    conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE,
                attributes=["cn", "member"])
    if not conn.entries:
        conn.unbind()
        return None
    e = conn.entries[0]
    members = e.member.values if "member" in e else []
    out = {"dn": dn, "name": str(e.cn) if "cn" in e else dn, "member_count": len(members)}
    conn.unbind()
    return out


# ---------------------------------------------------------------------------
# Looking people up in a named branch
# ---------------------------------------------------------------------------
#
# These take the branch to search rather than reading one out of the
# environment, so a deployment with several directories can be asked about each
# of them in turn. identity.py owns the question of *which* branches; this is
# only how to ask one.
#
# `branch` is a plain dict (base_dn, user_filter) and `server` the row for the
# directory it lives on, exactly as they come out of the database.

# How the mock directory answers an attribute match. The mock holds three
# things about a person, so anything else simply does not match — which is
# honest: matching on employeeNumber is a real-directory arrangement and
# pretending otherwise would make development prove something it cannot.
_MOCK_USER_FIELDS = {
    "mail": "email", "email": "email", "userprincipalname": "email",
    "cn": "name", "displayname": "name", "name": "name",
    "uid": "uid", "samaccountname": "uid",
}


def _mock_user_field(dn, user, field):
    if field == "uid":
        return _rdn_of(dn)
    return user.get(field, "")


def _mock_users_under(base_dn):
    for dn, user in _MOCK_USERS.items():
        if not base_dn or _dn_under(dn, base_dn):
            yield dn, user


def _user_record(dn, user):
    return {"dn": dn, "name": user.get("name") or dn, "email": user.get("email", "")}


def attribute_filter(pairs, user_filter=None):
    """
    An LDAP filter matching any of (attribute, value), inside `user_filter`.

    Values are escaped here rather than by the caller: several of the callers
    are resolvers configured by a service owner, and a filter assembled from an
    unescaped provider claim is an injection waiting to happen — a value of
    `*` alone would otherwise match the whole branch.
    """
    from ldap3.utils.conv import escape_filter_chars

    terms = "".join(f"({attr}={escape_filter_chars(str(value))})" for attr, value in pairs)
    match = terms if len(pairs) == 1 else f"(|{terms})"
    return f"(&{user_filter}{match})" if user_filter else match


def find_users_by_attributes(branch, pairs, server=None, limit=DEFAULT_SEARCH_LIMIT):
    """People in `branch` whose attribute matches any of `pairs`."""
    if USE_MOCK:
        wanted = [(_MOCK_USER_FIELDS.get(str(a).lower()), str(v).strip().lower())
                  for a, v in pairs]
        out = []
        for dn, user in _mock_users_under(branch.get("base_dn")):
            for field, value in wanted:
                if field and value and _mock_user_field(dn, user, field).strip().lower() == value:
                    out.append(_user_record(dn, user))
                    break
        return out[:limit]
    return find_users_by_filter(
        branch, attribute_filter(pairs, branch.get("user_filter")), server, limit)


def find_users_by_filter(branch, filter_string, server=None, limit=DEFAULT_SEARCH_LIMIT):
    """
    People in `branch` matching a filter that somebody else composed.

    The mock directory cannot answer this — it has no filter engine — so it
    returns nothing rather than guessing, and identity.py says so out loud.
    """
    if USE_MOCK:
        return []

    from ldap3 import SUBTREE

    conn = _connection_for(server)
    conn.search(search_base=branch["base_dn"], search_filter=filter_string,
                search_scope=SUBTREE, attributes=["cn", "mail", "uid"],
                size_limit=max(1, min(int(limit), MAX_SEARCH_LIMIT)))
    users = [{"dn": e.entry_dn,
              "name": str(e.cn) if "cn" in e else e.entry_dn,
              "email": str(e.mail) if "mail" in e else ""}
             for e in conn.entries]
    conn.unbind()
    return users


def list_users_in(branch, server=None, limit=MAX_SEARCH_LIMIT):
    """Everyone in one identity branch."""
    if USE_MOCK:
        return sorted((_user_record(dn, u) for dn, u in _mock_users_under(branch.get("base_dn"))),
                      key=lambda u: u["name"].lower())[:limit]
    users = find_users_by_filter(
        branch, branch.get("user_filter") or "(objectClass=inetOrgPerson)", server, limit)
    return sorted(users, key=lambda u: u["name"].lower())


def user_in_branch(dn, branch, server=None):
    """
    Whether `dn` is a person in `branch` — the check that stops any resolver,
    built in or supplied by a service owner, from producing a DN outside the
    directories an administrator chose to trust for identity.
    """
    # An empty base is the environment fallback, which is the whole directory:
    # there is no branch to be outside of, so only existence is in question.
    base_dn = branch.get("base_dn")
    if base_dn and not _dn_under(dn, base_dn):
        return False
    if USE_MOCK:
        wanted = config.normalize_identifier(dn)
        return any(config.normalize_identifier(u) == wanted
                   for u, _ in _mock_users_under(branch.get("base_dn")))

    from ldap3 import BASE

    conn = _connection_for(server)
    # Searched with the branch's own user filter, so an entry that exists but is
    # not a person there — a service account, a contact — is not a sign-in.
    conn.search(search_base=dn, search_filter=branch.get("user_filter") or "(objectClass=*)",
                search_scope=BASE, attributes=["cn"])
    found = bool(conn.entries)
    conn.unbind()
    return found


def groups_for_user(dn, server=None, base_dn=None):
    """
    Group DNs for a user on a named server, rather than the env-configured one.

    memberOf first, then the reverse search, exactly as member_of does — this
    is that function with somewhere to ask rather than one place to ask.
    """
    if USE_MOCK:
        return member_of(dn)

    from ldap3 import SUBTREE, BASE
    from ldap3.utils.conv import escape_filter_chars

    conn = _connection_for(server)
    conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE,
                attributes=["memberOf"])
    if conn.entries and "memberOf" in conn.entries[0]:
        groups = set(conn.entries[0].memberOf.values)
        conn.unbind()
        return groups

    search_base = base_dn or os.environ.get("LDAP_BASE_DN")
    if not search_base:
        conn.unbind()
        return set()
    safe = escape_filter_chars(dn)
    conn.search(search_base=search_base,
                search_filter=f"(&(objectClass=groupOfNames)(member={safe}))",
                search_scope=SUBTREE, attributes=["cn"])
    groups = {e.entry_dn for e in conn.entries}
    conn.unbind()
    return groups


def list_users():
    """
    Every person in the directory: [{"dn", "name", "email"}].

    Used for the impersonation picker, so it is an administrative listing rather
    than something ordinary users see.
    """
    if USE_MOCK:
        return sorted(
            ({"dn": dn, "name": u["name"], "email": u["email"]} for dn, u in _MOCK_USERS.items()),
            key=lambda u: u["name"].lower(),
        )

    from ldap3 import SUBTREE

    conn = _get_real_connection()
    base_dn = os.environ.get("LDAP_USER_BASE_DN") or os.environ["LDAP_BASE_DN"]
    user_filter = os.environ.get("LDAP_USER_FILTER", "(objectClass=inetOrgPerson)")
    conn.search(search_base=base_dn, search_filter=user_filter, search_scope=SUBTREE,
                attributes=["cn", "mail", "uid"])
    users = []
    for entry in conn.entries:
        users.append({
            "dn": entry.entry_dn,
            "name": str(entry.cn) if "cn" in entry else entry.entry_dn,
            "email": str(entry.mail) if "mail" in entry else "",
        })
    conn.unbind()
    return sorted(users, key=lambda u: u["name"].lower())


def find_user_by_email(email):
    """
    The DN of the directory entry for an email address, or None.

    This is the join between the two halves of the system: an OAuth provider
    says who someone is, and this turns that into the DN that the permission
    model is expressed in terms of. Someone with no directory entry cannot be
    authorised at all, so failing to find one is a refusal, not a fallback.
    """
    if not email:
        return None
    wanted = email.strip().lower()

    if USE_MOCK:
        for dn, u in _MOCK_USERS.items():
            if u.get("email", "").strip().lower() == wanted:
                return dn
        return None

    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    conn = _get_real_connection()
    base_dn = os.environ.get("LDAP_USER_BASE_DN") or os.environ["LDAP_BASE_DN"]
    safe = escape_filter_chars(wanted)
    # userPrincipalName as well as mail, because Entra ID commonly carries the
    # sign-in address there rather than in mail.
    conn.search(
        search_base=base_dn,
        search_filter=f"(|(mail={safe})(userPrincipalName={safe}))",
        search_scope=SUBTREE,
        attributes=["cn"],
    )
    dn = conn.entries[0].entry_dn if conn.entries else None
    conn.unbind()
    return dn


def user_exists(dn):
    """Whether a DN names a real directory entry — checked before impersonating."""
    if USE_MOCK:
        wanted = config.normalize_identifier(dn)
        return any(config.normalize_identifier(u) == wanted for u in _MOCK_USERS)

    from ldap3 import BASE

    conn = _get_real_connection()
    conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE, attributes=["cn"])
    found = bool(conn.entries)
    conn.unbind()
    return found


def member_of(dn):
    """
    Return a set of group DNs that the given member DN belongs to.

    Use the mock directory if USE_MOCK is True, otherwise query the real LDAP server.
    Against the real LDAP server, this function tries to use the memberOf attribute if it exists, and if not, it
    performs a search for groups that have the given member DN in their "member" attribute.
    """
    if USE_MOCK:
        groups = {g_dn for g_dn, g in _MOCK_GROUPS.items() if dn in g["members"]}
        return groups
    else:
        from ldap3 import SUBTREE, BASE

        conn = _get_real_connection()
        base_dn = os.environ["LDAP_BASE_DN"]
        # First, try to use the memberOf attribute if it exists
        conn.search(search_base=dn, search_filter="(objectClass=*)", search_scope=BASE, attributes=["memberOf"])
        if conn.entries and "memberOf" in conn.entries[0]:
            groups = set(conn.entries[0].memberOf.values)
            conn.unbind()
            return groups
        # If memberOf is not available, search for groups that have this member.
        # Escaped: a DN can contain parentheses, as in cn=Smith (Contractor).
        from ldap3.utils.conv import escape_filter_chars
        group_filter = f"(&(objectClass=groupOfNames)(member={escape_filter_chars(dn)}))"
        conn.search(search_base=base_dn, search_filter=group_filter, search_scope=SUBTREE, attributes=["dn"])
        groups = {entry.entry_dn for entry in conn.entries}
        conn.unbind()
        return groups
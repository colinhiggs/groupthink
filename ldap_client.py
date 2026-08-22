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

def _get_real_connection():
    from ldap3 import Server, Connection, ALL

    url = os.environ["LDAP_URL"]
    bind_dn = os.environ.get("LDAP_BIND_DN")
    bind_pw = os.environ.get("LDAP_BIND_PASSWORD")
    server = Server(url, get_info=ALL)
    conn = Connection(server, user=bind_dn, password=bind_pw, auto_bind=True)
    return conn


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

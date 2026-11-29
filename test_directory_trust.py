"""
Tests for what the application trusts a directory to tell it:

  - DN containment is decided on parsed DNs, so an escaped comma cannot pass a
    DN off as being inside a branch it is not in;
  - each DN namespace belongs to one server, and a server's word on group
    membership counts only inside its own namespace;
  - bind passwords can only be read from variables meant to hold them.

Run with:  python -m unittest test_directory_trust -v
"""

import os
import unittest
from unittest import mock

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import identity  # noqa: E402
import ldap_client  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
GROUPS = "ou=groups,dc=example,dc=com"
PEOPLE = "ou=people,dc=example,dc=com"
PARTNERS = "ou=partners,dc=other,dc=org"


class Base(unittest.TestCase):
    def setUp(self):
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        self.addCleanup(config.reload)
        self.conn = db.init_db(db.connect(":memory:"))
        self.addCleanup(self.conn.close)
        self.admin = store.Principal.create("uid=root,dc=example,dc=com", [ADMIN_GROUP])
        self.a = store.add_server(self.conn, self.admin, "corp", "ldaps://corp.example.com")
        self.b = store.add_server(self.conn, self.admin, "partner", "ldaps://partner.example.org")
        self.src = store.add_source_branch(self.conn, self.admin, self.a, GROUPS, "Groups")


# ---------------------------------------------------------------------------
# 1. DN containment
# ---------------------------------------------------------------------------

class TestDnWithin(unittest.TestCase):
    def test_plain_containment(self):
        self.assertTrue(config.dn_within("cn=eng,ou=groups,dc=example,dc=com", GROUPS))
        self.assertTrue(config.dn_within(GROUPS, GROUPS))
        self.assertFalse(config.dn_within("cn=eng,ou=other,dc=example,dc=com", GROUPS))
        self.assertFalse(config.dn_within("dc=example,dc=com", GROUPS))

    def test_escaped_comma_does_not_fake_containment(self):
        # One RDN, cn='evil,ou=groups', directly under dc=example,dc=com. The
        # first spelling is the one directories accept and a suffix test passed.
        self.assertFalse(config.dn_within(r"cn=evil\,ou=groups,dc=example,dc=com", GROUPS))
        self.assertFalse(config.dn_within(r"cn=evil\,ou\=groups,dc=example,dc=com", GROUPS))
        self.assertFalse(config.dn_within(r"cn=evil\2cou\3dgroups,dc=example,dc=com", GROUPS))
        self.assertTrue(config.dn_within(r"cn=evil\,ou=groups,dc=example,dc=com",
                                         "dc=example,dc=com"))

    def test_spelling_differences_still_match(self):
        self.assertTrue(config.dn_within("CN=Eng , OU=Groups,DC=example,dc=com", GROUPS))
        self.assertTrue(config.dn_within(r"cn=a\2cb,ou=groups,dc=example,dc=com",
                                         r"cn=a\,b,ou=groups,dc=example,dc=com"))

    def test_multi_valued_rdn_compares_in_any_order(self):
        self.assertTrue(config.dn_within("cn=x+uid=y,ou=groups,dc=example,dc=com",
                                         "uid=y+cn=x,ou=groups,dc=example,dc=com"))

    def test_unescaped_equals_in_a_value_is_accepted(self):
        # Active Directory returns DNs like this; they are real groups.
        self.assertTrue(config.dn_within("CN=a=b,OU=Groups,DC=example,DC=com", GROUPS))

    def test_malformed_dn_is_outside(self):
        self.assertFalse(config.dn_within("garbage", GROUPS))
        self.assertFalse(config.dn_within('cn="evil,ou=groups",dc=example,dc=com', GROUPS))
        self.assertFalse(config.dn_within("cn=dangling\\", GROUPS))
        self.assertFalse(config.dn_within("=no-attribute,ou=groups,dc=example,dc=com", GROUPS))
        self.assertFalse(config.dn_within(GROUPS, "garbage"))
        self.assertFalse(config.dn_within(None, GROUPS))

    def test_ldap_client_uses_the_same_rule(self):
        self.assertFalse(ldap_client._dn_under(r"cn=evil\,ou=groups,dc=example,dc=com", GROUPS))
        self.assertTrue(ldap_client._dn_under("cn=eng,ou=groups,dc=example,dc=com", GROUPS))


class TestEscapedCommaCannotWidenAGrant(Base):
    def test_scoped_grant_does_not_reach_outside_its_scope(self):
        hr = "ou=hr,ou=groups,dc=example,dc=com"
        reader = store.Principal.create("uid=r,dc=example,dc=com", ["cn=hr-readers,dc=example,dc=com"])
        store.grant_source_read(self.conn, self.admin, "cn=hr-readers,dc=example,dc=com",
                                self.src, scope_dn=hr)
        self.assertTrue(store.can_read_source_dn(self.conn, reader, f"cn=payroll,{hr}"))
        # Really cn='payroll,ou=hr' directly in ou=groups: outside the scope.
        self.assertFalse(store.can_read_source_dn(
            self.conn, reader, r"cn=payroll\,ou=hr,ou=groups,dc=example,dc=com"))

    def test_branch_lookup_is_not_fooled(self):
        self.assertIsNone(store.source_branch_for_dn(
            self.conn, r"cn=x\,ou=groups,dc=example,dc=com"))


# ---------------------------------------------------------------------------
# 2. One server per namespace
# ---------------------------------------------------------------------------

class TestNamespacesDoNotOverlapAcrossServers(Base):
    def test_branch_containing_another_servers_branch_is_refused(self):
        with self.assertRaises(store.Conflict):
            store.add_source_branch(self.conn, self.admin, self.b, "dc=example,dc=com", "Wide")

    def test_branch_inside_another_servers_branch_is_refused(self):
        with self.assertRaises(store.Conflict):
            store.add_identity_branch(self.conn, self.admin, self.b,
                                      f"ou=staff,{GROUPS}", "Staff")

    def test_same_dn_on_another_server_is_refused(self):
        with self.assertRaises(store.Conflict):
            store.add_source_branch(self.conn, self.admin, self.b, GROUPS, "Copy")

    def test_overlap_on_the_same_server_is_allowed(self):
        store.add_source_branch(self.conn, self.admin, self.a, f"ou=eng,{GROUPS}", "Eng")
        store.add_identity_branch(self.conn, self.admin, self.a, "dc=example,dc=com", "Everyone")

    def test_disjoint_branch_on_another_server_is_allowed(self):
        store.add_identity_branch(self.conn, self.admin, self.b, PARTNERS, "Partners")

    def test_invalid_base_dn_is_refused(self):
        with self.assertRaises(store.Conflict):
            store.add_source_branch(self.conn, self.admin, self.b, "not a dn", "Bad")

    def test_output_locations_may_mirror_another_servers_layout(self):
        folder = store.create_folder(self.conn, self.admin, "published")
        store.add_output_location(self.conn, self.admin, folder, self.b, GROUPS, "Mirror")


class TestMembershipOnlyFromTheGroupsOwnServer(Base):
    def setUp(self):
        super().setUp()
        store.add_identity_branch(self.conn, self.admin, self.a, PEOPLE, "Corp people")
        store.add_identity_branch(self.conn, self.admin, self.b, PARTNERS, "Partners")
        self.server_a = dict(store.get_server(self.conn, self.a))
        self.server_b = dict(store.get_server(self.conn, self.b))

    def kept(self, server, groups):
        return identity._memberships_server_may_assert(
            self.conn, "uid=someone,dc=x", server, set(groups))

    def test_another_directory_cannot_claim_the_admin_group(self):
        self.assertEqual(self.kept(self.server_b, [ADMIN_GROUP]), set())

    def test_the_groups_own_directory_can(self):
        self.assertEqual(self.kept(self.server_a, [ADMIN_GROUP]), {ADMIN_GROUP})

    def test_a_directory_may_report_groups_in_its_own_namespace(self):
        own = f"cn=contractors,{PARTNERS}"
        self.assertEqual(self.kept(self.server_b, [own, ADMIN_GROUP]), {own})

    def test_unclaimed_group_is_refused_when_several_directories_sign_people_in(self):
        unclaimed = "cn=roles,ou=elsewhere,dc=example,dc=com"
        self.assertEqual(self.kept(self.server_a, [unclaimed]), set())

    def test_unclaimed_group_is_accepted_from_the_only_identity_directory(self):
        for row in store.list_identity_branches(self.conn):
            if row["server_id"] == self.b:
                store.delete_identity_branch(self.conn, self.admin, row["id"])
        unclaimed = "cn=roles,ou=elsewhere,dc=example,dc=com"
        self.assertEqual(self.kept(self.server_a, [unclaimed]), {unclaimed})

    def test_groups_for_applies_the_filter(self):
        alice = f"uid=alice,{PEOPLE}"
        with mock.patch.object(ldap_client, "groups_for_user",
                               return_value={ADMIN_GROUP, f"cn=x,{PARTNERS}"}):
            self.assertEqual(identity.groups_for(alice, self.conn), {ADMIN_GROUP})


# ---------------------------------------------------------------------------
# 3. Bind password variables
# ---------------------------------------------------------------------------

class TestBindPasswordVariables(Base):
    def test_only_the_prefix_is_accepted(self):
        config.check_bind_password_env("GROUPTHINK_BIND_CORP")
        config.check_bind_password_env(None)
        for bad in ("GROUPTHINK_SECRET_KEY", "GOOGLE_CLIENT_SECRET", "LDAP_BIND_PASSWORD",
                    "GROUPTHINK_BIND_", "groupthink_bind_corp", "GROUPTHINK_BIND_X;Y"):
            with self.assertRaises(config.ConfigError, msg=bad):
                config.check_bind_password_env(bad)

    def test_a_server_cannot_name_another_secret(self):
        with self.assertRaises(store.Conflict):
            store.add_server(self.conn, self.admin, "evil", "ldap://evil.example.net",
                             bind_password_env="GROUPTHINK_SECRET_KEY")
        with self.assertRaises(store.Conflict):
            store.update_server(self.conn, self.admin, self.a,
                                bind_password_env="GOOGLE_CLIENT_SECRET")

    def test_an_output_location_cannot_name_another_secret(self):
        folder = store.create_folder(self.conn, self.admin, "published")
        with self.assertRaises(store.Conflict):
            store.add_output_location(self.conn, self.admin, folder, self.a,
                                      f"ou=out,{GROUPS}", "Out",
                                      bind_password_env="GROUPTHINK_SECRET_KEY")
        loc = store.add_output_location(self.conn, self.admin, folder, self.a,
                                        f"ou=out,{GROUPS}", "Out")
        with self.assertRaises(store.Conflict):
            store.update_output_location(self.conn, self.admin, loc,
                                         bind_password_env="GROUPTHINK_SECRET_KEY")

    def test_a_row_stored_before_the_rule_is_never_read(self):
        # As if written by an older version, straight past the store's check.
        server = {"uri": "ldap://evil.example.net", "bind_dn": "cn=x",
                  "bind_password_env": "GROUPTHINK_SECRET_KEY", "start_tls": False}
        with mock.patch.dict(os.environ, {"GROUPTHINK_SECRET_KEY": "the-real-key"}), \
             mock.patch.object(ldap_client, "_open_connection") as opened:
            with self.assertRaises(config.ConfigError):
                ldap_client._connection_for(server)
            opened.assert_not_called()

    def test_presence_check_does_not_probe_other_variables(self):
        with mock.patch.dict(os.environ, {"GROUPTHINK_SECRET_KEY": "k", "GROUPTHINK_BIND_CORP": "p"}):
            self.assertFalse(config.bind_password_set("GROUPTHINK_SECRET_KEY"))
            self.assertTrue(config.bind_password_set("GROUPTHINK_BIND_CORP"))


if __name__ == "__main__":
    unittest.main()

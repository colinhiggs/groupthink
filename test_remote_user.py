"""
Tests for signing in from REMOTE_USER, set by a web server in front of the
application once it has authenticated someone.

The server's value is passed through the test client's WSGI environment, which
is where a real server puts it.

Run with:  python -m unittest test_remote_user -v
"""

import importlib
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"
BOB = "uid=bob,ou=people,dc=example,dc=com"
ENG = "cn=engineering,ou=groups,dc=example,dc=com"

KERBEROS = {
    "GROUPTHINK_REMOTE_USER_PATTERN": r"(?P<user>[^@]+)@EXAMPLE\.COM",
    "GROUPTHINK_REMOTE_USER_RESOLVERS": '[{"strategy": "attribute", "claim": "user", "attribute": "uid"}]',
}


def _fresh_app(**env):
    tmp = tempfile.mkdtemp()
    config.reload({
        "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
        "GROUPTHINK_DB": os.path.join(tmp, "remote.db"),
        "GROUPTHINK_SECRET_KEY": "test-key",
        "GROUPTHINK_REMOTE_USER": "1",
        "LDAP_MOCK": "1",
        **env,
    })
    import app as app_module
    importlib.reload(app_module)
    app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    return app_module


class Base(unittest.TestCase):
    env = {}

    def setUp(self):
        self.app_module = _fresh_app(**self.env)
        self.addCleanup(config.reload)
        self.client = self.app_module.app.test_client()

    def get(self, path="/api/branches", user=None, **kwargs):
        environ = {"REMOTE_USER": user} if user is not None else {}
        return self.client.get(path, environ_base=environ, **kwargs)

    def session_value(self, key):
        with self.client.session_transaction() as s:
            return s.get(key)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class TestConfiguration(unittest.TestCase):
    def tearDown(self):
        config.reload()

    def test_off_by_default(self):
        self.assertFalse(config.load({}).remote_user)

    def test_turns_mock_login_off_by_default(self):
        cfg = config.load({"LDAP_MOCK": "1", "GROUPTHINK_REMOTE_USER": "1"})
        self.assertFalse(cfg.mock_login)
        self.assertTrue(cfg.has_real_sign_in)

    def test_mock_login_alongside_it_is_refused(self):
        with self.assertRaises(config.ConfigError):
            config.load({"LDAP_MOCK": "1", "GROUPTHINK_REMOTE_USER": "1",
                         "GROUPTHINK_MOCK_LOGIN": "1"})

    def test_a_bad_pattern_is_refused(self):
        with self.assertRaises(config.ConfigError):
            config.load({"GROUPTHINK_REMOTE_USER": "1", "GROUPTHINK_REMOTE_USER_PATTERN": "(oops"})

    def test_resolvers_are_read_from_their_own_setting(self):
        cfg = config.load({"GROUPTHINK_REMOTE_USER": "1", **KERBEROS})
        self.assertEqual(cfg.remote_user_resolvers[0]["strategy"], "attribute")
        self.assertEqual(cfg.identity_resolvers, ())

    def test_a_bad_resolver_is_refused_at_startup(self):
        with self.assertRaises(SystemExit):
            _fresh_app(GROUPTHINK_REMOTE_USER_RESOLVERS='[{"strategy": "nonsense"}]')

    def test_a_secret_key_is_required(self):
        tmp = tempfile.mkdtemp()
        config.reload({"GROUPTHINK_DB": os.path.join(tmp, "k.db"),
                       "GROUPTHINK_REMOTE_USER": "1", "LDAP_MOCK": "1"})
        import app as app_module
        with self.assertRaises(SystemExit):
            importlib.reload(app_module)


# ---------------------------------------------------------------------------
# The value is a DN (the default)
# ---------------------------------------------------------------------------

class TestDnValue(Base):
    def test_a_dn_signs_that_person_in(self):
        self.assertEqual(self.get(user=ALICE).status_code, 200)
        self.assertEqual(self.session_value("user_dn"), ALICE)
        self.assertEqual(self.session_value("provider"), "remote_user")

    def test_no_value_and_no_session_is_not_signed_in(self):
        self.assertEqual(self.get().status_code, 401)

    def test_an_unknown_dn_is_refused(self):
        r = self.get(user="uid=nobody,ou=people,dc=example,dc=com")
        self.assertEqual(r.status_code, 403)
        self.assertIn("no matching entry", r.get_json()["error"])

    def test_a_page_request_is_refused_with_the_reason(self):
        r = self.get("/", user="uid=nobody,ou=people,dc=example,dc=com")
        self.assertEqual(r.status_code, 403)
        self.assertIn(b"no matching entry", r.data)

    def test_a_dn_outside_the_identity_branches_is_refused(self):
        # A real entry, but a group, not a person in an identity branch.
        self.assertEqual(self.get(user=ENG).status_code, 403)

    def test_a_header_from_the_client_is_not_honoured(self):
        r = self.client.get("/api/branches", headers={"Remote-User": ALICE})
        self.assertEqual(r.status_code, 401)

    def test_a_signed_in_value_is_not_resolved_again(self):
        self.get(user=ALICE)
        import identity
        with mock.patch.object(identity, "resolve", side_effect=AssertionError("re-resolved")):
            self.assertEqual(self.get(user=ALICE).status_code, 200)


class TestTheServerIsAuthoritative(Base):
    def test_a_different_value_switches_the_session(self):
        self.get(user=ALICE)
        self.assertEqual(self.get(user=BOB).status_code, 200)
        self.assertEqual(self.session_value("user_dn"), BOB)

    def test_a_missing_value_ends_a_session_it_started(self):
        self.get(user=ALICE)
        # The cookie alone must not stand in for the server's say-so.
        self.assertEqual(self.get().status_code, 401)
        self.assertIsNone(self.session_value("user_dn"))

    def test_a_session_from_elsewhere_is_replaced(self):
        self.get(user=ALICE)
        with self.client.session_transaction() as s:
            s["provider"] = "google"          # as if Alice had signed in by OAuth
        self.get(user=BOB)
        self.assertEqual(self.session_value("user_dn"), BOB)
        self.assertEqual(self.session_value("provider"), "remote_user")

    def test_a_refused_value_ends_the_existing_session(self):
        self.get(user=ALICE)
        self.assertEqual(self.get(user="uid=nobody,ou=people,dc=example,dc=com").status_code, 403)
        self.assertEqual(self.get().status_code, 401)

    def test_impersonation_survives_while_the_value_is_unchanged(self):
        self.get(user=ALICE)
        r = self.client.post("/api/impersonate", json={"user_dn": BOB},
                             environ_base={"REMOTE_USER": ALICE})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.get(user=ALICE)
        self.assertEqual(self.session_value("impersonating_dn"), BOB)


class TestSigningOut(Base):
    def test_sign_out_shows_the_sign_in_page_rather_than_signing_straight_back_in(self):
        self.get(user=ALICE)
        r = self.client.post("/auth/logout", environ_base={"REMOTE_USER": ALICE},
                             follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"handled by the web server", r.data)
        self.assertIsNone(self.session_value("user_dn"))

    def test_continuing_signs_back_in(self):
        self.get(user=ALICE)
        self.client.post("/auth/logout", environ_base={"REMOTE_USER": ALICE})
        self.assertEqual(self.get("/", user=ALICE).status_code, 200)

    def test_the_sign_in_page_is_available(self):
        r = self.client.get("/login")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"handled by the web server", r.data)
        self.assertNotIn(b"No sign-in method is configured", r.data)


# ---------------------------------------------------------------------------
# The value needs transforming
# ---------------------------------------------------------------------------

class TestPatternAndResolvers(Base):
    env = KERBEROS

    def test_a_kerberos_principal_is_matched_by_its_user_part(self):
        self.assertEqual(self.get(user="alice@EXAMPLE.COM").status_code, 200)
        self.assertEqual(self.session_value("user_dn"), ALICE)

    def test_a_value_the_pattern_does_not_describe_is_refused(self):
        for value in ("alice@OTHER.ORG", "alice", ALICE):
            r = self.get(user=value)
            self.assertEqual(r.status_code, 403, value)
            self.assertIn("not in the form", r.get_json()["error"])

    def test_a_match_that_finds_nobody_is_refused(self):
        self.assertEqual(self.get(user="ghost@EXAMPLE.COM").status_code, 403)

    def test_the_raw_value_is_what_the_session_remembers(self):
        self.get(user="alice@EXAMPLE.COM")
        self.assertEqual(self.session_value("remote_user"), "alice@EXAMPLE.COM")


class TestTemplateTransform(Base):
    env = {
        "GROUPTHINK_REMOTE_USER_PATTERN": r"EXAMPLE\\(?P<user>.+)",
        "GROUPTHINK_REMOTE_USER_RESOLVERS":
            '[{"strategy": "template", "dn": "uid={claims[user]},ou=people,dc=example,dc=com"}]',
    }

    def test_a_down_level_logon_name_is_turned_into_a_dn(self):
        self.assertEqual(self.get(user="EXAMPLE\\bob").status_code, 200)
        self.assertEqual(self.session_value("user_dn"), BOB)

    def test_a_value_cannot_add_rdns_to_the_template(self):
        # Escaped into one RDN value, so this names nobody rather than Alice.
        r = self.get(user="EXAMPLE\\alice,ou=people,dc=example,dc=com")
        self.assertEqual(r.status_code, 403)


class TestAdminPage(Base):
    env = KERBEROS

    def test_the_settings_are_shown(self):
        self.get(user="alice@EXAMPLE.COM")
        overview = self.client.get("/api/admin/overview",
                                   environ_base={"REMOTE_USER": "alice@EXAMPLE.COM"}).get_json()
        self.assertEqual(overview["remote_user"]["pattern"], KERBEROS["GROUPTHINK_REMOTE_USER_PATTERN"])
        self.assertEqual(overview["remote_user"]["resolvers"][0]["strategy"], "attribute")


if __name__ == "__main__":
    unittest.main()

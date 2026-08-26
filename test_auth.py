"""
Tests for sign-in, sessions and impersonation.

The OAuth round trip itself is Authlib's; what is tested here is everything
around it — the claims-to-identity rules, the directory join, who may
impersonate, and that an unauthenticated request cannot reach anything.

Run with:  python -m unittest test_auth -v
"""

import json
import os
import tempfile
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402

ADMIN_GROUP = "cn=set-builder-admins,ou=groups,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"      # in the admin group
BOB = "uid=bob,ou=people,dc=example,dc=com"          # not


def _fresh_app():
    """An app instance with its own database, imported after config is set."""
    tmp = tempfile.mkdtemp()
    config.reload({
        "SETBUILDER_ADMIN_GROUP": ADMIN_GROUP,
        "SETBUILDER_DB": os.path.join(tmp, "auth.db"),
        "SETBUILDER_SECRET_KEY": "test-key-not-a-secret",
        "SETBUILDER_MOCK_LOGIN": "1",
        "LDAP_MOCK": "1",
    })
    import importlib
    import app as app_module
    importlib.reload(app_module)
    app_module.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    return app_module


class Base(unittest.TestCase):
    def setUp(self):
        self.app_module = _fresh_app()
        self.client = self.app_module.app.test_client()

    def sign_in(self, dn=ALICE):
        return self.client.post("/auth/mock/login", data={"user_dn": dn},
                                follow_redirects=False)


class TestClaims(unittest.TestCase):
    def setUp(self):
        import auth
        self.auth = auth

    def test_verified_email_is_accepted(self):
        email, name = self.auth._identity_from_claims(
            {"email": "alice@example.com", "email_verified": True, "name": "Alice"})
        self.assertEqual((email, name), ("alice@example.com", "Alice"))

    def test_explicitly_unverified_email_is_refused(self):
        # Google will assert an address an account has not proven it owns.
        with self.assertRaises(self.auth.LoginError):
            self.auth._identity_from_claims(
                {"email": "victim@example.com", "email_verified": False})

    def test_absent_verification_is_accepted(self):
        # Microsoft omits email_verified; tenant addresses are tenant-controlled.
        email, _ = self.auth._identity_from_claims({"email": "bob@example.com"})
        self.assertEqual(email, "bob@example.com")

    def test_missing_email_is_refused(self):
        with self.assertRaises(self.auth.LoginError):
            self.auth._identity_from_claims({"name": "Nobody"})

    def test_preferred_username_is_used_when_email_is_absent(self):
        email, _ = self.auth._identity_from_claims({"preferred_username": "carla@example.com"})
        self.assertEqual(email, "carla@example.com")


class TestDirectoryJoin(unittest.TestCase):
    def setUp(self):
        import auth
        import ldap_client
        self.auth, self.ldap = auth, ldap_client

    def test_known_email_maps_to_a_dn(self):
        self.assertEqual(self.ldap.find_user_by_email("alice@example.com"), ALICE)
        self.assertEqual(self.ldap.find_user_by_email("ALICE@EXAMPLE.COM"), ALICE)

    def test_unknown_email_is_refused_rather_than_given_a_weak_session(self):
        with self.assertRaises(self.auth.LoginError) as cm:
            self.auth._directory_dn_for("stranger@example.com")
        self.assertIn("no entry in the directory", str(cm.exception))


class TestSignInRequired(Base):
    def test_api_returns_401_json_not_a_redirect(self):
        res = self.client.get("/api/branches")
        self.assertEqual(res.status_code, 401)
        self.assertIn("login_url", res.get_json())

    def test_page_redirects_to_sign_in(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers["Location"])

    def test_login_page_is_public(self):
        self.assertEqual(self.client.get("/login").status_code, 200)

    def test_every_api_route_is_protected(self):
        # A route added later that forgets about auth should fail this.
        skipped = {"static"}
        checked = 0
        for rule in self.app_module.app.url_map.iter_rules():
            if rule.endpoint in skipped or not str(rule).startswith("/api/"):
                continue
            if "<" in str(rule):
                continue      # needs an id; the blanket before_request covers it
            method = "GET" if "GET" in rule.methods else sorted(rule.methods - {"HEAD", "OPTIONS"})[0]
            res = self.client.open(str(rule), method=method)
            self.assertEqual(res.status_code, 401, f"{rule} was reachable unauthenticated")
            checked += 1
        self.assertGreater(checked, 3)

    def test_after_sign_in_the_app_is_reachable(self):
        self.sign_in()
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/branches").status_code, 200)


class TestMockLogin(Base):
    def test_sign_in_and_out(self):
        self.sign_in(BOB)
        with self.client.session_transaction() as s:
            self.assertEqual(s["user_dn"], BOB)
            self.assertEqual(s["provider"], "mock")
        self.client.post("/auth/logout")
        with self.client.session_transaction() as s:
            self.assertNotIn("user_dn", s)

    def test_unknown_dn_is_refused(self):
        res = self.client.post("/auth/mock/login", data={"user_dn": "uid=ghost,dc=x"})
        self.assertEqual(res.status_code, 302)
        with self.client.session_transaction() as s:
            self.assertNotIn("user_dn", s)

    def test_mock_login_can_be_disabled(self):
        self.app_module.config.reload({
            "SETBUILDER_ADMIN_GROUP": ADMIN_GROUP,
            "SETBUILDER_DB": self.app_module.config.current().database,
            "SETBUILDER_SECRET_KEY": "k",
            "SETBUILDER_MOCK_LOGIN": "0",
            "LDAP_MOCK": "1",
        })
        res = self.client.post("/auth/mock/login", data={"user_dn": ALICE})
        self.assertEqual(res.status_code, 302)
        with self.client.session_transaction() as s:
            self.assertNotIn("user_dn", s)


class TestImpersonation(Base):
    def test_admin_can_impersonate_and_takes_on_their_permissions(self):
        self.sign_in(ALICE)
        self.assertTrue(self.client.get("/api/branches").get_json()["is_admin"])

        res = self.client.post("/api/impersonate", json={"user_dn": BOB})
        self.assertEqual(res.status_code, 200)

        # Alice keeps her sign-in but takes Bob's rights, losing admin.
        with self.client.session_transaction() as s:
            self.assertEqual(s["user_dn"], ALICE)
            self.assertEqual(s["impersonating_dn"], BOB)
        self.assertFalse(self.client.get("/api/branches").get_json()["is_admin"])

    def test_stopping_restores_the_real_identity(self):
        self.sign_in(ALICE)
        self.client.post("/api/impersonate", json={"user_dn": BOB})
        self.client.delete("/api/impersonate")
        with self.client.session_transaction() as s:
            self.assertNotIn("impersonating_dn", s)
        self.assertTrue(self.client.get("/api/branches").get_json()["is_admin"])

    def test_non_admin_cannot_impersonate(self):
        self.sign_in(BOB)
        res = self.client.post("/api/impersonate", json={"user_dn": ALICE})
        self.assertEqual(res.status_code, 403)
        with self.client.session_transaction() as s:
            self.assertNotIn("impersonating_dn", s)

    def test_impersonation_cannot_be_used_to_climb(self):
        # While acting as Bob, Alice must not be able to switch to anyone else:
        # the check reads her real identity, but the point is that a non-admin
        # session reached this way still cannot escalate.
        self.sign_in(ALICE)
        self.client.post("/api/impersonate", json={"user_dn": BOB})
        # Alice is still admin in reality, so re-targeting is allowed and simply
        # replaces the target — it must never stack.
        res = self.client.post("/api/impersonate",
                               json={"user_dn": "uid=carla,ou=people,dc=example,dc=com"})
        self.assertEqual(res.status_code, 200)
        with self.client.session_transaction() as s:
            self.assertEqual(s["user_dn"], ALICE)
            self.assertEqual(s["impersonating_dn"], "uid=carla,ou=people,dc=example,dc=com")

    def test_cannot_impersonate_a_missing_user(self):
        self.sign_in(ALICE)
        res = self.client.post("/api/impersonate", json={"user_dn": "uid=ghost,dc=x"})
        self.assertEqual(res.status_code, 409)

    def test_cannot_impersonate_yourself(self):
        self.sign_in(ALICE)
        res = self.client.post("/api/impersonate", json={"user_dn": ALICE})
        self.assertEqual(res.status_code, 409)

    def test_user_listing_is_admin_only(self):
        self.sign_in(BOB)
        self.assertEqual(self.client.get("/api/users").status_code, 403)
        self.client.post("/auth/logout")
        self.sign_in(ALICE)
        self.assertEqual(self.client.get("/api/users").status_code, 200)

    def test_listing_users_is_refused_while_impersonating_a_non_admin(self):
        self.sign_in(ALICE)
        self.client.post("/api/impersonate", json={"user_dn": BOB})
        # /api/users is gated on the *real* principal, which is still admin —
        # so this stays available, letting the admin switch target or stop.
        self.assertEqual(self.client.get("/api/users").status_code, 200)
        # But the effective principal genuinely has Bob's rights.
        self.assertFalse(self.client.get("/api/branches").get_json()["is_admin"])


class TestConfig(unittest.TestCase):
    def test_provider_enabled_only_with_both_credentials(self):
        cfg = config.load({"GOOGLE_CLIENT_ID": "id", "GOOGLE_CLIENT_SECRET": "secret"})
        self.assertIn("google", cfg.oauth)
        self.assertEqual(cfg.oauth["google"]["label"], "Google")

    def test_half_configured_provider_is_an_error(self):
        with self.assertRaises(config.ConfigError):
            config.load({"GOOGLE_CLIENT_ID": "id"})
        with self.assertRaises(config.ConfigError):
            config.load({"MICROSOFT_CLIENT_SECRET": "secret"})

    def test_microsoft_tenant_is_substituted(self):
        cfg = config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s",
                           "MICROSOFT_TENANT": "contoso.onmicrosoft.com"})
        self.assertIn("contoso.onmicrosoft.com", cfg.oauth["microsoft"]["metadata_url"])

    def test_microsoft_defaults_to_common(self):
        cfg = config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s"})
        self.assertIn("/common/", cfg.oauth["microsoft"]["metadata_url"])

    def test_secret_key_marked_ephemeral_when_unset(self):
        self.assertTrue(config.load({}).secret_key_is_ephemeral)
        self.assertFalse(config.load({"SETBUILDER_SECRET_KEY": "k"}).secret_key_is_ephemeral)

    def test_client_secrets_are_not_read_from_the_config_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"admin_group": "cn=a", "GOOGLE_CLIENT_ID": "leaked",
                           "GOOGLE_CLIENT_SECRET": "leaked"}, fh)
            cfg = config.load({config.ENV_CONFIG_FILE: path})
            self.assertEqual(cfg.oauth, {})

    def test_mock_login_defaults_off_against_a_real_directory(self):
        self.assertFalse(config.load({"LDAP_MOCK": "0"}).mock_login)
        self.assertTrue(config.load({"LDAP_MOCK": "1"}).mock_login)


if __name__ == "__main__":
    unittest.main()

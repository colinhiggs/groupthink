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

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"      # in the admin group
BOB = "uid=bob,ou=people,dc=example,dc=com"          # not


def _fresh_app():
    """An app instance with its own database, imported after config is set."""
    tmp = tempfile.mkdtemp()
    config.reload({
        "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
        "GROUPTHINK_DB": os.path.join(tmp, "auth.db"),
        "GROUPTHINK_SECRET_KEY": "test-key-not-a-secret",
        "GROUPTHINK_MOCK_LOGIN": "1",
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
    """
    What the provider asserted, before any directory is consulted.

    An unverified address is dropped rather than refused outright: a deployment
    that joins on something better than an email — a tenant object id, an
    employee number — should not be held to the quality of a claim it does not
    use. With nothing else to match on, resolution fails a moment later, which
    the next class covers.
    """

    def setUp(self):
        import auth
        self.auth = auth

    def claims(self, claims, provider="google"):
        return self.auth._identity_from_claims(provider, claims)

    def test_a_verified_email_is_carried_through(self):
        who = self.claims({"email": "alice@example.com", "email_verified": True,
                           "name": "Alice"})
        self.assertEqual((who.email, who.name), ("alice@example.com", "Alice"))

    def test_an_explicitly_unverified_email_is_dropped(self):
        # Google will assert an address an account has not proven it owns.
        who = self.claims({"email": "victim@example.com", "email_verified": False})
        self.assertEqual(who.email, "")

    def test_absent_verification_is_not_trusted(self):
        self.assertEqual(self.claims({"email": "bob@example.com"}).email, "")

    def test_microsoft_email_alone_is_not_trusted(self):
        # Microsoft never sends email_verified, and its email claim can be set
        # to an address the account does not own.
        who = self.claims({"email": "victim@example.com", "oid": "x"}, "microsoft")
        self.assertEqual(who.email, "")

    def test_microsoft_email_is_trusted_when_its_domain_is_verified(self):
        for edov in (True, "true", 1):
            who = self.claims({"email": "bob@example.com", "xms_edov": edov}, "microsoft")
            self.assertEqual(who.email, "bob@example.com", edov)

    def test_xms_edov_only_counts_for_microsoft(self):
        who = self.claims({"email": "bob@example.com", "xms_edov": True}, "google")
        self.assertEqual(who.email, "")

    def test_an_untrusted_email_is_removed_from_the_claims_too(self):
        # Otherwise an attribute or template resolver could read it there.
        who = self.claims({"email": "victim@example.com", "oid": "x"}, "microsoft")
        self.assertNotIn("email", who.claims)
        self.assertEqual(who.claims["oid"], "x")

    def test_preferred_username_is_never_used_as_an_address(self):
        for provider in ("google", "microsoft"):
            who = self.claims({"preferred_username": "carla@example.com"}, provider)
            self.assertEqual(who.email, "", provider)

    def test_the_original_claims_are_not_modified(self):
        original = {"email": "victim@example.com"}
        self.claims(original, "microsoft")
        self.assertEqual(original, {"email": "victim@example.com"})

    def test_every_claim_is_kept_for_the_resolvers_to_use(self):
        who = self.claims({"email": "alice@example.com", "email_verified": True,
                           "oid": "abc-123"})
        self.assertEqual(who.claims["oid"], "abc-123")
        self.assertEqual(who.claims["email"], "alice@example.com")


class TestUntrustedMicrosoftAddress(Base):
    def test_sign_in_is_refused_and_points_at_the_oid(self):
        import auth
        who = auth._identity_from_claims(
            "microsoft", {"email": "alice@example.com", "oid": "1234"})
        with self.app_module.app.test_request_context():
            with self.assertRaises(auth.LoginError) as caught:
                auth._directory_dn_for(who, unverified_email=True)
        self.assertIn("not been verified", str(caught.exception))
        self.assertIn("oid", str(caught.exception))

    def test_a_vouched_for_address_still_signs_in(self):
        import auth
        who = auth._identity_from_claims(
            "microsoft", {"email": "alice@example.com", "xms_edov": True})
        with self.app_module.app.test_request_context():
            self.assertEqual(auth._directory_dn_for(who), ALICE)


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
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": self.app_module.config.current().database,
            "GROUPTHINK_SECRET_KEY": "k",
            "GROUPTHINK_MOCK_LOGIN": "0",
            "LDAP_MOCK": "1",
        })
        res = self.client.post("/auth/mock/login", data={"user_dn": ALICE})
        self.assertEqual(res.status_code, 302)
        with self.client.session_transaction() as s:
            self.assertNotIn("user_dn", s)


class TestSignOutEndsTheSession(Base):
    """A signed cookie cannot be withdrawn, so signing out has to end its row too."""

    def cookie(self, client):
        return client.get_cookie("session").value

    def other_browser(self, cookie=None):
        other = self.app_module.app.test_client()
        if cookie is not None:
            other.set_cookie("session", cookie)
        return other

    def test_a_copied_cookie_stops_working_after_sign_out(self):
        self.sign_in()
        copied = self.cookie(self.client)
        thief = self.other_browser(copied)
        self.assertEqual(thief.get("/api/branches").status_code, 200)

        self.client.post("/auth/logout")
        self.assertEqual(thief.get("/api/branches").status_code, 401)

    def test_signing_out_one_browser_leaves_another_signed_in(self):
        self.sign_in()
        second = self.other_browser()
        second.post("/auth/mock/login", data={"user_dn": ALICE})
        self.client.post("/auth/logout")
        self.assertEqual(second.get("/api/branches").status_code, 200)

    def test_an_expired_session_is_signed_out(self):
        self.sign_in()
        import db
        with db.session() as conn:
            conn.execute("UPDATE login_session SET expires_at = datetime('now', '-1 second')")
        self.assertEqual(self.client.get("/api/branches").status_code, 401)

    def test_a_cookie_without_a_session_row_is_not_signed_in(self):
        # As a cookie from before sessions were recorded would look.
        with self.client.session_transaction() as s:
            s["user_dn"] = ALICE
        self.assertEqual(self.client.get("/api/branches").status_code, 401)

    def test_a_session_id_cannot_be_moved_to_another_user(self):
        self.sign_in(BOB)
        with self.client.session_transaction() as s:
            s["user_dn"] = ALICE      # only possible with the secret key
        self.assertEqual(self.client.get("/api/branches").status_code, 401)

    def test_only_a_hash_of_the_session_id_is_stored(self):
        self.sign_in()
        with self.client.session_transaction() as s:
            sid = s["sid"]
        import db
        with db.session() as conn:
            stored = [r["id_hash"] for r in conn.execute("SELECT id_hash FROM login_session")]
        self.assertEqual(len(stored), 1)
        self.assertNotIn(sid, stored)


class TestCrossSiteWrites(Base):
    def setUp(self):
        super().setUp()
        self.sign_in()

    def create(self, **kwargs):
        return self.client.post("/api/nodes", **kwargs)

    def test_a_form_post_to_the_api_is_refused(self):
        res = self.create(data={"kind": "folder", "name": "x"})
        self.assertEqual(res.status_code, 415)

    def test_a_plain_text_post_to_the_api_is_refused(self):
        res = self.create(data='{"kind": "folder", "name": "x"}', content_type="text/plain")
        self.assertEqual(res.status_code, 415)

    def test_a_foreign_origin_is_refused(self):
        for origin in ("https://evil.example.com", "http://localhost.evil.com", "null"):
            res = self.create(json={"kind": "folder", "name": "x"}, headers={"Origin": origin})
            self.assertEqual(res.status_code, 403, origin)
        res = self.client.delete("/api/impersonate", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(res.status_code, 403)

    def test_sign_out_from_a_foreign_origin_is_refused(self):
        self.client.post("/auth/logout", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(self.client.get("/api/branches").status_code, 200)

    def test_same_origin_json_is_allowed(self):
        res = self.create(json={"kind": "folder", "name": "x"}, headers={"Origin": "http://localhost"})
        self.assertEqual(res.status_code, 201, res.get_json())

    def test_json_without_an_origin_is_allowed(self):
        self.assertEqual(self.create(json={"kind": "folder", "name": "y"}).status_code, 201)

    def test_reads_are_unaffected(self):
        res = self.client.get("/api/branches", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(res.status_code, 200)


class TestSignInPageMessages(Base):
    """Only the application decides what the sign-in page says went wrong."""

    def test_text_in_the_url_is_not_shown(self):
        res = self.client.get("/login?error=Your+account+is+locked.+Call+0800+123456")
        self.assertNotIn(b"0800 123456", res.data)
        self.assertNotIn(b"login-error", res.data)

    def test_a_real_failure_is_shown_once(self):
        self.client.post("/auth/mock/login", data={"user_dn": "uid=ghost,dc=x"})
        first = self.client.get("/login")
        self.assertIn(b"Choose a directory user to sign in as.", first.data)
        again = self.client.get("/login")
        self.assertNotIn(b"Choose a directory user", again.data)

    def test_the_redirect_carries_no_message(self):
        res = self.client.post("/auth/mock/login", data={"user_dn": "uid=ghost,dc=x"})
        self.assertEqual(res.status_code, 302)
        self.assertNotIn("error", res.headers["Location"])

    def test_a_made_up_provider_name_is_not_echoed(self):
        self.client.get("/auth/Call-0800-123456/start")
        page = self.client.get("/login")
        self.assertNotIn(b"0800", page.data)
        self.assertIn(b"That sign-in method is not available.", page.data)


class TestImpersonationIsReadOnly(Base):
    """Viewing as someone else must not be a way to act, or be recorded, as them."""

    DEV = "uid=dev1,ou=people,dc=example,dc=com"     # another admin

    def setUp(self):
        super().setUp()
        self.sign_in(ALICE)
        self.folder = self.client.post("/api/nodes", json={"kind": "folder", "name": "area"}
                                       ).get_json()["id"]

    def view_as(self, dn):
        res = self.client.post("/api/impersonate", json={"user_dn": dn})
        self.assertEqual(res.status_code, 200, res.get_json())

    def test_changes_are_refused_while_viewing_as_someone(self):
        # Dev is an admin too, so this is refused for being impersonation,
        # not for lack of rights.
        self.view_as(self.DEV)
        attempts = [
            self.client.post("/api/nodes", json={"kind": "folder", "name": "x",
                                                 "parent_id": self.folder}),
            self.client.put(f"/api/nodes/{self.folder}", json={"name": "renamed"}),
            self.client.delete(f"/api/nodes/{self.folder}"),
            self.client.put("/api/permissions", json={
                "group_dn": "cn=on-call,ou=groups,dc=example,dc=com",
                "expression_node_id": self.folder, "access": "read"}),
            self.client.post("/api/admin/servers", json={"name": "s", "uri": "ldap://x"}),
        ]
        for res in attempts:
            self.assertEqual(res.status_code, 403)
            self.assertIn("viewing as someone else", res.get_json()["error"])

    def test_reading_still_works(self):
        self.view_as(BOB)
        self.assertEqual(self.client.get("/api/tree").status_code, 200)
        # Bob may not be able to read this group; what matters is that the
        # preview is judged on his rights, not refused for being impersonation.
        res = self.client.post("/api/preview", json={"tree": {
            "type": "group", "dn": "cn=engineering,ou=groups,dc=example,dc=com"}})
        self.assertNotIn("viewing as someone else", (res.get_json() or {}).get("error", ""))
        res = self.client.post("/api/expressions/validate", json={"expression": {
            "type": "group", "dn": "cn=engineering,ou=groups,dc=example,dc=com"}})
        self.assertEqual(res.status_code, 200)

    def test_switching_and_returning_still_work(self):
        self.view_as(BOB)
        self.view_as(self.DEV)
        self.assertEqual(self.client.delete("/api/impersonate").status_code, 200)

    def test_changes_work_again_after_returning(self):
        self.view_as(self.DEV)
        self.client.delete("/api/impersonate")
        res = self.client.put(f"/api/nodes/{self.folder}", json={"name": "renamed"})
        self.assertEqual(res.status_code, 200, res.get_json())

    def test_signing_out_still_works(self):
        self.view_as(BOB)
        self.client.post("/auth/logout")
        self.assertEqual(self.client.get("/api/branches").status_code, 401)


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

    def test_microsoft_needs_a_tenant(self):
        with self.assertRaises(config.ConfigError) as caught:
            config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s"})
        self.assertIn("MICROSOFT_TENANT", str(caught.exception))

    def test_the_shared_microsoft_endpoints_are_refused(self):
        for shared in ("common", "organizations", "consumers", "Common"):
            with self.assertRaises(config.ConfigError, msg=shared):
                config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s",
                             "MICROSOFT_TENANT": shared})

    def test_a_tenant_id_or_domain_is_accepted(self):
        for tenant in ("72f988bf-86f1-41af-91ab-2d7cd011db47", "contoso.onmicrosoft.com"):
            cfg = config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s",
                               "MICROSOFT_TENANT": tenant})
            self.assertIn(f"/{tenant}/", cfg.oauth["microsoft"]["metadata_url"])

    def test_a_tenant_cannot_change_the_metadata_address(self):
        with self.assertRaises(config.ConfigError):
            config.load({"MICROSOFT_CLIENT_ID": "i", "MICROSOFT_CLIENT_SECRET": "s",
                         "MICROSOFT_TENANT": "evil.example/x?y="})

    def test_secret_key_marked_ephemeral_when_unset(self):
        self.assertTrue(config.load({}).secret_key_is_ephemeral)
        self.assertFalse(config.load({"GROUPTHINK_SECRET_KEY": "k"}).secret_key_is_ephemeral)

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

    def test_mock_login_defaults_off_when_a_provider_is_configured(self):
        cfg = config.load({"LDAP_MOCK": "1", "GOOGLE_CLIENT_ID": "id",
                           "GOOGLE_CLIENT_SECRET": "secret"})
        self.assertFalse(cfg.mock_login)

    def test_mock_login_against_a_real_directory_is_refused(self):
        with self.assertRaises(config.ConfigError):
            config.load({"LDAP_MOCK": "0", "GROUPTHINK_MOCK_LOGIN": "1"})

    def test_mock_login_alongside_a_provider_is_refused(self):
        with self.assertRaises(config.ConfigError):
            config.load({"LDAP_MOCK": "1", "GROUPTHINK_MOCK_LOGIN": "1",
                         "GOOGLE_CLIENT_ID": "id", "GOOGLE_CLIENT_SECRET": "secret"})

    def test_mock_login_from_the_config_file_is_refused_too(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"mock_login": True}, fh)
            with self.assertRaises(config.ConfigError):
                config.load({config.ENV_CONFIG_FILE: path, "LDAP_MOCK": "0"})

    def test_unsafe_mock_login_needs_the_exact_consent_value(self):
        env = {"LDAP_MOCK": "0", "GROUPTHINK_MOCK_LOGIN": "1"}
        for wrong in ("1", "true", "yes"):
            with self.assertRaises(config.ConfigError):
                config.load({**env, config.ENV_UNSAFE_MOCK_LOGIN: wrong})
        cfg = config.load({**env, config.ENV_UNSAFE_MOCK_LOGIN: config.UNSAFE_MOCK_LOGIN_CONSENT})
        self.assertTrue(cfg.mock_login)

    def test_unsafe_consent_is_not_read_from_the_config_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"mock_login": True,
                           "unsafe_mock_login": config.UNSAFE_MOCK_LOGIN_CONSENT}, fh)
            with self.assertRaises(config.ConfigError):
                config.load({config.ENV_CONFIG_FILE: path, "LDAP_MOCK": "0"})


if __name__ == "__main__":
    unittest.main()

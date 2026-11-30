"""
Turning a provider identity into a directory DN.

Two things are under test, matching the two decisions a deployment makes:
where users are looked up (identity branches), and how a provider's claims are
matched against them (resolvers, including the callouts a service owner
supplies).

The invariant worth watching throughout: a resolver never produces an identity,
only something to look up, and the answer always has to be a person inside a
configured identity branch.

Run with:  python -m unittest test_identity -v
"""

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402
import db  # noqa: E402
import identity  # noqa: E402
import ldap_client  # noqa: E402
import store  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
PEOPLE = "ou=people,dc=example,dc=com"
GROUPS = "ou=groups,dc=example,dc=com"
ALICE = f"uid=alice,{PEOPLE}"
BOB = f"uid=bob,{PEOPLE}"
ENGINEERING = f"cn=engineering,{GROUPS}"


def who(email="alice@example.com", **claims):
    return identity.Identity(provider="google", email=email, name="Alice", claims=claims)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "identity.db")
        self.configure()
        db.bootstrap(self.path)

        self.admin = store.Principal.create("uid=root", [ADMIN_GROUP])
        conn = self.conn()
        self.server = store.add_server(conn, self.admin, "s", "ldap://x")
        store.add_source_branch(conn, self.admin, self.server, GROUPS, "Groups")
        self.people = store.add_identity_branch(conn, self.admin, self.server,
                                                PEOPLE, "Staff")
        conn.commit()

    def configure(self, **extra):
        config.reload({
            "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
            "GROUPTHINK_DB": self.path,
            "LDAP_MOCK": "1",
            **extra,
        })

    def resolvers(self, specs):
        self.configure(GROUPTHINK_IDENTITY_RESOLVERS=json.dumps(specs))

    def conn(self):
        if getattr(self, "_conn", None) is None:
            self._conn = db.connect(self.path)
            self.addCleanup(self._conn.close)
        return self._conn

    def resolve(self, identity_):
        return identity.resolve(identity_, self.conn())

    def add_mock_user(self, dn, name, email):
        """A second entry for the same person, to make a match ambiguous."""
        ldap_client._MOCK_USERS[dn] = {"name": name, "email": email}
        self.addCleanup(ldap_client._MOCK_USERS.pop, dn, None)


# ---------------------------------------------------------------------------
# Where users are looked up
# ---------------------------------------------------------------------------

class TestWhereUsersAreLookedUp(Base):
    def test_a_branch_is_searched(self):
        match = self.resolve(who("alice@example.com"))
        self.assertEqual(match.dn, ALICE)
        self.assertEqual(match.branch_label, "Staff")

    def test_with_no_branches_the_environment_directory_is_used(self):
        # What a small installation starts with, and what every test of this
        # application did before the table existed.
        conn = self.conn()
        store.delete_identity_branch(conn, self.admin, self.people)
        conn.commit()
        branches = identity.search_branches(conn)
        self.assertEqual([b["id"] for b in branches], [None])
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)

    def test_a_disabled_branch_is_not_consulted(self):
        conn = self.conn()
        store.update_identity_branch(conn, self.admin, self.people, enabled=False)
        conn.commit()
        # With no branch enabled the environment fallback takes over, so what
        # this proves is that the branch itself is out of the search.
        self.assertEqual([b["label"] for b in identity.search_branches(conn)],
                         [identity.env_branch()["label"]])

    def test_somebody_outside_every_branch_cannot_sign_in(self):
        conn = self.conn()
        store.update_identity_branch(conn, self.admin, self.people, enabled=False)
        store.add_identity_branch(conn, self.admin, self.server,
                                  "ou=contractors,dc=example,dc=com", "Contractors")
        conn.commit()
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who("alice@example.com"))
        self.assertIn("Contractors", str(cm.exception))

    def test_a_match_in_two_branches_is_refused_rather_than_guessed_at(self):
        # Picking one silently is how somebody ends up with another person's
        # permissions.
        self.add_mock_user("uid=alice,ou=legacy,dc=example,dc=com",
                           "Alice Chen", "alice@example.com")
        conn = self.conn()
        store.add_identity_branch(conn, self.admin, self.server,
                                  "ou=legacy,dc=example,dc=com", "Legacy")
        conn.commit()
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who("alice@example.com"))
        self.assertIn("more than one directory entry", str(cm.exception))

    def test_one_person_in_two_overlapping_branches_is_not_ambiguous(self):
        # The same DN found twice is one person, not two candidates.
        conn = self.conn()
        store.add_identity_branch(conn, self.admin, self.server,
                                  "dc=example,dc=com", "Everything")
        conn.commit()
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)

    def test_listing_users_spans_the_branches_and_folds_duplicates(self):
        conn = self.conn()
        store.add_identity_branch(conn, self.admin, self.server,
                                  "dc=example,dc=com", "Everything")
        conn.commit()
        users = identity.list_users(conn)
        dns = [u["dn"] for u in users]
        self.assertEqual(len(dns), len(set(dns)))
        self.assertIn(ALICE, dns)

    def test_user_exists_is_scoped_to_the_branches(self):
        conn = self.conn()
        self.assertTrue(identity.user_exists(ALICE, conn))
        # A real entry, but a group rather than a person in an identity branch.
        self.assertFalse(identity.user_exists(ENGINEERING, conn))

    def test_group_lookup_follows_the_user(self):
        groups = identity.groups_for(ALICE, self.conn())
        self.assertTrue(groups)
        self.assertTrue(all(g.endswith(GROUPS) for g in groups), groups)


class TestAdministeringBranches(Base):
    def test_registering_one_is_administrative(self):
        nobody = store.Principal.create("uid=nobody", [])
        with self.assertRaises(store.PermissionDenied):
            store.add_identity_branch(self.conn(), nobody, self.server, PEOPLE, "X")

    def test_changing_one_is_administrative(self):
        nobody = store.Principal.create("uid=nobody", [])
        with self.assertRaises(store.PermissionDenied):
            store.update_identity_branch(self.conn(), nobody, self.people, enabled=False)

    def test_the_same_branch_cannot_be_registered_twice(self):
        with self.assertRaises(store.Conflict):
            store.add_identity_branch(self.conn(), self.admin, self.server, PEOPLE, "Again")

    def test_a_user_filter_must_look_like_a_filter(self):
        with self.assertRaises(store.Conflict):
            store.update_identity_branch(self.conn(), self.admin, self.people,
                                         user_filter="objectClass=person")

    def test_deleting_the_server_reports_the_identity_branch_too(self):
        with self.assertRaises(store.Conflict) as cm:
            store.delete_server(self.conn(), self.admin, self.server)
        self.assertIn("Staff", str(cm.exception))


# ---------------------------------------------------------------------------
# How a provider identity is matched
# ---------------------------------------------------------------------------

class TestBuiltInResolvers(Base):
    def test_email_is_the_default(self):
        self.assertEqual([s["strategy"] for s in identity.configured_resolvers()], ["email"])
        self.assertEqual(self.resolve(who("bob@example.com")).dn, BOB)

    def test_an_email_that_matches_nobody_is_a_refusal(self):
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who("stranger@example.com"))
        self.assertIn("no matching entry", str(cm.exception))

    def test_a_claim_can_be_matched_against_a_directory_attribute(self):
        # The usual answer when a directory records the provider's own
        # identifier, which is a stronger join than an address people change.
        self.resolvers([{"strategy": "attribute", "claim": "sub", "attribute": "uid"}])
        self.assertEqual(self.resolve(who("", sub="alice")).dn, ALICE)

    def test_a_missing_claim_falls_through_to_the_next_resolver(self):
        self.resolvers([{"strategy": "attribute", "claim": "sub", "attribute": "uid"},
                        {"strategy": "email"}])
        self.assertEqual(self.resolve(who("bob@example.com")).dn, BOB)

    def test_a_dn_template_still_has_to_exist_in_a_branch(self):
        self.resolvers([{"strategy": "template", "dn": "uid={email_local}," + PEOPLE,
                         "email_domains": ["example.com"]}])
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("nobody@example.com"))

    def test_a_template_cannot_be_talked_out_of_its_branch(self):
        # The substituted value is RDN-escaped, so a comma in a claim is part of
        # the name rather than the start of another RDN.
        self.resolvers([{"strategy": "template", "dn": "uid={email_local}," + PEOPLE,
                         "email_domains": ["example.com"]}])
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("alice,ou=admins,dc=example,dc=com@example.com"))

    def test_the_first_resolver_that_finds_somebody_wins(self):
        self.resolvers([{"strategy": "email"},
                        {"strategy": "attribute", "claim": "sub", "attribute": "uid"}])
        self.assertEqual(self.resolve(who("alice@example.com", sub="bob")).dn, ALICE)


class TestTemplatesOnlyTrustAddressesFromTheirDomains(Base):
    """
    {email_local} is only someone's name in a domain the deployment owns:
    alice@attacker.example is not uid=alice.
    """

    TEMPLATE = "uid={email_local}," + PEOPLE

    def template(self, **extra):
        self.resolvers([{"strategy": "template", "dn": self.TEMPLATE, **extra}])

    def test_an_email_placeholder_without_email_domains_is_refused(self):
        for dn in (self.TEMPLATE, "uid={email}," + PEOPLE, "ou={email_domain}," + PEOPLE):
            self.resolvers([{"strategy": "template", "dn": dn}])
            with self.assertRaises(config.ConfigError, msg=dn):
                identity.configured_resolvers()

    def test_an_address_on_another_domain_matches_nobody(self):
        self.template(email_domains=["example.com"])
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("alice@attacker.example"))

    def test_an_address_on_an_allowed_domain_matches(self):
        self.template(email_domains=["example.com"])
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)

    def test_domains_compare_without_case(self):
        self.template(email_domains=["Example.COM"])
        self.assertEqual(self.resolve(who("alice@EXAMPLE.com")).dn, ALICE)

    def test_a_subdomain_is_not_its_parent(self):
        self.template(email_domains=["example.com"])
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("alice@evil.example.com"))

    def test_the_domain_is_the_part_after_the_last_at(self):
        self.template(email_domains=["example.com"])
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("alice@example.com@attacker.example"))

    def test_another_domain_falls_through_to_the_next_resolver(self):
        self.resolvers([{"strategy": "template", "dn": self.TEMPLATE,
                         "email_domains": ["example.com"]},
                        {"strategy": "attribute", "claim": "sub", "attribute": "uid"}])
        self.assertEqual(self.resolve(who("someone@attacker.example", sub="bob")).dn, BOB)

    def test_name_is_refused(self):
        self.resolvers([{"strategy": "template", "dn": "uid={name}," + PEOPLE}])
        with self.assertRaises(config.ConfigError):
            identity.configured_resolvers()

    def test_an_unknown_placeholder_is_refused_at_startup(self):
        self.resolvers([{"strategy": "template", "dn": "uid={nickname}," + PEOPLE}])
        with self.assertRaises(config.ConfigError):
            identity.configured_resolvers()

    def test_a_template_from_claims_alone_needs_no_domains(self):
        self.resolvers([{"strategy": "template", "dn": "uid={claims[sub]}," + PEOPLE}])
        self.assertEqual(self.resolve(who("", sub="alice")).dn, ALICE)


class TestResolverConfiguration(Base):
    def test_an_unknown_strategy_is_refused_before_anyone_signs_in(self):
        self.configure(GROUPTHINK_IDENTITY_RESOLVERS="wishful")
        with self.assertRaises(config.ConfigError):
            identity.configured_resolvers()

    def test_a_strategy_missing_its_settings_says_which(self):
        self.resolvers([{"strategy": "attribute", "claim": "sub"}])
        with self.assertRaises(config.ConfigError) as cm:
            identity.configured_resolvers()
        self.assertIn("attribute", str(cm.exception))

    def test_a_bare_strategy_name_is_accepted_for_the_simple_case(self):
        self.configure(GROUPTHINK_IDENTITY_RESOLVERS="email")
        self.assertEqual([s["strategy"] for s in identity.configured_resolvers()], ["email"])

    def test_malformed_json_is_reported_as_such(self):
        with self.assertRaises(config.ConfigError):
            self.configure(GROUPTHINK_IDENTITY_RESOLVERS="[{oops}")


# ---------------------------------------------------------------------------
# The callouts
# ---------------------------------------------------------------------------

class FakeHandlers:
    """Handlers for the python strategy, registered as an importable module."""

    @staticmethod
    def by_dn(payload):
        return {"dn": ALICE}

    @staticmethod
    def by_attribute(payload):
        return {"attribute": "uid", "value": payload["claims"].get("employee")}

    @staticmethod
    def by_email(payload):
        return {"email": payload["email"]}

    @staticmethod
    def bare_dn(payload):
        return BOB

    @staticmethod
    def no_opinion(payload):
        return None

    @staticmethod
    def refuse(payload):
        return {"error": "Your account is not eligible for this application."}

    @staticmethod
    def escape(payload):
        return {"dn": "cn=groupthink-admins," + GROUPS}

    @staticmethod
    def explode(payload):
        raise RuntimeError("the handler is broken")


class TestPythonCallout(Base):
    def setUp(self):
        super().setUp()
        module = types.ModuleType("fake_identity_handlers")
        for name in dir(FakeHandlers):
            if not name.startswith("_"):
                setattr(module, name, getattr(FakeHandlers, name))
        sys.modules["fake_identity_handlers"] = module
        self.addCleanup(sys.modules.pop, "fake_identity_handlers", None)

    def use(self, handler):
        self.resolvers([{"strategy": "python",
                         "handler": f"fake_identity_handlers:{handler}"}])

    def test_a_handler_can_name_a_dn(self):
        self.use("by_dn")
        self.assertEqual(self.resolve(who()).dn, ALICE)

    def test_a_handler_can_ask_for_an_attribute_search(self):
        self.use("by_attribute")
        self.assertEqual(self.resolve(who("", employee="bob")).dn, BOB)

    def test_a_handler_can_ask_for_an_email_search(self):
        self.use("by_email")
        self.assertEqual(self.resolve(who("bob@example.com")).dn, BOB)

    def test_a_bare_string_is_taken_as_a_dn(self):
        self.use("bare_dn")
        self.assertEqual(self.resolve(who()).dn, BOB)

    def test_a_handler_with_no_opinion_falls_through(self):
        self.resolvers([{"strategy": "python",
                         "handler": "fake_identity_handlers:no_opinion"},
                        {"strategy": "email"}])
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)

    def test_a_handler_can_refuse_in_its_own_words(self):
        self.use("refuse")
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who())
        self.assertIn("not eligible", str(cm.exception))

    def test_a_handler_cannot_produce_a_dn_outside_the_identity_branches(self):
        # The containment that makes it safe to let a service owner supply
        # code here: the worst a wrong handler does is match the wrong person
        # in a directory already trusted to say who people are.
        self.use("escape")
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who())
        self.assertIn("no matching entry", str(cm.exception))

    def test_a_handler_that_throws_refuses_the_sign_in(self):
        self.use("explode")
        with self.assertRaises(identity.IdentityError):
            self.resolve(who())

    def test_a_handler_that_cannot_be_imported_is_a_configuration_error(self):
        self.resolvers([{"strategy": "python", "handler": "no_such_module:resolve"}])
        with self.assertRaises(config.ConfigError):
            self.resolve(who())

    def test_a_handler_without_a_function_name_is_a_configuration_error(self):
        self.resolvers([{"strategy": "python", "handler": "fake_identity_handlers"}])
        with self.assertRaises(config.ConfigError):
            self.resolve(who())


PROGRAM = '''
import json, sys
payload = json.load(sys.stdin)
mode = sys.argv[1]
if mode == "dn":
    print(json.dumps({"dn": "%s"}))
elif mode == "attribute":
    print(json.dumps({"attribute": "uid", "value": payload["claims"].get("employee")}))
elif mode == "echo-email":
    print(json.dumps({"email": payload["email"]}))
elif mode == "refuse":
    print(json.dumps({"error": "This account is not eligible."}))
elif mode == "no-opinion":
    sys.exit(3)
elif mode == "broken":
    sys.stderr.write("something went wrong")
    sys.exit(1)
elif mode == "gibberish":
    print("not json at all")
elif mode == "hang":
    import time; time.sleep(30)
''' % ALICE


class TestCommandCallout(Base):
    def setUp(self):
        super().setUp()
        self.program = os.path.join(self.dir, "resolver.py")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write(PROGRAM)

    def use(self, mode, **extra):
        self.resolvers([{"strategy": "command",
                         "command": [sys.executable, self.program, mode], **extra}])

    def test_a_program_can_name_a_dn(self):
        self.use("dn")
        self.assertEqual(self.resolve(who()).dn, ALICE)

    def test_a_program_can_ask_for_an_attribute_search(self):
        self.use("attribute")
        self.assertEqual(self.resolve(who("", employee="bob")).dn, BOB)

    def test_the_program_is_given_the_identity_on_stdin(self):
        self.use("echo-email")
        self.assertEqual(self.resolve(who("bob@example.com")).dn, BOB)

    def test_exit_3_means_no_opinion_and_the_next_resolver_runs(self):
        self.resolvers([{"strategy": "command",
                         "command": [sys.executable, self.program, "no-opinion"]},
                        {"strategy": "email"}])
        self.assertEqual(self.resolve(who("alice@example.com")).dn, ALICE)

    def test_a_program_can_refuse_in_its_own_words(self):
        self.use("refuse")
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who())
        self.assertIn("not eligible", str(cm.exception))

    def test_a_failing_program_refuses_rather_than_falling_through(self):
        # Falling through to a weaker resolver is the wrong direction to fail
        # in for something that was meant to be authoritative.
        self.resolvers([{"strategy": "command",
                         "command": [sys.executable, self.program, "broken"]},
                        {"strategy": "email"}])
        with self.assertRaises(identity.IdentityError):
            self.resolve(who("alice@example.com"))

    def test_unreadable_output_is_a_refusal(self):
        self.use("gibberish")
        with self.assertRaises(identity.IdentityError):
            self.resolve(who())

    def test_a_program_that_does_not_answer_in_time_is_a_refusal(self):
        self.use("hang", timeout=1)
        with self.assertRaises(identity.IdentityError) as cm:
            self.resolve(who())
        self.assertIn("in time", str(cm.exception))

    def test_a_missing_program_is_a_configuration_error(self):
        self.resolvers([{"strategy": "command", "command": ["no-such-program-here"]}])
        with self.assertRaises(config.ConfigError):
            self.resolve(who())

    def test_a_command_line_string_is_refused_rather_than_split(self):
        self.resolvers([{"strategy": "command", "command": "resolve --json"}])
        with self.assertRaises(config.ConfigError):
            identity.configured_resolvers()

    def test_the_identity_reaches_the_program_on_stdin_and_never_on_its_command_line(self):
        # No shell, and nothing from the provider in the argument list: a claim
        # cannot become part of a command line however it is spelled.
        self.use("dn")
        seen = {}
        real = subprocess.run

        def spy(argv, **kwargs):
            seen["argv"] = argv
            seen["kwargs"] = kwargs
            return real(argv, **kwargs)

        identity.subprocess.run = spy
        self.addCleanup(setattr, identity.subprocess, "run", real)

        nasty = "alice@example.com; rm -rf /"
        self.resolve(who(nasty))
        self.assertEqual(seen["kwargs"]["shell"], False)
        self.assertNotIn(nasty, " ".join(seen["argv"]))
        self.assertIn(nasty, seen["kwargs"]["input"])


class TestFilterEscaping(unittest.TestCase):
    def test_a_value_cannot_widen_the_filter_it_is_placed_in(self):
        built = ldap_client.attribute_filter([("mail", "*")], "(objectClass=person)")
        self.assertIn(r"\2a", built)
        self.assertNotIn("(mail=*)", built)

    def test_several_attributes_are_ored(self):
        built = ldap_client.attribute_filter(
            [("mail", "a@b"), ("userPrincipalName", "a@b")], None)
        self.assertTrue(built.startswith("(|"))


if __name__ == "__main__":
    unittest.main()

"""
Tests for the leaf picker's search and browse endpoints.

The point of these is that the browser never sees more than it should: results
are bounded, permission-filtered, and cycle-filtered on the server.

Run with:  python -m unittest test_picker -v
"""

import os
import tempfile
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402

ADMIN_GROUP = "cn=set-builder-admins,ou=groups,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"      # admin
BOB = "uid=bob,ou=people,dc=example,dc=com"          # not
GROUPS_BASE = "ou=groups,dc=example,dc=com"
ENG_OU = "ou=eng,ou=groups,dc=example,dc=com"


def _fresh_app():
    tmp = tempfile.mkdtemp()
    config.reload({
        "SETBUILDER_ADMIN_GROUP": ADMIN_GROUP,
        "SETBUILDER_DB": os.path.join(tmp, "picker.db"),
        "SETBUILDER_SECRET_KEY": "test-key",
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
        self.client.post("/auth/mock/login", data={"user_dn": ALICE})

    def search(self, **params):
        from urllib.parse import urlencode
        res = self.client.get(f"/api/search?{urlencode(params)}")
        self.assertEqual(res.status_code, 200, res.get_data(as_text=True))
        return res.get_json()

    def names(self, data):
        return [r["name"] for r in data["results"]]


class TestRanking(unittest.TestCase):
    def setUp(self):
        self.app_module = _fresh_app()
        self.score = self.app_module._match_score

    def test_exact_beats_prefix_beats_substring(self):
        exact = self.score("eng", "", "eng")
        prefix = self.score("engineering", "", "eng")
        substring = self.score("legacy-eng-team", "", "eng")
        self.assertLess(exact, prefix)
        self.assertLess(prefix, substring)

    def test_word_boundary_beats_mid_word(self):
        boundary = self.score("core eng team", "", "eng")
        midword = self.score("strengthen", "", "eng")
        self.assertLess(boundary, midword)

    def test_path_only_match_ranks_last_but_still_matches(self):
        self.assertIsNotNone(self.score("widgets", "ou=eng / ou=groups", "eng"))
        self.assertGreater(self.score("widgets", "ou=eng / ou=groups", "eng"),
                           self.score("engineering", "", "eng"))

    def test_no_match_returns_none(self):
        self.assertIsNone(self.score("finance", "ou=corp", "engineering"))

    def test_all_tokens_must_appear_somewhere(self):
        # "eng platform" should find a platform group living under ou=eng.
        self.assertIsNotNone(self.score("platform", "ou=eng / ou=groups", "eng platform"))
        self.assertIsNone(self.score("platform", "ou=corp / ou=groups", "eng platform"))

    def test_empty_query_matches_everything(self):
        self.assertIsNotNone(self.score("anything", "", ""))


class TestCanonicalPaths(unittest.TestCase):
    """The AD canonicalName-style syntax: slash-separated, most significant
    first, attribute names optional."""

    def setUp(self):
        self.app_module = _fresh_app()
        self.segments = self.app_module.canonical_segments
        self.score = self.app_module._match_score
        self.term = self.app_module.directory_term

    def seg(self, dn):
        return self.segments(dn)

    def test_dn_becomes_a_canonical_path(self):
        self.assertEqual(
            self.seg("cn=platform,ou=eng,ou=groups,dc=example,dc=com"),
            ["example.com", "groups", "eng", "platform"])

    def test_domain_components_collapse_into_one_segment(self):
        self.assertEqual(self.seg("cn=x,dc=corp,dc=example,dc=com")[0], "corp.example.com")

    def test_dn_without_domain_components(self):
        self.assertEqual(self.seg("cn=x,ou=a"), ["a", "x"])

    def _match(self, dn, query):
        segs = self.seg(dn)
        return self.score(segs[-1], "", query, segs)

    def test_a_suffix_of_the_path_is_enough(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        for q in ("eng/platform", "groups/eng/platform", "example.com/groups/eng/platform"):
            self.assertIsNotNone(self._match(dn, q), q)

    def test_segments_need_not_be_contiguous(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNotNone(self._match(dn, "example.com/platform"))

    def test_attribute_names_may_be_given_or_dropped(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNotNone(self._match(dn, "ou=eng/cn=platform"))
        self.assertIsNotNone(self._match(dn, "eng/platform"))
        self.assertIsNotNone(self._match(dn, "ou=eng/platform"))

    def test_whitespace_around_separators_is_ignored(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNotNone(self._match(dn, " eng / platform "))

    def test_wrong_branch_does_not_match(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNone(self._match(dn, "corp/platform"))

    def test_order_matters(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNone(self._match(dn, "eng/groups/platform"))

    def test_leaf_may_be_a_prefix(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNotNone(self._match(dn, "eng/plat"))

    def test_trailing_slash_means_everything_underneath(self):
        under_eng = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        under_corp = "cn=finance,ou=corp,ou=groups,dc=example,dc=com"
        self.assertIsNotNone(self._match(under_eng, "eng/"))
        self.assertIsNone(self._match(under_corp, "eng/"))

    def test_trailing_slash_does_not_match_the_leaf_itself(self):
        dn = "cn=platform,ou=eng,ou=groups,dc=example,dc=com"
        self.assertIsNone(self._match(dn, "platform/"))

    def test_only_the_leaf_token_is_sent_to_the_directory(self):
        # A whole path would match nothing as an LDAP substring filter.
        self.assertEqual(self.term("eng/platform"), "platform")
        self.assertEqual(self.term("eng/"), "")
        self.assertEqual(self.term("platform"), "platform")

    def test_plain_queries_still_use_token_matching(self):
        self.assertIsNotNone(self.score("platform", "eng", "eng platform", None))


class TestSearch(Base):
    def test_finds_groups_by_name(self):
        names = self.names(self.search(q="engineering"))
        self.assertIn("engineering", names)

    def test_prefix_match_is_ranked_first(self):
        results = self.search(q="eng")["results"]
        self.assertEqual(results[0]["name"], "engineering")

    def test_finds_nested_groups_and_reports_their_path(self):
        results = self.search(q="platform")["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["name"], "platform")
        # Shown in canonical form, matching what the search box accepts.
        self.assertEqual(results[0]["path"], "eng")
        self.assertTrue(results[0]["source"])

    def test_path_token_narrows_the_search(self):
        # Both 'platform' and 'sre' live under ou=eng; 'corp' should exclude them.
        eng = set(self.names(self.search(q="eng")))
        self.assertIn("platform", eng)
        corp = set(self.names(self.search(q="corp")))
        self.assertIn("finance", corp)
        self.assertNotIn("platform", corp)

    def test_path_query_finds_a_nested_group(self):
        results = self.search(q="eng/platform")["results"]
        self.assertEqual([r["name"] for r in results], ["platform"])

    def test_path_query_excludes_the_wrong_branch(self):
        self.assertEqual(self.search(q="corp/platform")["results"], [])
        self.assertEqual([r["name"] for r in self.search(q="corp/finance")["results"]], ["finance"])

    def test_trailing_slash_lists_a_subtree(self):
        names = set(self.names(self.search(q="eng/")))
        self.assertEqual(names, {"platform", "sre"})

    def test_full_canonical_path_works(self):
        names = self.names(self.search(q="example.com/groups/eng/sre"))
        self.assertEqual(names, ["sre"])

    def test_attribute_prefixes_are_accepted(self):
        self.assertEqual(self.names(self.search(q="ou=eng/cn=platform")), ["platform"])

    def test_path_query_reaches_saved_expressions(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        folder = self.client.post(f"/api/branches/{branch}/nodes",
                                  json={"kind": "folder", "name": "access"}).get_json()["id"]
        self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "vpn-eng", "parent_id": folder,
            "expression": {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}})
        self.assertEqual(self.names(self.search(q="access/vpn-eng")), ["vpn-eng"])
        self.assertEqual(self.search(q="nowhere/vpn-eng")["results"], [])

    def test_results_show_the_path_in_the_same_form_you_type(self):
        row = self.search(q="platform")["results"][0]
        # Attribute names dropped, most significant first — 'eng', not 'ou=eng'.
        self.assertEqual(row["path"], "eng")

    def test_facets_split_the_two_kinds(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "eng-saved",
            "expression": {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"},
        })
        every = self.search(q="eng")
        kinds = {r["kind"] for r in every["results"]}
        self.assertEqual(kinds, {"group", "expression"})

        only_groups = self.search(q="eng", kind="group")
        self.assertEqual({r["kind"] for r in only_groups["results"]}, {"group"})
        only_exprs = self.search(q="eng", kind="expression")
        self.assertEqual({r["kind"] for r in only_exprs["results"]}, {"expression"})

    def test_limit_is_capped_server_side(self):
        data = self.search(q="", limit=2)
        self.assertLessEqual(len(data["results"]), 2)
        self.assertTrue(data["truncated"])
        # A caller asking for more than the cap does not get more than the cap.
        import ldap_client
        big = self.search(q="", limit=100000)
        self.assertLessEqual(len(big["results"]), ldap_client.MAX_SEARCH_LIMIT)

    def test_empty_query_returns_a_first_page(self):
        data = self.search(q="")
        self.assertGreater(len(data["results"]), 0)

    def test_cycle_forming_expressions_are_excluded(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        g = {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}
        a = self.client.post(f"/api/branches/{branch}/nodes",
                             json={"kind": "expression", "name": "alpha", "expression": g}).get_json()["id"]
        self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "beta",
            "expression": {"type": "ref", "node_id": a, "name": "alpha"}})

        free = self.names(self.search(q="", kind="expression"))
        self.assertIn("alpha", free)
        self.assertIn("beta", free)

        # Editing alpha: beta reads it, so offering beta would close a loop.
        editing = self.names(self.search(q="", kind="expression", for_node=a))
        self.assertIn("beta", free)
        self.assertNotIn("beta", editing)
        self.assertNotIn("alpha", editing)


class TestPermissionFiltering(Base):
    def setUp(self):
        super().setUp()
        import db
        import store
        self.store, self.db = store, db
        conn = db.connect()
        admin = store.Principal.create("system", [ADMIN_GROUP])
        src = [b for b in store.list_branches(conn, store.SOURCE)][0]
        # Bob may read only ou=eng, not the whole source branch.
        store.grant_source_read(conn, admin, "cn=on-call,ou=groups,dc=example,dc=com",
                                src["id"], scope_dn=ENG_OU)
        conn.commit()
        conn.close()

    def as_bob(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": BOB})

    def test_scoped_grant_limits_search_results(self):
        self.as_bob()
        names = self.names(self.search(q=""))
        self.assertIn("platform", names)          # inside ou=eng
        self.assertIn("sre", names)
        self.assertNotIn("finance", names)        # ou=corp, not granted
        self.assertNotIn("engineering", names)    # sits directly in ou=groups

    def test_user_with_no_grants_sees_nothing(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": "uid=jon,ou=people,dc=example,dc=com"})
        self.assertEqual(self.search(q="")["results"], [])

    def test_browse_roots_respect_grants(self):
        self.as_bob()
        roots = self.client.get("/api/browse").get_json()["children"]
        self.assertTrue(roots)                     # the source branch is readable
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": "uid=jon,ou=people,dc=example,dc=com"})
        self.assertEqual(self.client.get("/api/browse").get_json()["children"], [])

    def test_browse_children_are_filtered(self):
        self.as_bob()
        root = self.client.get("/api/browse").get_json()["children"][0]
        kids = self.client.get(f"/api/browse?node={root['id']}").get_json()["children"]
        names = {c["name"] for c in kids}
        # Containers are still listed so the tree can be walked down to ou=eng,
        # but the groups sitting directly in ou=groups are not readable.
        self.assertNotIn("engineering", names)
        self.assertNotIn("vpn-access", names)


class TestBrowse(Base):
    def test_roots_include_sources_and_expression_branches(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "saved",
            "expression": {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}})
        roots = self.client.get("/api/browse").get_json()["children"]
        ids = [r["id"] for r in roots]
        self.assertTrue(any(i.startswith("src:") for i in ids))
        self.assertTrue(any(i.startswith("exp:") for i in ids))

    def test_one_level_at_a_time(self):
        root = [c for c in self.client.get("/api/browse").get_json()["children"]
                if c["id"].startswith("src:")][0]
        kids = self.client.get(f"/api/browse?node={root['id']}").get_json()["children"]
        names = {c["name"] for c in kids}
        # ou=groups holds two sub-OUs and the flat groups — but not the groups
        # nested inside those OUs, which take another request.
        self.assertIn("eng", names)
        self.assertIn("corp", names)
        self.assertIn("engineering", names)
        self.assertNotIn("platform", names)

        eng = [c for c in kids if c["name"] == "eng"][0]
        self.assertTrue(eng["expandable"])
        deeper = self.client.get(f"/api/browse?node={eng['id']}").get_json()["children"]
        self.assertEqual({c["name"] for c in deeper}, {"platform", "sre"})

    def test_group_leaves_are_not_expandable(self):
        root = [c for c in self.client.get("/api/browse").get_json()["children"]
                if c["id"].startswith("src:")][0]
        kids = self.client.get(f"/api/browse?node={root['id']}").get_json()["children"]
        leaf = [c for c in kids if c["type"] == "group"][0]
        self.assertFalse(leaf["expandable"])
        self.assertIn("dn", leaf)

    def test_unknown_scope_is_rejected(self):
        self.assertEqual(self.client.get("/api/browse?node=bogus:1:x").status_code, 409)


class TestResolveRecents(Base):
    def test_valid_entries_come_back_in_order_and_stale_ones_vanish(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        node = self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "saved",
            "expression": {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}
        }).get_json()["id"]

        res = self.client.post("/api/leaves/resolve", json={"items": [
            {"kind": "expression", "node_id": node},
            {"kind": "group", "dn": f"cn=engineering,{GROUPS_BASE}"},
            {"kind": "group", "dn": "cn=long-deleted,ou=groups,dc=example,dc=com"},
            {"kind": "expression", "node_id": 99999},
        ]})
        items = res.get_json()["items"]
        self.assertEqual([i["name"] for i in items], ["saved", "engineering"])

    def test_recents_drop_out_when_they_would_be_circular(self):
        branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        g = {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}
        a = self.client.post(f"/api/branches/{branch}/nodes",
                             json={"kind": "expression", "name": "alpha", "expression": g}).get_json()["id"]
        b = self.client.post(f"/api/branches/{branch}/nodes", json={
            "kind": "expression", "name": "beta",
            "expression": {"type": "ref", "node_id": a, "name": "alpha"}}).get_json()["id"]

        items = self.client.post("/api/leaves/resolve",
                                 json={"items": [{"kind": "expression", "node_id": b}]}).get_json()["items"]
        self.assertEqual([i["name"] for i in items], ["beta"])

        # While editing alpha, beta is not a legal leaf, so it is not offered.
        items = self.client.post("/api/leaves/resolve", json={
            "items": [{"kind": "expression", "node_id": b}], "for_node": a}).get_json()["items"]
        self.assertEqual(items, [])

    def test_recents_are_refused_for_an_unreadable_group(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": "uid=jon,ou=people,dc=example,dc=com"})
        items = self.client.post("/api/leaves/resolve", json={"items": [
            {"kind": "group", "dn": f"cn=engineering,{GROUPS_BASE}"}]}).get_json()["items"]
        self.assertEqual(items, [])


class TestSaveLocations(Base):
    def setUp(self):
        super().setUp()
        self.branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        self.expr = {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}

    def locations(self, q=""):
        from urllib.parse import urlencode
        res = self.client.get(f"/api/save-locations?{urlencode({'q': q})}")
        self.assertEqual(res.status_code, 200)
        return res.get_json()["locations"]

    def save(self, name, folder_path, **extra):
        return self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "expression", "name": name, "expression": self.expr,
            "folder_path": folder_path, **extra})

    def test_branch_root_is_offered_to_an_admin(self):
        locs = self.locations()
        self.assertTrue(any(l["segments"] == [] for l in locs))

    def test_existing_folders_are_offered_with_their_paths(self):
        f = self.client.post(f"/api/branches/{self.branch}/nodes",
                             json={"kind": "folder", "name": "access"}).get_json()["id"]
        self.client.post(f"/api/branches/{self.branch}/nodes",
                         json={"kind": "folder", "name": "team", "parent_id": f})
        paths = {"/".join(l["segments"]) for l in self.locations()}
        self.assertIn("access", paths)
        self.assertIn("access/team", paths)

    def test_locations_are_searchable_by_canonical_path(self):
        f = self.client.post(f"/api/branches/{self.branch}/nodes",
                             json={"kind": "folder", "name": "access"}).get_json()["id"]
        self.client.post(f"/api/branches/{self.branch}/nodes",
                         json={"kind": "folder", "name": "team", "parent_id": f})
        found = {"/".join(l["segments"]) for l in self.locations("access/team")}
        self.assertEqual(found, {"access/team"})

    def test_expressions_are_not_offered_as_locations(self):
        self.save("thing", [])
        labels = {l["label"] for l in self.locations()}
        self.assertFalse(any("thing" in lbl for lbl in labels))

    def test_saving_creates_missing_folders(self):
        res = self.save("deep", ["access", "team", "sub"])
        self.assertEqual(res.status_code, 201, res.get_json())

        node = self.client.get(f"/api/nodes/{res.get_json()['id']}").get_json()
        self.assertEqual(node["name"], "deep")
        paths = {"/".join(l["segments"]) for l in self.locations()}
        self.assertIn("access", paths)
        self.assertIn("access/team", paths)
        self.assertIn("access/team/sub", paths)

    def test_existing_folders_are_reused_not_duplicated(self):
        self.save("one", ["access", "team"])
        self.save("two", ["access", "team"])
        made = [l for l in self.locations() if "/".join(l["segments"]) == "access/team"]
        self.assertEqual(len(made), 1)

    def test_folder_matching_ignores_case(self):
        self.save("one", ["Access"])
        self.save("two", ["access"])
        made = [l for l in self.locations() if l["segments"] and l["segments"][0].lower() == "access"]
        self.assertEqual(len(made), 1, "a second folder differing only in case was created")

    def test_saving_to_an_existing_path_still_works(self):
        f = self.client.post(f"/api/branches/{self.branch}/nodes",
                             json={"kind": "folder", "name": "access"}).get_json()["id"]
        res = self.save("here", ["access"])
        self.assertEqual(res.status_code, 201)
        self.assertEqual(self.client.get(f"/api/nodes/{res.get_json()['id']}").get_json()["parent_id"], f)

    def test_empty_path_saves_at_the_branch_root(self):
        res = self.save("top", [])
        self.assertEqual(res.status_code, 201)
        self.assertIsNone(self.client.get(f"/api/nodes/{res.get_json()['id']}").get_json()["parent_id"])

    def test_a_name_clash_still_fails_cleanly(self):
        self.save("dup", ["access"])
        again = self.save("dup", ["access"])
        self.assertEqual(again.status_code, 409)

    def test_parent_id_still_works(self):
        f = self.client.post(f"/api/branches/{self.branch}/nodes",
                             json={"kind": "folder", "name": "access"}).get_json()["id"]
        res = self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "expression", "name": "byparent", "expression": self.expr, "parent_id": f})
        self.assertEqual(res.status_code, 201)


class TestSaveLocationPermissions(Base):
    """Creating folders by naming them in a path must not sidestep the checks
    that creating them directly would face."""

    def setUp(self):
        super().setUp()
        self.branch = self.client.get("/api/branches").get_json()["outputs"][0]["id"]
        self.expr = {"type": "group", "dn": f"cn=engineering,{GROUPS_BASE}", "name": "engineering"}
        # A folder Bob owns, inside a branch he has no rights over.
        self.owned = self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "folder", "name": "bobs-area", "owner_dn": BOB}).get_json()["id"]
        import db, store
        conn = db.connect()
        admin = store.Principal.create("system", [ADMIN_GROUP])
        src = store.list_branches(conn, store.SOURCE)[0]
        store.grant_source_read(conn, admin, "cn=on-call,ou=groups,dc=example,dc=com", src["id"])
        conn.commit(); conn.close()

    def as_bob(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": BOB})

    def test_non_admin_cannot_create_at_the_branch_root_via_a_path(self):
        self.as_bob()
        res = self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "expression", "name": "sneaky", "expression": self.expr,
            "folder_path": ["brand-new-top-level"]})
        self.assertEqual(res.status_code, 403)

    def test_non_admin_can_create_below_a_folder_they_own(self):
        self.as_bob()
        res = self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "expression", "name": "mine", "expression": self.expr,
            "folder_path": ["bobs-area", "sub"]})
        self.assertEqual(res.status_code, 201, res.get_json())

    def test_refused_path_leaves_no_half_built_folders(self):
        self.as_bob()
        before = {l["label"] for l in self.client.get("/api/save-locations").get_json()["locations"]}
        self.client.post(f"/api/branches/{self.branch}/nodes", json={
            "kind": "expression", "name": "nope", "expression": self.expr,
            "folder_path": ["nowhere", "deeper"]})
        after = {l["label"] for l in self.client.get("/api/save-locations").get_json()["locations"]}
        self.assertEqual(before, after)

    def test_locations_only_include_what_the_user_can_write(self):
        self.as_bob()
        locs = self.client.get("/api/save-locations").get_json()["locations"]
        segs = {"/".join(l["segments"]) for l in locs}
        self.assertIn("bobs-area", segs)
        self.assertNotIn("", segs)          # the branch root needs admin


class TestUnboundedEndpointsAreGone(Base):
    def test_old_list_everything_routes_no_longer_exist(self):
        # Both used to return the entire directory / every saved expression.
        self.assertEqual(self.client.get("/api/groups").status_code, 404)
        self.assertEqual(self.client.get("/api/referenceable").status_code, 404)


if __name__ == "__main__":
    unittest.main()

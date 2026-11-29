"""
Tests for the administration API: servers, source branches, and the output
locations that say where a folder of the published set tree is written.

Run with:  python -m unittest test_admin_api -v
"""

import os
import tempfile
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
# Saves the fixtures. A real admin in the mock directory, because publishing
# re-checks that whoever saved an expression can still read its sources.
SAVER = "uid=alice,ou=people,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"      # admin
BOB = "uid=bob,ou=people,dc=example,dc=com"          # not
GROUPS_BASE = "ou=groups,dc=example,dc=com"
MANAGERS = f"cn=managers,{GROUPS_BASE}"
ENG = f"cn=engineering,{GROUPS_BASE}"


def _fresh_app():
    tmp = tempfile.mkdtemp()
    config.reload({
        "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
        "GROUPTHINK_DB": os.path.join(tmp, "admin.db"),
        "GROUPTHINK_SECRET_KEY": "test-key",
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
        self.client.post("/auth/mock/login", data={"user_dn": ALICE})
        self.expr = {"type": "group", "dn": ENG, "name": "engineering"}

    def overview(self):
        res = self.client.get("/api/admin/overview")
        self.assertEqual(res.status_code, 200, res.get_data(as_text=True))
        return res.get_json()

    def server_id(self):
        return self.overview()["servers"][0]["id"]

    def add_server(self, name="s2", uri="ldaps://s2.example.com", **kw):
        return self.client.post("/api/admin/servers", json={"name": name, "uri": uri, **kw})

    def add_source(self, label, base_dn, server_id=None):
        return self.client.post("/api/admin/source-branches", json={
            "server_id": server_id or self.server_id(), "label": label, "base_dn": base_dn})

    def folder(self, name, parent=None):
        r = self.client.post("/api/nodes", json={"kind": "folder", "name": name,
                                                 "parent_id": parent})
        self.assertEqual(r.status_code, 201, r.get_json())
        return r.get_json()["id"]

    def expression(self, name, parent=None):
        r = self.client.post("/api/nodes", json={"kind": "expression", "name": name,
                                                 "parent_id": parent, "expression": self.expr})
        self.assertEqual(r.status_code, 201, r.get_json())
        return r.get_json()["id"]

    def add_location(self, node_id, base_dn, label="dest", server_id=None, **kw):
        return self.client.post("/api/admin/output-locations", json={
            "node_id": node_id, "server_id": server_id or self.server_id(),
            "base_dn": base_dn, "label": label, **kw})

    def as_bob(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": BOB})


class TestAccessControl(Base):
    def test_page_is_admin_only(self):
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.as_bob()
        res = self.client.get("/admin")
        self.assertEqual(res.status_code, 403)
        self.assertIn("groupthink-admins", res.get_data(as_text=True))

    def test_every_admin_route_refuses_a_non_admin(self):
        self.as_bob()
        for method, url, body in [
            ("get", "/api/admin/overview", None),
            ("post", "/api/admin/servers", {"name": "x", "uri": "y"}),
            ("put", "/api/admin/servers/1", {"name": "x"}),
            ("delete", "/api/admin/servers/1", None),
            ("post", "/api/admin/source-branches", {"server_id": 1, "label": "l", "base_dn": "ou=x"}),
            ("put", "/api/admin/source-branches/1", {"label": "x"}),
            ("delete", "/api/admin/source-branches/1", None),
            ("post", "/api/admin/output-locations",
             {"node_id": 1, "server_id": 1, "label": "l", "base_dn": "ou=x"}),
            ("put", "/api/admin/output-locations/1", {"label": "x"}),
            ("delete", "/api/admin/output-locations/1", None),
        ]:
            res = getattr(self.client, method)(url, json=body)
            self.assertEqual(res.status_code, 403, f"{method} {url} was allowed")

    def test_admin_routes_need_a_session(self):
        self.client.post("/auth/logout")
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)
        self.assertEqual(self.client.get("/admin").status_code, 302)

    def test_an_impersonating_admin_loses_the_page(self):
        self.client.post("/api/impersonate", json={"user_dn": BOB})
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.client.delete("/api/impersonate")
        self.assertEqual(self.client.get("/admin").status_code, 200)


class TestServers(Base):
    def test_seeded_server_is_listed(self):
        self.assertEqual([s["name"] for s in self.overview()["servers"]], ["mock"])

    def test_add_and_update(self):
        self.assertEqual(self.add_server(bind_dn="cn=svc", bind_password_env="GROUPTHINK_BIND_S2",
                                         start_tls=True).status_code, 201)
        s = [x for x in self.overview()["servers"] if x["name"] == "s2"][0]
        self.assertEqual(s["bind_dn"], "cn=svc")
        self.assertTrue(s["start_tls"])

        self.client.put(f"/api/admin/servers/{s['id']}", json={"uri": "ldaps://moved.example.com"})
        s = [x for x in self.overview()["servers"] if x["name"] == "s2"][0]
        self.assertEqual(s["uri"], "ldaps://moved.example.com")

    def test_password_presence_is_reported_but_never_the_value(self):
        os.environ.pop("GROUPTHINK_BIND_S2", None)
        self.add_server(bind_password_env="GROUPTHINK_BIND_S2")
        s = [x for x in self.overview()["servers"] if x["name"] == "s2"][0]
        self.assertEqual(s["bind_password_env"], "GROUPTHINK_BIND_S2")
        self.assertFalse(s["bind_password_env_set"])

        os.environ["GROUPTHINK_BIND_S2"] = "hunter2"
        try:
            s = [x for x in self.overview()["servers"] if x["name"] == "s2"][0]
            self.assertTrue(s["bind_password_env_set"])
            self.assertNotIn("hunter2", self.client.get("/api/admin/overview").get_data(as_text=True))
        finally:
            os.environ.pop("GROUPTHINK_BIND_S2", None)

    def test_duplicate_name_is_refused(self):
        self.add_server()
        self.assertEqual(self.add_server().status_code, 409)

    def test_missing_fields_are_refused(self):
        self.assertEqual(self.client.post("/api/admin/servers", json={"uri": "x"}).status_code, 400)
        self.assertEqual(self.client.post("/api/admin/servers", json={"name": "x"}).status_code, 400)

    def test_deleting_a_server_with_source_branches_needs_confirmation(self):
        seeded = self.server_id()
        res = self.client.delete(f"/api/admin/servers/{seeded}")
        self.assertEqual(res.status_code, 409)
        self.assertIn("still holds", res.get_json()["error"])
        self.assertTrue(self.overview()["servers"])
        self.assertEqual(self.client.delete(f"/api/admin/servers/{seeded}?force=1").status_code, 200)
        self.assertEqual(self.overview()["servers"], [])

    def test_a_server_published_to_cannot_be_deleted(self):
        # RESTRICT on output_location.server_id: something is writing there.
        f = self.folder("area")
        self.add_location(f, "ou=out,dc=example,dc=com")
        res = self.client.delete(f"/api/admin/servers/{self.server_id()}?force=1")
        self.assertEqual(res.status_code, 409)


class TestSourceBranches(Base):
    def test_seeded_source_is_shown_and_no_output_is_assumed(self):
        data = self.overview()
        self.assertEqual([b["label"] for b in data["sources"]], ["Mock groups"])
        # Where evaluated groups go is a real decision; nothing is guessed.
        self.assertEqual(data["publications"], [])

    def test_add_relabel_and_remove(self):
        res = self.add_source("More groups", "ou=other,dc=example,dc=com")
        self.assertEqual(res.status_code, 201)
        branch = res.get_json()["id"]

        self.client.put(f"/api/admin/source-branches/{branch}", json={"label": "Renamed"})
        self.assertIn("Renamed", [b["label"] for b in self.overview()["sources"]])

        self.assertEqual(self.client.delete(f"/api/admin/source-branches/{branch}").status_code, 200)
        self.assertNotIn("Renamed", [b["label"] for b in self.overview()["sources"]])

    def test_duplicate_base_dn_on_one_server_is_refused(self):
        self.assertEqual(self.add_source("Dup", "ou=groups,dc=example,dc=com").status_code, 409)

    def test_grants_are_listed_and_revocable(self):
        source = self.overview()["sources"][0]["id"]
        res = self.client.post("/api/permissions", json={
            "group_dn": MANAGERS, "source_branch_id": source,
            "source_scope_dn": f"ou=eng,{GROUPS_BASE}"})
        self.assertEqual(res.status_code, 201)

        grants = self.overview()["sources"][0]["grants"]
        self.assertEqual([g["group_name"] for g in grants], ["managers"])
        self.assertEqual(grants[0]["scope_dn"], f"ou=eng,{GROUPS_BASE}")

        self.client.delete(f"/api/permissions/{grants[0]['id']}")
        self.assertEqual(self.overview()["sources"][0]["grants"], [])

    def test_grant_to_a_missing_group_is_refused(self):
        source = self.overview()["sources"][0]["id"]
        self.assertEqual(self.client.post("/api/permissions", json={
            "group_dn": "cn=ghost,ou=groups,dc=example,dc=com",
            "source_branch_id": source}).status_code, 409)


class TestOutputLocations(Base):
    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.e1 = self.expression("one", parent=self.area)
        self.e2 = self.expression("two", parent=self.team)

    def plan(self):
        return self.overview()["publications"]

    def test_a_folder_can_be_published_somewhere(self):
        self.assertEqual(self.add_location(self.area, "ou=out,dc=example,dc=com",
                                           "Production").status_code, 201)
        plan = self.plan()
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["node_id"], self.area)
        self.assertEqual([l["label"] for l in plan[0]["locations"]], ["Production"])
        # Covers everything beneath it.
        self.assertEqual(plan[0]["expression_count"], 2)
        self.assertEqual(plan[0]["folder_count"], 1)

    def test_two_locations_on_one_folder_is_how_mirroring_is_expressed(self):
        self.add_location(self.area, "ou=out,dc=example,dc=com", "Production")
        other = self.add_server(name="dr", uri="ldaps://dr.example.com").get_json()["id"]
        self.add_location(self.area, "ou=out,dc=dr,dc=example,dc=com", "DR", server_id=other)
        plan = self.plan()
        self.assertEqual(len(plan), 1, "one folder, not two publications")
        self.assertEqual(sorted(l["label"] for l in plan[0]["locations"]), ["DR", "Production"])

    def test_the_deepest_location_takes_over_its_subtree(self):
        self.add_location(self.area, "ou=out,dc=example,dc=com", "Outer")
        self.add_location(self.team, "ou=team,dc=example,dc=com", "Inner")
        plan = {p["node_id"]: p for p in self.plan()}
        self.assertEqual(set(plan), {self.area, self.team})
        # 'two' lives under team, so the outer location no longer covers it.
        self.assertEqual(plan[self.area]["expression_count"], 1)
        self.assertEqual(plan[self.team]["expression_count"], 1)

    def test_expressions_outside_every_location_are_reported(self):
        self.assertEqual(len(self.overview()["unpublished"]), 2)
        self.add_location(self.team, "ou=team,dc=example,dc=com")
        left = self.overview()["unpublished"]
        self.assertEqual([i["path"][-1] for i in left], ["one"])

    def test_an_expression_cannot_be_a_location(self):
        res = self.add_location(self.e1, "ou=nope,dc=example,dc=com")
        self.assertEqual(res.status_code, 409)
        self.assertIn("folder", res.get_json()["error"])

    def test_one_base_dn_cannot_be_claimed_twice(self):
        self.add_location(self.area, "ou=out,dc=example,dc=com")
        res = self.add_location(self.team, "ou=out,dc=example,dc=com")
        self.assertEqual(res.status_code, 409)

    def test_relabel_and_remove(self):
        loc = self.add_location(self.area, "ou=out,dc=example,dc=com", "Old").get_json()["id"]
        self.client.put(f"/api/admin/output-locations/{loc}", json={"label": "New"})
        self.assertEqual(self.plan()[0]["locations"][0]["label"], "New")
        self.assertEqual(self.client.delete(f"/api/admin/output-locations/{loc}").status_code, 200)
        self.assertEqual(self.plan(), [])

    def test_deleting_the_folder_takes_its_locations_with_it(self):
        self.add_location(self.team, "ou=team,dc=example,dc=com")
        self.client.delete(f"/api/nodes/{self.team}")
        self.assertEqual(self.plan(), [])

    def test_folders_are_offered_for_the_picker(self):
        paths = ["/".join(f["path"]) for f in self.overview()["folders"]]
        self.assertEqual(sorted(paths), ["area", "area/team"])

    def test_missing_fields_are_refused(self):
        self.assertEqual(self.client.post("/api/admin/output-locations", json={
            "node_id": self.area, "server_id": self.server_id()}).status_code, 400)
        self.assertEqual(self.client.post("/api/admin/output-locations", json={
            "label": "l", "base_dn": "ou=x"}).status_code, 400)


class TestWriteCredentials(Base):
    """Reading source groups and writing evaluated ones are different jobs, so a
    location can name its own identity."""

    def setUp(self):
        super().setUp()
        self.area = self.folder("area")

    def location(self):
        return self.overview()["publications"][0]["locations"][0]

    def test_a_location_falls_back_to_the_servers_identity(self):
        self.client.put(f"/api/admin/servers/{self.server_id()}",
                        json={"bind_dn": "cn=reader", "bind_password_env": "GROUPTHINK_BIND_READER"})
        self.add_location(self.area, "ou=out,dc=example,dc=com")
        loc = self.location()
        self.assertIsNone(loc["bind_dn"])
        self.assertEqual(loc["writes_as"], "cn=reader")
        self.assertEqual(loc["writes_as_identity"], "server")

    def test_a_location_can_name_its_own_writer(self):
        self.client.put(f"/api/admin/servers/{self.server_id()}",
                        json={"bind_dn": "cn=reader", "bind_password_env": "GROUPTHINK_BIND_READER"})
        self.add_location(self.area, "ou=out,dc=example,dc=com",
                          bind_dn="cn=writer", bind_password_env="GROUPTHINK_BIND_WRITER")
        loc = self.location()
        self.assertEqual(loc["writes_as"], "cn=writer")
        self.assertEqual(loc["writes_as_identity"], "location")

    def test_credentials_replace_the_servers_rather_than_merging(self):
        # A half-inherited identity — this DN with the server's password — is
        # not something anyone means.
        import db, store
        self.client.put(f"/api/admin/servers/{self.server_id()}",
                        json={"bind_dn": "cn=reader", "bind_password_env": "GROUPTHINK_BIND_READER"})
        self.add_location(self.area, "ou=out,dc=example,dc=com", bind_dn="cn=writer")
        conn = db.connect()
        info = store.output_connection(conn, self.location()["id"])
        conn.close()
        self.assertEqual(info["bind_dn"], "cn=writer")
        self.assertIsNone(info["bind_password_env"], "the server's password must not be inherited")

    def test_password_presence_is_reported_but_never_the_value(self):
        os.environ.pop("GROUPTHINK_BIND_WRITER", None)
        self.add_location(self.area, "ou=out,dc=example,dc=com",
                          bind_dn="cn=writer", bind_password_env="GROUPTHINK_BIND_WRITER")
        self.assertFalse(self.location()["bind_password_env_set"])

        os.environ["GROUPTHINK_BIND_WRITER"] = "s3cret"
        try:
            self.assertTrue(self.location()["bind_password_env_set"])
            self.assertNotIn("s3cret",
                             self.client.get("/api/admin/overview").get_data(as_text=True))
        finally:
            os.environ.pop("GROUPTHINK_BIND_WRITER", None)

    def test_the_writer_can_be_changed_and_handed_back(self):
        loc = self.add_location(self.area, "ou=out,dc=example,dc=com",
                                bind_dn="cn=writer").get_json()["id"]
        self.client.put(f"/api/admin/output-locations/{loc}", json={"bind_dn": "cn=other"})
        self.assertEqual(self.location()["writes_as"], "cn=other")
        # Clearing it hands writing back to the server's own credentials.
        self.client.put(f"/api/admin/output-locations/{loc}", json={"bind_dn": ""})
        self.assertEqual(self.location()["writes_as_identity"], "server")

    def test_relabelling_leaves_the_writer_alone(self):
        loc = self.add_location(self.area, "ou=out,dc=example,dc=com",
                                bind_dn="cn=writer").get_json()["id"]
        self.client.put(f"/api/admin/output-locations/{loc}", json={"label": "Renamed"})
        self.assertEqual(self.location()["label"], "Renamed")
        self.assertEqual(self.location()["writes_as"], "cn=writer")


class TestNestedDelegation(Base):
    """Nesting one location inside another is sub-delegation, not a clash: a
    pass over the parent skips subtrees that are delegated to their own."""

    def setUp(self):
        super().setUp()
        self.area = self.folder("area")
        self.team = self.folder("team", parent=self.area)
        self.expression("one", parent=self.area)
        self.expression("two", parent=self.team)

    def test_nesting_is_allowed(self):
        self.assertEqual(self.add_location(self.area, "ou=groupthink,dc=example,dc=com",
                                           "Root").status_code, 201)
        self.assertEqual(self.add_location(self.team, "ou=teams,ou=groupthink,dc=example,dc=com",
                                           "Teams").status_code, 201)

    def test_the_parent_reports_what_is_delegated_beneath_it(self):
        self.add_location(self.area, "ou=groupthink,dc=example,dc=com", "Root")
        self.add_location(self.team, "ou=teams,ou=groupthink,dc=example,dc=com", "Teams")
        plan = {p["path"][-1]: p for p in self.overview()["publications"]}
        root = plan["area"]["locations"][0]
        self.assertEqual([c["label"] for c in root["delegated_children"]], ["Teams"])
        # The nested one has nothing beneath it.
        self.assertEqual(plan["team"]["locations"][0]["delegated_children"], [])

    def test_siblings_are_not_reported_as_nested(self):
        self.add_location(self.area, "ou=a,dc=example,dc=com", "A")
        self.add_location(self.team, "ou=b,dc=example,dc=com", "B")
        for pub in self.overview()["publications"]:
            self.assertEqual(pub["locations"][0]["delegated_children"], [])

    def test_the_same_base_dn_still_cannot_be_claimed_twice(self):
        self.add_location(self.area, "ou=same,dc=example,dc=com")
        self.assertEqual(self.add_location(self.team, "ou=same,dc=example,dc=com").status_code, 409)

    def test_nesting_across_servers_is_not_nesting(self):
        other = self.add_server(name="other", uri="ldaps://other.example.com").get_json()["id"]
        self.add_location(self.area, "ou=groupthink,dc=example,dc=com", "Root")
        self.add_location(self.team, "ou=teams,ou=groupthink,dc=example,dc=com", "Elsewhere",
                          server_id=other)
        plan = {p["path"][-1]: p for p in self.overview()["publications"]}
        # Same DN shape, different directory — nothing is delegated.
        self.assertEqual(plan["area"]["locations"][0]["delegated_children"], [])


class TestPublicationPlanDirectly(unittest.TestCase):
    """The deepest-wins rule, exercised through the store."""

    def setUp(self):
        import db
        import store
        self.store, self.db = store, db
        config.reload({"GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP})
        self.conn = db.init_db(db.connect(":memory:"))
        self.addCleanup(self.conn.close)
        self.admin = store.Principal.create(SAVER, [ADMIN_GROUP])
        self.server = store.add_server(self.conn, self.admin, "s", "ldap://x")
        store.add_source_branch(self.conn, self.admin, self.server, GROUPS_BASE, "Src")

        self.a = store.create_folder(self.conn, self.admin, "a")
        self.b = store.create_folder(self.conn, self.admin, "b", parent_id=self.a)
        self.c = store.create_folder(self.conn, self.admin, "c", parent_id=self.b)
        expr = {"type": "group", "dn": ENG, "name": "engineering"}
        self.in_a = store.create_expression(self.conn, self.admin, "in-a", expr, parent_id=self.a)
        self.in_b = store.create_expression(self.conn, self.admin, "in-b", expr, parent_id=self.b)
        self.in_c = store.create_expression(self.conn, self.admin, "in-c", expr, parent_id=self.c)

    def loc(self, node, dn):
        return self.store.add_output_location(self.conn, self.admin, node, self.server, dn, dn)

    def test_nothing_published_when_no_locations(self):
        self.assertEqual(self.store.publication_plan(self.conn), [])
        self.assertEqual(self.store.output_locations_for(self.conn, self.in_c)["locations"], [])

    def test_a_node_publishes_to_the_nearest_anchor_above_it(self):
        self.loc(self.a, "ou=a")
        for node in (self.in_a, self.in_b, self.in_c):
            found = self.store.output_locations_for(self.conn, node)
            self.assertEqual(found["node_id"], self.a)

        self.loc(self.b, "ou=b")
        self.assertEqual(self.store.output_locations_for(self.conn, self.in_a)["node_id"], self.a)
        self.assertEqual(self.store.output_locations_for(self.conn, self.in_b)["node_id"], self.b)
        # Two levels down still resolves to b, the nearest anchor.
        self.assertEqual(self.store.output_locations_for(self.conn, self.in_c)["node_id"], self.b)

    def test_coverage_is_partitioned_between_anchors(self):
        self.loc(self.a, "ou=a")
        self.loc(self.c, "ou=c")
        plan = {p["node"]["id"]: p for p in self.store.publication_plan(self.conn)}
        self.assertEqual(set(plan), {self.a, self.c})
        covered_a = {n["id"] for n in plan[self.a]["expressions"]}
        covered_c = {n["id"] for n in plan[self.c]["expressions"]}
        self.assertEqual(covered_a, {self.in_a, self.in_b})
        self.assertEqual(covered_c, {self.in_c})
        self.assertFalse(covered_a & covered_c, "an expression must publish to one anchor")

    def test_several_locations_on_one_anchor(self):
        self.loc(self.a, "ou=a1")
        self.loc(self.a, "ou=a2")
        plan = self.store.publication_plan(self.conn)
        self.assertEqual(len(plan), 1)
        self.assertEqual(len(plan[0]["locations"]), 2)

    def test_only_an_admin_may_change_locations(self):
        nobody = self.store.Principal.create("uid=nobody", [])
        with self.assertRaises(self.store.PermissionDenied):
            self.store.add_output_location(self.conn, nobody, self.a, self.server, "ou=x", "x")
        loc = self.loc(self.a, "ou=a")
        with self.assertRaises(self.store.PermissionDenied):
            self.store.delete_output_location(self.conn, nobody, loc)


if __name__ == "__main__":
    unittest.main()

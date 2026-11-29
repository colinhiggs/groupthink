"""
Tests for the permissions interface: provenance, grantee validation, and that
every change needs write access.

Run with:  python -m unittest test_permissions_api -v
"""

import os
import tempfile
import unittest

os.environ.setdefault("LDAP_MOCK", "1")

import config  # noqa: E402

ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
ALICE = "uid=alice,ou=people,dc=example,dc=com"      # admin
BOB = "uid=bob,ou=people,dc=example,dc=com"          # not
GROUPS_BASE = "ou=groups,dc=example,dc=com"
ENG = f"cn=engineering,{GROUPS_BASE}"
MANAGERS = f"cn=managers,{GROUPS_BASE}"
ONCALL = f"cn=on-call,{GROUPS_BASE}"                 # bob is a member
GHOST = "cn=does-not-exist,ou=groups,dc=example,dc=com"


def _fresh_app():
    tmp = tempfile.mkdtemp()
    config.reload({
        "GROUPTHINK_ADMIN_GROUP": ADMIN_GROUP,
        "GROUPTHINK_DB": os.path.join(tmp, "perms.db"),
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

        self.top = self.mkfolder("area")
        self.mid = self.mkfolder("team", parent=self.top)
        self.leaf = self.mkexpr("thing", parent=self.mid)

    def mkfolder(self, name, parent=None, owner=None):
        body = {"kind": "folder", "name": name, "parent_id": parent}
        if owner:
            body["owner_dn"] = owner
        r = self.client.post("/api/nodes", json=body)
        self.assertEqual(r.status_code, 201, r.get_json())
        return r.get_json()["id"]

    def mkexpr(self, name, parent=None):
        r = self.client.post("/api/nodes", json={
            "kind": "expression", "name": name, "parent_id": parent, "expression": self.expr})
        self.assertEqual(r.status_code, 201, r.get_json())
        return r.get_json()["id"]

    def access(self, node_id):
        r = self.client.get(f"/api/nodes/{node_id}/access")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def put(self, group_dn, node_id, access):
        return self.client.put("/api/permissions", json={
            "group_dn": group_dn, "expression_node_id": node_id, "access": access})

    def delete(self, group_dn, node_id):
        return self.client.delete("/api/permissions", json={
            "group_dn": group_dn, "expression_node_id": node_id})

    def as_bob(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": BOB})

    def as_alice(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": ALICE})


class TestProvenance(Base):
    def test_grant_on_the_node_appears_as_granted_here(self):
        self.put(MANAGERS, self.leaf, "read")
        data = self.access(self.leaf)
        self.assertEqual([g["name"] for g in data["granted_here"]], ["managers"])
        self.assertEqual(data["inherited"], [])

    def test_grant_above_appears_as_inherited_and_names_its_source(self):
        self.put(MANAGERS, self.top, "read")
        data = self.access(self.leaf)
        self.assertEqual(data["granted_here"], [])
        self.assertEqual(len(data["inherited"]), 1)
        got = data["inherited"][0]
        self.assertEqual(got["name"], "managers")
        self.assertEqual(got["from_node_id"], self.top)
        self.assertEqual(got["from_name"], "area")

    def test_the_two_lists_are_kept_apart(self):
        self.put(MANAGERS, self.top, "read")
        self.put(ONCALL, self.leaf, "write")
        data = self.access(self.leaf)
        self.assertEqual([g["name"] for g in data["granted_here"]], ["on-call"])
        self.assertEqual([g["name"] for g in data["inherited"]], ["managers"])

    def test_path_and_owner_are_reported(self):
        data = self.access(self.leaf)
        self.assertEqual(data["node"]["path"], ["area", "team", "thing"])
        self.assertEqual(data["owner"]["dn"], ALICE)
        self.assertEqual(data["owner"]["name"], "alice")

    def test_ownership_above_is_reported(self):
        owned = self.mkfolder("bobs", owner=BOB)
        inner = self.mkexpr("inner", parent=owned)
        data = self.access(inner)
        got = data["ancestor_owners"]
        self.assertEqual([a["node_id"] for a in got], [owned])
        # The owner's name and the node's name are separate fields; conflating
        # them renders as "bob owns 'bob'".
        self.assertEqual(got[0]["name"], "bob")
        self.assertEqual(got[0]["node_name"], "bobs")

    def test_your_access_and_can_manage_are_reported(self):
        data = self.access(self.leaf)
        self.assertEqual(data["your_access"], "write")
        self.assertTrue(data["can_manage"])


class TestWriteRequiredToChange(Base):
    def setUp(self):
        super().setUp()
        # Bob can read the area but not write it.
        self.put(ONCALL, self.top, "read")

    def test_reader_can_see_who_has_access(self):
        self.as_bob()
        data = self.access(self.leaf)
        self.assertEqual(data["your_access"], "read")
        self.assertFalse(data["can_manage"])

    def test_reader_cannot_add_a_grant(self):
        self.as_bob()
        self.assertEqual(self.put(MANAGERS, self.leaf, "read").status_code, 403)

    def test_reader_cannot_change_an_existing_grant(self):
        self.as_alice()
        self.put(MANAGERS, self.leaf, "read")
        self.as_bob()
        self.assertEqual(self.put(MANAGERS, self.leaf, "write").status_code, 403)
        # And nothing changed.
        self.as_alice()
        self.assertEqual(self.access(self.leaf)["granted_here"][0]["access"], "read")

    def test_reader_cannot_remove_a_grant(self):
        self.as_alice()
        self.put(MANAGERS, self.leaf, "read")
        self.as_bob()
        self.assertEqual(self.delete(MANAGERS, self.leaf).status_code, 403)

    def test_reader_cannot_search_directory_groups_for_that_node(self):
        self.as_bob()
        res = self.client.get(f"/api/directory/groups?for_node={self.leaf}")
        self.assertEqual(res.status_code, 403)

    def test_a_writer_who_is_not_an_admin_can_manage_their_own_area(self):
        # Delegation is the point: write is enough, admin is not required.
        self.as_alice()
        self.put(ONCALL, self.mid, "write")
        self.as_bob()
        data = self.access(self.mid)
        self.assertTrue(data["can_manage"])
        self.assertEqual(self.put(MANAGERS, self.mid, "read").status_code, 200)
        self.assertEqual(self.client.get(f"/api/directory/groups?for_node={self.mid}").status_code, 200)

    def test_stranger_cannot_even_read_the_panel(self):
        self.client.post("/auth/logout")
        self.client.post("/auth/mock/login", data={"user_dn": "uid=jon,ou=people,dc=example,dc=com"})
        self.assertEqual(self.client.get(f"/api/nodes/{self.leaf}/access").status_code, 403)


class TestGranteeValidation(Base):
    def test_grant_to_a_missing_group_is_refused(self):
        res = self.put(GHOST, self.leaf, "read")
        self.assertEqual(res.status_code, 409)
        self.assertIn("does not exist", res.get_json()["error"])

    def test_the_older_grant_endpoint_validates_too(self):
        res = self.client.post("/api/permissions", json={
            "group_dn": GHOST, "expression_node_id": self.leaf, "access": "read"})
        self.assertEqual(res.status_code, 409)

    def test_source_grants_validate_the_grantee(self):
        import db, store
        conn = db.connect()
        src = store.list_source_branches(conn)[0]["id"]
        conn.close()
        self.assertEqual(self.client.post("/api/permissions", json={
            "group_dn": GHOST, "source_branch_id": src}).status_code, 409)
        self.assertEqual(self.client.post("/api/permissions", json={
            "group_dn": MANAGERS, "source_branch_id": src}).status_code, 201)

    def test_a_real_group_is_accepted(self):
        self.assertEqual(self.put(MANAGERS, self.leaf, "read").status_code, 200)


class TestDirectoryGroupSearch(Base):
    def test_searches_beyond_the_readable_source_branches(self):
        res = self.client.get(f"/api/directory/groups?for_node={self.leaf}&q=")
        names = {g["name"] for g in res.get_json()["groups"]}
        # Includes groups nested in OUs, and the admin group itself.
        self.assertIn("platform", names)
        self.assertIn("groupthink-admins", names)

    def test_filters_by_query(self):
        res = self.client.get(f"/api/directory/groups?for_node={self.leaf}&q=fin")
        self.assertEqual([g["name"] for g in res.get_json()["groups"]], ["finance"])

    def test_without_a_node_it_is_admin_only(self):
        self.assertEqual(self.client.get("/api/directory/groups").status_code, 200)
        self.as_bob()
        self.assertEqual(self.client.get("/api/directory/groups").status_code, 403)


class TestSetReplacesRatherThanStacking(Base):
    def test_changing_access_leaves_one_row_not_two(self):
        self.put(MANAGERS, self.leaf, "read")
        self.put(MANAGERS, self.leaf, "write")
        here = self.access(self.leaf)["granted_here"]
        self.assertEqual(len(here), 1)
        self.assertEqual(here[0]["access"], "write")

    def test_downgrading_works(self):
        self.put(MANAGERS, self.leaf, "write")
        self.put(MANAGERS, self.leaf, "read")
        here = self.access(self.leaf)["granted_here"]
        self.assertEqual([g["access"] for g in here], ["read"])

    def test_removing_a_grant_here_leaves_inherited_access_alone(self):
        self.put(MANAGERS, self.top, "read")
        self.put(MANAGERS, self.leaf, "write")
        self.delete(MANAGERS, self.leaf)
        data = self.access(self.leaf)
        self.assertEqual(data["granted_here"], [])
        # Still inherited from above — which is exactly what the panel must say.
        self.assertEqual([g["from_node_id"] for g in data["inherited"]], [self.top])

    def test_group_matching_ignores_case_and_spacing(self):
        self.put(MANAGERS, self.leaf, "read")
        self.put(MANAGERS.replace("cn=", "CN=").replace(",", ", "), self.leaf, "write")
        here = self.access(self.leaf)["granted_here"]
        self.assertEqual(len(here), 1, "a second row was created for the same group")
        self.assertEqual(here[0]["access"], "write")


class TestBrowseExposesAccess(Base):
    def test_browse_rows_carry_access_so_the_control_can_be_hidden(self):
        roots = self.client.get("/api/browse").get_json()["children"]
        exp_root = [c for c in roots if c["id"].startswith("exp:")][0]
        kids = self.client.get(f"/api/browse?node={exp_root['id']}").get_json()["children"]
        area = [c for c in kids if c["name"] == "area"][0]
        self.assertEqual(area["access"], "write")

        self.put(ONCALL, self.top, "read")
        self.as_bob()
        roots = self.client.get("/api/browse").get_json()["children"]
        exp_root = [c for c in roots if c["id"].startswith("exp:")][0]
        kids = self.client.get(f"/api/browse?node={exp_root['id']}").get_json()["children"]
        area = [c for c in kids if c["name"] == "area"][0]
        self.assertEqual(area["access"], "read")


class TestPreviewRespectsSourceGrants(Base):
    """A preview shows membership, so it must be refused wherever a save would be."""

    def preview(self, tree):
        return self.client.post("/api/preview", json={"tree": tree})

    def grant_bob_source_read(self):
        import db
        import store
        conn = db.connect()
        admin = store.Principal.create("system", [ADMIN_GROUP])
        src = store.list_source_branches(conn)[0]
        store.grant_source_read(conn, admin, ONCALL, src["id"])
        conn.commit()
        conn.close()

    def test_ungranted_source_group_is_refused(self):
        self.as_bob()
        r = self.preview({"type": "group", "dn": ENG})
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("members", r.get_json())

    def test_ungranted_group_nested_in_an_operation_is_refused(self):
        self.as_bob()
        r = self.preview({"type": "op", "op": "minus", "children": [
            {"type": "group", "dn": ENG}, {"type": "group", "dn": MANAGERS}]})
        self.assertEqual(r.status_code, 403)

    def test_granted_source_group_is_previewed(self):
        self.grant_bob_source_read()
        self.as_bob()
        r = self.preview({"type": "group", "dn": ENG})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertGreater(r.get_json()["member_count"], 0)

    def test_admin_may_preview_anything(self):
        r = self.preview({"type": "group", "dn": ENG})
        self.assertEqual(r.status_code, 200, r.get_json())

    def test_malformed_tree_is_a_bad_request(self):
        r = self.preview({"type": "op", "op": "union", "children": [{"type": "group", "dn": ENG}]})
        self.assertEqual(r.status_code, 400)


class TestOwnerMustBeInTheDirectory(Base):
    """An owner is shown in other people's access panels, so it cannot be free text."""

    CRAFTED = 'x" onmouseover="alert(1)" data-x="'

    def create(self, owner):
        return self.client.post("/api/nodes", json={
            "kind": "folder", "name": "owned", "parent_id": self.top, "owner_dn": owner})

    def test_unknown_owner_is_refused_on_create(self):
        self.assertEqual(self.create(GHOST).status_code, 409)
        self.assertEqual(self.create(self.CRAFTED).status_code, 409)

    def test_unknown_owner_is_refused_on_update(self):
        r = self.client.put(f"/api/nodes/{self.mid}", json={"owner_dn": self.CRAFTED})
        self.assertEqual(r.status_code, 409)
        self.assertNotEqual(self.access(self.mid)["owner"]["dn"], self.CRAFTED)

    def test_refused_update_changes_nothing_else(self):
        r = self.client.put(f"/api/nodes/{self.mid}", json={"name": "renamed", "owner_dn": GHOST})
        self.assertEqual(r.status_code, 409)
        self.assertNotEqual(self.client.get(f"/api/nodes/{self.mid}").get_json()["name"], "renamed")

    def test_writer_cannot_plant_an_owner_either(self):
        self.put(ONCALL, self.top, "write")
        self.as_bob()
        self.assertEqual(self.create(self.CRAFTED).status_code, 409)

    def test_a_person_or_a_group_may_own(self):
        self.assertEqual(self.create(BOB).status_code, 201)
        r = self.client.post("/api/nodes", json={
            "kind": "folder", "name": "group-owned", "parent_id": self.top, "owner_dn": ONCALL})
        self.assertEqual(r.status_code, 201, r.get_json())


if __name__ == "__main__":
    unittest.main()

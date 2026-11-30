"""
Publishing: turning saved expressions into real groups in a directory.

A run writes, under an output location's base DN, the groups a folder of the
published set tree defines — with fully evaluated memberships, the same names,
and the same hierarchy. preview() works out what a run would change without
changing anything; apply() does it.

The shape of a run, per output location:

  1. store.publication_plan() says which folder anchors the location and which
     expressions it covers — the deepest anchor wins, so an expression belongs
     to exactly one location per chain.

  2. Expressions are evaluated in dependency order, so a shared sub-expression
     is computed once rather than re-walked for every reference to it. Source
     group membership is read through a per-run cache, which also gives the
     whole run one consistent snapshot of the directory.

  3. The desired entries are derived: a container per folder, a group per
     expression, at DNs mirroring the tree.

  4. The current entries are read back and compared.

  5. apply() only: the location is leased, the difference is written, and the
     run is recorded.

Two things are deliberately excluded from a location's view. Subtrees belonging
to a *nested* output location are skipped entirely — that is sub-delegation, and
they are written by their own runs. And evaluation uses a system identity rather
than the caller's, because a published group reflects the expression as defined,
not as whoever pressed the button happens to see it.
"""

import config
import identity
import ldap_client
import set_expr
import store

# Members are counted rather than listed in a report, with a handful shown so a
# reader can sanity-check it. Whole membership lists would be unreadable and,
# for a large group, a lot of data to move for no benefit.
SAMPLE_MEMBERS = 5

CONTAINER = ldap_client.CONTAINER
GROUP = ldap_client.GROUP


def system_principal():
    """
    The identity a publishing run evaluates as.

    Full rights, deliberately: what a group contains is a property of the
    expression, not of whoever triggered the run. Making it depend on the
    caller would mean two administrators publishing different memberships from
    the same definition.
    """
    return store.Principal.create("system:publisher", [config.current().admin_group])


# Escaping an RDN value per RFC 4514, so a name with a comma cannot alter a DN.
# It lives in config because the identity resolvers build a DN out of a provider
# claim and need exactly the same treatment; neither side owns it.
escape_rdn_value = config.escape_rdn_value


def child_dn(name, parent_dn, attr):
    return f"{attr}={escape_rdn_value(name)},{parent_dn}"


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

class Evaluator:
    """
    Evaluates saved expressions, once each, against one snapshot of the sources.

    Two caches, for different reasons. Source group membership is cached because
    reading it is the expensive part and because a run wants a consistent view —
    a group that changes half way through would otherwise produce a plan that
    was never true at any single moment. Expression results are cached because
    references are common, and without it a widely-referenced expression is
    recomputed once per reference.
    """

    def __init__(self, conn, principal=None, ldap=ldap_client, voucher_for=None):
        self.conn = conn
        self.principal = principal or system_principal()
        self.ldap = ldap
        self._groups = {}
        self._results = {}
        self._resolve = store.resolver_for(conn, self.principal)
        self.source_reads = 0
        # Who each expression's source reads rest on, looked up once per run.
        self._voucher_for = voucher_for or (lambda dn: identity.principal_for(dn, conn))
        self._vouchers = {}

    def _voucher(self, dn):
        if dn not in self._vouchers:
            self._vouchers[dn] = self._voucher_for(dn)
        return self._vouchers[dn]

    def group_members(self, dn):
        if dn not in self._groups:
            self.source_reads += 1
            try:
                self._groups[dn] = set(self.ldap.group_members(dn))
            except KeyError:
                # A source group that has gone away: report it as empty rather
                # than failing the run, and let the caller warn about it.
                self._groups[dn] = set()
        return self._groups[dn]

    def members_of(self, node_id):
        """The evaluated membership of one saved expression."""
        if node_id in self._results:
            return self._results[node_id]

        # Depth first through the reference graph, so every dependency is in
        # the cache before this expression asks for it.
        for dependency in store.dependencies_closure(self.conn, node_id):
            if dependency not in self._results:
                self._evaluate(dependency)
        return self._evaluate(node_id)

    def _evaluate(self, node_id):
        if node_id in self._results:
            return self._results[node_id]
        expr = store.node_expression(self.conn, self.principal, node_id)
        if expr is None:
            self._results[node_id] = set()
            return self._results[node_id]
        # The run evaluates with full rights, so it has to ask on the saver's
        # behalf whether they can still read what this reads.
        node = store.get_node(self.conn, node_id)
        store.require_sources_still_readable(
            self.conn, node, self._voucher(store.expression_voucher(node)))
        # Seed with a placeholder so a cycle that somehow reached the database
        # cannot loop here; store.py refuses to save one.
        self._results[node_id] = set()
        result = set_expr.evaluate(expr, self.group_members, self._resolve,
                                   ref_members=self._results.get)
        self._results[node_id] = result
        return result


# ---------------------------------------------------------------------------
# Desired state
# ---------------------------------------------------------------------------

def desired_entries(conn, plan_entry, base_dn, evaluator, skip_prefixes=()):
    """
    What a location's subtree should contain: {dn: {"kind", "members", "node_id"}}.

    Folders become containers and expressions become groups, at DNs mirroring
    the tree beneath the anchor. The anchor folder itself is the base DN — it is
    not repeated inside it.
    """
    anchor = plan_entry["node"]
    anchor_path_len = len(store.node_path_names(conn, anchor))
    entries = {base_dn: {"kind": CONTAINER, "members": set(), "node_id": anchor["id"]}}

    for node in plan_entry["covered"]:
        names = store.node_path_names(conn, node)[anchor_path_len:]
        dn = base_dn
        for name in names[:-1]:
            dn = child_dn(name, dn, "ou")
        leaf = names[-1]
        if node["kind"] == store.FOLDER:
            dn = child_dn(leaf, dn, "ou")
            entries[dn] = {"kind": CONTAINER, "members": set(), "node_id": node["id"]}
        else:
            dn = child_dn(leaf, dn, "cn")
            entries[dn] = {"kind": GROUP, "node_id": node["id"],
                           "members": evaluator.members_of(node["id"])}

    if skip_prefixes:
        entries = {dn: e for dn, e in entries.items()
                   if not _under_any(dn, skip_prefixes)}
    return entries


def _under_any(dn, prefixes):
    return any(store.dn_within(dn, prefix) for prefix in prefixes)


# ---------------------------------------------------------------------------
# The dry run
# ---------------------------------------------------------------------------

def preview_location(conn, location, plan_entry, evaluator, ldap=ldap_client):
    """
    What one output location's next run would change. Reads only.
    """
    info = store.output_connection(conn, location["id"])
    base_dn = location["base_dn"]
    # Nested locations are sub-delegated: their subtrees belong to their own
    # runs, and treating their entries as unrecognised would delete them.
    children = store.locations_within(conn, location["id"])
    skip = [c["base_dn"] for c in children]

    report = {
        "location_id": location["id"],
        "label": location["label"],
        "base_dn": base_dn,
        "server_name": None,
        "writes_as": info["bind_dn"],
        "writes_as_identity": info["identity"],
        "anchor_path": store.node_path_names(conn, plan_entry["node"]),
        "skipped_subtrees": skip,
        "create": [], "update": [], "delete": [],
        # Entries already there, matching what is wanted, that this run will
        # record as its own; entries it did not write and will not touch; and
        # entries it did not write but would have to change, which stop the run.
        "adopt": [], "unmanaged": [], "conflicts": [],
        "unchanged": 0,
        "current_count": 0,
        "current_deletable": 0,
        "cannot_write": [],
        "warnings": [],
        "error": None,
    }

    # A preview takes no lease — it only reads — but a run in progress means
    # the target is being changed underneath it, so the report would be a
    # snapshot of something already out of date.
    running = store.active_run(conn, location["id"])
    if running is not None:
        report["warnings"].append(
            f"A run started at {running['started_at']} by {running['worker_id']} is still "
            "in progress, so the target is changing as this is read.")

    try:
        server = store.get_server(conn, location["server_id"])
        report["server_name"] = server["name"]
        desired = desired_entries(conn, plan_entry, base_dn, evaluator, skip)
    except Exception as e:                       # evaluation or lookup failure
        report["error"] = str(e)
        return report

    if info["bind_password_env"] and not _env_set(info["bind_password_env"]):
        try:
            config.check_bind_password_env(info["bind_password_env"])
            problem = f"{info['bind_password_env']} is not set"
        except config.ConfigError as e:
            problem = str(e)
        report["warnings"].append(f"{problem}, so the run would not be able to bind.")

    try:
        current = ldap.read_output_subtree(base_dn, server=_server_dict(server, info))
    except Exception as e:
        report["error"] = f"Could not read the target: {e}"
        return report
    current = {dn: e for dn, e in current.items() if not _under_any(dn, skip)}
    report["current_count"] = len(current)

    # Only entries this location's runs wrote are changed or deleted. A location
    # published before that was recorded has no record at all, but anything
    # foreign under it was deleted by those earlier runs, so on its first run
    # since, everything there is taken to be its own.
    managed = store.managed_entries(conn, location["id"])
    adopting_all = not managed and store.has_published_before(conn, location["id"])
    report["adopting_all"] = adopting_all

    def ours(dn):
        return adopting_all or config.normalize_identifier(dn) in managed

    # The base DN is never deleted, so it is not part of what a run could remove.
    report["current_deletable"] = len([dn for dn in current if dn != base_dn and ours(dn)])

    for dn, want in sorted(desired.items()):
        # An empty group cannot be written at all: a standard groupOfNames
        # requires at least one member. It is neither a create nor an update —
        # counting it as one would leave the preview permanently reporting work
        # that a run then declines to do, and a report that never reaches zero
        # is a report nobody trusts.
        if want["kind"] == GROUP and not want["members"]:
            report["cannot_write"].append({"dn": dn, "reason": "no members"})
            report["warnings"].append(
                f"{dn} cannot be written: it has no members, and a standard "
                "groupOfNames requires at least one. It needs a placeholder "
                "member or a different objectClass.")
            continue

        have = current.get(dn)
        if have is None:
            report["create"].append(_entry_summary(dn, want))
        elif not ours(dn) and (have["kind"] != want["kind"] or (
                want["kind"] == GROUP and have["members"] != want["members"])):
            # Something else's entry where this one belongs. Overwriting it
            # would destroy whatever it was for, so the run stops instead.
            report["conflicts"].append({"dn": dn, "kind": have["kind"]})
        elif not ours(dn) and want["kind"] == GROUP:
            # Already exactly what is wanted — most likely written by a run that
            # stopped before recording it — so it can safely be taken over.
            report["adopt"].append(dn)
            report["unchanged"] += 1
        elif have["kind"] != want["kind"]:
            report["warnings"].append(
                f"{dn} exists as a {have['kind']} but should be a {want['kind']}; "
                "a run would have to replace it.")
            report["update"].append({"dn": dn, "kind": want["kind"],
                                     "add": [], "remove": [], "replaces_kind": have["kind"]})
        elif want["kind"] == GROUP and have["members"] != want["members"]:
            added = sorted(want["members"] - have["members"])
            removed = sorted(have["members"] - want["members"])
            report["update"].append({
                "dn": dn, "kind": GROUP,
                "add_count": len(added), "remove_count": len(removed),
                "add": added[:SAMPLE_MEMBERS], "remove": removed[:SAMPLE_MEMBERS],
            })
        else:
            report["unchanged"] += 1

    for dn in sorted(current):
        if dn not in desired:
            if ours(dn):
                report["delete"].append(_entry_summary(dn, current[dn]))
            else:
                report["unmanaged"].append(dn)

    if report["unmanaged"]:
        report["warnings"].append(
            f"{len(report['unmanaged'])} entr{'y' if len(report['unmanaged']) == 1 else 'ies'} "
            "under this location were not written by Groupthink and are left alone.")
    if adopting_all:
        # Everything that stays is this location's from now on.
        report["adopt"] = sorted(dn for dn in current if dn in desired)
    if report["conflicts"]:
        names = ", ".join(c["dn"] for c in report["conflicts"][:SAMPLE_MEMBERS])
        report["error"] = (
            f"{len(report['conflicts'])} entr{'y' if len(report['conflicts']) == 1 else 'ies'} "
            f"already exist where Groupthink would write, and were not written by it: "
            f"{names}. They are not overwritten. Remove or rename them in the "
            "directory, or rename the expression or folder in Groupthink.")
    return report


def _entry_summary(dn, entry):
    summary = {"dn": dn, "kind": entry["kind"]}
    if entry["kind"] == GROUP:
        members = sorted(entry.get("members") or ())
        summary["member_count"] = len(members)
        summary["members"] = members[:SAMPLE_MEMBERS]
    return summary


def _server_dict(server, info):
    return {"uri": server["uri"], "bind_dn": info["bind_dn"],
            "bind_password_env": info["bind_password_env"],
            "start_tls": server["start_tls"]}


def _env_set(name):
    return config.bind_password_set(name)


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------
#
# The dangerous half. Three things make it survivable:
#
#   - The lease. One worker writes a location at a time, and a run that loses
#     its lease stops rather than writing over whoever took over.
#   - The bulk-delete guard. A tree emptied by accident would otherwise be
#     faithfully reproduced as mass deletion in a directory, which is the worst
#     thing this program could do.
#   - Ordering. Containers before their contents, contents before their
#     containers. A directory refuses the wrong order, so getting it wrong
#     means a half-applied run rather than silent damage — but half-applied is
#     still worth avoiding.
#
# There are no transactions in LDAP, so a run is idempotent and re-runnable
# rather than atomic. Running it twice changes nothing the second time.

MAX_DELETES = 25
LEASE_SECONDS = store.DEFAULT_LEASE_SECONDS


def _depth(dn):
    return dn.count(",")


class BulkDeleteRefused(Exception):
    """A run that would delete more than seems credible, stopped before writing."""


def _check_delete_guard(report, max_deletes):
    """
    Refuse a run that would delete implausibly much.

    An expression or folder deleted here becomes a deletion in a directory,
    which is correct and is the point — but an accident upstream (a folder
    removed by mistake, a base DN pointed at the wrong place) has the same
    shape, and at that size the difference matters more than the delay.

    Measured against what is actually deletable, which excludes the base DN:
    the base is never removed, so counting it would mean "everything would go"
    could never be true and the second rule would never fire.
    """
    deletes = len(report["delete"])
    deletable = report["current_deletable"]
    if deletes > max_deletes:
        raise BulkDeleteRefused(
            f"{deletes} entries would be deleted, more than the limit of {max_deletes}. "
            "Check the preview, then run it again allowing bulk deletion if that is right.")
    if deletes and deletable > 1 and deletes >= deletable:
        raise BulkDeleteRefused(
            f"Every one of the {deletable} entries under this location would be deleted. "
            "Check the preview, then run it again allowing bulk deletion if that is right.")


def apply_location(conn, location, plan_entry, evaluator, ldap=ldap_client,
                   worker_id=None, max_deletes=MAX_DELETES, allow_bulk_delete=False):
    """
    Bring one output location into line with the tree. Writes.

    Returns the same report a preview does, with `applied` saying whether it
    got that far and the counts describing what was actually done.
    """
    worker_id = worker_id or store.default_worker_id()
    report = preview_location(conn, location, plan_entry, evaluator, ldap)
    report["applied"] = False
    report["run_id"] = None
    report["skipped"] = None
    report["counts"] = {"created": 0, "updated": 0, "deleted": 0}

    # The lease comes before the check for an error in the plan, so a run that
    # fails at that stage — an expression that cannot be evaluated, a target
    # that cannot be read — is recorded like any other failure. It then shows
    # in the run history and counts towards the backoff in store.schedule_state;
    # returning early instead would leave the history looking as if nothing had
    # been attempted, and retry an unreachable target on every tick.
    run = store.acquire_lease(conn, location["id"], worker_id, seconds=LEASE_SECONDS)
    conn.commit()
    if run is None:
        held = store.active_run(conn, location["id"])
        report["skipped"] = (
            f"Another run is already writing this location"
            f"{' (' + held['worker_id'] + ')' if held else ''}.")
        return report
    report["run_id"] = run["id"]

    if report["error"]:
        store.complete_run(conn, run["id"], worker_id, error=report["error"])
        conn.commit()
        return report

    server = _server_dict(store.get_server(conn, location["server_id"]),
                          store.output_connection(conn, location["id"]))
    base_dn = location["base_dn"]
    skip = report["skipped_subtrees"]
    done = report["counts"]
    error = None

    # Everything from here is inside the try, so whatever fails, the run is
    # completed and the lease released rather than left "running" until it
    # expires.
    try:
        # Once, not once per entry: the evaluator is cached, but rebuilding the
        # whole map for every DN would still be quadratic in the size of the tree.
        desired = desired_entries(conn, plan_entry, base_dn, evaluator, skip)

        # Recorded as each write happens, not at the end, so a run that stops
        # part way still knows what it wrote. The base DN is always recorded:
        # it is never deleted, and an empty record would otherwise read as a
        # location published before records were kept.
        location_id = location["id"]
        store.mark_managed(conn, location_id, [base_dn] + report["adopt"])

        if not allow_bulk_delete:
            _check_delete_guard(report, max_deletes)

        def guard(dn):
            # Belt and braces over the directory's own permissions: never touch
            # anything outside this location, or inside one delegated below it.
            if not store.dn_within(dn, base_dn):
                raise RuntimeError(f"Refusing to write {dn}: outside {base_dn}")
            if _under_any(dn, skip):
                raise RuntimeError(f"Refusing to write {dn}: belongs to a nested location")

        def renew():
            if not store.renew_lease(conn, run["id"], worker_id, seconds=LEASE_SECONDS):
                raise RuntimeError(
                    "Lost the lease on this location — another worker has taken it, "
                    "so this run stopped rather than writing over it.")
            conn.commit()

        # A DN whose kind is wrong has to go before the right thing can take
        # its place.
        replacements = [u for u in report["update"] if u.get("replaces_kind")]
        for change in sorted(replacements, key=lambda u: _depth(u["dn"]), reverse=True):
            guard(change["dn"])
            ldap.delete_entry(change["dn"], server=server)
        renew()

        # Containers before what goes inside them.
        creations = list(report["create"]) + [
            {"dn": u["dn"], "kind": u["kind"]} for u in replacements]
        for item in sorted(creations, key=lambda c: _depth(c["dn"])):
            dn = item["dn"]
            guard(dn)
            want = desired[dn]
            if want["kind"] == CONTAINER:
                ldap.create_container(dn, base_dn, server=server)
            elif not want["members"]:
                continue                        # excluded by the preview already
            else:
                ldap.create_group(dn, want["members"], base_dn, server=server)
            store.mark_managed(conn, location_id, [dn])
            done["created"] += 1
        renew()

        for change in report["update"]:
            if change.get("replaces_kind"):
                continue
            dn = change["dn"]
            guard(dn)
            want = desired[dn]
            if not want["members"]:
                continue                        # excluded by the preview already
            ldap.set_group_members(dn, want["members"], server=server)
            store.mark_managed(conn, location_id, [dn])
            done["updated"] += 1
        renew()

        # Contents before their containers.
        for item in sorted(report["delete"], key=lambda d: _depth(d["dn"]), reverse=True):
            guard(item["dn"])
            ldap.delete_entry(item["dn"], server=server)
            store.unmark_managed(conn, location_id, [item["dn"]])
            done["deleted"] += 1

        report["applied"] = True
    except BulkDeleteRefused as e:
        error = str(e)
        report["refused"] = error
    except Exception as e:
        error = str(e)

    report["error"] = report["error"] or error
    store.complete_run(conn, run["id"], worker_id,
                       created=done["created"], updated=done["updated"],
                       deleted=done["deleted"], error=error)
    conn.commit()
    return report


def apply(conn, location_id=None, ldap=ldap_client, worker_id=None,
          allow_bulk_delete=False, max_deletes=MAX_DELETES, location_ids=None):
    """
    Publish every output location, or a chosen set of them. Writes.

    `location_ids` is what a scheduled tick passes: the locations that are due.
    Running them together rather than one invocation each matters — they share
    one Evaluator, so the source directory is read once for the whole tick and
    every location sees the same snapshot of it. That is also why nothing here
    needs staggering: a hundred locations coming due at once is one pass, not a
    hundred.

    A location held by another worker is skipped rather than waited for, and a
    failure against one does not stop the rest — the report says which is which.
    """
    wanted = None
    if location_ids is not None:
        wanted = {int(i) for i in location_ids}
    if location_id is not None:
        wanted = {int(location_id)} if wanted is None else wanted | {int(location_id)}

    evaluator = Evaluator(conn, ldap=ldap)
    reports = []
    for plan_entry in store.publication_plan(conn):
        for location in plan_entry["locations"]:
            if wanted is not None and location["id"] not in wanted:
                continue
            reports.append(apply_location(
                conn, location, plan_entry, evaluator, ldap=ldap, worker_id=worker_id,
                max_deletes=max_deletes, allow_bulk_delete=allow_bulk_delete))

    totals = {"created": 0, "updated": 0, "deleted": 0,
              "skipped": 0, "errors": 0, "refused": 0}
    for r in reports:
        counts = r.get("counts") or {}
        for key in ("created", "updated", "deleted"):
            totals[key] += counts.get(key, 0)
        totals["skipped"] += 1 if r.get("skipped") else 0
        totals["errors"] += 1 if r["error"] and not r.get("refused") else 0
        totals["refused"] += 1 if r.get("refused") else 0

    return {"locations": reports, "totals": totals,
            "applied": any(r["applied"] for r in reports)}


def preview(conn, location_id=None, ldap=ldap_client):
    """
    A dry run over every output location, or one of them.

    Returns one report per location plus a summary. Nothing is written, and a
    failure against one location does not stop the others — a directory being
    unreachable is exactly the sort of thing a preview exists to surface.
    """
    evaluator = Evaluator(conn, ldap=ldap)
    reports = []
    for plan_entry in store.publication_plan(conn):
        for location in plan_entry["locations"]:
            if location_id is not None and location["id"] != location_id:
                continue
            reports.append(preview_location(conn, location, plan_entry, evaluator, ldap))

    totals = {"create": 0, "update": 0, "delete": 0, "unchanged": 0,
              "warnings": 0, "errors": 0}
    for r in reports:
        for key in ("create", "update", "delete"):
            totals[key] += len(r[key])
        totals["unchanged"] += r["unchanged"]
        totals["warnings"] += len(r["warnings"])
        totals["errors"] += 1 if r["error"] else 0

    return {
        "locations": reports,
        "totals": totals,
        "expressions_evaluated": len(evaluator._results),
        "source_groups_read": evaluator.source_reads,
        # Said plainly, because a report that looks like a result is a good way
        # to believe something has been published when it has not.
        "applied": False,
    }

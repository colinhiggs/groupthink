"""
Expression tree -> LDAP filter compiler, and a set-based evaluator.

Tree shape (JSON, as sent from the browser):

  Leaf (a source group):
    {"type": "group", "dn": "cn=engineering,...", "name": "engineering"}

  Leaf (a reference to another saved expression):
    {"type": "ref", "node_id": 12, "name": "eng-not-contractors"}

  Operator node (2+ children):
    {"type": "op", "op": "union" | "intersect" | "minus", "children": [...]}

  "minus" is left-associative over its children: first child minus the
  union of all the others (A - B - C  ==  A AND NOT(B) AND NOT(C)).

There is deliberately no way to write a bare LDAP filter here. An arbitrary
filter is not tied to any group DN, so it cannot be checked against the source
read permissions in store.py — it would be a hole straight through the
authorisation model. Reusing a saved expression takes its place, and that *is*
checked, because a reference names a node whose readability can be tested.

Both outputs below take a `resolve_ref` callback, because a reference is only
meaningful against the store that holds the referenced expression. Callers that
know their tree has no references may omit it.

Two independent outputs are produced from the same tree:

  1. compile_filter(node, resolve_ref) -> an LDAP filter string, built by
     combining (memberOf=<group-dn>) clauses with &, |, ! per RFC 4515.
     References are expanded inline, so the filter stays self-contained and
     deployable whether or not the referenced expression has been published.

  2. evaluate(node, member_fetcher, resolve_ref) -> the actual set of member
     DNs, computed in Python from each leaf group's real membership. This is
     the ground truth, and it's worth keeping both: memberOf-based filters
     assume every server maintains memberOf and that group membership
     isn't nested in ways that break simple negation. The Python
     evaluation sidesteps that and always matches reality, so use it to
     sanity check the generated filter before trusting it.
"""

OPS = ("union", "intersect", "minus")
LEAF_TYPES = ("group", "ref")


class ExprError(ValueError):
    pass


class CircularReference(ExprError):
    """A reference chain that comes back to where it started. store.py stops
    these being saved; this is the last-resort guard for a tree that somehow
    got past it, so that resolution terminates instead of recursing forever."""


def _require_resolver(resolve_ref, node):
    if resolve_ref is None:
        raise ExprError(
            f"This expression references saved expression {node.get('node_id')}, "
            "which cannot be resolved without a store"
        )


def validate_structure(node):
    """
    Check a tree's shape without resolving anything.

    Used at save time, where references have not been checked for existence or
    readability yet — those are store.py's job, and doing them here would make
    this module depend on the database.
    """
    if not isinstance(node, dict):
        raise ExprError("Each node must be an object")

    kind = node.get("type")
    if kind == "group":
        if not node.get("dn"):
            raise ExprError("A group leaf needs a 'dn'")
        return
    if kind == "ref":
        if not isinstance(node.get("node_id"), int):
            raise ExprError("A reference leaf needs an integer 'node_id'")
        return
    if kind != "op":
        raise ExprError(f"Unknown node type: {kind!r}")

    if node.get("op") not in OPS:
        raise ExprError(f"Unknown op: {node.get('op')!r}")
    children = node.get("children") or []
    if len(children) < 2:
        raise ExprError(f"'{node['op']}' needs at least 2 children")
    for child in children:
        validate_structure(child)


def referenced_node_ids(node, out=None):
    """Every saved expression this tree references directly (not transitively)."""
    if out is None:
        out = []
    if not isinstance(node, dict):
        return out
    if node.get("type") == "ref" and isinstance(node.get("node_id"), int):
        out.append(node["node_id"])
    for child in node.get("children") or []:
        referenced_node_ids(child, out)
    return out


def referenced_group_dns(node, out=None):
    """Every source group DN this tree reads directly (not through references)."""
    if out is None:
        out = []
    if not isinstance(node, dict):
        return out
    if node.get("type") == "group" and node.get("dn"):
        out.append(node["dn"])
    for child in node.get("children") or []:
        referenced_group_dns(child, out)
    return out


def _leaf_filter(node):
    if node["type"] == "group":
        # Escaped per RFC 4515: a DN may legitimately contain parentheses or an
        # asterisk, which would otherwise change the filter's structure.
        from ldap3.utils.conv import escape_filter_chars
        return f"(memberOf={escape_filter_chars(node['dn'])})"
    raise ExprError(f"Unknown leaf type: {node['type']}")


def compile_filter(node, resolve_ref=None, _open=()):
    """
    Recursively compile a tree node into an LDAP filter string.

    `_open` carries the references currently being expanded, so a cycle raises
    instead of recursing until the stack runs out.
    """
    kind = node.get("type")

    if kind == "ref":
        _require_resolver(resolve_ref, node)
        node_id = node["node_id"]
        if node_id in _open:
            raise CircularReference(
                f"Expression {node_id} ends up referencing itself"
            )
        return compile_filter(resolve_ref(node_id), resolve_ref, _open + (node_id,))

    if kind == "group":
        return _leaf_filter(node)

    if kind != "op":
        raise ExprError(f"Unknown node type: {kind!r}")

    op = node["op"]
    children = node.get("children") or []
    if len(children) < 2:
        raise ExprError(f"'{op}' needs at least 2 children")

    child_filters = [compile_filter(c, resolve_ref, _open) for c in children]

    if op == "union":
        return "(|" + "".join(child_filters) + ")"
    if op == "intersect":
        return "(&" + "".join(child_filters) + ")"
    if op == "minus":
        first, rest = child_filters[0], child_filters[1:]
        negated = "".join(f"(!{f})" for f in rest)
        return f"(&{first}{negated})"
    raise ExprError(f"Unknown op: {op}")


def evaluate(node, member_fetcher, resolve_ref=None, _open=(), ref_members=None):
    """
    Recursively compute the real set of member DNs for a tree node.

    member_fetcher(dn) -> set[str] must be supplied by the caller (it's the
    thing that actually talks to LDAP). resolve_ref(node_id) -> tree supplies
    the body of a referenced expression.

    ref_members(node_id) -> set[str] | None is an optional shortcut for a
    reference whose membership is already known. Without it a shared
    sub-expression is re-walked once per reference to it; a publishing run
    evaluates in dependency order and uses this to compute each one once.
    """
    kind = node.get("type")

    if kind == "ref":
        node_id = node["node_id"]
        if ref_members is not None:
            known = ref_members(node_id)
            if known is not None:
                return set(known)
        _require_resolver(resolve_ref, node)
        if node_id in _open:
            raise CircularReference(f"Expression {node_id} ends up referencing itself")
        return evaluate(resolve_ref(node_id), member_fetcher, resolve_ref,
                        _open + (node_id,), ref_members)

    if kind == "group":
        return set(member_fetcher(node["dn"]))

    if kind != "op":
        raise ExprError(f"Unknown node type: {kind!r}")

    op = node["op"]
    children = node.get("children") or []
    if len(children) < 2:
        raise ExprError(f"'{op}' needs at least 2 children")

    sets = [evaluate(c, member_fetcher, resolve_ref, _open, ref_members) for c in children]

    if op == "union":
        result = set()
        for s in sets:
            result |= s
        return result
    if op == "intersect":
        result = sets[0]
        for s in sets[1:]:
            result &= s
        return result
    if op == "minus":
        result = sets[0]
        for s in sets[1:]:
            result -= s
        return result
    raise ExprError(f"Unknown op: {op}")

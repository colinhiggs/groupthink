"""
Expression tree -> LDAP filter compiler, and a set-based evaluator.

Tree shape (JSON, as sent from the browser):

  Leaf (a source group):
    {"type": "group", "dn": "cn=engineering,...", "name": "engineering"}

  Leaf (a raw, hand-written LDAP filter — for power users):
    {"type": "raw", "filter": "(department=Sales)"}

  Operator node (2+ children):
    {"type": "op", "op": "union" | "intersect" | "minus", "children": [...]}

  "minus" is left-associative over its children: first child minus the
  union of all the others (A - B - C  ==  A AND NOT(B) AND NOT(C)).

Two independent outputs are produced from the same tree:

  1. compile_filter(node) -> an LDAP filter string, built by combining
     (memberOf=<group-dn>) clauses with &, |, ! per RFC 4515. This is what
     you'd deploy — e.g. as the filter behind a dynamic group, or to plug
     into an ACL/application that already speaks LDAP filters.

  2. evaluate(node, member_fetcher) -> the actual set of member DNs,
     computed in Python from each leaf group's real membership. This is
     the ground truth, and it's worth keeping both: memberOf-based filters
     assume every server maintains memberOf and that group membership
     isn't nested in ways that break simple negation. The Python
     evaluation sidesteps that and always matches reality, so use it to
     sanity check the generated filter before trusting it.
"""


class ExprError(ValueError):
    pass


def _leaf_filter(node):
    if node["type"] == "group":
        return f"(memberOf={node['dn']})"
    if node["type"] == "raw":
        f = node["filter"].strip()
        if not (f.startswith("(") and f.endswith(")")):
            f = f"({f})"
        return f
    raise ExprError(f"Unknown leaf type: {node['type']}")


def compile_filter(node):
    """Recursively compile a tree node into an LDAP filter string."""
    if node["type"] in ("group", "raw"):
        return _leaf_filter(node)

    if node["type"] != "op":
        raise ExprError(f"Unknown node type: {node['type']}")

    op = node["op"]
    children = node.get("children") or []
    if len(children) < 2:
        raise ExprError(f"'{op}' needs at least 2 children")

    child_filters = [compile_filter(c) for c in children]

    if op == "union":
        return "(|" + "".join(child_filters) + ")"
    if op == "intersect":
        return "(&" + "".join(child_filters) + ")"
    if op == "minus":
        first, rest = child_filters[0], child_filters[1:]
        negated = "".join(f"(!{f})" for f in rest)
        return f"(&{first}{negated})"
    raise ExprError(f"Unknown op: {op}")


def evaluate(node, member_fetcher):
    """
    Recursively compute the real set of member DNs for a tree node.
    member_fetcher(dn) -> set[str] must be supplied by the caller (it's
    the thing that actually talks to LDAP); 'raw' leaves can't be
    evaluated this way since an arbitrary filter isn't tied to one group,
    so they're skipped (treated as empty) with a note surfaced to the UI.
    """
    if node["type"] == "group":
        return set(member_fetcher(node["dn"]))
    if node["type"] == "raw":
        return set()  # can't resolve an arbitrary filter without a live search

    if node["type"] != "op":
        raise ExprError(f"Unknown node type: {node['type']}")

    op = node["op"]
    children = node.get("children") or []
    if len(children) < 2:
        raise ExprError(f"'{op}' needs at least 2 children")

    sets = [evaluate(c, member_fetcher) for c in children]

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


def has_raw_leaf(node):
    """True if the tree contains any 'raw' leaf (used to warn in the UI
    that the Python-evaluated preview is incomplete)."""
    if node["type"] == "raw":
        return True
    if node["type"] == "op":
        return any(has_raw_leaf(c) for c in node.get("children") or [])
    return False

import os

from flask import Flask, jsonify, request, render_template

import ldap_client
import set_expr

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html", mock_mode=ldap_client.USE_MOCK)


@app.get("/api/groups")
def api_groups():
    try:
        return jsonify({"groups": ldap_client.list_groups()})
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.post("/api/preview")
def api_preview():
    """
    Body: {"tree": <expression tree>}
    Returns the compiled LDAP filter, the resolved member list (computed
    directly in Python from real group membership), and a count.
    """
    body = request.get_json(force=True, silent=True) or {}
    tree = body.get("tree")
    if not tree:
        return jsonify({"error": "Missing 'tree' in request body"}), 400

    try:
        ldap_filter = set_expr.compile_filter(tree)
    except set_expr.ExprError as e:
        return jsonify({"error": f"Could not compile filter: {e}"}), 400

    try:
        member_dns = set_expr.evaluate(tree, ldap_client.group_members)
    except set_expr.ExprError as e:
        return jsonify({"error": f"Could not evaluate expression: {e}"}), 400
    except Exception as e:
        return jsonify({"error": f"LDAP lookup failed: {e}"}), 502

    members = [ldap_client.member_display(dn) for dn in sorted(member_dns)]

    return jsonify({
        "filter": ldap_filter,
        "member_count": len(members),
        "members": members,
        "incomplete": set_expr.has_raw_leaf(tree),
    })


if __name__ == "__main__":
    # PORT lets a launcher hand us a free port; 5050 stays the default for a
    # plain `python app.py`.
    app.run(debug=True, port=int(os.environ.get("PORT", 5050)))

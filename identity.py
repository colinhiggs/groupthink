"""
Turning a provider identity into a directory DN.

An OAuth2 / OpenID Connect provider establishes who somebody is in whatever
terms it uses — a verified email address, a tenant object id, an employee
number carried in a custom claim. Everything downstream of sign-in is expressed
in DNs. This module is the join, and it has two halves:

  WHERE to look     One or more IDENTITY BRANCHES: a base DN on a registered
                    server, plus the filter that says which entries there count
                    as people. Administered on the admin page and stored in the
                    identity_branch table. A deployment with none falls back to
                    the single directory named in the environment, which is what
                    a small installation starts with and what the mock
                    directory uses.

  HOW to match      An ordered list of RESOLVERS, configured by the deployment.
                    Each turns the provider's claims into something to look up;
                    the first that finds somebody wins. Four are built in and
                    cover the common arrangements, and two callouts exist for
                    the ones that are not common: a Python function, or an
                    external program.

Two rules hold whatever a resolver does, and they are what make it safe to let
a service owner supply code here:

  1. A resolver never returns an identity. It returns something to *look up* —
     a DN to confirm, or an attribute match to search for. The answer always
     comes from the directory.

  2. The answer must be a person inside a configured identity branch. A DN from
     anywhere else is refused and logged. So the worst a wrong resolver can do
     is match the wrong person in a directory an administrator already trusts
     to say who people are — never to invent one, and never to reach outside.

An ambiguous match — the same person found in two branches, as distinct DNs —
is a refusal rather than a guess, on the same grounds as everywhere else here:
picking one silently is how somebody ends up with someone else's permissions.


Configuring resolvers
---------------------

`identity_resolvers` in the config file, or GROUPTHINK_IDENTITY_RESOLVERS in the
environment as JSON. The default is a single "email" resolver, which is what
this application did before there was anything to configure.

    {"identity_resolvers": [
       {"strategy": "email"},
       {"strategy": "attribute", "claim": "oid", "attribute": "employeeNumber"},
       {"strategy": "template", "dn": "uid={email_local},ou=people,dc=example,dc=com",
        "email_domains": ["example.com"]},
       {"strategy": "python",  "handler": "mycompany.groupthink:resolve"},
       {"strategy": "command", "command": ["/usr/local/bin/groupthink-resolve"]}
    ]}

  email      Match the verified email against `attributes`, which defaults to
             mail and userPrincipalName.

  dn         Take one claim as a DN as it stands, for a source that already
             speaks in DNs — the default for REMOTE_USER sign-in. The entry
             still has to exist in an identity branch.

  attribute  Match one claim against one directory attribute. This is the usual
             answer when a directory records the provider's own identifier, and
             it is a much stronger join than an email address, which people
             change.

  template   Build a DN out of claims without searching, for directories whose
             DNs are derivable. Placeholders are {email}, {email_local},
             {email_domain}, {provider}, and {claims[whatever]} for a raw
             claim. Every substituted value is RDN-escaped. The entry still
             has to exist and still has to be in an identity branch, so a
             template is a shortcut for the search, not a way around the check.

             A template using an email placeholder needs `email_domains`, the
             domains whose addresses it may use. Without it, {email_local}
             would turn anyone's alice@their-own-domain into uid=alice. There
             is no {name}: a display name is whatever its owner typed.

  python     "module:function", called as function(identity_dict).

  command    argv list, run without a shell.


The callout interface
---------------------

Both callouts get the same thing and answer in the same shapes, so a handler
can be prototyped in Python and moved out to a program later without changing
what it computes.

Given (as the argument to a Python function, or as JSON on stdin to a program):

    {"provider": "microsoft",
     "email": "person@example.com",
     "name": "A Person",
     "claims": {...}}          # everything the provider asserted

Answer with one of (as the return value, or as JSON on stdout):

    {"dn": "uid=person,ou=people,dc=example,dc=com"}   confirm this entry
    {"attribute": "employeeNumber", "value": "40119"}  search for this
    {"email": "person@example.com"}                    search by email
    {"filter": "(&(objectClass=person)(x=y))"}         search with this filter
    {"error": "..."}                                   refuse, showing this
    null / {}                                          no opinion; try the next

`filter` is passed to the directory as written, so a handler using it owns its
own escaping — prefer `attribute`, which is escaped here. A bare string is
accepted as shorthand for {"dn": ...}.

A program exits 0 having printed one of those, or exits 3 to mean "no opinion"
without printing anything. Any other exit status, a timeout, or unparseable
output is a failure: sign-in is refused rather than falling through to a weaker
resolver, because a resolver that was meant to be authoritative failing open is
exactly the wrong direction to fail in.
"""

import json
import logging
import os
import subprocess

import config
import db
import ldap_client
import store

log = logging.getLogger(__name__)

DEFAULT_RESOLVERS = ({"strategy": "email"},)
DEFAULT_EMAIL_ATTRIBUTES = ("mail", "userPrincipalName")
DEFAULT_COMMAND_TIMEOUT = 5

# A callout exit status meaning "I have no opinion about this person", as
# distinct from "I failed", which any other non-zero status means.
NO_OPINION_EXIT = 3


class IdentityError(Exception):
    """Sign-in cannot proceed. The message is shown to the person signing in."""


class Identity:
    """What the provider asserted, in the shape resolvers and callouts see."""

    def __init__(self, provider, email=None, name=None, claims=None):
        self.provider = provider
        self.email = (email or "").strip()
        self.name = (name or "").strip()
        self.claims = dict(claims or {})

    def as_dict(self):
        return {"provider": self.provider, "email": self.email,
                "name": self.name, "claims": self.claims}

    def __repr__(self):
        return f"Identity(provider={self.provider!r}, email={self.email!r})"


class Match:
    """Who the directory says this is, and how that was established."""

    def __init__(self, dn, branch, matched_by):
        self.dn = dn
        self.branch_id = branch.get("id")
        self.branch_label = branch.get("label")
        self.matched_by = matched_by

    def __repr__(self):
        return f"Match(dn={self.dn!r}, by={self.matched_by!r}, in={self.branch_label!r})"


# ---------------------------------------------------------------------------
# Where to look
# ---------------------------------------------------------------------------

def env_branch():
    """
    The fallback for a deployment that has registered no identity branches:
    the one directory named in the environment, exactly as before this table
    existed. Its server is None, which ldap_client reads as "the env connection".
    """
    return {
        "id": None,
        "label": "the directory configured in the environment",
        "base_dn": os.environ.get("LDAP_USER_BASE_DN") or os.environ.get("LDAP_BASE_DN") or "",
        "user_filter": os.environ.get("LDAP_USER_FILTER", store.DEFAULT_USER_FILTER),
        "server": None,
        "server_name": "",
    }


def search_branches(conn=None):
    """Identity branches to consult, each with the server row it lives on."""
    if conn is None:
        with db.session() as owned:
            return search_branches(owned)

    rows = store.list_identity_branches(conn, enabled_only=True)
    if not rows:
        return [env_branch()]

    servers = {s["id"]: dict(s) for s in store.list_servers(conn)}
    branches = []
    for row in rows:
        server = servers.get(row["server_id"])
        branches.append({
            "id": row["id"],
            "label": row["label"],
            "base_dn": row["base_dn"],
            "user_filter": row["user_filter"],
            "server": server,
            "server_name": (server or {}).get("name", ""),
        })
    return branches


# ---------------------------------------------------------------------------
# How to match: the resolvers
# ---------------------------------------------------------------------------
#
# A resolver returns a REQUEST, never an answer:
#
#   ("dn",     "uid=x,...")            confirm this entry exists here
#   ("attrs",  [(attribute, value)])   search for any of these, escaped for us
#   ("filter", "(...)")                search with this filter as written
#
# or None, meaning it has nothing to say about this person and the next
# resolver should be tried.

def _require(spec, key, strategy):
    value = spec.get(key)
    if not value:
        raise config.ConfigError(
            f"identity resolver '{strategy}' needs a '{key}' setting")
    return value


def _resolve_email(spec, identity):
    if not identity.email:
        return None
    attributes = spec.get("attributes") or list(DEFAULT_EMAIL_ATTRIBUTES)
    return ("attrs", [(attr, identity.email) for attr in attributes])


def _resolve_dn(spec, identity):
    claim = _require(spec, "claim", "dn")
    value = identity.claims.get(claim)
    if not isinstance(value, str) or not value.strip():
        return None
    return ("dn", value.strip())


def _resolve_attribute(spec, identity):
    claim = _require(spec, "claim", "attribute")
    attribute = _require(spec, "attribute", "attribute")
    value = identity.claims.get(claim)
    if value in (None, "", []):
        # The claim this deployment matches on is simply absent for this
        # person; that is a reason to try the next resolver, not to fail.
        return None
    if isinstance(value, (list, tuple)):
        return ("attrs", [(attribute, v) for v in value if v])
    return ("attrs", [(attribute, value)])


# Template placeholders that come from the email address, and so are only as
# trustworthy as its domain.
EMAIL_PLACEHOLDERS = {"email", "email_local", "email_domain"}
TEMPLATE_PLACEHOLDERS = EMAIL_PLACEHOLDERS | {"provider", "claims"}


def _template_placeholders(template):
    """The top-level names a DN template refers to: 'claims' for {claims[x]}."""
    import string
    names = set()
    for _, field, _, _ in string.Formatter().parse(template):
        if field is not None:
            names.add(field.split(".")[0].split("[")[0])
    return names


def _email_domains(spec):
    """The lowercased domains a template's email placeholders may come from."""
    domains = spec.get("email_domains")
    if isinstance(domains, str):
        domains = [domains]
    if not isinstance(domains, (list, tuple)):
        return []
    return [str(d).strip().lower().lstrip("@") for d in domains if str(d).strip()]


def _resolve_template(spec, identity):
    template = _require(spec, "dn", "template")
    local, _, domain = identity.email.rpartition("@")
    if _template_placeholders(template) & EMAIL_PLACEHOLDERS:
        allowed = _email_domains(spec)
        if not allowed:
            raise config.ConfigError(
                "identity resolver 'template' uses the email address but has no "
                "email_domains to say which addresses it may use")
        if not identity.email or domain.lower() not in allowed:
            # Someone else's domain: the part before the @ says nothing about
            # who they are here. Not a failure, just not this resolver's person.
            return None
    values = {
        "email": identity.email,
        "email_local": local,
        "email_domain": domain,
        "provider": identity.provider,
        "claims": _EscapedClaims(identity.claims),
    }
    escaped = {k: (v if k == "claims" else config.escape_rdn_value(v))
               for k, v in values.items()}
    try:
        dn = template.format(**escaped)
    except (KeyError, IndexError) as e:
        raise config.ConfigError(
            f"identity resolver 'template' refers to {e} which is not available; "
            "use {email}, {email_local}, {email_domain}, {provider} "
            "or {claims[some_claim]}") from e
    return ("dn", dn) if dn.strip() else None


class _EscapedClaims(dict):
    """Claims for a DN template, RDN-escaped as they are substituted."""

    def __getitem__(self, key):
        return config.escape_rdn_value(super().__getitem__(key))


def _resolve_python(spec, identity):
    target = _require(spec, "handler", "python")
    module_name, _, attribute = target.partition(":")
    if not attribute:
        raise config.ConfigError(
            f"identity resolver 'python' wants 'module:function', not {target!r}")
    import importlib
    try:
        handler = getattr(importlib.import_module(module_name), attribute)
    except (ImportError, AttributeError) as e:
        raise config.ConfigError(f"identity resolver {target!r} cannot be loaded: {e}") from e
    try:
        result = handler(identity.as_dict())
    except IdentityError:
        raise
    except Exception as e:
        log.exception("identity handler %s failed", target)
        raise IdentityError(
            "Sign-in could not be completed: this deployment's identity handler "
            "failed. An administrator will find the details in the log."
        ) from e
    return _interpret(result, target)


def _resolve_command(spec, identity):
    argv = _require(spec, "command", "command")
    if isinstance(argv, str):
        # A bare string would have to be split, and splitting a command line
        # correctly is platform-specific guesswork. Ask for the list instead.
        raise config.ConfigError(
            "identity resolver 'command' wants a list of arguments, "
            f'such as ["/usr/local/bin/resolve", "--json"], not {argv!r}')
    timeout = float(spec.get("timeout") or DEFAULT_COMMAND_TIMEOUT)
    payload = json.dumps(identity.as_dict())
    try:
        # No shell: the argument list goes to the program as written, so
        # nothing in a provider claim can become part of a command line.
        done = subprocess.run(list(argv), input=payload, capture_output=True,
                              text=True, timeout=timeout, shell=False)
    except FileNotFoundError as e:
        raise config.ConfigError(
            f"identity resolver command not found: {argv[0]}") from e
    except subprocess.TimeoutExpired as e:
        log.error("identity command %s timed out after %ss", argv[0], timeout)
        raise IdentityError(
            "Sign-in could not be completed: this deployment's identity lookup "
            "did not answer in time."
        ) from e

    if done.returncode == NO_OPINION_EXIT:
        return None
    if done.returncode != 0:
        log.error("identity command %s exited %d: %s", argv[0], done.returncode,
                  (done.stderr or "").strip()[:500])
        raise IdentityError(
            "Sign-in could not be completed: this deployment's identity lookup "
            "failed. An administrator will find the details in the log.")

    text = (done.stdout or "").strip()
    if not text:
        return None
    try:
        result = json.loads(text)
    except json.JSONDecodeError as e:
        log.error("identity command %s printed something that is not JSON: %s",
                  argv[0], text[:200])
        raise IdentityError(
            "Sign-in could not be completed: this deployment's identity lookup "
            "gave an answer that could not be read.") from e
    return _interpret(result, argv[0])


def _interpret(result, where):
    """Turn a callout's answer into a lookup request."""
    if result is None:
        return None
    if isinstance(result, str):
        return ("dn", result) if result.strip() else None
    if not isinstance(result, dict):
        raise IdentityError(
            f"Sign-in could not be completed: the identity handler {where} "
            "answered with something unexpected.")
    if not result:
        return None
    if result.get("error"):
        raise IdentityError(str(result["error"]))
    if result.get("dn"):
        return ("dn", str(result["dn"]))
    if result.get("filter"):
        return ("filter", str(result["filter"]))
    if result.get("attribute"):
        value = result.get("value")
        if value in (None, ""):
            return None
        return ("attrs", [(str(result["attribute"]), value)])
    if result.get("email"):
        return ("attrs", [(attr, result["email"]) for attr in DEFAULT_EMAIL_ATTRIBUTES])
    raise IdentityError(
        f"Sign-in could not be completed: the identity handler {where} answered "
        "without a dn, attribute, email, filter or error.")


STRATEGIES = {
    "dn": _resolve_dn,
    "email": _resolve_email,
    "attribute": _resolve_attribute,
    "template": _resolve_template,
    "python": _resolve_python,
    "command": _resolve_command,
}


def configured_resolvers():
    """The resolver list for this deployment, validated."""
    specs = config.current().identity_resolvers or list(DEFAULT_RESOLVERS)
    return validate_resolvers(specs)


# ---------------------------------------------------------------------------
# REMOTE_USER: a web server in front that has already authenticated someone
# ---------------------------------------------------------------------------
#
# Apache (or another server) authenticates the request and passes the result to
# the application as REMOTE_USER in the WSGI environment. The value might be the
# DN the application wants, or it might be a login name, a Kerberos principal
# (jdoe@EXAMPLE.COM) or a down-level logon name (EXAMPLE\jdoe). It is treated
# like any other provider's assertion: an optional pattern takes it apart into
# claims, and a resolver list of its own turns those into something to look up.
# The same two rules hold — the directory gives the answer, and it must be a
# person in an identity branch — so a pattern or resolver that is wrong can
# match the wrong person, but never invent one.

REMOTE_USER_PROVIDER = "remote_user"
REMOTE_USER_CLAIM = "remote_user"
DEFAULT_REMOTE_USER_RESOLVERS = ({"strategy": "dn", "claim": REMOTE_USER_CLAIM},)


def configured_remote_user_resolvers():
    """The resolver list for REMOTE_USER sign-in, validated."""
    specs = config.current().remote_user_resolvers or list(DEFAULT_REMOTE_USER_RESOLVERS)
    return validate_resolvers(specs)


def remote_user_identity(value):
    """
    The Identity for a REMOTE_USER value.

    Claims are the raw value under 'remote_user', plus every named group of the
    configured pattern, which must match the whole value. A value the pattern
    does not describe is refused rather than passed on: the pattern is the
    deployment saying what a legitimate value looks like.
    """
    value = (value or "").strip()
    if not value:
        raise IdentityError("The web server in front of this application did not say who you are.")
    claims = {REMOTE_USER_CLAIM: value}
    pattern = config.current().remote_user_pattern
    if pattern is not None:
        match = pattern.fullmatch(value)
        if match is None:
            log.warning("REMOTE_USER %r does not match the configured pattern", value)
            raise IdentityError(
                f"The web server signed you in as {value}, which is not in the form "
                "this application is configured to accept.")
        claims.update({k: v for k, v in match.groupdict().items() if v is not None})
    return Identity(provider=REMOTE_USER_PROVIDER, name=value, claims=claims)


def _validate_template(spec):
    """Refuse a template that would build a DN from something unvouched for."""
    used = _template_placeholders(str(spec["dn"]))
    if "name" in used:
        raise config.ConfigError(
            "identity resolver 'template' cannot use {name}: a display name is "
            "whatever its owner typed, so anyone could choose someone else's")
    unknown = used - TEMPLATE_PLACEHOLDERS
    if unknown:
        raise config.ConfigError(
            f"identity resolver 'template' refers to {', '.join(sorted(unknown))}, "
            "which is not available; use {email}, {email_local}, {email_domain}, "
            "{provider} or {claims[some_claim]}")
    if used & EMAIL_PLACEHOLDERS:
        domains = _email_domains(spec)
        if not domains:
            raise config.ConfigError(
                "identity resolver 'template' uses the email address, so it needs "
                'email_domains, such as ["example.com"]: the domains whose addresses '
                "it may use. Without it, {email_local} turns anyone's "
                "alice@their-own-domain into the entry for alice.")
        spec = {**spec, "email_domains": domains}
    return spec


def validate_resolvers(specs):
    """
    Check the resolver list before anything depends on it.

    Called at startup so a typo is a refusal to start rather than a sign-in
    failure discovered by the first person to try.
    """
    if isinstance(specs, (dict, str)):
        specs = [specs]
    if not isinstance(specs, (list, tuple)) or not specs:
        raise config.ConfigError(
            "identity_resolvers must be a non-empty list of resolver objects, "
            'such as [{"strategy": "email"}]')
    checked = []
    for spec in specs:
        if isinstance(spec, str):
            spec = {"strategy": spec}
        if not isinstance(spec, dict):
            raise config.ConfigError(f"identity resolver must be an object, not {spec!r}")
        strategy = spec.get("strategy")
        if strategy not in STRATEGIES:
            raise config.ConfigError(
                f"unknown identity resolver strategy {strategy!r}; "
                f"choose from {', '.join(sorted(STRATEGIES))}")
        for key in {"dn": ("claim",), "attribute": ("claim", "attribute"), "template": ("dn",),
                    "python": ("handler",), "command": ("command",)}.get(strategy, ()):
            _require(spec, key, strategy)
        if strategy == "command" and isinstance(spec["command"], str):
            # A bare string would have to be split, and splitting a command
            # line correctly is platform-specific guesswork. Ask for the list.
            raise config.ConfigError(
                "identity resolver 'command' wants a list of arguments, such as "
                f'["/usr/local/bin/resolve", "--json"], not {spec["command"]!r}')
        if strategy == "template":
            spec = _validate_template(spec)
        if strategy == "python" and ":" not in str(spec["handler"]):
            raise config.ConfigError(
                "identity resolver 'python' wants 'module:function', "
                f"not {spec['handler']!r}")
        checked.append(dict(spec))
    return checked


# ---------------------------------------------------------------------------
# Doing the lookup
# ---------------------------------------------------------------------------

def _distinct(found):
    """Fold matches by DN, so one person in one place counts once."""
    seen = {}
    for dn, branch in found:
        seen.setdefault(config.normalize_identifier(dn), (dn, branch))
    return list(seen.values())


def _lookup(request, branches, described):
    kind, payload = request
    if kind == "dn":
        for branch in branches:
            if ldap_client.user_in_branch(payload, branch, branch["server"]):
                return Match(payload, branch, described)
        log.info("identity refused: %s resolved to %s, which is not a person in "
                 "any identity branch", described, payload)
        return None

    found = []
    for branch in branches:
        if kind == "attrs":
            users = ldap_client.find_users_by_attributes(branch, payload, branch["server"])
        else:
            if ldap_client.USE_MOCK:
                log.warning("identity resolver %s uses a raw filter, which the mock "
                            "directory cannot answer; it matched nothing", described)
            users = ldap_client.find_users_by_filter(branch, payload, branch["server"])
        found.extend((u["dn"], branch) for u in users)

    matches = _distinct(found)
    if not matches:
        return None
    if len(matches) > 1:
        where = ", ".join(f"{dn} in {branch['label']}" for dn, branch in matches)
        log.warning("identity refused: %s matched more than one entry: %s", described, where)
        raise IdentityError(
            "That sign-in matches more than one directory entry, so it is not "
            "clear who you are: " + where + ". An administrator needs to narrow "
            "one of the identity branches or remove the duplicate.")
    dn, branch = matches[0]
    return Match(dn, branch, described)


def _describe(spec):
    strategy = spec["strategy"]
    if strategy == "attribute":
        return f"attribute {spec['attribute']}={spec['claim']}"
    if strategy == "python":
        return f"python handler {spec['handler']}"
    if strategy == "command":
        return f"command {spec['command'][0]}"
    return strategy


def resolve(identity, conn=None, resolvers=None):
    """
    The DN for a provider identity, or raise IdentityError explaining why not.

    Someone with no directory entry cannot be authorised at all, so failing to
    find one is a refusal — never a session with reduced rights, which would be
    much harder to reason about.
    """
    branches = search_branches(conn)
    if resolvers is None:
        resolvers = configured_resolvers()
    for spec in resolvers:
        described = _describe(spec)
        request = STRATEGIES[spec["strategy"]](spec, identity)
        if request is None:
            continue
        match = _lookup(request, branches, described)
        if match is not None:
            log.info("identity: %s resolved to %s by %s in %s",
                     identity.email or identity.provider, match.dn,
                     match.matched_by, match.branch_label)
            return match

    where = ", ".join(b["label"] for b in branches)
    raise IdentityError(
        f"{identity.email or identity.name or 'That account'} signed in successfully, but no "
        f"matching entry was found in {where}, so there is nothing to grant it. "
        "Ask an administrator to add it.")


# ---------------------------------------------------------------------------
# The rest of what the application asks about people
# ---------------------------------------------------------------------------
#
# Same question as resolve(), asked in the other direction: given a DN the
# application already holds, which directory answers for it?

def branch_for(dn, conn=None):
    """The identity branch a DN belongs to, or None."""
    for branch in search_branches(conn):
        if ldap_client.user_in_branch(dn, branch, branch["server"]):
            return branch
    return None


def user_exists(dn, conn=None):
    """Whether a DN is a person in one of the identity branches."""
    return branch_for(dn, conn) is not None


def list_users(conn=None):
    """
    Everyone across the identity branches, for the impersonation picker.

    Duplicates are folded by DN so a person present in two branches appears
    once; an administrative listing is not the place to make somebody explain
    the directory topology to themselves.
    """
    if conn is None:
        with db.session() as owned:
            return list_users(owned)

    seen = {}
    for branch in search_branches(conn):
        for user in ldap_client.list_users_in(branch, branch["server"]):
            seen.setdefault(config.normalize_identifier(user["dn"]), user)
    return sorted(seen.values(), key=lambda u: (u["name"] or u["dn"]).lower())


def principal_for(dn, conn=None):
    """
    The Principal for a DN the database holds, such as an owner or whoever saved
    an expression, as opposed to someone signed in right now.

    A person gets their current groups. Anything else stands for itself as a
    group, which is how a group owner's grants apply. A person who has since
    left the directory ends up there too, holding no grants, which is the
    answer every check asking about them should get.
    """
    if conn is None:
        with db.session() as owned:
            return principal_for(dn, owned)
    if user_exists(dn, conn):
        return store.Principal.create(dn, groups_for(dn, conn))
    return store.Principal.create(dn, [dn])


def groups_for(dn, conn=None):
    """
    The groups a user belongs to, asked of the directory that holds them.

    Group membership follows the user: with several directories registered,
    asking the wrong one gives an answer that is wrong in the most dangerous
    direction, since every permission this application enforces is expressed in
    group DNs.
    """
    if conn is None:
        with db.session() as owned:
            return groups_for(dn, owned)

    branch = branch_for(dn, conn)
    if branch is None or branch["id"] is None:
        return ldap_client.member_of(dn)

    server = branch["server"]
    groups = ldap_client.groups_for_user(dn, server)
    if not groups:
        # No memberOf: fall back to searching the source branches on that same
        # server, which is where this deployment's groups are known to live.
        for source in store.list_source_branches(conn):
            if source["server_id"] == (server or {}).get("id"):
                groups |= ldap_client.groups_for_user(dn, server, source["base_dn"])
    return _memberships_server_may_assert(conn, dn, server, groups)


def _memberships_server_may_assert(conn, dn, server, groups):
    """
    Keep only the group memberships this server has standing to report.

    A directory's memberOf is just strings it hands back, so without this any
    directory a user signs in from could claim membership of any group — the
    admin group included — whatever directory that group really lives in. A
    group counts when it lies inside a branch registered on this same server
    (see store.namespace_claims). One lying inside no registered branch counts
    only while this is the sole directory people sign in from, because then
    there is no other directory it could be confused with.
    """
    server_id = (server or {}).get("id")
    identity_servers = {b["server"]["id"] for b in search_branches(conn) if b["server"]}
    kept = set()
    for group in groups:
        owners = store.namespace_servers(conn, group)
        if server_id in owners or (not owners and identity_servers == {server_id}):
            kept.add(group)
        else:
            log.warning("ignoring membership of %s for %s: server %s does not hold that group",
                        group, dn, (server or {}).get("name", server_id))
    return kept

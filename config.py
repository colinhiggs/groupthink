"""
Application configuration.

Every setting can come from an environment variable or from a JSON config file
named by GROUPTHINK_CONFIG. The environment wins, so a deployment can override
one key of a shared config file without having to copy the whole thing.

    GROUPTHINK_CONFIG              path to a JSON config file (optional)
    GROUPTHINK_ADMIN_GROUP         name/DN of the group that may do everything
    GROUPTHINK_DB                  path to the SQLite database
    GROUPTHINK_IDENTITY_RESOLVERS  how a provider identity becomes a DN (JSON)
    GROUPTHINK_REMOTE_USER         1 to sign people in from the web server's REMOTE_USER
    GROUPTHINK_REMOTE_USER_PATTERN regex a REMOTE_USER value must match (optional)
    GROUPTHINK_REMOTE_USER_RESOLVERS  how a REMOTE_USER value becomes a DN (JSON)
    GROUPTHINK_REMOTE_USER_HEADER  read the value from this request header instead
    GROUPTHINK_REMOTE_USER_TRUSTED_PROXIES  addresses allowed to send that header

The config file uses the same names without the prefix, lowercased:

    {"admin_group": "cn=groupthink-admins,ou=groups,dc=example,dc=com",
     "database": "/var/lib/groupthink/groupthink.db",
     "identity_resolvers": [{"strategy": "email"}]}

The admin group is deliberately *not* stored in the database. It is the one
credential that grants blanket authority, so it belongs with the deployment's
configuration where it is subject to whatever review that config gets — not in
a table that the application itself can rewrite. The identity resolvers are here
for the same reason: they decide who may sign in at all, so an application that
could edit its own copy of them would be deciding that about itself. Where those
resolvers *look* is ordinary data and lives in the database, administered on the
admin page — see identity.py, which is also where the resolver list is
interpreted and validated.
"""

import ipaddress
import json
import os
import re
import secrets
from dataclasses import dataclass

ENV_CONFIG_FILE = "GROUPTHINK_CONFIG"
ENV_ADMIN_GROUP = "GROUPTHINK_ADMIN_GROUP"
ENV_DATABASE = "GROUPTHINK_DB"
ENV_SECRET_KEY = "GROUPTHINK_SECRET_KEY"
ENV_MOCK_LOGIN = "GROUPTHINK_MOCK_LOGIN"
ENV_UNSAFE_MOCK_LOGIN = "GROUPTHINK_UNSAFE_MOCK_LOGIN"
ENV_IDENTITY_RESOLVERS = "GROUPTHINK_IDENTITY_RESOLVERS"
ENV_REMOTE_USER = "GROUPTHINK_REMOTE_USER"
ENV_REMOTE_USER_PATTERN = "GROUPTHINK_REMOTE_USER_PATTERN"
ENV_REMOTE_USER_RESOLVERS = "GROUPTHINK_REMOTE_USER_RESOLVERS"
ENV_REMOTE_USER_HEADER = "GROUPTHINK_REMOTE_USER_HEADER"
ENV_REMOTE_USER_TRUSTED_PROXIES = "GROUPTHINK_REMOTE_USER_TRUSTED_PROXIES"

DEFAULT_ADMIN_GROUP = "cn=groupthink-admins,ou=groups,dc=example,dc=com"
DEFAULT_DATABASE = "groupthink.db"

# The exact value ENV_UNSAFE_MOCK_LOGIN must hold before mock login is allowed
# alongside a real directory or a real provider. Awkward on purpose: it should
# be impossible to set by accident or by copying "1" from a neighbouring line.
UNSAFE_MOCK_LOGIN_CONSENT = "anyone-can-sign-in-as-anyone"

# OAuth2 / OpenID Connect providers.
#
# Each is enabled only when its client id and secret are present in the
# environment, so a deployment turns one on by supplying credentials rather than
# by setting a separate flag it could forget to keep in step.
#
# Credentials are read from the environment and never from the config file or
# the database: a client secret is a bearer credential, and config files get
# copied, committed and backed up in ways environment variables usually do not.
OAUTH_PROVIDERS = {
    "google": {
        "label": "Google",
        "client_id_env": "GOOGLE_CLIENT_ID",
        "client_secret_env": "GOOGLE_CLIENT_SECRET",
        "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
        "scope": "openid email profile",
    },
    "microsoft": {
        "label": "Microsoft",
        "client_id_env": "MICROSOFT_CLIENT_ID",
        "client_secret_env": "MICROSOFT_CLIENT_SECRET",
        # MICROSOFT_TENANT is required: your tenant id, or a domain in it. The
        # shared endpoints (common, organizations, consumers) are refused: they
        # would let any organisation's accounts, or personal ones, reach the
        # directory lookup, and their published issuer is a template no real
        # token matches, so sign-in through them fails anyway.
        "metadata_url": "https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration",
        "tenant_env": "MICROSOFT_TENANT",
        "scope": "openid email profile",
    },
}


class ConfigError(RuntimeError):
    pass


def normalize_identifier(value):
    """
    Fold a group name or DN into a comparable form: lowercased, with the
    incidental whitespace around ',' and '=' removed.

    This is a pragmatic comparison, not RFC 4514 DN normalisation — it does not
    understand escaped commas inside an RDN value, nor schema-defined matching
    rules. It is good enough for comparing identifiers this application stored
    itself, which is all it is used for. Anything that must match a real
    server's idea of DN equality should ask the server.
    """
    if value is None:
        return None
    parts = [re.sub(r"\s*=\s*", "=", p.strip()) for p in str(value).split(",")]
    return ",".join(p for p in parts if p).lower()


def escape_rdn_value(value):
    """
    Escape an RDN value per RFC 4514, so a name with a comma cannot alter a DN.

    Lives here beside normalize_identifier because both the publisher (building
    group DNs from expression names) and the identity resolvers (building a
    user DN from a provider claim) need it, and in both cases the value comes
    from somewhere the application does not control.
    """
    text = str(value)
    out = []
    for i, ch in enumerate(text):
        if ch in '\\,+"<>;=':
            out.append("\\" + ch)
        elif ch == "\x00":
            out.append("\\00")
        elif ch == " " and (i == 0 or i == len(text) - 1):
            out.append("\\ ")
        elif ch == "#" and i == 0:
            out.append("\\#")
        else:
            out.append(ch)
    return "".join(out)


# Bind passwords for registered servers and output locations come from
# environment variables the admin page names. Only names with this prefix may
# be named: the variable is sent as a password to whatever server the row
# points at, so an unrestricted name would let an administrator have the
# application send GROUPTHINK_SECRET_KEY or an OAuth client secret to a host of
# their choosing — secrets the admin group deliberately does not control.
BIND_PASSWORD_ENV_PREFIX = "GROUPTHINK_BIND_"
_BIND_PASSWORD_ENV_RE = re.compile(rf"^{BIND_PASSWORD_ENV_PREFIX}[A-Z0-9_]+$")


def check_bind_password_env(name):
    """Raise ConfigError unless `name` may hold a bind password. Empty is allowed."""
    if name and not _BIND_PASSWORD_ENV_RE.match(name):
        raise ConfigError(
            f"{name} cannot hold a bind password: the variable must be named "
            f"{BIND_PASSWORD_ENV_PREFIX}<SOMETHING>, in capitals, digits and underscores."
        )


def bind_password(name, env=None):
    """The bind password held in `name`, or None if no name is given."""
    if not name:
        return None
    check_bind_password_env(name)
    return (os.environ if env is None else env).get(name)


def bind_password_set(name):
    """Whether `name` is an allowed variable that holds something."""
    try:
        return bool(bind_password(name))
    except ConfigError:
        return False


def _unescape_rdn_value(value):
    """Undo RFC 4514 escaping, both '\\,' and '\\2c' forms, so they compare equal."""
    out = bytearray()
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            pair = value[i + 1:i + 3]
            if len(pair) == 2 and all(c in "0123456789abcdefABCDEF" for c in pair):
                out.append(int(pair, 16))
                i += 3
            else:
                out += value[i + 1].encode("utf-8")
                i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    return out.decode("utf-8", errors="replace")


def parse_dn(value):
    """
    A DN as a tuple of RDNs, most specific first, folded for comparison — or
    None if it is not a valid DN.

    Each RDN is a frozenset of (attribute, value) pairs, so a multi-valued RDN
    compares the same in any order. Values are unescaped and lowercased.
    Unlike normalize_identifier this understands escaping: in
    'cn=x\\,ou=groups,dc=example' the first RDN is cn='x,ou=groups', which
    sits directly under dc=example and not under ou=groups.

    Written here rather than taken from ldap3, whose parser refuses an
    unescaped '=' inside a value. Directories accept and return DNs like that
    (Active Directory does), so refusing them would put real groups outside
    every branch. Legacy quoted values are refused instead: they are rare, and
    a quoted comma is exactly the kind of thing that must not be misread.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    rdns, current, token = [], [], []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            if i + 1 >= len(text):
                return None
            token.append(text[i:i + 2])   # kept escaped; unescaped per value below
            i += 2
            continue
        if ch == '"':
            return None
        if ch in ",;+":
            ava = _parse_ava("".join(token))
            if ava is None:
                return None
            current.append(ava)
            token = []
            if ch != "+":
                rdns.append(frozenset(current))
                current = []
            i += 1
            continue
        token.append(ch)
        i += 1

    ava = _parse_ava("".join(token))
    if ava is None:
        return None
    current.append(ava)
    rdns.append(frozenset(current))
    return tuple(rdns)


_ATTRIBUTE_TYPE_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*|\d+(\.\d+)*")


def _parse_ava(token):
    """'attr=value' -> (attr, folded value), split at the first unescaped '='."""
    i = 0
    while i < len(token):
        if token[i] == "\\":
            i += 2
            continue
        if token[i] == "=":
            break
        i += 1
    else:
        return None
    attr = token[:i].strip()
    if not _ATTRIBUTE_TYPE_RE.fullmatch(attr):
        return None
    val = token[i + 1:].lstrip()
    # Trailing whitespace is insignificant unless it was escaped.
    while val and val[-1] in " \t" and not (len(val) >= 2 and val[-2] == "\\"):
        val = val[:-1]
    return attr.lower(), _unescape_rdn_value(val).lower()


def dn_within(dn, ancestor):
    """
    True if `dn` is `ancestor` or sits underneath it.

    Compared RDN by RDN on parsed DNs. A plain string-suffix test would let an
    escaped comma pass a DN off as being inside a branch it is not in, and
    every containment check here is a permission decision. Anything that does
    not parse is outside, so a malformed DN fails closed.
    """
    d, a = parse_dn(dn), parse_dn(ancestor)
    if not d or not a or len(d) < len(a):
        return False
    return d[len(d) - len(a):] == a


@dataclass(frozen=True)
class Config:
    admin_group: str
    database: str
    secret_key: str
    secret_key_is_ephemeral: bool
    mock_login: bool
    oauth: dict          # provider name -> resolved settings

    # How a provider identity becomes a directory DN: an ordered list of
    # resolver objects, interpreted by identity.py, which also validates them.
    # Empty means the default, matching the verified email address.
    identity_resolvers: tuple

    # Signing in from the REMOTE_USER a fronting web server sets once it has
    # authenticated someone. The pattern, if any, must match the whole value,
    # and its named groups become claims; the resolvers then turn those claims
    # into a DN exactly as they do for an OAuth provider. Empty resolvers means
    # the default, treating the value as a DN. See identity.remote_user_identity.
    remote_user: bool = False
    remote_user_pattern: object = None      # a compiled re.Pattern, or None
    remote_user_resolvers: tuple = ()

    # Where the value comes from. None means REMOTE_USER in the WSGI
    # environment, which only a server the application runs inside can set.
    # A header name means a reverse proxy sends it, and then it is only
    # believed from a connection whose peer is one of the trusted proxies.
    remote_user_header: str = None
    remote_user_trusted_proxies: tuple = ()  # ipaddress networks

    def is_trusted_proxy(self, address):
        """Whether a connection from `address` may say who someone is."""
        try:
            ip = ipaddress.ip_address((address or "").strip())
        except ValueError:
            return False
        return any(ip in network for network in self.remote_user_trusted_proxies)

    @property
    def has_real_sign_in(self):
        """Whether anything other than mock login can sign people in."""
        return bool(self.oauth) or self.remote_user

    @property
    def admin_group_key(self):
        """The admin group folded for comparison against a principal's groups."""
        return normalize_identifier(self.admin_group)

    @property
    def login_providers(self):
        """Providers to offer on the sign-in page, mock last."""
        names = sorted(self.oauth)
        return names + (["mock"] if self.mock_login else [])

    def has_any_login(self):
        return bool(self.login_providers)


def _read_config_file(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"{ENV_CONFIG_FILE} points at a file that does not exist: {path}")
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path} is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a JSON object")
    return data


def load(env=None):
    """Build a Config from the environment and, if named, the config file."""
    env = os.environ if env is None else env

    file_values = {}
    config_path = env.get(ENV_CONFIG_FILE)
    if config_path:
        file_values = _read_config_file(config_path)

    def pick(env_key, file_key, default):
        # Environment first, then config file, then the built-in default.
        value = env.get(env_key)
        if value is None or value == "":
            value = file_values.get(file_key)
        if value is None or value == "":
            value = default
        return value

    admin_group = pick(ENV_ADMIN_GROUP, "admin_group", DEFAULT_ADMIN_GROUP)
    if not str(admin_group).strip():
        raise ConfigError("admin_group must not be empty")

    secret_key = env.get(ENV_SECRET_KEY) or file_values.get("secret_key")
    ephemeral = not secret_key
    if ephemeral:
        # A random key keeps a developer running without ceremony, at the cost
        # of invalidating every session on restart. app.py warns about it, and
        # refuses to start without a real one when a real provider is
        # configured — sessions are the whole authentication boundary.
        secret_key = secrets.token_urlsafe(48)

    oauth = _resolve_oauth(env)
    remote_user = str(pick(ENV_REMOTE_USER, "remote_user", "0")).lower() not in ("0", "false", "no")
    remote_user_pattern = _resolve_remote_user_pattern(env, file_values)
    remote_user_header, trusted_proxies = _resolve_remote_user_header(env, file_values, remote_user)

    # Mock login defaults on only against the mock directory with no real
    # sign-in configured — the evaluation setup, where there is nothing else
    # to sign in with.
    mock_directory = env.get("LDAP_MOCK", "1") != "0"
    mock_default = "1" if mock_directory and not (oauth or remote_user) else "0"
    mock_login = str(pick(ENV_MOCK_LOGIN, "mock_login", mock_default)).lower() not in ("0", "false", "no")

    # Anywhere else it is a complete bypass of authentication on a deployment
    # that looks real, so asking for it is refused unless the separate consent
    # variable is set as well. That variable is read from the environment only:
    # a config file gets copied between deployments, and this must not travel
    # with it.
    if mock_login and (not mock_directory or oauth or remote_user):
        if env.get(ENV_UNSAFE_MOCK_LOGIN) != UNSAFE_MOCK_LOGIN_CONSENT:
            why = ("a real directory (LDAP_MOCK=0)" if not mock_directory
                   else "an OAuth provider" if oauth else "REMOTE_USER sign-in")
            raise ConfigError(
                f"mock login is enabled alongside {why}. It lets anyone sign in as "
                f"anyone, so this is refused unless {ENV_UNSAFE_MOCK_LOGIN} is also "
                f"set to {UNSAFE_MOCK_LOGIN_CONSENT!r}."
            )

    return Config(
        admin_group=str(admin_group).strip(),
        database=str(pick(ENV_DATABASE, "database", DEFAULT_DATABASE)),
        secret_key=secret_key,
        secret_key_is_ephemeral=ephemeral,
        mock_login=mock_login,
        oauth=oauth,
        identity_resolvers=_resolve_identity_resolvers(env, file_values),
        remote_user=remote_user,
        remote_user_pattern=remote_user_pattern,
        remote_user_resolvers=_resolve_identity_resolvers(
            env, file_values, ENV_REMOTE_USER_RESOLVERS, "remote_user_resolvers"),
        remote_user_header=remote_user_header,
        remote_user_trusted_proxies=trusted_proxies,
    )


_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9]+(-[A-Za-z0-9]+)*")

# The widest network that may be named as trusted proxies, by IP version.
TRUSTED_PROXY_MIN_PREFIX = {4: 8, 6: 32}


def _resolve_remote_user_header(env, file_values, remote_user):
    """
    The header a reverse proxy sends the signed-in user in, and the proxies
    allowed to send it — or (None, ()) to read REMOTE_USER from the environment.

    A header can be sent by anyone who can reach the application, so naming one
    without saying which proxies may send it is refused: that would let any
    client sign in as anyone. Header names with underscores are refused too.
    Many servers file X_Remote_User and X-Remote-User under the same WSGI key,
    so a client could send the underscore spelling straight past a proxy that
    only replaces the hyphenated one.
    """
    header = (env.get(ENV_REMOTE_USER_HEADER) or file_values.get("remote_user_header") or "").strip()
    raw = env.get(ENV_REMOTE_USER_TRUSTED_PROXIES)
    if raw is None or raw == "":
        raw = file_values.get("remote_user_trusted_proxies")
    if not header:
        if raw:
            raise ConfigError(
                f"{ENV_REMOTE_USER_TRUSTED_PROXIES} is set but {ENV_REMOTE_USER_HEADER} is "
                "not; trusted proxies only mean something for a header.")
        return None, ()
    if not remote_user:
        raise ConfigError(
            f"{ENV_REMOTE_USER_HEADER} is set but REMOTE_USER sign-in is off; "
            f"set {ENV_REMOTE_USER}=1 as well.")
    if not _HEADER_NAME_RE.fullmatch(header):
        raise ConfigError(
            f"{header!r} cannot be the REMOTE_USER header: use letters, digits and "
            "hyphens only, such as X-Remote-User.")

    if isinstance(raw, str):
        entries = [p.strip() for p in raw.split(",")]
    elif isinstance(raw, list):
        entries = [str(p).strip() for p in raw]
    else:
        entries = []
    entries = [e for e in entries if e]
    if not entries:
        raise ConfigError(
            f"{ENV_REMOTE_USER_HEADER} needs {ENV_REMOTE_USER_TRUSTED_PROXIES}: the "
            "addresses of the proxies allowed to send it. Without that, anyone who "
            "can reach this application could send the header and sign in as anyone.")
    networks = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError as e:
            raise ConfigError(
                f"{entry!r} in {ENV_REMOTE_USER_TRUSTED_PROXIES} is not an address "
                f"or network: {e}") from e
        # Anything wider than this is not a set of proxies but a large part of
        # the internet, and 0.0.0.0/0 would trust every client. A whole private
        # range such as 10.0.0.0/8 is still allowed.
        narrowest = TRUSTED_PROXY_MIN_PREFIX[network.version]
        if network.prefixlen < narrowest:
            raise ConfigError(
                f"{entry!r} in {ENV_REMOTE_USER_TRUSTED_PROXIES} is too wide to be a set "
                f"of proxies; name the proxies themselves, or a network of at least "
                f"/{narrowest}.")
        networks.append(network)
    return header, tuple(networks)


def _resolve_remote_user_pattern(env, file_values):
    """The optional REMOTE_USER pattern, compiled so a typo fails at startup."""
    raw = env.get(ENV_REMOTE_USER_PATTERN) or file_values.get("remote_user_pattern")
    if not raw:
        return None
    try:
        return re.compile(str(raw))
    except re.error as e:
        raise ConfigError(f"remote_user_pattern is not a valid regular expression: {e}") from e


def _resolve_identity_resolvers(env, file_values, env_key=ENV_IDENTITY_RESOLVERS,
                                file_key="identity_resolvers"):
    """
    The identity resolver list, as data. What each entry *means* is identity.py's
    business; all that happens here is reading it from wherever it was written.

    In the environment it is JSON, because a resolver has settings of its own
    and flattening those into more environment variables would make the common
    case — one line in a config file — the awkward one. A bare strategy name is
    accepted for the simplest case, so GROUPTHINK_IDENTITY_RESOLVERS=email works.
    """
    raw = env.get(env_key)
    if raw is None or raw == "":
        value = file_values.get(file_key)
        return tuple(value) if isinstance(value, list) else ()

    text = raw.strip()
    if not text.startswith(("[", "{")):
        return tuple({"strategy": name.strip()} for name in text.split(",") if name.strip())
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        raise ConfigError(f"{env_key} is not valid JSON: {e}") from e
    return tuple(value) if isinstance(value, list) else (value,)


SHARED_MICROSOFT_TENANTS = {"common", "organizations", "consumers"}


def _resolve_oauth(env):
    """
    Providers with credentials present, resolved into what Authlib needs.

    A provider with only one half of its credentials is a misconfiguration worth
    shouting about — silently disabling it would look like a working deployment
    where nobody can sign in.
    """
    resolved = {}
    for name, spec in OAUTH_PROVIDERS.items():
        client_id = env.get(spec["client_id_env"])
        client_secret = env.get(spec["client_secret_env"])
        if not client_id and not client_secret:
            continue
        if not (client_id and client_secret):
            missing = spec["client_id_env"] if not client_id else spec["client_secret_env"]
            raise ConfigError(f"{name} OAuth is half-configured: {missing} is not set")

        metadata_url = spec["metadata_url"]
        if "{tenant}" in metadata_url:
            tenant = (env.get(spec["tenant_env"]) or "").strip()
            if not tenant:
                raise ConfigError(
                    f"{name} OAuth needs {spec['tenant_env']}: your tenant id, or a domain "
                    "in your tenant, so that only your organisation's accounts can sign in")
            if tenant.lower() in SHARED_MICROSOFT_TENANTS:
                raise ConfigError(
                    f"{spec['tenant_env']}={tenant} would accept accounts from outside your "
                    "organisation; set it to your own tenant id or domain")
            if not re.fullmatch(r"[A-Za-z0-9.-]+", tenant):
                raise ConfigError(f"{spec['tenant_env']}={tenant!r} is not a tenant id or domain")
            metadata_url = metadata_url.format(tenant=tenant)

        resolved[name] = {
            "label": spec["label"],
            "client_id": client_id,
            "client_secret": client_secret,
            "metadata_url": metadata_url,
            "scope": spec["scope"],
        }
    return resolved


_cached = None


def current():
    """The process-wide Config, loaded once."""
    global _cached
    if _cached is None:
        _cached = load()
    return _cached


def reload(env=None):
    """Re-read configuration. Used by tests and after a config change."""
    global _cached
    _cached = load(env)
    return _cached

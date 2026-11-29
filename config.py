"""
Application configuration.

Every setting can come from an environment variable or from a JSON config file
named by GROUPTHINK_CONFIG. The environment wins, so a deployment can override
one key of a shared config file without having to copy the whole thing.

    GROUPTHINK_CONFIG              path to a JSON config file (optional)
    GROUPTHINK_ADMIN_GROUP         name/DN of the group that may do everything
    GROUPTHINK_DB                  path to the SQLite database
    GROUPTHINK_IDENTITY_RESOLVERS  how a provider identity becomes a DN (JSON)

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
        # 'common' accepts any Entra tenant plus personal accounts. Set
        # MICROSOFT_TENANT to a tenant id to accept only your own organisation —
        # worth doing, because 'common' means anyone with a Microsoft account
        # reaches the directory lookup.
        "metadata_url": "https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration",
        "tenant_env": "MICROSOFT_TENANT",
        "default_tenant": "common",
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

    # Mock login defaults on only against the mock directory with no real
    # provider configured — the evaluation setup, where there is nothing else
    # to sign in with.
    mock_directory = env.get("LDAP_MOCK", "1") != "0"
    mock_default = "1" if mock_directory and not oauth else "0"
    mock_login = str(pick(ENV_MOCK_LOGIN, "mock_login", mock_default)).lower() not in ("0", "false", "no")

    # Anywhere else it is a complete bypass of authentication on a deployment
    # that looks real, so asking for it is refused unless the separate consent
    # variable is set as well. That variable is read from the environment only:
    # a config file gets copied between deployments, and this must not travel
    # with it.
    if mock_login and (not mock_directory or oauth):
        if env.get(ENV_UNSAFE_MOCK_LOGIN) != UNSAFE_MOCK_LOGIN_CONSENT:
            why = "a real directory (LDAP_MOCK=0)" if not mock_directory else "an OAuth provider"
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
    )


def _resolve_identity_resolvers(env, file_values):
    """
    The identity resolver list, as data. What each entry *means* is identity.py's
    business; all that happens here is reading it from wherever it was written.

    In the environment it is JSON, because a resolver has settings of its own
    and flattening those into more environment variables would make the common
    case — one line in a config file — the awkward one. A bare strategy name is
    accepted for the simplest case, so GROUPTHINK_IDENTITY_RESOLVERS=email works.
    """
    raw = env.get(ENV_IDENTITY_RESOLVERS)
    if raw is None or raw == "":
        value = file_values.get("identity_resolvers")
        return tuple(value) if isinstance(value, list) else ()

    text = raw.strip()
    if not text.startswith(("[", "{")):
        return tuple({"strategy": name.strip()} for name in text.split(",") if name.strip())
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        raise ConfigError(f"{ENV_IDENTITY_RESOLVERS} is not valid JSON: {e}") from e
    return tuple(value) if isinstance(value, list) else (value,)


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
            tenant = env.get(spec.get("tenant_env", ""), "") or spec.get("default_tenant", "common")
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

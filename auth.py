"""
Sign-in, sessions, and impersonation.

Two halves that must not be confused with each other:

  Authentication  an OAuth2 / OpenID Connect provider (Google, Microsoft, or the
                  development mock) establishes *who someone is*, in whatever
                  terms it uses — usually a verified email address, sometimes a
                  tenant object id or an identifier of the organisation's own.

  Authorisation   the directory decides *what they may do*, from the DN and
                  group memberships belonging to that identity.

The join between them is identity.resolve, which is where a deployment says how
its provider's claims correspond to directory entries and which directories to
look in; this module does not know or care how that is arranged. Someone with no
directory entry cannot be authorised at all, so a successful provider sign-in
with no matching entry is a refusal — never a session with reduced rights, which
would be much harder to reason about.

Nothing from the provider beyond the verified email and a display name is kept.
Access and refresh tokens are deliberately discarded once identity is
established: the application never calls the provider again on the user's
behalf, so storing them would add risk for no capability.

Impersonation lets an administrator see exactly what another user sees. Two
rules make it safe to reason about:

  - Whether you may impersonate is always decided from your *real* identity.
    The impersonated principal is never consulted, so impersonation cannot be
    chained or used to climb.

  - While impersonating you get the target's groups and nothing else. An
    administrator impersonating an ordinary user therefore *loses* their
    administrative rights for the duration — which is the point, since the
    purpose is to reproduce that user's view faithfully.
"""

import hashlib
import logging
import secrets

from authlib.integrations.flask_client import OAuth
from flask import (Blueprint, current_app, g, jsonify, redirect, render_template,
                   request, session, url_for)

import config
import db
import identity as identity_module
import ldap_client
import store

log = logging.getLogger(__name__)

bp = Blueprint("auth", __name__)
oauth = OAuth()

# Session keys. SESSION_USER_DN is the real signed-in identity and is the only
# thing an administrative check ever looks at.
SESSION_USER_DN = "user_dn"
SESSION_EMAIL = "email"
SESSION_NAME = "name"
SESSION_PROVIDER = "provider"
# Names this sign-in's row in login_session. The cookie is signed, but a signed
# cookie cannot be withdrawn; the row can, and the cookie only counts while its
# row exists.
SESSION_ID = "sid"
# For a session the web server vouched for: the REMOTE_USER value it vouched
# with, so a request carrying a different one starts a new session.
SESSION_REMOTE_USER = "remote_user"
SESSION_IMPERSONATING = "impersonating_dn"

MOCK_PROVIDER = "mock"


class LoginError(Exception):
    """Something went wrong that the sign-in page should explain to the user."""


def init_app(app):
    """Register the providers and wire the blueprint onto the app."""
    cfg = config.current()
    oauth.init_app(app)
    for name, spec in cfg.oauth.items():
        oauth.register(
            name=name,
            client_id=spec["client_id"],
            client_secret=spec["client_secret"],
            server_metadata_url=spec["metadata_url"],
            client_kwargs={
                "scope": spec["scope"],
                # PKCE. Not strictly required for a confidential client, but it
                # closes authorisation-code interception and costs nothing.
                "code_challenge_method": "S256",
            },
        )
    app.register_blueprint(bp)


# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------

def _hash_session_id(sid):
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def signed_in():
    """
    Whether this request's cookie is a sign-in that is still on record.

    A cookie with the right signature is not enough: it has to name a
    login_session row that has not been ended or expired, so signing out (or
    deleting the row) really does sign that cookie out, copies included.
    Answered once per request.
    """
    if "signed_in" in g:
        return g.signed_in
    sid, dn = session.get(SESSION_ID), session.get(SESSION_USER_DN)
    valid = False
    if sid and dn:
        with db.session() as conn:
            row = conn.execute(
                """SELECT user_dn FROM login_session
                    WHERE id_hash = ? AND expires_at > datetime('now')""",
                (_hash_session_id(sid),)).fetchone()
        valid = row is not None and row["user_dn"] == dn
    g.signed_in = valid
    return valid


def real_user_dn():
    """The DN that actually signed in, ignoring any impersonation."""
    return session.get(SESSION_USER_DN) if signed_in() else None


def effective_user_dn():
    """The DN the request should act as."""
    if not signed_in():
        return None
    return session.get(SESSION_IMPERSONATING) or session.get(SESSION_USER_DN)


def impersonating():
    return session.get(SESSION_IMPERSONATING)


def _principal_for(dn):
    return store.Principal.create(dn, identity_module.groups_for(dn))


def real_principal():
    """
    The signed-in user's own principal.

    Every administrative decision about the session itself — may this request
    impersonate, may it stop — is made from this, never from the effective
    principal, so impersonation can never widen what someone may do.
    """
    dn = real_user_dn()
    if not dn:
        raise store.PermissionDenied("Not signed in")
    return _principal_for(dn)


def current_principal():
    """The principal this request acts as, which may be an impersonated one."""
    dn = effective_user_dn()
    if not dn:
        raise store.PermissionDenied("Not signed in")
    return _principal_for(dn)


def session_summary():
    """What the header needs to describe the session."""
    if not signed_in():
        return None
    target = impersonating()
    summary = {
        "provider": session.get(SESSION_PROVIDER),
        "real_dn": real_user_dn(),
        "real_email": session.get(SESSION_EMAIL),
        "real_name": session.get(SESSION_NAME),
        "impersonating": bool(target),
        "effective_dn": effective_user_dn(),
    }
    if target:
        display = ldap_client.member_display(target)
        summary["impersonated_name"] = display.get("name") or target
    return summary


def _establish_session(dn, email, name, provider):
    # Rotate the session id on privilege change so a cookie captured before
    # sign-in cannot be replayed as an authenticated one.
    session.clear()
    sid = secrets.token_urlsafe(32)
    lifetime = int(current_app.permanent_session_lifetime.total_seconds())
    with db.session() as conn:
        conn.execute("DELETE FROM login_session WHERE expires_at <= datetime('now')")
        conn.execute(
            """INSERT INTO login_session (id_hash, user_dn, expires_at)
               VALUES (?, ?, datetime('now', ?))""",
            (_hash_session_id(sid), dn, f"+{lifetime} seconds"))
    session[SESSION_ID] = sid
    session[SESSION_USER_DN] = dn
    session[SESSION_EMAIL] = email
    session[SESSION_NAME] = name
    session[SESSION_PROVIDER] = provider
    session.permanent = True
    g.signed_in = True
    log.info("sign-in: %s via %s", dn, provider)


def _end_session():
    """Sign this session out: its row, and with it every copy of the cookie."""
    sid = session.get(SESSION_ID)
    if sid:
        with db.session() as conn:
            conn.execute("DELETE FROM login_session WHERE id_hash = ?",
                         (_hash_session_id(sid),))
    session.clear()
    g.signed_in = False


# ---------------------------------------------------------------------------
# Sign-in by the web server in front (REMOTE_USER)
# ---------------------------------------------------------------------------

def _remote_user_session_value():
    """The REMOTE_USER this session was started from, or None if it wasn't."""
    if session.get(SESSION_PROVIDER) != identity_module.REMOTE_USER_PROVIDER:
        return None
    return session.get(SESSION_REMOTE_USER)


class _UntrustedSender(Exception):
    """The REMOTE_USER header came from somewhere that may not send it."""


def _remote_user_value():
    """
    Who the server in front says this is, or "" if it says nobody.

    By default that is REMOTE_USER in the WSGI environment, which only a server
    the application runs inside can write; a client's own "Remote-User" header
    arrives as HTTP_REMOTE_USER and is never consulted.

    With a header configured, a reverse proxy sends it instead, and it is only
    believed when the connection itself comes from a trusted proxy. The peer
    address is REMOTE_ADDR as the WSGI server reports it — never anything from
    X-Forwarded-For, which the client controls. The header arriving from
    anywhere else is not ignored but refused: it means either that the
    application can be reached around the proxy, or that someone is trying it.
    """
    cfg = config.current()
    if not cfg.remote_user_header:
        return (request.environ.get("REMOTE_USER") or "").strip()
    raw = request.headers.get(cfg.remote_user_header)
    if raw is None:
        return ""
    peer = request.environ.get("REMOTE_ADDR")
    if not cfg.is_trusted_proxy(peer):
        log.warning("refused %s header from %s, which is not a trusted proxy",
                    cfg.remote_user_header, peer)
        raise _UntrustedSender(
            "This request says who you are in a way only the web server in front "
            "may, but it did not come through that server.")
    return raw.strip()


def honour_remote_user():
    """
    Make the session agree with the REMOTE_USER the web server set.

    Called before every request when REMOTE_USER sign-in is enabled. Returns
    None to carry on, or a response refusing the request.

    The web server is authoritative while it says who someone is: a value this
    session already holds needs nothing, and a new or different one starts a
    fresh session, replacing whatever was there. When it says nobody, a session
    it vouched for earlier is ended rather than trusted, because a request
    without the value came some way the server does not protect.

    Where the value comes from is _remote_user_value's business: the WSGI
    environment by default, or a header from a trusted reverse proxy.
    """
    if not config.current().remote_user:
        return None
    held = _remote_user_session_value()
    try:
        value = _remote_user_value()
    except _UntrustedSender as e:
        if session:
            _end_session()
        return _refuse_remote_user(str(e))

    if not value:
        if held is not None:
            log.info("sign-out: REMOTE_USER %r is no longer set on this request", held)
            _end_session()
        return None

    if held == value and signed_in():
        return None

    try:
        match = identity_module.resolve(
            identity_module.remote_user_identity(value),
            resolvers=identity_module.configured_remote_user_resolvers())
    except identity_module.IdentityError as e:
        log.info("sign-in refused for REMOTE_USER %r: %s", value, e)
        if session:
            _end_session()
        return _refuse_remote_user(str(e))

    display = ldap_client.member_display(match.dn)
    _establish_session(match.dn, display.get("email", ""), display.get("name") or value,
                       identity_module.REMOTE_USER_PROVIDER)
    session[SESSION_REMOTE_USER] = value
    return None


def _refuse_remote_user(message):
    if request.path.startswith("/api/"):
        return jsonify({"error": message}), 403
    return _login_page(error=message, status=403)


# ---------------------------------------------------------------------------
# Sign-in pages
# ---------------------------------------------------------------------------

# Why the last sign-in attempt failed, carried to the sign-in page in the
# signed session rather than in the URL: a message taken from the URL could be
# written by anyone who can get someone to follow a link, and would then appear
# on the genuine sign-in page.
SESSION_LOGIN_ERROR = "login_error"


def _back_to_sign_in(message):
    session[SESSION_LOGIN_ERROR] = message
    return redirect(url_for("auth.login"))


@bp.get("/login")
def login():
    return _login_page(error=session.pop(SESSION_LOGIN_ERROR, None))


def _login_page(error=None, status=None):
    cfg = config.current()
    providers = [
        {"name": n, "label": cfg.oauth[n]["label"] if n in cfg.oauth else "Development sign-in"}
        for n in cfg.login_providers
    ]
    if status is None:
        status = 200 if (providers or cfg.remote_user) else 503
    return render_template(
        "login.html",
        providers=providers,
        error=error,
        mock_users=identity_module.list_users() if cfg.mock_login else [],
        mock_enabled=cfg.mock_login,
        remote_user=cfg.remote_user,
    ), status


@bp.get("/auth/<provider>/start")
def start(provider):
    cfg = config.current()
    if provider not in cfg.oauth:
        return _back_to_sign_in("That sign-in method is not available.")
    client = oauth.create_client(provider)
    redirect_uri = url_for("auth.callback", provider=provider, _external=True)
    return client.authorize_redirect(redirect_uri)


@bp.get("/auth/<provider>/callback")
def callback(provider):
    cfg = config.current()
    if provider not in cfg.oauth:
        return _back_to_sign_in("That sign-in method is not available.")

    try:
        client = oauth.create_client(provider)
        # Authlib verifies the state parameter and the id_token signature,
        # issuer and audience here; a mismatch raises rather than returning.
        token = client.authorize_access_token()
        claims = token.get("userinfo") or {}
        if not claims:
            claims = client.userinfo(token=token)
        who = _identity_from_claims(provider, claims)
        dn = _directory_dn_for(who, unverified_email=bool(claims.get("email")) and not who.email)
    except LoginError as e:
        return _back_to_sign_in(str(e))
    except Exception as e:                       # provider or network failure
        log.warning("oauth callback failed for %s: %s", provider, e)
        return _back_to_sign_in(f"Sign-in with {provider} failed.")

    _establish_session(dn, who.email, who.name, provider)
    return redirect(url_for("index"))


def _email_is_vouched_for(provider, claims):
    """
    Whether the provider says this account has proven it owns its address.

    Google sends email_verified. Microsoft never does, and its email claim is
    not verified: it is an attribute that can be set to an address the account
    does not own. Microsoft's optional xms_edov claim ("email domain owner
    verified") is what vouches for it there, and it has to be added to the app
    registration's token configuration to be sent at all.
    """
    if claims.get("email_verified") is True:
        return True
    if provider == "microsoft":
        return claims.get("xms_edov") in (True, 1, "1", "true", "True")
    return False


def _identity_from_claims(provider, claims):
    """
    The provider's assertion, with an email it does not vouch for removed.

    An address the provider has not verified could be anyone's: matching it
    against the directory would let someone claim a colleague's entry by
    putting their address on a fresh account. So it is only kept when the
    provider vouches for it (see _email_is_vouched_for), and it is removed from
    the raw claims too, so an attribute or template resolver cannot pick it up
    there instead. preferred_username is never used as an address: Microsoft
    documents it as changeable and not for deciding access.

    Dropping the address rather than refusing the sign-in outright is what lets
    a deployment join on something better than an email — a tenant object id,
    an employee number — without being held to the quality of a claim it does
    not use. With nothing else to match on, resolution then fails and says so.
    """
    claims = dict(claims)
    email = (claims.get("email") or "").strip()
    if email and not _email_is_vouched_for(provider, claims):
        log.info("sign-in: ignoring address %s from %s, which it does not vouch for",
                 email, provider)
        email = ""
        claims.pop("email", None)

    name = (claims.get("name") or claims.get("given_name") or email).strip()
    return identity_module.Identity(provider=provider, email=email, name=name, claims=claims)


def _directory_dn_for(who, unverified_email=False):
    try:
        return identity_module.resolve(who).dn
    except identity_module.IdentityError as e:
        message = str(e)
        if unverified_email:
            message += (" The address this account signed in with has not been "
                        "verified with the provider, so it was not used.")
            if who.provider == "microsoft":
                message += (" An administrator can match Microsoft accounts by their "
                            "object id (the oid claim) instead.")
        log.info("sign-in refused for %s: %s", who, message)
        raise LoginError(message) from e


# ---------------------------------------------------------------------------
# Development sign-in
# ---------------------------------------------------------------------------

@bp.post("/auth/mock/login")
def mock_login():
    """
    Sign in as any directory user without a provider.

    Gated on config.mock_login, which defaults on only against the mock
    directory. It is a complete bypass of authentication, so a deployment
    pointed at a real server has to ask for it deliberately.
    """
    cfg = config.current()
    if not cfg.mock_login:
        return _back_to_sign_in("Development sign-in is disabled.")

    dn = (request.form.get("user_dn") or "").strip()
    if not dn or not identity_module.user_exists(dn):
        return _back_to_sign_in("Choose a directory user to sign in as.")

    display = ldap_client.member_display(dn)
    _establish_session(dn, display.get("email", ""), display.get("name", dn), MOCK_PROVIDER)
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Impersonation
# ---------------------------------------------------------------------------

def start_impersonating(target_dn):
    """
    Act as another user. Administrative, decided from the real identity.

    Raises store.PermissionDenied or store.Conflict, which the API layer turns
    into 403 and 409.
    """
    actor = real_principal()          # never the effective principal
    if not actor.is_admin:
        raise store.PermissionDenied(
            f"Only members of {config.current().admin_group} may impersonate other users"
        )
    target_dn = (target_dn or "").strip()
    if not target_dn:
        raise store.Conflict("No user given to impersonate")
    if config.normalize_identifier(target_dn) == config.normalize_identifier(actor.dn):
        raise store.Conflict("You are already signed in as that user")
    if not identity_module.user_exists(target_dn):
        raise store.Conflict(f"No directory entry for {target_dn}")

    session[SESSION_IMPERSONATING] = target_dn
    log.info("impersonation started: %s acting as %s", actor.dn, target_dn)
    return target_dn


def stop_impersonating():
    was = session.pop(SESSION_IMPERSONATING, None)
    if was:
        log.info("impersonation ended: %s was acting as %s", real_user_dn(), was)
    return was


@bp.post("/auth/logout")
def logout():
    who = real_user_dn()
    # Ending the row is what signs out every copy of this cookie, not just the
    # one in this browser.
    _end_session()
    if who:
        log.info("sign-out: %s", who)
    return redirect(url_for("auth.login"))

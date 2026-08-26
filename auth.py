"""
Sign-in, sessions, and impersonation.

Two halves that must not be confused with each other:

  Authentication  an OAuth2 / OpenID Connect provider (Google, Microsoft, or the
                  development mock) establishes *who someone is*, as an email
                  address the provider has verified.

  Authorisation   the directory decides *what they may do*, from the DN and
                  group memberships belonging to that address.

The join between them is the email address, resolved to a DN by
ldap_client.find_user_by_email. Someone with no directory entry cannot be
authorised at all, so a successful provider sign-in with no matching entry is a
refusal — never a session with reduced rights, which would be much harder to
reason about.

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

import logging

from authlib.integrations.flask_client import OAuth
from flask import (Blueprint, current_app, redirect, render_template, request,
                   session, url_for)

import config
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

def signed_in():
    return bool(session.get(SESSION_USER_DN))


def real_user_dn():
    """The DN that actually signed in, ignoring any impersonation."""
    return session.get(SESSION_USER_DN)


def effective_user_dn():
    """The DN the request should act as."""
    return session.get(SESSION_IMPERSONATING) or session.get(SESSION_USER_DN)


def impersonating():
    return session.get(SESSION_IMPERSONATING)


def _principal_for(dn):
    return store.Principal.create(dn, ldap_client.member_of(dn))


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
    session[SESSION_USER_DN] = dn
    session[SESSION_EMAIL] = email
    session[SESSION_NAME] = name
    session[SESSION_PROVIDER] = provider
    session.permanent = True
    log.info("sign-in: %s via %s", dn, provider)


# ---------------------------------------------------------------------------
# Sign-in pages
# ---------------------------------------------------------------------------

@bp.get("/login")
def login():
    cfg = config.current()
    providers = [
        {"name": n, "label": cfg.oauth[n]["label"] if n in cfg.oauth else "Development sign-in"}
        for n in cfg.login_providers
    ]
    return render_template(
        "login.html",
        providers=providers,
        error=request.args.get("error"),
        mock_users=ldap_client.list_users() if cfg.mock_login else [],
        mock_enabled=cfg.mock_login,
    ), (200 if providers else 503)


@bp.get("/auth/<provider>/start")
def start(provider):
    cfg = config.current()
    if provider not in cfg.oauth:
        return redirect(url_for("auth.login", error=f"Unknown or disabled provider: {provider}"))
    client = oauth.create_client(provider)
    redirect_uri = url_for("auth.callback", provider=provider, _external=True)
    return client.authorize_redirect(redirect_uri)


@bp.get("/auth/<provider>/callback")
def callback(provider):
    cfg = config.current()
    if provider not in cfg.oauth:
        return redirect(url_for("auth.login", error=f"Unknown or disabled provider: {provider}"))

    try:
        client = oauth.create_client(provider)
        # Authlib verifies the state parameter and the id_token signature,
        # issuer and audience here; a mismatch raises rather than returning.
        token = client.authorize_access_token()
        claims = token.get("userinfo") or {}
        if not claims:
            claims = client.userinfo(token=token)
        email, name = _identity_from_claims(claims)
        dn = _directory_dn_for(email)
    except LoginError as e:
        return redirect(url_for("auth.login", error=str(e)))
    except Exception as e:                       # provider or network failure
        log.warning("oauth callback failed for %s: %s", provider, e)
        return redirect(url_for("auth.login", error=f"Sign-in with {provider} failed."))

    _establish_session(dn, email, name, provider)
    return redirect(url_for("index"))


def _identity_from_claims(claims):
    """
    Pull a *verified* email and a display name out of the provider's claims.

    An unverified email is rejected. Google will happily assert an address the
    account has not proven it owns, and treating that as an identity would let
    someone claim a colleague's directory entry by putting their address on a
    fresh account.
    """
    email = (claims.get("email") or claims.get("preferred_username") or "").strip()
    if not email:
        raise LoginError("The provider did not supply an email address.")

    verified = claims.get("email_verified")
    # Microsoft does not send email_verified; addresses in a tenant directory are
    # controlled by the tenant, so absence is accepted while an explicit false
    # is not.
    if verified is False:
        raise LoginError(f"{email} has not been verified with the provider.")

    name = (claims.get("name") or claims.get("given_name") or email).strip()
    return email, name


def _directory_dn_for(email):
    dn = ldap_client.find_user_by_email(email)
    if not dn:
        log.info("sign-in refused: no directory entry for %s", email)
        raise LoginError(
            f"{email} signed in successfully, but has no entry in the directory, "
            "so there is nothing to grant it. Ask an administrator to add it."
        )
    return dn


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
        return redirect(url_for("auth.login", error="Development sign-in is disabled."))

    dn = (request.form.get("user_dn") or "").strip()
    if not dn or not ldap_client.user_exists(dn):
        return redirect(url_for("auth.login", error="Choose a directory user to sign in as."))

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
    if not ldap_client.user_exists(target_dn):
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
    session.clear()
    if who:
        log.info("sign-out: %s", who)
    return redirect(url_for("auth.login"))

# Groupthink

> **⚠️ Built with Claude Code, and extremely experimental.**
> The majority of this codebase was written with the help of
> [Claude Code](https://claude.com/claude-code). Initially as a way of 
> evaluating claude but it has turned out to be useful enough to publish.
> It has not had a security
> audit and has not been run in production anywhere. Treat it as a working
> prototype: read the code before you trust it, and don't point it at a
> production directory without your own review.

## What it does

Groupthink lets you define an LDAP group's membership as a **formula**
instead of a hand-maintained list — combining other groups, and other saved
expressions, with set operations (union, intersect, minus). An expression
can be built and previewed live against the real directory, then saved.
Once a folder of saved expressions has been given somewhere to publish to,
the evaluated result is written back into LDAP as a real group, either by
hand or on a schedule.

It supports multiple source and output directories, per-branch and
per-expression permissions with delegated sub-branches, OAuth2 sign-in
(Google / Microsoft) or sign-in by a web server in front (`REMOTE_USER`),
with a configurable join between the signed-in identity and its directory
entry, and a mock mode that needs no real LDAP server at all for trying it
out.

## Documentation

- **[Admin Guide](docs/admin-guide.md)** — installing, configuring, and
  running Groupthink, including [in Kubernetes](docs/admin-guide.md#running-in-kubernetes):
  directory servers and branches, identity resolution, permissions, and
  publishing/scheduling.
- **[User Guide](docs/user-guide.md)** — building, saving, and managing set
  expressions day to day.

## Upgrading from a version before November 2026

A security review in November 2026 tightened several defaults, and two new
sign-in options followed (from commit `0598dfa` on). An existing
deployment may need some of the following before it works as it did. Each
item links to the details in the Admin Guide.

**Do before you upgrade**

- **Rename bind password variables.** A server's or output location's
  password variable must now be named `GROUPTHINK_BIND_<SOMETHING>`, such as
  `GROUPTHINK_BIND_LDAP1`. Rename it in the environment and update the row on
  the admin page. Until you do, connections for that row fail with an error
  saying why. See [Bind password variables](docs/admin-guide.md#bind-password-variables).
- **Make sure each directory's certificate is trusted.** Certificates and
  hostnames are now checked on every `ldaps://` and StartTLS connection. If a
  directory's certificate comes from a private CA, set `LDAP_CA_CERTS` to a
  PEM bundle of that CA. See [TLS and certificates](docs/admin-guide.md#tls-and-certificates).
- **Check how mock login is set.** Mock login now refuses to start alongside a
  real directory (`LDAP_MOCK=0`) or an OAuth provider unless
  `GROUPTHINK_UNSAFE_MOCK_LOGIN` is also set. It's also off by default
  whenever an OAuth provider is configured. See
  [Mock login outside evaluation](docs/admin-guide.md#mock-login-outside-evaluation).
- **Pass the original `Host` header through any reverse proxy.** Requests
  that change something are refused when their `Origin` names a different
  host, so a proxy that rewrites `Host` would make the app's own requests
  look cross-site. See [Sessions and cross-site requests](docs/admin-guide.md#sessions-and-cross-site-requests).

- **If you sign people in with Microsoft, set `MICROSOFT_TENANT`** to your
  tenant id or a domain in your tenant. It's now required, and the shared
  `common`, `organizations` and `consumers` endpoints are refused. See
  [OAuth2 providers](docs/admin-guide.md#oauth2-providers).
- **If you sign people in with Microsoft and match them by email**, add the
  optional `xms_edov` claim to the app registration, or better, match on the
  `oid` claim instead. Microsoft addresses are no longer trusted without it,
  and sign-in is refused. See [Microsoft accounts](docs/admin-guide.md#microsoft-accounts).
- **If a `template` resolver uses an email placeholder**, add
  `email_domains` listing your own domains. The application refuses to start
  without it, and refuses `{name}` in templates altogether. See
  [How to match: resolvers](docs/admin-guide.md#how-to-match-resolvers).

**Check after you upgrade**

- **Look at the next publishing run.** Publishing now checks that whoever
  last saved each expression can still read its source groups. For older
  expressions it checks the owner instead. An expression that fails this
  stops its location's run with an error naming it. Restore that person's
  access, or have someone who can read the sources save it again. See
  [Safety mechanisms](docs/admin-guide.md#safety-mechanisms).
- **Expect failed runs in the run history.** A publishing run that fails
  before writing anything, because an expression can't be evaluated or the
  target directory can't be reached, is now recorded as a failed run.
  Repeated failures back off rather than retrying every tick, as other
  failures already did. See
  [The publishing worker](docs/admin-guide.md#the-publishing-worker).
- **Look at what publishing leaves alone.** Each location now only changes
  or deletes entries Groupthink wrote, and the preview lists anything else it
  finds there. On its first run after the upgrade, a location that had
  already published takes over everything under it. See
  [Safety mechanisms](docs/admin-guide.md#safety-mechanisms).
- **If you run more than one directory**, check that no two servers'
  source or identity branches overlap. New ones are refused, but branches
  registered before the upgrade aren't re-checked. Groups used for
  permissions, the admin group included, must sit inside a branch on the
  directory that holds them. See
  [One directory per namespace](docs/admin-guide.md#one-directory-per-namespace).

**What users will notice**

- Everyone is signed out once, and sessions now end 12 hours after sign-in
  however active they are. Signing out also ends any copy of the session
  cookie.
- Preview refuses source groups the user has no read grant for, as saving
  already did.
- An expression's owner must be a person or group that exists in the
  directory.
- Administrators viewing as another user can look but not change anything
  until they return to themselves.

**New, and optional**

- **Sign-in by a web server in front.** If Apache or another server already
  authenticates people, Groupthink can accept its `REMOTE_USER`
  (`GROUPTHINK_REMOTE_USER=1`). It can also accept a header from a reverse
  proxy you name (`GROUPTHINK_REMOTE_USER_HEADER` with
  `GROUPTHINK_REMOTE_USER_TRUSTED_PROXIES`). An optional pattern and
  resolvers turn the value into a directory entry. Like an OAuth provider,
  it needs a persistent `GROUPTHINK_SECRET_KEY`, and mock login alongside it
  needs the unsafe override. See
  [Sign-in by a web server in front](docs/admin-guide.md#sign-in-by-a-web-server-in-front-remote_user).
- **A container image and Kubernetes guide.** The `Dockerfile` builds an
  image that runs Groupthink under gunicorn as an unprivileged user, with
  its database on a `/data` volume and no secrets inside. The admin guide
  covers running it in Kubernetes, with secrets passed from a Secret that's
  encrypted at rest. To move an existing installation into a container,
  copy its database file into the volume as `/data/groupthink.db`, and keep
  the same `GROUPTHINK_SECRET_KEY` and bind password variables. See
  [Running in Kubernetes](docs/admin-guide.md#running-in-kubernetes).

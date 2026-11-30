# Groupthink — Administrator Guide

Groupthink lets people compose LDAP groups using set operations (union,
intersect, minus) over groups and over other saved expressions, then
publishes the evaluated result back into a directory as real groups. This
guide covers installing, configuring, and running the application. For how
to use it once it's running, see [User Guide](user-guide.md).

## Contents

- [Requirements](#requirements)
- [Quick start (development / evaluation)](#quick-start-development--evaluation)
- [Running for real](#running-for-real)
- [Running in Kubernetes](#running-in-kubernetes)
- [Configuration reference](#configuration-reference)
- [Directory model: servers, branches, output locations](#directory-model-servers-branches-output-locations)
- [Identity: how sign-in becomes a directory DN](#identity-how-sign-in-becomes-a-directory-dn)
- [Permissions and the admin group](#permissions-and-the-admin-group)
- [Publishing: how and when groups get written](#publishing-how-and-when-groups-get-written)
- [The admin page](#the-admin-page)
- [Backup, migration, and upgrades](#backup-migration-and-upgrades)
- [Troubleshooting](#troubleshooting)

---

## Requirements

- Python 3.11+
- A SQLite-capable filesystem for the application's own database (this is
  *not* where LDAP data lives — it stores expressions, permissions, and
  configuration about your directories)
- Network access to the LDAP/AD server(s) you intend to read from and write to
- One or more OAuth2 / OpenID Connect providers (Google and/or Microsoft) if
  you want real sign-in, or the built-in mock sign-in for development

Install dependencies into a virtual environment:

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Quick start (development / evaluation)

By default the application runs against a **mock directory** built into
`ldap_client.py` — a small fixed set of people and groups — so you can try it
out with no LDAP server at all.

```bash
python app.py
```

This starts on port 5050 (override with `PORT`). On first run it creates
`groupthink.db` in the working directory and seeds it with a mock LDAP
server, a source branch (`ou=groups,dc=example,dc=com`), and an identity
branch (`ou=people,dc=example,dc=com`) so there's something to build
expressions from immediately.

Because no OAuth provider is configured, the sign-in page offers **mock
login**: pick any of the ten seeded people and sign in as them, no
credentials required. This bypass is on by default only in mock mode with
no OAuth provider configured. Asking for it anywhere else — against a real
directory, or alongside a real provider — makes the application refuse to
start, unless `GROUPTHINK_UNSAFE_MOCK_LOGIN` is also set (see
[Mock login outside evaluation](#mock-login-outside-evaluation) below).
Never do that in production.

The seeded admin group is `cn=groupthink-admins,ou=groups,dc=example,dc=com`;
Alice, Dev Patel, and a few others are members of it in the mock data, so
sign in as one of them to see the admin page at `/admin`.

## Running for real

Running against a real directory takes three decisions, each covered in more
detail further down:

1. **Register at least one LDAP server, a source branch, and an identity
   branch** on the admin page (or via the API) — this is what previously came
   from environment variables alone; those variables still work as a
   fallback (see [Identity](#identity-how-sign-in-becomes-a-directory-dn)).
2. **Configure a real sign-in method**: at least one OAuth2 provider, or
   [REMOTE_USER sign-in](#sign-in-by-a-web-server-in-front-remote_user)
   when a web server in front authenticates people. (Mock login can be forced
   on for a closed pilot, but only with an explicit unsafe override — see
   [Mock login outside evaluation](#mock-login-outside-evaluation).)
3. **Set a persistent secret key.** The application refuses to start with an
   OAuth provider or REMOTE_USER sign-in configured and no
   `GROUPTHINK_SECRET_KEY` — a random key
   would invalidate every session on restart and can't be shared across
   multiple worker processes, and sessions are the entire authentication
   boundary.

Minimal example for a production-like run:

```bash
export LDAP_MOCK=0
export GROUPTHINK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export GROUPTHINK_DB=/var/lib/groupthink/groupthink.db
export GROUPTHINK_ADMIN_GROUP="cn=groupthink-admins,ou=groups,dc=example,dc=com"
export GOOGLE_CLIENT_ID=...
export GOOGLE_CLIENT_SECRET=...
export GROUPTHINK_BIND_LDAP1=...  # named by the server you register on the admin page

python app.py
```

Run it under a real WSGI server (gunicorn, waitress, etc.) for anything
beyond a quick trial; `app.run()` in `app.py` is Flask's development server.

`GROUPTHINK_SECURE_COOKIES` controls the session cookie's `Secure` flag —
it defaults on unless explicitly set to `0`, so serve over HTTPS or set it
to `0` for a plain-HTTP internal trial only.

### Sessions and cross-site requests

- **Sessions are recorded in the database.** The cookie is signed, but a
  request only counts as signed in while the database still has a record of
  that sign-in. Signing out deletes the record, so a copy of the cookie
  stops working too. A session ends 12 hours after sign-in, however active
  it is. When you upgrade to this version, everyone is signed out once,
  because older cookies have no record.
- **Cross-site requests are refused.** Any request that changes something
  and carries an `Origin` header for another host is refused with 403. A
  POST to `/api/` must be sent as `application/json`, or it's refused with
  415. Behind a reverse proxy, make sure it passes the original `Host`
  header through, or same-site requests will be refused as cross-site.

## Running in Kubernetes

Groupthink reads its secrets from environment variables only, never from
the database or the config file. In Kubernetes that means a **Secret**,
exposed to the container as environment variables. Everything else can come
from a **ConfigMap**.

### What is secret

| Variable | What it is |
|---|---|
| `GROUPTHINK_SECRET_KEY` | Signs session cookies. Anyone holding it can forge a session as anyone. |
| `GOOGLE_CLIENT_SECRET`, `MICROSOFT_CLIENT_SECRET` | OAuth client secrets, for whichever providers you use. |
| `GROUPTHINK_BIND_*` | Bind passwords, one per variable named on the admin page. See [Bind password variables](#bind-password-variables). |

Client ids, tenant, admin group, resolvers and the like aren't secret. Put
them in the config file, which goes in a ConfigMap.

### Make sure Secrets are encrypted at rest

By default Kubernetes stores Secrets in etcd **base64-encoded, not
encrypted**. Anyone who can read etcd or its backups can read them. Turn on
encryption at rest before creating Groupthink's Secret:

- **Managed clusters** (GKE, EKS, AKS and others) offer envelope encryption
  of Secrets with the cloud provider's key management service. Some turn it
  on by default and some need it enabled, so check your provider's
  documentation and your cluster's settings.
- **Clusters you run yourself:** give the API server an
  `EncryptionConfiguration` (`--encryption-provider-config`). Prefer the
  `kms` provider (KMS v2), which keeps the key outside the cluster. The
  `aescbc` or `secretbox` providers keep it in a file on the control-plane
  nodes. For example:

  ```yaml
  apiVersion: apiserver.config.k8s.io/v1
  kind: EncryptionConfiguration
  resources:
    - resources: ["secrets"]
      providers:
        - kms:
            apiVersion: v2
            name: my-kms
            endpoint: unix:///var/run/kms-plugin/socket.sock
        - identity: {}
  ```

  `identity: {}` stays last, so Secrets written before encryption was turned
  on can still be read.

Encryption only applies to what's written after it's turned on. If any
Secrets already exist, rewrite them so they're stored encrypted:

```bash
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

On a self-run cluster, you can confirm it worked by reading the Secret
straight from etcd. An encrypted value starts with `k8s:enc:` rather than
readable text:

```bash
ETCDCTL_API=3 etcdctl get /registry/secrets/groupthink/groupthink-secrets | hexdump -C | head
```

Encryption at rest protects etcd and its backups. It doesn't protect against
someone allowed to read the Secret through the API, so also limit that with
RBAC: only Groupthink's own namespace should hold the Secret, and only its
administrators should be able to `get` Secrets there.

### Create the Secret

Create it from the command line rather than from a YAML file, so the values
never end up in version control:

```bash
kubectl create namespace groupthink

kubectl -n groupthink create secret generic groupthink-secrets \
  --from-literal=GROUPTHINK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  --from-literal=MICROSOFT_CLIENT_SECRET='…' \
  --from-literal=GROUPTHINK_BIND_LDAP1='…' \
  --from-literal=GROUPTHINK_BIND_SETS_WRITER='…'
```

To add or change one value later, use `kubectl edit secret` or `kubectl
patch`, then restart the pod, because environment variables are only read
when a container starts:

```bash
kubectl -n groupthink rollout restart deployment/groupthink
```

Keep `GROUPTHINK_SECRET_KEY` the same across restarts. Changing it signs
everybody out.

If your organisation keeps secrets in an external store such as Vault, AWS
Secrets Manager, Azure Key Vault or Google Secret Manager, the External
Secrets Operator can keep the Kubernetes Secret in step with it. The
Deployment below doesn't change. The Secrets Store CSI driver mounts secrets
as files, which Groupthink won't read, so use it only with its option to
sync them into a Kubernetes Secret.

### Configuration, storage and the deployment

The non-secret configuration goes in a ConfigMap, mounted as the file
`GROUPTHINK_CONFIG` points at:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: groupthink-config
  namespace: groupthink
data:
  config.json: |
    {
      "admin_group": "cn=groupthink-admins,ou=groups,dc=example,dc=com",
      "database": "/data/groupthink.db",
      "identity_resolvers": [
        {"strategy": "attribute", "claim": "oid", "attribute": "employeeNumber"}
      ]
    }
```

Groupthink keeps its data in one SQLite file, so give it a persistent
volume. SQLite has to be used from a single machine, and not over a network
filesystem such as NFS, whose locking it can't rely on. That means **one
replica**, a `ReadWriteOnce` volume, and the `Recreate` strategy so the old
pod has stopped before the new one starts.

The publishing worker needs the same database, so run it as a second
container in the same pod rather than as a CronJob, which would need the
volume on another node. It runs the worker every 5 minutes; only locations
actually due are published.

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: groupthink-data
  namespace: groupthink
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 1Gi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: groupthink
  namespace: groupthink
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels: {app: groupthink}
  template:
    metadata:
      labels: {app: groupthink}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        fsGroup: 10001
      containers:
        - name: web
          image: registry.example.com/groupthink:1.0
          ports:
            - containerPort: 8000
          env: &environment
            - name: LDAP_MOCK
              value: "0"
            - name: GROUPTHINK_CONFIG
              value: /etc/groupthink/config.json
            - name: MICROSOFT_CLIENT_ID
              value: "00000000-0000-0000-0000-000000000000"
            - name: MICROSOFT_TENANT
              value: example.com
          envFrom: &secrets
            - secretRef:
                name: groupthink-secrets
          volumeMounts: &mounts
            - name: data
              mountPath: /data
            - name: config
              mountPath: /etc/groupthink
              readOnly: true
            - name: tmp
              mountPath: /tmp
          securityContext: &hardened
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
        - name: publisher
          image: registry.example.com/groupthink:1.0
          command: ["sh", "-c", "while true; do python -m publish_worker; sleep 300; done"]
          env: *environment
          envFrom: *secrets
          volumeMounts: *mounts
          securityContext: *hardened
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: groupthink-data
        - name: config
          configMap:
            name: groupthink-config
        - name: tmp
          emptyDir: {}
```

A few things to note about this example:

- **`envFrom` exposes every key in the Secret** as an environment variable
  of the same name, which is why the keys are named exactly like the
  variables. To pass only some of them, use `env` with `valueFrom.secretKeyRef`
  instead.
- **The image** is built from the repository's `Dockerfile` and pushed to
  your registry:

  ```bash
  docker build -t registry.example.com/groupthink:1.0 .
  docker push registry.example.com/groupthink:1.0
  ```

  It runs gunicorn as an unprivileged user (uid 10001, matching
  `runAsUser`), keeps the database at `/data/groupthink.db`, and contains no
  secrets or configuration. The `web` container uses the image's own start
  command; the `publisher` container replaces it with the worker loop.
- **`readOnlyRootFilesystem`** works because Groupthink only writes the
  database, on its volume. gunicorn also needs a writable temporary
  directory, which is what the `emptyDir` at `/tmp` is for. If your image
  needs to write anywhere else, mount an `emptyDir` there too.
- **Anyone who can exec into the pod** can read its environment, secrets
  included. Restrict `pods/exec` with RBAC as you would Secrets.

### In front of it

Put an Ingress (or Gateway) in front of the Service with TLS, and keep
`GROUPTHINK_SECURE_COOKIES` at its default. Make sure the ingress passes the
original `Host` header through, which most do by default, or the
[cross-site check](#sessions-and-cross-site-requests) refuses the
application's own requests. If you use
[header sign-in from a reverse proxy](#behind-a-reverse-proxy), the trusted
proxies are your ingress controller's pod addresses. Pod addresses change,
so trust the pod network range, and use a NetworkPolicy to make sure only
the ingress controller can reach Groupthink's pods.

## Configuration reference

Every setting can come from an environment variable, or from a JSON file
named by `GROUPTHINK_CONFIG`. **The environment always wins**, so a
deployment can override one key of a shared config file without copying the
whole thing. The config file uses the same names, lowercased, without the
prefix:

```json
{
  "admin_group": "cn=groupthink-admins,ou=groups,dc=example,dc=com",
  "database": "/var/lib/groupthink/groupthink.db",
  "identity_resolvers": [{"strategy": "email"}]
}
```

| Environment variable | Config file key | Default | Purpose |
|---|---|---|---|
| `GROUPTHINK_CONFIG` | — | none | Path to a JSON config file (optional) |
| `GROUPTHINK_ADMIN_GROUP` | `admin_group` | `cn=groupthink-admins,ou=groups,dc=example,dc=com` | The one group with blanket authority. See [Permissions](#permissions-and-the-admin-group). |
| `GROUPTHINK_DB` | `database` | `groupthink.db` | Path to the application's own SQLite database |
| `GROUPTHINK_SECRET_KEY` | `secret_key` | none (random if unset) | Flask session signing key. **Required** once any OAuth provider is configured. |
| `GROUPTHINK_MOCK_LOGIN` | `mock_login` | on if `LDAP_MOCK=1` and no OAuth provider is configured, off otherwise | Whether the dev-only mock sign-in is offered. Turning it on in any other situation also needs `GROUPTHINK_UNSAFE_MOCK_LOGIN`. |
| `GROUPTHINK_UNSAFE_MOCK_LOGIN` | — (environment only) | none | Must be exactly `anyone-can-sign-in-as-anyone` for mock login to be allowed against a real directory or alongside an OAuth provider. See [Mock login outside evaluation](#mock-login-outside-evaluation). |
| `GROUPTHINK_IDENTITY_RESOLVERS` | `identity_resolvers` | `[{"strategy": "email"}]` | How a signed-in provider identity is matched to a directory entry. See [Identity](#identity-how-sign-in-becomes-a-directory-dn). |
| `GROUPTHINK_REMOTE_USER` | `remote_user` | off | Set to `1` to sign people in from the `REMOTE_USER` a web server in front sets. See [REMOTE_USER sign-in](#sign-in-by-a-web-server-in-front-remote_user). |
| `GROUPTHINK_REMOTE_USER_PATTERN` | `remote_user_pattern` | none | A regular expression the whole `REMOTE_USER` value must match. Its named groups become claims for the resolvers below. |
| `GROUPTHINK_REMOTE_USER_RESOLVERS` | `remote_user_resolvers` | `[{"strategy": "dn", "claim": "remote_user"}]` | How a `REMOTE_USER` value is matched to a directory entry. The default takes the value as a DN. |
| `GROUPTHINK_REMOTE_USER_HEADER` | `remote_user_header` | none | Read the value from this request header, sent by a reverse proxy, instead of from `REMOTE_USER`. See [Behind a reverse proxy](#behind-a-reverse-proxy). |
| `GROUPTHINK_REMOTE_USER_TRUSTED_PROXIES` | `remote_user_trusted_proxies` | none | Addresses or networks allowed to send that header, comma-separated (a list in the config file). Required with a header. Nothing wider than an IPv4 `/8` or an IPv6 `/32` is accepted. |
| `GROUPTHINK_SECURE_COOKIES` | — | on | Set to `0` to allow the session cookie over plain HTTP (development only) |

The admin group and the identity resolvers are deliberately **not** stored
in the database, even though an administrator can do almost everything else
from the admin page. Both decide who has ultimate control of the
application — the admin group grants blanket authority, and the resolvers
decide who can sign in as whom — so both live in the deployment's own
configuration, subject to whatever review that gets, rather than in a table
the application itself could rewrite.

### Mock login outside evaluation

Mock login lets anyone who can reach the sign-in page act as any directory
user, admins included. So if it's enabled (`GROUPTHINK_MOCK_LOGIN` /
`mock_login`) when `LDAP_MOCK=0` or an OAuth provider is configured, the
application **refuses to start** with a configuration error. That covers
`publish_worker` too, since it reads the same configuration.

If you really mean it, for a closed pilot on an isolated network for
example, also set:

```bash
export GROUPTHINK_UNSAFE_MOCK_LOGIN=anyone-can-sign-in-as-anyone
```

The value has to match exactly, so it can't be turned on by setting `1` out
of habit. It's read from the environment only and never from the config
file, because config files get copied between deployments and this override
must not go with them.

### LDAP connection variables

These configure the **environment-level fallback directory** used before
any server is registered in the database, and are still read by a couple of
mock-mode code paths. Once you've registered servers, branches, and output
locations on the admin page, you generally won't need most of these day to
day — but `LDAP_MOCK` and the bind credentials named by each server's
`bind_password_env` remain relevant.

| Variable | Purpose |
|---|---|
| `LDAP_MOCK` | `1` (default) uses the built-in mock directory; `0` requires a real LDAP connection |
| `LDAP_URL` | e.g. `ldaps://ldap.example.com:636` — used by the plain env-configured connection |
| `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` | Credentials for that connection |
| `LDAP_BASE_DN` | Base DN for groups, when no source branch is registered |
| `LDAP_USER_BASE_DN` | Base DN for people, when no identity branch is registered (falls back to `LDAP_BASE_DN`) |
| `LDAP_USER_FILTER` | Which entries count as people (default `(objectClass=inetOrgPerson)`) |
| `LDAP_GROUP_FILTER` | Which entries count as groups (default `(objectClass=groupOfNames)`) |
| `LDAP_CONTAINER_FILTER` | Which entries count as containers/OUs when browsing |
| `LDAP_CA_CERTS` | Path to a PEM bundle of extra CAs to trust, for a directory whose certificate comes from a private CA. Applies to every connection. |

For anything beyond a single directory, prefer registering servers and
branches on the admin page — that's how the application supports **multiple**
source and output directories, which these single-value environment
variables can't express.

### TLS and certificates

Every connection over `ldaps://` or StartTLS checks the directory's
certificate and hostname, against the system's trusted CAs plus
`LDAP_CA_CERTS` if it's set. A certificate that doesn't check out is a
connection failure, not a warning. Accepting it would let anyone on the
network path read the bind passwords and answer with group memberships of
their choosing, and every permission here is a group membership.

For a server registered with StartTLS, TLS is negotiated *before* the bind,
so the password never travels in clear text. Prefer `ldaps://` or StartTLS
for every server. A plain `ldap://` server without StartTLS sends its bind
password unencrypted.

### OAuth2 providers

A provider is enabled by supplying **both** its client id and secret; supplying
only one is treated as a misconfiguration and refuses to start (a
half-configured provider would look like a working sign-in option to your
users).

| Provider | Client ID | Client Secret | Notes |
|---|---|---|---|
| Google | `GOOGLE_CLIENT_ID` | `GOOGLE_CLIENT_SECRET` | — |
| Microsoft | `MICROSOFT_CLIENT_ID` | `MICROSOFT_CLIENT_SECRET` | `MICROSOFT_TENANT` is required: your tenant id, or a domain in your tenant. The shared `common`, `organizations` and `consumers` endpoints are refused, because they'd accept accounts from outside your organisation. See [Microsoft accounts](#microsoft-accounts) for matching people. |

Register the redirect URI as `https://your-host/auth/<provider>/callback`
(e.g. `.../auth/google/callback`) with the provider. PKCE is used
automatically; no further provider-side configuration is required beyond the
usual OAuth app registration.

## Directory model: servers, branches, output locations

Everything about *which* directories the application talks to, and for
what purpose, is stored in its own database and administered on `/admin`
(or via the `/api/admin/*` endpoints). Three concepts:

- **Servers** (`ldap_server`) — a directory connection: URI, optional bind
  DN, and the *name* of an environment variable holding the bind password
  (never the password itself — secrets stay out of the database and its
  backups). The name must start with `GROUPTHINK_BIND_`, such as
  `GROUPTHINK_BIND_LDAP1`; see
  [Bind password variables](#bind-password-variables).
- **Source branches** (`source_branch`) — a base DN on a server that
  expressions may read groups from. Read access to a source branch is
  granted per-group via [permissions](#permissions-and-the-admin-group).
- **Identity branches** (`identity_branch`) — a base DN on a server, plus a
  filter, naming who counts as a person for sign-in purposes. See
  [Identity](#identity-how-sign-in-becomes-a-directory-dn).
- **Output locations** (`output_location`) — a folder in the saved
  expression tree gets one or more places in a directory it's written to.
  Each output location can write as a different identity than the server's
  own (`bind_dn` + its own `bind_password_env`), which is the intended
  arrangement: an LDAP admin gives the application full access to one branch
  they've created for it, and the application delegates control of
  sub-branches within that using the same permission mechanism it uses for
  everything else. Where a folder inside another folder has its own output
  location, the deeper one wins for its subtree, so every group is written
  exactly once per chain.

A folder with two output locations is published to both — that's what
"mirroring a published set" means here; it's a property of the tree, not a
separate concept.

### One directory per namespace

Permissions name groups by DN alone, with no server attached. To keep that
unambiguous, every source and identity branch **claims its subtree for its
own server**:

- A source or identity branch that overlaps one already registered on a
  *different* server is refused, whether it contains that branch, sits inside
  it, or matches it exactly. Overlaps on the same server are fine. Output
  locations don't claim anything, so mirroring into a second directory with
  the same layout still works.
- When someone signs in, the groups their directory reports count only if
  they lie inside a branch registered on **that same server**. Without this,
  any directory people sign in from could claim membership of any group,
  the admin group included. Ignored memberships are logged as warnings.
- A group that lies inside no registered branch counts only while there is a
  single directory people sign in from. With several, put the groups used for
  permissions (the admin group included) inside a source or identity branch on
  the directory that holds them.

Branches registered before this rule existed aren't re-checked, so if you run
several directories, check that no two servers' branches overlap.

### Bind password variables

A server's or output location's `bind_password_env` must be named
`GROUPTHINK_BIND_<SOMETHING>`, in capitals, digits and underscores. Anything
else is refused when it's saved and never read when connecting.

The reason is that whatever the variable holds is sent as a password to
whichever server the row points at. An unrestricted name would let an
administrator point a server at a host they control and have the application
send it `GROUPTHINK_SECRET_KEY` or an OAuth client secret. Those are secrets
the admin group deliberately doesn't control, and the secret key would let them
forge a session as anyone.

If you're upgrading and a row names a variable without the prefix, rename the
variable in the environment and update the row on the admin page. Until then,
connections for that row fail with an error naming the problem.

## Identity: how sign-in becomes a directory DN

An OAuth2 provider tells you *who somebody is*, in whatever terms it uses —
usually a verified email, sometimes a tenant object id or another claim of
the organisation's own. The permission model is written entirely in DNs.
Two independent decisions bridge that gap, both configurable:

### Where to look: identity branches

Register one or more **identity branches** on the admin page — a base DN on
a registered server, plus the filter that decides which entries there count
as people (default `(objectClass=inetOrgPerson)`; narrow it to keep out
service accounts, contacts, or disabled entries, which are otherwise
ordinary entries under the same base DN that a directory will happily
return).

- Every *enabled* branch is searched. If a sign-in matches distinct entries
  in more than one branch, it's **refused**, not resolved by picking one —
  silently picking one is how somebody could end up with another person's
  permissions.
- If no identity branch is registered at all, sign-in falls back to the
  single directory named by `LDAP_USER_BASE_DN` / `LDAP_BASE_DN` — the
  arrangement a small installation starts with. The admin page says so
  explicitly when this is happening.
- The "who does this find?" button next to each branch runs a live count —
  the fastest way to notice a base DN that's a level off from the one you
  meant.

### How to match: resolvers

`identity_resolvers` (config file) / `GROUPTHINK_IDENTITY_RESOLVERS`
(environment, as JSON) is an **ordered list** of resolvers; the first one
that finds a match wins. Validated at startup, so a typo is a refusal to
start rather than a mystery for the first person who tries to sign in.

| Strategy | Settings | What it does |
|---|---|---|
| `dn` | `claim` | Takes one claim as a DN as it stands. The default for [REMOTE_USER sign-in](#sign-in-by-a-web-server-in-front-remote_user). The entry still has to exist in an identity branch. |
| `email` (default) | `attributes` (optional list) | Matches the verified email against `mail` / `userPrincipalName`. Only an address the provider vouches for is used; see [Which addresses are trusted](#which-addresses-are-trusted). |
| `attribute` | `claim`, `attribute` | Matches one OAuth claim against one directory attribute — a stronger join than email, since people's addresses change but an object id usually doesn't |
| `template` | `dn`, and `email_domains` if it uses the address | Builds a DN directly from claims, e.g. `"uid={email_local},ou=people,dc=example,dc=com"` with `"email_domains": ["example.com"]`. Placeholders: `{email}`, `{email_local}`, `{email_domain}`, `{provider}`, `{claims[somekey]}`. A template using any of the email placeholders must list the domains whose addresses it may use: an address on any other domain matches nothing, and the next resolver is tried. Without that, `{email_local}` would turn anyone's `alice@their-own-domain` into `uid=alice`, so it's refused at startup. There's no `{name}`, because a display name is whatever its owner typed. Every substituted value is RDN-escaped. The built DN still has to exist in a real identity branch — a template is a shortcut for the search, not a way around the check. |
| `python` | `handler` (`"module:function"`) | Calls a Python function you supply |
| `command` | `command` (argv list), `timeout` (seconds, default 5) | Runs an external program you supply |

Example, matching Entra's `oid` claim against `employeeNumber`, falling back
to email:

```json
{"identity_resolvers": [
  {"strategy": "attribute", "claim": "oid", "attribute": "employeeNumber"},
  {"strategy": "email"}
]}
```

#### Which addresses are trusted

An email address is only used, by any resolver, when the provider vouches
that the account owns it. Otherwise it's dropped before the resolvers see it,
including from the raw claims, so `{claims[email]}` and an `attribute` resolver
on `email` can't read it either.

- **Google** sends `email_verified`, and the address is used when it's true.
- **Microsoft** never sends `email_verified`, and its `email` claim isn't
  verified: it can be set to an address the account doesn't own. See
  [Microsoft accounts](#microsoft-accounts).
- `preferred_username` is never treated as an address. Microsoft documents it
  as changeable and not for deciding access, and the same goes for claims
  like `upn`. Don't match on them with an `attribute` or `template` resolver.

#### Microsoft accounts

Match Microsoft accounts on the `oid` claim, the account's object id, which
doesn't change. If your directory records it, use an `attribute` resolver as
in the example above.

If you need to match on email, add Microsoft's optional `xms_edov` claim
("email domain owner verified") to the app registration's token
configuration. Groupthink uses a Microsoft address only when that claim is
true. Without it, a Microsoft sign-in that relies on its address is refused,
and the message suggests matching on `oid` instead.

#### Writing a callout (`python` or `command`)

Both get the same input and must answer in the same shapes, so a callout can
be prototyped as a Python function and moved to an external program later
without changing what it computes.

**Input** — a dict (Python) or JSON on stdin (program):

```json
{"provider": "microsoft", "email": "person@example.com",
 "name": "A Person", "claims": {"...": "..."}}
```

**Output** — one of the following, as a Python return value or JSON on
stdout:

```json
{"dn": "uid=person,ou=people,dc=example,dc=com"}   // confirm this entry
{"attribute": "employeeNumber", "value": "40119"}  // search for this
{"email": "person@example.com"}                    // search by email
{"filter": "(&(objectClass=person)(x=y))"}         // search with this filter, as written
{"error": "explanation shown to the user"}         // refuse
null                                                 // no opinion; try the next resolver
```

A bare string is shorthand for `{"dn": "..."}`. `filter` is passed to the
directory exactly as given, so a handler using it is responsible for its own
escaping — prefer `attribute`, which is escaped for you.

A **program** exits `0` having printed one of the JSON shapes above, or
exits **`3`** to mean "no opinion" without printing anything. Any other exit
status, a timeout, or unparseable output is treated as a **failure** — the
sign-in is refused outright rather than falling through to a weaker
resolver, because a resolver meant to be authoritative failing open would be
exactly the wrong direction to fail in. The program is run without a shell
and receives nothing from the provider on its command line — only on stdin —
so nothing in a claim can become part of a command.

#### Why callouts can't be used to bypass authorization

Whatever a resolver does, two rules always hold, and they're what make it
safe to run someone else's code here:

1. A resolver never returns an identity — only something to **look up**. The
   directory always gives the final answer.
2. That answer must be a person inside a **configured identity branch**. A
   handler that returns some other DN entirely — even a real one, like an
   admin group — is refused and logged.

So the worst a buggy or malicious resolver can do is match the wrong person
inside a directory an administrator already trusts to say who people are —
never invent an identity, and never reach outside the branches you've
registered.

### Sign-in by a web server in front (REMOTE_USER)

If Groupthink runs behind a web server that already authenticates people,
such as Apache with Kerberos, SAML or client certificates, it can accept the
server's word for who someone is. Set `GROUPTHINK_REMOTE_USER=1`, and when
the server sets `REMOTE_USER` on a request, that person is signed in.

**Turning the value into a person.** It goes through the same machinery as
an OAuth sign-in, so the same two rules hold. The directory gives the
answer, and the answer must be a person in an identity branch.

1. If `remote_user_pattern` is set, the whole value must match it, or the
   sign-in is refused. Its named groups become claims, alongside
   `remote_user`, which always holds the raw value.
2. `remote_user_resolvers` then turns those claims into a directory entry,
   using the [resolver strategies](#how-to-match-resolvers) above. It's a
   separate list from `identity_resolvers`, because a server's value and an
   OAuth provider's claims look nothing alike.

By default there's no pattern and the value is taken as a DN. If your server
passes something else, transform it:

```json
{"remote_user": true,
 "remote_user_pattern": "(?P<user>[^@]+)@EXAMPLE\\.COM",
 "remote_user_resolvers": [
   {"strategy": "attribute", "claim": "user", "attribute": "uid"}
 ]}
```

That takes a Kerberos principal like `jdoe@EXAMPLE.COM`, refuses any other
realm, and looks up the entry whose `uid` is `jdoe`. For a down-level logon
name like `EXAMPLE\jdoe`, use the regular expression `EXAMPLE\\(?P<user>.+)`
(written `"EXAMPLE\\\\(?P<user>.+)"` in JSON) with an `attribute` resolver on
`sAMAccountName`. A `template` resolver works
when the DN can be built directly, and `python` or `command` handle anything
else.

**How sessions follow the server.**

- While the server sets `REMOTE_USER`, it decides who the request is. A new
  or different value starts a fresh session, replacing any other sign-in.
- If a request arrives without the value, a session the server started is
  ended rather than trusted. A request without it came some way the server
  doesn't protect.
- **Sign out** signs out of Groupthink only. The server still knows who the
  person is, so continuing signs them straight back in. The sign-in page
  explains this.

**Deploying it safely.**

- `REMOTE_USER` is read from the WSGI environment, which only the server
  writes. A client sending its own `Remote-User` header is ignored. Make sure
  your WSGI server doesn't set `REMOTE_USER` itself from anything a client
  sends.
- By default the app has to run inside the server that authenticates, for
  example Apache with `mod_wsgi`. A `REMOTE_USER` set in Apache doesn't cross
  a reverse proxy to a separate application server; for that setup, see
  [Behind a reverse proxy](#behind-a-reverse-proxy).
- Protect every path. A path the server doesn't protect gets no
  `REMOTE_USER`, and the application treats that request as signed out.
- A persistent `GROUPTHINK_SECRET_KEY` is required, and mock login is off
  by default, as with an OAuth provider.

A minimal Apache and `mod_wsgi` setup:

```apache
WSGIDaemonProcess groupthink python-home=/srv/groupthink/.venv python-path=/srv/groupthink
WSGIProcessGroup groupthink
WSGIScriptAlias / /srv/groupthink/groupthink.wsgi

<Location />
    AuthType GSSAPI
    AuthName "Groupthink"
    Require valid-user
</Location>
```

```python
# /srv/groupthink/groupthink.wsgi
import os
# mod_wsgi does not copy Apache's SetEnv into os.environ, so set the
# configuration here, or point GROUPTHINK_CONFIG at a file.
os.environ.setdefault("GROUPTHINK_CONFIG", "/etc/groupthink/config.json")
from app import app as application
```

Secrets such as `GROUPTHINK_SECRET_KEY` and bind passwords are read from the
environment only, so set them in the `.wsgi` file from somewhere only the
application can read, or in the daemon process's own environment.

#### Behind a reverse proxy

When Apache authenticates and then proxies to a separate application server,
such as gunicorn, it has to pass the signed-in user along as a request
header. Anyone who can reach the application server directly could send that
header too, so Groupthink only believes it from addresses you name:

```bash
export GROUPTHINK_REMOTE_USER=1
export GROUPTHINK_REMOTE_USER_HEADER=X-Remote-User
export GROUPTHINK_REMOTE_USER_TRUSTED_PROXIES=127.0.0.1
```

- The header is believed only when the connection's own peer address,
  `REMOTE_ADDR` as the WSGI server reports it, is a trusted proxy.
  `X-Forwarded-For` is never consulted, since the client controls it.
- If the header arrives from any other address, the request is refused with
  403 and any session is ended. That means either the application can be
  reached around the proxy, or someone is trying it.
- In this mode `REMOTE_USER` in the environment is ignored. The pattern,
  resolvers and session rules are the same as above.
- The header name may use letters, digits and hyphens only. Many servers file
  `X_Remote_User` and `X-Remote-User` under the same name, so a client could
  otherwise send the underscore spelling past a proxy that only replaces the
  hyphenated one.

The proxy is what makes this safe, so set it up to:

1. **Replace the header, never append to it**, so a value the client sent
   can't survive alongside the real one. Strip the underscore spelling too.
2. **Pass the original `Host` header through**, or the application's
   [cross-site check](#sessions-and-cross-site-requests) refuses its own
   pages' requests.
3. **Be the only way in.** Bind the application server to an address only
   the proxy can reach, such as `127.0.0.1`.

```apache
<Location />
    AuthType GSSAPI
    AuthName "Groupthink"
    Require valid-user

    RequestHeader unset X_Remote_User
    RequestHeader set X-Remote-User expr=%{REMOTE_USER}
</Location>

ProxyPreserveHost On
ProxyPass        / http://127.0.0.1:8000/
ProxyPassReverse / http://127.0.0.1:8000/
```

```bash
gunicorn --bind 127.0.0.1:8000 app:app
```

`RequestHeader ... expr=` needs Apache 2.4.10 or later.

Trusting `127.0.0.1` means trusting everything that runs on that machine:
any local process can connect to the application server and send the header.
Run it on a host where only trusted software runs, or put the proxy on its
own address and trust only that.

Once it's running, check both sides: signing in through Apache should work,
and the application server shouldn't be reachable from anywhere except the
proxy.

## Permissions and the admin group

The admin group (`GROUPTHINK_ADMIN_GROUP`) can do everything: read any
source branch, read and write anywhere in the published set tree, and
administer servers, branches, and output locations. It's deliberately kept
out of the database for the reasons above.

Everyone else's access is **additive** — there are no deny rules, and write
implies read. The strongest applicable grant wins, inherited down the
published-set tree via a materialised path, so granting write on a folder
grants it on everything under that folder too (which is the intended model
of sub-delegation: give a team write on their folder and let them build
underneath it).

Three kinds of grant, all managed via the API or the tree UI's "access"
buttons (visible to whoever already has write access to that node):

- **Read a source branch** — which groups a saved expression is even allowed
  to reference. Can be scoped to a sub-DN of the branch rather than the
  whole thing.
- **Read a folder or expression** in the published set tree.
- **Write a folder or expression** — implies read, and implies the ability
  to create things under a folder.

An expression's **owner** always has read+write on it and everything under
it, regardless of other grants.

## Publishing: how and when groups get written

Evaluating expressions and writing the results into LDAP is a distinct step
from saving them — a saved expression is only application data until a
folder covering it has an output location.

### Manual publishing

The admin page's **"Preview what publishing would change"** button runs a
full dry run: it reads every source group involved and reports what would be
created, updated, and deleted at every output location, without writing
anything. Use this before turning on a schedule, and any time you're unsure
what a change to an expression will do downstream.

### The publishing worker

`publish_worker.py` is the command a platform scheduler (cron, a systemd
timer, Windows Task Scheduler) runs. This is a deliberate design choice: the
worker does not run its own timer loop. A dumb, frequent external trigger
plus a database that knows what's actually due means no catch-up logic to
get wrong, no daylight-saving edge cases, and a scheduler failure that's
visible as *the scheduler's own* failure (cron logs it) rather than a
silent stopped worker indistinguishable from an idle one.

```bash
# see what's due without publishing anything
python -m publish_worker --list

# publish everything currently due
python -m publish_worker

# publish one location regardless of its schedule
python -m publish_worker --location 3

# publish everything, ignoring schedules entirely
python -m publish_worker --all

# report what would change, without writing
python -m publish_worker --dry-run
```

Exit status is `0` if everything that ran succeeded, `1` otherwise, so a
scheduler that reports failures reports these. Example cron line (fire it
every 5 minutes; only locations actually due get published):

```
*/5 * * * *  /srv/groupthink/.venv/bin/python -m publish_worker
```

Or a Windows Task Scheduler action:

```
Program:   C:\groupthink\.venv\Scripts\python.exe
Arguments: -m publish_worker
Start in:  C:\groupthink
```

**How often each location publishes is set on the admin page**, per
location, not in the scheduler — the scheduler only decides how often to
*ask*. A new output location is never published automatically until you
choose an interval; leave it on "by hand only" for something you'll publish
manually or via `--location`.

Repeated failures on one location back off exponentially (capped at 6
hours) rather than retrying every tick, so an unreachable target doesn't
fill the run history with the same error every 5 minutes and doesn't hammer
a directory that's already unwell. It recovers on its own once the target
comes back. A location already being written by another worker is skipped
for that tick rather than queued.

### Safety mechanisms

- **Leases**: only one worker writes a given output location at a time,
  enforced at the database level (not just in application logic), with a
  time-based lease so a crashed worker doesn't wedge the location forever.
  An administrator can break a stuck lease from the admin page as a last
  resort.
- **Only what it wrote**: Groupthink records every entry its runs write at
  a location, and only ever changes or deletes those. Anything else under the
  output base DN, such as groups made by hand or another tool's output, is
  left alone and listed in the preview. If something it didn't write sits
  exactly where it needs to write and differs from what it would write, the
  location's run stops and names it, rather than overwriting it. Rename or
  remove one of the two. A group that already matches exactly is taken over,
  which covers a run that stopped before recording what it wrote.

  A location that had published before this was recorded treats everything
  under it as its own on its first run since, because earlier runs had
  already removed anything else there.
- **Bulk-delete guard**: a run that would delete more than `MAX_DELETES`
  (25) entries at one location is refused unless `--allow-bulk-delete` is
  passed (or the equivalent API flag) — a sanity check against a
  misconfigured expression suddenly evaluating to almost nothing.
- **Scoped write credentials**: an output location's `bind_dn` should be an
  account your directory admin created with write access to exactly the
  branch it writes and nothing else, so a wrong base DN is refused by the
  directory itself rather than acted on.
- **Revoked access stops publishing**: a run evaluates with full rights, so
  it checks again on behalf of whoever last saved each expression's formula.
  This is the owner for expressions saved before that was recorded. If
  they can no longer read one of its source groups, because a grant was
  revoked or they left the directory, that location's run fails and the
  error names the expression and the person. It's recorded in the run
  history and counts towards the backoff, like any other failure. Anything that references the
  expression is stopped too. Someone who can read its sources needs to save
  it again.

## The admin page

Reachable at `/admin` by any member of the admin group. Sections:

- **Directory servers** — register/remove LDAP servers.
- **Source branches** — register base DNs expressions may read from, and
  grant which groups may read each one.
- **Identity branches** — register base DNs users are looked up in, see who
  each one currently finds, enable/disable without losing the configuration.
- **Output locations** — see the whole publication plan (which folders
  publish where), add/remove locations, set each one's publishing interval
  and pause it, view run history, break a stuck lease, and run a preview.

## Backup, migration, and upgrades

The application's database (`GROUPTHINK_DB`) holds every saved expression,
permission, server/branch/location registration, and publish run history —
back it up like you would any other production database. It does **not**
hold LDAP data, credentials, or the admin group name.

Schema changes that add columns to an existing table are applied
automatically at startup (`db.bootstrap()`); nothing manual is required for
an in-place upgrade across normal releases.

## Troubleshooting

**"GROUPTHINK_SECRET_KEY must be set when an OAuth provider is configured"**
— generate one and set it; see [Running for real](#running-for-real). This
refusal exists so sessions survive a restart and work across multiple
worker processes.

**Nobody can sign in / "no matching entry was found"** — check the identity
branches on the admin page (or the `LDAP_USER_BASE_DN` fallback if none are
registered) with the "who does this find?" button; also check
`identity_resolvers` matches how your provider actually asserts identity
(inspect the claims your provider sends if in doubt).

**"That sign-in matches more than one directory entry"** — the same person
(by whatever the resolver matched on) exists in two identity branches as
distinct DNs. Narrow one branch's base DN/filter, or remove the duplicate
entry.

**A location isn't publishing on schedule** — check it has a non-empty
interval and isn't paused on the admin page; check the platform scheduler
is actually invoking `publish_worker`; run `python -m publish_worker --list`
by hand to see what the application currently thinks is due.

**A publish run is stuck "running"** — the worker holding the lease likely
died. Wait for the lease to expire on its own, or break it from the admin
page if you're sure the worker isn't still alive (breaking a lease while its
worker is still running risks two writers on the same subtree).

**A run fails saying an expression "was saved by … who can no longer read
everything it reads"** — the person who last saved that expression has lost
read access to one of its source groups, or left the directory. Either
restore their access, or have someone who can read the sources open the
expression and save it again.

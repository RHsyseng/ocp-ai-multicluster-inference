# IdP onboarding

A web page that onboards a stand-in identity provider for an organization. A
realm `<org>-idp` on the hub's Keycloak plays the organization's own identity
provider, so a demo can show the
[organization sign-in flow](../../docs/organization-identity-providers/README.md)
without an external provider such as Microsoft Entra ID. The page creates the
realm and the hub Secret; the provider console step stays manual, with every
value it needs ready to copy.

It runs in a container on a host that reaches the hub API and its `*.apps`
Routes. It expects Keycloak on the hub, as `apps/console/create-secrets.sh` does.

## What it creates

| Object | Details |
| --- | --- |
| Realm `<org>-idp` | Enabled, with Keycloak's defaults. |
| Groups | Built-ins `ai-grid-users` and `ai-grid-admins`, plus flat custom groups such as `ai-grid-bob` or `engineering`. Select custom group membership per user; Keycloak includes those memberships in the `groups` claim. |
| Client `saas-broker` | Confidential, standard flow only. Redirect URI `<keycloak>/realms/saas/broker/<org>/endpoint`, on the broker alias `<org>` rather than the realm name, and its `/logout_response` for sign-out. |
| Client roles | `admins` and `users` on `saas-broker`. |
| Mappers | `MaaS tenant groups`: claim `groups`, the user's group names. `MaaS roles`: claim `roles`, the user's `saas-broker` roles. Both in the ID token and user info. |
| Users | Email `<username>@<domain>`, verified. First and last name set, no required actions and a password that isn't temporary, so nothing interrupts the portal sign-in. An admin gets both groups and role `admins`; a user gets `ai-grid-users` and role `users`. |
| Secret `ai-grid-idp-secrets/<org>-idp` on the hub | Key `client-secret`: the client's secret, byte for byte. The console's backend reads it when you create the organization. Label `app.kubernetes.io/managed-by=idp-onboarding`. |

A run skips what exists, so run it again after a failure or to add users.
Running it again with another role for a user moves that user's groups and
client roles. It never deletes a realm, client or user, and the page never
shows the client secret.

### Day two: add users and custom groups

In **Onboarded realms**, choose **Add users** for the organization. This loads
the realm's existing custom groups; enter each new user's username and password
and select their groups. To create another group at the same time, add its name
in **Custom groups** and select it for users. The run creates missing groups
and adds the selected memberships without removing existing custom-group
memberships. Existing users with the same username get their profile and
password updated, and their built-in role-managed groups and client role are
reconciled to the selected role.

Group names are flat, up to 63 characters, and can contain letters, digits,
spaces, `#`, `.`, `_`, `:` and `-`. The built-in names are reserved. Each run
accepts at most 50 custom groups and 100 users.

An organization that signs in through its real identity provider uses the same
broker alias and Secret name, so before it changes anything a run stops when:

- realm `saas` has identity provider `<org>` with an issuer other than
  `<keycloak>/realms/<org>-idp`;
- Secret `<org>-idp` exists without the label and realm `<org>-idp` doesn't.

When both the realm and an unlabelled Secret exist, as `onboard-idp-realm.sh`
leaves them, the run takes the Secret over only if it already holds the realm's
client secret, and otherwise stops before writing it.

After a run, the page lists the values for **Organizations**, **Create
organization** in the provider console, links the MaaS portal of each ingress
site, and names the subscription step. **Onboarded realms** shows each
`<org>-idp` realm, whether its hub Secret exists and whether the console has
created its organization.

## Build

From the repository root, on any host:

```sh
podman build -t localhost/idp-onboarding:latest tools/idp-onboarding
```

The image starts from Fedora minimal, pinned by digest, rather than UBI: a UBI
image built on a subscribed RHEL host can pick up subscription-only RHEL
packages and repository files, which can't be published. Its Python packages
come from `requirements.txt`, which pins every package with hashes, and pip
installs only wheels that match them. The final image has no pip or setuptools.

To change a dependency, edit `requirements.in`, then regenerate the lock for
the image's Python version:

```sh
cd tools/idp-onboarding
uv pip compile requirements.in --generate-hashes --python-version 3.15 \
  --python-platform x86_64-manylinux_2_28 --only-binary :all: -o requirements.txt
```

The Containerfile says how to move to a newer Fedora base.

## Run

Store the hub kubeconfig and a sign-in password of 12 or more characters as
podman secrets, then start the container:

```sh
podman secret create hub-kubeconfig <hub-kubeconfig>
printf '%s' '<password>' | podman secret create idp-onboarding-password -
podman run -d --name idp-onboarding --network host \
  --read-only --tmpfs /tmp --cap-drop=ALL --security-opt no-new-privileges \
  --secret hub-kubeconfig,target=hub-kubeconfig,uid=1001,mode=0400 \
  --secret idp-onboarding-password,type=env,target=ONBOARD_PASSWORD \
  localhost/idp-onboarding:latest
```

Without the password, or with a shorter one, the container stops with an error.

The page listens on `127.0.0.1:8383` of that host. From your workstation, open
a tunnel and browse to `http://localhost:8383`, then sign in as `admin`:

```sh
ssh -L 8383:127.0.0.1:8383 <host>
```

`--network host` lets the container resolve and reach the hub as the host does,
and also every service of that host that listens on `127.0.0.1`.

### Behind an authentication proxy

Use `--disable-onboard-auth` only when every request to the app must pass
through a trusted authentication proxy that enforces your htpasswd (or
equivalent). The app's own Basic-auth challenge is disabled; the ONBOARD
username and password are no longer required. The hub kubeconfig and Keycloak
master admin login are still mounted inside the container.

For example, if the reverse proxy is the only allowed path to the app:

```sh
podman run -d --name idp-onboarding --network host \
  --read-only --tmpfs /tmp --cap-drop=ALL --security-opt no-new-privileges \
  --secret hub-kubeconfig,target=hub-kubeconfig,uid=1001,mode=0400 \
  localhost/idp-onboarding:latest --disable-onboard-auth
```

**Do not publish the app port or let participants connect to it directly.**
The flag does not configure or validate the proxy. The firewall, proxy route
and its authentication policy must ensure that only authenticated requests
reach the app. Test that the direct app address cannot be reached from the
participant network.

For the systemd unit below, append `--disable-onboard-auth` after the image
name in `ExecStart`, and remove the `idp-onboarding-password` secret option.

To run it as a service, save this as
`/etc/systemd/system/podman-idp-onboarding.service`, then run
`systemctl daemon-reload` and `systemctl enable --now podman-idp-onboarding`:

```ini
[Unit]
Description=Podman container - IdP onboarding
After=network-online.target

[Service]
ExecStartPre=-/usr/bin/podman rm -f idp-onboarding
ExecStart=/usr/bin/podman run --name idp-onboarding --network host \
  --read-only --tmpfs /tmp --cap-drop=ALL --security-opt no-new-privileges \
  --secret hub-kubeconfig,target=hub-kubeconfig,uid=1001,mode=0400 \
  --secret idp-onboarding-password,type=env,target=ONBOARD_PASSWORD \
  localhost/idp-onboarding:latest
ExecStop=-/usr/bin/podman rm -f idp-onboarding
Restart=always
RestartSec=30s

[Install]
WantedBy=multi-user.target
```

### A kubeconfig with only what the page needs

A cluster-admin kubeconfig works, but the page needs much less.
[`rbac.yaml`](rbac.yaml) defines ServiceAccount `ai-grid-idp-secrets/idp-onboarding`
and roles that read Keycloak's admin Secret and Route, the ingress CA, the
console's Routes and ManagedClusters, and that read, create and update the
Secrets in `ai-grid-idp-secrets`. On a hub managed through Git, add it to an
Application; otherwise apply it as a cluster admin. Then make a kubeconfig
with a token for it, which expires after the duration you ask for:

```sh
server=$(oc whoami --show-server)
oc config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d > hub-ca.crt
kubectl config --kubeconfig=idp-onboarding.kubeconfig set-cluster hub \
  --server="$server" --certificate-authority=hub-ca.crt --embed-certs
kubectl config --kubeconfig=idp-onboarding.kubeconfig set-credentials idp-onboarding \
  --token="$(oc -n ai-grid-idp-secrets create token idp-onboarding --duration=24h)"
kubectl config --kubeconfig=idp-onboarding.kubeconfig set-context hub --cluster=hub --user=idp-onboarding
kubectl config --kubeconfig=idp-onboarding.kubeconfig use-context hub
rm hub-ca.crt
```

Create the podman secret `hub-kubeconfig` from `idp-onboarding.kubeconfig`, and
again with a new token when it expires. Reading `maas-db/keycloak-secrets`
still gives the page Keycloak's master realm admin.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `KUBECONFIG` | `/run/secrets/hub-kubeconfig` | The hub kubeconfig. |
| `--listen IP:PORT` | `LISTEN_ADDRESS` or `127.0.0.1:8383` | Address and port of the page. For example, `--listen 0.0.0.0:8383` listens on every interface. |
| `ONBOARD_USERNAME` | `admin` | Sign-in user. |
| `ONBOARD_PASSWORD` | None: required | Sign-in password, 12 or more characters. |
| Container flag `--disable-onboard-auth` | Off | Disable the app's Basic auth when a trusted proxy authenticates every request. When used, `ONBOARD_PASSWORD` is not required. |
| `KEYCLOAK_URL` | From Route `maas-db/keycloak` | Keycloak's public URL. A bare host means `https://`. |
| `KEYCLOAK_ADMIN_USERNAME`, `KEYCLOAK_ADMIN_PASSWORD` | From Secret `maas-db/keycloak-secrets` | Keycloak's master realm admin. Set both or neither. |
| `KEYCLOAK_CA_FILE` | The hub's default ingress CA and the system CAs | CA bundle that verifies Keycloak's certificate. |
| `KEYCLOAK_INSECURE_SKIP_TLS_VERIFY` | `false` | `true` skips verifying Keycloak's certificate. |

With a site labelled `ai-grid/external-services=true`, Keycloak runs on that
site: set `KEYCLOAK_URL`, the two admin variables and `KEYCLOAK_CA_FILE` for
it. The Secret still goes to the hub.

## Security

The kubeconfig and the Keycloak admin login can change every realm, and a
cluster-admin kubeconfig the whole hub. By default, the app requires HTTP Basic
credentials, listens only on `127.0.0.1`, and accepts onboarding runs only as
JSON. If `--disable-onboard-auth` is set, its Basic auth is entirely off: put
the app behind a trusted authenticating proxy and firewall its direct port so
only that proxy can reach it. Do not rely on the proxy alone if another route
to the app is reachable.

## Tests

The onboarding tests need only Python:

```sh
python3 -m unittest discover -s tools/idp-onboarding/tests
```

In the image, the Secret handling and start-up tests run too, and with a
disposable Keycloak so does the integration test. It onboards into that
Keycloak and checks the realm through its admin API, including the `groups`
and `roles` claims, day-two custom group assignment, a password sign-in, a
second run, a role change, and the refusal of an organization with another
identity provider:

```sh
podman run -d --name idp-onboarding-kc -p 127.0.0.1:18080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:26.8.0 start-dev
podman run --rm --network host \
  -v "$PWD/tools/idp-onboarding/tests:/opt/idp-onboarding/tests:ro,z" \
  -e ONBOARD_TEST_KEYCLOAK_URL=http://127.0.0.1:18080 \
  --entrypoint python3 localhost/idp-onboarding:latest \
  -m unittest discover -s /opt/idp-onboarding/tests -v
podman rm -f idp-onboarding-kc
```

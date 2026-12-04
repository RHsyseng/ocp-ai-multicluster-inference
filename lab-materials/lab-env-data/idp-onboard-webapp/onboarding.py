"""Onboards a stand-in organization identity provider realm on the hub Keycloak.

The steps create the <org>-idp realm, its groups, the saas-broker client that
realm saas signs in with (client roles, the groups and roles claim mappers,
redirect URIs on the broker alias <org>), the users, and the client secret in
ai-grid-idp-secrets/<org>-idp on the hub. A step skips what already exists, so
a run can be repeated after a failure. Re-running with another role for a user
moves that user's managed groups and client roles. An organization whose
identity provider in realm saas points elsewhere gets no stand-in.
"""

import re
from dataclasses import dataclass
from urllib.parse import quote

from errors import OnboardingError

CLIENT_ID = "saas-broker"
GROUPS = ("ai-grid-users", "ai-grid-admins")
CLIENT_ROLES = ("admins", "users")
MAX_USERS = 100
MAX_CUSTOM_GROUPS = 50
# Form role -> (client role, groups).
ROLES = {
    "admin": ("admins", ("ai-grid-users", "ai-grid-admins")),
    "user": ("users", ("ai-grid-users",)),
}
IDP_SECRETS_NAMESPACE = "ai-grid-idp-secrets"
CONSOLE_URL_PREFIX = "https://console-openshift-console.apps."

# The organization name is the saas broker alias, and the console's organization name.
ORG_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
# Keycloak's default user profile wants 3 or more characters.
USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{2,62}")
# Keep tenant groups flat; MaaS receives the plain group name in the token.
GROUP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9:#._ -]{0,62}")

MAPPERS = (
    {
        "name": "MaaS tenant groups",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "consentRequired": False,
        "config": {
            "claim.name": "groups",
            "full.path": "false",
            "multivalued": "true",
            "id.token.claim": "true",
            "access.token.claim": "false",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "true",
        },
    },
    {
        "name": "MaaS roles",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-client-role-mapper",
        "consentRequired": False,
        "config": {
            "claim.name": "roles",
            "jsonType.label": "String",
            "multivalued": "true",
            "usermodel.clientRoleMapping.clientId": CLIENT_ID,
            "id.token.claim": "true",
            "access.token.claim": "false",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "true",
        },
    },
)


@dataclass(frozen=True)
class User:
    username: str
    first_name: str
    last_name: str
    password: str
    role: str
    email: str
    custom_groups: tuple


@dataclass(frozen=True)
class Plan:
    org: str
    realm: str
    domain: str
    users: tuple
    custom_groups: tuple

    @property
    def secret_name(self):
        return f"{self.org}-idp"


def org_and_realm(name):
    """'acme' and 'acme-idp' both give ('acme', 'acme-idp')."""
    name = name.strip().lower()
    org = name[: -len("-idp")] if name.endswith("-idp") else name
    return org, f"{org}-idp"


def parse_request(payload):
    """Validates the form; returns (Plan, []) or (None, [error, ...])."""
    if not isinstance(payload, dict):
        return None, ["The request body must be a JSON object."]
    errors = []
    org, realm = org_and_realm(str(payload.get("organization") or ""))
    if not ORG_NAME.fullmatch(org):
        errors.append(
            "Organization: 1-63 lowercase letters, digits and hyphens, starting and "
            "ending with a letter or digit. It becomes the broker alias."
        )
    domain = str(payload.get("domain") or "").strip().lower() or (f"{org}.com" if org else "")
    if not DOMAIN.fullmatch(domain):
        errors.append(f"Email domain '{domain}': a lowercase DNS name with two or more labels, such as acme.com.")

    raw_groups = payload.get("customGroups", [])
    if not isinstance(raw_groups, list):
        errors.append("Custom groups must be a list of group names.")
        raw_groups = []
    if len(raw_groups) > MAX_CUSTOM_GROUPS:
        errors.append(f"Add no more than {MAX_CUSTOM_GROUPS} custom groups at once.")
    custom_groups, seen_groups = [], set()
    reserved = set(GROUPS)
    for index, raw_group in enumerate(raw_groups, start=1):
        group = str(raw_group or "").strip()
        if not GROUP_NAME.fullmatch(group):
            errors.append(
                f"Custom group {index}: use 1-63 letters, digits, spaces, or # . _ : -; "
                "start with a letter or digit."
            )
        elif group in reserved:
            errors.append(f"Custom group {group}: this is a built-in group.")
        elif group in seen_groups:
            errors.append(f"Custom group {group}: it is listed more than once.")
        else:
            custom_groups.append(group)
            seen_groups.add(group)

    rows = payload.get("users")
    if not isinstance(rows, list) or not rows:
        errors.append("Add at least one user.")
        rows = []
    if len(rows) > MAX_USERS:
        errors.append(f"Add no more than {MAX_USERS} users at once.")
    users, seen = [], set()
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            errors.append(f"User {index}: not an object.")
            continue
        username = str(row.get("username") or "").strip().lower()
        label = f"User {index} ({username or 'no username'})"
        if not USERNAME.fullmatch(username):
            errors.append(
                f"{label}: 3-63 lowercase letters, digits, dots, hyphens or underscores, "
                "starting with a letter or digit."
            )
        elif username in seen:
            errors.append(f"{label}: the username is repeated.")
        seen.add(username)
        role = row.get("role")
        if role not in ROLES:
            errors.append(f"{label}: the role must be admin or user.")
        password = row.get("password")
        if not isinstance(password, str) or not password:
            errors.append(f"{label}: set a password.")
        raw_user_groups = row.get("customGroups", [])
        if not isinstance(raw_user_groups, list):
            errors.append(f"{label}: custom groups must be a list.")
            raw_user_groups = []
        user_groups = tuple(dict.fromkeys(str(group).strip() for group in raw_user_groups))
        for group in user_groups:
            if group not in seen_groups:
                errors.append(f"{label}: custom group {group} is not in the custom groups list.")
        # Keycloak 26 asks for a missing first or last name at the first sign-in,
        # which interrupts the portal sign-in.
        first_name = str(row.get("firstName") or "").strip() or username
        last_name = str(row.get("lastName") or "").strip() or username
        users.append(User(username, first_name, last_name, password, role, f"{username}@{domain}", user_groups))
    if errors:
        return None, errors
    return Plan(org, realm, domain, tuple(users), tuple(custom_groups)), []


def broker_redirect_uri(keycloak_url, org):
    return f"{keycloak_url}/realms/saas/broker/{org}/endpoint"


def console_values(plan, keycloak_url):
    """What the provider console's Create organization wizard asks for, in its order."""
    issuer = f"{keycloak_url}/realms/{plan.realm}"
    endpoints = f"{issuer}/protocol/openid-connect"
    return [
        ("Name", plan.org),
        ("Domains", plan.domain),
        ("Title", plan.org[:1].upper() + plan.org[1:]),
        ("Client ID", CLIENT_ID),
        ("Client secret reference", plan.secret_name),
        ("Issuer", issuer),
        ("Default scopes", "openid email profile"),
        ("Validate signature", "On"),
        ("Authorization URL", f"{endpoints}/auth"),
        ("Token URL", f"{endpoints}/token"),
        ("User info URL", f"{endpoints}/userinfo"),
        ("JWKS URL", f"{endpoints}/certs"),
        ("Logout URL", f"{endpoints}/logout"),
    ]


def portal_url(console_url):
    """An ingress site's MaaS portal, from its console URL claim; None without one."""
    if not console_url.startswith(CONSOLE_URL_PREFIX):
        return None
    apps_domain = console_url[len(CONSOLE_URL_PREFIX):].strip("/")
    return f"https://maas.apps.{apps_domain}/maas-portal" if apps_domain else None


def onboard(plan, keycloak, hub):
    """Runs the steps, yielding progress events; a failure ends with an error event."""
    try:
        yield from _onboard(plan, keycloak, hub)
    except OnboardingError as error:
        yield {"event": "error", "text": str(error)}


def _onboard(plan, kc, hub):
    realm = f"/realms/{plan.realm}"
    redirect_uri = broker_redirect_uri(kc.url, plan.org)

    # Checks before changing anything. An organization that already signs in
    # through another identity provider (Entra ID, Okta, ...) gets no
    # stand-in: its broker alias and its client secret Secret have the names
    # this page would use.
    yield _event("step", "1. Checks before changing anything")
    issuer = f"{kc.url}/realms/{plan.realm}"
    response = kc.call("GET", f"/realms/saas/identity-provider/instances/{plan.org}",
                       expect=(200, 404), context=f"look up identity provider {plan.org} in realm saas")
    if response.status_code == 200:
        current = ((response.json().get("config") or {}).get("issuer") or "").rstrip("/")
        if current != issuer:
            raise OnboardingError(
                f"realm saas already has identity provider {plan.org} with issuer {current or '(none)'}, "
                f"not {issuer}: organization {plan.org} signs in with another identity provider, so this "
                "page won't create a stand-in for it")
        yield _event("skip", f"identity provider {plan.org} in realm saas already signs in with realm {plan.realm}")
    else:
        yield _event("ok", f"realm saas has no identity provider {plan.org} yet")

    if not hub.idp_secrets_namespace_exists():
        raise OnboardingError(
            f"namespace {IDP_SECRETS_NAMESPACE} is not on the hub: is the console Application synced?")
    secret_path = f"{IDP_SECRETS_NAMESPACE}/{plan.secret_name}"
    realm_exists = kc.call("GET", realm, expect=(200, 404),
                           context=f"look up realm {plan.realm}").status_code == 200
    managed = hub.idp_secret_managed(plan.secret_name)
    if managed is None:
        yield _event("ok", f"secret {secret_path} doesn't exist yet")
    elif managed:
        yield _event("ok", f"secret {secret_path} has this page's label")
    elif not realm_exists:
        raise OnboardingError(
            f"secret {secret_path} exists, this page didn't create it, and realm {plan.realm} doesn't exist: "
            "the Secret may be the organization's real identity provider's. Use another organization name, "
            "or delete the Secret if it is stale.")
    else:
        yield _event("skip", f"secret {secret_path} exists without this page's label: step 8 keeps it only "
                             f"if it holds the client secret of realm {plan.realm}")

    yield _event("step", f"2. Realm {plan.realm}")
    if realm_exists:
        yield _event("skip", f"realm {plan.realm} exists")
    else:
        kc.call("POST", "/realms", {"realm": plan.realm, "enabled": True},
                expect=201, context=f"create realm {plan.realm}")
        yield _event("ok", f"realm {plan.realm} created")

    yield _event("step", "3. Groups")
    groups = _top_level_groups(kc, realm)
    for name in (*GROUPS, *plan.custom_groups):
        if name in groups:
            yield _event("skip", f"group {name} exists")
            continue
        response = kc.call("POST", f"{realm}/groups", {"name": name}, expect=201, context=f"create group {name}")
        groups[name] = _created_id(response) or _top_level_groups(kc, realm)[name]
        yield _event("ok", f"group {name} created")

    yield _event("step", f"4. Client {CLIENT_ID}")
    client = {
        "clientId": CLIENT_ID,
        "name": CLIENT_ID,
        "description": f"OIDC client for the saas realm broker (org {plan.org})",
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        # The broker alias, not the realm name, is in the saas broker's endpoint.
        "redirectUris": [redirect_uri],
        "webOrigins": [kc.url],
        "attributes": {"post.logout.redirect.uris": f"{redirect_uri}/logout_response"},
    }
    found = kc.call("GET", f"{realm}/clients", params={"clientId": CLIENT_ID},
                    expect=200, context=f"look up client {CLIENT_ID}").json()
    if found:
        client_uuid = found[0]["id"]
        # No secret in the representation: an update keeps the client's secret.
        kc.call("PUT", f"{realm}/clients/{client_uuid}", client, expect=204, context=f"update client {CLIENT_ID}")
        yield _event("skip", f"client {CLIENT_ID} exists; redirect URIs refreshed")
    else:
        response = kc.call("POST", f"{realm}/clients", client, expect=201, context=f"create client {CLIENT_ID}")
        client_uuid = _created_id(response)
        yield _event("ok", f"client {CLIENT_ID} created, redirect URI {redirect_uri}")
    client_path = f"{realm}/clients/{client_uuid}"

    yield _event("step", "5. Client roles " + " and ".join(CLIENT_ROLES))
    role_representations = {}
    for role in CLIENT_ROLES:
        response = kc.call("GET", f"{client_path}/roles/{role}", expect=(200, 404), context=f"look up client role {role}")
        if response.status_code == 200:
            yield _event("skip", f"client role {role} exists")
        else:
            kc.call("POST", f"{client_path}/roles", {"name": role}, expect=201, context=f"create client role {role}")
            response = kc.call("GET", f"{client_path}/roles/{role}", expect=200, context=f"read client role {role}")
            yield _event("ok", f"client role {role} created")
        role_representations[role] = response.json()

    yield _event("step", "6. Mappers for the groups and roles claims")
    present = {mapper["name"] for mapper in kc.call(
        "GET", f"{client_path}/protocol-mappers/models", expect=200, context="list protocol mappers").json()}
    for mapper in MAPPERS:
        if mapper["name"] in present:
            yield _event("skip", f"mapper {mapper['name']} exists")
            continue
        kc.call("POST", f"{client_path}/protocol-mappers/models", mapper,
                expect=201, context=f"create mapper {mapper['name']}")
        yield _event("ok", f"mapper {mapper['name']} created")

    yield _event("step", "7. Users")
    for user in plan.users:
        user_id = yield from _ensure_user(kc, realm, user)
        client_role, wanted_groups = ROLES[user.role]
        wanted_groups = set(wanted_groups)

        member_of = {group["id"] for group in kc.call(
            "GET", f"{realm}/users/{user_id}/groups", expect=200, context=f"list the groups of {user.username}").json()}
        for name in GROUPS:
            path = f"{realm}/users/{user_id}/groups/{groups[name]}"
            if name in wanted_groups and groups[name] not in member_of:
                kc.call("PUT", path, expect=204, context=f"add {user.username} to group {name}")
                yield _event("ok", f"{user.username} added to group {name}")
            elif name not in wanted_groups and groups[name] in member_of:
                kc.call("DELETE", path, expect=204, context=f"remove {user.username} from group {name}")
                yield _event("ok", f"{user.username} removed from group {name}")
            elif name in wanted_groups:
                yield _event("skip", f"{user.username} is in group {name}")

        for name in user.custom_groups:
            if groups[name] not in member_of:
                path = f"{realm}/users/{user_id}/groups/{groups[name]}"
                kc.call("PUT", path, expect=204,
                        context=f"add {user.username} to custom group {name}")
                yield _event("ok", f"{user.username} added to custom group {name}")
            else:
                yield _event("skip", f"{user.username} is in custom group {name}")

        mappings = f"{realm}/users/{user_id}/role-mappings/clients/{client_uuid}"
        assigned = {role["name"] for role in kc.call(
            "GET", mappings, expect=200, context=f"list the client roles of {user.username}").json()}
        for role in CLIENT_ROLES:
            if role == client_role and role not in assigned:
                kc.call("POST", mappings, [role_representations[role]],
                        expect=204, context=f"give {user.username} client role {role}")
                yield _event("ok", f"{user.username} has client role {role}")
            elif role != client_role and role in assigned:
                kc.call("DELETE", mappings, [role_representations[role]],
                        expect=204, context=f"take client role {role} from {user.username}")
                yield _event("ok", f"client role {role} taken from {user.username}")
            elif role == client_role:
                yield _event("skip", f"{user.username} has client role {role}")

    yield _event("step", f"8. Client secret in {IDP_SECRETS_NAMESPACE}/{plan.secret_name} on the hub")
    secret = kc.call("GET", f"{client_path}/client-secret", expect=200, context="read the client secret").json()
    if not secret.get("value"):
        raise OnboardingError(f"client {CLIENT_ID} has no secret")
    outcome = hub.store_idp_secret(plan.secret_name, secret["value"])
    yield _event("ok", f"secret {IDP_SECRETS_NAMESPACE}/{plan.secret_name} {outcome}")

    yield {
        "event": "done",
        "summary": {
            "organization": plan.org,
            "realm": plan.realm,
            "domain": plan.domain,
            "customGroups": list(plan.custom_groups),
            "redirectUri": redirect_uri,
            "consoleValues": [{"label": label, "value": value} for label, value in console_values(plan, kc.url)],
            "users": [
                {"username": u.username, "email": u.email, "role": u.role,
                 "customGroups": list(u.custom_groups)}
                for u in plan.users
            ],
        },
    }


def _ensure_user(kc, realm, user):
    """Creates or refreshes the user and sets its password; returns its id."""
    # A verified email: the MaaS portal refuses an unverified one. No required
    # actions: one would interrupt the portal sign-in.
    profile = {
        "username": user.username,
        "email": user.email,
        "firstName": user.first_name,
        "lastName": user.last_name,
        "emailVerified": True,
        "enabled": True,
        "requiredActions": [],
    }
    found = kc.call("GET", f"{realm}/users", params={"username": user.username, "exact": "true"},
                    expect=200, context=f"look up user {user.username}").json()
    if found:
        user_id = found[0]["id"]
        kc.call("PUT", f"{realm}/users/{user_id}", profile, expect=204, context=f"update user {user.username}")
        yield _event("skip", f"user {user.username} exists; profile refreshed ({user.email}, email verified)")
    else:
        response = kc.call("POST", f"{realm}/users", profile, expect=201, context=f"create user {user.username}")
        user_id = _created_id(response)
        yield _event("ok", f"user {user.username} created ({user.email}, email verified)")
    # Not temporary: a temporary password stops the portal sign-in.
    kc.call("PUT", f"{realm}/users/{user_id}/reset-password",
            {"type": "password", "value": user.password, "temporary": False},
            expect=204, context=f"set the password of {user.username}")
    yield _event("ok", f"password set for {user.username}")
    return user_id


def onboarded_realms(kc, secret_names):
    """Each <org>-idp realm, and whether its hub Secret and console organization exist.

    secret_names is None when the hub's Secrets can't be listed."""
    realms = kc.call("GET", "/realms", params={"briefRepresentation": "true"},
                     expect=200, context="list realms").json()
    organizations = {
        organization.get("alias"): organization
        for organization in kc.call("GET", "/realms/saas/organizations",
                                    params={"briefRepresentation": "false", "max": 1000},
                                    expect=200, context="list the organizations of realm saas").json()
    }
    rows = []
    for name in sorted(realm["realm"] for realm in realms if realm["realm"].endswith("-idp")):
        org = name[: -len("-idp")]
        users = kc.call("GET", f"/realms/{quote(name, safe='')}/users/count",
                        expect=200, context=f"count the users of {name}").json()
        identity_provider = kc.call(
            "GET", f"/realms/saas/identity-provider/instances/{quote(org, safe='')}",
            expect=(200, 404), context=f"look up identity provider {org}").status_code == 200
        organization = organizations.get(org)
        rows.append({
            "realm": name,
            "organization": org,
            "users": users,
            "secret": None if secret_names is None else f"{org}-idp" in secret_names,
            "consoleOrganization": organization is not None,
            "identityProvider": identity_provider,
            "domains": [domain.get("name") for domain in (organization or {}).get("domains") or []],
        })
    return rows


def _top_level_groups(kc, realm):
    return {group["name"]: group["id"] for group in kc.call(
        "GET", f"{realm}/groups", params={"max": 1000, "briefRepresentation": "true"},
        expect=200, context="list groups").json()}


def custom_groups(kc, org):
    """Returns flat custom group names for the organization's <org>-idp realm."""
    org = str(org or "").strip().lower()
    if not ORG_NAME.fullmatch(org):
        raise OnboardingError("invalid organization name")
    realm = f"{org}-idp"
    groups = _top_level_groups(kc, f"/realms/{quote(realm, safe='')}")
    return sorted(name for name in groups if name not in GROUPS)


def _created_id(response):
    """The id at the end of a 201 response's Location header."""
    return response.headers.get("Location", "").rstrip("/").rsplit("/", 1)[-1]


def _event(kind, text):
    return {"event": kind, "text": text}

"""Tests for the onboarding steps, the hub Secret handling and the app's start.

The onboarding unit tests need only the Python standard library; the hub and
app tests run where kubernetes and flask are installed, such as the image. The
integration test onboards into a disposable Keycloak and runs when
ONBOARD_TEST_KEYCLOAK_URL is set (admin login from ONBOARD_TEST_KEYCLOAK_ADMIN
and ..._PASSWORD, default admin/admin); it needs requests.
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
import secrets
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import onboarding  # noqa: E402
from errors import HubError, KeycloakError  # noqa: E402

HAS_KUBERNETES = importlib.util.find_spec("kubernetes") is not None
HAS_FLASK = importlib.util.find_spec("flask") is not None


def request(**overrides):
    payload = {
        "organization": "acme",
        "domain": "",
        "customGroups": ["ai-grid-bob", "engineering"],
        "users": [
            {"role": "admin", "username": "mario", "firstName": "", "lastName": "", "password": "pw-mario",
             "customGroups": ["engineering"]},
            {"role": "user", "username": "jane", "firstName": "Jane", "lastName": "Doe", "password": "pw-jane",
             "customGroups": ["ai-grid-bob"]},
        ],
    }
    payload.update(overrides)
    return payload


class OrgAndRealmTest(unittest.TestCase):
    def test_both_forms_give_the_same_names(self):
        self.assertEqual(onboarding.org_and_realm("Acme"), ("acme", "acme-idp"))
        self.assertEqual(onboarding.org_and_realm(" acme-idp "), ("acme", "acme-idp"))


class ParseRequestTest(unittest.TestCase):
    def test_valid_request(self):
        plan, errors = onboarding.parse_request(request())
        self.assertEqual(errors, [])
        self.assertEqual((plan.org, plan.realm, plan.domain, plan.secret_name),
                         ("acme", "acme-idp", "acme.com", "acme-idp"))
        mario, jane = plan.users
        self.assertEqual((mario.email, mario.first_name, mario.last_name, mario.role),
                         ("mario@acme.com", "mario", "mario", "admin"))
        self.assertEqual(plan.custom_groups, ("ai-grid-bob", "engineering"))
        self.assertEqual(mario.custom_groups, ("engineering",))
        self.assertEqual((jane.email, jane.first_name, jane.last_name, jane.password),
                         ("jane@acme.com", "Jane", "Doe", "pw-jane"))
        self.assertEqual(jane.custom_groups, ("ai-grid-bob",))

    def test_explicit_domain_and_realm_name(self):
        plan, errors = onboarding.parse_request(request(organization="acme-idp", domain="Example.ORG"))
        self.assertEqual(errors, [])
        self.assertEqual((plan.org, plan.domain), ("acme", "example.org"))
        self.assertEqual(plan.users[0].email, "mario@example.org")

    def test_rejections(self):
        for organization in ("-acme", "a_b", "a" * 64):
            _, errors = onboarding.parse_request(request(organization=organization))
            self.assertTrue(any("Organization" in error for error in errors), (organization, errors))
        for domain in ("acme", "10.0.0.1", "acme..com", "acme.c"):
            _, errors = onboarding.parse_request(request(domain=domain))
            self.assertTrue(any("Email domain" in error for error in errors), (domain, errors))

    def test_user_rejections(self):
        users = [
            {"role": "admin", "username": "al", "password": "x"},
            {"role": "user", "username": "jane", "password": ""},
            {"role": "owner", "username": "bob", "password": "x"},
            {"role": "user", "username": "jane", "password": "x"},
        ]
        _, errors = onboarding.parse_request(request(users=users))
        self.assertEqual(len(errors), 4, errors)
        self.assertIn("3-63 lowercase", errors[0])
        self.assertIn("set a password", errors[1])
        self.assertIn("admin or user", errors[2])
        self.assertIn("repeated", errors[3])
        self.assertEqual(onboarding.parse_request(request(users=[]))[1], ["Add at least one user."])
        self.assertEqual(onboarding.parse_request(["not", "an", "object"])[1],
                         ["The request body must be a JSON object."])

    def test_custom_group_rejections(self):
        invalid_groups = [
            ["bad/group"],
            ["ai-grid-users"],
            ["engineering", "engineering"],
            ["x" * 64],
        ]
        for groups in invalid_groups:
            _, errors = onboarding.parse_request(request(customGroups=groups))
            self.assertTrue(errors, groups)
        _, errors = onboarding.parse_request(request(
            customGroups=["engineering"],
            users=[{"role": "user", "username": "jane", "password": "pw", "customGroups": ["missing"]}],
        ))
        self.assertTrue(any("not in the custom groups list" in error for error in errors), errors)


class ConsoleValuesTest(unittest.TestCase):
    def test_wizard_values(self):
        plan, _ = onboarding.parse_request(request())
        values = dict(onboarding.console_values(plan, "https://kc.example"))
        issuer = "https://kc.example/realms/acme-idp"
        self.assertEqual(values["Name"], "acme")
        self.assertEqual(values["Title"], "Acme")
        self.assertEqual(values["Client ID"], "saas-broker")
        self.assertEqual(values["Client secret reference"], "acme-idp")
        self.assertEqual(values["Issuer"], issuer)
        self.assertEqual(values["JWKS URL"], f"{issuer}/protocol/openid-connect/certs")
        self.assertEqual(onboarding.broker_redirect_uri("https://kc.example", "acme"),
                         "https://kc.example/realms/saas/broker/acme/endpoint")

    def test_portal_url(self):
        self.assertEqual(
            onboarding.portal_url("https://console-openshift-console.apps.site1.example.com/"),
            "https://maas.apps.site1.example.com/maas-portal")
        self.assertIsNone(onboarding.portal_url("https://elsewhere.example.com"))
        self.assertIsNone(onboarding.portal_url(""))


IDP = ("GET", "/realms/saas/identity-provider/instances/acme")
REALM = ("GET", "/realms/acme-idp")


class ScriptedKeycloak:
    """Answers the calls it has a response for and fails every other one."""

    url = "https://kc.example"

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call(self, method, path, *args, **kwargs):
        self.calls.append((method, path))
        if (method, path) in self.responses:
            status, body = self.responses[(method, path)]
            return SimpleNamespace(status_code=status, json=lambda: body)
        raise KeycloakError(f"{method} {path}: HTTP 500 boom")


class OnboardTest(unittest.TestCase):
    def setUp(self):
        self.plan, _ = onboarding.parse_request(request())

    def test_a_failure_ends_the_run_with_an_error_event(self):
        events = list(onboarding.onboard(self.plan, ScriptedKeycloak({IDP: (404, {})}), FakeHub()))
        self.assertEqual(events[0], {"event": "step", "text": "1. Checks before changing anything"})
        self.assertEqual(events[1], {"event": "ok", "text": "realm saas has no identity provider acme yet"})
        self.assertEqual(events[-1], {"event": "error", "text": "GET /realms/acme-idp: HTTP 500 boom"})

    def test_refuses_an_organization_with_another_identity_provider(self):
        kc = ScriptedKeycloak({IDP: (200, {"alias": "acme", "config": {"issuer": "https://login.example.com/tenant/v2.0"}})})
        hub = FakeHub()
        events = list(onboarding.onboard(self.plan, kc, hub))
        self.assertEqual(events[-1]["event"], "error")
        self.assertIn("signs in with another identity provider", events[-1]["text"])
        self.assertIn("https://login.example.com/tenant/v2.0", events[-1]["text"])
        self.assertEqual((kc.calls, hub.calls), ([IDP], []), "nothing may happen after the refusal")

    def test_refuses_a_secret_it_did_not_create_for_a_new_realm(self):
        kc = ScriptedKeycloak({IDP: (404, {}), REALM: (404, {})})
        events = list(onboarding.onboard(self.plan, kc, FakeHub(unmanaged={"acme-idp"})))
        self.assertEqual(events[-1]["event"], "error")
        self.assertIn("this page didn't create it, and realm acme-idp doesn't exist", events[-1]["text"])
        self.assertEqual(kc.calls, [IDP, REALM], "nothing may be created after the refusal")

    def test_continues_when_the_identity_provider_uses_the_stand_in_realm(self):
        kc = ScriptedKeycloak({IDP: (200, {"alias": "acme", "config": {"issuer": "https://kc.example/realms/acme-idp/"}}),
                               REALM: (404, {})})
        events = list(onboarding.onboard(self.plan, kc, FakeHub()))
        self.assertEqual(events[1]["event"], "skip")
        self.assertIn({"event": "step", "text": "2. Realm acme-idp"}, events)
        self.assertEqual(events[-1], {"event": "error", "text": "POST /realms: HTTP 500 boom"})


class CustomGroupsLookupTest(unittest.TestCase):
    def test_returns_sorted_flat_custom_groups_only(self):
        kc = mock.Mock()
        groups = [{"name": name, "id": str(index)}
                  for index, name in enumerate(("zebra", "ai-grid-users", "engineering", "ai-grid-admins"))]
        kc.call.return_value = SimpleNamespace(status_code=200, json=lambda: groups)
        self.assertEqual(onboarding.custom_groups(kc, "Acme"), ["engineering", "zebra"])
        self.assertEqual(kc.call.call_args.args[:2], ("GET", "/realms/acme-idp/groups"))
        self.assertEqual(kc.call.call_args.kwargs["params"]["max"], 1000)


@unittest.skipUnless(HAS_KUBERNETES, "kubernetes is not installed")
class StoreIdpSecretTest(unittest.TestCase):
    """The hub Secret handling, against a fake Kubernetes core API."""

    def hub(self, existing=None):
        from kubernetes.client.rest import ApiException

        from hub import Hub

        hub = Hub.__new__(Hub)
        core = mock.Mock()
        core.read_namespace.return_value = SimpleNamespace()
        if existing is None:
            core.create_namespaced_secret.return_value = SimpleNamespace()
        else:
            core.create_namespaced_secret.side_effect = ApiException(status=409, reason="Conflict")
            labels, value = existing
            core.read_namespaced_secret.return_value = SimpleNamespace(
                metadata=SimpleNamespace(labels=labels),
                data={"client-secret": base64.b64encode(value.encode()).decode()})
        hub._core = core
        return hub, core

    def test_creates_a_labelled_secret_with_the_exact_value(self):
        hub, core = self.hub()
        self.assertEqual(hub.store_idp_secret("acme-idp", "s3cret"), "created")
        body = core.create_namespaced_secret.call_args.args[1]
        self.assertEqual(body.metadata.labels, {"app.kubernetes.io/managed-by": "idp-onboarding"})
        self.assertEqual(base64.b64decode(body.data["client-secret"]), b"s3cret")

    def test_updates_its_own_secret(self):
        hub, core = self.hub(({"app.kubernetes.io/managed-by": "idp-onboarding"}, "old"))
        self.assertEqual(hub.store_idp_secret("acme-idp", "new"), "updated")
        patch = core.patch_namespaced_secret.call_args.args[2]
        self.assertEqual(base64.b64decode(patch["data"]["client-secret"]), b"new")

    def test_leaves_its_own_secret_alone_when_unchanged(self):
        hub, core = self.hub(({"app.kubernetes.io/managed-by": "idp-onboarding"}, "same"))
        self.assertEqual(hub.store_idp_secret("acme-idp", "same"), "unchanged")
        core.patch_namespaced_secret.assert_not_called()

    def test_takes_over_an_unlabelled_secret_holding_the_same_value(self):
        hub, core = self.hub((None, "same"))
        self.assertIn("taken over", hub.store_idp_secret("acme-idp", "same"))
        patch = core.patch_namespaced_secret.call_args.args[2]
        self.assertEqual(patch["metadata"]["labels"], {"app.kubernetes.io/managed-by": "idp-onboarding"})

    def test_refuses_an_unlabelled_secret_holding_another_value(self):
        hub, core = self.hub(({"team": "entra"}, "real-idp-secret"))
        with self.assertRaises(HubError) as raised:
            hub.store_idp_secret("acme-idp", "stand-in")
        self.assertIn("didn't create it", str(raised.exception))
        core.patch_namespaced_secret.assert_not_called()

    def test_reads_ownership_from_the_metadata_only(self):
        from kubernetes.client.rest import ApiException

        hub, core = self.hub()
        for labels, expected in (({"app.kubernetes.io/managed-by": "idp-onboarding"}, True), ({"team": "entra"}, False)):
            core.read_namespaced_secret.return_value = SimpleNamespace(
                data=json.dumps({"metadata": {"name": "acme-idp", "labels": labels}}).encode())
            self.assertIs(hub.idp_secret_managed("acme-idp"), expected)
        self.assertIn("PartialObjectMetadata", core.read_namespaced_secret.call_args.kwargs["_headers"]["Accept"])
        core.read_namespaced_secret.side_effect = ApiException(status=404, reason="Not Found")
        self.assertIsNone(hub.idp_secret_managed("acme-idp"))


@unittest.skipUnless(HAS_FLASK and HAS_KUBERNETES, "flask or kubernetes is not installed")
class StartTest(unittest.TestCase):
    def test_refuses_to_start_without_a_strong_password(self):
        import app

        environment = {key: value for key, value in os.environ.items()
                       if key not in ("ONBOARD_PASSWORD", "IDP_ONBOARD_AUTH_DISABLED")}
        with mock.patch.dict(os.environ, environment, clear=True), self.assertRaises(SystemExit) as raised:
            app.create_app()
        self.assertIn("ONBOARD_PASSWORD", str(raised.exception))

    def test_disabled_auth_does_not_require_a_password(self):
        import app

        environment = {key: value for key, value in os.environ.items()
                       if key != "ONBOARD_PASSWORD"}
        environment["IDP_ONBOARD_AUTH_DISABLED"] = "1"
        fake_hub = SimpleNamespace(server="https://hub.example")
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch("app.Hub", return_value=fake_hub), \
                mock.patch("app.KeycloakAdmin"), \
                mock.patch("app.log.warning"):
            application = app.create_app()
        response = application.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Organization IdP onboarding", response.data)
        response.close()

    def test_basic_auth_remains_enabled_by_default(self):
        import app

        environment = {key: value for key, value in os.environ.items()
                       if key != "IDP_ONBOARD_AUTH_DISABLED"}
        environment["ONBOARD_PASSWORD"] = "test-password-long-enough"
        fake_hub = SimpleNamespace(server="https://hub.example")
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch("app.Hub", return_value=fake_hub), \
                mock.patch("app.KeycloakAdmin"):
            application = app.create_app()
        client = application.test_client()
        self.assertEqual(client.get("/").status_code, 401)
        response = client.get(
            "/", headers={"Authorization": "Basic YWRtaW46dGVzdC1wYXNzd29yZC1sb25nLWVub3VnaA=="})
        self.assertEqual(response.status_code, 200)
        response.close()

    def test_custom_group_endpoint_returns_groups_for_an_existing_realm(self):
        import app

        environment = {key: value for key, value in os.environ.items()
                       if key not in ("IDP_ONBOARD_AUTH_DISABLED", "ONBOARD_PASSWORD")}
        environment.update({
            "ONBOARD_PASSWORD": "test-password-long-enough",
            "KEYCLOAK_URL": "https://kc.example",
            "KEYCLOAK_ADMIN_USERNAME": "admin",
            "KEYCLOAK_ADMIN_PASSWORD": "secret",
        })
        fake_hub = SimpleNamespace(server="https://hub.example", ingress_ca=lambda: None)
        fake_keycloak = SimpleNamespace(
            call=mock.Mock(return_value=SimpleNamespace(
                status_code=200,
                json=lambda: [{"id": "builtin", "name": "ai-grid-users"},
                              {"id": "custom", "name": "engineering"}])))
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch("app.Hub", return_value=fake_hub), \
                mock.patch("app.KeycloakAdmin", return_value=fake_keycloak):
            application = app.create_app()
            application.testing = True
            response = application.test_client().get(
                "/api/realms/acme/groups",
                headers={"Authorization": "Basic YWRtaW46dGVzdC1wYXNzd29yZC1sb25nLWVub3VnaA=="})
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            self.assertEqual(response.get_json(), {"customGroups": ["engineering"]})
            fake_keycloak.call.assert_called_once()
            self.assertEqual(fake_keycloak.call.call_args.args[:2], ("GET", "/realms/acme-idp/groups"))
            response.close()


class LauncherTest(unittest.TestCase):
    def test_disable_flag_is_explicit_and_unknown_flags_fail(self):
        from launcher import parse_args

        self.assertFalse(parse_args([]).disable_onboard_auth)
        self.assertEqual(parse_args([]).listen, "127.0.0.1:8383")
        self.assertTrue(parse_args(["--disable-onboard-auth"]).disable_onboard_auth)
        self.assertEqual(parse_args(["--listen", "0.0.0.0:8383"]).listen, "0.0.0.0:8383")
        self.assertEqual(parse_args(["--listen", "[::1]:8383"]).listen, "[::1]:8383")
        for listen in ("localhost:8383", "0.0.0.0:0", "0.0.0.0:65536", "0.0.0.0"):
            with self.subTest(listen=listen), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                parse_args(["--listen", listen])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(["--disable-all-auth"])


class FakeHub:
    """The hub as far as the onboarding steps use it; unmanaged names Secrets someone else made."""

    def __init__(self, unmanaged=()):
        self.secrets = {}
        self.unmanaged = set(unmanaged)
        self.calls = []

    def idp_secrets_namespace_exists(self):
        self.calls.append("namespace")
        return True

    def idp_secret_managed(self, name):
        self.calls.append(("managed", name))
        if name in self.unmanaged:
            return False
        return True if name in self.secrets else None

    def store_idp_secret(self, name, value, dry_run=False):
        self.calls.append(("store", name))
        outcome = "updated" if name in self.secrets else "created"
        self.secrets[name] = value
        return outcome


@unittest.skipUnless(os.environ.get("ONBOARD_TEST_KEYCLOAK_URL"), "ONBOARD_TEST_KEYCLOAK_URL is not set")
class KeycloakIntegrationTest(unittest.TestCase):
    def setUp(self):
        from keycloak_admin import KeycloakAdmin

        self.kc = KeycloakAdmin(os.environ["ONBOARD_TEST_KEYCLOAK_URL"],
                                os.environ.get("ONBOARD_TEST_KEYCLOAK_ADMIN", "admin"),
                                os.environ.get("ONBOARD_TEST_KEYCLOAK_ADMIN_PASSWORD", "admin"))
        self.hub = FakeHub()
        self.org = f"itest{secrets.token_hex(3)}"
        self.realm = f"/realms/{self.org}-idp"

    def tearDown(self):
        self.kc.call("DELETE", self.realm)
        self.kc.call("DELETE", f"/realms/saas/identity-provider/instances/{self.org}")

    def onboard(self, users, custom_groups=()):
        plan, errors = onboarding.parse_request({
            "organization": self.org, "users": users, "customGroups": list(custom_groups)})
        self.assertEqual(errors, [])
        return list(onboarding.onboard(plan, self.kc, self.hub))

    def run_onboarding(self, users, custom_groups=()):
        events = self.onboard(users, custom_groups)
        self.assertNotIn("error", [event["event"] for event in events], events)
        self.assertEqual(events[-1]["event"], "done")
        return events

    def get(self, path, **params):
        return self.kc.call("GET", f"{self.realm}{path}", params=params or None, expect=200).json()

    def user(self, username):
        return self.get("/users", username=username, exact="true")[0]

    def memberships(self, username, client_uuid):
        user_id = self.user(username)["id"]
        groups = {group["name"] for group in self.get(f"/users/{user_id}/groups")}
        roles = {role["name"] for role in self.get(f"/users/{user_id}/role-mappings/clients/{client_uuid}")}
        return groups, roles

    def id_token_claims(self, client_uuid, username):
        token = self.get(f"/clients/{client_uuid}/evaluate-scopes/generate-example-id-token",
                         userId=self.user(username)["id"], scope="openid")
        return token if isinstance(token, dict) else json.loads(base64.urlsafe_b64decode(token + "=="))

    def test_onboard_is_complete_and_repeatable(self):
        users = [
            {"role": "admin", "username": "mario", "password": "Mario-pw-1",
             "customGroups": ["engineering"]},
            {"role": "user", "username": "bob", "firstName": "Bob", "lastName": "Builder",
             "password": "Bob-pw-1", "customGroups": ["ai-grid-bob"]},
        ]
        custom_groups = ["engineering", "ai-grid-bob"]
        first = self.run_onboarding(users, custom_groups)
        self.assertIn({"event": "ok", "text": f"realm {self.org}-idp created"}, first)

        client = self.get("/clients", clientId="saas-broker")[0]
        redirect = f"{self.kc.url}/realms/saas/broker/{self.org}/endpoint"
        self.assertEqual(client["redirectUris"], [redirect])
        self.assertEqual(client["attributes"]["post.logout.redirect.uris"], f"{redirect}/logout_response")
        self.assertFalse(client["publicClient"])
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertEqual({mapper["name"] for mapper in client["protocolMappers"]},
                         {"MaaS tenant groups", "MaaS roles"})
        secret = self.get(f"/clients/{client['id']}/client-secret")["value"]
        self.assertEqual(self.hub.secrets, {f"{self.org}-idp": secret})

        bob = self.user("bob")
        self.assertEqual((bob["email"], bob["firstName"], bob["lastName"], bob["emailVerified"]),
                         (f"bob@{self.org}.com", "Bob", "Builder", True))
        self.assertEqual(bob.get("requiredActions", []), [])
        self.assertEqual(
            self.memberships("mario", client["id"]),
            ({"ai-grid-users", "ai-grid-admins", "engineering"}, {"admins"}))
        self.assertEqual(
            self.memberships("bob", client["id"]),
            ({"ai-grid-users", "ai-grid-bob"}, {"users"}))
        self.assertEqual(onboarding.custom_groups(self.kc, self.org), ["ai-grid-bob", "engineering"])

        # What the saas broker reads from the ID token: plain group names and the client roles.
        claims = self.id_token_claims(client["id"], "mario")
        self.assertEqual(
            sorted(claims["groups"]),
            ["ai-grid-admins", "ai-grid-users", "engineering"])
        self.assertEqual(claims["roles"], ["admins"])
        self.assertEqual(claims["email"], f"mario@{self.org}.com")

        # The password works and nothing is asked at sign-in.
        for username, password in (("mario", "Mario-pw-1"), ("bob", "Bob-pw-1")):
            response = self.kc._session.post(
                f"{self.kc.url}{self.realm}/protocol/openid-connect/token",
                data={"grant_type": "password", "client_id": "admin-cli", "username": username, "password": password},
                verify=self.kc.verify)
            self.assertEqual(response.status_code, 200, response.text)

        second = self.run_onboarding(users, custom_groups)
        created = [event for event in second if event["event"] == "ok" and "created" in event["text"]]
        self.assertEqual(created, [], second)
        self.assertEqual(self.get(f"/clients/{client['id']}/client-secret")["value"], secret)

        users[1]["role"] = "admin"
        self.run_onboarding(users, custom_groups)
        self.assertEqual(
            self.memberships("bob", client["id"]),
            ({"ai-grid-users", "ai-grid-admins", "ai-grid-bob"}, {"admins"}))
        users[1]["role"] = "user"
        self.run_onboarding(users, custom_groups)
        self.assertEqual(
            self.memberships("bob", client["id"]),
            ({"ai-grid-users", "ai-grid-bob"}, {"users"}))

        # Day two: add a user to a group that already exists and create/assign
        # another custom group without disturbing existing users.
        carol = [{"role": "user", "username": "carol", "password": "Carol-pw-1",
                  "customGroups": ["engineering", "model-reviewers"]}]
        day_two_groups = [*onboarding.custom_groups(self.kc, self.org), "model-reviewers"]
        self.run_onboarding(carol, day_two_groups)
        self.assertEqual(
            self.memberships("carol", client["id"]),
            ({"ai-grid-users", "engineering", "model-reviewers"}, {"users"}))
        self.assertEqual(
            self.memberships("mario", client["id"]),
            ({"ai-grid-users", "ai-grid-admins", "engineering"}, {"admins"}))

    def test_refuses_an_organization_with_another_identity_provider(self):
        if self.kc.call("GET", "/realms/saas").status_code == 404:
            self.kc.call("POST", "/realms", {"realm": "saas", "enabled": True}, expect=201)
        self.kc.call("POST", "/realms/saas/identity-provider/instances", {
            "alias": self.org, "providerId": "oidc", "enabled": True,
            "config": {"issuer": "https://login.example.com/tenant/v2.0", "clientId": "x", "clientSecret": "x",
                       "authorizationUrl": "https://login.example.com/auth", "tokenUrl": "https://login.example.com/token"},
        }, expect=201)
        events = self.onboard([{"role": "admin", "username": "mario", "password": "Mario-pw-1"}])
        self.assertEqual(events[-1]["event"], "error")
        self.assertIn("signs in with another identity provider", events[-1]["text"])
        self.assertEqual(self.kc.call("GET", self.realm).status_code, 404, "no stand-in realm may be created")
        self.assertEqual(self.hub.secrets, {})


if __name__ == "__main__":
    unittest.main()

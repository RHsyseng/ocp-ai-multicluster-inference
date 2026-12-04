"""Hub cluster access: where Keycloak is, its admin sign-in, and the IdP client Secrets."""

import base64
import json

from kubernetes import client, config
from kubernetes.client.rest import ApiException

from errors import HubError
from onboarding import IDP_SECRETS_NAMESPACE, portal_url

KEYCLOAK_NAMESPACE = "maas-db"
CONSOLE_NAMESPACE = "ai-grid-provider-console"
INGRESS_SITES = "ai-grid/enabled=true,ai-grid/role in (ingress,combined)"
CONSOLE_URL_CLAIM = "consoleurl.cluster.open-cluster-management.io"
METADATA = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
METADATA_LIST = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
# The label on the Secrets this page creates.
MANAGED_BY = ("app.kubernetes.io/managed-by", "idp-onboarding")


class Hub:
    def __init__(self, kubeconfig):
        try:
            self._api = config.new_client_from_config(config_file=kubeconfig)
        except Exception as error:
            raise HubError(f"cannot load the hub kubeconfig {kubeconfig}: {error}") from None
        self.server = self._api.configuration.host
        self._core = client.CoreV1Api(self._api)
        self._custom = client.CustomObjectsApi(self._api)

    def keycloak_url(self):
        route = _call("read route maas-db/keycloak", self._custom.get_namespaced_custom_object,
                      "route.openshift.io", "v1", KEYCLOAK_NAMESPACE, "routes", "keycloak")
        host = _route_host(route)
        if not host:
            raise HubError("route maas-db/keycloak has no admitted host")
        return f"https://{host}"

    def keycloak_admin_credentials(self):
        secret = _call("read secret maas-db/keycloak-secrets", self._core.read_namespaced_secret,
                       "keycloak-secrets", KEYCLOAK_NAMESPACE)
        data = secret.data or {}
        values = []
        for key in ("KC_BOOTSTRAP_ADMIN_USERNAME", "KC_BOOTSTRAP_ADMIN_PASSWORD"):
            if not data.get(key):
                raise HubError(f"secret maas-db/keycloak-secrets has no {key}")
            values.append(base64.b64decode(data[key]).decode().strip("\r\n"))
        return tuple(values)

    def ingress_ca(self):
        """The default ingress CA bundle, which signs the Keycloak Route; None if unreadable."""
        try:
            config_map = self._core.read_namespaced_config_map("default-ingress-cert", "openshift-config-managed")
        except Exception:
            return None
        return (config_map.data or {}).get("ca-bundle.crt")

    def idp_secrets_namespace_exists(self):
        try:
            self._core.read_namespace(IDP_SECRETS_NAMESPACE)
        except ApiException as error:
            if error.status == 404:
                return False
            raise HubError(f"read namespace {IDP_SECRETS_NAMESPACE}: HTTP {error.status} {error.reason}") from None
        except Exception as error:
            raise HubError(f"read namespace {IDP_SECRETS_NAMESPACE}: {error}") from None
        return True

    def idp_secret_managed(self, name):
        """None without Secret <name> in ai-grid-idp-secrets; otherwise whether this page labelled it.

        It reads the Secret's metadata only."""
        try:
            response = self._core.read_namespaced_secret(
                name, IDP_SECRETS_NAMESPACE, _headers={"Accept": METADATA}, _preload_content=False)
        except ApiException as error:
            if error.status == 404:
                return None
            raise HubError(f"read secret {IDP_SECRETS_NAMESPACE}/{name}: HTTP {error.status} {error.reason}") from None
        except Exception as error:
            raise HubError(f"read secret {IDP_SECRETS_NAMESPACE}/{name}: {error}") from None
        labels = json.loads(response.data).get("metadata", {}).get("labels") or {}
        return labels.get(MANAGED_BY[0]) == MANAGED_BY[1]

    def idp_secret_names(self):
        """The names of the Secrets in ai-grid-idp-secrets, read as metadata only."""
        response = _call(f"list the secrets in {IDP_SECRETS_NAMESPACE}", self._core.list_namespaced_secret,
                         IDP_SECRETS_NAMESPACE, _headers={"Accept": METADATA_LIST}, _preload_content=False)
        return {item["metadata"]["name"] for item in json.loads(response.data).get("items", [])}

    def store_idp_secret(self, name, value, dry_run=False):
        """Creates or updates Secret <name>, key client-secret, holding exactly value.

        The console's backend copies the bytes as they are, so a trailing
        newline would break the sign-in. The Secret gets the MANAGED_BY label.
        An existing Secret without it may be an organization's real identity
        provider's: it is taken over only when it already holds value, and
        otherwise the run stops. dry_run asks the API server to validate the
        writes without persisting them."""
        path = f"{IDP_SECRETS_NAMESPACE}/{name}"
        if not self.idp_secrets_namespace_exists():
            raise HubError(
                f"namespace {IDP_SECRETS_NAMESPACE} is not on the hub: is the console Application synced?")
        encoded = base64.b64encode(value.encode()).decode()
        options = {"dry_run": "All"} if dry_run else {}
        body = client.V1Secret(metadata=client.V1ObjectMeta(name=name, labels=dict([MANAGED_BY])),
                               type="Opaque", data={"client-secret": encoded})
        try:
            self._core.create_namespaced_secret(IDP_SECRETS_NAMESPACE, body, **options)
            return "created"
        except ApiException as error:
            if error.status != 409:
                raise HubError(f"create secret {path}: HTTP {error.status} {error.reason}") from None
        except Exception as error:
            raise HubError(f"create secret {path}: {error}") from None

        existing = _call(f"read secret {path}", self._core.read_namespaced_secret, name, IDP_SECRETS_NAMESPACE)
        managed = (existing.metadata.labels or {}).get(MANAGED_BY[0]) == MANAGED_BY[1]
        current = (existing.data or {}).get("client-secret")
        if not managed and current != encoded:
            raise HubError(
                f"secret {path} exists, this page didn't create it, and it holds another client secret: it may be "
                "the organization's real identity provider's. Use another organization name, or delete the "
                "Secret if it is stale.")
        if managed and current == encoded:
            return "unchanged"
        _call(f"update secret {path}", self._core.patch_namespaced_secret, name, IDP_SECRETS_NAMESPACE,
              {"metadata": {"labels": dict([MANAGED_BY])}, "data": {"client-secret": encoded}}, **options)
        return "updated" if managed else "taken over: it already held this client secret"

    def console_url(self):
        routes = _call(f"list the routes in {CONSOLE_NAMESPACE}", self._custom.list_namespaced_custom_object,
                       "route.openshift.io", "v1", CONSOLE_NAMESPACE, "routes")
        for route in routes.get("items", []):
            host = _route_host(route)
            if host:
                return f"https://{host}"
        return None

    def portal_urls(self):
        """The MaaS portal of each ingress or combined AI Grid site."""
        clusters = _call("list the ingress ManagedClusters", self._custom.list_cluster_custom_object,
                         "cluster.open-cluster-management.io", "v1", "managedclusters",
                         label_selector=INGRESS_SITES)
        portals = []
        for cluster in clusters.get("items", []):
            claims = {claim.get("name"): claim.get("value", "")
                      for claim in (cluster.get("status") or {}).get("clusterClaims") or []}
            url = portal_url(claims.get(CONSOLE_URL_CLAIM, ""))
            if url:
                portals.append({"cluster": cluster["metadata"]["name"], "url": url})
        return sorted(portals, key=lambda portal: portal["cluster"])


def _call(context, function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except ApiException as error:
        raise HubError(f"{context}: HTTP {error.status} {error.reason}") from None
    except Exception as error:
        raise HubError(f"{context}: {error}") from None


def _route_host(route):
    ingress = (route.get("status") or {}).get("ingress") or []
    return ingress[0].get("host") if ingress else None

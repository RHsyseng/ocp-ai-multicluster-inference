"""Web UI that onboards stand-in organization IdP realms on the hub Keycloak.

Run it with gunicorn: gunicorn 'app:create_app()'. See README.md.
"""

import hashlib
import hmac
import json
import logging
import os
import tempfile
import threading

import certifi
from flask import Flask, Response, jsonify, request, stream_with_context

import onboarding
from errors import OnboardingError
from hub import Hub
from keycloak_admin import KeycloakAdmin

log = logging.getLogger("idp-onboarding")


def create_app():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    # A launcher flag is the only way to disable Basic auth. It is intended
    # for a deployment behind a trusted htpasswd/auth proxy.
    onboard_auth_disabled = os.environ.get("IDP_ONBOARD_AUTH_DISABLED") == "1"
    ui_username = os.environ.get("ONBOARD_USERNAME", "admin")
    ui_password = os.environ.get("ONBOARD_PASSWORD", "")
    if not onboard_auth_disabled and len(ui_password) < 12:
        raise SystemExit("set ONBOARD_PASSWORD to 12 or more characters")
    if onboard_auth_disabled:
        log.warning("onboarding Basic auth is disabled; put this app behind a trusted auth proxy")

    app = Flask(__name__, static_folder="static", static_url_path="/static")
    try:
        hub = Hub(os.environ.get("KUBECONFIG", "/run/secrets/hub-kubeconfig"))
    except OnboardingError as error:
        raise SystemExit(str(error)) from None
    keycloak_url = _as_url(os.environ.get("KEYCLOAK_URL", ""))
    admin_override = (os.environ.get("KEYCLOAK_ADMIN_USERNAME"), os.environ.get("KEYCLOAK_ADMIN_PASSWORD"))
    if any(admin_override) and not all(admin_override):
        raise SystemExit("set both KEYCLOAK_ADMIN_USERNAME and KEYCLOAK_ADMIN_PASSWORD, or neither")
    ca_file = os.environ.get("KEYCLOAK_CA_FILE", "")
    insecure = os.environ.get("KEYCLOAK_INSECURE_SKIP_TLS_VERIFY", "").lower() in ("1", "true", "yes")

    run_lock = threading.Lock()
    ca_bundles = {}

    def tls():
        """requests' verify value, and how the Keycloak certificate is checked."""
        if insecure:
            return False, "not verified (KEYCLOAK_INSECURE_SKIP_TLS_VERIFY)"
        if ca_file:
            return ca_file, f"CA file {ca_file}"
        ingress_ca = hub.ingress_ca()
        if not ingress_ca:
            return certifi.where(), "system CAs (the hub ingress CA is unreadable)"
        # The ingress CA signs the Route unless the ingress serves a publicly
        # signed certificate, which the system CAs cover.
        digest = hashlib.sha256(ingress_ca.encode()).hexdigest()
        if digest not in ca_bundles:
            with open(certifi.where()) as system, tempfile.NamedTemporaryFile(
                    "w", prefix="keycloak-ca-", suffix=".pem", delete=False) as bundle:
                bundle.write(system.read() + "\n" + ingress_ca)
            ca_bundles[digest] = bundle.name
        return ca_bundles[digest], "hub ingress CA"

    def connect():
        url = keycloak_url or hub.keycloak_url()
        username, password = admin_override if all(admin_override) else hub.keycloak_admin_credentials()
        verify, how = tls()
        return KeycloakAdmin(url, username, password, verify=verify), how

    @app.before_request
    def require_sign_in():
        if onboard_auth_disabled or request.path == "/healthz":
            return None
        auth = request.authorization
        if (auth and auth.type == "basic"
                and hmac.compare_digest((auth.username or "").encode(), ui_username.encode())
                and hmac.compare_digest((auth.password or "").encode(), ui_password.encode())):
            return None
        return Response("Sign in required.\n", 401, {"WWW-Authenticate": 'Basic realm="IdP onboarding", charset="UTF-8"'})

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/healthz")
    def healthz():
        return "ok\n"

    @app.get("/api/config")
    def api_config():
        result = {"hub": hub.server, "keycloak": None, "tls": None, "keycloakError": None,
                  "console": None, "portals": [], "warnings": []}
        try:
            kc, result["tls"] = connect()
            result["keycloak"] = kc.url
            kc.sign_in()
        except OnboardingError as error:
            result["keycloakError"] = str(error)
        for key, read in (("console", hub.console_url), ("portals", hub.portal_urls)):
            try:
                result[key] = read()
            except OnboardingError as error:
                result["warnings"].append(str(error))
        try:
            if not hub.idp_secrets_namespace_exists():
                result["warnings"].append(
                    f"Namespace {onboarding.IDP_SECRETS_NAMESPACE} is not on the hub yet: onboarding can't store "
                    "the client secret until the console Application is synced.")
        except OnboardingError as error:
            result["warnings"].append(str(error))
        return jsonify(result)

    @app.get("/api/realms")
    def api_realms():
        try:
            kc, _ = connect()
            try:
                secret_names = hub.idp_secret_names()
            except OnboardingError:
                secret_names = None
            return jsonify({"realms": onboarding.onboarded_realms(kc, secret_names)})
        except OnboardingError as error:
            return jsonify({"error": str(error)}), 502

    @app.get("/api/realms/<org>/groups")
    def api_realm_groups(org):
        try:
            kc, _ = connect()
            return jsonify({"customGroups": onboarding.custom_groups(kc, org)})
        except OnboardingError as error:
            return jsonify({"error": str(error)}), 502

    @app.post("/api/onboard")
    def api_onboard():
        # JSON only: a cross-site form can't send it, so the browser's cached
        # Basic credentials can't be used to start a run from another page.
        if not request.is_json:
            return jsonify({"errors": ["Send the form as application/json."]}), 415
        plan, errors = onboarding.parse_request(request.get_json(silent=True))
        if errors:
            return jsonify({"errors": errors}), 400

        def events():
            if not run_lock.acquire(blocking=False):
                yield _line({"event": "error", "text": "Another onboarding run is in progress; try again when it ends."})
                return
            try:
                log.info("onboarding %s with %d users", plan.realm, len(plan.users))
                kc, _ = connect()
                for event in onboarding.onboard(plan, kc, hub):
                    if event["event"] == "error":
                        log.warning("onboarding %s failed: %s", plan.realm, event["text"])
                    elif event["event"] == "done":
                        log.info("onboarded %s", plan.realm)
                    yield _line(event)
            except OnboardingError as error:
                log.warning("onboarding %s failed: %s", plan.realm, error)
                yield _line({"event": "error", "text": str(error)})
            except Exception as error:
                log.exception("onboarding %s failed", plan.realm)
                yield _line({"event": "error", "text": f"unexpected error: {error}"})
            finally:
                run_lock.release()

        return Response(stream_with_context(events()), mimetype="application/x-ndjson")

    return app


def _as_url(value):
    """A bare host means https://host."""
    value = value.strip().rstrip("/")
    if value and not value.startswith(("http://", "https://")):
        value = f"https://{value}"
    return value


def _line(event):
    return json.dumps(event) + "\n"

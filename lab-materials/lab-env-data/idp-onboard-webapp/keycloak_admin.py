"""Minimal Keycloak Admin REST client, signed in to realm master through admin-cli."""

import requests

from errors import KeycloakError


class KeycloakAdmin:
    def __init__(self, url, username, password, verify=True, timeout=30):
        self.url = url.rstrip("/")
        self.verify = verify
        self.timeout = timeout
        self._credentials = {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        }
        self._session = requests.Session()
        self._token = None

    def sign_in(self):
        try:
            response = self._session.post(
                f"{self.url}/realms/master/protocol/openid-connect/token",
                data=self._credentials, verify=self.verify, timeout=self.timeout)
        except requests.RequestException as error:
            raise KeycloakError(f"cannot reach Keycloak at {self.url}: {error}") from None
        if response.status_code != 200:
            raise KeycloakError(
                f"Keycloak admin sign-in to realm master failed: HTTP {response.status_code} {response.text[:300]}")
        self._token = response.json()["access_token"]

    def call(self, method, path, body=None, params=None, expect=None, context=None):
        """Calls /admin<path>, signing in again once if the token expired.

        expect is a status or a tuple of them; any other status raises a
        KeycloakError that names context."""
        context = context or f"{method} {path}"
        for attempt in (1, 2):
            if self._token is None:
                self.sign_in()
            try:
                response = self._session.request(
                    method, f"{self.url}/admin{path}", json=body, params=params,
                    headers={"Authorization": f"Bearer {self._token}"},
                    verify=self.verify, timeout=self.timeout)
            except requests.RequestException as error:
                raise KeycloakError(f"{context}: {error}") from None
            if response.status_code == 401 and attempt == 1:
                self._token = None
                continue
            break
        expected = expect if isinstance(expect, tuple) else (expect,)
        if expect is not None and response.status_code not in expected:
            raise KeycloakError(f"{context}: HTTP {response.status_code} {response.text[:500]}")
        return response

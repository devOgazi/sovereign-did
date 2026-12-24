from typing import Any, Dict, Optional
from urllib.parse import quote

import requests


class StellarDIDError(Exception):
    """Exception raised for errors returned by or occurring in StellarDIDClient."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        response_body: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class StellarDIDClient:
    """HTTP client for interacting with the Sovereign DID REST API."""

    def __init__(
        self,
        api_url: str = "http://localhost:3001/api/v1",
        token: Optional[str] = None,
        timeout: float = 30,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.session = requests.Session()

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self.session.close()

    def __enter__(self) -> "StellarDIDClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _auth_headers(self, token: Optional[str] = None) -> Dict[str, str]:
        resolved_token = token if token is not None else self.token
        if not resolved_token:
            raise ValueError("An authentication token is required for this operation.")
        return {"Authorization": f"Bearer {resolved_token}"}

    def _handle_response(self, response: requests.Response) -> Any:
        if response.status_code >= 400:
            raise StellarDIDError(
                f"Error {response.status_code}: {response.text}",
                status_code=response.status_code,
                response_body=response.text,
            )
        if response.status_code == 204 or not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise StellarDIDError(
                f"Invalid JSON response: {exc}",
                status_code=response.status_code,
                response_body=response.text,
            ) from exc

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.api_url}/{path.lstrip('/')}"
        kwargs.setdefault("timeout", self.timeout)
        try:
            response = self.session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            raise StellarDIDError(f"Request failed: {exc}") from exc
        return self._handle_response(response)

    def get_did(self, did: str) -> Any:
        encoded_did = quote(did, safe="")
        return self._request("GET", f"/did/{encoded_did}")

    def create_did(self, did_data: dict, token: Optional[str] = None) -> Any:
        headers = self._auth_headers(token)
        return self._request("POST", "/did", json=did_data, headers=headers)

    def update_did(
        self, did: str, update_data: dict, token: Optional[str] = None
    ) -> Any:
        encoded_did = quote(did, safe="")
        headers = self._auth_headers(token)
        return self._request(
            "PUT", f"/did/{encoded_did}", json=update_data, headers=headers
        )

    def deactivate_did(self, did: str, token: Optional[str] = None) -> Any:
        encoded_did = quote(did, safe="")
        headers = self._auth_headers(token)
        return self._request("DELETE", f"/did/{encoded_did}", headers=headers)

    def issue_credential(
        self, credential_data: dict, token: Optional[str] = None
    ) -> Any:
        headers = self._auth_headers(token)
        return self._request("POST", "/credentials", json=credential_data, headers=headers)

    def verify_credential(self, credential_data: dict) -> Any:
        return self._request("POST", "/credentials/verify", json=credential_data)

    def revoke_credential(
        self, credential_id: str, token: Optional[str] = None
    ) -> Any:
        encoded_id = quote(credential_id, safe="")
        headers = self._auth_headers(token)
        return self._request("DELETE", f"/credentials/{encoded_id}", headers=headers)

    def health_check(self) -> Any:
        return self._request("GET", "/health")

    def request_auth_challenge(self, did: str) -> Any:
        return self._request("POST", "/auth/challenge", json={"did": did})

    def verify_auth_challenge(
        self, did: str, challenge: str, signature: str
    ) -> Any:
        return self._request(
            "POST",
            "/auth/verify",
            json={"did": did, "challenge": challenge, "signature": signature},
        )

    def logout(self, token: Optional[str] = None) -> Any:
        headers = self._auth_headers(token)
        return self._request("POST", "/auth/logout", headers=headers)

    def generate_qr(self, payload: dict) -> Any:
        return self._request("POST", "/qr/generate", json=payload)

    def validate_qr(self, token: str) -> Any:
        return self._request("POST", "/qr/validate", json={"token": token})

    def get_credential_count(self, **filters: Any) -> Any:
        return self._request("GET", "/credentials/count", params=filters)

    def search_credentials(self, query: str, limit: int = 20) -> Any:
        return self._request(
            "GET", "/credentials/search", params={"q": query, "limit": limit}
        )

    def create_presentation(self, presentation_data: dict) -> Any:
        return self._request("POST", "/credentials/present", json=presentation_data)

    def verify_presentation(
        self,
        presentation: dict,
        expected_challenge: Optional[str] = None,
        expected_domain: Optional[str] = None,
    ) -> Any:
        body: Dict[str, Any] = {"presentation": presentation}
        if expected_challenge is not None:
            body["expectedChallenge"] = expected_challenge
        if expected_domain is not None:
            body["expectedDomain"] = expected_domain
        return self._request("POST", "/credentials/verify-presentation", json=body)

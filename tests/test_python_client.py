import os
import sys
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client import StellarDIDClient, StellarDIDError


def make_response(status_code=200, json_data=None, text="", content=b'{"ok": true}'):
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.text = text
    resp.content = content
    if json_data is not None:
        resp.json.return_value = json_data
        if content == b'{"ok": true}' and status_code == 204:
            resp.content = b""
    else:
        resp.json.return_value = {"ok": True}
    return resp


def test_api_url_trailing_slash_normalization():
    client = StellarDIDClient(api_url="http://localhost:3001/api/v1///")
    assert client.api_url == "http://localhost:3001/api/v1"


def test_get_did_url_encodes_colons():
    client = StellarDIDClient(api_url="http://localhost:3001/api/v1", timeout=15)
    did = "did:stellar:GABC1234567890"
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"did": did})
    ) as mock_req:
        result = client.get_did(did)

    assert result == {"did": did}
    mock_req.assert_called_once_with(
        "GET",
        "http://localhost:3001/api/v1/did/did%3Astellar%3AGABC1234567890",
        timeout=15,
    )


def test_auth_token_default_and_override():
    client = StellarDIDClient(token="default-tok")
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"created": True})
    ) as mock_req:
        client.create_did({"publicKey": "GABC"})
        assert mock_req.call_args.kwargs["headers"] == {
            "Authorization": "Bearer default-tok"
        }

        client.create_did({"publicKey": "GABC"}, token="override-tok")
        assert mock_req.call_args.kwargs["headers"] == {
            "Authorization": "Bearer override-tok"
        }


def test_missing_token_raises_value_error():
    client = StellarDIDClient()
    with pytest.raises(ValueError, match="authentication token"):
        client.create_did({"publicKey": "GABC"})


def test_update_and_deactivate_did():
    client = StellarDIDClient(token="tok")
    did = "did:stellar:GXYZ"
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"updated": True})
    ) as mock_req:
        res = client.update_did(did, {"service": "https://example.com"})
        assert res == {"updated": True}
        mock_req.assert_called_with(
            "PUT",
            "http://localhost:3001/api/v1/did/did%3Astellar%3AGXYZ",
            json={"service": "https://example.com"},
            headers={"Authorization": "Bearer tok"},
            timeout=30,
        )

        client.deactivate_did(did)
        mock_req.assert_called_with(
            "DELETE",
            "http://localhost:3001/api/v1/did/did%3Astellar%3AGXYZ",
            headers={"Authorization": "Bearer tok"},
            timeout=30,
        )


def test_credentials_and_health_check():
    client = StellarDIDClient(token="tok")
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"status": "ok"})
    ) as mock_req:
        client.issue_credential({"type": "KYC"})
        assert mock_req.call_args.args == ("POST", "http://localhost:3001/api/v1/credentials")

        client.verify_credential({"id": "cred-1"})
        assert mock_req.call_args.args == (
            "POST",
            "http://localhost:3001/api/v1/credentials/verify",
        )

        client.revoke_credential("cred:1/2")
        assert mock_req.call_args.args == (
            "DELETE",
            "http://localhost:3001/api/v1/credentials/cred%3A1%2F2",
        )

        client.health_check()
        assert mock_req.call_args.args == ("GET", "http://localhost:3001/api/v1/health")


def test_http_error_raises_stellar_did_error_with_metadata():
    client = StellarDIDClient()
    err_resp = make_response(status_code=404, text="Not Found", content=b"Not Found")
    with patch.object(client.session, "request", return_value=err_resp):
        with pytest.raises(StellarDIDError) as exc_info:
            client.get_did("did:stellar:missing")

    assert exc_info.value.status_code == 404
    assert exc_info.value.response_body == "Not Found"
    assert "404" in str(exc_info.value)


def test_request_exception_wrapped_in_stellar_did_error():
    client = StellarDIDClient(timeout=5)
    with patch.object(
        client.session,
        "request",
        side_effect=requests.Timeout("timed out"),
    ):
        with pytest.raises(StellarDIDError, match="Request failed"):
            client.health_check()


def test_empty_204_and_invalid_json_responses():
    client = StellarDIDClient()
    no_content_resp = make_response(status_code=204, content=b"")
    with patch.object(client.session, "request", return_value=no_content_resp):
        assert client.health_check() == {}

    bad_json_resp = make_response(status_code=200, text="<html>", content=b"<html>")
    bad_json_resp.json.side_effect = ValueError("Expecting value")
    with patch.object(client.session, "request", return_value=bad_json_resp):
        with pytest.raises(StellarDIDError, match="Invalid JSON"):
            client.health_check()


def test_context_manager_closes_session():
    with StellarDIDClient() as client:
        with patch.object(client.session, "close") as mock_close:
            pass
    # Verify __exit__ closes session on exit
    client2 = StellarDIDClient()
    with patch.object(client2.session, "close") as mock_close:
        with client2:
            pass
        mock_close.assert_called_once()


def test_auth_challenge_verify_and_logout():
    client = StellarDIDClient(api_url="http://localhost:3001/api/v1", token="sess-tok")
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"ok": True})
    ) as mock_req:
        client.request_auth_challenge("did:stellar:G123")
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/auth/challenge",
            json={"did": "did:stellar:G123"},
            timeout=30,
        )

        client.verify_auth_challenge("did:stellar:G123", "chal", "sig")
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/auth/verify",
            json={"did": "did:stellar:G123", "challenge": "chal", "signature": "sig"},
            timeout=30,
        )

        client.logout()
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/auth/logout",
            headers={"Authorization": "Bearer sess-tok"},
            timeout=30,
        )


def test_qr_credential_query_and_presentation_methods():
    client = StellarDIDClient(api_url="http://localhost:3001/api/v1")
    with patch.object(
        client.session, "request", return_value=make_response(json_data={"ok": True})
    ) as mock_req:
        client.generate_qr({"type": "did", "did": "did:stellar:G123"})
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/qr/generate",
            json={"type": "did", "did": "did:stellar:G123"},
            timeout=30,
        )

        client.validate_qr("qr-tok")
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/qr/validate",
            json={"token": "qr-tok"},
            timeout=30,
        )

        client.get_credential_count(issuer="did:stellar:GISSUER")
        mock_req.assert_called_with(
            "GET",
            "http://localhost:3001/api/v1/credentials/count",
            params={"issuer": "did:stellar:GISSUER"},
            timeout=30,
        )

        client.search_credentials("kyc", limit=10)
        mock_req.assert_called_with(
            "GET",
            "http://localhost:3001/api/v1/credentials/search",
            params={"q": "kyc", "limit": 10},
            timeout=30,
        )

        client.create_presentation({"holderDid": "did:stellar:G123"})
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/credentials/present",
            json={"holderDid": "did:stellar:G123"},
            timeout=30,
        )

        client.verify_presentation({"type": ["VerifiablePresentation"]}, expected_challenge="c1")
        mock_req.assert_called_with(
            "POST",
            "http://localhost:3001/api/v1/credentials/verify-presentation",
            json={"presentation": {"type": ["VerifiablePresentation"]}, "expectedChallenge": "c1"},
            timeout=30,
        )

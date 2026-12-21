"""OpenSearch auth selection: basic stays as it was, aws_sigv4 signs requests."""

import asyncio

import httpx
import pytest

from core.integrations.opensearch.client import (
    OpenSearchService,
    SigV4Auth,
    resolve_aws_region,
)
from core.integrations.opensearch.descriptor import OPENSEARCH, OPENSEARCH_REQUIRED


class _Creds:
    """Static fake credentials in botocore's frozen-credentials shape."""

    access_key = "AKIDEXAMPLEFAKE"
    secret_key = "fake-secret-key-for-tests"
    token = "fake-session-token"

    def get_frozen_credentials(self):
        return self


URL = "https://search-demo.ap-southeast-2.es.amazonaws.com"


def _signed_headers(auth: SigV4Auth, method: str = "GET", path: str = "/", **kw):
    request = httpx.Request(method, URL + path, **kw)
    next(auth.auth_flow(request))
    return request.headers


def test_basic_is_the_default_and_unchanged():
    svc = OpenSearchService("https://os.example.com:9200", username="u", password="p")
    assert svc.auth_type == "basic"
    assert isinstance(svc._auth(), httpx.BasicAuth)


def test_basic_without_login_is_anonymous():
    assert OpenSearchService("https://os.example.com:9200")._auth() is None


def test_unknown_auth_type_is_rejected():
    with pytest.raises(ValueError):
        OpenSearchService("https://os.example.com:9200", auth_type="kerberos")


def test_sigv4_ignores_username_and_password():
    svc = OpenSearchService(URL, auth_type="aws_sigv4", username="u", password="p")
    auth = svc._auth()
    assert isinstance(auth, SigV4Auth)
    assert auth.region == "ap-southeast-2"


def test_sigv4_requires_a_region(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    svc = OpenSearchService("https://os.example.com:9200", auth_type="aws_sigv4")
    with pytest.raises(ValueError):
        svc._auth()


def test_region_precedence(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    assert resolve_aws_region(URL, "us-east-2") == "us-east-2"
    assert resolve_aws_region(URL) == "ap-southeast-2"
    assert resolve_aws_region("https://os.example.com") == "eu-west-1"


def test_sigv4_signs_the_request():
    headers = _signed_headers(SigV4Auth("ap-southeast-2", credentials=_Creds()))
    assert headers["authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLEFAKE/"
    )
    assert "/ap-southeast-2/es/aws4_request" in headers["authorization"]
    assert "Signature=" in headers["authorization"]
    assert "x-amz-date" in headers
    assert headers["x-amz-security-token"] == "fake-session-token"


def test_sigv4_signs_a_post_body():
    body = {"query": {"match_all": {}}}
    headers = _signed_headers(
        SigV4Auth("ap-southeast-2", credentials=_Creds()),
        "POST",
        "/logs-*/_search",
        json=body,
    )
    assert "AWS4-HMAC-SHA256" in headers["authorization"]


def test_sigv4_resigns_on_retry():
    auth = SigV4Auth("ap-southeast-2", credentials=_Creds())
    request = httpx.Request("GET", URL + "/")
    next(auth.auth_flow(request))
    next(auth.auth_flow(request))
    assert len(request.headers.get_list("authorization")) == 1


def test_sigv4_without_credentials_fails_clearly(monkeypatch):
    import botocore.session

    class _NoCreds:
        def get_credentials(self):
            return None

    monkeypatch.setattr(botocore.session, "get_session", lambda: _NoCreds())
    with pytest.raises(ValueError, match="credentials"):
        _signed_headers(SigV4Auth("ap-southeast-2"))


def test_connection_test_sends_a_signed_request(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization", "")
        seen["date"] = request.headers.get("x-amz-date", "")
        return httpx.Response(
            200, json={"version": {"number": "2.17.0"}, "cluster_name": "demo"}
        )

    svc = OpenSearchService(URL, auth_type="aws_sigv4")
    monkeypatch.setattr(
        svc,
        "_auth",
        lambda: SigV4Auth("ap-southeast-2", credentials=_Creds()),
    )
    svc._client = httpx.AsyncClient(
        base_url=URL,
        auth=svc._auth(),
        transport=httpx.MockTransport(handler),
    )

    ok, msg = asyncio.run(svc.test_connection())
    assert ok is True
    assert "2.17.0" in msg
    assert "AWS4-HMAC-SHA256" in seen["auth"]
    assert seen["date"]


def test_descriptor_accepts_sigv4_without_a_password():
    names = {f.name for f in OPENSEARCH.fields}
    assert {"auth_type", "aws_region"} <= names
    assert OPENSEARCH_REQUIRED == ("opensearch_url",)
    password = next(f for f in OPENSEARCH.fields if f.name == "password")
    assert password.secret
    auth_type = next(f for f in OPENSEARCH.fields if f.name == "auth_type")
    assert auth_type.default == "basic"

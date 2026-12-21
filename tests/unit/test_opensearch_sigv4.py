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


# --- credential pointers for the MCP child ---------------------------------


@pytest.mark.parametrize("server", ["amazon-security-lake", "opensearch"])
def test_aws_pointers_reach_only_the_aws_servers(monkeypatch, server):
    from core.integrations.mcp.child_env import aws_pointer_env

    monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/x")
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLEFAKE")
    env = aws_pointer_env(server)
    assert env["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] == "/v2/credentials/x"
    assert env["AWS_REGION"] == "ap-southeast-2"
    assert "AWS_ACCESS_KEY_ID" not in env


def test_aws_pointers_withheld_from_other_servers(monkeypatch):
    from core.integrations.mcp.child_env import aws_pointer_env

    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    assert aws_pointer_env("wazuh") == {}


# --- credential check wiring ------------------------------------------------


def test_elastic_check_builds_without_opensearch_auth_args(monkeypatch):
    """ElasticService takes no auth_type/aws_region; the check must not pass them."""
    from core.integrations import credential_check
    from core.integrations.elastic import client as elastic_client

    seen = {}

    class _Fake:
        _session = None

        def __init__(self, **kwargs):
            seen.update(kwargs)

        async def test_connection(self):
            return True, "ok"

        async def close(self):
            pass

    monkeypatch.setattr(elastic_client, "ElasticService", _Fake)
    monkeypatch.setattr(
        credential_check,
        "resolve",
        lambda *a, **k: {"elasticsearch_url": "https://es.example.com"},
    )
    asyncio.run(credential_check._elastic())
    assert "auth_type" not in seen and "aws_region" not in seen


def test_opensearch_check_forwards_sigv4_settings(monkeypatch):
    from core.integrations import credential_check
    from core.integrations.opensearch import client as os_client

    seen = {}

    class _Fake:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        async def test_connection(self):
            return True, "ok"

        async def close(self):
            pass

    monkeypatch.setattr(os_client, "OpenSearchService", _Fake)
    monkeypatch.setattr(
        credential_check,
        "resolve",
        lambda *a, **k: {
            "opensearch_url": URL,
            "auth_type": "aws_sigv4",
            "aws_region": "ap-southeast-2",
        },
    )
    asyncio.run(credential_check._opensearch())
    assert seen["auth_type"] == "aws_sigv4"
    assert seen["aws_region"] == "ap-southeast-2"


# --- credential reload and async signing --------------------------------------


def test_sigv4_reloads_credentials_when_the_aws_file_changes(monkeypatch, tmp_path):
    import os

    import botocore.session

    creds_file = tmp_path / "credentials"
    creds_file.write_text("[default]\naws_access_key_id=AKIDFIRST\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds_file))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))

    class _Session:
        def get_credentials(self):
            key = creds_file.read_text().split("aws_access_key_id=")[1].strip()
            return type(
                "C", (), {"access_key": key, "secret_key": "s", "token": None}
            )()

    loads = []
    monkeypatch.setattr(
        botocore.session,
        "get_session",
        lambda: loads.append(1) or _Session(),
    )
    auth = SigV4Auth("ap-southeast-2")
    assert auth._frozen_credentials().access_key == "AKIDFIRST"
    assert auth._frozen_credentials().access_key == "AKIDFIRST"
    assert len(loads) == 1  # cached while the file is unchanged

    creds_file.write_text("[default]\naws_access_key_id=AKIDSECOND\n")
    st = creds_file.stat()
    os.utime(creds_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    assert auth._frozen_credentials().access_key == "AKIDSECOND"
    assert len(loads) == 2


def test_async_auth_flow_resolves_credentials_off_the_loop(monkeypatch):
    import threading

    seen = {}
    auth = SigV4Auth("ap-southeast-2", credentials=_Creds())
    real = auth._frozen_credentials

    def _spy():
        seen["thread"] = threading.get_ident()
        return real()

    monkeypatch.setattr(auth, "_frozen_credentials", _spy)

    async def run():
        loop_thread = threading.get_ident()
        request = httpx.Request("POST", URL + "/_search", json={"query": {}})
        flow = auth.async_auth_flow(request)
        await flow.__anext__()
        return loop_thread, request

    loop_thread, request = asyncio.run(run())
    assert seen["thread"] != loop_thread
    assert "AWS4-HMAC-SHA256" in request.headers["authorization"]


def test_sigv4_check_explains_static_env_keys(monkeypatch):
    from core.integrations import credential_check

    monkeypatch.setattr(credential_check, "_env_keys", lambda: True)
    monkeypatch.setattr(
        credential_check,
        "resolve",
        lambda *a, **k: {"opensearch_url": URL, "auth_type": "aws_sigv4"},
    )
    ok, msg = asyncio.run(credential_check._opensearch())
    assert ok is False
    assert "static keys" in msg and "OpenSearch tool" in msg


def test_sigv4_retries_discovery_after_finding_no_credentials(monkeypatch):
    """A first lookup that finds nothing (a credential-endpoint blip) is not cached for good."""
    import botocore.session

    later = _Creds()
    later.access_key = "AKIDLATER"
    found = iter([None, later])

    class _Session:
        def get_credentials(self):
            return next(found)

    monkeypatch.setattr(botocore.session, "get_session", lambda: _Session())
    auth = SigV4Auth(region="ap-southeast-2")
    with pytest.raises(ValueError, match="No AWS credentials"):
        auth._frozen_credentials()
    assert auth._frozen_credentials().access_key == "AKIDLATER"

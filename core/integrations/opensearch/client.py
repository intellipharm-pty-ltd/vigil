"""OpenSearch API service for SIEM integration.

OpenSearch is a fork of Elasticsearch 7.10, so the search surface used here
(``_search``, ``_cat/indices``, the query DSL) is the one the Elastic client
uses. The differences are in auth and in the SIEM layer: open-source
OpenSearch has no API-key auth (its security plugin authenticates users with
basic auth), and there is no Kibana detection engine — detections come from
the Security Analytics plugin, whose findings are ordinary documents in
``.opensearch-sap-*-findings-*`` indices and are read with plain searches.
"""

import asyncio
import logging
import os
import re
import threading
from typing import Any, AsyncGenerator, Dict, Generator, List, Optional, Tuple

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.search_params import multi_match_query, validate_index
from core.integrations._base.tls import tls_verify

logger = logging.getLogger(__name__)

# Where log and IOC searches look unless told otherwise: every index but the
# hidden system ones. index_pattern is the findings pattern, whose documents
# are identifiers only and carry no ``@timestamp``.
LOG_INDICES = "*,-.*"

AUTH_BASIC = "basic"
AUTH_AWS_SIGV4 = "aws_sigv4"
AUTH_TYPES = (AUTH_BASIC, AUTH_AWS_SIGV4)

# The SigV4 service name for Amazon OpenSearch Service domains.
SIGV4_SERVICE = "es"

# Amazon OpenSearch Service endpoints look like
# ``search-name-abc.<region>.es.amazonaws.com`` (or ``.aoss.`` for Serverless).
_AWS_HOST_REGION = re.compile(
    r"\.([a-z]{2}(?:-[a-z]+)+-\d)\.(?:es|aos)\.amazonaws\.com", re.I
)


def normalize_auth_type(value: Optional[str]) -> str:
    """The auth mode for a configured value; unset means basic (the default)."""
    mode = (value or AUTH_BASIC).strip().lower()
    if mode not in AUTH_TYPES:
        raise ValueError(
            f"Unsupported OpenSearch auth_type {value!r}; expected one of "
            f"{', '.join(AUTH_TYPES)}"
        )
    return mode


def resolve_aws_region(url: str, region: Optional[str] = None) -> Optional[str]:
    """The SigV4 region: the configured one, else the endpoint host's, else env."""
    if region and region.strip():
        return region.strip()
    match = _AWS_HOST_REGION.search(url or "")
    if match:
        return match.group(1).lower()
    return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or None


def aws_files_fingerprint() -> Tuple[Any, ...]:
    """A fingerprint of the shared config and credentials files. botocore loads
    their keys once, so a replaced file (the runner swaps its copy in with a
    rename) must rebuild the credentials to drop the previous identity."""
    marks: List[Any] = []
    for var, default in (
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ):
        try:
            st = os.stat(os.path.expanduser(os.environ.get(var) or default))
            marks.append((st.st_ino, st.st_mtime_ns, st.st_size))
        except OSError:
            marks.append(None)
    return tuple(marks)


class SigV4Auth(httpx.Auth):
    """Sign each request with AWS Signature Version 4.

    Credentials come from botocore's default chain (an ECS task role, an
    instance profile, environment variables, a shared profile). They are read
    per request, so a refreshable provider's rotated keys are picked up, and
    the chain is rebuilt when the shared AWS files change. Credentials passed
    in explicitly are used as given.

    The async path resolves credentials and signs in a worker thread: the
    chain can make blocking container, IMDS or STS calls.
    """

    requires_request_body = True

    def __init__(
        self,
        region: str,
        service: str = SIGV4_SERVICE,
        credentials: Any = None,
    ):
        self.region = region
        self.service = service
        self._explicit = credentials
        self._cached: Optional[Tuple[Tuple[Any, ...], Any]] = None
        self._lock = threading.Lock()

    def _frozen_credentials(self) -> Any:
        creds = self._explicit
        if creds is None:
            with self._lock:
                files = aws_files_fingerprint()
                # Look again when nothing was found last time (a brief IMDS/ECS outage at start must
                # not stick until an AWS file changes), or when the shared AWS files changed.
                if (
                    self._cached is None
                    or self._cached[1] is None
                    or self._cached[0] != files
                ):
                    import botocore.session

                    self._cached = (
                        files,
                        botocore.session.get_session().get_credentials(),
                    )
                creds = self._cached[1]
        if creds is None:
            raise ValueError(
                "No AWS credentials found for OpenSearch SigV4 signing "
                "(expected the default AWS credential chain, such as a task role)"
            )
        get_frozen = getattr(creds, "get_frozen_credentials", None)
        return get_frozen() if get_frozen else creds

    def _sign(self, request: httpx.Request) -> None:
        from botocore.auth import SigV4Auth as BotoSigV4Auth
        from botocore.awsrequest import AWSRequest

        # Any header from an earlier signing attempt (a retry) is replaced.
        for name in ("authorization", "x-amz-date", "x-amz-security-token"):
            request.headers.pop(name, None)
        aws_request = AWSRequest(
            method=request.method,
            url=str(request.url),
            data=request.content,
            headers={
                k: v
                for k, v in request.headers.items()
                if k.lower() in ("content-type",)
            },
        )
        BotoSigV4Auth(self._frozen_credentials(), self.service, self.region).add_auth(
            aws_request
        )
        for name, value in aws_request.headers.items():
            request.headers[name] = value

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        self._sign(request)
        yield request

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        await request.aread()
        await asyncio.to_thread(self._sign, request)
        yield request


class OpenSearchService:
    """Service for interacting with OpenSearch and OpenSearch Dashboards."""

    def __init__(
        self,
        opensearch_url: str,
        dashboards_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = True,
        index_pattern: str = ".opensearch-sap-*-findings-*",
        ca_cert_path: Optional[str] = None,
        timeout: float = 30.0,
        auth_type: Optional[str] = None,
        aws_region: Optional[str] = None,
    ):
        self.opensearch_url = opensearch_url.rstrip("/")
        self.dashboards_url = (dashboards_url or "").rstrip("/") or None
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.index_pattern = index_pattern
        self.ca_cert_path = ca_cert_path or None
        self.timeout = timeout
        self.auth_type = normalize_auth_type(auth_type)
        self.aws_region = aws_region or None

        self._client: Optional[httpx.AsyncClient] = None
        # The exception behind the last search that returned None, so a caller
        # that raises can chain it and the failure keeps its type.
        self.last_search_error: Optional[BaseException] = None
        self._dashboards_client: Optional[httpx.AsyncClient] = None

    # ------------------------------------------------------------------
    # Client lifecycle
    # ------------------------------------------------------------------

    def _auth(self) -> Optional[httpx.Auth]:
        if self.auth_type == AUTH_AWS_SIGV4:
            # Username and password are ignored in this mode.
            region = resolve_aws_region(self.opensearch_url, self.aws_region)
            if not region:
                raise ValueError(
                    "aws_region is required for aws_sigv4 auth when the endpoint "
                    "host does not name a region and AWS_REGION is unset"
                )
            return SigV4Auth(region)
        if self.username and self.password:
            return httpx.BasicAuth(self.username, self.password)
        return None

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.opensearch_url,
            headers={"Content-Type": "application/json"},
            auth=self._auth(),
            verify=tls_verify(self.verify_ssl, self.ca_cert_path),
            proxy=integration_proxy("opensearch"),
            timeout=self.timeout,
        )

    def _build_dashboards_client(self) -> httpx.AsyncClient:
        if not self.dashboards_url:
            raise ValueError(
                "dashboards_url is required for OpenSearch Dashboards API calls"
            )
        return httpx.AsyncClient(
            base_url=self.dashboards_url,
            headers={"Content-Type": "application/json", "osd-xsrf": "true"},
            auth=self._auth(),
            verify=tls_verify(self.verify_ssl, self.ca_cert_path),
            proxy=integration_proxy("opensearch"),
            timeout=self.timeout,
        )

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self._client

    @property
    def dashboards_client(self) -> httpx.AsyncClient:
        if self._dashboards_client is None or self._dashboards_client.is_closed:
            self._dashboards_client = self._build_dashboards_client()
        return self._dashboards_client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
        if self._dashboards_client and not self._dashboards_client.is_closed:
            await self._dashboards_client.aclose()

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    async def test_connection(self) -> Tuple[bool, str]:
        """Test connectivity to OpenSearch (and Dashboards if configured)."""
        try:
            resp = await self.client.get("/")
            resp.raise_for_status()
            info = resp.json()
            version = info.get("version", {}).get("number", "unknown")
            cluster = info.get("cluster_name", "unknown")
            msg = f"Connected to OpenSearch {version} (cluster: {cluster})"

            if self.dashboards_url:
                db_resp = await self.dashboards_client.get("/api/status")
                db_resp.raise_for_status()
                db_info = db_resp.json()
                db_version = db_info.get("version", {}).get("number", "unknown")
                msg += f"; OpenSearch Dashboards {db_version}"

            logger.info(msg)
            return True, msg

        except httpx.HTTPStatusError as exc:
            err = f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
            logger.error(f"OpenSearch connection test failed: {err}")
            return False, err, kind_of(exc)
        except Exception as exc:
            logger.error(f"OpenSearch connection test error: {exc}")
            return False, str(exc), kind_of(exc)

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    async def search(
        self,
        query: Dict[str, Any],
        index: Optional[str] = None,
        size: int = 100,
        sort: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Run an OpenSearch query and return the raw response body.

        A failed request returns None, but a client that cannot be built (an
        unusable CA path) or an invalid index name raises, so the caller
        reports why.
        """
        target = validate_index(index or self.index_pattern)
        body: Dict[str, Any] = {"query": query, "size": size}
        if sort:
            body["sort"] = sort
        client = self.client
        self.last_search_error = None
        try:
            resp = await client.post(f"/{target}/_search", json=body)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error(f"OpenSearch search error: {exc}")
            self.last_search_error = exc
            return None

    async def search_by_ip(
        self, ip: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(ip, ["*"], hours),
            index=index or LOG_INDICES,
        )

    async def search_by_hash(
        self, file_hash: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(file_hash, ["*"], hours),
            index=index or LOG_INDICES,
        )

    async def search_by_username(
        self, username: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(
                username,
                ["user.name", "user.id", "winlog.event_data.TargetUserName"],
                hours,
            ),
            index=index or LOG_INDICES,
        )

    async def search_by_hostname(
        self, hostname: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(
                hostname,
                ["host.name", "host.hostname", "agent.hostname", "agent.name"],
                hours,
            ),
            index=index or LOG_INDICES,
        )

    async def get_indices(self) -> Optional[List[str]]:
        """List available indices."""
        client = self.client
        try:
            resp = await client.get("/_cat/indices?format=json")
            resp.raise_for_status()
            return [idx["index"] for idx in resp.json() if "index" in idx]
        except Exception as exc:
            logger.error(f"Error listing indices: {exc}")
            return None

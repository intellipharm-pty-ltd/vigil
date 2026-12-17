"""What the Security Hub integration reads, and as whom.

Optional, all empty by default, and empty is the integration as it was: the
saved keys (else this process's default AWS chain), no filters beyond the poll's
own. ``product_names`` and ``account_ids`` narrow every ``GetFindings`` this
integration makes: the poll, the connection test and the failing-controls
lookup (the Day 1 Report reads no findings). ``role_arn`` (with
``external_id``) is assumed on top of the base credentials by every read this
integration makes in-process: the poll, the connection test, the Day 1 Report
and the failing-controls lookup. The aws-security tool server is
launched with the saved keys only and does not assume it.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

PRODUCT_NAMES = "product_names"
ACCOUNT_IDS = "account_ids"
ROLE_ARN = "role_arn"
EXTERNAL_ID = "external_id"
# GetFindings takes at most 20 values per filter attribute.
MAX_VALUES = 20
# As amazon_security_lake's "vigil-security-lake".
SESSION_NAME = "vigil-security-hub"

_FILTER_KEYS = ((PRODUCT_NAMES, "ProductName"), (ACCOUNT_IDS, "AwsAccountId"))
_ACCOUNT_ID = re.compile(r"[0-9]{12}")  # not \d: that takes any Unicode digit
# A boto3 Session is not thread-safe while it builds clients.
_client_lock = threading.Lock()


def parse_list(value: Any) -> Tuple[str, ...]:
    """A saved comma-separated list (or a list), blanks and repeats dropped."""
    if value is None:
        return ()
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    return tuple(dict.fromkeys(s for s in (str(v).strip() for v in items) if s))


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can (or is unset).

    One rule for the Settings save, the declared parse and the poll. The value is
    never repeated back: an account ID is named by its position only.
    """
    if field not in (PRODUCT_NAMES, ACCOUNT_IDS) or value is None or value == "":
        return None
    if not isinstance(value, (str, list, tuple)):
        return "must be a comma-separated list"
    values = parse_list(value)
    if len(values) > MAX_VALUES:
        return f"lists {len(values)} values; Security Hub takes at most {MAX_VALUES}"
    if field == ACCOUNT_IDS:
        for n, v in enumerate(values, 1):
            if not _ACCOUNT_ID.fullmatch(v):
                return f"entry {n} is not a 12-digit AWS account ID"
    return None


def scope_filters(config: Mapping[str, Any]) -> Dict[str, List[Dict[str, str]]]:
    """The extra ``GetFindings`` filters, values ORed within a field; {} when none
    are saved. Raises ``ValueError`` for a value the save would refuse, so a bad
    value from the env channel fails the poll instead of widening it."""
    filters: Dict[str, List[Dict[str, str]]] = {}
    for field, key in _FILTER_KEYS:
        value = config.get(field)
        if why := field_refusal(field, value):
            raise ValueError(f"AWS Security Hub {field} {why}")
        values = parse_list(value)
        if values:
            filters[key] = [{"Value": v, "Comparison": "EQUALS"} for v in values]
    return filters


def role_arn(config: Mapping[str, Any]) -> str:
    return str(config.get(ROLE_ARN) or "").strip()


def static_keys(config: Mapping[str, Any]) -> Dict[str, Any]:
    """The saved keys as boto3 arguments when both are saved, else {} (the chain)."""
    if config.get("access_key_id") and config.get("secret_access_key"):
        return {
            "aws_access_key_id": config["access_key_id"],
            "aws_secret_access_key": config["secret_access_key"],
        }
    return {}


def region_of(config: Mapping[str, Any]) -> str:
    return str(config.get("region") or "us-east-1")


def _sts_config():
    from botocore.config import Config

    # As amazon_security_lake.lake._STS_CONFIG.
    return Config(connect_timeout=3, read_timeout=5, retries={"total_max_attempts": 2})


def _sts(base: Any, region: str, **kwargs: Any) -> Any:
    """The STS client the role is assumed through, signed with the base credentials."""
    return base.client("sts", region_name=region, config=_sts_config(), **kwargs)


def build_session(config: Mapping[str, Any]) -> Any:
    """The base credentials, assuming ``role_arn`` when one is set.

    As ``amazon_security_lake.lake.build_session``: botocore's own
    ``AssumeRoleCredentialFetcher`` behind ``DeferredRefreshableCredentials``, so
    nothing is called until the first read and the role's credentials renew
    themselves before they expire, from the base credentials (which may renew
    themselves too, as an ECS task role does). Two differences: the base is the
    saved keys when both are saved (Security Lake has no key fields), and STS is
    called in the saved Region, which keeps it in that Region's partition.
    """
    import boto3
    from botocore.credentials import (
        AssumeRoleCredentialFetcher,
        DeferredRefreshableCredentials,
    )
    from botocore.exceptions import NoCredentialsError

    base = boto3.Session(**static_keys(config))
    arn = role_arn(config)
    if not arn:
        return base
    region = region_of(config)
    extra: Dict[str, Any] = {"RoleSessionName": SESSION_NAME}
    external_id = str(config.get(EXTERNAL_ID) or "").strip()
    if external_id:
        extra["ExternalId"] = external_id
    source = base.get_credentials()
    if source is None:
        raise NoCredentialsError()
    fetcher = AssumeRoleCredentialFetcher(
        client_creator=lambda svc, **kw: _sts(base, region, **kw),
        source_credentials=source,
        role_arn=arn,
        extra_args=extra,
    )
    botocore_session = base._session  # noqa: SLF001 - the documented refresh hook
    botocore_session._credentials = DeferredRefreshableCredentials(  # noqa: SLF001
        refresh_using=fetcher.fetch_credentials, method="assume-role"
    )
    return boto3.Session(botocore_session=botocore_session)


def securityhub_client(
    config: Mapping[str, Any],
    boto_config: Any = None,
    session: Any = None,
) -> Any:
    """A Security Hub client in the saved Region.

    With no role saved, built exactly as before the role existed: the saved keys
    when both are saved, else the default chain. With one, from ``session`` (a
    caller that keeps it gets the credentials' renewal) or a new role session.
    """
    kwargs: Dict[str, Any] = {"region_name": region_of(config)}
    if boto_config is not None:
        kwargs["config"] = boto_config
    if not role_arn(config):
        import boto3

        return boto3.client("securityhub", **kwargs, **static_keys(config))
    session = session if session is not None else build_session(config)
    with _client_lock:
        return session.client("securityhub", **kwargs)

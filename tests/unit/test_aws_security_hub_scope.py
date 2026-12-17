"""AWS Security Hub: the optional product and account filters, and the optional role."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError, NoCredentialsError
from botocore.stub import Stubber

from core.integrations import credential_check, declared, entity_facts
from core.integrations.aws_security_hub import failing_controls, ingestion, scope
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB

KEYS = {
    "access_key_id": "test-access-key-id",
    "secret_access_key": "test-secret-access-key",
    "region": "ap-southeast-2",
}
ROLE = "arn:aws:iam::123456789012:role/example"
BASE_FILTERS = {"RecordState", "WorkflowStatus", "CreatedAt"}


# What the settings hold now; the poll reads it again on every fetch.
_saved: dict = {}


@pytest.fixture(autouse=True)
def _saved_settings():
    _saved.clear()
    with patch.object(ingestion, "resolve", side_effect=lambda *a, **k: dict(_saved)):
        yield


def _service(config):
    _saved.update(config)
    return ingestion.AWSSecurityHubIngestion()


def _paging_client():
    client = MagicMock()
    client.get_paginator.return_value.paginate.return_value = [{"Findings": []}]
    return client


def _filters_sent(client):
    return client.get_paginator.return_value.paginate.call_args.kwargs["Filters"]


# ------------------------------------------------------------------ fields


def test_descriptor_declares_the_new_fields_as_non_secret():
    fields = {f.name: f for f in AWS_SECURITY_HUB.fields}
    for name in ("product_names", "account_ids", "role_arn", "external_id"):
        assert name in fields and not fields[name].secret


def test_parse_list_drops_blanks_and_repeats_and_keeps_order():
    assert scope.parse_list(" GuardDuty, ,Inspector,GuardDuty ") == (
        "GuardDuty",
        "Inspector",
    )
    assert scope.parse_list(None) == ()
    assert scope.parse_list(["a", " b "]) == ("a", "b")


@pytest.mark.parametrize(
    "value",
    ["11112222333", "1111222233334", "1111-2222-3333", "abcdefghijkl", "\u0661" * 12],
)
def test_an_account_id_that_is_not_twelve_ascii_digits_is_refused(value):
    why = scope.field_refusal("account_ids", f"111122223333, {value}")
    assert why == "entry 2 is not a 12-digit AWS account ID"
    assert value not in why


def test_more_than_twenty_values_are_refused():
    ids = ",".join(f"{n:012d}" for n in range(21))
    assert "at most 20" in scope.field_refusal("account_ids", ids)
    assert "at most 20" in scope.field_refusal(
        "product_names", ",".join(f"P{n}" for n in range(21))
    )
    assert (
        scope.field_refusal("account_ids", ",".join(f"{n:012d}" for n in range(20)))
        is None
    )


@pytest.mark.parametrize(
    "field", ["product_names", "account_ids", "role_arn", "region"]
)
def test_empty_is_never_refused(field):
    assert scope.field_refusal(field, "") is None
    assert scope.field_refusal(field, None) is None


def test_declared_file_refuses_a_bad_account_id():
    content = "---\nenabled: true\nfields:\n  account_ids: '12345'\n---\n"
    with pytest.raises(declared.IntegrationRejected) as caught:
        declared.parse_file("integrations/aws-security-hub.md", content)
    assert "account_ids entry 1 is not a 12-digit AWS account ID" in str(caught.value)


# ------------------------------------------------------------------ filters


def test_no_scope_saved_adds_no_filters():
    assert scope.scope_filters({}) == {}
    assert scope.scope_filters({"product_names": "", "account_ids": None}) == {}


def test_scope_filters_are_equals_per_value():
    got = scope.scope_filters(
        {"product_names": "GuardDuty, Inspector", "account_ids": "111122223333"}
    )
    assert got == {
        "ProductName": [
            {"Value": "GuardDuty", "Comparison": "EQUALS"},
            {"Value": "Inspector", "Comparison": "EQUALS"},
        ],
        "AwsAccountId": [{"Value": "111122223333", "Comparison": "EQUALS"}],
    }


@pytest.mark.asyncio
async def test_poll_with_nothing_new_saved_sends_the_same_filters_and_client_as_before():
    client = _paging_client()
    with patch("boto3.client", return_value=client) as make:
        await _service(KEYS).fetch_alerts(limit=10)
    make.assert_called_once_with(
        "securityhub",
        region_name="ap-southeast-2",
        aws_access_key_id=KEYS["access_key_id"],
        aws_secret_access_key=KEYS["secret_access_key"],
    )
    assert set(_filters_sent(client)) == BASE_FILTERS


@pytest.mark.asyncio
async def test_poll_without_keys_uses_the_default_chain_as_before():
    client = _paging_client()
    with patch("boto3.client", return_value=client) as make:
        await _service({"region": "eu-west-1"}).fetch_alerts(limit=10)
    make.assert_called_once_with("securityhub", region_name="eu-west-1")


@pytest.mark.asyncio
async def test_poll_adds_the_saved_product_and_account_filters():
    client = _paging_client()
    config = {
        **KEYS,
        "product_names": "GuardDuty,Inspector",
        "account_ids": "111122223333, 444455556666",
    }
    with patch("boto3.client", return_value=client):
        await _service(config).fetch_alerts(limit=10)
    sent = _filters_sent(client)
    assert set(sent) == BASE_FILTERS | {"ProductName", "AwsAccountId"}
    assert [f["Value"] for f in sent["ProductName"]] == ["GuardDuty", "Inspector"]
    assert [f["Value"] for f in sent["AwsAccountId"]] == [
        "111122223333",
        "444455556666",
    ]
    assert sent["RecordState"] == [{"Value": "ACTIVE", "Comparison": "EQUALS"}]


@pytest.mark.asyncio
async def test_poll_with_a_bad_account_id_fails_before_any_call():
    with patch("boto3.client") as make:
        with pytest.raises(ValueError, match="not a 12-digit AWS account ID"):
            await _service({**KEYS, "account_ids": "12345"}).fetch_alerts(limit=10)
    make.assert_not_called()


# ------------------------------------------------------------------ role


@pytest.mark.asyncio
async def test_poll_without_a_role_never_builds_a_role_session():
    with (
        patch.object(ingestion, "build_session") as build,
        patch("boto3.client", return_value=_paging_client()),
    ):
        await _service(KEYS).fetch_alerts(limit=10)
    build.assert_not_called()


@pytest.mark.asyncio
async def test_poll_with_a_role_reads_through_one_kept_role_session():
    session = MagicMock()
    session.client.return_value = _paging_client()
    service = _service({**KEYS, "role_arn": ROLE})
    with (
        patch.object(ingestion, "build_session", return_value=session) as build,
        patch("boto3.client") as plain,
    ):
        await service.fetch_alerts(limit=10)
        await service.fetch_alerts(limit=10)
    plain.assert_not_called()
    build.assert_called_once()
    assert build.call_args.args[0]["role_arn"] == ROLE
    session.client.assert_called_with("securityhub", region_name="ap-southeast-2")
    assert session.client.call_count == 2


@pytest.mark.asyncio
async def test_a_saved_change_applies_at_the_next_poll_and_drops_the_role_session():
    first, second = MagicMock(), MagicMock()
    first.client.return_value = _paging_client()
    second.client.return_value = _paging_client()
    service = _service({**KEYS, "role_arn": ROLE, "account_ids": "111122223333"})
    with patch.object(ingestion, "build_session", side_effect=[first, second]) as build:
        await service.fetch_alerts(limit=10)
        await service.fetch_alerts(limit=10)  # unchanged: the session is kept
        _saved.update(account_ids="123456789012", product_names="GuardDuty")
        await service.fetch_alerts(limit=10)
    assert build.call_count == 2
    sent = _filters_sent(second.client.return_value)
    assert sent["AwsAccountId"] == [{"Value": "123456789012", "Comparison": "EQUALS"}]
    assert sent["ProductName"] == [{"Value": "GuardDuty", "Comparison": "EQUALS"}]


@pytest.mark.asyncio
async def test_a_role_cleared_after_start_goes_back_to_the_plain_client():
    session = MagicMock()
    session.client.return_value = _paging_client()
    service = _service({**KEYS, "role_arn": ROLE})
    with (
        patch.object(ingestion, "build_session", return_value=session),
        patch("boto3.client", return_value=_paging_client()) as plain,
    ):
        await service.fetch_alerts(limit=10)
        _saved["role_arn"] = ""
        await service.fetch_alerts(limit=10)
    assert session.client.call_count == 1
    plain.assert_called_once()


def test_build_session_without_a_role_is_the_plain_base():
    session = scope.build_session(KEYS)
    creds = session.get_credentials()
    assert creds.method != "assume-role"
    assert creds.access_key == KEYS["access_key_id"]


def test_build_session_with_no_base_credentials_raises():
    with patch.object(boto3.Session, "get_credentials", return_value=None):
        with pytest.raises(NoCredentialsError):
            scope.build_session({"role_arn": ROLE})


def _assume_response(key: str, expires: datetime):
    return {
        "Credentials": {
            "AccessKeyId": key,
            "SecretAccessKey": f"{key}-secret",
            "SessionToken": f"{key}-token",
            "Expiration": expires,
        },
        "AssumedRoleUser": {
            "AssumedRoleId": "AROATESTROLEID000000:vigil-security-hub",
            "Arn": f"{ROLE}/vigil-security-hub",
        },
    }


def test_role_is_assumed_from_the_saved_keys_and_its_credentials_renew():
    sts = boto3.client(
        "sts",
        region_name="ap-southeast-2",
        aws_access_key_id="x",
        aws_secret_access_key="x",
    )
    stub = Stubber(sts)
    expected = {
        "RoleArn": ROLE,
        "RoleSessionName": "vigil-security-hub",
        "ExternalId": "ext-123",
    }
    now = datetime.now(timezone.utc)
    # Inside botocore's refresh window: the next read must assume the role again.
    stub.add_response(
        "assume_role",
        _assume_response("TESTFIRSTKEY0000", now + timedelta(minutes=5)),
        expected,
    )
    stub.add_response(
        "assume_role",
        _assume_response("TESTSECONDKEY000", now + timedelta(hours=1)),
        expected,
    )
    stub.activate()
    calls = []

    def fake_sts(base, region, **kw):
        calls.append((region, kw))
        return sts

    with patch.object(scope, "_sts", side_effect=fake_sts):
        session = scope.build_session(
            {**KEYS, "role_arn": f" {ROLE} ", "external_id": "ext-123"}
        )
        creds = session.get_credentials()
        assert creds.method == "assume-role"
        assert calls == []  # deferred: nothing is called before the first read
        assert creds.get_frozen_credentials().access_key == "TESTFIRSTKEY0000"
        assert creds.get_frozen_credentials().access_key == "TESTSECONDKEY000"
    stub.assert_no_pending_responses()
    # STS in the saved Region, signed with the saved keys.
    assert calls[0][0] == "ap-southeast-2"
    assert calls[0][1]["aws_access_key_id"] == KEYS["access_key_id"]


def test_no_external_id_sends_none():
    sts = boto3.client(
        "sts", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x"
    )
    stub = Stubber(sts)
    stub.add_response(
        "assume_role",
        _assume_response(
            "TESTONLYKEY00000", datetime.now(timezone.utc) + timedelta(hours=1)
        ),
        {"RoleArn": ROLE, "RoleSessionName": "vigil-security-hub"},
    )
    stub.activate()
    with patch.object(scope, "_sts", return_value=sts):
        session = scope.build_session(
            {"access_key_id": "test-key", "secret_access_key": "s", "role_arn": ROLE}
        )
        assert (
            session.get_credentials().get_frozen_credentials().access_key
            == "TESTONLYKEY00000"
        )
    stub.assert_no_pending_responses()


def test_securityhub_client_with_a_role_uses_the_role_session():
    session = MagicMock()
    with patch("boto3.client") as plain:
        scope.securityhub_client({**KEYS, "role_arn": ROLE}, session=session)
    plain.assert_not_called()
    session.client.assert_called_once_with("securityhub", region_name="ap-southeast-2")


# ------------------------------------------------------------------ connection test


@pytest.mark.asyncio
async def test_connection_test_names_sts_when_the_role_is_refused():
    refused = ClientError(
        {
            "Error": {"Code": "AccessDenied"},
            "ResponseMetadata": {"HTTPStatusCode": 403},
        },
        "AssumeRole",
    )
    client = MagicMock()
    client.get_findings.side_effect = refused
    with (
        patch.object(
            credential_check, "resolve", return_value={**KEYS, "role_arn": ROLE}
        ),
        patch.object(scope, "securityhub_client", return_value=client),
    ):
        ok, message = (await credential_check._security_hub())[:2]
    assert not ok
    assert message.startswith(
        "AWS STS refused to assume the saved role (HTTP 403, AccessDenied)"
    )


@pytest.mark.asyncio
async def test_connection_test_refuses_a_bad_account_id_without_calling_aws():
    with (
        patch.object(
            credential_check, "resolve", return_value={**KEYS, "account_ids": "1"}
        ),
        patch.object(scope, "securityhub_client") as make,
    ):
        ok, message = (await credential_check._security_hub())[:2]
    assert not ok and "not a 12-digit AWS account ID" in message
    make.assert_not_called()


@pytest.mark.asyncio
async def test_connection_test_reads_with_the_saved_scope():
    client = MagicMock()
    with (
        patch.object(
            credential_check,
            "resolve",
            return_value={**KEYS, "product_names": "GuardDuty", "role_arn": ROLE},
        ),
        patch.object(scope, "securityhub_client", return_value=client),
    ):
        ok, message = (await credential_check._security_hub())[:2]
    assert ok and message.endswith("through the saved role")
    assert client.get_findings.call_args.kwargs == {
        "MaxResults": 1,
        "Filters": {"ProductName": [{"Value": "GuardDuty", "Comparison": "EQUALS"}]},
    }


@pytest.mark.asyncio
async def test_connection_test_reads_with_the_saved_products_and_accounts():
    client = MagicMock()
    config = {
        **KEYS,
        "product_names": "GuardDuty, Inspector",
        "account_ids": "111122223333,123456789012",
    }
    with (
        patch.object(credential_check, "resolve", return_value=config),
        patch.object(scope, "securityhub_client", return_value=client),
    ):
        ok = (await credential_check._security_hub())[0]
    assert ok
    client.get_findings.assert_called_once_with(
        MaxResults=1, Filters=scope.scope_filters(config)
    )
    sent = client.get_findings.call_args.kwargs["Filters"]
    assert [f["Value"] for f in sent["AwsAccountId"]] == [
        "111122223333",
        "123456789012",
    ]
    assert [f["Value"] for f in sent["ProductName"]] == ["GuardDuty", "Inspector"]


@pytest.mark.asyncio
async def test_connection_test_with_nothing_new_saved_reads_as_before():
    client = MagicMock()
    with (
        patch.object(credential_check, "resolve", return_value=dict(KEYS)),
        patch.object(scope, "securityhub_client", return_value=client),
    ):
        ok, message = (await credential_check._security_hub())[:2]
    assert ok and message == "Read AWS Security Hub findings in ap-southeast-2"
    assert client.get_findings.call_args.kwargs == {"MaxResults": 1}


# ------------------------------------------------------------------ failing controls

ARN = "arn:aws:s3:::example-bucket"
CONTROL_FILTERS = {"ResourceId", "ComplianceStatus", "RecordState", "WorkflowStatus"}


def _read_controls(config, arns=(ARN,)):
    client = MagicMock()
    client.get_findings.return_value = {"Findings": []}
    with (
        patch.object(failing_controls, "resolve", return_value=config),
        patch.object(
            failing_controls, "securityhub_client", return_value=client
        ) as make,
    ):
        reads = failing_controls.failing_controls(list(arns), 5.0)
    return reads, client, make


def test_failing_controls_with_no_scope_saved_sends_the_same_filters_as_before():
    reads, client, _ = _read_controls(dict(KEYS))
    sent = client.get_findings.call_args.kwargs
    assert sent["MaxResults"] == failing_controls.PAGE
    assert set(sent["Filters"]) == CONTROL_FILTERS
    assert sent["Filters"]["ResourceId"] == [{"Value": ARN, "Comparison": "EQUALS"}]
    assert reads[ARN].scoped is False


def test_failing_controls_reads_with_the_saved_products_and_accounts():
    config = {
        **KEYS,
        "product_names": "Security Hub",
        "account_ids": "111122223333, 123456789012",
    }
    reads, client, _ = _read_controls(config, (ARN, f"{ARN}-2"))
    assert client.get_findings.call_count == 2
    for call in client.get_findings.call_args_list:
        sent = call.kwargs["Filters"]
        assert set(sent) == CONTROL_FILTERS | {"ProductName", "AwsAccountId"}
        assert sent["AwsAccountId"] == scope.scope_filters(config)["AwsAccountId"]
        assert sent["ProductName"] == [
            {"Value": "Security Hub", "Comparison": "EQUALS"}
        ]
        assert sent["ComplianceStatus"] == [{"Value": "FAILED", "Comparison": "EQUALS"}]
    assert all(r.scoped for r in reads.values())


def test_failing_controls_with_a_bad_saved_scope_reads_nothing():
    reads, client, make = _read_controls({**KEYS, "account_ids": "12345"})
    make.assert_not_called()
    client.get_findings.assert_not_called()
    assert reads[ARN].reason == failing_controls.UNSCOPED


def test_a_scoped_failing_controls_row_says_what_it_counts():
    now = datetime.now(timezone.utc)
    scoped = entity_facts._aws_fact(
        "arn", ARN, failing_controls.Controls([], 0, False, scoped=True), now
    )
    unscoped = entity_facts._aws_fact(
        "arn", ARN, failing_controls.Controls([], 0, False), now
    )
    assert "only the saved products and accounts" in (scoped.facts["failing_controls"])
    assert "saved products" not in unscoped.facts["failing_controls"]

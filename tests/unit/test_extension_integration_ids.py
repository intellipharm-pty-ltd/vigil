"""EXTENSION_INTEGRATION_IDS: ids, the <id>.view permission, the secret field.

The permission vocabulary and the secret registry are read once at import, so the
tests that need the variable set run a fresh interpreter with it in the
environment and print what they found.
"""

import copy
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from core.auth.extension_grants import grant_extension_permissions
from core.auth.permissions import CATALOG, register_extension_permissions
from core.integrations.extension.ids import (
    MAX_ID_LENGTH,
    SECRET_FIELDS,
    VIEW_ROLE_IDS,
    parse_ids,
    view_permission,
)

REPO = Path(__file__).resolve().parents[2]


def _run(script: str, ids: str = "acme-soc,my-connector") -> dict:
    env = {**os.environ, "EXTENSION_INTEGRATION_IDS": ids}
    proc = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(script)],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-3000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


# --- parsing -----------------------------------------------------------------


def test_parse_accepts_valid_ids_in_order_without_duplicates():
    raw = [" acme-soc ", "my-connector", "", "acme-soc", "a1-b2-c3"]
    assert parse_ids(raw, check_builtin=False) == (
        "acme-soc",
        "my-connector",
        "a1-b2-c3",
    )


@pytest.mark.parametrize(
    "bad",
    [
        "Acme",  # uppercase
        "acme_soc",  # underscore
        "acme soc",
        "-acme",
        "acme-",
        "acme--soc",
        "acme.view",
        "../x",
        "a" * (MAX_ID_LENGTH + 1),
    ],
)
def test_parse_drops_invalid_ids_and_keeps_the_rest(bad, caplog):
    with caplog.at_level("ERROR"):
        assert parse_ids([bad, "acme-soc"], check_builtin=False) == ("acme-soc",)
    assert "EXTENSION_INTEGRATION_IDS: ignoring" in caplog.text


@pytest.mark.parametrize(
    "builtin",
    ["loglm", "github", "splunk", "splunk-foo", "custom-x", "source-x", "vigil"],
)
def test_parse_drops_ids_that_collide_with_built_ins(builtin, caplog):
    with caplog.at_level("ERROR"):
        assert parse_ids([builtin, "acme-soc"]) == ("acme-soc",)
    assert builtin in caplog.text


def test_unset_registers_nothing():
    out = _run(
        """
        import json
        from core.auth.permissions import EXTENSION_VIEW_PERMISSIONS
        print(json.dumps(sorted(EXTENSION_VIEW_PERMISSIONS)))
        """,
        ids="",
    )
    assert out == []


# --- the permission ----------------------------------------------------------


def test_view_roles_are_the_roles_that_hold_loglm_view():
    out = _run(
        """
        import json
        from core.auth.permissions import CATALOG
        print(json.dumps(sorted(
            r for r, p in CATALOG["builtins"].items() if p.get("loglm.view")
        )))
        """,
        ids="",
    )
    assert set(VIEW_ROLE_IDS) == set(out)


def test_register_grants_the_loglm_roles_only():
    catalog = copy.deepcopy(CATALOG)
    keys = register_extension_permissions(catalog, ["acme-soc"])
    assert keys == {"acme-soc.view"}
    for role_id, perms in catalog["builtins"].items():
        assert perms.get("acme-soc.view", False) is (role_id in VIEW_ROLE_IDS)
    # idempotent
    again = copy.deepcopy(catalog)
    register_extension_permissions(again, ["acme-soc"])
    assert again == catalog


def test_permission_is_known_and_the_roles_api_accepts_it():
    out = _run("""
        import json
        from core.auth.permissions import KNOWN_PERMISSIONS, CATALOG, PRESETS
        from services.api.routers.users import _known
        accepted = _known({"acme-soc.view": True, "my-connector.view": False})
        try:
            _known({"other-id.view": True})
            rejected = False
        except Exception as exc:
            rejected = "Unknown permission" in str(exc.detail)
        print(json.dumps({
            "known": "acme-soc.view" in KNOWN_PERMISSIONS,
            "accepted": sorted(accepted),
            "rejected_unregistered": rejected,
            "analyst": CATALOG["builtins"]["role-analyst"].get("acme-soc.view"),
            "viewer": CATALOG["builtins"]["role-viewer"].get("acme-soc.view"),
            "auditor": PRESETS["auditor"]["permissions"].get("acme-soc.view"),
        }))
        """)
    assert out == {
        "known": True,
        "accepted": ["acme-soc.view", "my-connector.view"],
        "rejected_unregistered": True,
        "analyst": True,
        "viewer": None,
        "auditor": True,
    }


def test_unregistered_id_view_is_not_a_known_permission():
    out = _run(
        """
        import json
        from core.auth.permissions import KNOWN_PERMISSIONS
        print(json.dumps("acme-soc.view" in KNOWN_PERMISSIONS))
        """,
        ids="",
    )
    assert out is False


# --- the secret --------------------------------------------------------------


def test_mint_secret_is_a_catalog_only_secret_and_is_stripped_for_the_browser():
    out = _run("""
        import json
        from core.integrations.integration_secrets import (
            INTEGRATION_SECRET_FIELDS, redact_secrets, split_secrets, secret_fields_for,
        )
        cfg = {"connectorUrl": "https://c.example.com", "mint_secret": "s3cr3t"}
        secrets, plain = split_secrets("acme-soc", cfg)
        print(json.dumps({
            "registry": dict(INTEGRATION_SECRET_FIELDS["acme-soc"]),
            "lookup": dict(secret_fields_for("acme-soc")),
            "secrets": secrets,
            "plain": plain,
            "browser": redact_secrets("acme-soc", cfg),
        }))
        """)
    assert SECRET_FIELDS == ("mint_secret",)
    assert out["registry"] == {"mint_secret": "ACME_SOC_MINT_SECRET"}
    assert out["lookup"] == out["registry"]
    assert out["secrets"] == {"ACME_SOC_MINT_SECRET": "s3cr3t"}
    assert out["plain"] == {"connectorUrl": "https://c.example.com"}
    assert out["browser"] == {"connectorUrl": "https://c.example.com"}


def test_a_colliding_id_keeps_the_built_in_secret_fields():
    out = _run(
        """
        import json
        from core.integrations.integration_secrets import INTEGRATION_SECRET_FIELDS as F
        print(json.dumps({"github": dict(F["github"]), "loglm": sorted(F["loglm"])}))
        """,
        ids="github,loglm",
    )
    assert out["github"] == {"token": "GITHUB_TOKEN"}
    assert out["loglm"] == ["mcp_token", "mint_secret"]


# --- the session-token route -------------------------------------------------


def test_session_token_route_allows_a_holder_and_refuses_everyone_else():
    out = _run("""
        import asyncio, json
        from types import SimpleNamespace
        from unittest.mock import patch
        from fastapi import HTTPException
        from core.auth.auth_service import AuthService
        from core.auth.permissions import CATALOG
        from services.api.routers import extensions

        ROLE_OF = {"analyst-user": "role-analyst", "viewer-user": "role-viewer"}

        def check(user_id, permission, session=None):
            return bool(CATALOG["builtins"][ROLE_OF[user_id]].get(permission))

        async def minted(integration_id, username):
            return {"token": "t", "integration": integration_id, "user": username}

        async def call(user_id, integration_id):
            user = SimpleNamespace(user_id=user_id, username=user_id)
            try:
                return await extensions.get_extension_session_token(integration_id, user)
            except HTTPException as exc:
                return exc.status_code

        class _Owned:
            def connection(self):
                return None

        from contextlib import contextmanager
        from core.auth import permissions as perms

        @contextmanager
        def no_db():
            yield _Owned()

        async def main():
            with patch.object(perms, "unit_of_work", no_db), \\
                 patch.object(AuthService, "check_permission", side_effect=check), \\
                 patch.object(extensions.ext_session, "mint_session_token", minted):
                return {
                    "holder": await call("analyst-user", "acme-soc"),
                    "viewer": await call("viewer-user", "acme-soc"),
                    "unregistered": await call("analyst-user", "other-id"),
                }

        print(json.dumps(asyncio.run(main())))
        """)
    assert out["holder"]["integration"] == "acme-soc"
    assert out["viewer"] == 403
    assert out["unregistered"] == 403


# --- granting to existing roles ----------------------------------------------


def _session(rowcount=1):
    session = MagicMock()
    session.execute.return_value.rowcount = rowcount
    return session


def test_grant_is_one_atomic_update_per_built_in_role():
    session = _session()
    assert grant_extension_permissions(session, ["my-connector", "acme-soc"]) == len(
        VIEW_ROLE_IDS
    )
    calls = session.execute.call_args_list
    assert [c.args[1]["role_id"] for c in calls] == list(VIEW_ROLE_IDS)
    for call in calls:
        statement = str(call.args[0])
        # existing keys win over the patch, and a complete role is not touched
        assert "CAST(:patch AS jsonb) || permissions" in statement
        assert "NOT jsonb_exists_all" in statement
        assert call.args[1]["keys"] == ["acme-soc.view", "my-connector.view"]
        assert json.loads(call.args[1]["patch"]) == {
            "acme-soc.view": True,
            "my-connector.view": True,
        }


def test_grant_with_no_ids_touches_nothing():
    session = _session()
    assert grant_extension_permissions(session, []) == 0
    session.execute.assert_not_called()


def test_mint_secret_is_never_returned_for_an_unregistered_id():
    # EXTENSION_INTEGRATION_IDS unset: no mapping, still hidden from the browser.
    from core.integrations.integration_secrets import redact_secrets

    cfg = {"connectorUrl": "https://c.example.com", "mint_secret": "s3cr3t"}
    assert redact_secrets("typo-id", cfg) == {"connectorUrl": "https://c.example.com"}


def test_view_permission_name():
    assert view_permission("acme-soc") == "acme-soc.view"

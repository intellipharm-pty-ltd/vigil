"""Operator-registered extension integration ids (``EXTENSION_INTEGRATION_IDS``).

A page-extension connector is an integration id Vigil has no code for. The
generic host routes work for any id, but three things are keyed on the id and
have to be known to Vigil first:

* the ``<id>.view`` permission, which gates the session-token route and which a
  role may hold only if it is in the permission vocabulary;
* the built-in roles that hold ``<id>.view`` by default (the roles that hold
  ``loglm.view``);
* the ``mint_secret`` form field, which goes to the encrypted secret store and
  is never returned to the browser.

An invalid entry is dropped and logged at ERROR, never half-applied: a typo
leaves that connector without a permission (it answers 403), it does not take
the platform down and it cannot widen access. An entry that names a built-in
integration is dropped the same way, so a registered id can never claim a
built-in's permission or secret fields.
"""

from __future__ import annotations

import logging
import re
from typing import Iterable

logger = logging.getLogger(__name__)

# Lowercase letters and digits in hyphen-separated runs. Used as an env-var
# prefix (hyphens become underscores) and as a permission-key stem.
_ID_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_ID_LENGTH = 40

# The built-in roles that hold loglm.view (17_loglm_setup.sql, 0008). A
# registered id is granted to the same roles.
VIEW_ROLE_IDS = ("role-analyst", "role-senior-analyst", "role-manager", "role-admin")

# The only secret field an extension id gets. The session-token route mints
# with it (session_service.py).
SECRET_FIELDS = ("mint_secret",)


def view_permission(integration_id: str) -> str:
    return f"{integration_id}.view"


# Ids with these prefixes are routed elsewhere (a declared source; a Custom
# Integration), so a registered id could never reach the secret registry.
_RESERVED_PREFIXES = ("source-", "custom-")

# Each problem is logged once per process, not on every read of the setting.
_logged: set[tuple[str, str]] = set()


def _log_once(kind: str, value: str, message: str, *args: object) -> None:
    if (kind, value) not in _logged:
        _logged.add((kind, value))
        logger.error(message, *args)


def builtin_conflict(integration_id: str) -> str | None:
    """Why a registered id may not be used, or None. Built-in ids, the ids the
    catalogue servers use, and any id that already reads as an instance of one
    (``<built-in>-<label>``) are refused: each is routed to that integration's
    own secret fields, so ``mint_secret`` would never be stored as a secret."""
    from core.integrations import integration_secrets as secrets
    from core.integrations._base.descriptor import iter_descriptors
    from core.integrations.integration_bridge_service import (
        base_of,
        catalog_entries,
    )
    from core.integrations.mcp.surface import VIGIL_SERVER

    if integration_id.startswith(_RESERVED_PREFIXES):
        return "its prefix is reserved"
    if (
        integration_id == VIGIL_SERVER
        or integration_id in secrets.static_integration_ids()
        or integration_id in catalog_entries()
        or any(d.id == integration_id for d in iter_descriptors())
    ):
        return "it is a built-in integration id"
    if base_of(integration_id) is not None:
        return "it reads as an instance of a built-in integration"
    return None


def parse_ids(raw: Iterable[str], check_builtin: bool = True) -> tuple[str, ...]:
    """The valid, distinct ids in ``raw``, in order. Drops the rest, logging each."""
    seen: list[str] = []
    for entry in raw:
        value = entry.strip()
        if not value:
            continue
        if len(value) > MAX_ID_LENGTH or not _ID_PATTERN.match(value):
            _log_once(
                "format",
                value[: MAX_ID_LENGTH + 1],
                "EXTENSION_INTEGRATION_IDS: ignoring %r. An id is lowercase "
                "letters, digits and hyphens, up to %d characters.",
                value[: MAX_ID_LENGTH + 1],
                MAX_ID_LENGTH,
            )
            continue
        reason = builtin_conflict(value) if check_builtin else None
        if reason:
            _log_once(
                "builtin",
                value,
                "EXTENSION_INTEGRATION_IDS: ignoring %r. %s.",
                value,
                reason[0].upper() + reason[1:],
            )
            continue
        if value not in seen:
            seen.append(value)
    return tuple(seen)


def extension_integration_ids() -> tuple[str, ...]:
    """The operator's registered ids, validated."""
    from core.config import get_settings

    return parse_ids(get_settings().extension_integration_ids)

"""Grant ``<id>.view`` to the built-in roles for operator-registered extensions.

``EXTENSION_INTEGRATION_IDS`` names ids the shipped migrations never saw, so no
migration can grant their ``.view`` permission (``17_loglm_setup.sql`` and
revision 0008 are frozen). This runs at API startup instead, and is safe to run
on every start and from several replicas at once:

* one ``UPDATE`` per role, atomic, no read-modify-write;
* ``new || existing``, so a key the role already holds, true or false, keeps its
  value. An administrator who set ``<id>.view`` to false on a built-in role stays
  revoked; only a key that is absent is added;
* a role that holds every key is not touched.

Adding or removing an id from the variable later needs no migration: a new id is
granted at the next start, and a removed id's key stays on the roles, listed as
unrecognised by the roles API until an administrator removes it.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy import text

from core.integrations.extension.ids import (
    VIEW_ROLE_IDS,
    extension_integration_ids,
    view_permission,
)
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

_GRANT = text("""
    UPDATE public.roles
    SET permissions = CAST(:patch AS jsonb) || permissions,
        updated_at = NOW()
    WHERE role_id = :role_id
      AND NOT jsonb_exists_all(permissions, CAST(:keys AS text[]))
    """)


def grant_extension_permissions(session=None, integration_ids=None) -> int:
    """Add the missing ``<id>.view`` keys to the built-in roles.

    Returns how many role rows changed. ``integration_ids`` defaults to the
    configured ids.
    """
    ids = extension_integration_ids() if integration_ids is None else integration_ids
    keys = sorted(view_permission(i) for i in ids)
    if not keys:
        return 0
    patch = json.dumps({key: True for key in keys})
    changed = 0
    with unit_of_work(session) as session:
        for role_id in VIEW_ROLE_IDS:
            result = session.execute(
                _GRANT, {"patch": patch, "keys": keys, "role_id": role_id}
            )
            changed += result.rowcount or 0
    if changed:
        logger.info("granted %s to %d built-in role(s)", ", ".join(keys), changed)
    return changed


async def grant_when_ready() -> None:
    """Run as a background task: on Helm the schema arrives after the pods
    start, so a failed attempt retries (capped backoff) until it works."""
    import asyncio

    delay = 2.0
    while True:
        try:
            await asyncio.to_thread(grant_extension_permissions)
            return
        except Exception as exc:  # noqa: BLE001 - the table may not exist yet
            logger.warning("extension permission grant waiting: %s", exc)
        await asyncio.sleep(delay)
        delay = min(delay * 2, 30.0)

# Registering your own extension connectors

A page-extension connector serves a UI bundle that Vigil mounts in its own page,
and a small backend the browser calls with a short-lived session token. Vigil
ships one for LogLM. To run your own, under an integration id that is not in
Vigil's built-in catalog, set two variables:

| Variable | What it does |
|---|---|
| `EXTENSION_CONNECTOR_ALLOWLIST` | The origins Vigil trusts to run in its page (CSP, SSRF guard, frontend gate). |
| `EXTENSION_INTEGRATION_IDS` | The integration ids you register, for example `acme-soc,my-connector`. |

## What a registered id gets

For each id in `EXTENSION_INTEGRATION_IDS`:

1. **A `<id>.view` permission.** It is in the permission vocabulary, so the
   roles API accepts it and a role edit does not fail with "Unknown
   permission". The built-in Analyst, Senior Analyst, Manager and Admin roles
   hold it by default, the same roles that hold `loglm.view`. The Auditor
   preset includes it. Viewer does not. In `DEV_MODE` the dev user holds it.
2. **A catalog-only secret field.** `mint_secret` is stored in the encrypted
   secret store and is never returned to the browser, as for the built-in
   LogLM entry. It is read from the env var `<ID>_MINT_SECRET` (hyphens become
   underscores) when nothing is saved in Settings.
3. **A working session-token route.** `GET /api/integrations/<id>/session-token`
   answers a user who holds `<id>.view` and refuses one who does not (403).

A `mint_secret` saved for the id before it was registered stays in the config
as plaintext. Register the id, then save the config again with the secret
re-entered (rotate it), which moves it to the secret store; a save with a
`mint_secret` for an unregistered id is refused.

Saving the integration's config (`POST /api/config/integrations`) already
accepts any id. A Settings card for a registered id is not part of this.

## Rules for an id

Lowercase letters, digits and hyphens, in hyphen-separated runs, up to 40
characters. An id is refused if it names a built-in integration or a catalogue
server, reads as an instance of one (`<built-in>-<label>`), or starts with
`source-` or `custom-`: those are routed to other secret fields. An invalid
entry is ignored and logged at ERROR (`EXTENSION_INTEGRATION_IDS: ignoring ...`);
the other entries still apply. Ignoring, rather than refusing to start, means a
typo leaves that connector without a permission (it answers 403) and does not
take Vigil down; it can never widen access.

## How existing roles get the grant

The shipped migrations are frozen, so none can name your ids. Instead the API
adds any missing `<id>.view` key to the four built-in roles at each start, with
one atomic `UPDATE` per role (`core/auth/extension_grants.py`). It only adds a
key that is absent: a role that already sets `<id>.view`, true or false, keeps
its value, so an administrator's revocation survives a restart. It is safe with
several replicas starting at once. A fresh install gets the same result on its
first start.

Custom roles are never changed; grant `<id>.view` to them in Settings.

## Changing the list

The variable is read at startup. Add an id and restart: the grant is written.
Remove an id and restart: its key stays on the roles, shown as unrecognised in
the roles API, until an administrator removes it.

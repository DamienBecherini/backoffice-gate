# Giving an AI agent access

An agent (an MCP client such as Claude Code, a script, a CI job) cannot use a passkey. It gets a **token** instead:
sent in the `X-Gate-Token` header, limited to some paths and HTTP methods, revocable at once. The token only gets the
request past the gate; the application then asks for its own credentials, as it would without the gate.

Tested on o2switch with WordPress 7.1 and the MCP Adapter plugin 0.7, from outside: MCP session opened, abilities
listed and run; the host's firewall let the calls through.

## WordPress, through the MCP Adapter

1. Install the MCP Adapter plugin (`wp plugin install mcp-adapter --activate`, published by WordPress.org). It serves
   MCP at `/wp-json/mcp/mcp-adapter-default-server` and exposes WordPress's abilities.
2. Create a WordPress user for the agent, with the smallest role that does the job, and an application password for
   it (`wp user application-password create <user> <name> --porcelain`). The agent acts with that user's rights.
3. Create a gate token limited to MCP:

   ```bash
   bin/gate token:add claude --paths="/wp-json/mcp/*" --methods=GET,POST,DELETE --days=90 --data=<data directory>
   ```

   It is printed once. `POST` carries the MCP messages, `GET` the optional event stream, `DELETE` ends the session;
   `HEAD` comes with `GET`.
4. Give the client both headers. With Claude Code:

   ```bash
   claude mcp add --transport http wordpress https://<host>/wp-json/mcp/mcp-adapter-default-server \
     --header "X-Gate-Token: bgt_…" \
     --header "Authorization: Basic <base64 of user:application-password>"
   ```

   Other clients: the same URL and the same two headers (`"type": "http"`, `"headers": {…}` in most JSON configs).
   Keep both values out of shared files and repositories.

## What each layer checks

| Request | Answer |
|---|---|
| No token, or a token altered, expired or revoked | the gate sends it to the sign-in page (302); WordPress never runs |
| A token outside its paths (`/wp-admin/`) or with another method (`PUT`) | the same |
| A token whose request asks to be treated as another method (`_method=…`, `X-HTTP-Method-Override`) | the same |
| A token whose request names another REST route in `rest_route` (WordPress reads it before the address) | refused by the must-use plugin (403), logged `token-out-of-scope` |
| A valid token, no application password | WordPress refuses it (401) |
| A valid token and application password | MCP works, with the rights of the agent's WordPress user |

## Ending access

- `bin/gate token:revoke claude`: the agent is refused at once, by Apache.
- `bin/gate token:list`: tokens, their scope and expiry.
- Revoke the application password in WordPress too (profile of the agent's user, or
  `wp user application-password delete`).

Open question: the application may log request headers, `X-Gate-Token` included. WordPress does not by default.

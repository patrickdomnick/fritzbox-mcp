# fritzbox-mcp

A small read-only [MCP](https://modelcontextprotocol.io) server for a FRITZ!Box. It shows the state of the internet line, the cable signal, the event log, devices and Wi-Fi, for example to tell a cable problem from a provider problem.

**Status:** built for a FRITZ!Box 6660 Cable with FRITZ!OS 8.51 and tested against a fake box. The parts that need a login have not been confirmed on a real one yet.

## Tools

- `server_status` — report server version, catalogue size, and configuration status
- `fritz_overview` — model, firmware, update, uptime, internet connection, line speed, traffic, number of devices, and a short health view
- `fritz_line` — connection state, last error, uptime, maximum and current rates, and total traffic
- `fritz_cable_signal` — all DOCSIS channels in one format, with a summary and unusual values (cable models only)
- `fritz_event_log` — newest events with category filter, text search, and pagination
- `fritz_hosts` — devices the FRITZ!Box knows, with state filter, search, and pagination
- `fritz_wifi` — radios with on/off, SSID, channel, and number of devices, never keys
- `fritz_search_endpoints` — search the catalogue of read actions by keyword, API (`tr064`, `igd`, `web`), or tag
- `fritz_describe_endpoint` — inspect an action's arguments and whether it needs the login
- `fritz_call` — call any catalogued read action with secret redaction, pagination, field filtering, and response size caps

## Run it on your computer

Requires Go (version in `go.mod`) and Git.

```powershell
git config core.hooksPath .githooks   # turns on the checks before each commit
.\scripts\setup-secrets.ps1           # asks for credentials, saves them in .\secrets
$env:FRITZ_URL = 'http://<your FRITZ!Box>'
go run ./cmd/fritzbox-mcp
```

Then, in another terminal, connect Claude Code:

```powershell
claude mcp add --transport http fritzbox http://127.0.0.1:8080/mcp --header "Authorization: Bearer $(Get-Content -Raw secrets\mcp_token)"
```

Claude Code stores that token in its own settings file on your computer.

To run it on a NAS, see [docs/deploy.md](docs/deploy.md).

## Settings

| Name | Where | Purpose |
| --- | --- | --- |
| `LISTEN_ADDR` | environment | Address to listen on. Default `127.0.0.1:8080`. |
| `SECRETS_DIR` | environment | Folder with the files below. Default `secrets`. |
| `FRITZ_URL` | environment | Address of the FRITZ!Box, `http` or `https`. |
| `mcp_token` | secrets folder | Token that MCP clients must send. At least 32 characters. |
| `fritz_user` | secrets folder | User name on the FRITZ!Box. `FRITZ_USER` in the environment works too. |
| `fritz_password` | secrets folder | Password of that user. |
| `upstream_ca.pem` | secrets folder | Optional, for `https`. The FRITZ!Box's own certificate; then only this one is trusted. |

The FRITZ!Box user needs the permission for FRITZ!Box settings, and the box must allow access for apps (*Home Network > Network > Network Settings*). `fritz_line` also needs *Transmit status information over UPnP* on the same page.

## Security

- The FRITZ!Box offers no read-only permission, so this server enforces it: it can only send a fixed list of read actions. There are no write tools and no setting to add them. Actions that return keys, credentials, call lists or session IDs are not on the list.
- Neither login method sends the password, so plain HTTP is the default. Whoever can listen in on the network can still see the answers; use `https` if that matters.
- After a refused login the server waits, one minute at first and up to an hour, so that it does not lock you out of the box.
- Every MCP request needs the token. Only `/healthz` is open, and it reveals nothing.
- Do not expose it to the internet.
- `tools/privacycheck` and gitleaks run before each commit and in CI, to keep credentials and details of real networks out of the repository.
- CI also runs CodeQL, `govulncheck`, `gosec`, and Trivy (config + container image) scans on every push, PR, and weekly schedule.
- Dependabot checks Go modules, GitHub Actions, and Docker base images weekly in grouped minor/patch PRs with a 7-day release cooldown. Passing minor/patch/security PRs auto-merge into `main` (while major bumps are held for review), triggering an automatic SemVer release and signed/attested GHCR image build (starting at `v1.0.0`).
- For reporting security vulnerabilities, see [SECURITY.md](SECURITY.md).

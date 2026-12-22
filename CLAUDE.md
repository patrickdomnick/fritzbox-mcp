# fritzbox-mcp

Read-only MCP server in Go for a FRITZ!Box on the home network. It runs as a container on a Synology NAS. `unifi-mcp` and `synology-mcp` are its sister projects; they share a structure but no code.

## Commands

- Test: `go test ./...`
- Same checks as CI: `gofmt -l .`, `go mod tidy -diff`, `go vet ./...`, `go run ./tools/privacycheck`
- Run: `go run ./cmd/fritzbox-mcp` (needs `secrets/mcp_token`)
- Enable the commit hook once per clone: `git config core.hooksPath .githooks`

## Layout

- `cmd/fritzbox-mcp`: startup, shutdown with logout, and the container health check
- `internal/config`: environment settings and credential files. `upstream.go` lists what the FRITZ!Box needs.
- `internal/fritz`: catalogue (`catalog.go`), SOAP client with digest login (`client.go`, `digest.go`), web interface (`web.go`), response sanitizer, paging, shortcut helpers
- `internal/fritz/fritztest`: fake FRITZ!Box for the tests
- `internal/server`: token check and MCP tools
- `tools/privacycheck`: finds real network details in files or history

## Rules

**Private data.** The repository is public, including its history.
- Never commit anything taken from a real system: names, serial numbers, MAC or IP addresses, hostnames, SSIDs, usernames, captured responses. Captures go in `/captures`, which git ignores.
- Write test data by hand. Use 192.0.2.x, 198.51.100.x, 203.0.113.x, MACs starting 00:00:5e:00:53 and example.com.
- Do not weaken `privacycheck` or skip the hook to get a commit through.

**Credentials.** The user enters them with `scripts/setup-secrets.ps1`.
- Never open, print or ask for the contents of `secrets/`.
- Keep credentials in `config.Secret`, and call `Reveal` only where the value is used for a login or filtered out.
- Never put them in URLs, logs, errors or tool results. That includes session IDs and Wi-Fi keys.

**Read-only, always.** The login could change settings, so the server must be unable to.
- No write tools, no plan/apply, no setting that turns writes on.
- Only what `services` and `pages` in `catalog.go` list can be sent. `fetch` takes an ID, never an action name or path from a caller.
- Before adding an action, read its description on the box. A `Get` in the name proves nothing: some return keys, credentials, call lists or URLs with a session ID. Those stay out; add them to `forbidden` in `catalog_test.go`.
- `data.lua` gets a page name from `pages` and the fixed form fields in `web.go`, nothing from a caller. The same address also saves settings.

**Logins.** Repeated failures lock the box for its owner as well.
- Never retry a refused login. `loginGuard` pauses for one minute, doubling up to an hour, and honours `BlockTime`.
- Requests that need a login run one after another, so that a wrong password fails once.
- Do not test logins against a real box. Use `fritztest`.

## FRITZ!Box notes

- TR-064 (`:49000/tr64desc.xml`) and IGD (`:49000/igddesc.xml`) describe themselves without a login. The catalogue comes from a FRITZ!Box 6660 Cable with FRITZ!OS 8.51.
- TR-064 uses HTTP digest with MD5. IGD needs no login. `DeviceInfo:GetSecurityPort` answers without a login too.
- TR-064 has no DOCSIS data. It comes from `data.lua`, which is not an official API: a FRITZ!OS update can change it. Parse tolerantly and return `ErrShape` instead of wrong numbers.
- Neither login sends the password, so plain HTTP is the default. For HTTPS, trust the box's certificate through `upstream_ca.pem`; never turn verification off.

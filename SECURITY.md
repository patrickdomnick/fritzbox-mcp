# Security Policy

## Supported Versions

Only the latest release on `main` (`v1.x` / `ghcr.io/patrickdomnick/fritzbox-mcp:latest`) is actively maintained and receives security patches.

| Version | Supported |
| :--- | :--- |
| Latest release on `main` | Yes |
| Older tags | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

If you discover a security issue in `fritzbox-mcp`, please report it privately via GitHub Private Vulnerability Reporting:

- **Private Advisory Form**: https://github.com/patrickdomnick/fritzbox-mcp/security/advisories/new

Please include as much detail as possible (reproduction steps, affected configuration or file path, and potential impact). `fritzbox-mcp` is maintained on a best-effort basis; you can expect an initial acknowledgment within **7 days** and coordinated disclosure once a fix is verified and released.

## Security Architecture Overview

- **Authentication**: Every `/mcp` request requires a 256-bit bearer token (`secrets/mcp_token`) verified in constant time. Only `/healthz` is unauthenticated and exposes no sensitive details.
- **Read-Only by Construction**: `internal/fritz` can only send the read actions and pages listed in `catalog.go`, with checked arguments. There are no write tools and no setting that enables them. Actions that return keys, credentials, call lists or session IDs are not listed.
- **Upstream Login & Redaction**: Both logins are challenge-response and never send the password; HTTPS with a pinned certificate (`secrets/upstream_ca.pem`) is optional. Refused logins are not repeated until a growing pause is over. Redirects are not followed. `internal/fritz.Sanitize` scrubs credential fields and session IDs from results.
- **Container Hardening**: Distroless `nonroot` image running with `--read-only` root filesystem, `--cap-drop ALL`, `no-new-privileges:true`, and loopback-only host binding by default.
- **Supply-Chain & CI Hardening**:
  - All GitHub Actions pinned to immutable commit SHAs with least-privilege permissions and restricted action allowlisting.
  - CodeQL (`go`), `govulncheck`, `gosec`, `gitleaks`, `tools/privacycheck`, and Trivy config/image vulnerability scanning in CI, plus signed SBOM and provenance attestations on releases.
  - Dependabot configured with a 7-day release cooldown, grouped minor/patch updates, and CI-gated auto-merge that holds major bumps for human review.

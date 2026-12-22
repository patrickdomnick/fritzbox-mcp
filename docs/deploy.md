# Run on a Synology NAS

Needs Container Manager and an x86-64 NAS.

> These steps have not been run on a real NAS yet. Correct this page during the first deployment.

1. **Automatic release & image.** Every push to `main` runs CI and security scans and automatically tags and publishes a SemVer release (starting at `1.0.0`, bumping minor on `feat:` commits, major on `BREAKING CHANGE:` / `!:` commits, and patch otherwise). The Release workflow builds `ghcr.io/patrickdomnick/fritzbox-mcp:<version>` (plus major.minor, major, and `latest` tags) with SBOM and provenance attestations.
2. **Let the NAS download it.** While the package is private, the NAS must sign in to `ghcr.io` with a GitHub token that can only read packages. Enter it on the NAS yourself.
3. **Create the project folder** on the NAS, for example `docker/fritzbox-mcp`, with `compose.yaml` and a `.env` based on `.env.example`. Set `VERSION` to the exact version. Set `FRITZ_URL` to the address of the FRITZ!Box.
4. **Add the credentials.** On the FRITZ!Box, create a user of its own for this server with the permission for FRITZ!Box settings only, and without access from the internet. Copy your local `secrets` folder (`mcp_token`, `fritz_user`, `fritz_password`) into the project folder. Make it readable only by the user whose IDs are in `PUID` and `PGID`. Avoid shared folders that other people can open.
5. **Start it** in Container Manager as a project. The container should become healthy.
6. **Add HTTPS.** In DSM's reverse proxy settings, forward an HTTPS hostname to `http://localhost:8083`. The container itself is not reachable from the network.
7. **Limit who can connect.** Use a reverse proxy access control profile, the DSM firewall, or both, so that only your chosen computers are allowed. The container must still be able to reach the FRITZ!Box.
8. **Connect Claude Code** with `https://<hostname>/mcp` and the token. Your computer must trust the certificate; for a private certificate authority, set `NODE_EXTRA_CA_CERTS`.

Do not forward a port to this service on your router.

If a login is refused, correct the file and restart the container: the pause after a refused login ends with a restart.

**Update:** change `VERSION` and recreate the project. **Roll back:** set the old version again.

**Replace the MCP token:** delete `secrets/mcp_token`, run the setup script, copy the new file to the NAS, restart the container and update the clients.

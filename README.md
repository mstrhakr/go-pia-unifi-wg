# go-pia-unifi-wg

Lightweight, single-binary **Go** daemon (zero external dependencies, `FROM scratch` Docker image) that provisions **Private Internet Access (PIA)** WireGuard credentials, pushes them to a **UniFi UDM Pro / UniFi OS** WireGuard VPN Client, and monitors the tunnel to self-heal drops and rotate keys before PIA's ~24-hour token expiration.

No Node.js, curl, or shell scripts required.

## Features

- **Pure Go stdlib** — X25519 keygen via `crypto/ecdh`, embedded PIA RSA-4096 CA certificate via `//go:embed`, custom `DialContext` connect-to (`<ip>:1337` with TLS `ServerName: <cn>`), zero third-party Go modules.
- **Strict UniFi TLS pinning** — pin the UDM Pro's self-signed leaf certificate by SHA-256 fingerprint (`UNIFI_CERT_SHA256`) or PEM file (`UNIFI_CA_CERT_PATH`, supporting both leaf certs and private CAs). Never disables verification globally.
- **Safe row patching** — supports both `file` (uploaded `.conf`) and `manual` UniFi WireGuard client modes, preserves unrelated routing/policy fields, refuses to overwrite masked secrets (e.g. PSK), and verifies echoed fields after `PUT`.
- **Two-ticker watchdog** — polls `/v2/api/site/{site}/vpn/connections` on a health interval (triggering self-heal rotation after consecutive failures, plus optional `rx_bytes` staleness checks when firmware provides counters) and proactively rotates keys before the 24h expiration.
- **Built-in diagnostics & dry run** — `-diagnose` probes your console certificate, validates your local API key, and prints redacted `networkconf` and `vpn/connections` fields. `-once -dry-run` tests PIA provisioning and prints redacted diffs without modifying UniFi.
- **Minimal embedded dashboard** — lightweight server-rendered HTML + self-hosted `htmx` status page with `/healthz` JSON and a CSRF-protected **Rotate Now** button.

## Quick Start (GHCR / Unraid / Docker Compose)

Keep the container on your **normal LAN network** so a VPN kill-switch never isolates it from the UDM Pro or PIA API.

### 1. Generate a bootstrap WireGuard `.conf` & upload it to UniFi
```bash
docker run --rm ghcr.io/mstrhakr/go-pia-unifi-wg:latest -init-conf > PIA-bootstrap.conf
```
Upload `PIA-bootstrap.conf` under **UniFi Network → Settings → VPN → VPN Client → Create New → WireGuard (File)** and give it a clear name (e.g., `PIA WireGuard`). The container replaces the placeholder keys and endpoint on its first sync.

### 2. List available PIA WireGuard regions (optional)
```bash
docker run --rm ghcr.io/mstrhakr/go-pia-unifi-wg:latest -list-regions
```

### 3. Create a local UniFi API key & inspect your UDM Pro cert
In UniFi OS, go to **Settings → Control Plane → Integrations** and create a local API key. (A Site Manager key from `unifi.ui.com` will return `401 Unauthorized`.)

```bash
cp .env.example .env
# Edit .env with UNIFI_URL and UNIFI_API_KEY, then run:
docker run --rm --env-file .env ghcr.io/mstrhakr/go-pia-unifi-wg:latest -diagnose
```
Copy the printed `UNIFI_CERT_SHA256` into `.env` and re-run `-diagnose` to verify your API key and inspect your WireGuard VPN Client row (`file` or `manual` mode) and `vpn/connections` fields.

### 4. Dry-run a rotation & start the daemon
```bash
docker run --rm --env-file .env ghcr.io/mstrhakr/go-pia-unifi-wg:latest -once -dry-run
docker compose up -d
```
The status dashboard listens on `http://127.0.0.1:8080` (configurable via `APP_PORT`).

**Unraid:** An importable Docker template is available at [`deploy/unraid/my-go-pia-unifi-wg.xml`](deploy/unraid/my-go-pia-unifi-wg.xml).

## CLI Flags

| Flag | Description |
| --- | --- |
| `-init-conf` | Print a valid throwaway WireGuard `.conf` (fresh X25519 keys) for manual/offline UniFi client upload. |
| `-init-client` | Create a new `file`-mode WireGuard VPN client on UniFi populated with live PIA credentials (supports `-dry-run`). |
| `-list-regions` | Fetch and print PIA's live WireGuard region IDs, names, countries, and server counts. |
| `-diagnose` | Probe TLS cert, verify `X-API-KEY`, list redacted WireGuard clients and `vpn/connections` fields. |
| `-once` | Run a single provisioning + update cycle and exit. |
| `-dry-run` | With `-once` or `-init-client`, register with PIA and print redacted UniFi changes without writing. |
| `-healthcheck` | Query local `/healthz` endpoint (used by Docker `HEALTHCHECK`). |
| `-version` | Print build version, commit, and date. |

## Guided Web Setup Wizard

If you start the container with no PIA/UniFi environment variables set, it automatically opens a 3-step **Setup Wizard** on `http://127.0.0.1:8080`:

1. **UniFi & TLS:** Probe your console's TLS certificate, verify its SHA-256 fingerprint, and test your local `X-API-KEY`.
2. **PIA & Regions:** Verify your PIA credentials and pick one or more WireGuard regions from the live server list.
3. **Client & Save/Export:** Choose a discovered WireGuard client, **create a new `file`-mode client directly on UniFi** (no throwaway `.conf` upload needed — remember to attach Policy-Based Routes afterward), optionally configure webhook notifications, and either:
   - **Save & Start Watchdog** (when a writable `/config` volume is mounted) — writes `config.json` with mode `0600` and transitions straight into active watchdog mode without restarting, or
   - **Generate `.env` / Compose Export** (when running `read_only: true` with no volume mount) — copies all non-secret values with placeholders for secrets so credentials are never echoed in HTML or logs.

Once configured, the wizard automatically locks itself and all `/setup/*` endpoints return `404 Not Found`. Explicit environment variables (including `*_FILE` secrets) always override values loaded from `CONFIG_FILE`.

## Environment Variables

Secrets also support Docker-secret `*_FILE` variants: `PIA_USERNAME_FILE`, `PIA_PASSWORD_FILE`, `UNIFI_API_KEY_FILE`.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_FILE` | No | `/config/config.json` | Optional JSON config file written by the Setup Wizard and loaded behind explicit env vars. |
| `PIA_USERNAME` | Yes | — | PIA username (starts with `p`). |
| `PIA_PASSWORD` | Yes | — | PIA password. |
| `PIA_REGION` | Yes | — | Comma-separated PIA region IDs (e.g. `us_east,us_new_york`). |
| `PIA_DNS` | No | `10.0.0.243` | Override IPv4 DNS list. Unset preserves existing DNS in `file`-mode rows. |
| `UNIFI_URL` | Yes | — | Console HTTPS origin (e.g. `https://192.168.1.1`). |
| `UNIFI_API_KEY` | Yes | — | Local UniFi API key (`X-API-KEY`). |
| `UNIFI_SITE` | No | `default` | UniFi site identifier. |
| `UNIFI_VPN_CLIENT` | Yes | — | Target WireGuard VPN client exact `name` or `_id`. |
| `UNIFI_AUTO_CREATE_CLIENT` | No | `false` | Opt-in: automatically create a `file`-mode WireGuard VPN client if `UNIFI_VPN_CLIENT` is missing. |
| `UNIFI_CERT_SHA256` | Recommended | — | Pinned leaf certificate SHA-256 fingerprint. |
| `UNIFI_CA_CERT_PATH` | Optional | — | Path to PEM file containing pinned leaf cert or private CA. |
| `UNIFI_SELF_HOSTED` | No | `false` | Set `true` for standalone self-hosted Network controllers (omits `/proxy/network`). |
| `HEALTH_INTERVAL` | No | `2m` | Tunnel status poll interval (min `15s`). |
| `FAILURE_THRESHOLD` | No | `3` | Consecutive unhealthy checks before self-heal rotation. |
| `REFRESH_INTERVAL` | No | `18h` | Proactive rotation interval before PIA's ~24h expiry (min `1h`). |
| `ROTATION_COOLDOWN` | No | `5m` | Minimum wait between rotation attempts (min `10s`). |
| `ROTATE_VERIFY_TIMEOUT` | No | `25s` | Post-rotation handshake verification window before failing over (`0s` disables, min `5s`). |
| `STALE_RX_THRESHOLD` | No | `0s` | Optional zombie check when `rx_bytes` is exposed by firmware (`0s` disables, min `1m`). |
| `SYNC_ON_STARTUP` | No | `false` | Trigger a rotation immediately on startup. |
| `NOTIFY_URL` | No | — | Optional webhook URL (`ntfy`, Discord, Gotify, Pushover, or generic JSON). Supports `NOTIFY_URL_FILE`. |
| `NOTIFY_FORMAT` | No | `auto` | Payload format: `auto`, `generic`, `discord`, `ntfy`, `gotify`, or `pushover`. |
| `NOTIFY_COOLDOWN` | No | `30m` | Minimum interval between duplicate failure alerts (`0s` disables deduplication). |
| `HTTP_TIMEOUT` | No | `20s` | HTTP request timeout (min `5s`). |
| `APP_ADDR` | No | `:8080` | Bind address for status UI and `/healthz`. |
| `APP_LOG_LEVEL` | No | `info` | JSON log level (`debug`, `info`, `warn`, `error`). |

## Development

```bash
make check         # gofmt, go vet, race tests, go build
make docker-build  # build minimal scratch image
```

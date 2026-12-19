# CrowdSec Map

CrowdSec Map is a small Docker web app that visualizes CrowdSec alerts and decisions on a live world map. It shows attack origins, active bans, countries, source IPs, scenarios, and a compact timeline for recent activity.

> See where your CrowdSec detections come from, spot patterns at a glance, and investigate a suspicious IP without leaving your dashboard.

## Video demos

This recording uses live CrowdSec alert data. The protected target IP is masked.

- [60-second silent demo](docs/demo-assets/crowdsec-map-live-demo-masked.mov)

![CrowdSec Map dashboard](docs/images/crowdsec-map-dashboard.png)

## Run it in minutes

Use the published image with Docker Compose:

```bash
curl -O https://raw.githubusercontent.com/ZenCodingHub/crowdsec-map/main/docker-compose.image.yml
docker compose -f docker-compose.image.yml up -d
```

Then open `http://localhost:8088`. Configure LAPI credentials or the `cscli` fallback as described below to display your own CrowdSec data.

**Made for self-hosted CrowdSec deployments:** Docker, Proxmox/LXC, Unraid, and Home Assistant dashboards.

> [!IMPORTANT]
> **Unofficial community project:** CrowdSec Map is an independent project and is not an official CrowdSec product, service, or solution. It is not developed, maintained, endorsed, or supported by CrowdSec. CrowdSec and related names or marks belong to their respective owners.

## Quick Start

For the published image:

```bash
curl -O https://raw.githubusercontent.com/ZenCodingHub/crowdsec-map/main/docker-compose.image.yml
docker compose -f docker-compose.image.yml up -d
```

For a local build or an existing Proxmox/LXC deployment:

```bash
docker compose up -d --build
```

Enable the local pre-commit checks before contributing:

```bash
make install-hooks
```

The hook runs `cargo check --bin crowdsec_map` and `pnpm build` before each commit.

Open the dashboard:

```text
http://localhost:8088
```

When the work is approved, merge `dev` into `main` and deploy `main` normally
on port `8088`.

## How it works

CrowdSec Map is a single web service: the Rust backend reads CrowdSec data and
serves the built frontend. It stores alert history, cached decisions, and
optional CTI results in the persistent `/app/data` volume. The browser talks to
the backend under `/api`; it does not connect directly to CrowdSec.

There are three independent integration paths:

1. **LAPI alerts:** the recommended source for the Live map. The service logs
   in to `/v1/watchers/login` with `LAPI_LOGIN` and `LAPI_PASSWORD`, then reads
   alerts from LAPI.
2. **`cscli` fallback:** in `auto` mode, the service runs the configured
   `CSCLI_COMMAND` inside `CROWDSEC_CONTAINER` when LAPI alerts are unavailable.
   This requires the read-only Docker socket mount. It is also used as the
   fallback for decisions when LAPI decisions are not configured or fail.
3. **LAPI decisions:** the Decisions view uses `LAPI_API_KEY` as a bouncer key
   for `/v1/decisions`. Decisions are enforcement records, not attack alerts,
   so they are kept out of the Live map timeline and Recorded History.

If no live source is available, `auto` displays the built-in demo data and marks
the warning in the UI. `demo` (also accepted as the legacy
`demo-snapshot`) is the explicit non-live mode. The published image includes
one fixture at `demo-data/demo-snapshot.json`, containing alerts, decisions,
and Protection metrics for the demo views.

## Deployment options

All deployment options run the same container and expose port `8088`:

- **Published Docker image:** use `docker-compose.image.yml` and
  `ghcr.io/ZenCodingHub/crowdsec-map:latest`. This is the simplest option for a
  normal Docker host.
- **Build locally:** use `docker-compose.yml` with `docker compose up -d
  --build`. This is useful for source changes and local or Proxmox/LXC Docker
  installations. CrowdSec must be reachable at `LAPI_URL`, and both services
  must share a Docker network when using a container hostname such as
  `crowdsec`.
- **Unraid:** create a container from the published image and copy the
  environment variables and volume mappings from `docker-compose.image.yml`.
  Add the Docker socket only when using the `cscli` fallback or `cscli`
  decisions fallback.
- **Home Assistant:** run the container on a reachable Docker host, then embed
  `http://<host>:8088` in Home Assistant. The app is not a Home Assistant add-on.

## Data Sources

The Live map uses `LAPI alerts` as its primary source. In `Auto` mode it falls back to `cscli` and finally to `Sample` if LAPI is unavailable. Enforcement decisions are intentionally separated into the paginated `Decisions` view because blocklists are not detected attacks.

## Dashboard Features

- Toolbar source selection.
- Toolbar refresh interval selection: `30s`, `1min`, `5min`, `30min`.
- Browser-persisted interval, filters, ranking panel selections, home location, and timeline row count.
- `Active Bans` metric in the top-left summary area.
- Ranking panels for `Countries`, `IPs`, `Scenarios`, and `Bans`.
- Search and live filters for source IP, ASN, country, scenario, decision origin, and alert age.
- Filter-aware attack activity chart and recent security event table.
- Inline event detail drawer with a direct path into full IP investigation.
- Delete decisions or allowlist an IP permanently, for 15 minutes, 1 hour, or 24 hours when actions are explicitly enabled.
- Ban lifecycle labels (`Deleted`, `Expired`, or `Ended`) persisted for 30 days.
- Active banned IP list with remaining ban duration.
- Timeline grouped by source IP and minute, expandable up to three rows.
- Cached and server-paginated `Decisions` view with persistent search and decision-origin filters.
- CrowdSec allowlist browser with entry removal and `cs_map_allow` management.
- Bouncer status monitoring with stale/never-pulled warnings and safe cleanup of stale `crowdsec-map@...` registrations.
- Settings diagnostics for LAPI, Docker, bouncers, investigation logs, data persistence, and action protection.
- Hide internal/private IPs and configure a browser-local home location.
- IP Investigation panel inspired by `csfind`: on-demand log hit counts, 403 counts, sampled log lines, and a paginated `See all` log view with search, filter, and sorting.
- Optional Protection view: derives request volume, HTTP 403/429 blocks, hostname rankings, and a time trend directly from Zoraxy access logs. It does not require Grafana, Prometheus, or an exporter.

## CrowdSec management

The dashboard is read-only by default. Set `ACTIONS_ENABLED=true` to expose decision deletion and allowlist changes. Protect these actions with `AUTH_USER` and `AUTH_PASSWORD` (Basic auth), `AUTH_TOKEN` for API clients, or a trusted reverse proxy. `AUTH_SCOPE=actions` protects only write requests; `AUTH_SCOPE=all` protects the entire dashboard.

Allowlist management and bouncer monitoring use native `cscli allowlists` and `cscli bouncers` commands in the CrowdSec container. They require CrowdSec 1.6.8+, `CROWDSEC_CONTAINER`, and the optional Docker socket mount. Mounting the Docker socket grants root-equivalent host control to a compromised application; keep it disabled unless these features are needed.

```yaml
environment:
  ACTIONS_ENABLED: "true"
  AUTH_USER: "admin"
  AUTH_PASSWORD: "change-me"
  CROWDSEC_CONTAINER: "crowdsec"
  BOUNCER_STALE_MINUTES: "10"
volumes:
  - /var/run/docker.sock:/var/run/docker.sock:ro
```

The runtime runs as UID 65532. If the Docker socket is mounted, add its host GID to the service with Compose `group_add` so that the non-root process can read it.

### Troubleshooting data and Docker socket permissions

The image runs as UID/GID `65532:65532`. A bind mount hides the permissions
of the image's `/app/data` directory, so an existing host directory must be
writable by that UID. For a dedicated `./crowdsec-map-data:/app/data` bind
mount, run the following from the directory containing the Compose file:

```bash
mkdir -p ./crowdsec-map-data
ls -ldn ./crowdsec-map-data
sudo -A chown -R 65532:65532 ./crowdsec-map-data
sudo -A chmod -R u+rwX ./crowdsec-map-data
```

Only change ownership recursively if this directory is dedicated to CrowdSec
Map; it also changes ownership of existing history and cache files. Alternatively,
use the named `crowdsec-map-data` volume in the supplied Compose files for a
fresh installation. An existing bind mount's data is not automatically migrated
to a named volume. Rootless Docker, user-namespace remapping, or SELinux may
require additional host-specific permission or labeling changes.

For Docker-backed features, confirm that the daemon is running (`docker info`)
and the mounted socket is the daemon's actual Unix socket. With the standard
socket, add the following to the `crowdsec-map` service, alongside its existing
`volumes` and `environment` sections:

```yaml
group_add:
  - "${DOCKER_GID:?Set DOCKER_GID to the Docker socket group ID}"
```

Set the GID and recreate the service from the same shell:

```bash
export DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"
docker compose up -d --force-recreate crowdsec-map
docker compose logs --tail=100 crowdsec-map
```

If using a different Compose filename, include its `-f` option in both Compose
commands. The group must have read/write access to the socket; a `:ro` socket
mount does not restrict Docker API operations or remove their root-equivalent
security risk. If the socket is unnecessary, remove the mount and use LAPI.

## Source Option A: LAPI Alerts (Primary)

Alerts are ideal for the map because CrowdSec often includes `source.latitude`, `source.longitude`, `source.cn`, and `source.as_name`.

### Create LAPI watcher credentials

`LAPI_LOGIN` and `LAPI_PASSWORD` are a CrowdSec **machine/watcher** credential,
not the bouncer key used by the Decisions view. Create them once with
`cscli machines add crowdsec-map -f /etc/crowdsec/crowdsec-map.yaml --auto`. The command prints the login and password; save both in
your local `.env` file.

When `cscli` is installed on the host that runs CrowdSec LAPI:

```bash
sudo cscli machines add crowdsec-map --auto -f /etc/crowdsec/crowdsec-map.yaml 
```

When CrowdSec runs in a Docker container:

```bash
docker exec -it crowdsec cscli machines add crowdsec-map --auto -f /etc/crowdsec/crowdsec-map.yaml 
```

Replace `crowdsec` with the actual CrowdSec container name. Run the command on
the CrowdSec LAPI host or in its container, not in the CrowdSec Map container.
The `--auto` option generates the password for you. If your installed `cscli`
does not support it, run `cscli machines add crowdsec-map`, choose a password,
and use that password as `LAPI_PASSWORD`.

Put the resulting values in `.env` next to the Compose file:

Example:

```yaml
environment:
  DATA_SOURCE: "lapi-alerts"
  LAPI_URL: "http://crowdsec:8080"
  LAPI_LOGIN: "crowdsec-map"
  LAPI_PASSWORD: "your-password"
```

## Source Option B: `cscli` Fallback

In `Auto` mode, CrowdSec Map uses `cscli` only when LAPI Alerts cannot be loaded. This requires access to the Docker socket and a CrowdSec container that can run `cscli alerts list -o json`:

```yaml
environment:
  DATA_SOURCE: "auto"
  CROWDSEC_CONTAINER: "crowdsec"
  CSCLI_COMMAND: "cscli alerts list -o json --limit 0"
volumes:
  - /var/run/docker.sock:/var/run/docker.sock:ro
```

Check the fallback command manually:

```bash
docker exec crowdsec cscli alerts list -o json --limit 5
```

## Decisions View

The dedicated Decisions view uses the configured LAPI bouncer key against
`/v1/decisions`. Decisions can include large Community and third-party
blocklists, so they are cached and paginated separately from alerts. They never
enter the attack Timeline or Recorded History.

```yaml
environment:
  LAPI_URL: "http://crowdsec:8080"
  LAPI_API_KEY: "your-bouncer-key"
```

## Configure CrowdSec access

Use the watcher credential from the command above for alerts. Create a separate
bouncer key for the Decisions view if you want decisions from LAPI:

```bash
sudo cscli bouncers add crowdsec-map
```

For Docker-based CrowdSec, run the equivalent command inside the container:

```bash
docker exec -it crowdsec cscli bouncers add crowdsec-map
```

Put the printed key in `LAPI_API_KEY`. Keep all credentials in a local `.env`
file and do not commit it. If you do not want to create or expose LAPI
credentials, use `DATA_SOURCE=cscli` or `DATA_SOURCE=auto` with the read-only
Docker socket and the required container settings. See the [setup guide](docs/setup-assistant.md)
for log mounts and verification steps.

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `PORT` | Web/API port inside the container; default `8088` |
| `DATA_SOURCE` | Source mode: `auto`, `lapi-alerts`, `cscli`, or `demo`; default `auto` |
| `DEMO_MODE` | Use demo data for decisions and suppress live bans; default `false` |
| `REFRESH_SECONDS` | Live dashboard refresh interval in seconds; default `30` |
| `ATTACKS_CACHE_SECONDS` | Live response cache duration; default `5` |
| `PROTECTION_REFRESH_SECONDS` | Protection aggregate refresh interval in seconds; default `3600` |
| `STATIC_DIR` | Built frontend directory; default `dist` |
| `CROWDSEC_CONTAINER` | Container used for `docker exec ... cscli` |
| `CSCLI_COMMAND` | Alert command run in the CrowdSec container; default `cscli alerts list -o json --limit 0` |
| `ACTIONS_ENABLED` | Enable decision deletion and allowlist changes; default `false` |
| `AUTH_USER` / `AUTH_PASSWORD` | Basic authentication credentials for the dashboard or action endpoints |
| `AUTH_TOKEN` | Optional bearer token for protected API clients |
| `AUTH_SCOPE` | `actions` protects write endpoints; `all` protects the whole dashboard; default `all` |
| `BOUNCER_STALE_MINUTES` | Minutes without an API pull before a bouncer is warned; `0` disables stale warnings |
| `BOUNCER_CLEANUP` | Remove safely identified stale `crowdsec-map@...` bouncer leftovers at startup; default `true` |
| `BAN_TRACKER_FILE` | Persistent ban lifecycle state; default `data/ban-tracker.json` |
| `LAPI_LIMIT` | Maximum LAPI alert records; default `0` loads all records |
| `LAPI_URL` | CrowdSec LAPI URL; default `http://127.0.0.1:8080` |
| `LAPI_LOGIN` / `LAPI_PASSWORD` | Watcher/machine credentials created with `cscli machines add`; used for LAPI alerts |
| `LAPI_API_KEY` | Bouncer key created with `cscli bouncers add`; used for LAPI decisions |
| `LAPI_CREDENTIALS_FILE` | Credentials file path; default `data/lapi-credentials.json` |
| `DEMO_SNAPSHOT_FILE` | Unified demo fixture for alerts, decisions, and Protection; default `/app/demo-data/demo-snapshot.json` |
| `HISTORY_DATABASE_FILE` | Persistent SQLite history database; default `data/history.db` |
| `GEOIP_DATABASE_DIR` | Directory for downloaded `dbip-country.mmdb` and `dbip-asn.mmdb` files; default `/app/data` |
| `HISTORY_RETENTION_DAYS` | History retention window; default `90` |
| `CTI_API_KEY` | Optional CTI key for IP reputation checks |
| `CTI_API_URL` | CTI API base URL; default `https://cti.api.crowdsec.net/v2` |
| `CTI_CACHE_FILE` | Persistent CTI cache; default `data/cti-cache.json` |
| `CTI_CACHE_HOURS` | CTI cache duration; default `72` |
| `EMAIL_ENABLED` | Enable security-report email delivery; default `false` |
| `SMTP_HOST` / `EMAIL_SMTP_HOST` / `EMAIL_HOST` / `MAIL_HOST` | SMTP server hostname for report delivery |
| `SMTP_PORT` / `EMAIL_SMTP_PORT` / `EMAIL_PORT` / `MAIL_PORT` | SMTP port; default `587` |
| `SMTP_USERNAME` / `EMAIL_SMTP_USERNAME` / `EMAIL_USERNAME` / `MAIL_USERNAME` | SMTP username |
| `SMTP_PASSWORD` / `EMAIL_SMTP_PASSWORD` / `EMAIL_PASSWORD` / `MAIL_PASSWORD` | SMTP password |
| `SMTP_ENCRYPTION` / `EMAIL_SMTP_ENCRYPTION` / `EMAIL_ENCRYPTION` / `MAIL_ENCRYPTION` | SMTP security mode; accepted values are `STARTTLS` and `SSL`; any other value falls back to a non-TLS/plain connection and should only be used for local/testing SMTP setups |
| `EMAIL_FROM` / `SMTP_FROM` / `MAIL_FROM` | Sender address for security emails |
| `EMAIL_TO` / `SMTP_TO` / `EMAIL_RECIPIENT` / `MAIL_TO` | Primary recipient list, supports comma/semicolon/newline separated addresses |
| `EMAIL_TO_LIST` / `EMAIL_RECIPIENTS` / `SMTP_TO_LIST` | Alternate multi-recipient lists for report emails |
| `EMAIL_SUBJECT` / `SECURITY_REPORT_SUBJECT` | Subject template; supports `{{pub ip}}` and `{{date_range}}` |
| `CROWDSEC_MAP_DOMAIN` / `CROWDSEC_MAP_URL` / `MAP_DOMAIN` | Base URL used for public report links |
| `ACCESS_LOG_ENABLED` | Optional demo visit logging; default `false` |
| `ACCESS_LOG_FILE` | Visit log path; default `data/access-log.jsonl` |
| `ACCESS_LOG_RETENTION_DAYS` | Visit log retention; default `30` |
| `INVESTIGATION_LOG_PATHS` | Comma, semicolon, or newline-separated log paths/globs |
| `INVESTIGATION_MAX_LINES` | Sampled lines per investigation source; default `50` |
| `INVESTIGATION_TIMEOUT_MS` | Investigation and Protection scan timeout; default `30000` |
| `PROTECTION_LOG_PATHS` | Access-log paths/globs used by Protection |
| `HOME_LAT` / `HOME_LON` | Optional home pin coordinates (decimal degrees); overrides the home pin, which otherwise is looked up from the detected public IP via ipwho.is (falls back to a built-in default) |
| `LOG_LEVEL` | Tracing filter; default `info` |
| `REPORT_API_KEY` or `REPORT_TRIGGER_TOKEN` | API key to send email manually |

## Security report emails

When `EMAIL_ENABLED=true`, the backend sends a formatted security report email
for each detected public IP using the configured SMTP credentials and recipient
list. The sender, subject, and public link base URL are controlled with the
email-related environment variables above. The subject template supports the
placeholders `{{pub ip}}` and `{{date_range}}`. For `SMTP_ENCRYPTION`, use
`STARTTLS` for standard TLS upgrade on port 587 or `SSL` for implicit TLS on
port 465; any other value is rejected and report delivery fails.

Example:

```yaml
environment:
  EMAIL_ENABLED: "true"
  SMTP_HOST: "smtp.example.com"
  SMTP_PORT: "587"
  SMTP_USERNAME: "alerts@example.com"
  SMTP_PASSWORD: "secret"
  SMTP_ENCRYPTION: "STARTTLS"
  EMAIL_FROM: "security@example.com"
  EMAIL_TO: "ops@example.com, admin@example.com"
  EMAIL_SUBJECT: "Security Report for {{pub ip}} account: {{date_range}}"
  CROWDSEC_MAP_DOMAIN: "https://maps.example.com"
```

## History storage

Recorded alert history is stored in SQLite at `HISTORY_DATABASE_FILE`. The
database is initialized on startup and should be persisted through the supplied
`/app/data` volume. Records older than `HISTORY_RETENTION_DAYS` are removed
during history maintenance.

## IP Investigation

The IP detail overlay scans configured, read-only mounted log paths for the
selected IP and history window. This is the web-app equivalent of the original
`csfind` workflow: compare CrowdSec context with reverse proxy, MFA, Proxmox, or
other access logs.

Default investigation paths are:

```text
/var/log/zoraxy/*.log*
/opt/security-stack/zoraxy/config/log/*.log*
/opt/security-stack/authelia/config/authelia.log
/var/log/pveproxy/access.log
```

When CrowdSec Map runs in Docker, mount matching host paths into the container
read-only and use the paths visible inside the container. If no configured files
are readable, the UI shows a warning instead of failing the page.

## Docker Image, Unraid, and Home Assistant

The default `docker-compose.yml` builds the image locally and expects the
external `security-stack_proxy` Docker network. Create that network first, or
remove the network section when using another network.

The optional image Compose file uses:

```text
ghcr.io/ZenCodingHub/crowdsec-map:latest
```

Verify that the image is available to your Docker host before using it. The
Unraid guide describes a manual container setup; no Unraid template is tracked
in this checkout. Home Assistant embedding is covered by
[docs/home-assistant.md](docs/home-assistant.md).

## Local Development

The frontend scripts use `pnpm`:

```bash
cd frontend
pnpm install
pnpm dev
```

This starts Vite at `http://localhost:5173` and the Rust backend at
`http://localhost:8088`; Vite proxies `/api` requests to the backend. To run
the backend by itself:

```bash
cd backend
cargo run --bin server
```

Useful checks are `pnpm lint`, `pnpm build`, and `cargo check --bin server`.

## Notes

- If CrowdSec does not provide coordinates, the app uses the DB-IP country database when available.
- If `DATA_SOURCE=auto` cannot reach a real source, the app falls back to sample data and shows a warning in the timeline.
- Using `cscli` from a separate container requires Docker socket access. Use LAPI if you want to avoid mounting the Docker socket.

## License

CrowdSec Map is released under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE).

## Attribution

IP-to-country and ASN data provided by DB-IP.com.

The DB-IP IP to ASN Lite database is licensed under a Creative Commons Attribution 4.0 International License.

Used in accordance with the DB-IP Lite database licence.

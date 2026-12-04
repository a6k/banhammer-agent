# BanHammer Agent

Lightweight server agent that monitors Fail2Ban activity and serves a local REST API. Connects directly to the BanHammer macOS/iOS app, no central server required. Your data stays on your server.

## How it works

```
[Your Server]
  └── banhammer-agent (runs as dedicated user)
        ├── Monitors Fail2Ban logs and jails
        ├── Stores events in local SQLite database
        ├── Enriches IPs with geo-location data
        └── Serves HTTPS API + WebSocket for the BanHammer app
              ↑
[BanHammer macOS / iOS App] ← connects directly, no cloud relay
```

## Quick Start

### Automatic install (Debian, Ubuntu)

One command installs the agent, the service and the sudo rules, connects it to nginx and
prints what the app needs. It needs root, Fail2Ban, and an nginx server block that already
serves your domain over HTTPS with a valid certificate. The app rejects self-signed
certificates, so the agent always sits behind a reverse proxy.

```bash
curl -fsSL https://raw.githubusercontent.com/a6k/banhammer-agent/main/install.sh \
  | sudo bash -s -- --domain example.org --nginx
```

At the end it prints a URL and an API key. In the BanHammer app open Settings, Server, **+**,
and enter both. Running the command again updates the agent and keeps its configuration.

| Option | |
|---|---|
| `--domain NAME` | domain the agent is reachable under |
| `--nginx` | add the agent to the nginx server block of `--domain` (backup, `nginx -t`, rollback on failure) |
| `--server-id NAME` | name shown in the app (default: hostname) |
| `--geo-fallback` | allow the ip-api.com geo fallback (sends banned IPs unencrypted) |
| `--geolite2` | also install `geoip2` for a local GeoLite2 database (not hash-pinned) |
| `--require-pinned` | abort unless every dependency installs from the hash-pinned lock file |
| `--ref REF` | tag or branch to install (default: the highest version tag) |
| `--uninstall` | remove the agent, keep configuration and data; with `--purge` remove those too |

`BANHAMMER_API_KEY` and `BANHAMMER_PATH_PREFIX` reuse existing credentials on a new install.
`sudo` drops the environment: `sudo env BANHAMMER_API_KEY=... bash -s -- ...`.

Without `--nginx` the agent listens on `127.0.0.1:8443` only. Add the location block from
`/etc/nginx/snippets/banhammer.conf` to your proxy yourself, or see [Deployment](#deployment).

Show the values again at any time: `sudo banhammer-agent show-key --domain example.org`.

**Python 3.13** installs every dependency from the hash-pinned `requirements.lock`. On other
Python versions the installer warns and uses the unpinned dependencies from `pyproject.toml`.
The build backend (setuptools) is fetched from PyPI without a hash in both cases.

### Updating

Run the install command again. It installs the highest version tag, keeps `config.toml` and the
database, restarts the service and prints the URL and key again.

```bash
curl -fsSL https://raw.githubusercontent.com/a6k/banhammer-agent/main/install.sh \
  | sudo bash -s -- --domain example.org
```

Leave out `--nginx` unless the agent is not yet connected to your server block: without it nginx
is not touched. `--domain` is optional on an update; it makes the installer check the public URL.

An update:

- checks out the version tag and installs the dependencies from `requirements.lock`
- rewrites the sudo wrapper and replaces `/etc/sudoers.d/banhammer` with the single wrapper rule
- points `client_path` and `use_sudo` in the configuration at the wrapper and sets the file to
  `root:banhammer 0640`
- restarts the service and waits until it reports its jails

That also converts an install from before the wrapper (sudoers patterns like `set * unbanip *`) in
one run. Afterwards the agent reports the new version in `/api/v1/status`, and the BanHammer app
stops showing "Agent update recommended" for that server.

Before updating an older install:

- **Back up** `/etc/banhammer`, `/etc/sudoers.d/banhammer` and `/var/lib/banhammer`. The installer
  has no rollback for the sudoers file.
- **No manual edits in `/opt/banhammer-agent`.** The installer stops with "has local changes" if a
  tracked file was edited. Save your copy, then `git -C /opt/banhammer-agent checkout -- FILE`.
- **No quotes around switches.** `use_sudo` and `allow_http_fallback` must be `true` or `false`.
  From 0.4.1 the agent refuses to start with `use_sudo = "true"`.
- **Time zone.** From 0.4.1 the Fail2Ban log is read as the server's local time. On a server that
  is not set to UTC, new events shift against old ones.

The installed copy sits on a detached tag, so `git pull` does not update it, use the installer.
`--ref v0.4.0` installs an older tag instead of the newest one.

### Upgrading from 0.3.x to 0.4.x

Use the same command as for any [update](#updating). What is specific to 0.3.x:

- **sudo rules.** 0.3.x installs allow `fail2ban-client` through sudo with wildcard patterns such as
  `set * unbanip *`. A wildcard also matches spaces, so those patterns can be turned into a Fail2Ban
  action command that runs as root. One run of the installer replaces them with a rule for the sudo
  wrapper, which accepts only the seven calls the agent makes. This is the reason to upgrade.
- **A hand-patched `cli.py`.** Some 0.3.x installs carry a local edit of `src/banhammer/cli.py` (the
  server-location fix for the HTTP geo fallback). It has been part of the repository since 0.4.0, so
  discard the edit, otherwise the installer stops with "has local changes":
  `git -C /opt/banhammer-agent checkout -- src/banhammer/cli.py`
- **Location.** The installer manages `/opt/banhammer-agent`, `/etc/banhammer`, `/var/lib/banhammer` and
  the service `banhammer-agent`. An install in another folder is not updated in place.
- **Configuration and data stay.** The API key, the path prefix and the event history are kept, so the
  server keeps its entry in the app.
- **A systemd drop-in for the capabilities.** If you repaired the frozen-status problem of 0.3.x with a
  drop-in such as `banhammer-agent.service.d/10-sudo-caps.conf` (`CapabilityBoundingSet` with
  `CAP_SETUID` and `CAP_SETGID`), the unit that the installer writes already contains both. The
  drop-in does no harm and can be removed afterwards, then `systemctl daemon-reload`.
- **Jail names.** The wrapper accepts jail names of letters, digits, `_` and `-` (up to 64 characters,
  not starting with `-`). Names with a dot or a space are refused, the agent then cannot read or unban
  that jail. Every other name, for example `nginx-scan`, `roundcube-auth` or `vaultwarden-admin`, works.

Step by step, as run on a production mail and web server (nginx include already in place, so no
`--nginx`):

```bash
# 1. back up
B=/root/banhammer-backup-$(date +%Y%m%d-%H%M); sudo mkdir -p "$B"
sudo cp -a /etc/banhammer "$B"/etc-banhammer
sudo cp -a /etc/sudoers.d/banhammer "$B"/sudoers-banhammer
sudo cp -a /var/lib/banhammer "$B"/var-lib-banhammer
systemctl cat banhammer-agent | sudo tee "$B"/unit.txt >/dev/null

# 2. look for local edits in the checkout, discard them if they are the old cli.py patch
git -C /opt/banhammer-agent status --short --untracked-files=no
sudo git -C /opt/banhammer-agent checkout -- src/banhammer/cli.py

# 3. the switches must not have quotes
grep -E 'use_sudo|allow_http_fallback' /etc/banhammer/config.toml

# 4. update
curl -fsSL https://raw.githubusercontent.com/a6k/banhammer-agent/main/install.sh \
  | sudo bash -s -- --domain example.org
```

Check the result:

```bash
sudo cat /etc/sudoers.d/banhammer                    # one line, the wrapper
sudo systemctl status banhammer-agent                # active
curl -s -H "Authorization: Bearer YOUR_KEY" https://example.org/YOUR_PREFIX/api/v1/status
```

The status reports the new `version`. Both 0.4.0 and 0.4.1 are covered by one run, which installs the
newest tag.

### Manual install

```bash
git clone https://github.com/a6k/banhammer-agent.git
cd banhammer-agent
pip install -e .
sudo banhammer-agent init --use-sudo --fail2ban-client /usr/local/sbin/banhammer-f2b
```

`init` generates an API key and a random path prefix and writes `/etc/banhammer/config.toml`.
Show them with `sudo banhammer-agent show-key`.

Create the service user and the sudo wrapper:

```bash
sudo useradd -r -s /usr/sbin/nologin -d /var/lib/banhammer banhammer
sudo usermod -aG adm banhammer          # read access to /var/log/fail2ban.log
sudo chown -R banhammer:banhammer /var/lib/banhammer
sudo chown root:banhammer /etc/banhammer && sudo chmod 750 /etc/banhammer
sudo chown root:banhammer /etc/banhammer/config.toml && sudo chmod 640 /etc/banhammer/config.toml

# The wrapper is the only thing sudo may run. It accepts the seven calls the agent makes
# (status, status JAIL, get JAIL logpath|journalmatch, set JAIL unbanip|addignoreip|delignoreip IP)
# and refuses everything else. Patterns like "set * unbanip *" are not safe, see scripts/banhammer-f2b.
sudo sed -e '1s|.*|#!'"$(command -v python3)"' -I|' -e 's|@FAIL2BAN_CLIENT@|/usr/bin/fail2ban-client|' \
    scripts/banhammer-f2b | sudo tee /usr/local/sbin/banhammer-f2b >/dev/null
sudo chown root:root /usr/local/sbin/banhammer-f2b && sudo chmod 755 /usr/local/sbin/banhammer-f2b
echo 'banhammer ALL=(root) NOPASSWD: /usr/local/sbin/banhammer-f2b' | sudo tee /etc/sudoers.d/banhammer
sudo chmod 440 /etc/sudoers.d/banhammer && sudo visudo -cf /etc/sudoers.d/banhammer
```

Install it as a systemd service:

```bash
sudo cp systemd/banhammer-agent.service /etc/systemd/system/
sudo systemctl enable --now banhammer-agent
```

Or run it directly for testing (as root): `sudo banhammer-agent run`.

### Connect the app

Open the BanHammer app (macOS, iPhone or iPad), add your server with the URL (including the
path prefix) and the API key.

## Features

- **Live ban feed**: real-time ban/unban events from Fail2Ban logs. The agent remembers where it stopped reading (inode and position, in its database), so events written while it was stopped, restarted or updated are stored afterwards, also when the log was rotated in the meantime. After a long pause the backlog comes in at 500 events per second-long cycle and is not announced as live. The first start of a version with this feature begins at the end of the log, as before
- **Geo-IP enrichment**: automatic country/city lookup for banned IPs (GeoLite2 or ip-api.com fallback)
- **Timeline stats**: hourly ban aggregation for trend charts and heatmaps
- **Country stats**: ban counts by country for geographic analysis
- **Whitelist management**: add/remove IPs from the Fail2Ban ignore list. Fail2Ban keeps `addignoreip` only until it restarts, so the agent sets the whitelist again in every jail after it starts and then every `whitelist_sync_interval` seconds (default 600)
- **Bulk unban**: unban multiple IPs in one request
- **WebSocket real-time**: instant ban events via WebSocket, no polling delay
- **GeoLite2 auto-update**: with a `maxmind_license_key` the agent checks the database at start and then once a day, and downloads a new one when it is older than 30 days. After a failed download it tries again after an hour. A running agent loads the new file without a restart
- **Capability advertisement**: the app auto-detects supported features

## API

The agent serves a REST API on port 8443 (configurable). All endpoints are prefixed with a random path (e.g. `/x7k9m2p4q8w1`) generated during `init`. This makes the API invisible to port scanners.

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/{prefix}/api/v1/health` | No | Status check |
| GET | `/{prefix}/api/v1/status` | API-Key | Jail status, active bans, IPs, capabilities |
| GET | `/{prefix}/api/v1/events` | API-Key | Ban/unban events with geo data (paginated; `since_id=N` returns only events stored after id N) |
| GET | `/{prefix}/api/v1/stats` | API-Key | Top attackers (with first/last seen), bans by jail |
| GET | `/{prefix}/api/v1/stats/timeline` | API-Key | Hourly ban buckets (24h/7d/30d) |
| GET | `/{prefix}/api/v1/stats/countries` | API-Key | Ban counts aggregated by country |
| POST | `/{prefix}/api/v1/unban` | API-Key | Unban an IP from a jail |
| POST | `/{prefix}/api/v1/unban/bulk` | API-Key | Bulk unban (max 25 entries) |
| GET | `/{prefix}/api/v1/whitelist` | API-Key | List whitelisted IPs |
| POST | `/{prefix}/api/v1/whitelist` | API-Key | Add IP to whitelist (also unbans) |
| DELETE | `/{prefix}/api/v1/whitelist/{ip}` | API-Key | Remove IP from whitelist |
| WS | `/{prefix}/api/v1/ws` | Token | WebSocket for real-time events |

Auth header: `Authorization: Bearer bh_your_api_key`
WebSocket auth: `Authorization: Bearer bh_your_api_key` (same header as REST; query parameter `?token=KEY` still accepted for backwards compatibility)

`/status` reports the agent's `version` and its `capabilities` (for example `geo`, `timeline`,
`whitelist`, `websocket`). The unauthenticated `/health` endpoint reveals neither.

## Versioning

Releases follow `MAJOR.MINOR.PATCH` and are marked as git tags `vMAJOR.MINOR.PATCH`.
The version lives in one place, `src/banhammer/__init__.py`, and `pyproject.toml` reads it from
there. The agent reports exactly that value, so it is correct after every
[update](#updating) without extra steps.

The BanHammer app compares the version an agent reports with the highest version tag of a
repository. That repository defaults to this one and can be changed in the app's settings, so a
fork with its own tags works the same way. It also checks that the agent reports the capabilities
the app relies on.

To publish a release:

```bash
# 1. raise __version__ in src/banhammer/__init__.py, commit
git tag vX.Y.Z
git push origin main --tags
```

A tag is enough. A GitHub release object is optional and only adds release notes. The installer
script comes from `main`, the agent source from the newest tag: if a change to `install.sh` needs
files that are new, push the tag after the commit that adds them.

## Deployment

### Behind Nginx (recommended)

The agent listens on localhost:8443. Use a location block on an existing domain, no extra subdomain needed, no trace in DNS:

```nginx
# Add to an existing server block (e.g. your mail or web server)
location /x7k9m2p4q8w1/ {
    proxy_pass http://127.0.0.1:8443/x7k9m2p4q8w1/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    # WebSocket support
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";

    # Keep WebSocket connections alive (default 60s would drop idle connections)
    proxy_read_timeout 86400;
    proxy_send_timeout 86400;
}

```

Replace `x7k9m2p4q8w1` with the `path_prefix` from your config. The app URL becomes `https://your-existing-domain.com/x7k9m2p4q8w1`.

### Cloudflare

**Do not proxy the agent endpoint through Cloudflare's orange-cloud.** Cloudflare forces HTTP/2 on proxied connections, but WebSocket over HTTP/2 (RFC 8441) is not supported by iOS `URLSessionWebSocketTask`, so the connection silently fails with a 404. The BanHammer app will fall back to polling instead of receiving live events.

**Workaround:** Create a dedicated DNS subdomain for the agent and set it to **grey-cloud** (DNS-only, no proxy):

```
agent.yourdomain.com  →  your-server-ip  (grey cloud, DNS only)
```

Add a separate nginx `server` block for this subdomain with a Let's Encrypt certificate:

```nginx
server {
    listen 443 ssl;
    server_name agent.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/agent.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/agent.yourdomain.com/privkey.pem;

    location /x7k9m2p4q8w1/ {
        proxy_pass http://127.0.0.1:8443/x7k9m2p4q8w1/;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 86400;
        proxy_send_timeout 86400;
    }
}
```

Your main domain (`yourdomain.com`) can keep the orange-cloud proxy. Only the agent subdomain needs to bypass Cloudflare.

### Direct HTTPS (no Nginx)

```toml
[api]
bind = "0.0.0.0"
port = 8443
tls_cert = "/etc/banhammer/cert.pem"
tls_key = "/etc/banhammer/key.pem"
```

## GeoIP Setup

For IP-to-location enrichment (map pins, country stats):

### Option A: GeoLite2 local database (recommended, private)

1. Create a free [MaxMind account](https://www.maxmind.com/en/geolite2/signup)
2. Download `GeoLite2-City.mmdb`
3. Place it at `/var/lib/banhammer/GeoLite2-City.mmdb`
4. Add to config:

```toml
[geo]
geoip_db_path = "/var/lib/banhammer/GeoLite2-City.mmdb"
```

### Auto-Update (recommended)

Add your MaxMind license key to enable automatic updates when the DB is older than 30 days:

```toml
[geo]
geoip_db_path = "/var/lib/banhammer/GeoLite2-City.mmdb"
maxmind_license_key = "your_key_here"
```

The agent checks the DB age at startup and downloads a fresh copy automatically. You can also trigger a manual update:

```bash
banhammer-agent update-geodb
```

### Option B: ip-api.com fallback (simple, but sends IPs in plaintext)

```toml
[geo]
allow_http_fallback = true
```

> **Security note:** This sends banned IPs to ip-api.com over plaintext HTTP. Only enable if you accept the privacy trade-off.

### Backfill existing events

```bash
banhammer-agent backfill-geo
```

This enriches all existing events that don't have geo data yet.

## Configuration

See [config.example.toml](config.example.toml) for all options.

```toml
[api]
bind = "127.0.0.1"         # Use "0.0.0.0" for direct access (requires TLS)
port = 8443
api_key = "bh_..."          # Generated by 'banhammer-agent init'
path_prefix = "/x7k9m2p4q8w1"  # Random, generated by init

[agent]
server_id = "my-server"    # Default: hostname
poll_interval = 60          # Seconds between Fail2Ban polls
whitelist_sync_interval = 600   # Seconds between setting the whitelist in Fail2Ban again

[fail2ban]
log_path = "/var/log/fail2ban.log"
client_path = "/usr/local/sbin/banhammer-f2b"   # the installer sets the sudo wrapper here
use_sudo = true             # Required when running as non-root user, no quotes

[storage]
db_path = "/var/lib/banhammer/banhammer.db"
retention_days = 90         # Auto-delete old events

[geo]
# geoip_db_path = "/var/lib/banhammer/GeoLite2-City.mmdb"
# maxmind_license_key = "your_key"  # enables auto-update
# allow_http_fallback = false   # true or false, no quotes
```

## CLI

| Command | Description |
|---------|-------------|
| `banhammer-agent init` | Generate config and API key |
| `banhammer-agent show-key` | Show the API key and path prefix the app needs (`--domain`, `--field`) |
| `banhammer-agent run` | Start monitoring + API server |
| `banhammer-agent status` | Show local DB stats and API status |
| `banhammer-agent backfill-geo` | Enrich existing events with geo data |
| `banhammer-agent update-geodb` | Download/update GeoLite2 database |

## Security

The agent has been through 14 security audits; the macOS/iOS app through 32. Key hardening:

- Runs as dedicated `banhammer` user (not root)
- sudo may run exactly one program, a wrapper with an allow-list of seven `fail2ban-client` calls
- Configuration is `root:banhammer 0640`: the service can read it but not replace it
- API key and license key are kept out of the journal
- API key with constant-time comparison (`hmac.compare_digest`)
- TLS enforced for non-loopback binds
- Random path prefix (obscurity layer on top of auth)
- Rate limiting (10 req/s per IP), also on the WebSocket endpoint
- All subprocess calls use list form (no shell injection)
- All SQL parameterized (no SQL injection)
- IP and jail name validation at every boundary
- Log paths validated and restricted to `/var/log/`
- GeoIP HTTP fallback is opt-in with security warning
- WebSocket token via `Authorization: Bearer` header, constant-time comparison
- GeoLite2 download integrity verified via SHA256 checksum
- WebSocket status broadcasts strip raw syslog lines (data minimization)
- SQLite queries bounded with LIMIT; blocking DB calls wrapped in asyncio.to_thread
- GeoLite2 tar extraction path verified via realpath() before move
- Dependencies pinned with hashes in `requirements.lock`

## Requirements

- Python >= 3.10
- Fail2Ban installed and running
- Dedicated `banhammer` user, allowed to run only the sudo wrapper `banhammer-f2b`

## License

MIT

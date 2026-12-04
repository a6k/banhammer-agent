#!/usr/bin/env bash
#
# BanHammer Agent: install, update and uninstall.
#
#   curl -fsSL https://raw.githubusercontent.com/a6k/banhammer-agent/main/install.sh \
#     | sudo bash -s -- --domain example.org --nginx
#
# Needs root, Debian or Ubuntu with systemd, Fail2Ban and (for --nginx) an nginx
# server block that already serves your domain over HTTPS. The app only talks to
# HTTPS endpoints with a valid certificate, a self-signed one is rejected.
#
# Running it again updates an existing installation and keeps its configuration.
#
# Options
#   --domain NAME      domain the agent is reachable under, used for the URL and for nginx
#   --nginx            add the agent to the nginx server block of --domain
#   --vhost FILE       nginx file to edit instead of searching for the server block
#   --server-id NAME   name shown in the app (default: hostname)
#   --geo-fallback     allow the ip-api.com geo fallback (sends banned IPs unencrypted)
#   --geolite2         also install geoip2 for a local GeoLite2 database (not hash-pinned)
#   --require-pinned   abort unless every dependency can be installed from the hash-pinned lock file
#   --ref REF          tag or branch to install (default: the highest version tag)
#   --uninstall        remove the agent, keep its configuration and data
#   --purge            with --uninstall: also remove configuration, data and the user
#   --help
#
# Environment
#   BANHAMMER_API_KEY, BANHAMMER_PATH_PREFIX   reuse existing credentials on a new install
#   BANHAMMER_REPO, BANHAMMER_REF              install from a fork or a specific ref
#   sudo drops the environment, pass it with:  sudo env BANHAMMER_API_KEY=... bash
#
# The whole script is wrapped in main() and only runs on its last line, so a download
# that breaks off halfway does nothing.

set -euo pipefail

main() {
  exec </dev/null
  umask 022

  local REPO="${BANHAMMER_REPO:-https://github.com/a6k/banhammer-agent.git}"
  local REF="${BANHAMMER_REF:-}"
  local APP_DIR=/opt/banhammer-agent
  local CONF_DIR=/etc/banhammer
  local DATA_DIR=/var/lib/banhammer
  local SERVICE=banhammer-agent
  local SVC_USER=banhammer
  local SUDOERS_FILE=/etc/sudoers.d/banhammer
  local NGINX_SNIPPET=/etc/nginx/snippets/banhammer.conf
  local PORT=8443
  local WRAPPER=/usr/local/sbin/banhammer-f2b

  local DOMAIN="" WANT_NGINX=0 VHOST="" SERVER_ID="" GEO_FALLBACK=0 UNINSTALL=0 PURGE=0
  local REQUIRE_PINNED=0 GEOLITE2=0

  say()  { printf '==> %s\n' "$*"; }
  warn() { printf 'warning: %s\n' "$*" >&2; }
  die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
  have() { command -v "$1" >/dev/null 2>&1; }
  git_app() { git -c safe.directory="$APP_DIR" -C "$APP_DIR" "$@"; }

  usage() {
    cat <<'EOF'
BanHammer Agent installer. Run as root.

  --domain NAME      domain the agent is reachable under (URL and nginx)
  --nginx            add the agent to the nginx server block of --domain
  --vhost FILE       nginx file to edit instead of searching for the server block
  --server-id NAME   name shown in the app (default: hostname)
  --geo-fallback     allow the ip-api.com geo fallback (sends banned IPs unencrypted)
  --geolite2         also install geoip2 for a local GeoLite2 database (not hash-pinned)
  --require-pinned   abort unless every dependency can be installed from the hash-pinned lock file
  --ref REF          tag or branch to install (default: the highest version tag)
  --uninstall        remove the agent, keep its configuration and data
  --purge            with --uninstall: also remove configuration, data and the user

Environment: BANHAMMER_API_KEY and BANHAMMER_PATH_PREFIX reuse existing credentials,
BANHAMMER_REPO and BANHAMMER_REF install from a fork or a specific ref.
sudo drops the environment, pass it with: sudo env BANHAMMER_API_KEY=... bash
EOF
  }

  while [ $# -gt 0 ]; do
    case "$1" in
      --domain)       DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
      --nginx)        WANT_NGINX=1; shift ;;
      --vhost)        VHOST="${2:?--vhost needs a value}"; shift 2 ;;
      --server-id)    SERVER_ID="${2:?--server-id needs a value}"; shift 2 ;;
      --geo-fallback) GEO_FALLBACK=1; shift ;;
      --geolite2)     GEOLITE2=1; shift ;;
      --require-pinned) REQUIRE_PINNED=1; shift ;;
      --ref)          REF="${2:?--ref needs a value}"; shift 2 ;;
      --uninstall)    UNINSTALL=1; shift ;;
      --purge)        PURGE=1; shift ;;
      -h|--help)      usage; exit 0 ;;
      *)              die "unknown option: $1 (see --help)" ;;
    esac
  done

  [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
  [ "$PURGE" -eq 0 ] || [ "$UNINSTALL" -eq 1 ] || die "--purge only makes sense with --uninstall"
  if [ -n "$DOMAIN" ]; then
    printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9.-]{1,253}$' || die "invalid --domain"
  fi
  if [ "$WANT_NGINX" -eq 1 ] && [ -z "$DOMAIN" ]; then die "--nginx needs --domain"; fi
  if [ -n "$SERVER_ID" ]; then
    printf '%s' "$SERVER_ID" | grep -Eq '^[A-Za-z0-9._-]{1,64}$' || die "invalid --server-id"
  fi
  have systemctl || die "systemd is required"

  # ---------------------------------------------------------------- nginx helpers

  nginx_reload() {
    have nginx || return 0
    nginx -t >/dev/null 2>&1 || { warn "nginx -t fails, not reloading"; return 1; }
    systemctl reload nginx
  }

  # Writes the location block for the agent. If a log format that hides query strings
  # exists (the API also accepts ?token=KEY on its WebSocket), it is used. Otherwise
  # access logging is switched off for this location, so no key ends up in a log.
  write_nginx_snippet() {
    local prefix="$1" log_line="access_log off;"
    if grep -rqs "log_format banhammer_noparam" /etc/nginx/; then
      log_line="access_log /var/log/nginx/access.log banhammer_noparam;"
    fi
    mkdir -p "$(dirname "$NGINX_SNIPPET")"
    sed -e "s#@PREFIX@#${prefix}#g" -e "s#@PORT@#${PORT}#g" -e "s#@ACCESS_LOG@#${log_line}#g" > "$NGINX_SNIPPET" <<'EOF'
# BanHammer Agent. Written by install.sh, rewritten on every run.
location @PREFIX@/ {
    proxy_pass http://127.0.0.1:@PORT@@PREFIX@/;
    @ACCESS_LOG@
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
EOF
  }

  # Makes sure the HTTPS server block of the domain includes the snippet. Prints what
  # it did. Exit status 0 = included (now or already), 3 = no matching server block.
  include_snippet_in_vhost() {
    python3 - "$DOMAIN" "$VHOST" <<'PY'
import glob, os, re, shutil, sys, time

domain, explicit = sys.argv[1], sys.argv[2]
INCLUDE = "include snippets/banhammer.conf;"
# Recognise the include however it was written: extra blanks, tabs, or the full path.
INCLUDED = re.compile(r"include\s+(?:/etc/nginx/)?snippets/banhammer\.conf\s*;")


def server_blocks(text):
    """(start, end) of every top-level `server { ... }`, ignoring comments and quotes."""
    blocks, depth, i, n = [], 0, 0, len(text)
    start = None
    while i < n:
        c = text[i]
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in "\"'":
            q, i = c, i + 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "{":
            if depth == 0:
                head = text[:i].rstrip()
                m = re.search(r"(?:^|[;}\s])server$", head)
                start = (i, bool(m))
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0 and start and start[1]:
                blocks.append((start[0], i))
        i += 1
    return blocks


def strip_comments(s):
    return re.sub(r"#[^\n]*", "", s)


def matches(block):
    body = strip_comments(block)
    names = " ".join(re.findall(r"server_name\s+([^;]+);", body)).split()
    listens = re.findall(r"listen\s+([^;]+);", body)
    return domain in names and any(re.search(r"\b443\b", l) for l in listens)


if explicit:
    files = [explicit]
else:
    files = sorted(glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf"))

changed = found = False
for path in files:
    real = os.path.realpath(path)
    try:
        text = open(real, encoding="utf-8").read()
    except OSError:
        continue
    todo = []
    for start, end in server_blocks(text):
        block = text[start:end + 1]
        if not matches(block):
            continue
        found = True
        if not INCLUDED.search(strip_comments(block)):
            todo.append(start)
    if not todo:
        if found:
            print(f"already included: {real}")
        continue
    backup_dir = "/etc/nginx/.banhammer-backup"
    os.makedirs(backup_dir, exist_ok=True)
    backup = os.path.join(backup_dir, f"{os.path.basename(real)}.{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(real, backup)
    for start in sorted(todo, reverse=True):
        text = text[:start + 1] + f"\n    {INCLUDE}  # BanHammer Agent" + text[start + 1:]
    open(real, "w", encoding="utf-8").write(text)
    print(f"included in: {real} (backup: {backup})")
    changed = True

if not found:
    sys.exit(3)
PY
  }

  # ------------------------------------------------------------------- uninstall

  if [ "$UNINSTALL" -eq 1 ]; then
    say "Stopping and removing the BanHammer agent"
    systemctl disable --now "$SERVICE" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE}.service"
    rm -rf "/etc/systemd/system/${SERVICE}.service.d"
    systemctl daemon-reload
    rm -f "$SUDOERS_FILE" "$WRAPPER"
    rm -rf "$APP_DIR"
    # The vhost may still include the snippet, so it stays, but without a location block.
    if [ -f "$NGINX_SNIPPET" ]; then
      printf '# BanHammer Agent was uninstalled. Safe to remove together with the include line.\n' > "$NGINX_SNIPPET"
      nginx_reload || true
    fi
    if [ "$PURGE" -eq 1 ]; then
      say "Purging configuration, data and the service user"
      rm -rf "$CONF_DIR" "$DATA_DIR"
      id -u "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" 2>/dev/null || true
      getent group "$SVC_USER" >/dev/null 2>&1 && groupdel "$SVC_USER" 2>/dev/null || true
    else
      say "Kept $CONF_DIR and $DATA_DIR (API key and history). Use --purge to remove them too."
    fi
    say "Uninstalled."
    return 0
  fi

  # --------------------------------------------------------------- prerequisites

  say "Checking prerequisites"
  if have apt-get; then
    local missing=()
    have git     || missing+=(git)
    have curl    || missing+=(curl)
    have python3 || missing+=(python3)
    have sudo    || missing+=(sudo)
    python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || missing+=(python3-venv)
    if [ "${#missing[@]}" -gt 0 ]; then
      say "Installing: ${missing[*]}"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates "${missing[@]}" >/dev/null
    fi
  else
    if ! { have git && have curl && have python3 && have sudo; }; then
      die "git, curl, python3 and sudo are required (automatic installation needs apt)"
    fi
  fi
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "Python 3.10 or newer is required (found $(python3 -V 2>&1))"
  python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || die "python3-venv is missing"
  have fail2ban-client || die "Fail2Ban is not installed. Install it first (apt install fail2ban)"
  local F2B
  F2B="$(command -v fail2ban-client)"

  # --------------------------------------------------------------------- source

  if [ -z "$REF" ]; then
    REF="$(git ls-remote --tags --refs "$REPO" 'v[0-9]*' 2>/dev/null \
            | sed 's#.*refs/tags/##' | sort -V | tail -n 1 || true)"
    [ -n "$REF" ] || { REF=main; warn "no version tag found, installing the main branch"; }
  fi
  say "Installing BanHammer agent $REF from $REPO"

  if [ -d "$APP_DIR/.git" ]; then
    if [ -n "$(git_app status --porcelain --untracked-files=no)" ]; then
      die "$APP_DIR has local changes. Commit or discard them, then run again."
    fi
    git_app remote set-url origin "$REPO"
    git_app fetch --quiet --tags --force origin
  else
    [ ! -e "$APP_DIR" ] || die "$APP_DIR exists but is not a git checkout"
    git clone --quiet "$REPO" "$APP_DIR"
  fi
  if git_app rev-parse --verify --quiet "refs/tags/${REF}^{commit}" >/dev/null; then
    git_app checkout --quiet --force --detach "refs/tags/${REF}"
  elif git_app rev-parse --verify --quiet "origin/${REF}^{commit}" >/dev/null; then
    git_app checkout --quiet --force --detach "origin/${REF}"
  else
    die "ref '$REF' not found in $REPO"
  fi

  # ---------------------------------------------------------------- python env

  say "Setting up the Python environment"
  [ -x "$APP_DIR/.venv/bin/python" ] || python3 -m venv "$APP_DIR/.venv"
  local PIP="$APP_DIR/.venv/bin/pip" PYMM
  PYMM="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  # The hash-pinned lock file was compiled with Python 3.13. There it is mandatory: if
  # the hashes do not match, something is wrong, and installing unpinned packages instead
  # would defeat the point. Other Python versions are not covered by the lock file.
  if [ "$PYMM" = "3.13" ]; then
    "$PIP" install --quiet --require-hashes -r "$APP_DIR/requirements.lock" \
      || die "installing the hash-pinned dependencies failed, see the pip error above"
    "$PIP" install --quiet --no-deps -e "$APP_DIR"
  else
    [ "$REQUIRE_PINNED" -eq 0 ] || die "--require-pinned needs Python 3.13, found $PYMM"
    warn "Python $PYMM is not covered by requirements.lock, installing unpinned dependencies"
    "$PIP" install --quiet -e "$APP_DIR"
  fi
  if [ "$GEOLITE2" -eq 1 ]; then
    warn "installing geoip2, which is not hash-pinned"
    "$PIP" install --quiet 'geoip2>=4.8'
  fi
  local VERSION
  VERSION="$("$APP_DIR/.venv/bin/python" -c 'from banhammer import __version__; print(__version__)')"

  # ------------------------------------------------------------ user and folders

  if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    say "Creating the service user $SVC_USER"
    useradd --system --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin \
            --user-group "$SVC_USER"
  fi
  # adm can read /var/log/fail2ban.log and the journal on Debian and Ubuntu.
  usermod -aG adm "$SVC_USER"

  # ------------------------------------------------------------- sudo wrapper
  #
  # sudo may run exactly one program as root: a wrapper that accepts the seven calls the
  # agent makes and nothing else. Patterns like "set * unbanip *" would let a compromised
  # agent set a fail2ban action command, which fail2ban then runs as root.

  say "Installing the sudo wrapper"
  local PY3 wtmp
  PY3="$(command -v python3)"
  wtmp="$(mktemp)"
  sed -e "1s|.*|#!${PY3} -I|" -e "s|@FAIL2BAN_CLIENT@|${F2B}|" "$APP_DIR/scripts/banhammer-f2b" > "$wtmp"
  install -m 0755 -o root -g root "$wtmp" "$WRAPPER"
  rm -f "$wtmp"

  # ------------------------------------------------------------------- config

  # Lock the folder first. Once it belongs to root, the service user can no longer put a
  # symbolic link where a file is expected, so nothing below can be tricked into following one.
  [ ! -L "$CONF_DIR" ] || die "$CONF_DIR is a symbolic link"
  install -d -o root -g "$SVC_USER" -m 0750 "$CONF_DIR"
  [ ! -L "$DATA_DIR" ] || die "$DATA_DIR is a symbolic link"
  install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$DATA_DIR"

  if [ -e "$CONF_DIR/config.toml" ] || [ -L "$CONF_DIR/config.toml" ]; then
    { [ -f "$CONF_DIR/config.toml" ] && [ ! -L "$CONF_DIR/config.toml" ]; } \
      || die "$CONF_DIR/config.toml is not a regular file"
    # An older install let the service user own this folder. A second hard link to some other
    # file would make chown and chmod below change that file's owner and mode too.
    [ "$(stat -c %h "$CONF_DIR/config.toml")" = 1 ] \
      || die "$CONF_DIR/config.toml has more than one hard link, refusing to touch it"
    case "$(stat -c %U "$CONF_DIR/config.toml")" in
      root|"$SVC_USER") ;;
      *) die "$CONF_DIR/config.toml belongs to an unexpected user" ;;
    esac
    say "Keeping the existing configuration"
    if [ -n "${BANHAMMER_API_KEY:-}${BANHAMMER_PATH_PREFIX:-}" ]; then
      warn "BANHAMMER_API_KEY / BANHAMMER_PATH_PREFIX ignored, a configuration already exists"
    fi
  else
    say "Writing the configuration"
    local init_args=(--use-sudo --fail2ban-client "$WRAPPER")
    [ -z "$SERVER_ID" ] || init_args+=(--server-id "$SERVER_ID")
    [ "$GEO_FALLBACK" -eq 0 ] || init_args+=(--allow-http-fallback)
    "$APP_DIR/.venv/bin/banhammer-agent" init "${init_args[@]}" >/dev/null
  fi

  # An older configuration calls fail2ban-client directly. Point it at the wrapper, since the
  # sudoers rule below only covers the wrapper.
  python3 - "$CONF_DIR/config.toml" "$WRAPPER" <<'PYEOF'
import os, re, sys, tempfile

path, wrapper = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8").read().split("\n")


def section_bounds(name):
    start = next((i for i, l in enumerate(lines) if l.strip() == f"[{name}]"), None)
    if start is None:
        return None, None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    return start, end


def set_key(section, key, value):
    start, end = section_bounds(section)
    if start is None:
        lines.extend(["", f"[{section}]", f"{key} = {value}"])
        return
    for i in range(start + 1, end):
        if re.match(rf"\s*{re.escape(key)}\s*=", lines[i]):
            lines[i] = f"{key} = {value}"
            return
    lines.insert(start + 1, f"{key} = {value}")


set_key("fail2ban", "client_path", f'"{wrapper}"')
set_key("fail2ban", "use_sudo", "true")

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
os.replace(tmp, path)
PYEOF
  # Root owns it, the service may read it and cannot replace it.
  chown root:"$SVC_USER" "$CONF_DIR/config.toml"
  chmod 0640 "$CONF_DIR/config.toml"
  # Files left behind by root (for example from a restored backup) go back to the service
  # user. The service is stopped first, so nothing in the folder changes while root walks it,
  # and only files with a single link are touched: a hard link to a file elsewhere would take
  # that file's owner along. -execdir looks up only the last path component.
  systemctl stop "$SERVICE" 2>/dev/null || true
  find "$DATA_DIR" -xdev -type f -links 1 ! -user "$SVC_USER" -execdir chown -h "$SVC_USER:$SVC_USER" {} +

  # ------------------------------------------------------------------- sudoers

  say "Allowing the agent to run the wrapper"
  local tmp
  tmp="$(mktemp)"
  printf '%s ALL=(root) NOPASSWD: %s\n' "$SVC_USER" "$WRAPPER" > "$tmp"
  if ! visudo -cf "$tmp" >/dev/null 2>&1; then rm -f "$tmp"; die "generated sudoers rule is invalid"; fi
  install -m 0440 -o root -g root "$tmp" "$SUDOERS_FILE"
  rm -f "$tmp"

  # ------------------------------------------------------------------- service

  say "Starting the service"
  install -m 0644 "$APP_DIR/systemd/${SERVICE}.service" "/etc/systemd/system/${SERVICE}.service"
  systemctl daemon-reload
  systemctl enable --quiet "$SERVICE"
  systemctl restart "$SERVICE"

  local PREFIX KEY
  PREFIX="$("$APP_DIR/.venv/bin/banhammer-agent" show-key --field path_prefix)"
  KEY="$("$APP_DIR/.venv/bin/banhammer-agent" show-key --field api_key)"

  # --------------------------------------------------------------------- nginx

  local NGINX_NOTE=""
  if [ "$WANT_NGINX" -eq 1 ]; then
    have nginx || die "--nginx given, but nginx is not installed"
    say "Connecting the agent to nginx"
    write_nginx_snippet "$PREFIX"
    local rc=0 out
    out="$(include_snippet_in_vhost)" || rc=$?
    [ -z "$out" ] || printf '    %s\n' "$out"
    if [ "$rc" -eq 3 ]; then
      NGINX_NOTE="No nginx server block with 'server_name $DOMAIN' and 'listen 443' was found. Add this line to the right one, then run: nginx -t && systemctl reload nginx
    include snippets/banhammer.conf;"
    elif [ "$rc" -ne 0 ]; then
      die "editing the nginx configuration failed"
    elif ! nginx_reload; then
      # Put every file we edited back, so a broken configuration does not wait for the next restart.
      printf '%s\n' "$out" | sed -n 's/^included in: \(.*\) (backup: \(.*\))$/\1\t\2/p' \
        | while IFS="$(printf '\t')" read -r edited backup; do cp -p "$backup" "$edited"; done
      die "nginx rejected the configuration. The files I edited were restored from /etc/nginx/.banhammer-backup"
    fi
  fi

  # --------------------------------------------------------------- self test

  say "Waiting for the agent"
  local ok=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 3 "http://127.0.0.1:${PORT}${PREFIX}/api/v1/health" 2>/dev/null | grep -q '"ok"'; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" -eq 1 ] || { journalctl -u "$SERVICE" --no-pager -n 15 >&2 || true; die "the agent did not start"; }

  # What sudo allows the service user, checked as that user: the wrapper must work for the
  # calls the agent makes and must refuse everything else.
  sudo -u "$SVC_USER" sudo -n "$WRAPPER" status >/dev/null 2>&1 \
    || die "the service user cannot run fail2ban-client through the wrapper"
  if sudo -u "$SVC_USER" sudo -n "$WRAPPER" reload >/dev/null 2>&1; then
    die "the wrapper accepted a call it must refuse"
  fi
  if sudo -u "$SVC_USER" sudo -n "$F2B" status >/dev/null 2>&1; then
    die "the service user can run fail2ban-client directly through sudo"
  fi

  # The first status snapshot proves that fail2ban-client works through sudo.
  local snap=0
  for _ in $(seq 1 90); do
    # The key goes in through stdin (-K -): as -H it would show up in the process list
    # of every local user for as long as curl runs.
    if printf 'header = "Authorization: Bearer %s"\n' "$KEY" \
         | curl -fsS --max-time 3 -K - "http://127.0.0.1:${PORT}${PREFIX}/api/v1/status" 2>/dev/null \
         | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("jails") else 1)' 2>/dev/null; then snap=1; break; fi
    sleep 1
  done
  if [ "$snap" -ne 1 ]; then
    warn "the agent runs, but reports no jails yet. Check: journalctl -u $SERVICE"
  fi

  local PUBLIC=""
  # With --domain the public URL is checked even without --nginx: an update on a server that
  # is already wired up to nginx should prove that it still works end to end.
  if [ -n "$DOMAIN" ] && [ -z "$NGINX_NOTE" ]; then
    if curl -fsS --max-time 10 "https://${DOMAIN}${PREFIX}/api/v1/health" 2>/dev/null | grep -q '"ok"'; then
      PUBLIC=ok
    else
      warn "https://${DOMAIN}${PREFIX}/api/v1/health is not reachable yet (certificate, DNS or firewall?)"
    fi
  fi

  # ------------------------------------------------------------------ summary

  local URL="https://${DOMAIN:-your-domain}${PREFIX}"
  printf '\n'
  say "BanHammer agent ${VERSION} is running."
  [ "$snap" -ne 1 ] || printf '    fail2ban-client works through sudo, the agent reports its jails.\n'
  [ "$PUBLIC" != ok ] || printf '    Reachable over HTTPS at %s\n' "$URL"
  printf '\nIn the BanHammer app (Settings > Server > +) enter:\n\n'
  printf '    URL      %s\n' "$URL"
  printf '    API key  %s\n\n' "$KEY"
  if [ -z "$DOMAIN" ]; then
    printf 'The URL needs the domain your reverse proxy serves with a valid HTTPS certificate.\n'
    printf 'Run again with --domain NAME --nginx to wire up nginx automatically.\n'
  fi
  [ -z "$NGINX_NOTE" ] || printf '%s\n' "$NGINX_NOTE"
  printf 'Show these values again with: sudo banhammer-agent show-key%s\n' "${DOMAIN:+ --domain $DOMAIN}"
}

main "$@"

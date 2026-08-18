#!/bin/sh
# railway-entrypoint.sh
#
# Railway-only entrypoint. This file is NEVER invoked by Docker, docker-compose,
# a bare VPS, or systemd -- those paths continue to use /app/DockerEntrypoint.sh
# (the Dockerfile's ENTRYPOINT) exactly as before. This script is only reached
# because railway.toml sets it as the Railway service's startCommand, which
# Railway docs confirm overrides the image's ENTRYPOINT *only for deployments
# made through Railway*.
#
# Ports are intentionally fixed, not dynamic:
#   - Panel webPort defaults to 2053, subPort to 2096 (set in
#     internal/web/service/setting.go). We do NOT rewrite them to Railway's
#     $PORT here -- this panel is written to be installed once with fixed
#     ports.
#   - Railway's free tier only allows one HTTP domain + one TCP proxy per
#     service, and the TCP proxy is needed for Xray's raw inbound ports. So
#     panel (2053) and sub-service (2096) are merged behind a single nginx on
#     8880 (see railway-nginx.conf) -- point the Railway domain's Target Port
#     at 8880 to reach both through the one allowed domain.
#
# Responsibilities (and nothing more):
#   1. Force-disable fail2ban, because Railway containers are not granted
#      NET_ADMIN/NET_RAW, so fail2ban's iptables actions cannot function there.
#   2. Start nginx (background) to merge ports 2053 + 2096 onto 8880.
#   3. Auto-set the subscription link base from Railway's own public domain.
#   4. Exec the existing DockerEntrypoint.sh so every other behavior (logging,
#      process start, signal handling) stays on the single code path shared by
#      all deployment targets.
#
# Idempotent: safe to run on every Railway restart/redeploy.

set -eu

log() {
    printf '[railway-entrypoint] %s\n' "$1"
}

# --- 1. Fail2ban needs NET_ADMIN/NET_RAW, which Railway does not grant ------
if [ "${XUI_ENABLE_FAIL2BAN:-}" != "false" ]; then
    log "Disabling fail2ban for this Railway deployment (no NET_ADMIN/NET_RAW available)"
fi
export XUI_ENABLE_FAIL2BAN="false"

# --- 2. Start nginx to merge panel (2053) + sub (2096) onto 8880 -----------
# Before starting nginx, restrict the sub-server to loopback only -- nginx
# (in the same container) still reaches it fine via 127.0.0.1, but it no
# longer listens publicly on 0.0.0.0:2096. Nothing else changes.
log "Restricting sub-server to 127.0.0.1 (internal-only, reached via nginx)"
/app/x-ui setting -subListenIP 127.0.0.1 || true

# Ensure shared-port config files exist so nginx can start (renderer populates them later)
touch /app/railway-shared-stream.conf /app/railway-shared-http.conf

log "Starting nginx on 8880 (proxies /sub|/json|/clash -> 2096, everything else -> 2053)"
nginx -c /app/railway-nginx.conf &

# --- 3. Auto-set the subscription link base from Railway's own domain ------
# RAILWAY_PUBLIC_DOMAIN is injected by Railway itself (no setup needed) and
# always matches the domain whose Target Port we pointed at nginx (8880).
# Without this, generated sub links would default to the raw internal
# sub-port (2096), which isn't reachable from outside the container.
if [ -n "${RAILWAY_PUBLIC_DOMAIN:-}" ]; then
    SUB_URI="https://${RAILWAY_PUBLIC_DOMAIN}/sub/"
    log "Setting subscription URI to $SUB_URI"
    /app/x-ui setting -subURI "$SUB_URI" || true
fi

# --- 4. Render shared-port nginx config (if any shared-port inbounds exist)
log "Rendering shared-port nginx config (if any shared-port inbounds exist)"
/app/x-ui render-shared-nginx || log "Warning: shared-port nginx config render failed (non-fatal)"

# --- 5. Hand off to the shared entrypoint -----------------------------------
log "Starting panel via the shared DockerEntrypoint.sh (fixed ports: 2053 panel / 2096 sub)"
exec /app/DockerEntrypoint.sh

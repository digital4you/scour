#!/bin/sh
# URL blocklist updater for scour, on its own schedule (default every 5 minutes):
#   1. Downloads the enabled URL feeds and the Public Suffix List into $FEEDS_DIR/url, each
#      at most as often as its provider allows; a failed or implausible download keeps the
#      last good copy
#   2. Compiles them into $URL_DB when anything changed (written atomically)
#   3. `scour serve --url-db` picks up the new file within its --check-interval
# Needs a scour binary built with the default `endpoint` feature (`scour update`).
# Run it with `sh update-urls.sh` (as docker-compose.updater.yml does); it does not rely on
# the executable bit.
# Optional: URL_FEEDS, URL_ALLOW, URL_RELOAD_URL, URL_POPULAR_TOP (popular-domain guard size,
# 0 = off) and URL_STALE_DAYS (warn about feeds unchanged for that many days, 0 = never).
# Keys for opt-in feeds come from the environment: ABUSECH_AUTH_KEY (urlhaus, threatfox),
# PHISHTANK_APP_KEY and PHISHTANK_USER (phishtank).
set -eu

URL_DB="${URL_DB:-/db/urls.scurl}"
FEEDS_DIR="${FEEDS_DIR:-/feeds}"
INTERVAL="${URL_UPDATE_INTERVAL_SECS:-300}"

set -- update --url-only --url-db "$URL_DB" --feeds-dir "$FEEDS_DIR"
if [ -n "${URL_FEEDS:-}" ]; then
    set -- "$@" --url-feeds "$URL_FEEDS"
fi
if [ -n "${URL_ALLOW:-}" ]; then
    set -- "$@" --url-allow "$URL_ALLOW"
fi
if [ -n "${URL_RELOAD_URL:-}" ]; then
    set -- "$@" --url-reload-url "$URL_RELOAD_URL"
fi
if [ -n "${URL_POPULAR_TOP:-}" ]; then
    set -- "$@" --url-popular-top "$URL_POPULAR_TOP"
fi
if [ -n "${URL_STALE_DAYS:-}" ]; then
    set -- "$@" --url-stale-days "$URL_STALE_DAYS"
fi

while true; do
    scour "$@" || echo "scour-url-updater: update failed, keeping the previous URL database" >&2
    [ "${RUN_ONCE:-0}" = "1" ] && exit 0
    sleep "$INTERVAL"
done

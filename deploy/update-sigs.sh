#!/bin/sh
# Turnkey signature updater for scour:
#   1. Fetches signed ClamAV databases via freshclam
#   2. Runs `scour update` across SCOUR_FEEDS (default: clamav,eset,yara-forge;
#      opt-in: yara-forge-extended, sanesecurity, amnesty, malwarebazaar [needs ABUSECH_AUTH_KEY])
#   3. Atomically replaces /db/sigs.scdb (scour auto-reloads via --check-interval or POST /reload)
#
# Set USE_FRESHCLAM_ONLY=1 to skip third-party feeds and run `scour compile` on $CLAM_DIR only
# (works even with a --no-default-features binary).
set -eu

CLAM_DIR="${CLAM_DIR:-/var/lib/clamav}"
FEEDS_DIR="${FEEDS_DIR:-/feeds}"
OUT_DB="${OUT_DB:-/db/sigs.scdb}"
EXTRA_DIR="${EXTRA_DIR:-/extra}"
SCOUR_FEEDS="${SCOUR_FEEDS:-clamav,eset,yara-forge}"
INTERVAL="${UPDATE_INTERVAL_SECS:-3600}"

compile_clamav_only() {
    TMP_DB="${OUT_DB}.tmp.$$"
    set -- "$CLAM_DIR"
    if [ -d "$EXTRA_DIR" ] && [ -n "$(ls -A "$EXTRA_DIR" 2>/dev/null)" ]; then
        set -- "$@" "$EXTRA_DIR"
    fi
    scour compile -o "$TMP_DB" "$@"
    mv -f "$TMP_DB" "$OUT_DB"
    chmod 0644 "$OUT_DB"
    echo "scour-updater: updated $OUT_DB (clamav-only) at $(date -u +%FT%TZ)"
}

update_all_feeds() {
    set -- update \
        --feeds "$SCOUR_FEEDS" \
        --feeds-dir "$FEEDS_DIR" \
        --clamav-dir "$CLAM_DIR" \
        --no-freshclam \
        -o "$OUT_DB"
    if [ -d "$EXTRA_DIR" ] && [ -n "$(ls -A "$EXTRA_DIR" 2>/dev/null)" ]; then
        set -- "$@" --extra "$EXTRA_DIR"
    fi
    if [ "${SCOUR_DELTA:-0}" = "1" ]; then
        set -- "$@" --delta
    fi
    if [ -n "${RELOAD_URL:-}" ]; then
        set -- "$@" --reload-url "$RELOAD_URL"
    fi
    if [ -n "${API_KEY:-}" ]; then
        set -- "$@" --api-key "$API_KEY"
    fi
    scour "$@"
    chmod 0644 "$OUT_DB"
    echo "scour-updater: updated $OUT_DB (feeds=$SCOUR_FEEDS) at $(date -u +%FT%TZ)"
}

while true; do
    freshclam --stdout || echo "scour-updater: freshclam warning (continuing with existing CVDs)" >&2
    if [ "${USE_FRESHCLAM_ONLY:-0}" = "1" ]; then
        compile_clamav_only || echo "scour-updater: compile failed" >&2
    else
        update_all_feeds || echo "scour-updater: update failed, keeping previous database" >&2
    fi
    [ "${RUN_ONCE:-0}" = "1" ] && exit 0
    sleep "$INTERVAL"
done

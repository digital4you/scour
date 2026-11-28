#!/bin/sh
# Turnkey signature updater for scour:
#   1. Fetches signed ClamAV databases via freshclam
#   2. Compiles into a temporary .scdb file (+ optional /extra YARA/hash feeds)
#   3. Atomically replaces /db/sigs.scdb (scour auto-reloads via --check-interval or POST /reload)
set -eu

CLAM_DIR="${CLAM_DIR:-/var/lib/clamav}"
OUT_DB="${OUT_DB:-/db/sigs.scdb}"
EXTRA_DIR="${EXTRA_DIR:-/extra}"
INTERVAL="${UPDATE_INTERVAL_SECS:-3600}"

compile_and_swap() {
    TMP_DB="${OUT_DB}.tmp.$$"
    set -- "$CLAM_DIR"
    if [ -d "$EXTRA_DIR" ] && [ -n "$(ls -A "$EXTRA_DIR" 2>/dev/null)" ]; then
        set -- "$@" "$EXTRA_DIR"
    fi
    scour compile -o "$TMP_DB" "$@"
    mv -f "$TMP_DB" "$OUT_DB"
    chmod 0644 "$OUT_DB"
    echo "scour-updater: updated $OUT_DB at $(date -u +%FT%TZ)"
}

while true; do
    freshclam --stdout || echo "scour-updater: freshclam warning (continuing with existing CVDs)" >&2
    compile_and_swap || echo "scour-updater: compile failed" >&2
    [ "${RUN_ONCE:-0}" = "1" ] && exit 0
    sleep "$INTERVAL"
done

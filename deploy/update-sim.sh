#!/bin/sh
# Similarity database (.scsim) updater for scour, on its own schedule (default every 6 hours):
#   1. Downloads abuse.ch MalwareBazaar full.csv.zip (when ABUSECH_AUTH_KEY is set) or reads
#      local NAME:FORMAT:FILE lists from SIM_INPUTS (no API key required)
#   2. Compiles imphash + TLSH + ssdeep indexes atomically into $SIM_DB when inputs changed
#   3. `scour serve --sim-db` picks up the new file within its --check-interval
# Needs a scour binary built with the default `endpoint` feature (`scour update`).
# Run it with `sh update-sim.sh` (as docker-compose.updater.yml does).
#
# Environment:
#   SIM_DB                    output .scsim path (default: /db/sim.scsim)
#   FEEDS_DIR                 cache directory (default: /feeds)
#   SIM_UPDATE_INTERVAL_SECS  loop interval in seconds (default: 21600 = 6h)
#   ABUSECH_AUTH_KEY          free auth.abuse.ch Auth-Key for MalwareBazaar full.csv.zip
#   SIM_INPUTS                optional space-separated NAME:FORMAT:FILE specs (keyless mode)
#   SIM_EXCLUDE               optional exclusion file path (hashes never to list)
#   RUN_ONCE=1                run one cycle and exit
set -eu

SIM_DB="${SIM_DB:-/db/sim.scsim}"
FEEDS_DIR="${FEEDS_DIR:-/feeds}"
INTERVAL="${SIM_UPDATE_INTERVAL_SECS:-21600}"

set -- update --sim-only --sim-db "$SIM_DB" --feeds-dir "$FEEDS_DIR"
if [ -n "${SIM_INPUTS:-}" ]; then
    for spec in $SIM_INPUTS; do
        set -- "$@" --sim-input "$spec"
    done
fi
if [ -n "${SIM_EXCLUDE:-}" ]; then
    set -- "$@" --sim-exclude "$SIM_EXCLUDE"
fi

while true; do
    scour "$@" || echo "scour-sim-updater: update failed, keeping the previous similarity database" >&2
    [ -f "$SIM_DB" ] && chmod 0644 "$SIM_DB" 2>/dev/null || true
    [ "${RUN_ONCE:-0}" = "1" ] && exit 0
    sleep "$INTERVAL"
done

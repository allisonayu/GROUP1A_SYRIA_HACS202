#!/bin/bash
# copies logs and session recordings out of each honeypot container onto host

# load settings from config.sh
set -euo pipefail

source "$(dirname "$0")/../config.sh"

# which cycle we're on
CYCLE=$(cat "$CYCLE_FILE") || exit 1
LOG_TMP=$(mktemp -d) || exit 1
failed=0
trap 'rm -rf -- "$LOG_TMP"' EXIT

# for each honeypot container
for NAME in "${CONTAINERS[@]}"; do
  OUT="$DATA_DIR/cycle_$CYCLE/$NAME"
  mkdir -p "$OUT"

  # the two text logs auth.log and commands.log
  for LOG in auth.log commands.log; do
    # pull log out of contaienr into temp file
    # if pull fails, skip to next log
    if ! timeout 10 lxc file pull "$NAME/var/log/$LOG" "$LOG_TMP/$LOG"; then
      echo "could not copy $LOG from $NAME" >&2
      printf 'guest log unavailable after session\n' > "$OUT/$LOG.unavailable"
      continue
    fi

    if [ -L "$LOG_TMP/$LOG" ] || [ ! -f "$LOG_TMP/$LOG" ]; then
      printf 'guest log is not a regular file\n' > "$OUT/$LOG.unavailable"
      rm -f "$LOG_TMP/$LOG"
      continue
    fi

    # cmp -s: compares two files quietly
    if ! cmp -s "$LOG_TMP/$LOG" "$OUT/$LOG.latest"; then
      # new copy is diff from last one we saved --> keep snapshot with curr UTC time in its name
      cp "$LOG_TMP/$LOG" "$OUT/$LOG.$(date -u +%Y%m%dT%H%M%S.%NZ)"
      cp "$LOG_TMP/$LOG" "$OUT/$LOG.latest" # store as latest version for next comparison
    fi

    # delete temp file
    rm -f "$LOG_TMP/$LOG"
  done

  # session recordings
  # make temp folder and pull container's recordings into it
  TMP=$(mktemp -d "$LOG_TMP/sessions.XXXXXX")
  if ! lxc file pull -r "$NAME/var/log/sessions" "$TMP/" 2>/dev/null; then
    rm -rf "$TMP"
    continue
  fi
  mkdir -p "$OUT/sessions" # folder on host to keep this container's recordings

  # for each recording file we pull
  for F in "$TMP"/sessions/*; do
    # if no files yet, skip
    [ -e "$F" ] || continue

    # keep pulled file if its bigger than one we already have
    NEW=$(stat -c %s "$F")
    OLD=$(stat -c %s "$OUT/sessions/$(basename "$F")" 2>/dev/null || echo 0) # old size or 0
    if [ "$NEW" -gt "$OLD" ]; then
      cp "$F" "$OUT/sessions/$(basename "$F")"
    fi
  done

  # delete temp folder
  rm -rf "$TMP"
done



exit "$failed"

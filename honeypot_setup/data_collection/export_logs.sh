#!/bin/bash
# run at the end of each cycle BEFORE the reset
# stops recording, zips the data, and increments cycle counter

# load settings from config.sh
set -euo pipefail

source "$(dirname "$0")/../config.sh"
CURR_DIR="$(dirname "$0")"

mkdir -p "$STATE_DIR"
exec 9>"$STATE_DIR/cycle.lock"
flock -n 9 || { echo "another cycle operation is running" >&2; exit 1; }
CYCLE=$(cat "$CYCLE_FILE")
[[ "$CYCLE" =~ ^[1-9][0-9]*$ ]] || exit 1
CYCLE_DIR="$DATA_DIR/cycle_$CYCLE"
for NAME in "${CONTAINERS[@]}"; do
  [ -f "$CYCLE_DIR/$NAME/info.txt" ] || { echo "$NAME has no data for cycle $CYCLE" >&2; exit 1; }
done
[ ! -e "$EXPORT_DIR/cycle_$CYCLE.tar.gz" ] || { echo "cycle $CYCLE is already archived" >&2; exit 1; }

"$PYTHON" "$SCRIPTS_DIR/lifecycle.py" stop-extra "$CYCLE_DIR"

# stop tcpdump and resource monitors
if [ -f "$CYCLE_DIR/boot_id" ] && [ "$(cat "$CYCLE_DIR/boot_id")" != "$(cat /proc/sys/kernel/random/boot_id)" ]; then
  if [ -f "$CYCLE_DIR/pids.txt" ]; then mv "$CYCLE_DIR/pids.txt" "$CYCLE_DIR/pids.before-reboot.txt"; fi
fi
PIDS_TO_WAIT=()
if [ -f "$CYCLE_DIR/pids.txt" ]; then
  for PID in $(cat "$CYCLE_DIR/pids.txt"); do
    [[ "$PID" =~ ^[1-9][0-9]*$ ]] || exit 1
    if kill -0 "$PID" 2>/dev/null; then
      if [ -f "$CYCLE_DIR/pids.tsv" ]; then
        EXPECTED_START=$(awk -v pid="$PID" '$1 == pid {print $2}' "$CYCLE_DIR/pids.tsv")
        CURRENT_START=$(awk '{print $22}' "/proc/$PID/stat" 2>/dev/null || true)
        [ -n "$EXPECTED_START" ] && [ "$CURRENT_START" = "$EXPECTED_START" ] || continue
      fi
      ARGS=$(ps -p "$PID" -o args=)
      case "$ARGS" in
        *tcpdump*|*resource_monitor.sh*) kill "$PID"; PIDS_TO_WAIT+=("$PID") ;;
        *) echo "PID $PID belongs to a different process; check it manually" >&2; exit 1 ;;
      esac
    fi
  done
  for PID in "${PIDS_TO_WAIT[@]}"; do
    for _ in $(seq 20); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.2
    done
    if kill -0 "$PID" 2>/dev/null; then echo "collector $PID did not stop" >&2; exit 1; fi
  done
  rm "$CYCLE_DIR/pids.txt"
fi

# stop MITM process for each honeypot
# also resets the one attacker lock so next cycle can let in new attacker

for NAME in "${CONTAINERS[@]}"; do
  if screen -ls 2>/dev/null | grep -q "\.mitm_${NAME}[[:space:]]"; then
    screen -S "mitm_$NAME" -X quit
  fi
done

# wait a bit so tdpdump and mitm can finish writing their files
sleep 3

# last copy of auth.log and commands.log from each container
"$CURR_DIR/copy_logs2.sh"

# move MITM's data into this cycle's folder
for NAME in "${CONTAINERS[@]}"; do
  OUT="$CYCLE_DIR/$NAME"
  SRC="/root/MITM_data/$NAME"
  mkdir -p "$OUT/mitm"

  # MITM output log
  if [ -f "$SRC/mitm.log" ]; then mv "$SRC/mitm.log" "$OUT/mitm/"; fi

  if [ -f "$SRC/events.jsonl" ]; then mv "$SRC/events.jsonl" "$OUT/mitm/"; fi

  # sessions, login attempts, and logins folders of attacker data
  for SUB in sessions login_attempts logins; do
    mkdir -p "$OUT/mitm/$SUB"
    if [ -d "$SRC/$SUB" ]; then
      find "$SRC/$SUB" -mindepth 1 -maxdepth 1 -type f -exec mv -t "$OUT/mitm/$SUB/" -- {} +
    fi
  done

  # record when cycle ends
  echo "end: $(date -u '+%F %T') UTC" >> "$OUT/info.txt"
done

# Checks every session recording. A recording cut off mid-write (for example, because the
# MITM process died) is moved to the quarantine folder instead of stopping the export,
# so one broken file can't block the whole pipeline.
QUARANTINE_DIR="/var/honeypot_quarantine"
while IFS= read -r -d '' RECORDING; do
  if ! gzip -t "$RECORDING"; then
    mkdir -p "$QUARANTINE_DIR"

    # Works out which workstation the file came from, using its path inside the cycle folder.
    RELATIVE="${RECORDING#"$CYCLE_DIR"/}"
    WORKSTATION="${RELATIVE%%/*}"

    # Names the moved file like cycle_124_workstation2_<id>.gz, so it's clear where it came from.
    DEST="$QUARANTINE_DIR/cycle_${CYCLE}_${WORKSTATION}_$(basename "$RECORDING")"
    mv -- "$RECORDING" "$DEST"

    # Leaves a note in the cycle folder, so the archive itself records what was removed and why.
    echo "$(date -u '+%F %T') UTC quarantined truncated recording $(basename "$RECORDING") -> $DEST" \
      >> "$CYCLE_DIR/$WORKSTATION/quarantined.txt"
    echo "quarantined truncated recording $RECORDING" >&2
  fi
done < <(find "$CYCLE_DIR" -path '*/mitm/sessions/*.gz' -type f -print0)

# archive whole cycle folder into compressed file
mkdir -p "$EXPORT_DIR"
ARCHIVE_TMP=$(mktemp "$EXPORT_DIR/.cycle_$CYCLE.XXXXXX")
trap 'rm -f -- "$ARCHIVE_TMP"' EXIT
tar -czf "$ARCHIVE_TMP" -C "$DATA_DIR" "cycle_$CYCLE"
gzip -t "$ARCHIVE_TMP"
mv "$ARCHIVE_TMP" "$EXPORT_DIR/cycle_$CYCLE.tar.gz"
for NAME in "${CONTAINERS[@]}"; do
  printf '%s\n' "$CYCLE" > "$STATE_DIR/$NAME.exported"
done
echo "saved $EXPORT_DIR/cycle_$CYCLE.tar.gz"

# next cycle
printf '%s\n' "$((CYCLE + 1))" > "$CYCLE_FILE.tmp"
mv "$CYCLE_FILE.tmp" "$CYCLE_FILE"

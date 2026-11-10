#!/bin/bash
# run at the end of each cycle BEFORE the reset
# stops recording, zips the data, and increments cycle counter

# load settings from config.sh
source "$(dirname "$0")/../config.sh"
CURR_DIR="$(dirname "$0")"

CYCLE=$(cat $CYCLE_FILE)
CYCLE_DIR="$DATA_DIR/cycle_$CYCLE"

# stop tcpdump and resource monitors
if [ -f "$CYCLE_DIR/pids.txt" ]; then
  for PID in $(cat "$CYCLE_DIR/pids.txt"); do
    kill $PID 2>/dev/null
  done
  rm "$CYCLE_DIR/pids.txt"
fi

# stop MITM process for each honeypot
# also resets the one attacker lock so next cycle can let in new attacker

for NAME in "${CONTAINERS[@]}"; do
  screen -S "mitm_$NAME" -X quit 2>/dev/null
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
  mv "$SRC/mitm.log" "$OUT/mitm/" 2>/dev/null

  # sessions, login attempts, and logins folders of attacker data
  for SUB in sessions login_attempts logins; do
    mkdir -p "$OUT/mitm/$SUB"
    mv "$SRC/$SUB"/* "$OUT/mitm/$SUB/" 2>/dev/null
  done

  # record when cycle ends
  echo "end: $(date -u '+%F %T') UTC" >> "$OUT/info.txt"
done

# archive whole cycle folder into compressed file
mkdir -p "$EXPORT_DIR"
tar -czf "$EXPORT_DIR/cycle_$CYCLE.tar.gz" -C "$DATA_DIR" "cycle_$CYCLE"
echo "saved $EXPORT_DIR/cycle_$CYCLE.tar.gz"

# next cycle
echo $((CYCLE + 1)) > "$CYCLE_FILE"
